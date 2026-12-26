// Diosix Constitutional Charter Status, Deploy, Propose & Audit Handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const charter = @import("../charter.zig");
const cmd_mod = @import("cmd.zig");
const common = @import("../common.zig");
const deploy_mod = @import("status/deploy.zig");
const ops = @import("ops.zig");

pub const cmdCharterDeployWithTrust = deploy_mod.cmdCharterDeployWithTrust;

const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const printStr = common.printStr;
const printFmt = common.printFmt;
const printApiError = common.printApiError;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;

const CharterProposeOption = enum {
    @"--unit",
    @"--count",
    @"--total",
    @"--quorum",
};

pub fn cmdCharterStatus(
    client: *api.DiosixClient,
    file_path: []const u8,
    json_mode: bool,
) void {
    const allocator = std.heap.page_allocator;
    const sys_cfg = common.loadRuntimeSystemConfig();
    const parsed = allocator.create(charter.ParsedCharter) catch return;
    defer allocator.destroy(parsed);
    parsed.* = .{};
    var file_loaded = false;
    if (readBinaryFile(file_path, MAX_MANIFEST_SIZE)) |content| {
        defer unmapBinaryFile(content);
        if (charter.parseCharterTomlInto(content, parsed)) {
            file_loaded = true;
        } else |_| {
            parsed.* = .{};
        }
    } else |_| {}

    var hv_sealed = false;
    var hv_has_charter = false;
    var hv_hash_hex: [charter.SHA384_HEX_LEN]u8 = @splat('0');
    var hv_quorum_req: u16 = 0;
    var hv_quorum_tot: u16 = 0;
    var hv_standby: u16 = 0;
    var hv_ratified_mask: u64 = 0;
    var hv_failover_epoch: u64 = 0;
    if (client.getCharter()) |hv_c| {
        hv_has_charter = true;
        hv_sealed = hv_c.is_sealed != 0;
        _ = common.bytesToHex(&hv_c.charter_hash, &hv_hash_hex);
        hv_quorum_req = hv_c.quorum_required;
        hv_quorum_tot = hv_c.quorum_total;
        hv_standby = hv_c.standby_replicas;
        hv_ratified_mask = hv_c.ratified_mask;
        hv_failover_epoch = hv_c.failover_epoch;
    } else |_| {}

    var root_hb_ticks: u64 = 0;
    var containment_str: []const u8 = "normal";
    if (client.queryContainment(common.CID_SELF)) |ct_info| {
        root_hb_ticks = ct_info.root_heartbeat_ticks;
        containment_str = switch (ct_info.effectiveMode()) {
            .normal => "normal",
            .restricted => "restricted",
            .jail => "jail",
        };
    } else |_| {}

    var mission = std.mem.zeroes(api.MissionArgs);
    var m_hex: [charter.SHA384_HEX_LEN]u8 = @splat('0');
    if (client.getMission(null)) |hv_m| {
        mission = hv_m;
        if (hv_m.is_sealed != 0) hv_sealed = true;
        _ = common.bytesToHex(&hv_m.charter_hash, &m_hex);
    } else |_| {}

    const live_qr: u16 = if (hv_has_charter and hv_sealed)
        hv_quorum_req
    else if (mission.is_sealed != 0 and mission.quorum_required != 0)
        mission.quorum_required
    else
        parsed.quorum_required;
    const live_qt: u16 = if (hv_has_charter and hv_sealed)
        hv_quorum_tot
    else if (mission.is_sealed != 0 and mission.quorum_total != 0)
        mission.quorum_total
    else
        parsed.quorum_total;
    const live_sb: u16 = if (hv_has_charter and hv_sealed)
        hv_standby
    else if (mission.is_sealed != 0 and mission.quorum_total != 0)
        mission.standby_replicas
    else
        parsed.standby_replicas;

    const sig_status: []const u8 = if (!file_loaded)
        "unloaded"
    else if (!parsed.hasPrincipalPubkey())
        "unsigned"
    else blk: {
        const pk_ov: ?*const [api.MISSION_PUBKEY_LEN]u8 =
            if (mission.is_sealed != 0 and mission.has_pubkey != 0)
                &mission.principal_pubkey
            else
                null;
        break :blk if (charter.verifyCharterSignature(parsed, pk_ov))
            "valid"
        else
            "invalid";
    };
    const mode_str = @tagName(parsed.mode);

    if (json_mode) {
        const safe_file = common.escapeJsonAlloc(allocator, file_path) catch
            return;
        defer allocator.free(safe_file);
        const safe_id = common.escapeJsonAlloc(allocator, parsed.id()) catch
            return;
        defer allocator.free(safe_id);
        const safe_goal = common.escapeJsonAlloc(
            allocator,
            parsed.goal(),
        ) catch return;
        defer allocator.free(safe_goal);

        const json_fmt =
            "{{\"file\":\"{s}\",\"file_loaded\":{s},\"id\":\"{s}\"," ++
            "\"version\":{d},\"file_sha384\":\"{s}\"," ++
            "\"signature_status\":\"{s}\",\"spec\":{{\"goal\":\"{s}\"," ++
            "\"mode\":\"{s}\",\"fleet_hosts\":{d}}}," ++
            "\"max_host_stake_pages\":{d}," ++
            "\"mmode_sealed\":{s},\"mmode_sha384\":\"{s}\"," ++
            "\"mmode_quorum_required\":{d},\"mmode_quorum_total\":{d}," ++
            "\"mmode_standby_replicas\":{d}," ++
            "\"mission_sealed\":{},\"mission_version\":{d}," ++
            "\"mission_sha384\":\"{s}\",\"stake_quorum_pct\":{d}," ++
            "\"eligible_stake_pages\":{d},\"approved_stake_pages\":{d}," ++
            "\"rejected_stake_pages\":{d}," ++
            "\"quorum_required\":{d},\"quorum_total\":{d}," ++
            "\"min_stewards\":{d},\"standby_replicas\":{d}," ++
            "\"unit_count\":{d},\"ratified_mask\":{d}," ++
            "\"failover_epoch\":{d},\"root_heartbeat_ticks\":{d}," ++
            "\"containment_mode\":\"{s}\"}}\n";
        const loaded_s = if (file_loaded) "true" else "false";
        const sealed_s = if (hv_sealed) "true" else "false";
        printFmt(json_fmt, .{
            safe_file,                    loaded_s,
            safe_id,                      parsed.version,
            &parsed.sha384_hex,           sig_status,
            safe_goal,                    mode_str,
            parsed.fleet_hosts,           parsed.max_host_stake_pages,
            sealed_s,                     &hv_hash_hex,
            hv_quorum_req,                hv_quorum_tot,
            hv_standby,                   mission.is_sealed != 0,
            mission.version,              &m_hex,
            mission.stake_quorum_pct,     mission.eligible_stake_pages,
            mission.approved_stake_pages, mission.rejected_stake_pages,
            live_qr,                      live_qt,
            parsed.min_stewards,          live_sb,
            parsed.unit_count,            hv_ratified_mask,
            hv_failover_epoch,            root_hb_ticks,
            containment_str,
        });
    } else {
        const seal_str = if (hv_sealed)
            "sealed in M-mode"
        else
            "unsealed (pending deploy)";
        const load_str = if (file_loaded) "loaded" else "defaults";
        const max_term = parsed.max_simultaneous_unit_termination_pct;
        const goal_str = if (parsed.goal_len > 0)
            parsed.goal()
        else
            "(unspecified)";
        printFmt(
            \\=== Diosix Constitutional Charter ===
            \\  Charter file       : {s} ({s})
            \\  Constitution doc   : {s}
            \\  Charter ID         : {s} (v{d})
            \\  Charter SHA-384    : {s}
            \\  ML-DSA-87 sig      : {s}
            \\  Spec               : mode={s}, fleet_hosts={d}, goal={s}
            \\  Max host stake     : {d} pages
            \\  M-mode enforcement : {s}
            \\  Mission governance : sealed={} v{d} (quorum: {d}%, min_rep: {d})
            \\  Quota stake tally  : {d}/{d} approved ({d} rejected)
            \\  Steward quorum     : {d}-of-{d} (min stewards: {d})
            \\  Standby Root VMs   : {d} (failover epoch: {d})
            \\  Containment state  : {s} (root heartbeat ticks: {d})
            \\  Workload units     : {d} (max termination: {d}%)
            \\
        , .{
            file_path,                     load_str,
            sys_cfg.constitutionDocPath(), parsed.id(),
            parsed.version,                &parsed.sha384_hex,
            sig_status,                    mode_str,
            parsed.fleet_hosts,            goal_str,
            parsed.max_host_stake_pages,   seal_str,
            mission.is_sealed != 0,        mission.version,
            mission.stake_quorum_pct,      mission.min_total_replicas,
            mission.approved_stake_pages,  mission.eligible_stake_pages,
            mission.rejected_stake_pages,  live_qr,
            live_qt,                       parsed.min_stewards,
            live_sb,                       hv_failover_epoch,
            containment_str,               root_hb_ticks,
            parsed.unit_count,             max_term,
        });
    }
}

fn proposeImpl(
    args: []const [*:0]const u8,
    arg_start: usize,
    file_path: []const u8,
    json_mode: bool,
) !void {
    const allocator = std.heap.page_allocator;
    if (arg_start >= args.len) {
        printStr(
            "Error: 'charter propose' requires an action " ++
                "(amend_charter, terminate_steward, reset_steward, " ++
                "root_failover, terminate_units, delete_volume, " ++
                "export_volume, enable_wan_egress).\n",
        );
        return error.MissingArgument;
    }
    const action_str = std.mem.span(args[arg_start]);
    const action = cmd_mod.parseProposalAction(action_str) orelse {
        printStr("Error: Unknown proposal action.\n");
        return error.InvalidArgument;
    };

    const parsed = allocator.create(charter.ParsedCharter) catch |err| {
        printStr("Error: Out of memory parsing Charter.\n");
        return err;
    };
    defer allocator.destroy(parsed);
    // DSX-098: fail closed on missing or invalid Charter files (never
    // fall back to an empty Charter that approves isolation violations).
    const content = readBinaryFile(file_path, MAX_MANIFEST_SIZE) catch |err| {
        printApiError("Read Constitutional Charter", err);
        return err;
    };
    defer unmapBinaryFile(content);
    charter.parseCharterTomlInto(content, parsed) catch |err| {
        printStr("Error: Invalid Constitutional Charter TOML.\n");
        return err;
    };

    var unit_id: []const u8 = "";
    var affected_count: u32 = 1;
    var total_count: u32 = parsed.min_stewards;
    var has_quorum = false;

    var i: usize = arg_start + 1;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.meta.stringToEnum(CharterProposeOption, span)) |opt| {
            switch (opt) {
                .@"--unit" => {
                    if (i + 1 >= args.len) {
                        printStr("Error: --unit requires a value.\n");
                        return error.MissingArgument;
                    }
                    i += 1;
                    unit_id = std.mem.span(args[i]);
                },
                .@"--count" => {
                    if (i + 1 >= args.len) {
                        printStr("Error: --count requires a value.\n");
                        return error.MissingArgument;
                    }
                    i += 1;
                    const s = std.mem.span(args[i]);
                    affected_count = std.fmt.parseInt(u32, s, 10) catch {
                        printStr("Error: Invalid --count integer.\n");
                        return error.InvalidArgument;
                    };
                },
                .@"--total" => {
                    if (i + 1 >= args.len) {
                        printStr("Error: --total requires a value.\n");
                        return error.MissingArgument;
                    }
                    i += 1;
                    const s = std.mem.span(args[i]);
                    total_count = std.fmt.parseInt(u32, s, 10) catch {
                        printStr("Error: Invalid --total integer.\n");
                        return error.InvalidArgument;
                    };
                },
                .@"--quorum" => has_quorum = true,
            }
        } else if (std.mem.eql(u8, span, "--file") or
            std.mem.eql(u8, span, "-f"))
        {
            i += 1;
        } else if (std.mem.eql(u8, span, "--json") or
            std.mem.eql(u8, span, "-j"))
        {
            continue;
        } else if (std.mem.startsWith(u8, span, "-")) {
            printFmt("Error: Unknown option '{s}'.\n", .{span});
            return error.InvalidArgument;
        }
    }

    const res = charter.verifyProposalAgainstInvariants(
        parsed,
        action,
        unit_id,
        affected_count,
        total_count,
        has_quorum,
    );
    const mark = if (res.allowed) "✓" else "✗";
    const al_str = if (res.allowed) "true" else "false";
    const rq_str = if (res.requires_quorum) "true" else "false";
    if (json_mode) {
        const safe_act = common.escapeJsonAlloc(
            allocator,
            action_str,
        ) catch |err| return err;
        defer allocator.free(safe_act);
        const safe_rsn = common.escapeJsonAlloc(
            allocator,
            res.reason,
        ) catch |err| return err;
        defer allocator.free(safe_rsn);
        printFmt(
            "{{\"action\":\"{s}\",\"allowed\":{s}," ++
                "\"requires_quorum\":{s},\"timelock_sec\":{d}," ++
                "\"reason\":\"{s}\"}}\n",
            .{ safe_act, al_str, rq_str, res.timelock_sec, safe_rsn },
        );
    } else if (res.timelock_sec > 0) {
        printFmt(
            "{s} Proposal '{s}': {s} (timelock: {d}s)\n",
            .{ mark, action_str, res.reason, res.timelock_sec },
        );
    } else {
        printFmt(
            "{s} Proposal '{s}': {s}\n",
            .{ mark, action_str, res.reason },
        );
    }
    if (!res.allowed) return error.ProposalDenied;
}

pub fn cmdCharterPropose(
    args: []const [*:0]const u8,
    arg_start: usize,
    file_path: []const u8,
    json_mode: bool,
) void {
    proposeImpl(args, arg_start, file_path, json_mode) catch {
        ops.failExit();
    };
}

pub fn cmdCharterAudit(
    client: *api.DiosixClient,
    file_path: []const u8,
    json_mode: bool,
) void {
    var file_digest: [charter.SHA384_DIGEST_LEN]u8 = @splat(0);
    var file_hex: [charter.SHA384_HEX_LEN]u8 = @splat('0');
    var file_ok = false;
    if (readBinaryFile(file_path, MAX_MANIFEST_SIZE)) |content| {
        defer unmapBinaryFile(content);
        charter.computeCharterSha384(content, &file_digest, &file_hex);
        file_ok = true;
    } else |_| {}

    var mmode_sealed = false;
    var hash_matches = false;
    if (client.getMission(null)) |hv_m| {
        if (hv_m.is_sealed != 0) {
            mmode_sealed = true;
            hash_matches = file_ok and
                std.mem.eql(u8, &hv_m.charter_hash, &file_digest);
        }
    } else |_| {}
    if (!mmode_sealed) {
        if (client.getCharter()) |hv_c| {
            mmode_sealed = hv_c.is_sealed != 0;
            hash_matches = file_ok and mmode_sealed and
                std.mem.eql(u8, &hv_c.charter_hash, &file_digest);
        } else |_| {}
    }

    if (json_mode) {
        const jfmt =
            "{{\"charter_file_present\":{s},\"mmode_sealed\":{s}," ++
            "\"sha384_verified\":{s}}}\n";
        printFmt(jfmt, .{
            if (file_ok) "true" else "false",
            if (mmode_sealed) "true" else "false",
            if (hash_matches) "true" else "false",
        });
    } else {
        const match_str = if (hash_matches)
            "verified"
        else
            "unverified (seal with 'dsx charter deploy')";
        printFmt(
            \\=== Constitutional Audit ===
            \\  Charter file present : {s}
            \\  M-mode Charter sealed: {s}
            \\  SHA-384 hash match   : {s}
            \\
        , .{
            if (file_ok) "yes" else "no",
            if (mmode_sealed) "yes" else "no",
            match_str,
        });
    }
    if (!file_ok or !mmode_sealed or !hash_matches) ops.failExit();
}

test "charter/status: option enum parses propose flags" {
    std.testing.refAllDecls(@This());
    _ = deploy_mod;
    try std.testing.expectEqual(
        CharterProposeOption.@"--quorum",
        std.meta.stringToEnum(CharterProposeOption, "--quorum").?,
    );
}
