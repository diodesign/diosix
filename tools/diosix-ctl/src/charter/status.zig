// Diosix Constitutional Charter Status, Deploy, Propose & Audit Handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const charter = @import("../charter.zig");
const cmd_mod = @import("cmd.zig");
const common = @import("../common.zig");
const ops = @import("ops.zig");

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
    var hv_hash_hex: [charter.SHA384_HEX_LEN]u8 = @splat('0');
    var hv_ratified_mask: u64 = 0;
    var hv_failover_epoch: u64 = 0;
    if (client.getCharter()) |hv_c| {
        hv_sealed = hv_c.is_sealed != 0;
        _ = common.bytesToHex(&hv_c.charter_hash, &hv_hash_hex);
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

    if (json_mode) {
        const safe_file = common.escapeJsonAlloc(allocator, file_path) catch
            return;
        defer allocator.free(safe_file);
        const safe_id = common.escapeJsonAlloc(allocator, parsed.id()) catch
            return;
        defer allocator.free(safe_id);

        const json_fmt =
            "{{\"file\":\"{s}\",\"file_loaded\":{s},\"id\":\"{s}\"," ++
            "\"version\":{d},\"file_sha384\":\"{s}\"," ++
            "\"mmode_sealed\":{s},\"mmode_sha384\":\"{s}\"," ++
            "\"mission_sealed\":{},\"mission_version\":{d}," ++
            "\"mission_sha384\":\"{s}\",\"stake_quorum_pct\":{d}," ++
            "\"eligible_stake_pages\":{d},\"approved_stake_pages\":{d}," ++
            "\"rejected_stake_pages\":{d}," ++
            "\"quorum_required\":{d},\"quorum_total\":{d}," ++
            "\"min_stewards\":{d},\"standby_replicas\":{d}," ++
            "\"unit_count\":{d},\"ratified_mask\":{d}," ++
            "\"failover_epoch\":{d},\"root_heartbeat_ticks\":{d}," ++
            "\"containment_mode\":\"{s}\"}}\n";
        printFmt(json_fmt, .{
            safe_file,                    if (file_loaded) "true" else "false",
            safe_id,                      parsed.version,
            &parsed.sha384_hex,           if (hv_sealed) "true" else "false",
            &hv_hash_hex,                 mission.is_sealed != 0,
            mission.version,              &m_hex,
            mission.stake_quorum_pct,     mission.eligible_stake_pages,
            mission.approved_stake_pages, mission.rejected_stake_pages,
            parsed.quorum_required,       parsed.quorum_total,
            parsed.min_stewards,          parsed.standby_replicas,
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
        printFmt(
            \\=== Diosix Constitutional Charter ===
            \\  Charter file       : {s} ({s})
            \\  Constitution doc   : {s}
            \\  Charter ID         : {s} (v{d})
            \\  Charter SHA-384    : {s}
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
            seal_str,                      mission.is_sealed != 0,
            mission.version,               mission.stake_quorum_pct,
            mission.min_total_replicas,    mission.approved_stake_pages,
            mission.eligible_stake_pages,  mission.rejected_stake_pages,
            parsed.quorum_required,        parsed.quorum_total,
            parsed.min_stewards,           parsed.standby_replicas,
            hv_failover_epoch,             containment_str,
            root_hb_ticks,                 parsed.unit_count,
            max_term,
        });
    }
}

pub fn cmdCharterDeploy(
    client: *api.DiosixClient,
    file_path: []const u8,
    bundle_dir: ?[]const u8,
    json_mode: bool,
) void {
    if (bundle_dir) |bdir| {
        charter.bundle.deployBundleDir(
            std.heap.page_allocator,
            client,
            bdir,
            json_mode,
        );
        return;
    }
    const content = readBinaryFile(file_path, MAX_MANIFEST_SIZE) catch |err| {
        printApiError("Read Constitutional Charter", err);
        ops.failExit();
        return;
    };
    defer unmapBinaryFile(content);
    const allocator = std.heap.page_allocator;
    const parsed = allocator.create(charter.ParsedCharter) catch {
        printStr("Error: Out of memory parsing Constitutional Charter.\n");
        ops.failExit();
        return;
    };
    defer allocator.destroy(parsed);
    charter.parseCharterTomlInto(content, parsed) catch {
        printStr("Error: Invalid Constitutional Charter TOML config.\n");
        ops.failExit();
        return;
    };
    if (parsed.hasPrincipalPubkey()) {
        const sealed_m = allocator.create(api.MissionArgs) catch {
            printStr("Error: Out of memory sealing Mission Charter.\n");
            ops.failExit();
            return;
        };
        defer allocator.destroy(sealed_m);
        ops.sealSignedMissionWithQuorum(
            client,
            parsed,
            sealed_m,
        ) catch |err| {
            printApiError("Seal signed Mission Charter in M-mode", err);
            ops.failExit();
            return;
        };
        ops.saveActiveCharterFile(content);
        if (json_mode) {
            const safe_id = common.escapeJsonAlloc(
                allocator,
                parsed.id(),
            ) catch return ops.failExit();
            defer allocator.free(safe_id);
            printFmt(
                "{{\"status\":\"sealed\",\"mode\":\"mission\"," ++
                    "\"id\":\"{s}\",\"version\":{d},\"sha384\":\"{s}\"," ++
                    "\"stake_quorum_pct\":{d}}}\n",
                .{
                    safe_id,
                    sealed_m.version,
                    &parsed.sha384_hex,
                    sealed_m.stake_quorum_pct,
                },
            );
        } else {
            printFmt(
                "✓ Signed Mission '{s}' v{d} sealed in M-mode " ++
                    "(SHA-384: {s}, stake quorum: {d}%).\n",
                .{
                    parsed.id(),
                    sealed_m.version,
                    &parsed.sha384_hex,
                    sealed_m.stake_quorum_pct,
                },
            );
        }
        return;
    }

    if (common.trimWhitespace(parsed.principalPubkeyRaw()).len > 0) {
        printStr("Error: Invalid Principal public key in Charter TOML.\n");
        ops.failExit();
        return;
    }
    if (client.getMission(null)) |hm| {
        if (hm.is_sealed != 0) {
            printStr("Error: Refuse unsigned deploy over sealed Mission.\n");
            ops.failExit();
            return;
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            printApiError("Query M-mode Mission state", err);
            ops.failExit();
            return;
        }
    }
    if (client.getCharter()) |hc| {
        if (hc.is_sealed != 0) {
            printStr(
                "Error: Constitutional Charter already sealed in M-mode.\n",
            );
            ops.failExit();
            return;
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            printApiError("Query M-mode Charter state", err);
            ops.failExit();
            return;
        }
    }

    const c_args = parsed.toSbiArgs(true);
    client.sealCharter(&c_args) catch |err| {
        printApiError("Seal Constitutional Charter in M-mode", err);
        ops.failExit();
        return;
    };
    ops.saveActiveCharterFile(content);
    if (json_mode) {
        const safe_id = common.escapeJsonAlloc(allocator, parsed.id()) catch
            return ops.failExit();
        defer allocator.free(safe_id);
        printFmt(
            "{{\"status\":\"sealed\",\"id\":\"{s}\",\"sha384\":\"{s}\"," ++
                "\"quorum_required\":{d},\"quorum_total\":{d}}}\n",
            .{
                safe_id,                &parsed.sha384_hex,
                parsed.quorum_required, parsed.quorum_total,
            },
        );
    } else {
        printFmt(
            "✓ Constitutional Charter '{s}' sealed in M-mode " ++
                "(SHA-384: {s}, quorum: {d}-of-{d}).\n",
            .{
                parsed.id(),            &parsed.sha384_hex,
                parsed.quorum_required, parsed.quorum_total,
            },
        );
    }
}

pub fn cmdCharterPropose(
    args: []const [*:0]const u8,
    arg_start: usize,
    file_path: []const u8,
    json_mode: bool,
) void {
    const allocator = std.heap.page_allocator;
    if (arg_start >= args.len) {
        printStr(
            "Error: 'charter propose' requires an action " ++
                "(amend_charter, terminate_steward, reset_steward, " ++
                "root_failover, terminate_units, delete_volume, " ++
                "export_volume, enable_wan_egress).\n",
        );
        ops.failExit();
        return;
    }
    const action_str = std.mem.span(args[arg_start]);
    const action = cmd_mod.parseProposalAction(action_str) orelse {
        printStr("Error: Unknown proposal action.\n");
        ops.failExit();
        return;
    };

    const parsed = allocator.create(charter.ParsedCharter) catch {
        printStr("Error: Out of memory parsing Charter.\n");
        ops.failExit();
        return;
    };
    defer allocator.destroy(parsed);
    // DSX-098: fail closed on missing or invalid Charter files (never
    // fall back to an empty Charter that approves isolation violations).
    const content = readBinaryFile(file_path, MAX_MANIFEST_SIZE) catch |err| {
        printApiError("Read Constitutional Charter", err);
        ops.failExit();
        return;
    };
    defer unmapBinaryFile(content);
    charter.parseCharterTomlInto(content, parsed) catch {
        printStr("Error: Invalid Constitutional Charter TOML.\n");
        ops.failExit();
        return;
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
                .@"--unit" => if (i + 1 < args.len) {
                    i += 1;
                    unit_id = std.mem.span(args[i]);
                },
                .@"--count" => if (i + 1 < args.len) {
                    i += 1;
                    const s = std.mem.span(args[i]);
                    affected_count =
                        std.fmt.parseInt(u32, s, 10) catch affected_count;
                },
                .@"--total" => if (i + 1 < args.len) {
                    i += 1;
                    const s = std.mem.span(args[i]);
                    total_count =
                        std.fmt.parseInt(u32, s, 10) catch total_count;
                },
                .@"--quorum" => has_quorum = true,
            }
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
        const safe_act = common.escapeJsonAlloc(allocator, action_str) catch
            return ops.failExit();
        defer allocator.free(safe_act);
        const safe_rsn = common.escapeJsonAlloc(allocator, res.reason) catch
            return ops.failExit();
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
    try std.testing.expectEqual(
        CharterProposeOption.@"--quorum",
        std.meta.stringToEnum(CharterProposeOption, "--quorum").?,
    );
}
