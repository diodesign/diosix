// CLI Handlers for Charter Dissemination & Quota-Stake Voting.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const charter = @import("../../charter.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const crypto = @import("../crypto.zig");
const ops = @import("../ops.zig");

const VoteOption = enum {
    @"--file",
    @"-f",
    @"--approve",
    @"-a",
    @"--reject",
    @"--auto",
    @"--port",
    @"-p",
    @"--json",
    @"-j",
};

pub fn verifyDisseminableCharter(
    client: *api.DiosixClient,
    parsed: *const charter.ParsedCharter,
) !void {
    // DSX-121: require valid ML-DSA-87 Principal signature and constitutional
    // invariant approval before persisting or broadcasting proposals.
    if (!parsed.hasPrincipalPubkey()) return error.UnsignedCharter;
    if (!crypto.verifyCharterSignature(parsed, null)) {
        return error.InvalidCharterSignature;
    }
    const chk = ops.evaluateProposalAgainstState(client, parsed);
    if (!chk.allowed) return error.ConstitutionalViolation;
}

pub fn cmdCharterDisseminate(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    arg_start: usize,
    default_file: []const u8,
    json_mode: bool,
) void {
    const alloc = std.heap.page_allocator;
    var file_path = default_file;
    var port: u16 = sysconfig.DEFAULT_BOARD_PORT;
    var json_f = json_mode;
    var i: usize = arg_start;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(VoteOption, s) orelse continue;
        switch (opt) {
            .@"--file", .@"-f" => if (i + 1 < args.len) {
                i += 1;
                file_path = std.mem.span(args[i]);
            },
            .@"--port", .@"-p" => if (i + 1 < args.len) {
                i += 1;
                port = std.fmt.parseInt(u16, std.mem.span(args[i]), 10) catch
                    sysconfig.DEFAULT_BOARD_PORT;
            },
            .@"--json", .@"-j" => json_f = true,
            else => {},
        }
    }
    const content = common.readBinaryFile(
        file_path,
        common.MAX_MANIFEST_SIZE,
    ) catch |e| {
        common.printApiError("Read Charter TOML", e);
        ops.failExit();
        return;
    };
    defer common.unmapBinaryFile(content);
    const parsed = alloc.create(charter.ParsedCharter) catch {
        common.printStr("Error: Out of memory parsing Charter TOML.\n");
        ops.failExit();
        return;
    };
    defer alloc.destroy(parsed);
    charter.parseCharterTomlInto(content, parsed) catch {
        common.printStr("Error: Invalid Charter TOML.\n");
        ops.failExit();
        return;
    };
    verifyDisseminableCharter(client, parsed) catch |e| {
        common.printApiError("Verify Charter proposal before disseminate", e);
        ops.failExit();
        return;
    };
    ops.savePendingCharterFile(content);
    const lo = @import("../../ssh.zig").parseIpv4("127.0.0.1") orelse 0;
    ops.postProposalToBoard(alloc, lo, port, content, parsed) catch |e| {
        common.printApiError("Post Charter proposal to local board", e);
        ops.failExit();
        return;
    };
    if (json_f) {
        common.printFmt(
            "{{\"status\":\"disseminated\",\"version\":{d}," ++
                "\"sha384\":\"{s}\"}}\n",
            .{ parsed.version, &parsed.sha384_hex },
        );
    } else {
        common.printFmt(
            "✓ Disseminated Charter v{d} (SHA-384: {s}) on local board.\n",
            .{ parsed.version, &parsed.sha384_hex },
        );
    }
}

pub fn cmdCharterVote(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    arg_start: usize,
    default_file: []const u8,
    json_mode: bool,
) void {
    const alloc = std.heap.page_allocator;
    var file_path: []const u8 = sysconfig.CHARTER_PENDING_PATH;
    var has_file = false;
    var mode: ops.VoteMode = .auto;
    var port: u16 = sysconfig.DEFAULT_BOARD_PORT;
    var json_f = json_mode;
    var i: usize = arg_start;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(VoteOption, s) orelse continue;
        switch (opt) {
            .@"--file", .@"-f" => if (i + 1 < args.len) {
                i += 1;
                file_path = std.mem.span(args[i]);
                has_file = true;
            },
            .@"--approve", .@"-a" => mode = .approve,
            .@"--reject" => mode = .reject,
            .@"--auto" => mode = .auto,
            .@"--port", .@"-p" => if (i + 1 < args.len) {
                i += 1;
                port = std.fmt.parseInt(u16, std.mem.span(args[i]), 10) catch
                    sysconfig.DEFAULT_BOARD_PORT;
            },
            .@"--json", .@"-j" => json_f = true,
        }
    }
    const read_path = if (has_file)
        file_path
    else
        sysconfig.CHARTER_PENDING_PATH;
    const raw = common.readBinaryFile(
        read_path,
        common.MAX_MANIFEST_SIZE,
    ) catch (if (!has_file)
        common.readBinaryFile(default_file, common.MAX_MANIFEST_SIZE)
    else
        error.FileNotFound) catch |e| {
        common.printApiError("Read Charter proposal", e);
        ops.failExit();
        return;
    };
    defer common.unmapBinaryFile(raw);

    const parsed = alloc.create(charter.ParsedCharter) catch {
        common.printStr("Error: Out of memory parsing Charter TOML.\n");
        ops.failExit();
        return;
    };
    defer alloc.destroy(parsed);
    charter.parseCharterTomlInto(raw, parsed) catch {
        common.printStr("Error: Invalid Charter proposal TOML.\n");
        ops.failExit();
        return;
    };
    if (client.getMission(null)) |mi| {
        if (mi.is_sealed != 0 and
            std.mem.eql(u8, &parsed.sha384_bytes, &mi.charter_hash) and
            (mi.has_pubkey == 0 or
                crypto.verifyCharterSignature(parsed, &mi.principal_pubkey)))
        {
            ops.saveActiveCharterFile(raw);
            if (json_f) {
                common.printFmt(
                    "{{\"decision\":\"already_sealed\",\"version\":{d}}}\n",
                    .{parsed.version},
                );
            } else {
                common.printFmt(
                    "✓ Adopted sealed Charter v{d}.\n",
                    .{parsed.version},
                );
            }
            return;
        }
    } else |_| {}

    const out = ops.castMissionVote(alloc, client, raw, mode, port) catch |e| {
        common.printApiError("Cast M-mode quota-stake vote", e);
        ops.failExit();
        return;
    };
    const dec_s = if (out.decision == .approve) "approve" else "reject";
    if (json_f) {
        const r_esc = common.escapeJsonAlloc(alloc, out.check.reason) catch
            return ops.failExit();
        defer alloc.free(r_esc);
        common.printFmt(
            "{{\"decision\":\"{s}\",\"allowed\":{},\"version\":{d}," ++
                "\"caller_stake_pages\":{d},\"approved_stake_pages\":{d}," ++
                "\"eligible_stake_pages\":{d},\"reason\":\"{s}\"}}\n",
            .{
                dec_s,
                out.check.allowed,
                out.version,
                out.vote_args.caller_stake_pages,
                out.vote_args.approved_stake_pages,
                out.vote_args.eligible_stake_pages,
                r_esc,
            },
        );
    } else {
        common.printFmt(
            "✓ Voted {s} for Charter v{d} (stake: {d} pages, " ++
                "tally: {d}/{d} approved; {s}).\n",
            .{
                dec_s,
                out.version,
                out.vote_args.caller_stake_pages,
                out.vote_args.approved_stake_pages,
                out.vote_args.eligible_stake_pages,
                out.check.reason,
            },
        );
    }
}

test "charter/ops/cmd: VoteOption enum & DSX-121 disseminate signature gate" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(
        VoteOption.@"--approve",
        std.meta.stringToEnum(VoteOption, "--approve").?,
    );
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const unsigned = try charter.parseCharterToml(
        "[charter]\nid = \"t\"\nversion = 1\n" ++
            "quorum = { required = 2, total = 3 }\n",
    );
    try t.expectError(
        error.UnsignedCharter,
        verifyDisseminableCharter(&cl, &unsigned),
    );
}
