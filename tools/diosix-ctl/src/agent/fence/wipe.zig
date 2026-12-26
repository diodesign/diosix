// Root-Safe Self-Wipe Directive Consumer (Decoupled from LLM/Loop Modules).
//
// Shared by `agent/daemon.zig`, `agent/loop.zig`, and `agent/broker/ops.zig`
// so UID 0 broker self-sync never imports LLM or autonomy modules.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const trusted_file = @import("../broker/trusted_file.zig");
const sysconfig = @import("../../sysconfig.zig");
const store = @import("store.zig");

pub const AGENT_WIPE_TS_PREFIX = "# diosix-agent-wipe-ts:";
pub const LAST_WIPE_TS_PATH = sysconfig.LAST_WIPE_TS_PATH;

pub fn extractWipeTs(text: []const u8) i64 {
    var wipe_ts: i64 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (std.mem.startsWith(u8, line, AGENT_WIPE_TS_PREFIX)) {
            const val = common.trimWhitespace(
                line[AGENT_WIPE_TS_PREFIX.len..],
            );
            wipe_ts = std.fmt.parseInt(i64, val, 10) catch 0;
        }
    }
    return wipe_ts;
}

pub fn isPathAbsent(path: []const u8) bool {
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const z = common.toPathZ(path, &zbuf) orelse return false;
    var st: linux.Statx = undefined;
    const rc = linux.statx(
        linux.AT.FDCWD,
        z.ptr,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .TYPE = true },
        &st,
    );
    return @as(isize, @bitCast(rc)) < 0 and linux.errno(rc) == .NOENT;
}

/// Consumes any newer `# diosix-agent-wipe-ts:` directive from M-mode
/// manifest, wiping agent state and root-owned `harness_overlay.json`.
/// Returns `true` when a wipe was executed.
pub fn consumeSelfWipeDirective(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) bool {
    if (client.dev_fd == null) return false;
    const mbuf = allocator.alloc(u8, common.MAX_MANIFEST_SIZE) catch
        return false;
    defer allocator.free(mbuf);
    const mlen = client.getManifest(common.CID_SELF, mbuf) catch return false;
    const wipe_ts = extractWipeTs(mbuf[0..mlen]);
    if (wipe_ts <= 0) return false;

    const prev_ts: i64 = blk: {
        const raw = trusted_file.readRootOwnedAlloc(
            allocator,
            LAST_WIPE_TS_PATH,
            64,
            !builtin.is_test,
        ) catch break :blk 0;
        defer allocator.free(raw);
        break :blk std.fmt.parseInt(i64, common.trimWhitespace(raw), 10) catch
            0;
    };
    if (wipe_ts <= prev_ts) return false;

    store.wipeStatePaths(&.{
        sysconfig.AGENT_VOTED_PATH,
        sysconfig.AGENT_DONE_TASKS_PATH,
        sysconfig.AGENT_ALERT_SEQ_PATH,
        sysconfig.AGENT_SIM_PATH,
        sysconfig.AGENT_HARNESS_PATH,
        sysconfig.AGENT_EVOLVE_TRACE_PATH,
    });
    // Only advance LAST_WIPE_TS_PATH once root-owned harness_overlay.json is
    // actually absent so a partial wipe cannot mask a pending root wipe.
    if (!isPathAbsent(sysconfig.AGENT_HARNESS_PATH)) return false;

    common.ensurePrivateParentDir(LAST_WIPE_TS_PATH);
    const out = allocator.print("{d}\n", .{wipe_ts}) catch return false;
    defer allocator.free(out);
    trusted_file.writeRootOwnedAtomic(LAST_WIPE_TS_PATH, out, 0o600) catch
        return false;
    return true;
}

test "agent/fence/wipe: extracts wipe timestamp and uses root-owned stamp" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(
        @as(i64, 1700000123),
        extractWipeTs("# diosix-agent-wipe-ts: 1700000123\n[vm]\n"),
    );
    try t.expectEqual(@as(i64, 0), extractWipeTs("[vm]\nname = \"a\"\n"));
    try t.expect(isPathAbsent(".zig-cache/diosix-nonexistent-wipe-check"));
    try t.expectEqualStrings("/run/diosix/last-wipe-ts.txt", LAST_WIPE_TS_PATH);
    try t.expect(!trusted_file.isUntrustedOrAgentPath(LAST_WIPE_TS_PATH));
}
