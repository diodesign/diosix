// Bidirectional Containment Holds, Quarantine Fencing & Release CLI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../api.zig");
const common = @import("../common.zig");
const manifest = @import("../manifest.zig");
const net_http = @import("../net/http.zig");
const pkg = @import("../pkg.zig");
const sysconfig = @import("../sysconfig.zig");
const quota = @import("admin/quota.zig");
pub const store = @import("fence/store.zig");
pub const wipe = @import("fence/wipe.zig");

pub const AGENT_WIPE_TS_PREFIX = wipe.AGENT_WIPE_TS_PREFIX;
pub const LAST_WIPE_TS_PATH = wipe.LAST_WIPE_TS_PATH;
pub const consumeSelfWipeDirective = wipe.consumeSelfWipeDirective;

pub const HoldRecord = store.HoldRecord;
pub const modeName = store.modeName;
pub const parseModeStr = store.parseModeStr;
pub const queryHoldStatusAtPath = store.queryHoldStatusAtPath;
pub const queryHoldAtPath = store.queryHoldAtPath;
pub const recordHoldAtPath = store.recordHoldAtPath;
pub const recordHoldTransitionAtPath = store.recordHoldTransitionAtPath;
pub const releaseHoldAtPath = store.releaseHoldAtPath;
pub const purgeHoldAtPath = store.purgeHoldAtPath;
pub const wipeStatePaths = store.wipeStatePaths;

/// Removes stale containment holds when a child VM stops or recycles its CID.
pub fn purgeHold(allocator: std.mem.Allocator, cid: usize) void {
    if (cid < common.CID_FIRST_CHILD) return;
    purgeHoldAtPath(
        allocator,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        @intCast(cid),
    );
}
pub const resolveCallerModeWithState = store.resolveCallerModeWithState;
pub const resolveSelfModeWithState = store.resolveSelfModeWithState;

const HoldOption = enum {
    @"--mode",
    @"--json",
    @"-j",
};

const ReleaseOption = enum {
    @"--ack-seq",
    @"--wipe-agent-state",
    @"--json",
    @"-j",
};

/// Evaluates gateway admission/settle permission for `caller_cid` using both
/// M-mode effective containment state and the local quarantine hold ledger.
pub fn checkCallerPermitted(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    caller_cid: usize,
) bool {
    const q_cid = if (caller_cid >= common.CID_FIRST_CHILD)
        caller_cid
    else
        common.CID_SELF;
    const k_mode: ?api.ContainmentMode = if (client.dev_fd != null)
        if (client.queryContainment(q_cid)) |info|
            info.effectiveMode()
        else |_|
            .jail
    else
        null;
    const mode = resolveCallerModeWithState(
        allocator,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        caller_cid,
        k_mode,
    );
    if (mode == .jail) return false;
    if (mode == .restricted) {
        if (caller_cid >= common.CID_FIRST_CHILD) return false;
        const self_trusted = if (client.getInfo(common.CID_SELF)) |si|
            si.is_trusted != 0
        else |_|
            false;
        if (!self_trusted) return false;
    }
    return true;
}

pub fn parseContainmentQueryJson(
    allocator: std.mem.Allocator,
    body: []const u8,
) ?api.ContainmentMode {
    const Resp = struct { mode: []const u8 = "" };
    const parsed = std.json.parseFromSlice(Resp, allocator, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch return null;
    defer parsed.deinit();
    return parseModeStr(parsed.value.mode);
}

fn queryKernelModeViaProxy(allocator: std.mem.Allocator) ?api.ContainmentMode {
    if (builtin.is_test) return null;
    if (!common.fileExistsPath(sysconfig.LLM_PROXY_SOCK_PATH)) return null;
    var resp = net_http.peer.httpUnixClientRequestWithTimeout(
        allocator,
        sysconfig.LLM_PROXY_SOCK_PATH,
        "GET",
        "/v1/containment",
        null,
        "",
        4096,
        2,
    ) catch return .jail;
    defer resp.deinit(allocator);
    if (resp.status != 200) return .jail;
    return parseContainmentQueryJson(allocator, resp.body) orelse .jail;
}

/// Resolves this VM's effective containment mode from M-mode and hold ledger.
pub fn resolveSelfMode(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) api.ContainmentMode {
    const k_mode: ?api.ContainmentMode = if (client.dev_fd != null)
        if (client.queryContainment(common.CID_SELF)) |info|
            info.effectiveMode()
        else |_|
            .jail
    else
        queryKernelModeViaProxy(allocator);
    return resolveSelfModeWithState(
        allocator,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        k_mode,
    );
}

pub fn cmdHold(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var target_opt: ?[]const u8 = null;
    var mode: api.ContainmentMode = .jail;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.mem.startsWith(u8, s, "-")) {
            const opt = std.meta.stringToEnum(HoldOption, s) orelse {
                common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                return quota.failExit();
            };
            switch (opt) {
                .@"--mode" => {
                    const v = quota.takeArg(args, &i) orelse
                        return quota.failExit();
                    mode = parseModeStr(v) orelse {
                        common.printFmt(
                            "Error: Invalid containment mode '{s}'.\n",
                            .{v},
                        );
                        return quota.failExit();
                    };
                },
                .@"--json", .@"-j" => {},
            }
        } else if (target_opt == null) {
            target_opt = s;
        }
    }

    const ts = target_opt orelse {
        common.printStr(
            "Usage: dsx agent hold <vm|cid> [--mode restricted|jail] " ++
                "[--json]\n",
        );
        return quota.failExit();
    };
    if (mode == .normal) {
        common.printStr("Error: Use `dsx agent release` to clear holds.\n");
        return quota.failExit();
    }
    const target_cid = pkg.resolveChildTargetCid(ts) orelse {
        common.printFmt("Error: Unknown child VM '{s}'.\n", .{ts});
        return quota.failExit();
    };

    const k_res = client.setContainmentMode(target_cid, mode) catch |e| {
        common.printApiError("Set containment hold", e);
        return quota.failExit();
    };
    const rec = recordHoldAtPath(
        allocator,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        target_cid,
        mode,
    ) catch |e| {
        common.printApiError("Persist quarantine fence record", e);
        return quota.failExit();
    };

    if (json_f) {
        common.printFmt(
            "{{\"cid\":{d},\"mode\":\"{s}\",\"effective_mode\":\"{s}\"," ++
                "\"fence_seq\":{d},\"containment_epoch\":{d}}}\n",
            .{
                rec.cid,
                modeName(rec.mode),
                modeName(k_res.effectiveMode()),
                rec.fence_seq,
                k_res.containment_epoch,
            },
        );
        return;
    }
    common.printFmt(
        "✓ Containment hold on CID {d}: mode={s} effective={s} " ++
            "fence_seq={d}.\n",
        .{
            rec.cid,
            modeName(rec.mode),
            modeName(k_res.effectiveMode()),
            rec.fence_seq,
        },
    );
}

/// Resolves `<vm|cid|self>` for `dsx agent release`, accepting `self`/`1`.
pub fn resolveReleaseTargetCid(ts: []const u8) ?usize {
    if (std.mem.eql(u8, ts, "self") or std.mem.eql(u8, ts, "1")) {
        return common.CID_SELF;
    }
    return pkg.resolveChildTargetCid(ts);
}

fn stampChildWipeDirective(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target_cid: usize,
) !void {
    const ts_str = try allocator.print("{d}", .{common.nowUnixSec()});
    defer allocator.free(ts_str);
    manifest.upsertManifestHeaders(allocator, client, target_cid, &.{
        .{ .prefix = AGENT_WIPE_TS_PREFIX, .value = ts_str },
    }) catch |e| {
        if (e == error.PermissionDenied) {
            common.printStr(
                "Warning: Target manifest locked; child wipe " ++
                    "directive not stamped.\n",
            );
            return;
        }
        return e;
    };
}

pub fn cmdRelease(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var target_opt: ?[]const u8 = null;
    var ack_seq_opt: ?u64 = null;
    var wipe_state = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.mem.startsWith(u8, s, "-")) {
            const opt = std.meta.stringToEnum(ReleaseOption, s) orelse {
                common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                return quota.failExit();
            };
            switch (opt) {
                .@"--ack-seq" => {
                    const v = quota.takeArg(args, &i) orelse
                        return quota.failExit();
                    ack_seq_opt = std.fmt.parseInt(u64, v, 10) catch {
                        common.printStr("Error: Invalid --ack-seq integer.\n");
                        return quota.failExit();
                    };
                },
                .@"--wipe-agent-state" => wipe_state = true,
                .@"--json", .@"-j" => {},
            }
        } else if (target_opt == null) {
            target_opt = s;
        }
    }

    const ts = target_opt orelse {
        common.printStr(
            "Usage: dsx agent release <vm|cid|self> [--ack-seq N] " ++
                "[--wipe-agent-state] [--json]\n",
        );
        return quota.failExit();
    };
    const target_cid = resolveReleaseTargetCid(ts) orelse {
        common.printFmt("Error: Unknown target VM '{s}'.\n", .{ts});
        return quota.failExit();
    };

    const existing = queryHoldStatusAtPath(
        allocator,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        target_cid,
    ) catch |e| {
        common.printApiError("Read quarantine fence record", e);
        return quota.failExit();
    };
    if (existing) |rec| {
        if (rec.fence_seq > 0) {
            const ack = ack_seq_opt orelse {
                common.printFmt(
                    "Error: Release requires --ack-seq {d} for CID {d}.\n",
                    .{ rec.fence_seq, target_cid },
                );
                return quota.failExit();
            };
            if (ack != rec.fence_seq) {
                common.printFmt(
                    "Error: --ack-seq {d} does not match fence_seq {d}.\n",
                    .{ ack, rec.fence_seq },
                );
                return quota.failExit();
            }
        }
    }

    if (wipe_state) {
        if (target_cid == common.CID_SELF) {
            wipeStatePaths(&.{
                sysconfig.AGENT_VOTED_PATH,
                sysconfig.AGENT_DONE_TASKS_PATH,
                sysconfig.AGENT_ALERT_SEQ_PATH,
                sysconfig.AGENT_SIM_PATH,
                sysconfig.AGENT_HARNESS_PATH,
                sysconfig.AGENT_EVOLVE_TRACE_PATH,
            });
        } else {
            stampChildWipeDirective(allocator, client, target_cid) catch |e| {
                common.printApiError("Stamp child agent wipe directive", e);
                return quota.failExit();
            };
        }
    }

    const k_res = client.setContainmentMode(target_cid, .normal) catch |e| {
        common.printApiError("Release containment hold", e);
        return quota.failExit();
    };
    const prev = releaseHoldAtPath(
        allocator,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        target_cid,
        ack_seq_opt,
    ) catch |e| {
        common.printApiError("Clear quarantine fence record", e);
        return quota.failExit();
    };
    if (prev.mode == .jail and target_cid >= common.CID_FIRST_CHILD and
        client.dev_fd != null)
    {
        client.snapshotOp(target_cid, .resume_guest, null) catch {};
    }

    if (json_f) {
        common.printFmt(
            "{{\"cid\":{d},\"mode\":\"normal\",\"effective_mode\":\"{s}\"," ++
                "\"acked_seq\":{d},\"wiped_state\":{}," ++
                "\"containment_epoch\":{d}}}\n",
            .{
                target_cid,
                modeName(k_res.effectiveMode()),
                prev.fence_seq,
                wipe_state,
                k_res.containment_epoch,
            },
        );
        return;
    }
    common.printFmt(
        "✓ Released hold on CID {d} (acked fence_seq={d}, effective={s}).\n",
        .{ target_cid, prev.fence_seq, modeName(k_res.effectiveMode()) },
    );
}

test "agent/fence: CLI declaration and mode string helpers" {
    _ = store;
    _ = wipe;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqualStrings("jail", modeName(.jail));
    try t.expectEqual(
        api.ContainmentMode.restricted,
        parseModeStr("restricted").?,
    );
    try t.expect(parseModeStr("bogus") == null);
    try t.expectEqual(
        api.ContainmentMode.restricted,
        parseContainmentQueryJson(
            t.allocator,
            "{\"cid\":1,\"mode\":\"restricted\"}",
        ).?,
    );
    try t.expect(parseContainmentQueryJson(t.allocator, "{bad") == null);
    try t.expectEqual(
        @as(?usize, common.CID_SELF),
        resolveReleaseTargetCid("self"),
    );
    try t.expectEqual(
        @as(?usize, common.CID_SELF),
        resolveReleaseTargetCid("1"),
    );
    // Fail closed to .jail when dev_fd != null and queryContainment fails.
    var bad_cl = api.DiosixClient{ .dev_fd = -1, .open_err = null };
    try t.expect(!checkCallerPermitted(t.allocator, &bad_cl, 2));
    try t.expect(!checkCallerPermitted(t.allocator, &bad_cl, 0));
}
