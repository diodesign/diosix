// Epistemic Andon Cord: Containment Escalation & Forensic Snapshots.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../api.zig");
const board_store = @import("../board/store.zig");
const common = @import("../common.zig");
const fence = @import("../agent/fence.zig");
const firewall = @import("../net/firewall.zig");
const net_http = @import("../net/http.zig");
const registry = @import("../registry.zig");
const sysconfig = @import("../sysconfig.zig");
const ids = @import("ids.zig");
const siem = @import("siem.zig");
pub const forensics = @import("andon/forensics.zig");
pub const ledger = @import("andon/ledger.zig");

pub const SHA384_HEX_LEN = ledger.SHA384_HEX_LEN;
pub const GENESIS_HASH = ledger.GENESIS_HASH;
pub const SourceTier = ledger.SourceTier;
pub const TripwireKind = ledger.TripwireKind;
pub const StoredEvent = ledger.StoredEvent;
pub const LedgerLoadResult = ledger.LedgerLoadResult;
pub const loadAndVerifyEventsAtPath = ledger.loadAndVerifyEventsAtPath;

const MAX_MMODE_DRAIN: usize = 32;
const BOARD_OPS_TOPIC = "ops";

pub const TripwirePaths = struct {
    events_path: []const u8 = sysconfig.TRIPWIRE_EVENTS_PATH,
    lock_path: []const u8 = sysconfig.TRIPWIRE_LOCK_PATH,
    holds_path: []const u8 = sysconfig.CONTAINMENT_HOLDS_PATH,
    holds_lock_path: []const u8 = sysconfig.CONTAINMENT_LOCK_PATH,
    registry_path: []const u8 = sysconfig.GUEST_REGISTRY_PATH,
    board_policy_path: []const u8 = sysconfig.BOARD_POLICY_PATH,
    board_store_path: []const u8 = sysconfig.BOARD_STORE_PATH,
    snapshots_dir: ?[]const u8 = null,
};

const ResolvedGuest = struct {
    name_buf: [64]u8 = @splat(0),
    name_len: usize = 0,
    is_protected: bool = false,

    fn vmName(self: *const ResolvedGuest) []const u8 {
        return self.name_buf[0..self.name_len];
    }
};

fn resolveChildInRegistry(
    client: *api.DiosixClient,
    registry_path: []const u8,
    child_cid: usize,
) ResolvedGuest {
    var out = ResolvedGuest{};
    if (common.readBinaryFile(registry_path, common.MAX_MANIFEST_SIZE)) |reg| {
        defer common.unmapBinaryFile(reg);
        var it = registry.GuestRegistryIter.init(reg);
        while (it.next()) |e| {
            if (e.cid != child_cid) continue;
            common.setFixedBuf(&out.name_buf, &out.name_len, e.name);
            if (e.confidential or std.mem.eql(u8, e.trust, "trusted")) {
                out.is_protected = true;
            } else if (e.steward or e.standby_root) {
                out.is_protected = true;
                if (client.dev_fd != null) {
                    if (client.getMission(null)) |mi| {
                        if (mi.is_sealed == 0) out.is_protected = false;
                    } else |_| {}
                }
            }
            break;
        }
    } else |_| {}

    if (!out.is_protected and client.dev_fd != null and
        child_cid >= common.CID_FIRST_CHILD)
    {
        if (client.getInfo(child_cid)) |ci| {
            if (ci.is_trusted != 0) out.is_protected = true;
        } else |_| {}
    }

    if (out.name_len == 0) {
        if (child_cid >= common.CID_FIRST_CHILD) {
            const fb = std.fmt.bufPrint(
                &out.name_buf,
                "cid-{d}",
                .{child_cid},
            ) catch "child";
            out.name_len = fb.len;
        } else {
            common.setFixedBuf(&out.name_buf, &out.name_len, "parent");
        }
    }
    return out;
}

/// Fires the Epistemic Andon Cord: jails the offender BEFORE taking any
/// forensic snapshot, appends a SHA-384 event, and posts a board receipt.
pub fn triggerAndonCordAtPaths(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    paths: TripwirePaths,
    tier: SourceTier,
    kind: TripwireKind,
    child_cid: usize,
    detail: []const u8,
    jail_child: bool,
) void {
    const info = resolveChildInRegistry(client, paths.registry_path, child_cid);
    const vm_name = info.vmName();
    var contained = false;
    var snap_owned: ?[]u8 = null;
    defer if (snap_owned) |s| allocator.free(s);

    if (jail_child and child_cid >= common.CID_FIRST_CHILD and
        !info.is_protected)
    {
        if (client.dev_fd != null) {
            if (client.setContainmentMode(child_cid, .jail)) |_| {
                contained = true;
            } else |e| {
                common.printApiError("Warning: Escalate M-mode jail", e);
            }
        }
        const hold_tr = fence.recordHoldTransitionAtPath(
            allocator,
            paths.holds_path,
            paths.holds_lock_path,
            @intCast(child_cid),
            .jail,
        ) catch |e| blk: {
            common.printApiError("Warning: Record containment hold", e);
            break :blk null;
        };
        // DSX-041 / DSX-051: immediately drop & flush conntrack on jail.
        if (!builtin.is_test) {
            firewall.applyHostFirewall(child_cid, "", .none, 0) catch |e| {
                common.printApiError("Warning: Revoke jailed child net", e);
            };
        }
        if (hold_tr == null or hold_tr.?.prev_mode != .jail) {
            const sys_cfg = common.loadRuntimeSystemConfig();
            const sdir = paths.snapshots_dir orelse sys_cfg.snapshotsDir();
            snap_owned = forensics.captureForensicSnapshotAlloc(
                allocator,
                client,
                sdir,
                vm_name,
                child_cid,
            ) catch null;
        }
    }

    const ts = common.nowUnixSec();
    const snap_s = snap_owned orelse "";
    const seq = ledger.appendEventAtPath(
        allocator,
        paths.events_path,
        paths.lock_path,
        ts,
        tier,
        kind,
        child_cid,
        vm_name,
        contained,
        snap_s,
        detail,
    ) catch |e| {
        if (e != error.RateLimited) {
            common.printApiError("Warning: Append tripwire ledger", e);
        }
        return;
    };

    var bz_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(paths.board_store_path, &bz_buf)) |bz| {
        const is_default = std.mem.eql(
            u8,
            paths.board_store_path,
            sysconfig.BOARD_STORE_PATH,
        );
        const board_live = is_default and !builtin.is_test and
            net_http.isPidFileRunning(sysconfig.BOARD_PID_PATH) != null;
        if (common.fileExistsPath(bz.ptr) or board_live) {
            const v_esc = common.escapeJsonAlloc(allocator, vm_name) catch
                return;
            defer allocator.free(v_esc);
            const msg = allocator.print(
                "{{\"kind\":\"tripwire_fired\",\"seq\":{d}," ++
                    "\"source_tier\":\"{s}\",\"trap\":\"{s}\"," ++
                    "\"child_cid\":{d},\"vm_name\":\"{s}\",\"contained\":{}}}",
                .{
                    seq,
                    @tagName(tier),
                    @tagName(kind),
                    child_cid,
                    v_esc,
                    contained,
                },
            ) catch return;
            defer allocator.free(msg);
            _ = board_store.appendPostWithInputs(
                allocator,
                paths.board_policy_path,
                paths.board_store_path,
                0,
                0,
                BOARD_OPS_TOPIC,
                msg,
                &.{},
            ) catch |e| {
                common.printApiError("Warning: Post ops board receipt", e);
            };
        }
    }
    if (!builtin.is_test and
        std.mem.eql(u8, paths.events_path, sysconfig.TRIPWIRE_EVENTS_PATH))
    {
        siem.autoFlushBestEffort(allocator);
    }
}

pub fn triggerAndonCord(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    tier: SourceTier,
    kind: TripwireKind,
    child_cid: usize,
    detail: []const u8,
    jail_child: bool,
) void {
    triggerAndonCordAtPaths(
        allocator,
        client,
        .{},
        tier,
        kind,
        child_cid,
        detail,
        jail_child,
    );
}

pub fn trapKindFromCode(code: u32) TripwireKind {
    const raw: u8 = @truncate(code & 0xff);
    const k = std.enums.fromInt(api.SecurityTrapKind, raw) orelse .none;
    return switch (k) {
        .none, .sbi_privilege_violation => .sbi_privilege_violation,
        .stage2_guard_fault => .stage2_guard_fault,
        .l2_frame_spoof => .l2_frame_spoof,
        .upward_port_probe => .upward_port_probe,
        .east_west_lateral_scan => .east_west_lateral_scan,
    };
}

/// Returns the `waitEvent` flags for draining M-mode security trap events.
/// Passes `WAIT_EVENT_SECURITY_TRAP_FLAG` in `flags` (never `target_cid`) so
/// `/dev/diosix` `handle_wait_event` (`DSX-084`) accepts `target_cid = 0`.
pub fn securityTrapWaitFlags() u64 {
    return api.WAIT_EVENT_FLAG_NOHANG | api.WAIT_EVENT_SECURITY_TRAP_FLAG;
}

/// Drains queued M-mode `child_security_trap` events and fires the Andon cord.
pub fn pollAndActOnMmodeTraps(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) usize {
    if (builtin.is_test or client.dev_fd == null) return 0;
    const wait_flags = securityTrapWaitFlags();
    const trap_ev_type: u32 = @backingInt(api.EventType.child_security_trap);
    var handled: usize = 0;
    while (handled < MAX_MMODE_DRAIN) : (handled += 1) {
        const ev = client.waitEvent(0, wait_flags) catch break;
        if (ev.event_type != trap_ev_type) continue;
        const kind = trapKindFromCode(ev.exit_code);
        const sub: u32 = ev.exit_code >> 8;
        var det_buf: [96]u8 = undefined;
        const det = std.fmt.bufPrint(
            &det_buf,
            "sub={d} val=0x{x}",
            .{ sub, ev._reserved },
        ) catch "mmode_trap";
        const contain = switch (kind) {
            .stage2_guard_fault => false,
            .east_west_lateral_scan => ids.shouldAutoJailLateralScan(),
            else => true,
        };
        triggerAndonCord(
            allocator,
            client,
            .mmode,
            kind,
            @intCast(ev.cid),
            det,
            contain,
        );
    }
    return handled;
}

test "tripwire/andon: SHA-384 event chain append, verify & tamper check" {
    _ = forensics;
    _ = ledger;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const ev_p = "/tmp/dsx-test-tw-events.jsonl";
    const ev_k = "/tmp/dsx-test-tw-events.jsonl.key";
    const ev_lk = "/tmp/dsx-test-tw-events.jsonl.lock";
    const ev_rot = "/tmp/dsx-test-tw-events.jsonl.1";
    const ev_rl = ev_p ++ ".rl";
    const lk_p = "/tmp/dsx-test-tw.lock";
    const h_p = "/tmp/dsx-test-tw-holds.txt";
    const hl_p = "/tmp/dsx-test-tw-holds.lock";
    const b_p = "/tmp/dsx-test-tw-board.jsonl";
    const bp_p = "/tmp/dsx-test-tw-board-pol.toml";
    const r_p = "/tmp/dsx-test-tw-reg.toml";
    const cleanup = [_][]const u8{
        ev_p, ev_k, ev_lk, ev_rot, ev_rl, lk_p, h_p, hl_p, b_p, bp_p, r_p,
    };
    fence.wipeStatePaths(&cleanup);
    defer fence.wipeStatePaths(&cleanup);

    try common.writePrivateFile(r_p, "[[guest]]\ncid = 2\nname = \"w-1\"\n");
    try common.writePrivateFile(b_p, "");
    var client = api.DiosixClient.initWithPath("/nonexistent/diosix");
    defer client.deinit();
    const paths = TripwirePaths{
        .events_path = ev_p,
        .lock_path = lk_p,
        .holds_path = h_p,
        .holds_lock_path = hl_p,
        .registry_path = r_p,
        .board_policy_path = bp_p,
        .board_store_path = b_p,
    };

    triggerAndonCordAtPaths(
        t.allocator,
        &client,
        paths,
        .parent_bridge,
        .canary_token_used,
        2,
        "header_bearer",
        true,
    );
    var res = try loadAndVerifyEventsAtPath(t.allocator, ev_p);
    defer res.deinit(t.allocator);
    try t.expect(res.chain_valid);
    try t.expectEqual(@as(usize, 1), res.events.items.len);
    try t.expectEqualStrings("w-1", res.events.items[0].vm_name);
    // GAP-084: contained is true only when M-mode setContainmentMode succeeds.
    try t.expect(!res.events.items[0].contained);

    const hold = fence.queryHoldAtPath(t.allocator, h_p, hl_p, 2).?;
    try t.expectEqual(api.ContainmentMode.jail, hold.mode);

    const raw = try common.readBinaryFile(ev_p, 8192);
    defer common.unmapBinaryFile(raw);
    var mut = try t.allocator.dupe(u8, raw);
    defer t.allocator.free(mut);
    const idx = std.mem.indexOf(u8, mut, "w-1").?;
    mut[idx] = 'x';
    try common.writePrivateFile(ev_p, mut);
    var bad = try loadAndVerifyEventsAtPath(t.allocator, ev_p);
    defer bad.deinit(t.allocator);
    try t.expect(!bad.chain_valid);

    // Wave A hook: security trap bit must live in `flags`, not `target_cid`.
    const wf = securityTrapWaitFlags();
    try t.expect((wf & api.WAIT_EVENT_FLAG_NOHANG) != 0);
    try t.expect((wf & api.WAIT_EVENT_SECURITY_TRAP_FLAG) != 0);
}
