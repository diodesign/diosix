// M-mode authenticated parent<->child typed control RPC channel.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");
const sbi_core = @import("../sbi.zig");
const ipc = @import("ipc.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

const VCore = vcore.VirtualCore;
const Ctx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *Ctx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

fn isChildCtrlPermitted(child: *const Guest) bool {
    if (child.loadState() != .valid) return false;
    if (guest.containment_mod.effectiveContainmentMode(child) == .jail) {
        return false;
    }
    if (ipc.isChildConfidentialLocked(child) or child.loadConfidential()) {
        return false;
    }
    if (child.loadTrusted() or child.loadSteward() or child.loadStandbyRoot()) {
        return false;
    }
    if (child.isNetIsolated()) return false;
    return true;
}

/// Handles `DIOSIX.CTRL_SEND` (FID 39): delivers a bounded control message
/// strictly along a direct parent<->child edge with M-mode-stamped `src_cid`.
pub fn handleCtrlSend(
    vc: *VCore,
    ctx: *Ctx,
    g: *Guest,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.CTRL_SEND,
            a2,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (a1 == 0 or a1 > guest.MAX_PACKET_LEN) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    _ = std.math.add(usize, a0, a1) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    var msg_buf: [guest.MAX_PACKET_LEN]u8 = undefined;
    const msg = msg_buf[0..a1];
    defer std.crypto.secureZero(u8, msg);

    g.space.copyFromGuest(msg, a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };

    if (a2 == guest.CID_PARENT) {
        const parent = g.acquireParent() orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        defer parent.releaseRef();
        if (g.isNetIsolated() or
            guest.containment_mod.effectiveContainmentMode(parent) == .jail)
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!parent.ctrl_rx.push(g.local_cid, msg)) {
            reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
            return;
        }
        parent.wakeBlockedVcores();
        reply(vc, ctx, sbi_core.SBI_SUCCESS, a1);
    } else if (a2 >= guest.CID_FIRST_CHILD) {
        const child = g.acquireGuestByCid(a2) orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        defer child.releaseRef();
        if (child.loadParent() != g or !isChildCtrlPermitted(child)) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!child.ctrl_rx.push(guest.CID_PARENT, msg)) {
            reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
            return;
        }
        child.wakeBlockedVcores();
        reply(vc, ctx, sbi_core.SBI_SUCCESS, a1);
    } else {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.CTRL_SEND,
            a2,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
}

/// Handles `DIOSIX.CTRL_RECV` (FID 40): dequeues one message matching
/// `filter_cid` (`a2`, `0` = any) into guest buffer `(a0, a1)`.
pub fn handleCtrlRecv(
    vc: *VCore,
    ctx: *Ctx,
    g: *Guest,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    // Deny silently when jailed so background ctrl daemons cannot spam traps.
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (a1 == 0) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const max_len: usize = @min(a1, guest.MAX_PACKET_LEN);
    if (g.ctrl_rx.popFilteredToGuest(a2, &g.space, a0, max_len)) |copy_len| {
        reply(vc, ctx, sbi_core.SBI_SUCCESS, copy_len);
    } else |_| {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    }
}

test "SBI ctrl: round-trip, unspoofable src_cid, and fail-closed denials" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    guest.containment_mod.resetContainmentStateForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const root = try guest.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const p_root = try physmem.allocPage();
    try root.space.map(0x8000_0000, p_root, physmem.PageSize, rw);
    physmem.decrementPageRef(p_root);

    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();
    const p_ch = try physmem.allocPage();
    try child.space.map(0x8000_0000, p_ch, physmem.PageSize, rw);
    physmem.decrementPageRef(p_ch);

    const sib = try root.createChild(false, .riscv64, 1);
    defer sib.deinit();

    var vc_r = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var vc_c = vcore.VirtualCore.init(0, child, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0_i = @backingInt(arch.Register.a0);
    const a1_i = @backingInt(arch.Register.a1);

    // 1. Root -> child round-trip.
    const req = "{\"op\":\"health\"}\n";
    try root.space.copyToGuest(0x8000_0000, req);
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    try t.expectEqual(req.len, ctx[a1_i]);

    handleCtrlRecv(&vc_c, &ctx, child, 0x8000_0100, 256, guest.CID_PARENT);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    try t.expectEqual(req.len, ctx[a1_i]);
    var rx_buf: [64]u8 = undefined;
    try child.space.copyFromGuest(rx_buf[0..req.len], 0x8000_0100);
    try t.expectEqualStrings(req, rx_buf[0..req.len]);

    // 2. Child -> parent reply stamps unspoofable child.local_cid.
    const resp = "{\"ok\":true}\n";
    try child.space.copyToGuest(0x8000_0000, resp);
    handleCtrlSend(&vc_c, &ctx, child, 0x8000_0000, resp.len, guest.CID_PARENT);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    handleCtrlRecv(&vc_r, &ctx, root, 0x8000_0100, 256, sib.local_cid);
    try t.expectEqual(@as(usize, 0), ctx[a1_i]);
    handleCtrlRecv(&vc_r, &ctx, root, 0x8000_0100, 256, child.local_cid);
    try t.expectEqual(resp.len, ctx[a1_i]);

    // 3. Sibling and self sends denied.
    handleCtrlSend(&vc_c, &ctx, child, 0x8000_0000, resp.len, sib.local_cid);
    try t.expectEqual(@as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)), ctx[a0_i]);
    handleCtrlSend(&vc_c, &ctx, child, 0x8000_0000, resp.len, guest.CID_SELF);
    try t.expectEqual(@as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)), ctx[a0_i]);

    // 4. Protected targets (confidential/steward/standby/trusted/isolated).
    child.is_confidential = true;
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(@as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)), ctx[a0_i]);
    child.is_confidential = false;
    child.is_steward = true;
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(@as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)), ctx[a0_i]);
    child.is_steward = false;
    child.is_standby_root = true;
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(@as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)), ctx[a0_i]);
    child.is_standby_root = false;
    child.storeTrusted(true);
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(@as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)), ctx[a0_i]);
    child.storeTrusted(false);
    child.setNetIsolated(true);
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(@as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)), ctx[a0_i]);
    child.setNetIsolated(false);

    // 5. Jailed child CTRL_RECV returns SBI_ERR_DENIED with ZERO traps.
    guest.tripwire_mod.resetTripwireState(child);
    guest.containment_mod.setGuestContainmentMode(child, .jail);
    handleCtrlRecv(&vc_c, &ctx, child, 0x8000_0100, 256, guest.CID_PARENT);
    try t.expectEqual(@as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)), ctx[a0_i]);
    try t.expectEqual(
        @as(u16, 0),
        guest.tripwire_mod.loadSecurityTrapCount(child),
    );
}
