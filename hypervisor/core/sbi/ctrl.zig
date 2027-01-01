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

/// Pure fail-closed eligibility predicate for downward `CTRL_SEND` targets.
pub fn isChildCtrlPermittedFrom(
    state_valid: bool,
    eff_mode: interface.ContainmentMode,
    conf_locked: bool,
    is_conf: bool,
    is_trusted: bool,
    is_steward: bool,
    is_standby: bool,
    is_net_isolated: bool,
) bool {
    if (!state_valid) return false;
    if (eff_mode == .jail) return false;
    if (conf_locked or is_conf) return false;
    if (is_trusted or is_steward or is_standby) return false;
    if (is_net_isolated) return false;
    return true;
}

fn isChildCtrlPermitted(child: *const Guest) bool {
    return isChildCtrlPermittedFrom(
        child.loadState() == .valid,
        guest.containment_mod.effectiveContainmentMode(child),
        ipc.isChildConfidentialLocked(child),
        child.loadConfidential(),
        child.loadTrusted(),
        child.loadSteward(),
        child.loadStandbyRoot(),
        child.isNetIsolated(),
    );
}

/// Handles `DIOSIX.CTRL_SEND` (FID 39) parameterized over runtime operations.
pub fn handleCtrlSendWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.CTRL_SEND, 0, a2)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (a1 == 0 or a1 > guest.MAX_PACKET_LEN) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (a0 == 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }
    _ = std.math.add(usize, a0, a1) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    var msg_buf: [guest.MAX_PACKET_LEN]u8 = undefined;
    const msg = msg_buf[0..a1];
    defer Ops.zeroBytes(msg);

    Ops.copyFromGuest(g, msg, a0) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };

    if (a2 == guest.CID_PARENT) {
        const parent = Ops.acquireParent(g) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        defer Ops.releaseRef(parent);
        if (!Ops.isGuestValid(parent) or
            Ops.isNetIsolated(g) or
            Ops.effectiveContainmentMode(parent) == .jail)
        {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!Ops.pushCtrl(parent, Ops.localCid(g), msg)) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
            return;
        }
        Ops.wakeBlockedVcores(parent);
        Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, a1);
    } else if (a2 >= guest.CID_FIRST_CHILD) {
        const child = Ops.acquireGuestByCid(g, a2) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        defer Ops.releaseRef(child);
        if (!Ops.isDirectChild(g, child) or !Ops.isChildCtrlPermitted(child)) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!Ops.pushCtrl(child, guest.CID_PARENT, msg)) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
            return;
        }
        Ops.wakeBlockedVcores(child);
        Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, a1);
    } else {
        Ops.recordViolation(g, interface.DIOSIX.CTRL_SEND, a2);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
}

/// Handles `DIOSIX.CTRL_RECV` (FID 40) parameterized over runtime operations.
pub fn handleCtrlRecvWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    // Deny silently when jailed so background ctrl daemons cannot spam traps.
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.CTRL_RECV, 0, 0)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (a1 == 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const max_len: usize = @min(a1, guest.MAX_PACKET_LEN);
    if (a0 == 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }
    _ = std.math.add(usize, a0, max_len) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if (Ops.popCtrlFilteredToGuest(g, a2, a0, max_len)) |copy_len| {
        Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, copy_len);
    } else |_| {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    }
}

const NativeCtrlOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *Ctx;
    pub const GuestPtr = *Guest;

    pub const reply = @import("ctrl.zig").reply;
    pub const enforceDiosixCall = guest.containment_mod.enforceDiosixCall;
    pub const effectiveContainmentMode =
        guest.containment_mod.effectiveContainmentMode;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;

    pub fn isGuestValid(g: GuestPtr) bool {
        return g.loadState() == .valid;
    }
    pub fn isNetIsolated(g: GuestPtr) bool {
        return g.isNetIsolated();
    }
    pub fn localCid(g: GuestPtr) u64 {
        return g.local_cid;
    }
    pub fn isDirectChild(parent: GuestPtr, child: GuestPtr) bool {
        return child.loadParent() == parent;
    }
    pub fn isChildCtrlPermitted(child: GuestPtr) bool {
        return @import("ctrl.zig").isChildCtrlPermitted(child);
    }
    pub fn acquireParent(g: GuestPtr) ?GuestPtr {
        return g.acquireParent();
    }
    pub fn acquireGuestByCid(g: GuestPtr, cid: usize) ?GuestPtr {
        return g.acquireGuestByCid(cid);
    }
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn copyFromGuest(g: GuestPtr, dst: []u8, gpa: usize) anyerror!void {
        return g.space.copyFromGuest(dst, gpa);
    }
    pub fn zeroBytes(buf: []u8) void {
        std.crypto.secureZero(u8, buf);
    }
    pub fn pushCtrl(target: GuestPtr, src_cid: u64, msg: []const u8) bool {
        return target.ctrl_rx.push(src_cid, msg);
    }
    pub fn wakeBlockedVcores(target: GuestPtr) void {
        target.wakeBlockedVcores();
    }
    pub fn popCtrlFilteredToGuest(
        g: GuestPtr,
        filter_cid: usize,
        gpa: usize,
        max_len: usize,
    ) anyerror!usize {
        return g.ctrl_rx.popFilteredToGuest(filter_cid, &g.space, gpa, max_len);
    }
};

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
    handleCtrlSendWith(NativeCtrlOps, vc, ctx, g, a0, a1, a2);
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
    handleCtrlRecvWith(NativeCtrlOps, vc, ctx, g, a0, a1, a2);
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
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    const inv_addr: usize = @bitCast(sbi_core.SBI_ERR_INVALID_ADDRESS);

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

    // 3. Sibling and self sends denied; null/overflow GPA rejected on RECV.
    handleCtrlSend(&vc_c, &ctx, child, 0x8000_0000, resp.len, sib.local_cid);
    try t.expectEqual(denied, ctx[a0_i]);
    handleCtrlSend(&vc_c, &ctx, child, 0x8000_0000, resp.len, guest.CID_SELF);
    try t.expectEqual(denied, ctx[a0_i]);
    handleCtrlRecv(&vc_r, &ctx, root, 0, 64, 0);
    try t.expectEqual(inv_addr, ctx[a0_i]);
    handleCtrlRecv(&vc_r, &ctx, root, std.math.maxInt(usize) - 4, 64, 0);
    try t.expectEqual(inv_addr, ctx[a0_i]);

    // 4. Protected targets (confidential/steward/standby/trusted/isolated).
    child.is_confidential = true;
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(denied, ctx[a0_i]);
    child.is_confidential = false;
    child.is_steward = true;
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(denied, ctx[a0_i]);
    child.is_steward = false;
    child.is_standby_root = true;
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(denied, ctx[a0_i]);
    child.is_standby_root = false;
    child.storeTrusted(true);
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(denied, ctx[a0_i]);
    child.storeTrusted(false);
    child.setNetIsolated(true);
    handleCtrlSend(&vc_r, &ctx, root, 0x8000_0000, req.len, child.local_cid);
    try t.expectEqual(denied, ctx[a0_i]);
    child.setNetIsolated(false);

    // 5. Jailed child CTRL_RECV returns SBI_ERR_DENIED with ZERO traps.
    guest.tripwire_mod.resetTripwireState(child);
    guest.containment_mod.setGuestContainmentMode(child, .jail);
    handleCtrlRecv(&vc_c, &ctx, child, 0x8000_0100, 256, guest.CID_PARENT);
    try t.expectEqual(denied, ctx[a0_i]);
    try t.expectEqual(
        @as(u16, 0),
        guest.tripwire_mod.loadSecurityTrapCount(child),
    );
}
