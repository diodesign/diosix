// M-mode Autonomic Steward whisper IPC, recovery, and failover handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const passthrough = @import("../passthrough.zig");
const debug = @import("../debug.zig");
const scheduler = @import("../scheduler.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const interface = @import("interface").sbi;

const VCore = vcore.VirtualCore;
const Ctx = riscv.ThreadContext;

inline fn reply(vc: *VCore, ctx: *Ctx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

pub fn handleWhisperSend(
    vc: *VCore,
    ctx: *Ctx,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    const g = vc.getGuest();
    if (!guest.containment_mod.enforceDiosixCall(
        g,
        interface.DIOSIX.WHISPER_SEND,
        0,
        a2,
    )) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (g.hasParent() and !g.loadSteward()) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.WHISPER_SEND,
            a2,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (a1 == 0 or a1 > guest.MAX_PACKET_LEN) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const msg_len = a1;
    _ = std.math.add(usize, a0, msg_len) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const msg_buf = g.allocator.alloc(u8, msg_len) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };
    defer {
        std.crypto.secureZero(u8, msg_buf);
        g.allocator.free(msg_buf);
    }

    g.space.copyFromGuest(msg_buf, a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if (!std.mem.startsWith(u8, msg_buf, "whisper:v1:")) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    var it = std.mem.splitScalar(u8, msg_buf["whisper:v1:".len..], ':');
    _ = it.next();
    const sender_str = it.next() orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const claimed_cid = std.fmt.parseInt(usize, sender_str, 10) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const dest_cid = a2;
    if (dest_cid == guest.CID_PARENT) {
        const parent = g.acquireParent() orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        defer parent.releaseRef();
        if (guest.containment_mod.effectiveContainmentMode(parent) == .jail or
            claimed_cid != g.local_cid)
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        sbi_core.deliverToQueue(parent, &parent.whisper_rx, msg_buf);
        reply(vc, ctx, sbi_core.SBI_SUCCESS, msg_len);
    } else if (dest_cid >= guest.CID_FIRST_CHILD) {
        if (g.hasParent()) {
            guest.tripwire_mod.recordUntrustedSbiViolation(
                g,
                interface.DIOSIX.WHISPER_SEND,
                dest_cid,
            );
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        const child = g.acquireGuestByCid(dest_cid) orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        defer child.releaseRef();
        if (guest.containment_mod.effectiveContainmentMode(child) == .jail or
            (!child.loadSteward() and !child.loadStandbyRoot()))
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (claimed_cid != guest.CID_PARENT and
            claimed_cid != guest.CID_SELF)
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        sbi_core.deliverToQueue(child, &child.whisper_rx, msg_buf);
        reply(vc, ctx, sbi_core.SBI_SUCCESS, msg_len);
    } else {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.WHISPER_SEND,
            dest_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
}

pub fn handleWhisperRecv(vc: *VCore, ctx: *Ctx, a0: usize, a1: usize) void {
    const g = vc.getGuest();
    if (!guest.containment_mod.enforceDiosixCall(
        g,
        interface.DIOSIX.WHISPER_RECV,
        0,
        0,
    )) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const max_len: usize = @min(a1, guest.MAX_PACKET_LEN);
    if (g.whisper_rx.popToGuest(&g.space, a0, max_len)) |copy_len| {
        reply(vc, ctx, sbi_core.SBI_SUCCESS, copy_len);
    } else |_| {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    }
}

pub fn handleResetSteward(vc: *VCore, ctx: *Ctx, a0: usize, a1: usize) void {
    const g = vc.getGuest();
    if (!guest.containment_mod.enforceDiosixCall(
        g,
        interface.DIOSIX.RESET_STEWARD,
        0,
        a0,
    )) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const target_cid = a0;
    const override_entry = a1;
    if ((override_entry & 1) != 0) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (charter.isCharterSealed() and
        (!g.loadSteward() or override_entry != 0))
    {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.RESET_STEWARD,
            target_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const root_parent_opt: ?*guest.Guest = if (!g.hasParent())
        (if (g.tryAcquireRef()) g else null)
    else if (g.loadSteward())
        g.acquireParent()
    else
        null;
    const root_parent = root_parent_opt orelse {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.RESET_STEWARD,
            target_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer root_parent.releaseRef();

    if (root_parent.acquireGuestByCid(target_cid)) |target| {
        defer target.releaseRef();
        if (!target.loadSteward()) {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        }
        if (target == g) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!charter.checkAndConsumeQuorumOp(target_cid, .reset_steward)) {
            debug.printf("SBI: RESET_STEWARD CID {} denied\n", .{target_cid});
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        charter.clearStewardVote(target_cid);
        target.resetSteward(override_entry) catch {
            reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
            return;
        };
        {
            const vs = target.vcores_lock.lock();
            defer target.vcores_lock.unlock(vs);
            if (target.vcores.start) |vc_node| {
                if (target.loadState() == .valid) {
                    scheduler.queue(vc_node.contents);
                    sbi_core.broadcastPhysicalIPI();
                }
            }
        }
        const resets = @atomicLoad(
            usize,
            &target.steward_reset_count,
            .acquire,
        );
        reply(vc, ctx, sbi_core.SBI_SUCCESS, resets);
    } else {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
}

pub fn handleRequestRootFailover(vc: *VCore, ctx: *Ctx, a0: usize) void {
    const g = vc.getGuest();
    if (!guest.containment_mod.enforceDiosixCall(
        g,
        interface.DIOSIX.REQUEST_ROOT_FAILOVER,
        0,
        a0,
    )) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const requested_standby_cid = a0;
    if (charter.isCharterSealed() and !g.loadSteward()) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.REQUEST_ROOT_FAILOVER,
            requested_standby_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const root_vm_opt: ?*guest.Guest = if (g.isActiveRoot())
        (if (g.tryAcquireRef()) g else null)
    else if (g.loadSteward())
        g.acquireParent()
    else
        null;
    const old_root = root_vm_opt orelse {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.REQUEST_ROOT_FAILOVER,
            requested_standby_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer old_root.releaseRef();
    if (!old_root.isActiveRoot()) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.REQUEST_ROOT_FAILOVER,
            requested_standby_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    const standby = blk: {
        if (requested_standby_cid >= guest.CID_FIRST_CHILD) {
            break :blk old_root.acquireGuestByCid(
                requested_standby_cid,
            ) orelse {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
                return;
            };
        }
        break :blk old_root.acquireStandbyRoot() orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        };
    };
    defer standby.releaseRef();

    const expected_aux: u16 = if (requested_standby_cid >=
        guest.CID_FIRST_CHILD)
        std.math.cast(u16, requested_standby_cid) orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        }
    else
        0;

    if (!standby.loadStandbyRoot() or
        standby.loadState() != .valid or
        standby.loadParent() != old_root or
        guest.containment_mod.loadGuestOwnMode(standby) == .jail)
    {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (!charter.checkAndConsumeQuorumOpAux(
        guest.CID_SELF,
        .root_failover,
        expected_aux,
    )) {
        debug.printf("SBI: REQUEST_ROOT_FAILOVER denied\n", .{});
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    guest.Guest.promoteStandbyRoot(old_root, standby) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const new_epoch = charter.incrementFailoverEpoch();
    passthrough.releaseAllForGuest(old_root);
    const self_terminated = g == old_root;
    old_root.terminateWithCode(1);
    reply(vc, ctx, sbi_core.SBI_SUCCESS, new_epoch);
    if (!builtin.is_test and !self_terminated) {
        old_root.deinit();
    }
    if (self_terminated and !builtin.is_test) {
        scheduler.schedule();
    }
}

test "GAP-013: WHISPER_RECV and WHISPER_SEND enforce target jail" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const physmem = @import("../physmem.zig");
    const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
    const arch = @import("interface").riscv;
    scheduler.init();
    scheduler.initCpu();
    var phys = try physmem.initForTest(t.allocator, 128);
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
    const rp = try physmem.allocPage();
    try root.space.map(0x8000_0000, rp, physmem.PageSize, rw);
    physmem.decrementPageRef(rp);

    const stw = try root.createChild(false, .riscv64, 1);
    defer stw.deinit();
    stw.storeSteward(true);
    const sp = try physmem.allocPage();
    try stw.space.map(0x8000_0000, sp, physmem.PageSize, rw);
    physmem.decrementPageRef(sp);

    var rvc = VCore.init(0, root, 0x8000_0000, 0, .normal);
    var svc = VCore.init(0, stw, 0x8000_0000, 0, .normal);
    var ctx: Ctx = @splat(0);
    const a0i = @backingInt(arch.Register.a0);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);

    const dn_msg = "whisper:v1:propose:0:0:ok";
    try root.space.copyToGuest(0x8000_0000, dn_msg);
    guest.containment_mod.setGuestContainmentMode(stw, .jail);

    // WHISPER_SEND to jailed Steward target must be denied.
    handleWhisperSend(&rvc, &ctx, 0x8000_0000, dn_msg.len, stw.local_cid);
    try t.expectEqual(denied, ctx[a0i]);
    try t.expectEqual(@as(usize, 0), stw.whisper_rx.getCount());

    // WHISPER_RECV by jailed Steward must be denied even if queued.
    _ = stw.whisper_rx.push(dn_msg);
    handleWhisperRecv(&svc, &ctx, 0x8000_0200, 64);
    try t.expectEqual(denied, ctx[a0i]);

    // WHISPER_SEND from Steward to jailed parent must also be denied.
    guest.containment_mod.setGuestContainmentMode(stw, .normal);
    guest.containment_mod.setGuestContainmentMode(root, .jail);
    var up_buf: [64]u8 = undefined;
    const up_msg = try std.fmt.bufPrint(
        &up_buf,
        "whisper:v1:hb:{d}:0:ok",
        .{stw.local_cid},
    );
    try stw.space.copyToGuest(0x8000_0000, up_msg);
    handleWhisperSend(&svc, &ctx, 0x8000_0000, up_msg.len, guest.CID_PARENT);
    try t.expectEqual(denied, ctx[a0i]);
}
