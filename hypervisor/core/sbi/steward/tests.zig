// Unit tests for M-mode Autonomic Steward whisper IPC, recovery, and failover.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const scheduler = @import("../../scheduler.zig");
const sbi_core = @import("../../sbi.zig");
const steward = @import("../steward.zig");
const arch = @import("interface").riscv;

test "GAP-013: WHISPER_RECV and WHISPER_SEND enforce target jail" {
    const t = std.testing;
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

    var rvc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var svc = vcore.VirtualCore.init(0, stw, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0i = @backingInt(arch.Register.a0);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    const inv_addr: usize = @bitCast(sbi_core.SBI_ERR_INVALID_ADDRESS);
    const inv_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);

    const dn_msg = "whisper:v1:propose:0:0:ok";
    try root.space.copyToGuest(0x8000_0000, dn_msg);
    guest.containment_mod.setGuestContainmentMode(stw, .jail);

    // WHISPER_SEND to jailed Steward target must be denied.
    steward.handleWhisperSend(
        &rvc,
        &ctx,
        0x8000_0000,
        dn_msg.len,
        stw.local_cid,
    );
    try t.expectEqual(denied, ctx[a0i]);
    try t.expectEqual(@as(usize, 0), stw.whisper_rx.getCount());

    // WHISPER_RECV by jailed Steward must be denied even if queued.
    _ = stw.whisper_rx.push(dn_msg);
    steward.handleWhisperRecv(&svc, &ctx, 0x8000_0200, 64);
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
    steward.handleWhisperSend(
        &svc,
        &ctx,
        0x8000_0000,
        up_msg.len,
        guest.CID_PARENT,
    );
    try t.expectEqual(denied, ctx[a0i]);

    // WHISPER_RECV rejects null/overflowing GPA even when ring is empty.
    guest.containment_mod.setGuestContainmentMode(root, .normal);
    steward.handleWhisperRecv(&rvc, &ctx, 0, 64);
    try t.expectEqual(inv_addr, ctx[a0i]);
    steward.handleWhisperRecv(&rvc, &ctx, std.math.maxInt(usize) - 4, 64);
    try t.expectEqual(inv_addr, ctx[a0i]);

    // REQUEST_ROOT_FAILOVER rejects CID_SELF (1) instead of auto-selecting.
    steward.handleRequestRootFailover(&rvc, &ctx, guest.CID_SELF);
    try t.expectEqual(inv_param, ctx[a0i]);

    // Strict decimal parser rejects '+' and '_' spoofing.
    try t.expectEqual(@as(?usize, null), steward.parseWhisperSenderCid(
        "whisper:v1:hb:+2:0:ok",
    ));
    try t.expectEqual(@as(?usize, null), steward.parseWhisperSenderCid(
        "whisper:v1:hb:1_0:0:ok",
    ));
    try t.expectEqual(@as(?usize, 2), steward.parseWhisperSenderCid(
        "whisper:v1:hb:2:0:ok",
    ));
}
