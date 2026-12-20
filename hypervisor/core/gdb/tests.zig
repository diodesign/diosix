// Security regression tests for DSX-030 (Embedded GDB RSP Stub hardening).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const rsp = @import("rsp.zig");
const packets = @import("packets.zig");
const guest_mod = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");
const charter = @import("../sbi/charter.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const interface = @import("interface").sbi;

test "DSX-030: GDB rejects thread-1 raw RAM, protected guests & sealed state" {
    const t = std.testing;
    const alloc = t.allocator;

    riscv.initMockHardware();
    scheduler.init();
    scheduler.initCpu();
    guest_mod.quota_mod.resetGuestManagerForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    rsp.init();
    defer rsp.init();

    var phys = try physmem.initForTest(alloc, 128);
    defer phys.deinit();

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const root = try guest_mod.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();

    // 1. Confidential VM with secret bytes in RAM.
    const conf = try root.createChild(false, .riscv64, 1);
    defer conf.deinit();
    conf.is_confidential = true;
    const conf_hpa = try physmem.allocPage();
    try conf.space.map(0x8000_0000, conf_hpa, physmem.PageSize, rw);
    physmem.decrementPageRef(conf_hpa);
    try conf.space.copyToGuest(0x8000_0000, "CONF-SECRET");

    // 2. Steward VM + normal non-confidential VM.
    const stw = try root.createChild(false, .riscv64, 1);
    defer stw.deinit();
    stw.is_steward = true;
    const stw_hpa = try physmem.allocPage();
    try stw.space.map(0x8000_0000, stw_hpa, physmem.PageSize, rw);
    physmem.decrementPageRef(stw_hpa);
    try stw.space.copyToGuest(0x8000_0000, "STEWARD-KEY");
    const stw_vc = stw.findVcore(0).?;
    stw_vc.context[1] = 0xdead_beef_cafe_babe;

    const plain = try root.createChild(false, .riscv64, 1);
    defer plain.deinit();
    const plain_hpa = try physmem.allocPage();
    try plain.space.map(0x8000_0000, plain_hpa, physmem.PageSize, rw);
    physmem.decrementPageRef(plain_hpa);
    try plain.space.copyToGuest(0x8000_0000, "PLAIN-GUEST");
    const plain_vc = plain.findVcore(0).?;

    // Thread 1 raw physical RAM m/M must return E01 for Confidential RAM,
    // Steward RAM, and Stage-2 page table HPA!
    rsp.active_thread = 1;
    const pt_hpa = conf.space.paging.?.root_phys;
    var cmd_buf: [64]u8 = undefined;
    for ([_]usize{ conf_hpa, stw_hpa, pt_hpa }) |target_hpa| {
        packets.resetTestTx();
        const m_cmd = try std.fmt.bufPrint(&cmd_buf, "m{x},8", .{target_hpa});
        rsp.handlePacketPayload(m_cmd);
        try t.expectEqualStrings("$E01#a6", packets.getTestTx());

        packets.resetTestTx();
        const w_cmd = try std.fmt.bufPrint(
            &cmd_buf,
            "M{x},4:41424344",
            .{target_hpa},
        );
        rsp.handlePacketPayload(w_cmd);
        try t.expectEqualStrings("$E01#a6", packets.getTestTx());
    }
    var check_conf: [11]u8 = undefined;
    try conf.space.copyFromGuest(&check_conf, 0x8000_0000);
    try t.expectEqualStrings("CONF-SECRET", &check_conf);

    // Non-thread-1 access to Confidential VM is refused (setActiveVcore drops).
    rsp.active_thread = 3;
    rsp.setActiveVcore(conf.findVcore(0).?);
    packets.resetTestTx();
    rsp.handlePacketPayload("m80000000,4");
    try t.expectEqualStrings("$E01#a6", packets.getTestTx());

    // Before Charter seal, non-protected guest read works on thread 3.
    rsp.setActiveVcore(plain_vc);
    packets.resetTestTx();
    rsp.handlePacketPayload("m80000000,5");
    try t.expect(std.mem.startsWith(u8, packets.getTestTx(), "$504c41494e#"));

    // Seal Charter -> ALL GDB access disabled (thread 1, 3, & Steward regs).
    var ca = interface.CharterArgs{ .quorum_required = 1, .quorum_total = 1 };
    @memset(&ca.charter_hash, 0xab);
    try charter.state.sealOrAmend(true, false, ca);

    packets.resetTestTx();
    rsp.handlePacketPayload("m80000000,5");
    try t.expectEqualStrings("$E01#a6", packets.getTestTx());

    packets.resetTestTx();
    rsp.handlePacketPayload("M80000000,2:4142");
    try t.expectEqualStrings("$E01#a6", packets.getTestTx());

    // readRV64RegistersForVcore refuses Sealed Steward registers (returns 0s).
    var reg_buf: [packets.RSP_REG_HEX_BUF_LEN]u8 = undefined;
    _ = packets.readRV64RegistersForVcore(stw_vc, &reg_buf);
    try t.expectEqualStrings("0000000000000000", reg_buf[16..32]);

    // Refcount cleanup: clearTargetGuest drops ref so plain frees cleanly.
    rsp.clearTargetGuest(plain);
    try t.expectEqual(@as(u32, 1), plain.refcount.load(.acquire));
}
