// Unit tests for SBI SRST quorum enforcement and BASE probe extensions.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const scheduler = @import("../scheduler.zig");
const physmem = @import("../physmem.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const interface = @import("interface").sbi;

test "GAP-005 & GAP-019: SRST validation, sealed reboot guard, & BASE probe" {
    const t = std.testing;
    const alloc = t.allocator;
    scheduler.init();
    scheduler.initCpu();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    sbi_core.test_host_reboot_count = 0;
    sbi_core.test_host_shutdown_count = 0;

    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

    const root = try guest.createGuest(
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
    guest.storeGlobalRootVm(root);
    defer guest.storeGlobalRootVm(null);

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const rp = try physmem.allocPage();
    try root.space.map(0x8000_0000, rp, physmem.PageSize, rw);
    physmem.decrementPageRef(rp);

    const stw = try root.createChild(false, .riscv64, 1);
    defer stw.deinit();
    stw.storeSteward(true);

    var rvc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var svc = vcore.VirtualCore.init(0, stw, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    // GAP-019: BASE.PROBE_EXTENSION reports LEGACY_SET_TIMER and GETCHAR.
    ctx[sbi_core.A7_REG] = interface.EXT.BASE;
    ctx[sbi_core.A6_REG] = interface.BASE.PROBE_EXTENSION;
    ctx[sbi_core.A0_REG] = interface.EXT.LEGACY_SET_TIMER;
    sbi_core.handle(&rvc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 1), ctx[sbi_core.A1_REG]);

    ctx[sbi_core.A0_REG] = interface.EXT.LEGACY_CONSOLE_GETCHAR;
    sbi_core.handle(&rvc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 1), ctx[sbi_core.A1_REG]);

    // GAP-005: SRST rejects bad FID and out-of-range reset_type.
    const not_sup: usize = @bitCast(sbi_core.SBI_ERR_NOT_SUPPORTED);
    const inv_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);
    ctx[sbi_core.A7_REG] = interface.EXT.SRST;
    ctx[sbi_core.A6_REG] = 9;
    ctx[sbi_core.A0_REG] = interface.SRST.TYPE_COLD_REBOOT;
    sbi_core.handle(&rvc, &ctx);
    try t.expectEqual(not_sup, ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 0), sbi_core.test_host_reboot_count);

    ctx[sbi_core.A6_REG] = interface.SRST.SYSTEM_RESET;
    ctx[sbi_core.A0_REG] = interface.SRST.TYPE_WARM_REBOOT + 1;
    sbi_core.handle(&rvc, &ctx);
    try t.expectEqual(inv_param, ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 0), sbi_core.test_host_reboot_count);

    // Seal a 1-of-1 Charter.
    var cargs = interface.CharterArgs{
        .quorum_required = 1,
        .quorum_total = 1,
        .standby_replicas = 0,
    };
    @memset(&cargs.charter_hash, 0x77);
    try root.space.writeGuestStruct(interface.CharterArgs, 0x8000_0000, cargs);
    ctx[sbi_core.A7_REG] = interface.EXT.DIOSIX;
    ctx[sbi_core.A6_REG] = interface.DIOSIX.SEAL_CHARTER;
    ctx[sbi_core.A0_REG] = 0x8000_0000;
    ctx[sbi_core.A1_REG] = 1;
    sbi_core.handle(&rvc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);

    // Unratified SRST(TYPE_COLD_REBOOT) must NOT reboot host.
    ctx[sbi_core.A7_REG] = interface.EXT.SRST;
    ctx[sbi_core.A6_REG] = interface.SRST.SYSTEM_RESET;
    ctx[sbi_core.A0_REG] = interface.SRST.TYPE_COLD_REBOOT;
    sbi_core.handle(&rvc, &ctx);
    try t.expectEqual(@as(usize, 0), sbi_core.test_host_reboot_count);
    try t.expectEqual(guest.GuestState.dying, root.loadState());

    // Ratifying .host_shutdown unlocks SRST(TYPE_COLD_REBOOT).
    @atomicStore(guest.GuestState, &root.state, .valid, .release);
    const vote_arg: usize = @intCast(
        interface.packRatifyCharterArg(guest.CID_SELF, .host_shutdown, 0),
    );
    ctx[sbi_core.A7_REG] = interface.EXT.DIOSIX;
    ctx[sbi_core.A6_REG] = interface.DIOSIX.RATIFY_CHARTER;
    ctx[sbi_core.A0_REG] = vote_arg;
    sbi_core.handle(&svc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);

    ctx[sbi_core.A7_REG] = interface.EXT.SRST;
    ctx[sbi_core.A6_REG] = interface.SRST.SYSTEM_RESET;
    ctx[sbi_core.A0_REG] = interface.SRST.TYPE_COLD_REBOOT;
    sbi_core.handle(&rvc, &ctx);
    try t.expectEqual(@as(usize, 1), sbi_core.test_host_reboot_count);
}
