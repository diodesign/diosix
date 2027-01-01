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

test "parseVersionString and SBI Base extension dispatch" {
    const testing = std.testing;
    try testing.expectEqual(
        sbi_core.ParsedVersion{ .major = 26, .minor = 1, .patch = 0 },
        sbi_core.parseVersionString("26.1\n"),
    );
    try testing.expectEqual(
        sbi_core.ParsedVersion{ .major = 26, .minor = 2, .patch = 1 },
        sbi_core.parseVersionString("26.2.1"),
    );
    try testing.expectEqual(
        sbi_core.ParsedVersion{ .major = 26, .minor = 2, .patch = 3 },
        sbi_core.parseVersionString("26.2.3-dev+abcdef\n"),
    );

    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();

    const g = try guest.createGuest(
        testing.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g.deinit();

    var vc = vcore.VirtualCore.init(0, g, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    ctx[sbi_core.A7_REG] = interface.EXT.BASE;
    ctx[sbi_core.A6_REG] = interface.BASE.GET_SPEC_VERSION;
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try testing.expectEqual(
        @as(usize, interface.SPEC_VERSION),
        ctx[sbi_core.A1_REG],
    );

    ctx[sbi_core.A6_REG] = interface.BASE.PROBE_EXTENSION;
    ctx[sbi_core.A0_REG] = interface.EXT.DIOSIX;
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try testing.expectEqual(@as(usize, 1), ctx[sbi_core.A1_REG]);

    ctx[sbi_core.A7_REG] = 0x99999999;
    ctx[sbi_core.A6_REG] = 0;
    sbi_core.handle(&vc, &ctx);
    const not_sup: usize = @bitCast(sbi_core.SBI_ERR_NOT_SUPPORTED);
    try testing.expectEqual(not_sup, ctx[sbi_core.A0_REG]);

    // GAP-112: TIME and SRST reject unknown a6 FIDs with NOT_SUPPORTED.
    ctx[sbi_core.A7_REG] = interface.EXT.TIME;
    ctx[sbi_core.A6_REG] = 1;
    ctx[sbi_core.A0_REG] = 1234;
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(not_sup, ctx[sbi_core.A0_REG]);

    ctx[sbi_core.A6_REG] = interface.TIME.SET_TIMER;
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);

    ctx[sbi_core.A7_REG] = interface.EXT.SRST;
    ctx[sbi_core.A6_REG] = 1;
    ctx[sbi_core.A0_REG] = interface.SRST.TYPE_SHUTDOWN;
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(not_sup, ctx[sbi_core.A0_REG]);

    // DSX-006: LEGACY_CLEAR_IPI clears virtual VSSIP and pending_ipi without
    // touching physical CLINT.msip.
    var fake_clint: [16]u32 align(4) = @splat(0);
    const saved_clint = riscv.clint_base;
    defer riscv.clint_base = saved_clint;
    riscv.clint_base = @intFromPtr(&fake_clint);
    const hid = riscv.getCPUContext().hardware_hart_id;
    if (riscv.CLINT.msip(hid)) |msip_ptr| msip_ptr.* = 1;
    vc.getNativeMachine().hvip = riscv.HVIP.VSSIP;
    @atomicStore(bool, &vc.pending_ipi, true, .release);
    ctx[sbi_core.A7_REG] = interface.EXT.LEGACY_CLEAR_IPI;
    ctx[sbi_core.A6_REG] = 0;
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try testing.expectEqual(@as(u64, 0), vc.getNativeMachine().hvip);
    try testing.expect(!@atomicLoad(bool, &vc.pending_ipi, .acquire));
    if (riscv.CLINT.msip(hid)) |msip_ptr| {
        try testing.expectEqual(@as(u32, 1), msip_ptr.*);
    }
}

test "SBI Diosix hypervisor extension get info and drop trust" {
    const testing = std.testing;
    const alloc = testing.allocator;
    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();
    const g = try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer g.deinit();
    var vc = vcore.VirtualCore.init(0, g, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    try testing.expect(g.loadTrusted());
    ctx[sbi_core.A7_REG] = interface.EXT.DIOSIX;
    ctx[sbi_core.A6_REG] = interface.DIOSIX.DROP_TRUST;
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try testing.expect(!g.loadTrusted());

    ctx[sbi_core.A6_REG] = interface.DIOSIX.GET_HV_INFO;
    ctx[sbi_core.A0_REG] = 0x80000000;
    ctx[sbi_core.A1_REG] = @sizeOf(interface.HypervisorInfo) - 1;
    sbi_core.handle(&vc, &ctx);
    const inv_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);
    try testing.expectEqual(inv_param, ctx[sbi_core.A0_REG]);

    const page_hpa = try physmem.allocPage();
    const rw = sv39x4.PTEFlags.leaf_rw_user;
    try g.space.map(0x80000000, page_hpa, physmem.PageSize, rw);
    physmem.decrementPageRef(page_hpa);

    ctx[sbi_core.A0_REG] = 0x80000000;
    ctx[sbi_core.A1_REG] = @sizeOf(interface.HypervisorInfo);
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    const HvInfo = interface.HypervisorInfo;
    const hv_info = try g.space.readGuestStruct(HvInfo, 0x80000000);
    try testing.expectEqual(@as(u16, 26), hv_info.version_major);
    const build_desc = std.mem.sliceTo(&hv_info.build_desc, 0);
    try testing.expect(std.mem.indexOf(u8, build_desc, "(beta)") != null or
        std.mem.indexOf(u8, build_desc, "(stable)") != null);
    const last_idx = hv_info.build_commit.len - 1;
    try testing.expectEqual(@as(u8, 0), hv_info.build_commit[last_idx]);

    // Jailed child NET_RECV fails closed with SBI_ERR_DENIED and zero traps.
    const child = try g.createChild(false, .riscv64, 1);
    defer child.deinit();
    var vc_c = vcore.VirtualCore.init(0, child, 0x80000000, 0, .normal);
    guest.containment_mod.setGuestContainmentMode(child, .jail);
    ctx[sbi_core.A7_REG] = interface.EXT.DIOSIX;
    ctx[sbi_core.A6_REG] = interface.DIOSIX.NET_RECV;
    ctx[sbi_core.A0_REG] = 0x80000000;
    ctx[sbi_core.A1_REG] = 64;
    sbi_core.handle(&vc_c, &ctx);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    try testing.expectEqual(denied, ctx[sbi_core.A0_REG]);
    try testing.expectEqual(
        @as(u16, 0),
        guest.tripwire_mod.loadSecurityTrapCount(child),
    );

    // GAP-017: YIELD sets a0 = SBI_SUCCESS and a1 = 0 before yielding.
    scheduler.init();
    scheduler.initCpu();
    ctx[sbi_core.A7_REG] = interface.EXT.DIOSIX;
    ctx[sbi_core.A6_REG] = interface.DIOSIX.YIELD;
    ctx[sbi_core.A0_REG] = 0xdead_beef;
    ctx[sbi_core.A1_REG] = 0x1234_5678;
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A1_REG]);
    try testing.expectEqual(
        @as(usize, 0),
        vc.getNativeContext()[sbi_core.A0_REG],
    );
}
