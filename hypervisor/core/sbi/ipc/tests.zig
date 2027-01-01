// Unit tests for SBI IPC manifest, network policy, and foreign-map rollback.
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
const charter = @import("../charter.zig");
const ipc = @import("../ipc.zig");
const interface = @import("interface").sbi;

test "SBI IPC manifest and network handlers" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const arch = @import("interface").riscv;
    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const g = try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer g.deinit();
    const page = try physmem.allocPage();
    try g.space.map(
        0x8000_0000,
        page,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(page);

    var vc = vcore.VirtualCore.init(0, g, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    const payload = "manifest-test";
    try g.space.copyToGuest(0x8000_0200, payload);
    const set_args = interface.ManifestArgs{
        .target_cid = guest.CID_SELF,
        .data_ptr = 0x8000_0200,
        .max_len = payload.len,
        .actual_len = 0,
    };
    try g.space.writeGuestStruct(interface.ManifestArgs, 0x8000_0000, set_args);
    ipc.handleSetManifest(&vc, &ctx, g, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);

    // Null data_ptr in SET_MANIFEST fails closed with INVALID_ADDRESS.
    const inv_addr: usize = @bitCast(sbi_core.SBI_ERR_INVALID_ADDRESS);
    try g.space.writeGuestStruct(
        interface.ManifestArgs,
        0x8000_0000,
        .{
            .target_cid = guest.CID_SELF,
            .data_ptr = 0,
            .max_len = payload.len,
            .actual_len = 0,
        },
    );
    ipc.handleSetManifest(&vc, &ctx, g, 0x8000_0000);
    try testing.expectEqual(inv_addr, ctx[@backingInt(arch.Register.a0)]);

    const get_args = interface.ManifestArgs{
        .target_cid = guest.CID_SELF,
        .data_ptr = 0x8000_0400,
        .max_len = 4096,
        .actual_len = 0,
    };
    try g.space.writeGuestStruct(interface.ManifestArgs, 0x8000_0000, get_args);
    ipc.handleGetManifest(&vc, &ctx, g, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(payload.len, ctx[@backingInt(arch.Register.a1)]);

    const c_router = try g.createChild(false, .riscv64, 1);
    defer c_router.deinit();
    const c_app = try g.createChild(false, .riscv64, 1);
    defer c_app.deinit();
    c_app.setNetAssignedIpv4((10 << 24) | (0 << 16) | (3 << 8) | 3);
    const c_peer = try g.createChild(false, .riscv64, 1);
    defer c_peer.deinit();
    const p_app = try physmem.allocPage();
    try c_app.space.map(
        0x8000_0000,
        p_app,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(p_app);
    var eth_pkt: [34]u8 = @splat(0);
    eth_pkt[12] = 0x08;
    eth_pkt[13] = 0x00;
    eth_pkt[14] = 0x45;
    eth_pkt[17] = 20;
    @memcpy(eth_pkt[26..30], &[_]u8{ 10, 0, 3, 3 });
    @memcpy(eth_pkt[30..34], &[_]u8{ 140, 82, 113, 4 });
    try c_app.space.copyToGuest(0x8000_0000, &eth_pkt);
    var vc_app = vcore.VirtualCore.init(0, c_app, 0x8000_0000, 0, .normal);

    // Runt Ethernet frames shorter than 14 bytes are rejected before routing.
    const inv_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);
    const r_cid = c_router.local_cid;
    ipc.handleNetSend(&vc_app, &ctx, c_app, 0x8000_0000, 13, r_cid);
    try testing.expectEqual(inv_param, ctx[@backingInt(arch.Register.a0)]);

    // Unknown SET_NET_POLICY flag bits are rejected with INVALID_PARAM.
    ipc.handleSetNetPolicy(&vc, &ctx, g, c_app.local_cid, 0x2, 0);
    try testing.expectEqual(inv_param, ctx[@backingInt(arch.Register.a0)]);

    // Direct sibling-to-sibling frame injection is denied by default.
    ipc.handleNetSend(&vc_app, &ctx, c_app, 0x8000_0000, 34, c_peer.local_cid);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    try testing.expectEqual(denied, ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(@as(usize, 0), c_peer.net_rx.getCount());

    // Designate c_router as upstream gateway for c_app; traffic to c_router
    // is permitted while traffic to unrelated c_peer remains denied.
    ipc.handleSetNetPolicy(&vc, &ctx, g, c_app.local_cid, 0, r_cid);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    ipc.handleNetSend(&vc_app, &ctx, c_app, 0x8000_0000, 34, guest.CID_SELF);
    try testing.expectEqual(denied, ctx[@backingInt(arch.Register.a0)]);
    ipc.handleNetSend(&vc_app, &ctx, c_app, 0x8000_0000, 34, r_cid);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(@as(usize, 1), c_router.net_rx.getCount());

    // Isolate c_app completely; all outbound frames are denied.
    const iso_flag = interface.NetPolicyFlags.ISOLATED;
    ipc.handleSetNetPolicy(&vc, &ctx, g, c_app.local_cid, iso_flag, 0);
    ipc.handleNetSend(&vc_app, &ctx, c_app, 0x8000_0000, 34, guest.CID_SELF);
    try testing.expectEqual(denied, ctx[@backingInt(arch.Register.a0)]);

    // Pre-boot confidential child allows initial load under sealed Charter,
    // then locks permanently once a vCPU start point is recorded.
    const c_conf = try g.createChild(false, .riscv64, 1);
    defer c_conf.deinit();
    c_conf.is_confidential = true;
    try testing.expect(!ipc.isChildConfidentialLocked(c_conf));
    c_conf.resetForRun(0x8020_0000, 0x8010_0000);
    try testing.expect(ipc.isChildConfidentialLocked(c_conf));
}

test "DSX-001 & DSX-113: pre-boot MAP_CHILD_MEM revocation and rollback" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const arch = @import("interface").riscv;
    scheduler.init();
    scheduler.initCpu();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();

    var phys_test = try physmem.initForTest(alloc, 256);
    defer phys_test.deinit();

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
    root.quotas.max_ram_pages = 128;
    const root_pg = try physmem.allocPage();
    try root.space.map(
        0x8000_0000,
        root_pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(root_pg);
    var rvc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0i = @backingInt(arch.Register.a0);

    // 1. DSX-001 Confidential child: MAP_CHILD_MEM then START without UNMAP.
    const conf = try root.createChild(false, .riscv64, 1);
    defer conf.deinit();
    conf.is_confidential = true;
    conf.space.setRangeSize(16 * physmem.PageSize);
    conf.quotas.max_ram_pages = 16;

    const map_gpa = sbi_core.DIOSIX_CHILD_MEM_BASE;
    const margs = interface.MapChildMemArgs{
        .child_id = conf.local_cid,
        .child_gpa = conf.space.base_gpa,
        .parent_gpa = map_gpa,
        .size = physmem.PageSize,
        .flags = 0,
    };
    try root.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        margs,
    );
    ipc.handleMapChildMem(&rvc, &ctx, root, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), ctx[a0i]);
    _ = try root.space.translateGPAWritable(map_gpa);

    // START without calling UNMAP_CHILD_MEM must synchronously unmap aperture.
    const sargs = interface.StartArgs{
        .child_id = conf.local_cid,
        .entry_point = conf.space.base_gpa,
        .dtb_ptr = 0,
    };
    try root.space.writeGuestStruct(interface.StartArgs, 0x8000_0100, sargs);
    @import("../diosix/lifecycle.zig").handleStart(
        &rvc,
        &ctx,
        root,
        0x8000_0100,
    );
    try testing.expectEqual(@as(usize, 0), ctx[a0i]);
    try testing.expectError(
        error.TranslationFailed,
        root.space.translateGPA(map_gpa),
    );

    // 2. DSX-001 Steward child across SEAL_CHARTER without UNMAP_CHILD_MEM.
    const stw = try root.createChild(false, .riscv64, 1);
    defer stw.deinit();
    stw.is_steward = true;
    stw.space.setRangeSize(16 * physmem.PageSize);
    stw.quotas.max_ram_pages = 16;

    const smargs = interface.MapChildMemArgs{
        .child_id = stw.local_cid,
        .child_gpa = stw.space.base_gpa,
        .parent_gpa = map_gpa,
        .size = physmem.PageSize,
        .flags = 0,
    };
    try root.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        smargs,
    );
    ipc.handleMapChildMem(&rvc, &ctx, root, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), ctx[a0i]);
    _ = try root.space.translateGPAWritable(map_gpa);

    var cargs = interface.CharterArgs{
        .quorum_required = 1,
        .quorum_total = 1,
        .standby_replicas = 0,
    };
    @memset(&cargs.charter_hash, 0x5c);
    try root.space.writeGuestStruct(interface.CharterArgs, 0x8000_0200, cargs);
    charter.handleSealCharter(&rvc, &ctx, 0x8000_0200, 1);
    try testing.expectEqual(@as(usize, 0), ctx[a0i]);
    try testing.expectError(
        error.TranslationFailed,
        root.space.translateGPA(map_gpa),
    );

    // 3. DSX-113: mapBatch4kSlice collision on current iteration `done` must
    // roll back child's allocated page and quota without leaking or clobbering
    // the pre-existing parent mapping.
    const c_roll = try root.createChild(false, .riscv64, 1);
    defer c_roll.deinit();
    c_roll.space.setRangeSize(16 * physmem.PageSize);
    c_roll.quotas.max_ram_pages = 16;
    const conflict_gpa = map_gpa + physmem.PageSize;
    const pre_pg = try physmem.allocPage();
    try root.space.map(
        conflict_gpa,
        pre_pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(pre_pg);
    const used_before = c_roll.quotas.used_ram_pages;
    const col_args = interface.MapChildMemArgs{
        .child_id = c_roll.local_cid,
        .child_gpa = c_roll.space.base_gpa,
        .parent_gpa = map_gpa,
        .size = 2 * physmem.PageSize,
        .flags = 0,
    };
    try root.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        col_args,
    );
    ipc.handleMapChildMem(&rvc, &ctx, root, 0x8000_0000);
    const failed: usize = @bitCast(sbi_core.SBI_ERR_FAILED);
    try testing.expectEqual(failed, ctx[a0i]);
    try testing.expectEqual(used_before, c_roll.quotas.used_ram_pages);
    try testing.expectEqual(pre_pg, try root.space.translateGPA(conflict_gpa));
    root.space.unmap(conflict_gpa, physmem.PageSize);
}
