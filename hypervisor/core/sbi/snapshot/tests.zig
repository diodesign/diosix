// Unit tests for child VM snapshot round-trip and confidentiality guards.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const scheduler = @import("../../scheduler.zig");
const physmem = @import("../../physmem.zig");
const sbi_core = @import("../../sbi.zig");
const ipc = @import("../ipc.zig");
const snapshot = @import("../snapshot.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;
const snap_abi = interface.snapshot;

test "sbi/snapshot: round-trip save, jail block, & privilege sanitization" {
    const t = std.testing;
    const alloc = t.allocator;
    scheduler.init();
    scheduler.initCpu();
    var phys = try physmem.initForTest(alloc, 2048);
    defer phys.deinit();

    const parent =
        try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer parent.deinit();
    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();
    const cvc = child.vcores.start.?.contents;
    cvc.machine.mepc = 0xe000_1234;
    cvc.context[@backingInt(arch.Register.sp)] = 0xe00f_ff00;
    cvc.setState(.ready);
    child.net_dev.queues[0].num = 64;
    child.net_dev.queues[0].desc_gpa = 0xe000_8000;
    child.net_dev.queues[0].driver_gpa = 0xe001_0000;
    child.net_dev.queues[0].device_gpa = 0xe002_0000;
    child.net_dev.queues[0].ready = true;
    child.net_dev.queues[0].last_used_idx = 11;

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    for (0..5) |pi| {
        const hp = try physmem.allocPage();
        const gpa = 0x8000_0000 + pi * physmem.PageSize;
        try parent.space.map(gpa, hp, physmem.PageSize, rw);
        physmem.decrementPageRef(hp);
    }

    const s_args = snap_abi.SnapshotArgs{
        .target_cid = child.local_cid,
        .op = @backingInt(snap_abi.SnapshotOp.save_arch),
        .data_ptr = 0x8000_1000,
        .data_len = @sizeOf(snap_abi.SnapshotArchState),
    };
    try parent.space.writeGuestStruct(
        snap_abi.SnapshotArgs,
        0x8000_0000,
        s_args,
    );
    var vc = vcore.VirtualCore.init(0, parent, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.SNAPSHOT;
    ctx[@backingInt(arch.Register.a0)] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    const a0i = @backingInt(arch.Register.a0);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);

    // Poison guest RAM snapshot with MPP_MACHINE and restore -> must clamp!
    const snap_st = try alloc.create(snap_abi.SnapshotArchState);
    defer alloc.destroy(snap_st);
    try parent.space.copyFromGuest(std.mem.asBytes(snap_st), 0x8000_1000);
    snap_st.vcpus[0].mstatus |= riscv.MSTATUS.MPP_MACHINE;
    const a2i = @backingInt(arch.Register.a2);
    snap_st.vcpus[0].context[a2i] = 0x1234_5678;
    try parent.space.copyToGuest(0x8000_1000, std.mem.asBytes(snap_st));

    const r_args = snap_abi.SnapshotArgs{
        .target_cid = child.local_cid,
        .op = @backingInt(snap_abi.SnapshotOp.restore_arch),
        .data_ptr = 0x8000_1000,
        .data_len = @sizeOf(snap_abi.SnapshotArchState),
    };
    try parent.space.writeGuestStruct(
        snap_abi.SnapshotArgs,
        0x8000_0000,
        r_args,
    );
    ctx[a0i] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);
    try t.expectEqual(@as(u64, 0x1234_5678), cvc.context[a2i]);
    const mpp_bits = cvc.machine.mstatus & riscv.MSTATUS.MPP_MASK;
    try t.expect(mpp_bits != riscv.MSTATUS.MPP_MACHINE);
    try t.expectEqual(@as(u16, 11), child.net_dev.queues[0].last_used_idx);

    child.containment_mode = 2; // Jail blocks restore/resume, allows save.
    ctx[a0i] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    try t.expectEqual(denied, ctx[a0i]);

    const res_args = snap_abi.SnapshotArgs{
        .target_cid = child.local_cid,
        .op = @backingInt(snap_abi.SnapshotOp.resume_guest),
    };
    try parent.space.writeGuestStruct(
        snap_abi.SnapshotArgs,
        0x8000_0000,
        res_args,
    );
    ctx[a0i] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    try t.expectEqual(denied, ctx[a0i]);

    try parent.space.writeGuestStruct(
        snap_abi.SnapshotArgs,
        0x8000_0000,
        s_args,
    );
    ctx[a0i] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);
}

test "GAP-001: pre-boot confidential/steward/standby reject SNAPSHOT" {
    const t = std.testing;
    const alloc = t.allocator;
    scheduler.init();
    scheduler.initCpu();
    var phys = try physmem.initForTest(alloc, 2048);
    defer phys.deinit();

    const parent =
        try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer parent.deinit();
    parent.quotas.max_ram_pages = 128;

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    for (0..5) |pi| {
        const hp = try physmem.allocPage();
        const gpa = 0x8000_0000 + pi * physmem.PageSize;
        try parent.space.map(gpa, hp, physmem.PageSize, rw);
        physmem.decrementPageRef(hp);
    }

    const snap_st = try alloc.create(snap_abi.SnapshotArchState);
    defer alloc.destroy(snap_st);
    snap_st.* = .{};
    snap_st.vcpu_count = 1;
    snap_st.vcpus[0].mepc = 0xe000_1000;
    snap_st.vcpus[0].is_runnable = 1;
    try parent.space.copyToGuest(0x8000_1000, std.mem.asBytes(snap_st));

    var vc = vcore.VirtualCore.init(0, parent, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0i = @backingInt(arch.Register.a0);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    const map_gpa = sbi_core.DIOSIX_CHILD_MEM_BASE;

    const Role = enum { confidential, steward, standby_root };
    const roles = [_]Role{ .confidential, .steward, .standby_root };
    for (roles) |role| {
        const child = try parent.createChild(false, .riscv64, 1);
        defer child.deinit();
        child.space.setRangeSize(16 * physmem.PageSize);
        child.quotas.max_ram_pages = 16;
        switch (role) {
            .confidential => child.storeConfidential(true),
            .steward => child.storeSteward(true),
            .standby_root => child.storeStandbyRoot(true),
        }

        // Pre-boot parent maps child memory RW and does NOT unmap it.
        try parent.space.writeGuestStruct(
            interface.MapChildMemArgs,
            0x8000_0000,
            .{
                .child_id = child.local_cid,
                .child_gpa = child.space.base_gpa,
                .parent_gpa = map_gpa,
                .size = physmem.PageSize,
                .flags = 0,
            },
        );
        ipc.handleMapChildMem(&vc, &ctx, parent, 0x8000_0000);
        try t.expectEqual(@as(usize, 0), ctx[a0i]);
        _ = try parent.space.translateGPAWritable(map_gpa);

        // Attempting SNAPSHOT(restore_arch) or resume_guest must be denied
        // and leave all child vCPUs stopped.
        const ops = [_]snap_abi.SnapshotOp{
            .pause,
            .save_arch,
            .restore_arch,
            .resume_guest,
        };
        for (ops) |op| {
            try parent.space.writeGuestStruct(
                snap_abi.SnapshotArgs,
                0x8000_0000,
                .{
                    .target_cid = child.local_cid,
                    .op = @backingInt(op),
                    .data_ptr = 0x8000_1000,
                    .data_len = @sizeOf(snap_abi.SnapshotArchState),
                },
            );
            ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
            ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.SNAPSHOT;
            ctx[a0i] = 0x8000_0000;
            sbi_core.handle(&vc, &ctx);
            try t.expectEqual(denied, ctx[a0i]);
        }
        try t.expectEqual(
            vcore.VirtualCoreState.stopped,
            child.vcores.start.?.contents.getState(),
        );
        ipc.revokeParentForeignMaps(parent, child);
    }

    // Normal child restore/resume defensively revokes parent foreign maps.
    const norm = try parent.createChild(false, .riscv64, 1);
    defer norm.deinit();
    norm.space.setRangeSize(16 * physmem.PageSize);
    norm.quotas.max_ram_pages = 16;
    try parent.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        .{
            .child_id = norm.local_cid,
            .child_gpa = norm.space.base_gpa,
            .parent_gpa = map_gpa,
            .size = physmem.PageSize,
            .flags = 0,
        },
    );
    ipc.handleMapChildMem(&vc, &ctx, parent, 0x8000_0000);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);
    _ = try parent.space.translateGPAWritable(map_gpa);

    try t.expectEqual(
        sbi_core.SBI_SUCCESS,
        snapshot.restoreChildArchState(
            parent,
            norm,
            0x8000_1000,
            @sizeOf(snap_abi.SnapshotArchState),
        ),
    );
    try t.expectError(
        error.TranslationFailed,
        parent.space.translateGPA(map_gpa),
    );
}

test "DSX-113 & DSX-003: snapshot device validation & .dying refusal" {
    const t = std.testing;
    const alloc = t.allocator;
    const devices = @import("devices.zig");

    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(alloc, 128);
    defer phys.deinit();

    const parent = try guest.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();
    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();
    child.space.setRangeSize(16 * physmem.PageSize);

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const snap_pages = (@sizeOf(snap_abi.SnapshotArchState) +
        physmem.PageSize - 1) / physmem.PageSize;
    for (0..snap_pages) |i| {
        const pg = try physmem.allocPage();
        try parent.space.map(
            0x8000_1000 + (i * physmem.PageSize),
            pg,
            physmem.PageSize,
            rw,
        );
        physmem.decrementPageRef(pg);
    }

    const st = try alloc.create(snap_abi.SnapshotArchState);
    defer alloc.destroy(st);
    st.* = std.mem.zeroes(snap_abi.SnapshotArchState);
    st.magic = snap_abi.SNAPSHOT_ARCH_MAGIC;
    st.version = snap_abi.SNAPSHOT_ARCH_VERSION;
    st.vcpu_count = 1;

    // Non-power-of-two VirtQueue num rejected.
    st.net.queues[0].ready = 1;
    st.net.queues[0].num = 48;
    st.net.queues[0].desc_gpa = child.space.base_gpa;
    st.net.queues[0].driver_gpa = child.space.base_gpa + 0x1000;
    st.net.queues[0].device_gpa = child.space.base_gpa + 0x2000;
    try t.expect(!devices.validateDevices(child, st));

    // Zero desc_gpa rejected when queue is ready.
    st.net.queues[0].num = 64;
    st.net.queues[0].desc_gpa = 0;
    try t.expect(!devices.validateDevices(child, st));

    // Out-of-bounds blk backing_gpa + capacity_bytes rejected.
    st.net.queues[0].desc_gpa = child.space.base_gpa;
    st.blk.backing_gpa = child.space.base_gpa;
    st.blk.capacity_bytes = std.math.maxInt(u64);
    try t.expect(!devices.validateDevices(child, st));

    // Overflowing data_ptr + data_len rejected with INVALID_ADDRESS.
    try t.expectEqual(
        sbi_core.SBI_ERR_INVALID_ADDRESS,
        snapshot.restoreChildArchState(
            parent,
            child,
            std.math.maxInt(u64) - 8,
            @sizeOf(snap_abi.SnapshotArchState),
        ),
    );

    // Valid snapshot rejected on .dying child (DSX-003).
    st.blk.backing_gpa = 0;
    st.blk.capacity_bytes = 0;
    try t.expect(devices.validateDevices(child, st));
    try parent.space.copyToGuest(0x8000_1000, std.mem.asBytes(st));
    const held = parent.acquireGuestByCid(child.local_cid).?;
    defer held.releaseRef();
    held.terminateWithCode(0);
    try t.expectEqual(
        sbi_core.SBI_ERR_DENIED,
        snapshot.restoreChildArchState(
            parent,
            held,
            0x8000_1000,
            @sizeOf(snap_abi.SnapshotArchState),
        ),
    );
    try t.expectEqual(
        sbi_core.SBI_ERR_DENIED,
        snapshot.resumeChildVcpus(held),
    );
    try t.expectEqual(guest.GuestState.dying, held.loadState());
}
