// Unit tests for Diosix SBI guest and hypervisor telemetry query handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const sbi_core = @import("../../sbi.zig");
const charter = @import("../charter.zig");
const info = @import("../info.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

test "formatIsaString populates expected RISC-V ISA extensions" {
    var out: [interface.HOST_CPU_ISA_LEN]u8 = @splat(0xff);
    info.formatIsaString(arch.IsaExtension.MXL_64 | arch.IsaExtension.gc, &out);
    const s = std.mem.sliceTo(&out, 0);
    try std.testing.expectEqualStrings("RV64IMAFDC", s);
    try std.testing.expectEqual(@as(u8, 0), out[s.len]);
}

test "GET_INFO enforces relative CID 1 and strict child subtree opacity" {
    const testing = std.testing;
    const alloc = testing.allocator;
    guest.quota_mod.resetGuestManagerForTest();
    var phys_test = try physmem.initForTest(alloc, 256);
    defer phys_test.deinit();

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const g = try guest.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g.deinit();
    const child = try g.createChild(false, .riscv64, 1);
    defer child.deinit();
    try g.setQuota(.{
        .target_cid = child.local_cid,
        .max_ram_pages = 64,
        .pcpu_quota_pct = 50,
    });
    const gchild = try child.createChild(false, .riscv64, 1);
    defer gchild.deinit();
    try child.setQuota(.{
        .target_cid = gchild.local_cid,
        .max_ram_pages = 32,
        .pcpu_quota_pct = 20,
    });

    const p_root = try physmem.allocPage();
    try g.space.map(0x8000_0000, p_root, physmem.PageSize, rw);
    physmem.decrementPageRef(p_root);
    const p_child = try physmem.allocPage();
    try child.space.map(0xe000_0000, p_child, physmem.PageSize, rw);
    physmem.decrementPageRef(p_child);

    var r_vc = vcore.VirtualCore.init(0, g, 0x8000_0000, 0, .normal);
    var c_vc = vcore.VirtualCore.init(0, child, 0xe000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const ginfo_sz = @sizeOf(interface.GuestInfo);
    const a0_idx = @backingInt(arch.Register.a0);

    // 1. Child querying self always sees assigned_cid == 1 and has_parent == 1.
    info.handleGetInfo(
        &c_vc,
        &ctx,
        child,
        guest.CID_SELF,
        0xe000_0000,
        ginfo_sz,
    );
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);
    const c_self = try child.space.readGuestStruct(
        interface.GuestInfo,
        0xe000_0000,
    );
    try testing.expectEqual(@as(u64, 1), c_self.guest_id);
    try testing.expectEqual(@as(u32, 1), c_self.assigned_cid);
    try testing.expectEqual(@as(u8, 1), c_self.has_parent);
    try testing.expectEqual(@as(u64, guest.CID_PARENT), c_self.parent_id);
    try testing.expectEqual(@as(u64, 1), c_self.child_count);

    @atomicStore(u32, &child.quotas.throttled_windows, 4, .release);
    @atomicStore(u64, &child.quotas.stage2_faults, 17, .release);
    @atomicStore(u64, &child.quotas.mmio_traps, 9, .release);

    // 2. Parent querying child masks grandchild subtree (child_count == 0).
    info.handleGetInfo(
        &r_vc,
        &ctx,
        g,
        child.local_cid,
        0x8000_0000,
        ginfo_sz,
    );
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);
    const c_view = try g.space.readGuestStruct(
        interface.GuestInfo,
        0x8000_0000,
    );
    try testing.expectEqual(@as(u64, child.local_cid), c_view.guest_id);
    try testing.expectEqual(@as(u8, 1), c_view.has_parent);
    try testing.expectEqual(@as(u64, guest.CID_SELF), c_view.parent_id);
    try testing.expectEqual(@as(u64, 0), c_view.child_count);
    try testing.expectEqual(@as(u32, 0), c_view.delegated_pcpu_pct);
    try testing.expectEqual(@as(u64, 0), c_view.delegated_ram_pages);
    try testing.expectEqual(@as(u32, 4), c_view.throttled_windows);
    try testing.expectEqual(@as(u64, 17), c_view.stage2_faults);
    try testing.expectEqual(@as(u64, 9), c_view.mmio_traps);

    // 3. Top-level VM sees NO_PARENT_CID and has_parent == 0.
    info.handleGetInfo(&r_vc, &ctx, g, guest.CID_SELF, 0x8000_0000, ginfo_sz);
    const r_self = try g.space.readGuestStruct(
        interface.GuestInfo,
        0x8000_0000,
    );
    try testing.expectEqual(@as(u8, 0), r_self.has_parent);
    try testing.expectEqual(interface.NO_PARENT_CID, r_self.parent_id);

    // 4. Child CID >= 256 preserves full u32 assigned_cid without truncation.
    g.freeChildHandle(child);
    const saved = g.child_static_handles;
    g.child_static_handles = @splat(g);
    g.next_dynamic_handle = 255; // handle_idx 255 -> CID 257.
    const hi_cid = try g.allocChildHandle(child);
    g.child_static_handles = saved;
    try testing.expectEqual(@as(usize, 257), hi_cid);
    info.handleGetInfo(&r_vc, &ctx, g, hi_cid, 0x8000_0000, ginfo_sz);
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);
    const hi_v = try g.space.readGuestStruct(interface.GuestInfo, 0x8000_0000);
    try testing.expectEqual(@as(u32, 257), hi_v.assigned_cid);
}

test "DSX-073: GET_HV_INFO & SEAL_CHARTER(0) close covert channels" {
    const t = std.testing;
    const alloc = t.allocator;
    guest.quota_mod.resetGuestManagerForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    var phys = try physmem.initForTest(alloc, 128);
    defer phys.deinit();

    const rw = sv39x4.PTEFlags.leaf_rw_user;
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
    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();
    const pr = try physmem.allocPage();
    try root.space.map(0x8000_0000, pr, physmem.PageSize, rw);
    physmem.decrementPageRef(pr);
    const pc = try physmem.allocPage();
    try child.space.map(0xe000_0000, pc, physmem.PageSize, rw);
    physmem.decrementPageRef(pc);

    var r_vc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var c_vc = vcore.VirtualCore.init(0, child, 0xe000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0_i = @backingInt(arch.Register.a0);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    const hv_sz = @sizeOf(interface.HypervisorInfo);

    // Root sees host RAM metrics; build_desc never leaks user@hostname.
    info.handleGetHvInfo(&r_vc, &ctx, root, 0x8000_0000, hv_sz);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    const r_hv = try root.space.readGuestStruct(
        interface.HypervisorInfo,
        0x8000_0000,
    );
    try t.expect(r_hv.host_total_ram_kb > 0 and r_hv.host_free_ram_kb > 0);
    try t.expect(std.mem.indexOfScalar(u8, &r_hv.build_desc, '@') == null);

    // Child leaf sees 0 for all host RAM/heap covert channels.
    info.handleGetHvInfo(&c_vc, &ctx, child, 0xe000_0000, hv_sz);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    const c_hv = try child.space.readGuestStruct(
        interface.HypervisorInfo,
        0xe000_0000,
    );
    try t.expectEqual(@as(u64, 0), c_hv.host_total_ram_kb);
    try t.expectEqual(@as(u64, 0), c_hv.host_free_ram_kb);
    try t.expectEqual(@as(u64, 0), c_hv.hv_reserved_bytes);
    try t.expectEqual(@as(u64, 0), c_hv.hv_heap_free_bytes);

    // Unprivileged leaf denied SEAL_CHARTER(a1=0) query.
    charter.handleSealCharter(&c_vc, &ctx, 0xe000_0000, 0);
    try t.expectEqual(denied, ctx[a0_i]);

    // Jailed Root denied both GET_HV_INFO and SEAL_CHARTER(a1=0).
    guest.containment_mod.setGuestContainmentMode(root, .jail);
    defer guest.containment_mod.setGuestContainmentMode(root, .normal);
    info.handleGetHvInfo(&r_vc, &ctx, root, 0x8000_0000, hv_sz);
    try t.expectEqual(denied, ctx[a0_i]);
    charter.handleSealCharter(&r_vc, &ctx, 0x8000_0000, 0);
    try t.expectEqual(denied, ctx[a0_i]);
}
