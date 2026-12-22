// Diosix SBI guest and hypervisor telemetry query handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const pcore = @import("../pcore.zig");
const physmem = @import("../physmem.zig");
const boot = @import("../boot.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

extern const project_version: [*:0]const u8;
extern const git_branch: [*:0]const u8;
extern const git_revision: [*:0]const u8;
extern const build_date: [*:0]const u8;
extern const zig_version: [*:0]const u8;
extern const cpu_arch: [*:0]const u8;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

pub fn handleGetInfo(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    const is_cid = a0 < sbi_core.MAX_USER_CID_DISCRIMINATOR;
    const target_cid = if (is_cid) a0 else guest.CID_SELF;
    const info_gpa = if (is_cid) a1 else a0;
    const info_len = if (is_cid) a2 else a1;

    if (info_len != 0 and info_len < @sizeOf(interface.GuestInfo)) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (target_cid == guest.CID_PARENT) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.GET_INFO,
            target_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const tg = g.acquireGuestByCid(target_cid) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer tg.releaseRef();

    if (target_cid != guest.CID_SELF and tg.loadParent() != g) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.GET_INFO,
            target_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    const is_self = (tg == g);
    const has_parent = tg.hasParent();
    const max_u = std.math.maxInt(usize);
    const used_ram = @atomicLoad(usize, &tg.quotas.used_ram_pages, .acquire);
    const max_ram = @atomicLoad(usize, &tg.quotas.max_ram_pages, .acquire);
    const used_vcpus = @atomicLoad(usize, &tg.quotas.used_vcpus, .acquire);
    const max_vcpus = @atomicLoad(usize, &tg.quotas.max_vcpus, .acquire);
    const del_pcpu = @atomicLoad(
        u32,
        &tg.quotas.delegated_pcpu_pct,
        .acquire,
    );
    const del_ram = @atomicLoad(
        usize,
        &tg.quotas.delegated_ram_pages,
        .acquire,
    );
    const eff_ram: usize = if (tg.space.range_size > 0)
        tg.space.range_size / physmem.PageSize
    else if (!has_parent)
        sbi_core.DEFAULT_ROOT_RAM_BYTES / physmem.PageSize
    else if (used_ram > 0 and used_ram != max_u)
        used_ram
    else if (max_ram > 0 and max_ram != max_u)
        max_ram
    else
        sbi_core.DEFAULT_CHILD_RAM_BYTES / physmem.PageSize;

    const child_count = blk: {
        if (!is_self) break :blk 0;
        const s = tg.tree_lock.lock();
        defer tg.tree_lock.unlock(s);
        break :blk tg.children.count();
    };
    const vcpus = tg.getVcoreCount();
    const now = if (builtin.is_test) 0 else riscv.readTime();
    var active_ticks: u64 = 0;
    var wait_ticks: u64 = 0;
    {
        const vs = tg.vcores_lock.lock();
        defer tg.vcores_lock.unlock(vs);
        var vc_it = tg.vcores.start;
        while (vc_it) |node| : (vc_it = node.next) {
            const tvc = node.contents;
            active_ticks +|= @atomicLoad(u64, &tvc.active_ticks, .monotonic);
            wait_ticks +|= @atomicLoad(u64, &tvc.wait_ticks, .monotonic);
            const last_disp = @atomicLoad(
                u64,
                &tvc.last_dispatched_time,
                .monotonic,
            );
            if (tvc.getRunningCpu() != null and
                !@atomicLoad(bool, &tvc.wfi_blocked, .acquire) and
                last_disp > 0 and now > last_disp)
            {
                active_ticks +|= now -| last_disp;
            }
        }
    }
    const max_u32: u64 = std.math.maxInt(u32);
    const cpu_khz: u32 = @intCast(@min(active_ticks / 1_000, max_u32));
    const wait_khz: u32 = @intCast(@min(wait_ticks / 1_000, max_u32));
    const throttled = @atomicLoad(u32, &tg.quotas.throttled_windows, .acquire);
    const self_parent_id = if (has_parent)
        guest.CID_PARENT
    else
        interface.NO_PARENT_CID;
    const info = interface.GuestInfo{
        .guest_id = if (is_self) guest.CID_SELF else target_cid,
        .parent_id = if (is_self) self_parent_id else guest.CID_SELF,
        .is_trusted = if (tg.loadTrusted()) 1 else 0,
        .has_parent = if (has_parent) 1 else 0,
        .target_arch = @backingInt(tg.target_arch),
        .assigned_cid = if (is_self)
            @intCast(guest.CID_SELF)
        else
            @intCast(target_cid),
        .cpu_khz_ticks = cpu_khz,
        .vcpus = vcpus,
        .self_ram_pages = eff_ram,
        .used_vcpus = if (is_self and used_vcpus > 0)
            used_vcpus
        else
            vcpus,
        .max_vcpus = if (max_vcpus == max_u)
            guest.DEFAULT_ROOT_MAX_VCPUS
        else
            max_vcpus,
        .used_ram_pages = if (used_ram > 0 and used_ram != max_u)
            used_ram
        else if (has_parent and tg.space.mode == .pmp_fallback)
            eff_ram
        else
            0,
        .max_ram_pages = if (max_ram == max_u)
            (if (physmem.getFreeRamBytes() > 0)
                physmem.getFreeRamBytes() / physmem.PageSize
            else
                eff_ram)
        else
            max_ram,
        .child_count = child_count,
        .pcpu_quota_pct = @atomicLoad(u32, &tg.quotas.pcpu_quota_pct, .acquire),
        .delegated_pcpu_pct = if (is_self) del_pcpu else 0,
        .delegated_ram_pages = if (is_self) del_ram else 0,
        .runqueue_wait_khz_ticks = wait_khz,
        .throttled_windows = throttled,
        .stage2_faults = @atomicLoad(u64, &tg.quotas.stage2_faults, .acquire),
        .mmio_traps = @atomicLoad(u64, &tg.quotas.mmio_traps, .acquire),
    };

    g.space.writeGuestStruct(interface.GuestInfo, info_gpa, info) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

pub fn formatIsaString(
    misa: usize,
    out: *[interface.HOST_CPU_ISA_LEN]u8,
) void {
    var isa_buf: [interface.HOST_CPU_ISA_LEN - 1]u8 = undefined;
    const is_64 = (misa & arch.IsaExtension.MXL_64) != 0 or
        builtin.target.cpu.arch == .riscv64;
    const base_str = if (is_64) "RV64" else "RV32";
    @memcpy(isa_buf[0..base_str.len], base_str);
    var isa_len: usize = base_str.len;

    for ("IMAFDCSUH") |ch| {
        const bit = @as(usize, 1) << @intCast(ch - 'A');
        if ((misa & bit) != 0 and isa_len < isa_buf.len) {
            isa_buf[isa_len] = ch;
            isa_len += 1;
        }
    }
    if (isa_len == base_str.len) {
        const fallback = if (is_64) "RV64GC" else "RV32IMAFDC";
        @memcpy(out[0..fallback.len], fallback);
    } else {
        @memcpy(out[0..isa_len], isa_buf[0..isa_len]);
    }
}

fn appendSegmentsTruncated(buf: []u8, segments: []const []const u8) void {
    var pos: usize = 0;
    for (segments) |seg| {
        if (pos >= buf.len) break;
        const avail = buf.len - pos;
        const copy_len: usize = @min(avail, seg.len);
        @memcpy(buf[pos .. pos + copy_len], seg[0..copy_len]);
        pos += copy_len;
    }
}

pub fn handleGetHvInfo(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    buf_gpa: usize,
    buf_len: usize,
) void {
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.GET_HV_INFO,
            0,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (buf_len < @sizeOf(interface.HypervisorInfo)) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    var info = interface.HypervisorInfo{};
    const is_root = !g.hasParent();
    const can_see_charter = is_root or g.loadSteward() or g.loadVotingStake();

    const ver_str = std.mem.trim(u8, std.mem.span(project_version), " \t\r\n");
    const parsed_ver = sbi_core.parseVersionString(ver_str);
    info.version_major = parsed_ver.major;
    info.version_minor = parsed_ver.minor;
    info.version_patch = parsed_ver.patch;

    const rev_str = std.mem.trim(u8, std.mem.span(git_revision), " \t\r\n");
    const copy_len: usize = @min(rev_str.len, info.build_commit.len - 1);
    @memcpy(info.build_commit[0..copy_len], rev_str[0..copy_len]);

    const is_stable = (info.version_minor % 2) == 0;
    const channel = if (is_stable) "stable" else "beta";
    info.features = interface.HypervisorFeature.DYNAREC |
        interface.HypervisorFeature.VIRTIO_VSOCK;
    if (is_stable) info.features |= interface.HypervisorFeature.RELEASE_STABLE;
    if (can_see_charter and charter.isCharterSealed()) {
        info.features |= interface.HypervisorFeature.CHARTER_SEALED;
    }
    if (!builtin.is_test and riscv.hasHExtension()) {
        info.features |= interface.HypervisorFeature.HARDWARE_VIRT |
            interface.HypervisorFeature.STAGE2_PAGING;
    }

    info.host_physical_cores = riscv.getOnlineCpuCount();
    info.host_timer_freq_hz = boot.getHostTimerFreqHz();
    // DSX-073: Restrict live host RAM/heap metrics strictly to top-level Root
    // VM to eliminate cross-sibling memory-delta covert channels.
    if (is_root) {
        info.host_total_ram_kb = @intCast(physmem.getTotalRamBytes() / 1024);
        info.host_free_ram_kb = @intCast(physmem.getFreeRamBytes() / 1024);
        info.hv_reserved_bytes = @intCast(physmem.getHvRegion().size);
        info.hv_heap_free_bytes = @intCast(pcore.getTotalFreeHeapBytes());
    }

    appendSegmentsTruncated(info.build_desc[0 .. info.build_desc.len - 1], &.{
        "Version ",
        ver_str,
        " (",
        channel,
        ") ",
        std.mem.span(git_branch),
        "/",
        rev_str,
        " ",
        std.mem.span(build_date),
        " (Zig ",
        std.mem.span(zig_version),
        " ",
        std.mem.span(cpu_arch),
        ")",
    });

    formatIsaString(riscv.readMisa(), &info.host_cpu_isa);

    g.space.writeGuestStruct(interface.HypervisorInfo, buf_gpa, info) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

test "formatIsaString populates expected RISC-V ISA extensions" {
    std.testing.refAllDecls(@This());
    var out: [interface.HOST_CPU_ISA_LEN]u8 = @splat(0);
    formatIsaString(arch.IsaExtension.MXL_64 | arch.IsaExtension.gc, &out);
    const s = std.mem.sliceTo(&out, 0);
    try std.testing.expectEqualStrings("RV64IMAFDC", s);
}

test "GET_INFO enforces relative CID 1 and strict child subtree opacity" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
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
    handleGetInfo(&c_vc, &ctx, child, guest.CID_SELF, 0xe000_0000, ginfo_sz);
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
    handleGetInfo(&r_vc, &ctx, g, child.local_cid, 0x8000_0000, ginfo_sz);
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
    handleGetInfo(&r_vc, &ctx, g, guest.CID_SELF, 0x8000_0000, ginfo_sz);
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
    handleGetInfo(&r_vc, &ctx, g, hi_cid, 0x8000_0000, ginfo_sz);
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);
    const hi_v = try g.space.readGuestStruct(interface.GuestInfo, 0x8000_0000);
    try testing.expectEqual(@as(u32, 257), hi_v.assigned_cid);
}

test "DSX-073: GET_HV_INFO & SEAL_CHARTER(0) close covert channels" {
    const t = std.testing;
    const alloc = t.allocator;
    const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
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
    handleGetHvInfo(&r_vc, &ctx, root, 0x8000_0000, hv_sz);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    const r_hv = try root.space.readGuestStruct(
        interface.HypervisorInfo,
        0x8000_0000,
    );
    try t.expect(r_hv.host_total_ram_kb > 0 and r_hv.host_free_ram_kb > 0);
    try t.expect(std.mem.indexOfScalar(u8, &r_hv.build_desc, '@') == null);

    // Child leaf sees 0 for all host RAM/heap covert channels.
    handleGetHvInfo(&c_vc, &ctx, child, 0xe000_0000, hv_sz);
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
    handleGetHvInfo(&r_vc, &ctx, root, 0x8000_0000, hv_sz);
    try t.expectEqual(denied, ctx[a0_i]);
    charter.handleSealCharter(&r_vc, &ctx, 0x8000_0000, 0);
    try t.expectEqual(denied, ctx[a0_i]);
}
