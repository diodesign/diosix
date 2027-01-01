// Boot CPU initialization orchestration kernel and checked Root VM sizing.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const boot = @import("../boot.zig");
const dt = @import("../dt.zig");
const physmem = @import("../physmem.zig");
const guest = @import("../guest.zig");
const pcore = @import("../pcore.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const sbi_iface = @import("interface").sbi;

/// Selects the Root VM GPA base: identity-maps the physical base whenever it
/// fits below Sv39x4 MAX_GPA, otherwise falls back to DEFAULT_GUEST_GPA_BASE.
pub fn selectRootVmGpaBase(rootvm_hpa_base: usize) usize {
    return if (rootvm_hpa_base >= sv39x4.MAX_GPA)
        boot.DEFAULT_GUEST_GPA_BASE
    else
        rootvm_hpa_base;
}

/// Computes the checked Root VM DTB GPA, enforcing the tail reserve cap,
/// architecture offset bounds, and overflow safety.
pub fn computeGuestDtbGpa(
    guest_arch: guest.TargetArch,
    root_vm_gpa_base: usize,
    rootvm_ram_size: usize,
    dtb_len: usize,
) error{OutOfBoundsWrite}!usize {
    if (dtb_len > boot.GUEST_DTB_TAIL_RESERVE_BYTES) {
        return error.OutOfBoundsWrite;
    }
    if (guest_arch == .riscv32) {
        if (rootvm_ram_size < boot.RV32_DTB_GPA_OFFSET or
            dtb_len > rootvm_ram_size - boot.RV32_DTB_GPA_OFFSET)
        {
            return error.OutOfBoundsWrite;
        }
        const gpa = std.math.add(
            usize,
            root_vm_gpa_base,
            boot.RV32_DTB_GPA_OFFSET,
        ) catch return error.OutOfBoundsWrite;
        _ = std.math.add(usize, gpa, dtb_len) catch
            return error.OutOfBoundsWrite;
        return gpa;
    }
    if (rootvm_ram_size < boot.GUEST_DTB_TAIL_RESERVE_BYTES) {
        return error.OutOfBoundsWrite;
    }
    const tail_off = rootvm_ram_size - boot.GUEST_DTB_TAIL_RESERVE_BYTES;
    const gpa = std.math.add(usize, root_vm_gpa_base, tail_off) catch
        return error.OutOfBoundsWrite;
    _ = std.math.add(usize, gpa, dtb_len) catch
        return error.OutOfBoundsWrite;
    return gpa;
}

/// Resolves the host timer frequency from `/cpus/timebase-frequency`,
/// falling back to `sbi_iface.HOST_TIMER_FREQ_HZ` when absent or zero.
pub fn resolveHostTimerFreqHz(device_tree: *const dt.DeviceTree) u32 {
    if (device_tree.getProperty("/cpus", "timebase-frequency")) |p| {
        if (p.asU32()) |hz| {
            if (hz > 0) return hz;
        } else |_| {}
    } else |_| {}
    return sbi_iface.HOST_TIMER_FREQ_HZ;
}

/// Initializes Root VM RAM/vCPU/pCPU quotas using saturating page accounting.
pub fn configureRootQuotas(
    quotas: *guest.QuotaSet,
    rootvm_ram_size: usize,
    free_pool_bytes: usize,
    cpu_count: usize,
) void {
    const self_pages = rootvm_ram_size / physmem.PageSize;
    const free_pool_pages = free_pool_bytes / physmem.PageSize;
    quotas.max_ram_pages = self_pages +| free_pool_pages;
    quotas.used_ram_pages = self_pages;
    quotas.max_vcpus = sbi_iface.MAX_GUEST_VCPUS;
    quotas.used_vcpus = cpu_count;
    quotas.pcpu_quota_pct = 100;
    quotas.delegated_pcpu_pct = 0;
}

/// Parameterized boot CPU initialization kernel with strict phase ordering,
/// lock discipline, and complete failure rollback.
pub fn bootCpuInitWith(
    comptime Ops: type,
    cpu_allocator: std.mem.Allocator,
    dtb: [*]u8,
) !void {
    var guest_hart_ids = blk: {
        var ids: [pcore.TABLE_ROWS]usize = undefined;
        for (0..pcore.TABLE_ROWS) |i| ids[i] = i;
        break :blk ids;
    };
    Ops.printBanner();

    const system_ctx_guard = boot.system_ctx_locked.acquire();
    defer system_ctx_guard.release();

    const system_ctx_ptr = system_ctx_guard.get();
    const ctx = try cpu_allocator.create(boot.SystemContext);
    ctx.* = .{ .device_tree = null, .root_vm = null };

    var opt_tree: ?Ops.TreeHandle = null;
    var opt_root: ?Ops.RootHandle = null;

    errdefer {
        if (opt_tree) |t| Ops.deinitTree(t);
        if (opt_root) |r| Ops.deinitRootGuest(r);
        cpu_allocator.destroy(ctx);
        system_ctx_ptr.* = null;
    }

    const device_tree = try Ops.parseDtb(cpu_allocator, dtb);
    opt_tree = device_tree;

    try Ops.discoverHostPeripherals(device_tree);

    const host_cpu_count = Ops.countCpus(device_tree);
    const rootvm_region = try Ops.selectRootRam(device_tree);
    const rootvm_hpa_base = rootvm_region.base;
    const rootvm_ram_size = rootvm_region.size;

    try Ops.auditCpuFeatures();
    Ops.initEntropyAndDrivers(device_tree);
    try Ops.initPhysmemAndIommu(device_tree, rootvm_region);
    Ops.logHardware(host_cpu_count);
    Ops.initScheduler();

    const elf_bounds = Ops.getRootElfBounds();
    if (elf_bounds.end < elf_bounds.start) return error.InvalidElf;
    const rootvm_elf_size = elf_bounds.end - elf_bounds.start;
    const guest_arch = try Ops.detectArch(elf_bounds.start, rootvm_elf_size);

    const root_vm_gpa_base = selectRootVmGpaBase(rootvm_hpa_base);
    const root_vm = try Ops.createRootGuest(
        cpu_allocator,
        root_vm_gpa_base,
        rootvm_hpa_base,
        rootvm_ram_size,
        guest_arch,
    );
    opt_root = root_vm;

    try Ops.zeroAndMapRootRam(
        root_vm,
        root_vm_gpa_base,
        rootvm_hpa_base,
        rootvm_ram_size,
    );

    const entry_point = try Ops.loadRootElf(
        root_vm,
        elf_bounds.start,
        rootvm_elf_size,
    );

    const cpu_count: usize = @min(
        boot.computeRootVmVcpuCount(host_cpu_count),
        guest_hart_ids.len,
    );

    var host_bootargs_buf: [boot.MAX_HOST_BOOTARGS_LEN]u8 = undefined;
    const host_bootargs = Ops.readSanitizedBootargs(
        device_tree,
        &host_bootargs_buf,
    );

    const guest_dtb_slice = try Ops.buildGuestDtb(
        cpu_allocator,
        device_tree,
        guest_arch,
        root_vm_gpa_base,
        rootvm_ram_size,
        cpu_count,
        host_bootargs,
        &guest_hart_ids,
    );
    defer Ops.freeGuestDtb(cpu_allocator, guest_dtb_slice);

    const guest_dtb_gpa = try computeGuestDtbGpa(
        guest_arch,
        root_vm_gpa_base,
        rootvm_ram_size,
        guest_dtb_slice.len,
    );
    try Ops.mapAndCopyGuestDtb(root_vm, guest_dtb_gpa, guest_dtb_slice);

    const timer_freq = Ops.readTimerFreqHz(device_tree);
    boot.setHostTimerFreqHz(timer_freq);
    Ops.initStatus(@as(u64, boot.getHostTimerFreqHz()));

    const is_emulated = (guest_arch != .riscv64);
    for (0..cpu_count) |i| {
        try Ops.addAndInitVcore(
            root_vm,
            guest_hart_ids[i],
            entry_point,
            guest_dtb_gpa,
            is_emulated,
        );
    }

    configureRootQuotas(
        Ops.rootQuotas(root_vm),
        rootvm_ram_size,
        Ops.getFreePoolBytes(),
        cpu_count,
    );

    Ops.startBootVcore(root_vm);
    Ops.logRootStarted(
        guest_arch,
        rootvm_elf_size,
        cpu_count,
        rootvm_ram_size,
        entry_point,
    );

    Ops.attachToSystemContext(ctx, device_tree, root_vm);
    Ops.publishGlobalRootVm(root_vm);
    system_ctx_ptr.* = ctx;
}

test {
    std.testing.refAllDecls(@This());
}
