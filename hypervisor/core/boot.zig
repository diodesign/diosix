// Diosix hypervisor early boot and CPU initialization.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const debug = @import("debug.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const atomic = @import("atomic.zig");
const dt = @import("dt.zig");
const guest_dtb_builder = @import("guest/dtb.zig");
const physmem = @import("physmem.zig");
const scheduler = @import("scheduler.zig");
const guest = @import("guest.zig");
const loader = @import("loader.zig");
const pcore = @import("pcore.zig");
const sv39x4 = @import("../hardware/native/cpu/riscv64/sv39x4.zig");
const sbi = @import("sbi.zig");
const entropy = @import("sbi/entropy.zig");
const sbi_iface = @import("interface").sbi;
const emulation = @import("emulation.zig");
const drivers = @import("drivers.zig");
const passthrough = @import("passthrough.zig");
const status = @import("status.zig");
const config = @import("config");

extern const banner: [*:0]const u8;
extern const project_version: [*:0]const u8;
extern const git_branch: [*:0]const u8;
extern const git_revision: [*:0]const u8;
extern const build_date: [*:0]const u8;
extern const build_user: [*:0]const u8;
extern const build_hostname: [*:0]const u8;
extern const zig_version: [*:0]const u8;
extern const cpu_arch: [*:0]const u8;

// Root VM linker symbols.
extern const __rootvm_start: u8;
extern const __rootvm_end: u8;

pub const MIN_HOST_RAM_SIZE_BYTES: usize = 256 * 1024 * 1024;
pub const MIN_ROOT_VM_RAM_SIZE_BYTES: usize =
    @as(usize, config.root_ram_min_mb) * 1024 * 1024;
pub const MAX_ROOT_VM_RAM_SIZE_BYTES: usize =
    @as(usize, config.root_ram_max_mb) * 1024 * 1024;
pub const ROOT_RAM_HOST_DIVISOR: usize =
    @max(1, @as(usize, config.root_ram_divisor));
pub const ROOT_VM_RAM_SIZE_BYTES: usize = MAX_ROOT_VM_RAM_SIZE_BYTES;
pub const TEST_ROOT_VM_RAM_SIZE_BYTES: usize = 2 * 1024 * 1024;
pub const TEST_ROOT_VM_PAGE_ORDER: u8 = 9;
pub const DEFAULT_GUEST_GPA_BASE: usize = 0x80000000;
pub const MIN_ROOT_VM_VCPU_COUNT: usize = 1;
pub const MAX_ROOT_VM_VCPU_COUNT: usize =
    @max(1, @as(usize, config.root_vcpus_max));
pub const ROOT_VM_VCPU_COUNT: usize = MAX_ROOT_VM_VCPU_COUNT;
pub const RV32_DTB_GPA_OFFSET: usize = 0x04000000;
pub const GUEST_DTB_TAIL_RESERVE_BYTES: usize = 1024 * 1024;
pub const MAX_HOST_BOOTARGS_LEN: usize = 512;
pub const MAX_DT_DISCOVERY_DEPTH: usize = 10;

pub const policy = @import("boot/policy.zig");
pub const init_mod = @import("boot/init.zig");
pub const computeRootVmRamBytes = policy.computeRootVmRamBytes;
pub const computeRootVmVcpuCount = policy.computeRootVmVcpuCount;
pub const sanitizeBootargs = policy.sanitizeBootargs;
pub const discoverHostPeripherals = policy.discoverHostPeripherals;
pub const selectRootVmGpaBase = init_mod.selectRootVmGpaBase;
pub const computeGuestDtbGpa = init_mod.computeGuestDtbGpa;
pub const resolveHostTimerFreqHz = init_mod.resolveHostTimerFreqHz;
pub const configureRootQuotas = init_mod.configureRootQuotas;
pub const bootCpuInitWith = init_mod.bootCpuInitWith;

// Global hypervisor state and resources.
pub const SystemContext = struct {
    device_tree: ?*dt.DeviceTree,
    root_vm: ?*guest.Guest,
};

var host_timer_freq_hz =
    std.atomic.Value(u32).init(sbi_iface.HOST_TIMER_FREQ_HZ);

pub fn getHostTimerFreqHz() u32 {
    return host_timer_freq_hz.load(.acquire);
}

pub fn setHostTimerFreqHz(hz: u32) void {
    const val: u32 = if (hz > 0) hz else sbi_iface.HOST_TIMER_FREQ_HZ;
    host_timer_freq_hz.store(val, .release);
}

pub var system_ctx_locked = atomic.LockPayload(?*SystemContext).init(
    "Global system context",
    null,
);

const ProdBootOps = struct {
    pub const TreeHandle = *dt.DeviceTree;
    pub const RootHandle = *guest.Guest;

    pub fn printBanner() void {
        const ver_str =
            std.mem.trim(u8, std.mem.span(project_version), " \t\r\n");
        const parsed_ver = sbi.parseVersionString(ver_str);
        const channel = if ((parsed_ver.minor % 2) == 0) "stable" else "beta";
        debug.printf("\n{s}\n", .{banner});
        debug.printf(
            "Version {s} ({s}) {s}/{s} {s} {s}@{s} (Zig {s} {s})\n\n",
            .{
                ver_str,    channel,    git_branch,     git_revision,
                build_date, build_user, build_hostname, zig_version,
                cpu_arch,
            },
        );
    }

    pub fn parseDtb(alloc: std.mem.Allocator, dtb: [*]u8) !*dt.DeviceTree {
        const pre = try dt.DeviceTreeBlob.init(alloc, dtb);
        defer pre.deinit();
        return try pre.parse();
    }
    pub fn deinitTree(tree: *dt.DeviceTree) void {
        tree.deinit();
    }
    pub fn discoverHostPeripherals(tree: *dt.DeviceTree) !void {
        if (!builtin.is_test) try policy.discoverHostPeripherals(tree);
    }
    pub fn countCpus(tree: *dt.DeviceTree) usize {
        return tree.countCpus();
    }
    pub fn selectRootRam(tree: *dt.DeviceTree) !physmem.Region {
        if (!builtin.is_test) {
            try physmem.discoverRegions(tree);
            const sz = computeRootVmRamBytes(physmem.getDiscoveredRamBytes());
            return try physmem.findContiguousRegion(sz);
        }
        const base = try physmem.allocPageSelection(TEST_ROOT_VM_PAGE_ORDER);
        return .{ .base = base, .size = TEST_ROOT_VM_RAM_SIZE_BYTES };
    }
    pub fn auditCpuFeatures() !void {
        try riscv.auditCpuFeatures();
    }
    pub fn initEntropyAndDrivers(tree: *dt.DeviceTree) void {
        entropy.initFromHostBoot(tree);
        drivers.init();
    }
    pub fn initPhysmemAndIommu(
        tree: *dt.DeviceTree,
        region: physmem.Region,
    ) !void {
        if (!builtin.is_test) {
            try physmem.init(tree, region);
            passthrough.initHardwareIommu();
        }
    }
    pub fn logHardware(host_cpu_count: usize) void {
        debug.printf(
            "Hardware: {} pCPU(s), {} MB RAM, H={}, Smstateen={}, Sstc={}\n",
            .{
                host_cpu_count,
                physmem.getDiscoveredRamBytes() / (1024 * 1024),
                riscv.hasHExtension(),
                riscv.riscv_supports_smstateen,
                riscv.riscv_supports_sstc,
            },
        );
    }
    pub fn initScheduler() void {
        scheduler.init();
    }
    pub fn getRootElfBounds() struct { start: usize, end: usize } {
        return if (builtin.is_test)
            .{ .start = test_rootvm_start, .end = test_rootvm_end }
        else
            .{
                .start = @intFromPtr(&__rootvm_start),
                .end = @intFromPtr(&__rootvm_end),
            };
    }
    pub fn detectArch(elf_start: usize, elf_size: usize) !guest.TargetArch {
        const elf = @as([*]const u8, @ptrFromInt(elf_start))[0..elf_size];
        return try loader.Loader.detectArch(elf);
    }
    pub fn createRootGuest(
        alloc: std.mem.Allocator,
        gpa_base: usize,
        hpa_base: usize,
        ram_size: usize,
        arch: guest.TargetArch,
    ) !*guest.Guest {
        return try guest.createGuest(
            alloc,
            true,
            true,
            null,
            gpa_base,
            hpa_base,
            ram_size,
            arch,
        );
    }
    pub fn deinitRootGuest(root: *guest.Guest) void {
        root.deinit();
    }
    pub fn zeroAndMapRootRam(
        root: *guest.Guest,
        gpa_base: usize,
        hpa_base: usize,
        ram_size: usize,
    ) !void {
        @memset(@as([*]u8, @ptrFromInt(hpa_base))[0..ram_size], 0);
        if (root.space.mode == .h_paging) {
            try root.space.map(
                gpa_base,
                hpa_base,
                ram_size,
                sv39x4.PTEFlags.leaf_rwx_user,
            );
        }
    }
    pub fn loadRootElf(
        root: *guest.Guest,
        elf_start: usize,
        elf_size: usize,
    ) !usize {
        const elf = @as([*]const u8, @ptrFromInt(elf_start))[0..elf_size];
        return try loader.Loader.load(root, elf);
    }
    pub fn readSanitizedBootargs(tree: *dt.DeviceTree, buf: []u8) []const u8 {
        if (tree.getProperty("/chosen", "bootargs")) |existing_prop| {
            if (existing_prop.asText()) |txt| {
                return sanitizeBootargs(buf, txt);
            } else |_| {}
        } else |_| {}
        return "";
    }
    pub fn buildGuestDtb(
        alloc: std.mem.Allocator,
        tree: *dt.DeviceTree,
        arch: guest.TargetArch,
        gpa_base: usize,
        ram_size: usize,
        cpu_count: usize,
        bootargs: []const u8,
        hart_ids: []usize,
    ) ![]u8 {
        return try guest_dtb_builder.buildRiscvGuestDtb(
            alloc,
            tree,
            arch,
            gpa_base,
            ram_size,
            cpu_count,
            bootargs,
            hart_ids,
        );
    }
    pub fn freeGuestDtb(alloc: std.mem.Allocator, slice: []u8) void {
        alloc.free(slice);
    }
    pub fn mapAndCopyGuestDtb(
        root: *guest.Guest,
        dtb_gpa: usize,
        slice: []const u8,
    ) !void {
        const hpa = try root.space.translateGPA(dtb_gpa);
        try root.space.map(
            dtb_gpa,
            hpa,
            slice.len,
            sv39x4.PTEFlags.leaf_rwx_user,
        );
        try root.space.copyToGuest(dtb_gpa, slice);
    }
    pub fn readTimerFreqHz(tree: *dt.DeviceTree) u32 {
        return resolveHostTimerFreqHz(tree);
    }
    pub fn initStatus(timer_freq: u64) void {
        status.init(timer_freq);
    }
    pub fn addAndInitVcore(
        root: *guest.Guest,
        vcore_id: usize,
        entry_point: usize,
        dtb_gpa: usize,
        is_emulated: bool,
    ) !void {
        const vc = try root.addVcore(
            vcore_id,
            entry_point,
            dtb_gpa,
            .high,
            null,
        );
        if (is_emulated) try emulation.init(vc);
    }
    pub fn getFreePoolBytes() usize {
        return physmem.getFreeRamBytes();
    }
    pub fn rootQuotas(root: *guest.Guest) *guest.QuotaSet {
        return &root.quotas;
    }
    pub fn startBootVcore(root: *guest.Guest) void {
        if (root.vcores.start) |vc0_node| {
            vc0_node.contents.setState(.ready);
            scheduler.queue(vc0_node.contents);
        }
    }
    pub fn logRootStarted(
        arch: guest.TargetArch,
        elf_size: usize,
        cpu_count: usize,
        ram_size: usize,
        entry_point: usize,
    ) void {
        debug.printf(
            "Root VM: arch={s}, image={} KB, {} vCPU(s), {} MB RAM, " ++
                "entry=0x{x}, started\n",
            .{
                @tagName(arch),
                elf_size / 1024,
                cpu_count,
                ram_size / (1024 * 1024),
                entry_point,
            },
        );
    }
    pub fn publishGlobalRootVm(root: *guest.Guest) void {
        guest.storeGlobalRootVm(root);
    }
    pub fn attachToSystemContext(
        ctx: *SystemContext,
        tree: *dt.DeviceTree,
        root: *guest.Guest,
    ) void {
        ctx.device_tree = tree;
        ctx.root_vm = root;
    }
};

/// Core initialization logic for the boot CPU.
pub fn bootCpuInit(cpu_allocator: std.mem.Allocator, dtb: [*]u8) !void {
    return bootCpuInitWith(ProdBootOps, cpu_allocator, dtb);
}

pub var test_rootvm_start: usize = 0;
pub var test_rootvm_end: usize = 0;

test {
    _ = policy;
    _ = init_mod;
    _ = @import("boot/tests/init.zig");
    std.testing.refAllDecls(@This());
}
