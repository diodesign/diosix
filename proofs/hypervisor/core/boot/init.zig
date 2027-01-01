// Formal verification proofs for boot CPU initialization phase ordering,
// failure rollback, and lock discipline (`hypervisor/core/boot.zig` and
// `hypervisor/core/boot/init.zig`, INV-BOOT-003).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const boot = hv.boot;
const boot_init = hv.boot_init;
const physmem = hv.physmem;
const guest = hv.guest;
const pcore = hv.pcore;
const sv39x4 = hv.sv39x4;
const sbi_iface = @import("interface").sbi;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockTree = struct { tag: u32 = 0x54524545 };
const MockRoot = struct { quotas: guest.QuotaSet = .{} };

const MockState = struct {
    fail_stage: u4 = 0,
    guest_arch: guest.TargetArch = .riscv64,
    host_cpus: usize = 2,
    hpa_base: usize = 0x8000_0000,
    ram_size: usize = 128 * 1024 * 1024,
    free_pool: usize = 64 * 1024 * 1024,
    timer_hz: u32 = 10_000_000,
    dtb_len: usize = 4096,
    entry_point: usize = 0x8020_0000,
    elf_inverted: bool = false,

    expected_cpu_count: usize = 1,
    expected_ctx: ?*boot.SystemContext = null,

    stage: u8 = 0,
    tree_live: u8 = 0,
    root_live: u8 = 0,
    dtb_slice_live: u8 = 0,
    vcore_added: usize = 0,
    quotas_requested: bool = false,
    free_pool_read: bool = false,
    last_vcore_emulated: bool = false,
    last_gpa_base: usize = 0,
    last_dtb_gpa: usize = 0,
    last_status_hz: u64 = 0,
    boot_vcore_started: bool = false,
    attached_ctx: bool = false,
    published_global_root: bool = false,
};

var mock_tree: MockTree = .{};
var mock_root: MockRoot = .{};
var mock_dtb_buf: [16]u8 = @splat(0);
var mock_state: MockState = .{};

const MockBootOps = struct {
    pub const TreeHandle = *MockTree;
    pub const RootHandle = *MockRoot;

    fn advance(min_prev: u8, next: u8) void {
        ziguard.assert(
            mock_state.stage == min_prev,
            "INV-BOOT-003: strict monotonic boot phase ordering",
        );
        mock_state.stage = next;
    }

    pub fn printBanner() void {
        advance(0, 1);
    }
    pub fn parseDtb(_: std.mem.Allocator, _: [*]u8) !*MockTree {
        advance(1, 2);
        if (mock_state.fail_stage == 1) return error.BadMagic;
        mock_state.tree_live += 1;
        return &mock_tree;
    }
    pub fn deinitTree(t: *MockTree) void {
        ziguard.assert(
            t == &mock_tree and mock_state.tree_live == 1,
            "INV-BOOT-003: deinitTree frees live tree exactly once",
        );
        mock_state.tree_live -= 1;
    }
    pub fn discoverHostPeripherals(t: *MockTree) !void {
        ziguard.assert(t == &mock_tree, "INV-BOOT-003: tree forwarded");
        advance(2, 3);
        if (mock_state.fail_stage == 2) return error.PeripheralFailure;
    }
    pub fn countCpus(t: *MockTree) usize {
        ziguard.assert(t == &mock_tree, "INV-BOOT-003: tree forwarded");
        return mock_state.host_cpus;
    }
    pub fn selectRootRam(t: *MockTree) !physmem.Region {
        ziguard.assert(t == &mock_tree, "INV-BOOT-003: tree forwarded");
        advance(3, 4);
        if (mock_state.fail_stage == 3) return error.OutOfMemory;
        return .{ .base = mock_state.hpa_base, .size = mock_state.ram_size };
    }
    pub fn auditCpuFeatures() !void {
        advance(4, 5);
        if (mock_state.fail_stage == 4) return error.UnsupportedCpu;
    }
    pub fn initEntropyAndDrivers(_: *MockTree) void {
        advance(5, 6);
    }
    pub fn initPhysmemAndIommu(_: *MockTree, region: physmem.Region) !void {
        ziguard.assert(
            region.base == mock_state.hpa_base and
                region.size == mock_state.ram_size,
            "INV-BOOT-003: selected RAM region forwarded to physmem.init",
        );
        advance(6, 7);
        if (mock_state.fail_stage == 5) return error.PhysmemFailure;
    }
    pub fn logHardware(_: usize) void {}
    pub fn initScheduler() void {
        advance(7, 8);
    }
    pub fn getRootElfBounds() struct { start: usize, end: usize } {
        return if (mock_state.elf_inverted)
            .{ .start = 0x2000, .end = 0x1000 }
        else
            .{ .start = 0x1000, .end = 0x2000 };
    }
    pub fn detectArch(elf_start: usize, elf_size: usize) !guest.TargetArch {
        ziguard.assert(
            elf_start == 0x1000 and elf_size == 0x1000,
            "INV-BOOT-003: checked ELF span forwarded to detectArch",
        );
        advance(8, 9);
        if (mock_state.fail_stage == 6) return error.InvalidElf;
        return mock_state.guest_arch;
    }
    pub fn createRootGuest(
        _: std.mem.Allocator,
        gpa_base: usize,
        hpa_base: usize,
        ram_size: usize,
        arch: guest.TargetArch,
    ) !*MockRoot {
        ziguard.assert(
            gpa_base == boot_init.selectRootVmGpaBase(hpa_base) and
                hpa_base == mock_state.hpa_base and
                ram_size == mock_state.ram_size and
                arch == mock_state.guest_arch,
            "INV-BOOT-003: createRootGuest receives exact GPA/HPA/size/arch",
        );
        advance(9, 10);
        if (mock_state.fail_stage == 7) return error.OutOfMemory;
        mock_state.last_gpa_base = gpa_base;
        mock_root = .{};
        mock_state.root_live += 1;
        return &mock_root;
    }
    pub fn deinitRootGuest(r: *MockRoot) void {
        ziguard.assert(
            r == &mock_root and mock_state.root_live == 1,
            "INV-BOOT-003: deinitRootGuest frees live root exactly once",
        );
        mock_state.root_live -= 1;
    }
    pub fn zeroAndMapRootRam(
        r: *MockRoot,
        gpa_base: usize,
        hpa_base: usize,
        ram_size: usize,
    ) !void {
        ziguard.assert(
            r == &mock_root and gpa_base == mock_state.last_gpa_base and
                hpa_base == mock_state.hpa_base and
                ram_size == mock_state.ram_size,
            "INV-BOOT-003: zeroAndMapRootRam receives exact mapping args",
        );
        advance(10, 11);
        if (mock_state.fail_stage == 8) return error.OutOfMemory;
    }
    pub fn loadRootElf(
        r: *MockRoot,
        elf_start: usize,
        elf_size: usize,
    ) !usize {
        ziguard.assert(
            r == &mock_root and elf_start == 0x1000 and elf_size == 0x1000,
            "INV-BOOT-003: loadRootElf receives exact root & checked ELF span",
        );
        advance(11, 12);
        if (mock_state.fail_stage == 9) return error.InvalidElf;
        return mock_state.entry_point;
    }
    pub fn readSanitizedBootargs(_: *MockTree, _: []u8) []const u8 {
        return "diosix.mode=live";
    }
    pub fn buildGuestDtb(
        _: std.mem.Allocator,
        tree: *MockTree,
        arch: guest.TargetArch,
        gpa_base: usize,
        ram_size: usize,
        cpu_count: usize,
        bootargs: []const u8,
        hart_ids: []usize,
    ) ![]u8 {
        ziguard.assert(
            tree == &mock_tree and arch == mock_state.guest_arch and
                gpa_base == mock_state.last_gpa_base and
                ram_size == mock_state.ram_size and
                cpu_count == mock_state.expected_cpu_count and
                cpu_count >= 1 and cpu_count <= pcore.TABLE_ROWS and
                std.mem.eql(u8, bootargs, "diosix.mode=live") and
                hart_ids.len == pcore.TABLE_ROWS and hart_ids[0] == 0 and
                hart_ids[cpu_count - 1] == cpu_count - 1,
            "INV-BOOT-003: buildGuestDtb receives exact tree/arch/mem/args/ids",
        );
        advance(12, 13);
        if (mock_state.fail_stage == 10) return error.OutOfMemory;
        mock_state.dtb_slice_live += 1;
        return @as([*]u8, &mock_dtb_buf)[0..mock_state.dtb_len];
    }
    pub fn freeGuestDtb(_: std.mem.Allocator, _: []u8) void {
        ziguard.assert(
            mock_state.dtb_slice_live == 1,
            "INV-BOOT-003: guest DTB slice freed exactly once",
        );
        mock_state.dtb_slice_live -= 1;
    }
    pub fn mapAndCopyGuestDtb(
        r: *MockRoot,
        dtb_gpa: usize,
        slice: []const u8,
    ) !void {
        ziguard.assert(
            r == &mock_root and slice.len == mock_state.dtb_len,
            "INV-BOOT-003: DTB slice forwarded to mapAndCopyGuestDtb",
        );
        advance(13, 14);
        if (mock_state.fail_stage == 11) return error.OutOfMemory;
        mock_state.last_dtb_gpa = dtb_gpa;
    }
    pub fn readTimerFreqHz(_: *MockTree) u32 {
        return mock_state.timer_hz;
    }
    pub fn initStatus(timer_freq: u64) void {
        advance(14, 15);
        mock_state.last_status_hz = timer_freq;
    }
    pub fn addAndInitVcore(
        r: *MockRoot,
        vcore_id: usize,
        entry_point: usize,
        dtb_gpa: usize,
        is_emulated: bool,
    ) !void {
        ziguard.assert(
            mock_state.stage == 15 and !mock_state.quotas_requested and
                !mock_state.boot_vcore_started and
                r == &mock_root and vcore_id == mock_state.vcore_added and
                entry_point == mock_state.entry_point and
                dtb_gpa == mock_state.last_dtb_gpa and
                is_emulated == (mock_state.guest_arch != .riscv64),
            "INV-BOOT-003: addAndInitVcore ordered before quotas & start",
        );
        if (mock_state.fail_stage == 12) return error.OutOfMemory;
        if (mock_state.fail_stage == 13 and vcore_id == 1) {
            return error.OutOfMemory;
        }
        mock_state.vcore_added += 1;
        mock_state.last_vcore_emulated = is_emulated;
    }
    pub fn getFreePoolBytes() usize {
        ziguard.assert(
            mock_state.stage == 15 and
                mock_state.vcore_added == mock_state.expected_cpu_count and
                !mock_state.boot_vcore_started,
            "INV-BOOT-003: free pool read after vCores, before startBootVcore",
        );
        mock_state.free_pool_read = true;
        return mock_state.free_pool;
    }
    pub fn rootQuotas(r: *MockRoot) *guest.QuotaSet {
        ziguard.assert(
            r == &mock_root and mock_state.stage == 15 and
                mock_state.vcore_added == mock_state.expected_cpu_count and
                !mock_state.boot_vcore_started,
            "INV-BOOT-003: configureRootQuotas runs after all vCores",
        );
        mock_state.quotas_requested = true;
        return &r.quotas;
    }
    pub fn startBootVcore(r: *MockRoot) void {
        const self_pages = mock_state.ram_size / physmem.PageSize;
        const free_pages = mock_state.free_pool / physmem.PageSize;
        ziguard.assert(
            r == &mock_root and mock_state.quotas_requested and
                mock_state.free_pool_read and
                mock_root.quotas.max_ram_pages == self_pages +| free_pages and
                mock_root.quotas.used_ram_pages == self_pages and
                mock_root.quotas.max_vcpus == sbi_iface.MAX_GUEST_VCPUS and
                mock_root.quotas.used_vcpus == mock_state.expected_cpu_count and
                mock_root.quotas.pcpu_quota_pct == 100 and
                mock_root.quotas.delegated_pcpu_pct == 0,
            "INV-BOOT-003: quotas configured exact before startBootVcore",
        );
        advance(15, 16);
        mock_state.boot_vcore_started = true;
    }
    pub fn logRootStarted(
        _: guest.TargetArch,
        _: usize,
        _: usize,
        _: usize,
        _: usize,
    ) void {}
    pub fn attachToSystemContext(
        ctx: *boot.SystemContext,
        tree: *MockTree,
        r: *MockRoot,
    ) void {
        ziguard.assert(
            mock_state.expected_ctx != null and
                ctx == mock_state.expected_ctx.? and
                tree == &mock_tree and r == &mock_root,
            "INV-BOOT-003: attachToSystemContext gets exact ctx/tree/root",
        );
        advance(16, 17);
        mock_state.attached_ctx = true;
    }
    pub fn publishGlobalRootVm(r: *MockRoot) void {
        ziguard.assert(r == &mock_root, "INV-BOOT-003: root forwarded");
        advance(17, 18);
        mock_state.published_global_root = true;
    }
};

const CtxAlloc = struct {
    slot: boot.SystemContext = .{ .device_tree = null, .root_vm = null },
    live: bool = false,
    fail: bool = false,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocator(self: *CtxAlloc) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn allocFn(
        ctx: *anyopaque,
        len: usize,
        _: std.mem.Alignment,
        _: usize,
    ) ?[*]u8 {
        const self: *CtxAlloc = @ptrCast(@alignCast(ctx));
        if (self.fail or self.live or len > @sizeOf(boot.SystemContext)) {
            return null;
        }
        self.live = true;
        mock_state.expected_ctx = &self.slot;
        return @ptrCast(&self.slot);
    }

    fn resizeFn(
        _: *anyopaque,
        _: []u8,
        _: std.mem.Alignment,
        _: usize,
        _: usize,
    ) bool {
        return false;
    }

    fn remapFn(
        _: *anyopaque,
        _: []u8,
        _: std.mem.Alignment,
        _: usize,
        _: usize,
    ) ?[*]u8 {
        return null;
    }

    fn freeFn(
        ctx: *anyopaque,
        memory: []u8,
        _: std.mem.Alignment,
        _: usize,
    ) void {
        if (memory.len == 0) return;
        const self: *CtxAlloc = @ptrCast(@alignCast(ctx));
        ziguard.assert(
            self.live and memory.ptr == @as([*]u8, @ptrCast(&self.slot)),
            "INV-BOOT-003: SystemContext destroyed exactly once on rollback",
        );
        self.live = false;
    }
};

pub export fn proof_boot_cpu_init_ordering_and_rollback() void {
    hal.proof.initHavoc();

    mock_state = .{};
    mock_state.fail_stage = ziguard.anyRange(u4, 0, 13);
    mock_state.guest_arch = if (ziguard.any(bool)) .riscv32 else .riscv64;
    mock_state.host_cpus = ziguard.anyRange(usize, 0, 3);
    const exp_cpus = @min(
        boot.computeRootVmVcpuCount(mock_state.host_cpus),
        pcore.TABLE_ROWS,
    );
    mock_state.expected_cpu_count = exp_cpus;
    mock_state.hpa_base = if (ziguard.any(bool))
        sv39x4.MAX_GPA + 0x1000
    else
        0x8000_0000;
    mock_state.timer_hz = if (ziguard.any(bool)) 0 else 10_000_000;
    mock_state.elf_inverted = ziguard.any(bool);
    mock_state.dtb_len = if (ziguard.any(bool))
        boot.GUEST_DTB_TAIL_RESERVE_BYTES + 1
    else
        4096;

    var ctx_alloc = CtxAlloc{ .fail = ziguard.any(bool) };
    const alloc = ctx_alloc.allocator();
    var dummy_dtb: [8]u8 = @splat(0);

    const fail_vcore_partial =
        (mock_state.fail_stage == 13 and exp_cpus >= 2);
    const expect_ok = !ctx_alloc.fail and
        ((mock_state.fail_stage == 0) or
            (mock_state.fail_stage == 13 and exp_cpus < 2)) and
        !mock_state.elf_inverted and
        (mock_state.dtb_len <= boot.GUEST_DTB_TAIL_RESERVE_BYTES);

    const res = boot_init.bootCpuInitWith(MockBootOps, alloc, &dummy_dtb);

    // Lock must ALWAYS be released regardless of success or failure.
    hal.proof.assertQuiescent();

    const guard = boot.system_ctx_locked.acquire();
    const published_ctx = guard.get().*;
    guard.get().* = null;
    guard.release();

    if (res) |_| {
        const exp_hz: u32 = if (mock_state.timer_hz > 0)
            mock_state.timer_hz
        else
            sbi_iface.HOST_TIMER_FREQ_HZ;
        ziguard.assert(
            expect_ok and published_ctx != null and ctx_alloc.live and
                mock_state.stage == 18 and
                mock_state.tree_live == 1 and
                mock_state.root_live == 1 and
                mock_state.dtb_slice_live == 0 and
                mock_state.vcore_added == exp_cpus and
                mock_state.boot_vcore_started and
                mock_state.attached_ctx and
                mock_state.published_global_root and
                mock_state.last_status_hz == @as(u64, exp_hz) and
                boot.getHostTimerFreqHz() == exp_hz,
            "INV-BOOT-003: successful boot completes all 18 phases cleanly",
        );
    } else |_| {
        ziguard.assert(
            !expect_ok and published_ctx == null and !ctx_alloc.live and
                mock_state.tree_live == 0 and
                mock_state.root_live == 0 and
                mock_state.dtb_slice_live == 0 and
                !mock_state.boot_vcore_started and
                !mock_state.attached_ctx and
                !mock_state.published_global_root,
            "INV-BOOT-003: failed boot rolls back all state with zero leaks",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(expect_ok and mock_state.guest_arch == .riscv64);
    ziguard.cover(expect_ok and mock_state.guest_arch == .riscv32);
    ziguard.cover(mock_state.fail_stage == 12);
    ziguard.cover(fail_vcore_partial and mock_state.vcore_added == 1);
    ziguard.cover(mock_state.elf_inverted);
    ziguard.cover(mock_state.dtb_len > boot.GUEST_DTB_TAIL_RESERVE_BYTES);
    ziguard.cover(ctx_alloc.fail);
}
