// RISC-V IOMMU detection, DMA isolation policy, and FDT MMIO allow/deny lists.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const debug = @import("../debug.zig");
const guest_mod = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const charter = @import("../sbi/charter.zig");

pub const MAX_HOST_MMIO_ENTRIES: usize = 64;

// Standard RISC-V IOMMU v1.0 register offsets and capability flags.
pub const IOMMU_REG_CAP: usize = 0x00;
pub const IOMMU_REG_DDTP: usize = 0x10;
pub const IOMMU_CAP_SV39X4: u64 = 1 << 16;
pub const IOMMU_DDTP_MODE_1LVL: u64 = 2;
pub const IOMMU_DDTP_BUSY: u64 = 1 << 4;
pub const IOMMU_DDTP_PPN_SHIFT: u6 = 10;
const IOMMU_DDTP_BUSY_MAX_SPINS: usize = 100_000;

// Standard TPM 2.0 TIS MMIO aperture (always forbidden from guest passthrough).
pub const TPM_TIS_MMIO_BASE: u64 = 0xfed4_0000;
pub const TPM_TIS_MMIO_SIZE: u64 = 0x5000;

pub const MmioRange = struct {
    base: u64 = 0,
    size: u64 = 0,
};

var policy_lock = atomic.SpinLock.init();
var forbidden_mmio: [MAX_HOST_MMIO_ENTRIES]MmioRange = @splat(.{});
var forbidden_count: usize = 0;
var assignable_mmio: [MAX_HOST_MMIO_ENTRIES]MmioRange = @splat(.{});
var assignable_count: usize = 0;
var allowlist_active: bool = !builtin.is_test;

var hw_iommu_base: ?usize = null;
var hw_iommu_size: usize = 0;
var hw_iommu_active: bool = false;
var ddt_root_phys: usize = 0;
var warned_no_iommu: bool = false;

pub fn resetForTest() void {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    forbidden_mmio = @splat(.{});
    forbidden_count = 0;
    assignable_mmio = @splat(.{});
    assignable_count = 0;
    allowlist_active = false;
    hw_iommu_base = null;
    hw_iommu_size = 0;
    hw_iommu_active = false;
    ddt_root_phys = 0;
    warned_no_iommu = false;
}

pub fn rangesOverlap(
    a_start: u64,
    a_size: u64,
    b_start: u64,
    b_size: u64,
) bool {
    if (a_size == 0 or b_size == 0) return false;
    const a_end = std.math.add(u64, a_start, a_size) catch std.math.maxInt(u64);
    const b_end = std.math.add(u64, b_start, b_size) catch std.math.maxInt(u64);
    return a_start < b_end and b_start < a_end;
}

fn alignMmioOutward(base: u64, size: u64) ?MmioRange {
    if (size == 0) return null;
    const pg: u64 = physmem.PageSize;
    const ab = base & ~(pg - 1);
    const raw_end = std.math.add(u64, base, size) catch std.math.maxInt(u64);
    const max_al = std.math.maxInt(u64) - (pg - 1);
    const ae = if (raw_end > max_al)
        std.math.maxInt(u64)
    else
        (raw_end + (pg - 1)) & ~(pg - 1);
    if (ae <= ab) return null;
    return .{ .base = ab, .size = ae - ab };
}

pub fn registerHostForbiddenMmio(base: u64, size: u64) void {
    const aligned = alignMmioOutward(base, size) orelse return;
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    for (forbidden_mmio[0..forbidden_count]) |r| {
        if (r.base == aligned.base and r.size == aligned.size) return;
    }
    if (forbidden_count < MAX_HOST_MMIO_ENTRIES) {
        forbidden_mmio[forbidden_count] = aligned;
        forbidden_count += 1;
    }
}

pub fn registerAssignableMmio(base: u64, size: u64) void {
    const aligned = alignMmioOutward(base, size) orelse return;
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    allowlist_active = true;
    for (assignable_mmio[0..assignable_count]) |r| {
        if (r.base == aligned.base and r.size == aligned.size) return;
    }
    if (assignable_count < MAX_HOST_MMIO_ENTRIES) {
        assignable_mmio[assignable_count] = aligned;
        assignable_count += 1;
    }
}

/// Activates fail-closed FDT allowlist enforcement after peripheral discovery
/// completes, even when zero assignable peripherals were discovered.
pub fn activateFdtAllowlist() void {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    allowlist_active = true;
}

/// Records a discovered RISC-V IOMMU MMIO block during early FDT discovery
/// (before `physmem.init`) and always marks its registers forbidden to guests.
pub fn registerHardwareIommu(base: usize, size: usize) void {
    const eff_size: usize = @max(size, physmem.PageSize);
    registerHostForbiddenMmio(base, eff_size);
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    hw_iommu_base = base;
    hw_iommu_size = eff_size;
}

fn waitDdtpReady(ddtp_ptr: *volatile u64) bool {
    var spins: usize = 0;
    while (spins < IOMMU_DDTP_BUSY_MAX_SPINS) : (spins += 1) {
        if ((ddtp_ptr.* & IOMMU_DDTP_BUSY) == 0) return true;
        std.atomic.spinLoopHint();
    }
    return false;
}

/// Programs a fail-closed zeroed 1-level DDT after `physmem.init` completes.
/// Deliberately leaves `hw_iommu_active = false` until per-device stream-ID
/// binding is wired into `MAP_CHILD_MMIO`, keeping `DMA_TRUSTED` fail-closed.
pub fn initHardwareIommu() void {
    const base = blk: {
        const s = policy_lock.lock();
        defer policy_lock.unlock(s);
        break :blk hw_iommu_base orelse return;
    };
    if (builtin.is_test) return;

    const cap = @as(*volatile u64, @ptrFromInt(base + IOMMU_REG_CAP)).*;
    if ((cap & IOMMU_CAP_SV39X4) == 0) {
        debug.printf(
            "IOMMU: 0x{x} lacks Sv39x4 G-stage support; DMA fails closed\n",
            .{base},
        );
        return;
    }
    const ddt_page = physmem.allocPage() catch return;
    @memset(@as([*]u8, @ptrFromInt(ddt_page))[0..physmem.PageSize], 0);
    const ddtp_ptr = @as(*volatile u64, @ptrFromInt(base + IOMMU_REG_DDTP));
    if (!waitDdtpReady(ddtp_ptr)) {
        physmem.decrementPageRef(ddt_page);
        return;
    }
    const ddtp_val: u64 = ((@as(u64, ddt_page) >> 12) << IOMMU_DDTP_PPN_SHIFT) |
        IOMMU_DDTP_MODE_1LVL;
    ddtp_ptr.* = ddtp_val;
    _ = waitDdtpReady(ddtp_ptr);

    const s = policy_lock.lock();
    ddt_root_phys = ddt_page;
    hw_iommu_active = false;
    policy_lock.unlock(s);
    debug.printf(
        "IOMMU: 0x{x} fail-closed DDT active; DMA_TRUSTED gates stay strict\n",
        .{base},
    );
}

pub fn setHardwareIommuActiveForTest(active: bool) void {
    if (!builtin.is_test) @compileError("test-only helper");
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    hw_iommu_active = active;
}

pub fn hostHasHardwareIommu() bool {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    return hw_iommu_active;
}

pub fn overlapsRegisteredForbidden(host_pa: u64, size: u64) bool {
    if (rangesOverlap(host_pa, size, TPM_TIS_MMIO_BASE, TPM_TIS_MMIO_SIZE)) {
        return true;
    }
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    for (forbidden_mmio[0..forbidden_count]) |r| {
        if (rangesOverlap(host_pa, size, r.base, r.size)) return true;
    }
    if (hw_iommu_base) |ib| {
        if (rangesOverlap(host_pa, size, ib, hw_iommu_size)) return true;
    }
    return false;
}

/// When FDT discovery populated an explicit assignable peripheral allowlist,
/// verifies `[host_pa, host_pa + size)` lies wholly within an allowed range.
pub fn isAllowedByFdtAllowlist(host_pa: u64, size: u64) bool {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    if (!allowlist_active) return true;
    const end = std.math.add(u64, host_pa, size) catch return false;
    for (assignable_mmio[0..assignable_count]) |r| {
        const r_end = std.math.add(u64, r.base, r.size) catch continue;
        if (host_pa >= r.base and end <= r_end) return true;
    }
    return false;
}

fn findTreeRoot(g: *guest_mod.Guest) *guest_mod.Guest {
    var cur = g;
    var depth: usize = 0;
    while (depth < 64) : (depth += 1) {
        cur = cur.loadParent() orelse break;
    }
    return cur;
}

fn subtreeHasProtectedGuest(node: *guest_mod.Guest, depth: usize) bool {
    if (depth >= 32) return true;
    if (node.loadState() == .valid and
        (node.is_confidential or node.is_steward or node.is_standby_root))
    {
        return true;
    }
    var children_buf: [64]*guest_mod.Guest = undefined;
    var cnt: usize = 0;
    var overflow = false;
    {
        const s = node.tree_lock.lock();
        defer node.tree_lock.unlock(s);
        var it = node.children.start;
        while (it) |n| : (it = n.next) {
            if (cnt >= children_buf.len) {
                overflow = true;
                break;
            }
            if (n.contents.tryAcquireRef()) {
                children_buf[cnt] = n.contents;
                cnt += 1;
            }
        }
    }
    var found = overflow;
    for (children_buf[0..cnt]) |ch| {
        defer ch.releaseRef();
        if (!found and subtreeHasProtectedGuest(ch, depth + 1)) found = true;
    }
    return found;
}

fn subtreeHasDmaTrustedGuest(node: *guest_mod.Guest, depth: usize) bool {
    if (depth >= 32) return true;
    if (node.loadState() == .valid and node.is_dma_trusted) return true;
    var children_buf: [64]*guest_mod.Guest = undefined;
    var cnt: usize = 0;
    var overflow = false;
    {
        const s = node.tree_lock.lock();
        defer node.tree_lock.unlock(s);
        var it = node.children.start;
        while (it) |n| : (it = n.next) {
            if (cnt >= children_buf.len) {
                overflow = true;
                break;
            }
            if (n.contents.tryAcquireRef()) {
                children_buf[cnt] = n.contents;
                cnt += 1;
            }
        }
    }
    var found = overflow;
    for (children_buf[0..cnt]) |ch| {
        defer ch.releaseRef();
        if (!found and subtreeHasDmaTrustedGuest(ch, depth + 1)) found = true;
    }
    return found;
}

/// Fail-closed gate for `DMA_TRUSTED` creation and host MMIO passthrough:
/// without a verified hardware RISC-V IOMMU, `DMA_TRUSTED` is mutually
/// exclusive with Sealed Charters and any Confidential/Steward/Standby VM.
pub fn isDmaPassthroughPermitted(caller: *guest_mod.Guest) bool {
    if (hostHasHardwareIommu()) return true;
    if (charter.isCharterSealed()) return false;
    const root = guest_mod.loadGlobalRootVm() orelse findTreeRoot(caller);
    if (subtreeHasProtectedGuest(root, 0)) return false;
    const s = policy_lock.lock();
    const should_warn = !warned_no_iommu;
    warned_no_iommu = true;
    policy_lock.unlock(s);
    if (should_warn and !builtin.is_test) {
        debug.printf(
            "WARN: No hardware RISC-V IOMMU active; DMA_TRUSTED mode " ++
                "disallows Confidential VMs and Sealed Charters.\n",
            .{},
        );
    }
    return true;
}

/// Returns true if an active `DMA_TRUSTED` child exists without hardware IOMMU
/// (blocking Confidential VM creation or Charter sealing to stay fail-closed).
pub fn hasUnisolatedDmaGuest(caller: *guest_mod.Guest) bool {
    if (hostHasHardwareIommu()) return false;
    const root = guest_mod.loadGlobalRootVm() orelse findTreeRoot(caller);
    return subtreeHasDmaTrustedGuest(root, 0);
}

test "DSX-005: forbidden ECAM/TPM/syscon/IOMMU & non-IOMMU mutual exclusion" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const dt = @import("../dt.zig");
    const boot_policy = @import("../boot/policy.zig");
    const passthrough = @import("../passthrough.zig");
    const vcore = @import("../vcore.zig");
    const sbi_core = @import("../sbi.zig");
    const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
    const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
    const interface = @import("interface").sbi;

    passthrough.resetForTest();
    defer passthrough.resetForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    // 1. Discover ECAM/IOMMU/syscon via FDT.
    const tree = try dt.DeviceTree.init(alloc);
    defer tree.deinit();
    const P = dt.DeviceTreeProperty;
    try tree.editProperty("/soc", "#address-cells", try P.fromU32(alloc, 2));
    try tree.editProperty("/soc", "#size-cells", try P.fromU32(alloc, 2));
    try tree.editProperty(
        "/soc/pcie@30000000",
        "compatible",
        try P.fromText(alloc, "pci-host-ecam-generic"),
    );
    try tree.editProperty(
        "/soc/pcie@30000000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x3000_0000, 0x1000_0000 }),
    );
    try tree.editProperty(
        "/soc/iommu@20000000",
        "compatible",
        try P.fromText(alloc, "riscv,iommu"),
    );
    try tree.editProperty(
        "/soc/iommu@20000000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x2000_0000, 0x1000 }),
    );
    try tree.editProperty(
        "/soc/syscon@100000",
        "compatible",
        try P.fromText(alloc, "syscon"),
    );
    try tree.editProperty(
        "/soc/syscon@100000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x10_0000, 0x1000 }),
    );
    try tree.editProperty(
        "/soc/iopmp@21000000",
        "compatible",
        try P.fromText(alloc, "riscv,iopmp"),
    );
    try tree.editProperty(
        "/soc/iopmp@21000000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x2100_0000, 0x1000 }),
    );
    try tree.editProperty(
        "/soc/net@60000000",
        "compatible",
        try P.fromText(alloc, "virtio,mmio"),
    );
    try tree.editProperty(
        "/soc/net@60000000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x6000_0000, 0x1000 }),
    );
    const saved_iommu = riscv.iommu_base;
    defer {
        riscv.iommu_base = saved_iommu;
        sv39x4.policy.resetHostMmioDenylist();
    }
    try boot_policy.discoverHostPeripherals(tree);
    initHardwareIommu();
    // IOPMP must never overwrite riscv.iommu_base or activate hw_iommu_active.
    try t.expectEqual(@as(?usize, 0x2000_0000), riscv.iommu_base);
    try t.expect(!hostHasHardwareIommu());

    // 2. Reject RW and RO passthrough to PCIe ECAM, TPM, syscon, IOMMU,
    // IOPMP, and any unlisted MMIO address (fail-closed FDT allowlist).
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
    const pg = try physmem.allocPage();
    try root.space.map(
        0x8000_0000,
        pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(pg);
    var rvc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var tctx: riscv.ThreadContext = @splat(0);
    const dma_child = try root.createChild(false, .riscv64, 1);
    defer dma_child.deinit();
    dma_child.is_dma_trusted = true;

    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    const forbidden_addrs = [_]u64{
        0x3000_0000, // PCIe ECAM
        TPM_TIS_MMIO_BASE, // TPM 2.0 TIS
        0x10_0000, // syscon
        0x2000_0000, // RISC-V IOMMU control registers
        0x2100_0000, // RISC-V IOPMP control registers
        0x7000_0000, // Unlisted MMIO (blocked by FDT allowlist)
    };
    for (forbidden_addrs) |pa| {
        for ([_]u64{
            interface.MmioPassFlags.DMA_TRUSTED,
            interface.MmioPassFlags.READ_ONLY,
        }) |fl| {
            try root.space.writeGuestStruct(
                interface.MapChildMmioArgs,
                0x8000_0000,
                .{
                    .child_id = dma_child.local_cid,
                    .host_pa = pa,
                    .child_gpa = 0x5000_0000,
                    .size = 0x1000,
                    .flags = fl,
                },
            );
            passthrough.handleMapChildMmio(&rvc, &tctx, 0x8000_0000);
            try t.expectEqual(denied, tctx[sbi_core.A0_REG]);
        }
    }

    // 3. Without hardware IOMMU, DMA_TRUSTED is mutually exclusive with
    // Confidential VMs and Sealed Charters (fail closed).
    const conf = try root.createChild(false, .riscv64, 1);
    defer conf.deinit();
    conf.is_confidential = true;
    try t.expect(!isDmaPassthroughPermitted(root));
    try root.space.writeGuestStruct(interface.MapChildMmioArgs, 0x8000_0000, .{
        .child_id = dma_child.local_cid,
        .host_pa = 0x6000_0000,
        .child_gpa = 0x6000_0000,
        .size = 0x1000,
        .flags = interface.MmioPassFlags.DMA_TRUSTED,
    });
    passthrough.handleMapChildMmio(&rvc, &tctx, 0x8000_0000);
    try t.expectEqual(denied, tctx[sbi_core.A0_REG]);

    // When hardware IOMMU IS active, DMA_TRUSTED + Confidential co-exist while
    // IOMMU MMIO itself remains forbidden.
    setHardwareIommuActiveForTest(true);
    try t.expect(isDmaPassthroughPermitted(root));
    passthrough.handleMapChildMmio(&rvc, &tctx, 0x8000_0000);
    try t.expectEqual(@as(usize, 0), tctx[sbi_core.A0_REG]);
}
