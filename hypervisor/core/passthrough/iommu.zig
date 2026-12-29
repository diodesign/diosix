// RISC-V IOMMU detection, DMA isolation policy, and FDT MMIO allow/deny lists.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const debug = @import("../debug.zig");
const guest_mod = @import("../guest.zig");
const pcore = @import("../pcore.zig");
const physmem = @import("../physmem.zig");
const charter = @import("../sbi/charter.zig");
const passthrough = @import("../passthrough.zig");
pub const policy = @import("iommu/policy.zig");
pub const RoleCommitInput = policy.RoleCommitInput;
pub const RoleCommitDecision = policy.RoleCommitDecision;
pub const isDmaPolicyAllowed = policy.isDmaPolicyAllowed;
pub const evaluateGuestRoleCommit = policy.evaluateGuestRoleCommit;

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
var role_policy_lock = atomic.SpinLock.init();

fn acquireRolePolicyLock() usize {
    while (true) {
        pcore.serviceLocalStage2Shootdown();
        if (role_policy_lock.tryLock()) |flags| return flags;
        std.atomic.spinLoopHint();
    }
}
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
    const a_last = a_start +| (a_size - 1);
    const b_last = b_start +| (b_size - 1);
    return a_start <= b_last and b_start <= a_last;
}

pub fn alignMmioOutward(base: u64, size: u64) ?MmioRange {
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

fn acquireTreeRoot(g: *guest_mod.Guest) ?*guest_mod.Guest {
    if (guest_mod.loadGlobalRootVm()) |root| {
        if (root.tryAcquireRef()) return root;
    }
    if (!g.tryAcquireRef()) return null;
    var cur: *guest_mod.Guest = g;
    var depth: usize = 0;
    while (depth < 64) : (depth += 1) {
        const next = cur.acquireParent() orelse break;
        cur.releaseRef();
        cur = next;
    }
    return cur;
}

fn subtreeHasProtectedGuest(node: *guest_mod.Guest, depth: usize) bool {
    if (depth >= 32) return true;
    if (node.loadState() == .valid and
        (node.loadConfidential() or
            node.loadSteward() or
            node.loadStandbyRoot()))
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
    if (node.loadState() == .valid and node.loadDmaTrusted()) return true;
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

fn maybeWarnNoIommu() void {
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
}

/// Fail-closed gate for `DMA_TRUSTED` creation and host MMIO passthrough:
/// without a verified hardware RISC-V IOMMU, `DMA_TRUSTED` is mutually
/// exclusive with Sealed Charters and any Confidential/Steward/Standby VM.
pub fn isDmaPassthroughPermitted(caller: *guest_mod.Guest) bool {
    const hw_iommu = hostHasHardwareIommu();
    if (hw_iommu) return true;
    const charter_locked = charter.isCharterSealed() or
        charter.isSealingInProgress();
    if (!isDmaPolicyAllowed(hw_iommu, charter_locked, false)) return false;
    const root = acquireTreeRoot(caller) orelse return false;
    defer root.releaseRef();
    const has_prot = subtreeHasProtectedGuest(root, 0);
    if (!isDmaPolicyAllowed(hw_iommu, charter_locked, has_prot)) return false;
    maybeWarnNoIommu();
    return true;
}

fn hasUnisolatedDmaGuestLocked(caller: *guest_mod.Guest) bool {
    if (hostHasHardwareIommu()) return false;
    {
        const root = acquireTreeRoot(caller) orelse return true;
        defer root.releaseRef();
        if (subtreeHasDmaTrustedGuest(root, 0)) return true;
    }
    return passthrough.hasAnyMappedMmioRegions();
}

/// Returns true if an active `DMA_TRUSTED` child exists without hardware IOMMU
/// (blocking Confidential VM creation or Charter sealing to stay fail-closed).
/// Acquires `role_policy_lock` so `beginSealBarrier()` +
/// `hasUnisolatedDmaGuest()` drains any in-flight `tryCommitGuestRoles()`.
pub fn hasUnisolatedDmaGuest(caller: *guest_mod.Guest) bool {
    const s = acquireRolePolicyLock();
    defer role_policy_lock.unlock(s);
    return hasUnisolatedDmaGuestLocked(caller);
}

/// Atomically verifies `DMA_TRUSTED` vs. `CONFIDENTIAL`/Steward/Standby mutual
/// exclusion and commits role flags under `role_policy_lock` (GAP-012).
pub fn tryCommitGuestRoles(
    parent: *guest_mod.Guest,
    child: *guest_mod.Guest,
    want_dma_trusted: bool,
    want_steward: bool,
    want_standby: bool,
    want_confidential: bool,
    want_stake: bool,
) bool {
    const s = acquireRolePolicyLock();
    defer role_policy_lock.unlock(s);

    const hw_iommu = hostHasHardwareIommu();
    const charter_locked = charter.isCharterSealed() or
        charter.isSealingInProgress();
    const cur_st = child.loadSteward();
    const cur_sb = child.loadStandbyRoot();
    const cur_cf = child.loadConfidential();
    const p_has_p = parent.hasParent();
    const prelim_cf = cur_cf or cur_st or want_steward or
        cur_sb or (want_standby and !p_has_p) or want_confidential;

    const tree_prot = if (want_dma_trusted and !hw_iommu and !prelim_cf and
        !charter_locked)
    blk: {
        const root = acquireTreeRoot(parent) orelse break :blk true;
        defer root.releaseRef();
        break :blk subtreeHasProtectedGuest(root, 0);
    } else false;

    const tree_dma = if (!want_dma_trusted and prelim_cf and !hw_iommu)
        hasUnisolatedDmaGuestLocked(parent)
    else
        false;

    const dec = evaluateGuestRoleCommit(.{
        .cur_steward = cur_st,
        .cur_standby = cur_sb,
        .cur_confidential = cur_cf,
        .parent_has_parent = p_has_p,
        .want_dma_trusted = want_dma_trusted,
        .want_steward = want_steward,
        .want_standby = want_standby,
        .want_confidential = want_confidential,
        .hw_iommu_active = hw_iommu,
        .charter_sealed_or_sealing = charter_locked,
        .tree_has_protected = tree_prot,
        .tree_has_unisolated_dma = tree_dma,
    });
    if (!dec.allowed) return false;
    if (dec.eff_dma_trusted and !hw_iommu) maybeWarnNoIommu();

    child.storeDmaTrusted(dec.eff_dma_trusted);
    child.storeSteward(dec.eff_steward);
    child.storeStandbyRoot(dec.eff_standby);
    child.storeConfidential(dec.eff_confidential);
    child.storeVotingStake(child.loadVotingStake() or want_stake);
    return true;
}

test "passthrough/iommu declarations and submodule tests" {
    _ = policy;
    _ = @import("iommu/tests.zig");
    std.testing.refAllDecls(@This());
}
