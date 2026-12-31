// Atomic snapshot/transfer adapters bridging Guest quotas with pure kernels.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../../guest.zig");
const quota_mod = @import("../quota.zig");
const accounting = @import("accounting.zig");
const pcpu_mod = @import("pcpu.zig");
const resources = @import("resources.zig");

const QuotaSet = quota_mod.QuotaSet;

pub fn loadRamNodeFromSet(q: *const QuotaSet, own_used: u64) resources.RamNode {
    return .{
        .max_pages = @atomicLoad(usize, &q.max_ram_pages, .acquire),
        .committed_pages = @atomicLoad(usize, &q.committed_ram_pages, .acquire),
        .delegated_pages = @atomicLoad(usize, &q.delegated_ram_pages, .acquire),
        .own_used_pages = own_used,
    };
}

pub fn loadRamNode(
    g: *const guest_mod.Guest,
    own_used: u64,
) resources.RamNode {
    return loadRamNodeFromSet(&g.quotas, own_used);
}

pub fn loadVcpuNodeFromSet(
    q: *const QuotaSet,
    own_v: usize,
) resources.VcpuNode {
    const max_v = @atomicLoad(usize, &q.max_vcpus, .acquire);
    const used_v = @atomicLoad(usize, &q.used_vcpus, .acquire);
    return .{
        .max_vcpus = @intCast(@min(max_v, resources.MAX_GUEST_VCPUS)),
        .used_vcpus = @intCast(@min(used_v, std.math.maxInt(u32))),
        .own_vcpus = @intCast(@min(own_v, std.math.maxInt(u32))),
    };
}

pub fn loadVcpuNode(g: *const guest_mod.Guest) resources.VcpuNode {
    return loadVcpuNodeFromSet(&g.quotas, g.getVcoreCount());
}

pub fn loadPcpuNodeFromSet(q: *const QuotaSet) pcpu_mod.PcpuNode {
    return .{
        .quota_pct = @atomicLoad(u32, &q.pcpu_quota_pct, .acquire),
        .committed_pct = @atomicLoad(u32, &q.committed_pcpu_pct, .acquire),
        .delegated_pct = @atomicLoad(u32, &q.delegated_pcpu_pct, .acquire),
    };
}

pub fn loadPcpuNode(g: *const guest_mod.Guest) pcpu_mod.PcpuNode {
    return loadPcpuNodeFromSet(&g.quotas);
}

pub fn storePcpuNodeToSet(q: *QuotaSet, node: pcpu_mod.PcpuNode) void {
    @atomicStore(u32, &q.pcpu_quota_pct, node.quota_pct, .release);
    @atomicStore(u32, &q.committed_pcpu_pct, node.committed_pct, .release);
    @atomicStore(u32, &q.delegated_pcpu_pct, node.delegated_pct, .release);
}

pub fn storePcpuNode(g: *guest_mod.Guest, node: pcpu_mod.PcpuNode) void {
    storePcpuNodeToSet(&g.quotas, node);
}

pub fn loadParentRamForDelegateFromSets(
    ceil_q: *const QuotaSet,
    target_q: *const QuotaSet,
    avail: usize,
) resources.RamNode {
    const del_ram = @atomicLoad(usize, &ceil_q.delegated_ram_pages, .acquire);
    const tgt_com = @atomicLoad(usize, &target_q.committed_ram_pages, .acquire);
    const ceil_max = @atomicLoad(usize, &ceil_q.max_ram_pages, .acquire);
    const other_del = del_ram -| tgt_com;
    const eff_own = ceil_max -| (avail +| other_del);
    return loadRamNodeFromSet(ceil_q, eff_own);
}

pub fn loadParentRamForDelegate(
    ceil: *guest_mod.Guest,
    target: *const guest_mod.Guest,
    avail: usize,
) resources.RamNode {
    return loadParentRamForDelegateFromSets(
        &ceil.quotas,
        &target.quotas,
        avail,
    );
}

pub fn loadChildRamForDelegateFromSet(
    target_q: *const QuotaSet,
    pmp_started: bool,
    range_size: usize,
) resources.RamNode {
    const pmp_in_use: usize = if (pmp_started)
        @intCast(resources.ramBytesToPages(range_size))
    else
        0;
    const cur_used = @atomicLoad(usize, &target_q.used_ram_pages, .acquire);
    const ch_del = @atomicLoad(usize, &target_q.delegated_ram_pages, .acquire);
    const ch_own: usize = @max(cur_used, pmp_in_use) -| ch_del;
    return loadRamNodeFromSet(target_q, ch_own);
}

pub fn loadChildRamForDelegate(
    target: *const guest_mod.Guest,
) resources.RamNode {
    const pmp_started = target.space.mode == .pmp_fallback and
        target.hasAnyVcoreStarted();
    return loadChildRamForDelegateFromSet(
        &target.quotas,
        pmp_started,
        target.space.range_size,
    );
}

/// Promotes `stby_q` pCPU, RAM, and vCPU ceilings from `old_q`.
pub fn promoteStandbyQuotaSets(
    old_q: *QuotaSet,
    old_own_v: usize,
    stby_q: *QuotaSet,
    stby_own_v: usize,
) void {
    var old_pcpu = loadPcpuNodeFromSet(old_q);
    var stby_pcpu = loadPcpuNodeFromSet(stby_q);
    pcpu_mod.promoteStandbyRoot(&old_pcpu, &stby_pcpu);
    storePcpuNodeToSet(old_q, old_pcpu);
    storePcpuNodeToSet(stby_q, stby_pcpu);

    var old_ram = loadRamNodeFromSet(old_q, 0);
    var stby_ram = loadRamNodeFromSet(stby_q, 0);
    resources.promoteStandbyRootRam(&old_ram, &stby_ram);
    @atomicStore(
        usize,
        &old_q.delegated_ram_pages,
        @intCast(old_ram.delegated_pages),
        .release,
    );
    @atomicStore(
        usize,
        &stby_q.max_ram_pages,
        @intCast(stby_ram.max_pages),
        .release,
    );

    var old_v = loadVcpuNodeFromSet(old_q, old_own_v);
    var stby_v = loadVcpuNodeFromSet(stby_q, stby_own_v);
    resources.promoteStandbyRootVcpus(&old_v, &stby_v);
    accounting.atomicSubSatUsize(&old_q.used_vcpus, stby_v.used_vcpus);
    @atomicStore(usize, &stby_q.max_vcpus, stby_v.max_vcpus, .release);
}

/// Promotes `standby` pCPU, RAM, and vCPU ceilings from `old_root` under
/// `old_root.quota_lock -> standby.quota_lock`.
pub fn promoteStandbyQuotas(
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
) void {
    promoteStandbyQuotaSets(
        &old_root.quotas,
        old_root.getVcoreCount(),
        &standby.quotas,
        standby.getVcoreCount(),
    );
}

pub fn reparentChildPcpuSets(
    stby_q: *QuotaSet,
    ch_q: *const QuotaSet,
) u32 {
    var stby = loadPcpuNodeFromSet(stby_q);
    const ch = loadPcpuNodeFromSet(ch_q);
    var tmp_old = pcpu_mod.initRoot();
    tmp_old.delegated_pct = ch.committed_pct;
    pcpu_mod.reparentChild(&tmp_old, &stby, &ch) catch {
        stby.delegated_pct +|= ch.committed_pct;
    };
    @atomicStore(u32, &stby_q.delegated_pcpu_pct, stby.delegated_pct, .release);
    return ch.committed_pct;
}

/// Transfers `child` pCPU share onto `standby` via `pcpu_mod.reparentChild`.
pub fn reparentChildPcpu(
    standby: *guest_mod.Guest,
    child: *const guest_mod.Guest,
) u32 {
    return reparentChildPcpuSets(&standby.quotas, &child.quotas);
}

pub fn reparentChildRamSets(
    stby_q: *QuotaSet,
    stby_own: usize,
    ch_q: *const QuotaSet,
) usize {
    var stby = loadRamNodeFromSet(stby_q, stby_own);
    const ch = loadRamNodeFromSet(ch_q, 0);
    var tmp_old = ch;
    tmp_old.delegated_pages = ch.committed_pages;
    resources.reparentChildRam(&tmp_old, &stby, &ch) catch {
        stby.delegated_pages +|= ch.committed_pages;
    };
    @atomicStore(
        usize,
        &stby_q.delegated_ram_pages,
        @intCast(stby.delegated_pages),
        .release,
    );
    return @intCast(ch.committed_pages);
}

/// Transfers `child` committed RAM onto `standby` via
/// `resources.reparentChildRam`. Caller holds `standby.quota_lock`,
/// `child.quota_lock`, and `standby.tree_lock`.
pub fn reparentChildRam(
    standby: *guest_mod.Guest,
    child: *const guest_mod.Guest,
) usize {
    const stby_own = accounting.computeParentOwnRamPagesLocked(standby);
    return reparentChildRamSets(&standby.quotas, stby_own, &child.quotas);
}

pub fn reparentChildVcpuSets(
    stby_q: *QuotaSet,
    stby_own_v: usize,
    ch_q: *const QuotaSet,
    ch_own_v: usize,
) usize {
    var stby = loadVcpuNodeFromSet(stby_q, stby_own_v);
    const ch = loadVcpuNodeFromSet(ch_q, ch_own_v);
    var tmp_old = ch;
    const transferred: usize =
        resources.reparentChildVcpus(&tmp_old, &stby, &ch) catch ch.used_vcpus;
    accounting.atomicAddUsize(&stby_q.used_vcpus, transferred);
    return transferred;
}

/// Transfers `child` subtree vCPUs onto `standby` via
/// `resources.reparentChildVcpus`.
pub fn reparentChildVcpus(
    standby: *guest_mod.Guest,
    child: *const guest_mod.Guest,
) usize {
    return reparentChildVcpuSets(
        &standby.quotas,
        standby.getVcoreCount(),
        &child.quotas,
        child.getVcoreCount(),
    );
}

test "quota/nodes: parent cannot dial child RAM below grandchild delegation" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const physmem = @import("../../physmem.zig");
    const scheduler = @import("../../scheduler.zig");
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();

    const root = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    root.quotas.max_ram_pages = 100;

    const steward = try root.createChild(false, .riscv64, 1);
    defer steward.deinit();
    try root.setQuota(.{
        .target_cid = steward.local_cid,
        .max_ram_pages = 60,
    });

    const leaf = try steward.createChild(false, .riscv64, 1);
    defer leaf.deinit();
    try steward.setQuota(.{
        .target_cid = leaf.local_cid,
        .max_ram_pages = 40,
    });
    try t.expectEqual(@as(usize, 40), steward.quotas.delegated_ram_pages);

    try t.expectError(
        error.AccessDenied,
        root.setQuota(.{
            .target_cid = steward.local_cid,
            .max_ram_pages = 30,
        }),
    );
    try t.expectEqual(@as(usize, 60), steward.quotas.max_ram_pages);
    try root.setQuota(.{
        .target_cid = steward.local_cid,
        .max_ram_pages = 40,
    });
    try t.expectEqual(@as(usize, 40), steward.quotas.max_ram_pages);
}
