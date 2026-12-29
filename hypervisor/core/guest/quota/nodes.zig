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

pub fn loadRamNode(
    g: *const guest_mod.Guest,
    own_used: u64,
) resources.RamNode {
    const q = &g.quotas;
    return .{
        .max_pages = @atomicLoad(usize, &q.max_ram_pages, .acquire),
        .committed_pages = @atomicLoad(usize, &q.committed_ram_pages, .acquire),
        .delegated_pages = @atomicLoad(usize, &q.delegated_ram_pages, .acquire),
        .own_used_pages = own_used,
    };
}

pub fn loadVcpuNode(g: *const guest_mod.Guest) resources.VcpuNode {
    const q = &g.quotas;
    const max_v = @atomicLoad(usize, &q.max_vcpus, .acquire);
    const used_v = @atomicLoad(usize, &q.used_vcpus, .acquire);
    const own_v = g.getVcoreCount();
    return .{
        .max_vcpus = @intCast(@min(max_v, resources.MAX_GUEST_VCPUS)),
        .used_vcpus = @intCast(@min(used_v, std.math.maxInt(u32))),
        .own_vcpus = @intCast(@min(own_v, std.math.maxInt(u32))),
    };
}

pub fn loadPcpuNode(g: *const guest_mod.Guest) pcpu_mod.PcpuNode {
    const q = &g.quotas;
    return .{
        .quota_pct = @atomicLoad(u32, &q.pcpu_quota_pct, .acquire),
        .committed_pct = @atomicLoad(u32, &q.committed_pcpu_pct, .acquire),
        .delegated_pct = @atomicLoad(u32, &q.delegated_pcpu_pct, .acquire),
    };
}

pub fn storePcpuNode(g: *guest_mod.Guest, node: pcpu_mod.PcpuNode) void {
    const q = &g.quotas;
    @atomicStore(u32, &q.pcpu_quota_pct, node.quota_pct, .release);
    @atomicStore(u32, &q.committed_pcpu_pct, node.committed_pct, .release);
    @atomicStore(u32, &q.delegated_pcpu_pct, node.delegated_pct, .release);
}

pub fn loadParentRamForDelegate(
    ceil: *guest_mod.Guest,
    target: *const guest_mod.Guest,
    avail: usize,
) resources.RamNode {
    const del_ram =
        @atomicLoad(usize, &ceil.quotas.delegated_ram_pages, .acquire);
    const tgt_com =
        @atomicLoad(usize, &target.quotas.committed_ram_pages, .acquire);
    const ceil_max =
        @atomicLoad(usize, &ceil.quotas.max_ram_pages, .acquire);
    const other_del = del_ram -| tgt_com;
    const eff_own = ceil_max -| (avail +| other_del);
    return loadRamNode(ceil, eff_own);
}

pub fn loadChildRamForDelegate(
    target: *const guest_mod.Guest,
) resources.RamNode {
    const pmp_in_use: usize = if (target.space.mode == .pmp_fallback and
        target.hasAnyVcoreStarted())
        @intCast(resources.ramBytesToPages(target.space.range_size))
    else
        0;
    const cur_used = @atomicLoad(
        usize,
        &target.quotas.used_ram_pages,
        .acquire,
    );
    const ch_del = @atomicLoad(
        usize,
        &target.quotas.delegated_ram_pages,
        .acquire,
    );
    const ch_own: usize = @max(cur_used, pmp_in_use) -| ch_del;
    return loadRamNode(target, ch_own);
}

/// Promotes `standby` pCPU, RAM, and vCPU ceilings from `old_root` under
/// `old_root.quota_lock -> standby.quota_lock`.
pub fn promoteStandbyQuotas(
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
) void {
    var old_pcpu = loadPcpuNode(old_root);
    var stby_pcpu = loadPcpuNode(standby);
    pcpu_mod.promoteStandbyRoot(&old_pcpu, &stby_pcpu);
    storePcpuNode(old_root, old_pcpu);
    storePcpuNode(standby, stby_pcpu);

    const oqu = &old_root.quotas;
    const squ = &standby.quotas;
    var old_ram = loadRamNode(old_root, 0);
    var stby_ram = loadRamNode(standby, 0);
    resources.promoteStandbyRootRam(&old_ram, &stby_ram);
    @atomicStore(
        usize,
        &oqu.delegated_ram_pages,
        @intCast(old_ram.delegated_pages),
        .release,
    );
    @atomicStore(
        usize,
        &squ.max_ram_pages,
        @intCast(stby_ram.max_pages),
        .release,
    );

    var old_v = loadVcpuNode(old_root);
    var stby_v = loadVcpuNode(standby);
    resources.promoteStandbyRootVcpus(&old_v, &stby_v);
    accounting.atomicSubSatUsize(&oqu.used_vcpus, stby_v.used_vcpus);
    @atomicStore(usize, &squ.max_vcpus, stby_v.max_vcpus, .release);
}

/// Transfers `child` pCPU share onto `standby` via `pcpu_mod.reparentChild`.
pub fn reparentChildPcpu(
    standby: *guest_mod.Guest,
    child: *const guest_mod.Guest,
) u32 {
    var stby = loadPcpuNode(standby);
    const ch = loadPcpuNode(child);
    var tmp_old = pcpu_mod.initRoot();
    tmp_old.delegated_pct = ch.committed_pct;
    pcpu_mod.reparentChild(&tmp_old, &stby, &ch) catch {
        stby.delegated_pct +|= ch.committed_pct;
    };
    const dst = &standby.quotas.delegated_pcpu_pct;
    @atomicStore(u32, dst, stby.delegated_pct, .release);
    return ch.committed_pct;
}

/// Transfers `child` committed RAM onto `standby` via
/// `resources.reparentChildRam`. Caller holds `standby.quota_lock`,
/// `child.quota_lock`, and `standby.tree_lock`.
pub fn reparentChildRam(
    standby: *guest_mod.Guest,
    child: *const guest_mod.Guest,
) usize {
    const stby_own = accounting.computeParentOwnRamPagesLocked(standby);
    var stby = loadRamNode(standby, stby_own);
    const ch = loadRamNode(child, 0);
    var tmp_old = ch;
    tmp_old.delegated_pages = ch.committed_pages;
    resources.reparentChildRam(&tmp_old, &stby, &ch) catch {
        stby.delegated_pages +|= ch.committed_pages;
    };
    @atomicStore(
        usize,
        &standby.quotas.delegated_ram_pages,
        @intCast(stby.delegated_pages),
        .release,
    );
    return @intCast(ch.committed_pages);
}

/// Transfers `child` subtree vCPUs onto `standby` via
/// `resources.reparentChildVcpus`.
pub fn reparentChildVcpus(
    standby: *guest_mod.Guest,
    child: *const guest_mod.Guest,
) usize {
    var stby = loadVcpuNode(standby);
    const ch = loadVcpuNode(child);
    var tmp_old = ch;
    const transferred: usize =
        resources.reparentChildVcpus(&tmp_old, &stby, &ch) catch ch.used_vcpus;
    accounting.atomicAddUsize(&standby.quotas.used_vcpus, transferred);
    return transferred;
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

    // INV-QUO-003: Root cannot dial Steward below its 40-page grandchild floor.
    try t.expectError(
        error.AccessDenied,
        root.setQuota(.{
            .target_cid = steward.local_cid,
            .max_ram_pages = 30,
        }),
    );
    try t.expectEqual(@as(usize, 60), steward.quotas.max_ram_pages);
    // Dialing down to exactly the grandchild floor (40) succeeds.
    try root.setQuota(.{
        .target_cid = steward.local_cid,
        .max_ram_pages = 40,
    });
    try t.expectEqual(@as(usize, 40), steward.quotas.max_ram_pages);
}
