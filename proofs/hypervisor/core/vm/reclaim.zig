// Formal proofs for deferred Stage-2 page reclamation (`core/vm/reclaim.zig`).
//
// Proves `ReclaimBatch.push`, `ReclaimBatch.releaseAll`, `unmapRangeSafe`,
// `unmapRangeSafeChecked`, and `unmapNonRamSafe` directly via `.proof` HAL and
// `PhysMem`: PTEs are cleared BEFORE synchronous TLB shootdown, `GuestSpace`
// lock is NOT held during shootdown, zero refs are dropped before shootdown,
// checked unmap fails closed on megapage split OOM, teardown unmap clears the
// enclosing 2 MiB leaf on split OOM, and `unmapNonRamSafe` strips non-RAM
// leaves while keeping RAM intact.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const common = @import("models").sv39x4.Platform(hv);
const hal = hv.hal;
const physmem = hv.physmem;
const window = hv.physmem_window;
const sv39x4 = hv.sv39x4;
const vm = hv.vm;
const reclaim = hv.vm_reclaim;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE = window.PAGE_SIZE;
const MEGA_SIZE = sv39x4.MEGAPAGE_SIZE;

var dummy_ctx: u8 = 0;
const dummy_vtable: std.mem.Allocator.VTable = .{
    .alloc = struct {
        fn f(_: *anyopaque, _: usize, _: std.mem.Alignment, _: usize) ?[*]u8 {
            return null;
        }
    }.f,
    .resize = struct {
        fn f(
            _: *anyopaque,
            _: []u8,
            _: std.mem.Alignment,
            _: usize,
            _: usize,
        ) bool {
            return false;
        }
    }.f,
    .remap = struct {
        fn f(
            _: *anyopaque,
            _: []u8,
            _: std.mem.Alignment,
            _: usize,
            _: usize,
        ) ?[*]u8 {
            return null;
        }
    }.f,
    .free = struct {
        fn f(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize) void {}
    }.f,
};

fn dummyAllocator() std.mem.Allocator {
    return .{ .ptr = &dummy_ctx, .vtable = &dummy_vtable };
}

var witness_space: ?*const vm.GuestSpace = null;
var witness_probe_gpa: usize = 0;
var witness_saw_unmapped: bool = false;
var witness_saw_unlocked: bool = false;
var witness_saw_zero_drops: bool = false;

fn shootdownOrderWitness() void {
    witness_saw_unlocked = (hal.proof.state.irq_depth == 0);
    witness_saw_zero_drops = (window.proof.arena.leaf_ref_drops == 0);
    if (witness_space) |sp| {
        if (sp.paging) |*pt| {
            if (pt.walkLeaf(witness_probe_gpa)) |lw| {
                witness_saw_unmapped =
                    (lw.pte & sv39x4.PTEFlags.valid) == 0;
            } else |_| {
                witness_saw_unmapped = true;
            }
        }
    }
}

fn makePagingSpace(pt: sv39x4.PageTable) vm.GuestSpace {
    return .{
        .mode = .h_paging,
        .paging = pt,
        .pmp_config = null,
        .is_trusted = true,
        .base_gpa = 0,
        .base_hpa = 0,
        .range_size = 0,
        .is_ram_allocated = false,
        .allocator = dummyAllocator(),
    };
}

pub export fn proof_reclaim_batch_capacity_and_release() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var batch = reclaim.ReclaimBatch{};
    const p0 = ziguard.anyRange(usize, 1, 4);
    const p1 = ziguard.anyRange(usize, 1, 4);
    const h0 = common.PROOF_RAM_BASE + 0x1000;
    const h1 = common.PROOF_RAM_BASE + 0x8000;

    ziguard.assert(
        batch.push(h0, p0) and batch.push(h1, p1),
        "INV-MEM-006: ReclaimBatch.push accepts entries below capacity",
    );
    ziguard.assert(
        batch.len == 2 and batch.items[0].hpa == h0 and
            batch.items[0].pages == p0 and batch.items[1].hpa == h1 and
            batch.items[1].pages == p1,
        "INV-MEM-006: ReclaimBatch stores exact (hpa, pages) entries",
    );

    // Capacity boundary: a full batch rejects pushes without overflow.
    var full = reclaim.ReclaimBatch{ .len = reclaim.RECLAIM_BATCH_CAP };
    ziguard.assert(
        !full.push(h0, 1) and full.len == reclaim.RECLAIM_BATCH_CAP,
        "INV-MEM-006: full ReclaimBatch rejects push cleanly",
    );

    batch.releaseAll();
    ziguard.assert(
        batch.len == 0 and
            window.proof.arena.leaf_ref_drops == @as(u32, @intCast(p0 + p1)),
        "INV-MEM-006: releaseAll releases exact page count and resets len",
    );
    // Repeated releaseAll is a safe no-op.
    batch.releaseAll();
    ziguard.assert(
        window.proof.arena.leaf_ref_drops == @as(u32, @intCast(p0 + p1)),
        "INV-MEM-006: empty releaseAll drops zero additional refs",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(p0 == 1 and p1 == 4);
    ziguard.cover(p0 == 4 and p1 == 1);
}

pub export fn proof_reclaim_unmap_4k_shootdown() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const g4k: usize = 0x2000;
    const h4k: usize = common.PROOF_RAM_BASE + 0x2000;
    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    pt.mapPage(g4k, h4k, sv39x4.PTEFlags.leaf_rw_user, false) catch unreachable;

    var space = makePagingSpace(pt);
    witness_space = &space;
    witness_probe_gpa = g4k;
    witness_saw_unmapped = false;
    witness_saw_unlocked = false;
    witness_saw_zero_drops = false;
    hal.proof.state.on_remote_shootdown = shootdownOrderWitness;

    reclaim.unmapRangeSafe(&space, g4k, PAGE_SIZE, 1, true);
    ziguard.assert(
        hal.proof.state.remote_shootdown_count == 1 and
            witness_saw_unlocked and witness_saw_unmapped and
            witness_saw_zero_drops,
        "INV-MEM-006: 4K unmap clears PTE & unlocks before shootdown/free",
    );
    ziguard.assert(
        window.proof.arena.leaf_ref_drops == 1,
        "INV-MEM-006: 4K RAM unmap drops exactly 1 ref after shootdown",
    );

    // Zero, overflow, and OOB ranges are safe no-ops with 0 shootdowns/drops.
    const sub = ziguard.anyRange(u8, 0, 2);
    const u_gpa: usize = switch (sub) {
        0 => g4k,
        1 => std.math.maxInt(usize) - 8,
        else => sv39x4.MAX_GPA,
    };
    const u_sz: usize = if (sub == 0) 0 else PAGE_SIZE;
    reclaim.unmapRangeSafeChecked(&space, u_gpa, u_sz, 0, false) catch
        unreachable;
    ziguard.assert(
        hal.proof.state.remote_shootdown_count == 1 and
            window.proof.arena.leaf_ref_drops == 1,
        "INV-MEM-006: zero/overflow/OOB unmap does 0 shootdowns & 0 drops",
    );

    hal.proof.state.on_remote_shootdown = null;
    witness_space = null;
    hal.proof.assertQuiescent();

    ziguard.cover(sub == 0);
    ziguard.cover(sub == 1);
    ziguard.cover(sub == 2);
}

pub export fn proof_reclaim_unmap_2m_shootdown() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const g2m: usize = 0x4000_0000;
    const h2m: usize = 0x8040_0000;
    const pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const l1_hpa = window.proof.allocTablePage() catch unreachable;
    window.proof.seedRootPte(
        pt.root_phys,
        sv39x4.getIdx(g2m, 2),
        sv39x4.hpaToPte(l1_hpa) | sv39x4.PTEFlags.valid,
    );
    window.proof.seedTablePte(
        l1_hpa,
        0,
        sv39x4.hpaToPte(h2m) | sv39x4.PTEFlags.leaf_rw_user,
    );

    const remote = ziguard.any(bool);
    var space = makePagingSpace(pt);
    witness_space = &space;
    witness_probe_gpa = g2m;
    witness_saw_unmapped = false;
    witness_saw_unlocked = false;
    witness_saw_zero_drops = false;
    hal.proof.state.on_remote_shootdown = shootdownOrderWitness;

    reclaim.unmapRangeSafe(&space, g2m, MEGA_SIZE, 2, remote);
    ziguard.assert(
        window.proof.arena.leaf_ref_drops == sv39x4.MEGAPAGE_PAGES,
        "INV-MEM-006: 2M RAM unmap drops all 512 refs after shootdown",
    );
    if (remote) {
        ziguard.assert(
            hal.proof.state.remote_shootdown_count == 1 and
                witness_saw_unlocked and witness_saw_unmapped and
                witness_saw_zero_drops,
            "INV-MEM-006: 2M unmap clears PTE & unlocks before shootdown/free",
        );
    } else {
        const flushed = hal.proof.state.hfence_gvma_vmid_count +
            hal.proof.state.sfence_vma_count;
        ziguard.assert(
            flushed >= 1,
            "INV-MEM-006: single-hart 2M unmap flushes local TLB before free",
        );
    }

    hal.proof.state.on_remote_shootdown = null;
    witness_space = null;
    hal.proof.assertQuiescent();

    ziguard.cover(remote);
    ziguard.cover(!remote);
}

pub export fn proof_reclaim_split_oom_checked_vs_force() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const g2m: usize = 0x4000_0000;
    const h2m: usize = 0x8040_0000;
    const l1_hpa = window.proof.allocTablePage() catch unreachable;
    window.proof.seedRootPte(
        pt.root_phys,
        sv39x4.getIdx(g2m, 2),
        sv39x4.hpaToPte(l1_hpa) | sv39x4.PTEFlags.valid,
    );
    window.proof.seedTablePte(
        l1_hpa,
        0,
        sv39x4.hpaToPte(h2m) | sv39x4.PTEFlags.leaf_rw_user,
    );

    const is_checked = ziguard.any(bool);
    var space = makePagingSpace(pt);
    witness_space = &space;
    witness_probe_gpa = g2m + PAGE_SIZE;
    witness_saw_unmapped = false;
    witness_saw_unlocked = false;
    witness_saw_zero_drops = false;
    hal.proof.state.on_remote_shootdown = shootdownOrderWitness;

    window.proof.setFailAfter(0);
    if (is_checked) {
        const res = reclaim.unmapRangeSafeChecked(
            &space,
            g2m + PAGE_SIZE,
            PAGE_SIZE,
            1,
            true,
        );
        window.proof.setFailAfter(null);
        ziguard.assert(
            if (res) |_| false else |e| e == error.OutOfMemory,
            "INV-MEM-006: checked unmap returns OutOfMemory on split OOM",
        );
        const lw = space.paging.?.walkLeaf(g2m + PAGE_SIZE) catch unreachable;
        ziguard.assert(
            (lw.pte & sv39x4.PTEFlags.valid) != 0 and
                window.proof.arena.leaf_ref_drops == 0 and
                hal.proof.state.remote_shootdown_count == 0,
            "INV-MEM-006: checked split OOM keeps L1 leaf intact & 0 drops",
        );
    } else {
        reclaim.unmapRangeSafe(&space, g2m + PAGE_SIZE, PAGE_SIZE, null, true);
        window.proof.setFailAfter(null);
        ziguard.assert(
            hal.proof.state.remote_shootdown_count == 1 and
                witness_saw_unlocked and witness_saw_unmapped and
                witness_saw_zero_drops,
            "INV-MEM-006: force unmap clears 2M PTE on OOM before shootdown",
        );
        ziguard.assert(
            window.proof.arena.leaf_ref_drops == sv39x4.MEGAPAGE_PAGES,
            "INV-MEM-006: force unmap OOM drops all 512 refs after shootdown",
        );
    }

    hal.proof.state.on_remote_shootdown = null;
    witness_space = null;
    hal.proof.assertQuiescent();

    ziguard.cover(is_checked);
    ziguard.cover(!is_checked);
}

pub export fn proof_reclaim_unmap_non_ram_safe() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const ram_gpa: usize = 0x2000;
    const ram_hpa: usize = common.PROOF_RAM_BASE + 0x2000;
    const mmio_gpa: usize = 0x3000;
    const mmio_hpa: usize = 0x2000_0000; // non-critical passthrough MMIO
    const has_mmio = ziguard.any(bool);

    pt.mapPage(ram_gpa, ram_hpa, sv39x4.PTEFlags.leaf_rw_user, true) catch
        unreachable;
    if (has_mmio) {
        pt.mapPage(
            mmio_gpa,
            mmio_hpa,
            sv39x4.PTEFlags.leaf_rw_user,
            true,
        ) catch unreachable;
    }

    var space = makePagingSpace(pt);
    witness_space = &space;
    witness_probe_gpa = mmio_gpa;
    witness_saw_unmapped = false;
    witness_saw_unlocked = false;
    witness_saw_zero_drops = false;
    hal.proof.state.on_remote_shootdown = shootdownOrderWitness;

    reclaim.unmapNonRamSafe(&space);

    hal.proof.state.on_remote_shootdown = null;
    witness_space = null;

    // Valid RAM leaf MUST remain mapped and intact.
    const ram_pte = space.paging.?.walkRead(ram_gpa) catch unreachable;
    ziguard.assert(
        (ram_pte & sv39x4.PTEFlags.valid) != 0 and
            sv39x4.pteToHpa(ram_pte) == ram_hpa,
        "INV-MEM-006: unmapNonRamSafe preserves valid RAM mappings",
    );

    if (has_mmio) {
        const mmio_pte = space.paging.?.walkRead(mmio_gpa) catch unreachable;
        ziguard.assert(
            (mmio_pte & sv39x4.PTEFlags.valid) == 0,
            "INV-MEM-006: unmapNonRamSafe clears non-RAM MMIO leaf",
        );
        ziguard.assert(
            hal.proof.state.remote_shootdown_count == 1 and
                witness_saw_unlocked and witness_saw_unmapped,
            "INV-MEM-006: unmapNonRamSafe clears & unlocks before shootdown",
        );
    } else {
        ziguard.assert(
            hal.proof.state.remote_shootdown_count == 0,
            "INV-MEM-006: unmapNonRamSafe skips shootdown if no non-RAM leaf",
        );
    }
    ziguard.assert(
        window.proof.arena.leaf_ref_drops == 0,
        "INV-MEM-006: non-RAM MMIO unmap never decrements RAM buddy refs",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(has_mmio);
    ziguard.cover(!has_mmio);
}
