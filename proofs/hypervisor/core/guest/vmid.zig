// Formal verification proofs for hardware VMID allocator & shootdown ordering.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const vmid = hv.vmid;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

var witness_vmid: u16 = 0;
var witness_saw_allocated: bool = false;
var witness_irq_seq: u32 = 0;

fn shootdownWitness() void {
    // Acquiring `guest_manager` inside `isVmidAllocated` during the remote
    // shootdown callback simultaneously proves (1) `guest_manager` lock is NOT
    // held across shootdown, and (2) the VMID bit is still allocated until
    // after the remote shootdown completes.
    witness_saw_allocated = vmid.isVmidAllocated(witness_vmid);
    witness_irq_seq = hal.proof.state.last_irq_disable_seq;
}

pub export fn proof_vmid_alloc_free_and_shootdown_order() void {
    hal.proof.initHavoc();
    vmid.resetGuestManagerForTest();

    const hw_max = hal.getHgatpVmidMax();
    const has_h = hal.hasHExtension();

    ziguard.assert(
        vmid.isVmidAllocated(0),
        "INV-VMD-001: VMID 0 is permanently reserved after reset",
    );

    const v1 = vmid.allocVmid() catch unreachable;
    if (hw_max == 0) {
        ziguard.assert(
            v1 == 0,
            "INV-VMD-001: VMIDLEN=0 falls back to shared VMID 0",
        );
        vmid.freeVmid(0);
        vmid.freeVmid(vmid.max_vmids);
        ziguard.assert(
            vmid.isVmidAllocated(0) and
                hal.proof.state.remote_shootdown_count == 0,
            "INV-VMD-001: freeVmid(0) and out-of-range frees are no-ops",
        );
    } else {
        const limit: u16 = @min(vmid.max_vmids - 1, hw_max);
        ziguard.assert(
            v1 >= 1 and v1 <= limit,
            "INV-VMD-001: allocated VMID lies within [1, min(4095, hw_max)]",
        );
        ziguard.assert(
            vmid.isVmidAllocated(v1),
            "INV-VMD-001: allocated VMID is marked live in bitmap",
        );

        if (hw_max >= 2) {
            const v2 = vmid.allocVmid() catch unreachable;
            ziguard.assert(
                v2 != v1 and v2 >= 1 and v2 <= limit,
                "INV-VMD-001: consecutive allocations return distinct VMIDs",
            );
        }

        witness_vmid = v1;
        witness_saw_allocated = false;
        witness_irq_seq = 0;
        hal.proof.state.on_remote_shootdown = shootdownWitness;
        vmid.freeVmid(v1);
        hal.proof.state.on_remote_shootdown = null;
        const post_free_irq_seq = hal.proof.state.last_irq_disable_seq;

        ziguard.assert(
            witness_saw_allocated,
            "INV-VMD-001: VMID stays allocated during remote TLB shootdown",
        );
        ziguard.assert(
            hal.proof.state.remote_shootdown_count == 1,
            "INV-VMD-001: freeVmid invokes remote Stage-2 TLB shootdown once",
        );
        ziguard.assert(
            !vmid.isVmidAllocated(v1),
            "INV-VMD-001: freeVmid clears bitmap bit after shootdown",
        );
        ziguard.assert(
            hal.proof.state.last_shootdown_seq > 0 and
                witness_irq_seq > hal.proof.state.last_shootdown_seq and
                post_free_irq_seq > witness_irq_seq,
            "INV-VMD-001: remote shootdown precedes bitmap-release lock",
        );
        if (has_h) {
            ziguard.assert(
                hal.proof.state.hfence_gvma_vmid_count == 1 and
                    hal.proof.state.last_hfence_vmid == v1,
                "INV-VMD-001: H-mode freeVmid flushes exact VMID locally",
            );
            ziguard.assert(
                hal.proof.state.last_hfence_vmid_seq <
                    hal.proof.state.last_shootdown_seq,
                "INV-VMD-001: local hfence.gvma precedes remote shootdown",
            );
        } else {
            ziguard.assert(
                hal.proof.state.hfence_gvma_vmid_count == 0,
                "INV-VMD-001: non-H freeVmid skips local hfence.gvma",
            );
        }

        vmid.freeVmid(0);
        vmid.freeVmid(vmid.max_vmids);
        ziguard.assert(
            vmid.isVmidAllocated(0) and
                hal.proof.state.remote_shootdown_count == 1,
            "INV-VMD-001: freeVmid(0) and out-of-range frees remain no-ops",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(hw_max == 0);
    ziguard.cover(hw_max > 0 and has_h);
    ziguard.cover(hw_max >= 2 and !has_h);
}

pub export fn proof_vmid_bitmap_multiword_and_exhaustion() void {
    const SmallBm = vmid.VmidBitmap(128);
    var bm = SmallBm{
        .words = .{ ziguard.any(u64), ziguard.any(u64) },
    };
    // ASSUME(precondition): Reachable VMID bitmaps always keep bit 0 reserved.
    ziguard.assume(bm.satisfiesInvariant());
    const hw_max = ziguard.any(u16);

    const pre_w0 = bm.words[0];
    const pre_w1 = bm.words[1];
    const res = bm.alloc(hw_max);

    if (hw_max == 0) {
        const id = res catch unreachable;
        ziguard.assert(
            id == 0 and bm.words[0] == pre_w0 and bm.words[1] == pre_w1,
            "INV-VMD-001: hw_max == 0 returns 0 without mutating bitmap",
        );
    } else {
        const limit: u16 = @min(SmallBm.CAPACITY - 1, hw_max);
        if (res) |id| {
            ziguard.assert(
                id >= 1 and id <= limit,
                "INV-VMD-001: multi-word alloc returns VMID in [1, limit]",
            );
            ziguard.assert(
                bm.satisfiesInvariant() and bm.isAllocated(id),
                "INV-VMD-001: alloc preserves bit-0 reserve and sets new bit",
            );
            const pre_bm = SmallBm{ .words = .{ pre_w0, pre_w1 } };
            ziguard.assert(
                !pre_bm.isAllocated(id),
                "INV-VMD-001: alloc never returns an already-allocated VMID",
            );

            // free(0) and out-of-range free are no-ops.
            bm.free(0);
            bm.free(SmallBm.CAPACITY);
            ziguard.assert(
                bm.satisfiesInvariant() and bm.isAllocated(id),
                "INV-VMD-001: free(0) and out-of-range free leave state intact",
            );

            // Freeing `id` restores original bitmap; double-free is a no-op.
            bm.free(id);
            ziguard.assert(
                !bm.isAllocated(id) and
                    bm.words[0] == pre_w0 and
                    bm.words[1] == pre_w1,
                "INV-VMD-001: free restores exact prior bitmap state",
            );
            bm.free(id);
            ziguard.assert(
                bm.satisfiesInvariant() and
                    bm.words[0] == pre_w0 and
                    bm.words[1] == pre_w1,
                "INV-VMD-001: double-free is idempotent and keeps bit 0 set",
            );
        } else |err| {
            ziguard.assert(
                err == error.OutOfMemory,
                "INV-VMD-001: failed alloc returns OutOfMemory",
            );
            ziguard.assert(
                bm.words[0] == pre_w0 and bm.words[1] == pre_w1,
                "INV-VMD-001: exhausted alloc leaves bitmap unchanged",
            );
            const mask0: u64 = if (limit >= 63)
                std.math.maxInt(u64)
            else
                (@as(u64, 1) << @intCast(limit + 1)) - 1;
            const mask1: u64 = if (limit < 64)
                0
            else if (limit - 64 >= 63)
                std.math.maxInt(u64)
            else
                (@as(u64, 1) << @intCast((limit - 64) + 1)) - 1;
            ziguard.assert(
                (pre_w0 & mask0) == mask0 and (pre_w1 & mask1) == mask1,
                "INV-VMD-001: OOM only when every VMID in [1, limit] is used",
            );
        }
    }

    const got_rollover = if (res) |id| id == 64 else |_| false;
    const got_oom = if (res) |_| false else |_| true;
    ziguard.cover(hw_max == 0);
    ziguard.cover(pre_w0 == std.math.maxInt(u64) and got_rollover);
    ziguard.cover(hw_max == 5 and got_oom);
    ziguard.cover(hw_max >= 127 and got_oom);
}
