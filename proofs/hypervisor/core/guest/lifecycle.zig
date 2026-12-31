// Formal verification proofs for Guest atomic reference counting, teardown
// latches, global root VM pointer CAS, and bounded parent/CID acquisition
// (`hypervisor/core/guest/lifecycle.zig`, INV-GST-004..006).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;
const lifecycle = hv.guest_lifecycle;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_lifecycle_refcount_and_deinit_invariants() void {
    // 1. Direct single-step boundary verification across full u32/u16 domains.
    const init_rc = ziguard.any(u32);
    const init_st = ziguard.any(guest.GuestState);
    var rc = std.atomic.Value(u32).init(init_rc);
    var state_slot: guest.GuestState = init_st;
    var deinit_flag: bool = ziguard.any(bool);
    const orig_deinit_flag = deinit_flag;
    var vmid_slot: u16 = ziguard.any(u16);
    const orig_vmid = vmid_slot;

    // claimDeinitOnce must return exact `!orig_deinit_flag` and never fire 2x.
    const d1 = lifecycle.claimDeinitOnce(&deinit_flag);
    const d2 = lifecycle.claimDeinitOnce(&deinit_flag);
    ziguard.assert(
        d1 == !orig_deinit_flag and !d2 and deinit_flag,
        "INV-GST-004: claimDeinitOnce returns !orig_flag once and latches",
    );

    const v1 = lifecycle.takeVmidForTeardown(&vmid_slot);
    const v2 = lifecycle.takeVmidForTeardown(&vmid_slot);
    ziguard.assert(
        v1 == orig_vmid and v2 == 0 and vmid_slot == 0,
        "INV-GST-004: takeVmidForTeardown extracts VMID at most once",
    );

    // 2. CBMC-chosen multi-step sequence of refcount/state/deinit transitions.
    const Op = enum(u8) {
        acq_live,
        acq_allow_dying,
        release,
        mark_dying,
        claim_deinit,
        take_vmid,
    };
    var shadow_rc: u32 = init_rc;
    var teardowns: u8 = 0;
    var deinit_wins: u8 = @intFromBool(d1);
    var vmid_wins: u8 = @intFromBool(v1 != 0);

    for (0..4) |_| {
        const op = ziguard.any(Op);
        switch (op) {
            .acq_live => {
                const ok = lifecycle.tryAcquireRefChecked(&rc, &state_slot);
                const exp = (state_slot == .valid) and shadow_rc > 0 and
                    shadow_rc < std.math.maxInt(u32);
                ziguard.assert(
                    ok == exp,
                    "INV-GST-004: live acquire iff valid and 0 < rc < maxInt",
                );
                if (ok) shadow_rc += 1;
            },
            .acq_allow_dying => {
                const ok = lifecycle.tryAcquireRefValue(&rc);
                const exp = shadow_rc > 0 and shadow_rc < std.math.maxInt(u32);
                ziguard.assert(
                    ok == exp,
                    "INV-GST-004: allow-dying acquire never resurrects or ovf",
                );
                if (ok) shadow_rc += 1;
            },
            .release => {
                const td = lifecycle.releaseRefValue(&rc);
                if (shadow_rc == 0) {
                    ziguard.assert(
                        !td,
                        "INV-GST-004: release on 0 never underflows or fires",
                    );
                } else if (shadow_rc == 1) {
                    ziguard.assert(
                        td,
                        "INV-GST-004: release 1 -> 0 triggers exact teardown",
                    );
                    shadow_rc = 0;
                    teardowns += 1;
                } else {
                    ziguard.assert(
                        !td,
                        "INV-GST-004: release >1 decrements without teardown",
                    );
                    shadow_rc -= 1;
                }
            },
            .mark_dying => {
                state_slot = .dying;
            },
            .claim_deinit => {
                if (lifecycle.claimDeinitOnce(&deinit_flag)) deinit_wins += 1;
            },
            .take_vmid => {
                if (lifecycle.takeVmidForTeardown(&vmid_slot) != 0) {
                    vmid_wins += 1;
                }
            },
        }
        ziguard.assert(
            rc.load(.acquire) == shadow_rc and
                teardowns <= 1 and deinit_wins <= 1 and vmid_wins <= 1,
            "INV-GST-004: refcount exact, teardown/deinit/vmid fire <= once",
        );
    }

    ziguard.cover(init_rc == 0);
    ziguard.cover(init_rc == 1 and teardowns == 1);
    ziguard.cover(init_rc == std.math.maxInt(u32));
    ziguard.cover(d1);
    ziguard.cover(!d1);
    ziguard.cover(orig_vmid != 0);
    ziguard.cover(state_slot == .dying and shadow_rc > 0);
}

pub export fn proof_lifecycle_root_vm_and_active_count() void {
    lifecycle.resetLifecycleStateForTest();
    ziguard.assert(
        lifecycle.getActiveGuestCount() == 0 and
            lifecycle.loadGlobalRootVm() == null,
        "INV-GST-005: reset zeroes active count and global root VM pointer",
    );

    // Symbolic starting count covering 0, normal, maxInt-1, and maxInt.
    const start_cnt = ziguard.any(usize);
    lifecycle.active_guest_count.store(start_cnt, .release);
    var shadow_cnt: usize = start_cnt;
    var flags: [2]bool = .{ ziguard.any(bool), ziguard.any(bool) };

    const root_a: *guest.Guest = @ptrFromInt(0x1000);
    const root_b: *guest.Guest = @ptrFromInt(0x2000);
    const use_a = ziguard.any(bool);
    const initial: ?*guest.Guest = if (use_a) root_a else null;
    lifecycle.storeGlobalRootVm(initial);
    ziguard.assert(
        lifecycle.loadGlobalRootVm() == initial,
        "INV-GST-005: storeGlobalRootVm/loadGlobalRootVm round-trip exactly",
    );
    var shadow_root: ?*guest.Guest = initial;

    const Op = enum(u8) { inc, rel0, rel1, cas_a_to_b, cas_b_to_null };
    for (0..4) |_| {
        const op = ziguard.any(Op);
        switch (op) {
            .inc => {
                const got = lifecycle.incrementActiveGuestCount();
                const exp = shadow_cnt +| 1;
                ziguard.assert(
                    got == exp and lifecycle.getActiveGuestCount() == exp,
                    "INV-GST-005: active count increments & saturates at max",
                );
                shadow_cnt = exp;
            },
            .rel0 => {
                const was = flags[0];
                const got = lifecycle.releaseActiveCountFlag(&flags[0]);
                ziguard.assert(
                    got == was and !flags[0],
                    "INV-GST-005: releaseActiveCountFlag claims flag once",
                );
                if (was) shadow_cnt -|= 1;
                ziguard.assert(
                    lifecycle.getActiveGuestCount() == shadow_cnt,
                    "INV-GST-005: active count saturates at 0 without wrap",
                );
            },
            .rel1 => {
                const was = flags[1];
                const got = lifecycle.releaseActiveCountFlag(&flags[1]);
                ziguard.assert(
                    got == was and !flags[1],
                    "INV-GST-005: releaseActiveCountFlag claims flag1 once",
                );
                if (was) shadow_cnt -|= 1;
                ziguard.assert(
                    lifecycle.getActiveGuestCount() == shadow_cnt,
                    "INV-GST-005: active count matches saturating shadow",
                );
            },
            .cas_a_to_b => {
                const ok = lifecycle.casGlobalRootVm(root_a, root_b);
                const exp = (shadow_root == root_a);
                if (exp) shadow_root = root_b;
                ziguard.assert(
                    ok == exp and lifecycle.loadGlobalRootVm() == shadow_root,
                    "INV-GST-005: CAS promotes root iff expected matches",
                );
            },
            .cas_b_to_null => {
                const ok = lifecycle.casGlobalRootVm(root_b, null);
                const exp = (shadow_root == root_b);
                if (exp) shadow_root = null;
                ziguard.assert(
                    ok == exp and lifecycle.loadGlobalRootVm() == shadow_root,
                    "INV-GST-005: CAS clears root iff expected matches",
                );
            },
        }
    }

    ziguard.cover(start_cnt == 0);
    ziguard.cover(start_cnt == std.math.maxInt(usize) - 1);
    ziguard.cover(start_cnt == std.math.maxInt(usize));
    ziguard.cover(use_a);
    ziguard.cover(!use_a);
}

const NodeState = struct {
    state: guest.GuestState,
    refcount: std.atomic.Value(u32),
    parent_idx: ?u8,
};

// Nodes: 0=live/target parent, 1=self, 2=static child, 3=dynamic child,
//        4=stale dying/0-rc parent during adversarial parent mutation.
var model_nodes: [5]NodeState = undefined;
var parent_loads: usize = 0;
var mutate_after_attempt: usize = 0;
var static_child_cid: usize = guest.CID_FIRST_CHILD;
var dyn_child_cid: usize = guest.CID_FIRST_CHILD + guest.STATIC_CHILD_HANDLES;

const ModelParentOps = struct {
    pub const NodePtr = u8;
    pub fn loadParent(idx: u8) ?u8 {
        const cur_attempt = parent_loads;
        parent_loads += 1;
        if (idx == 1 and model_nodes[1].parent_idx != null) {
            if (cur_attempt < mutate_after_attempt) {
                // Adversarial concurrent parent replacement in progress:
                // return stale node 4 (rc == 0) so acquire fails & retries.
                return 4;
            }
        }
        return model_nodes[idx].parent_idx;
    }
    pub fn tryAcquireLive(idx: u8) bool {
        return lifecycle.tryAcquireRefChecked(
            &model_nodes[idx].refcount,
            &model_nodes[idx].state,
        );
    }
    pub fn tryAcquireAllowDying(idx: u8) bool {
        return lifecycle.tryAcquireRefValue(&model_nodes[idx].refcount);
    }
};

const ModelCidOps = struct {
    pub const NodePtr = u8;
    pub fn acquireParent(idx: u8) ?u8 {
        return lifecycle.acquireParentLoop(ModelParentOps, idx, false);
    }
    pub fn tryAcquireSelf(idx: u8) bool {
        return lifecycle.tryAcquireRefChecked(
            &model_nodes[idx].refcount,
            &model_nodes[idx].state,
        );
    }
    pub fn acquireChildLocked(_: u8, cid: usize) ?u8 {
        const ch: u8 = if (cid == static_child_cid)
            2
        else if (cid == dyn_child_cid)
            3
        else
            return null;
        if (lifecycle.tryAcquireRefChecked(
            &model_nodes[ch].refcount,
            &model_nodes[ch].state,
        )) {
            return ch;
        }
        return null;
    }
};

pub export fn proof_lifecycle_parent_and_cid_acquire() void {
    const p_state = ziguard.any(guest.GuestState);
    const p_rc = ziguard.anyRange(u32, 0, 3);
    const s_state = ziguard.any(guest.GuestState);
    const s_rc = ziguard.anyRange(u32, 0, 3);
    const c_state = ziguard.any(guest.GuestState);
    const c_rc = ziguard.anyRange(u32, 0, 3);
    const d_state = ziguard.any(guest.GuestState);
    const d_rc = ziguard.anyRange(u32, 0, 3);
    const has_parent = ziguard.any(bool);

    model_nodes = .{
        .{ .state = p_state, .refcount = .init(p_rc), .parent_idx = null },
        .{
            .state = s_state,
            .refcount = .init(s_rc),
            .parent_idx = if (has_parent) 0 else null,
        },
        .{ .state = c_state, .refcount = .init(c_rc), .parent_idx = 1 },
        .{ .state = d_state, .refcount = .init(d_rc), .parent_idx = 1 },
        .{ .state = .dying, .refcount = .init(0), .parent_idx = null },
    };

    // Adversarial parent mutation across retry attempts:
    // shrinking MAX_PARENT_ACQUIRE_ATTEMPTS will fail this assertion!
    mutate_after_attempt = ziguard.anyRange(
        usize,
        0,
        lifecycle.MAX_PARENT_ACQUIRE_ATTEMPTS,
    );
    const orig_mutate = mutate_after_attempt;
    parent_loads = 0;

    const allow_dying = ziguard.any(bool);
    const par_res = if (allow_dying)
        lifecycle.acquireParentLoop(ModelParentOps, 1, true)
    else
        lifecycle.acquireParentLoop(ModelParentOps, 1, false);

    ziguard.assert(
        parent_loads <= lifecycle.MAX_PARENT_ACQUIRE_ATTEMPTS,
        "INV-GST-006: parent acquire retry loop is strictly bounded",
    );
    const parent_eligible = has_parent and p_rc > 0 and
        (allow_dying or p_state == .valid);
    const within_budget =
        mutate_after_attempt < lifecycle.MAX_PARENT_ACQUIRE_ATTEMPTS;
    if (parent_eligible and within_budget) {
        ziguard.assert(
            par_res == 0 and
                model_nodes[0].refcount.load(.acquire) == p_rc + 1 and
                parent_loads == mutate_after_attempt + 1,
            "INV-GST-006: retries converge to live parent within attempt cap",
        );
        _ = lifecycle.releaseRefValue(&model_nodes[0].refcount);
    } else {
        ziguard.assert(
            par_res == null and model_nodes[0].refcount.load(.acquire) == p_rc,
            "INV-GST-006: exhausted or ineligible parent fails without leak",
        );
        if (has_parent and !within_budget) {
            ziguard.assert(
                parent_loads == lifecycle.MAX_PARENT_ACQUIRE_ATTEMPTS,
                "INV-GST-006: full retry budget exhausted before giving up",
            );
        }
    }

    // Dispatch acquireByCidWith across ALL 5 CidTarget classes including
    // .child_dynamic (CID >= 34).
    mutate_after_attempt = 0;
    parent_loads = 0;
    const static_off = ziguard.anyRange(
        usize,
        0,
        guest.STATIC_CHILD_HANDLES - 1,
    );
    const dyn_off = ziguard.anyRange(
        usize,
        0,
        guest.MAX_CHILD_HANDLES - guest.STATIC_CHILD_HANDLES - 1,
    );
    static_child_cid = guest.CID_FIRST_CHILD + static_off;
    dyn_child_cid = guest.CID_FIRST_CHILD + guest.STATIC_CHILD_HANDLES +
        dyn_off;

    const cid_case = ziguard.anyRange(u8, 0, 4);
    const cid: usize = switch (cid_case) {
        0 => guest.CID_PARENT,
        1 => guest.CID_SELF,
        2 => static_child_cid,
        3 => dyn_child_cid,
        else => guest.CID_FIRST_CHILD + guest.MAX_CHILD_HANDLES +
            ziguard.anyRange(usize, 0, 100),
    };
    const got = lifecycle.acquireByCidWith(ModelCidOps, 1, cid);
    switch (cid_case) {
        0 => {
            const ok = has_parent and p_state == .valid and p_rc > 0;
            ziguard.assert(
                (got == 0) == ok and (got == null) == !ok,
                "INV-GST-006: CID_PARENT acquires live parent only",
            );
        },
        1 => {
            const ok = s_state == .valid and s_rc > 0;
            ziguard.assert(
                (got == 1) == ok and (got == null) == !ok,
                "INV-GST-006: CID_SELF acquires live self only",
            );
        },
        2 => {
            const ok = c_state == .valid and c_rc > 0;
            ziguard.assert(
                (got == 2) == ok and (got == null) == !ok,
                "INV-GST-006: static child CID acquires live child only",
            );
        },
        3 => {
            const ok = d_state == .valid and d_rc > 0;
            ziguard.assert(
                (got == 3) == ok and (got == null) == !ok and
                    (!ok or model_nodes[3].refcount.load(.acquire) == d_rc + 1),
                "INV-GST-006: dynamic child CID (>=34) acquires live child",
            );
        },
        else => {
            ziguard.assert(
                got == null and
                    model_nodes[0].refcount.load(.acquire) == p_rc and
                    model_nodes[1].refcount.load(.acquire) == s_rc and
                    model_nodes[2].refcount.load(.acquire) == c_rc and
                    model_nodes[3].refcount.load(.acquire) == d_rc,
                "INV-GST-006: invalid CID fails closed with zero ref mutations",
            );
        },
    }

    ziguard.cover(parent_eligible and
        orig_mutate == lifecycle.MAX_PARENT_ACQUIRE_ATTEMPTS - 1);
    ziguard.cover(has_parent and !within_budget);
    ziguard.cover(cid_case == 2 and got == 2);
    ziguard.cover(cid_case == 3 and got == 3);
    ziguard.cover(cid_case == 4);
}
