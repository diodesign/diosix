// Formal verification proofs for Guest subtree termination cascade ordering,
// ref-owning overflow drain, auto-reap accounting, and cycle idempotence
// (`hypervisor/core/guest/lineage/cascade.zig`, INV-GST-010).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;
const lineage = hv.guest_lineage;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const NODE_N: usize = 7;
const TEST_STACK_CAP: usize = 2;

const CascadeNode = struct {
    state: guest.GuestLifecycleState = .valid,
    exit_code: usize = 0,
    children_mask: u8 = 0,
    auto_reap: bool = false,
    parent_detached: bool = false,
    ov_next: ?u8 = null,
    ov_queued: bool = false,
    dying_seq: u8 = 0,
    release_seq: u8 = 0,
    release_count: u8 = 0,
    reap_count: u8 = 0,
    refs_acquired: u8 = 0,
    refs_released: u8 = 0,
};

var c_nodes: [NODE_N]CascadeNode = undefined;
var c_seq: u8 = 0;

const CascadeOps = struct {
    pub const NodePtr = u8;

    pub fn beginTerminate(idx: u8, exit_code: usize) bool {
        if (!lineage.tryBeginTerminate(
            &c_nodes[idx].state,
            &c_nodes[idx].exit_code,
            exit_code,
        )) {
            return false;
        }
        c_seq += 1;
        c_nodes[idx].dying_seq = c_seq;
        return true;
    }

    pub fn popNextChild(idx: u8) ?u8 {
        const m = c_nodes[idx].children_mask;
        inline for (0..6) |b| {
            const bit: u8 = 1 << b;
            if ((m & bit) != 0) {
                c_nodes[idx].children_mask = m & ~bit;
                c_nodes[b].refs_acquired += 1;
                return @intCast(b);
            }
        }
        return null;
    }

    pub fn detachOverflowParent(parent: u8, child: u8) void {
        ziguard.assert(
            c_nodes[parent].release_count == 0 and
                c_nodes[parent].reap_count == 0,
            "INV-GST-010: overflow child detaches while parent is still alive",
        );
        c_nodes[child].parent_detached = true;
    }

    pub fn pushOverflow(head: *?u8, tail: *?u8, child: u8) void {
        ziguard.assert(
            !c_nodes[child].ov_queued,
            "INV-GST-010: overflow node queued at most once",
        );
        c_nodes[child].ov_next = null;
        c_nodes[child].ov_queued = true;
        if (tail.*) |t| {
            c_nodes[t].ov_next = child;
        } else {
            head.* = child;
        }
        tail.* = child;
    }

    pub fn popOverflow(head: *?u8, tail: *?u8) ?u8 {
        const idx = head.* orelse return null;
        head.* = c_nodes[idx].ov_next;
        if (head.* == null) tail.* = null;
        c_nodes[idx].ov_next = null;
        c_nodes[idx].ov_queued = false;
        return idx;
    }

    pub fn isInOverflow(idx: u8) bool {
        return c_nodes[idx].ov_queued;
    }

    pub fn releaseChildRef(idx: u8) void {
        c_nodes[idx].refs_released += 1;
    }

    pub fn maybeAutoReap(idx: u8) void {
        if (c_nodes[idx].auto_reap) c_nodes[idx].reap_count += 1;
    }

    pub fn stopAndReleaseResources(idx: u8, _: usize) void {
        ziguard.assert(
            c_nodes[idx].state == .dying and c_nodes[idx].dying_seq > 0,
            "INV-GST-010: node MUST be .dying before releasing resources",
        );
        ziguard.assert(
            c_nodes[idx].reap_count == 0,
            "INV-GST-010: node MUST NOT auto-reap before resource release",
        );
        c_seq += 1;
        c_nodes[idx].release_seq = c_seq;
        c_nodes[idx].release_count += 1;
    }
};

pub export fn proof_lineage_termination_cascade_ordering_and_cycles() void {
    c_nodes = @splat(.{});
    c_seq = 0;

    // Topology selector (TEST_STACK_CAP = 2, node 6 always disconnected):
    // 0: exact stack_cap chain 0 -> 1 (2 levels)
    // 1: > stack_cap deep chain 0 -> 1 -> 2 -> 3 (4 levels > stack_cap!)
    // 2: fanout + overflow 0 -> {1, 2}, 1 -> {3}
    // 3: cycle to root + overflow 0 -> 1 -> {0, 2}
    // 4: branching overflow with grandchildren 0 -> 1 -> 2, 2 -> {3, 4}, 4 -> 5
    // 5: cycle to non-root active stack frame 0 -> 1, 1 -> {1, 2}
    // 6: cycle/edge to queued overflow node 0 -> 1, 1 -> {2, 3}, 2 -> 3
    const topo = ziguard.anyRange(u8, 0, 6);
    const code1 = ziguard.any(usize);
    const code2 = ziguard.any(usize);
    inline for (0..NODE_N) |i| {
        c_nodes[i].auto_reap = ziguard.any(bool);
    }

    switch (topo) {
        0 => {
            c_nodes[0].children_mask = (1 << 1);
        },
        1 => {
            c_nodes[0].children_mask = (1 << 1);
            c_nodes[1].children_mask = (1 << 2);
            c_nodes[2].children_mask = (1 << 3);
        },
        2 => {
            c_nodes[0].children_mask = (1 << 1) | (1 << 2);
            c_nodes[1].children_mask = (1 << 3);
        },
        3 => {
            c_nodes[0].children_mask = (1 << 1);
            c_nodes[1].children_mask = (1 << 0) | (1 << 2);
        },
        4 => {
            c_nodes[0].children_mask = (1 << 1);
            c_nodes[1].children_mask = (1 << 2);
            c_nodes[2].children_mask = (1 << 3) | (1 << 4);
            c_nodes[4].children_mask = (1 << 5);
        },
        5 => {
            c_nodes[0].children_mask = (1 << 1);
            c_nodes[1].children_mask = (1 << 1) | (1 << 2);
        },
        else => {
            c_nodes[0].children_mask = (1 << 1);
            c_nodes[1].children_mask = (1 << 2) | (1 << 3);
            c_nodes[2].children_mask = (1 << 3);
        },
    }

    lineage.terminateSubtreeCascade(CascadeOps, TEST_STACK_CAP, 0, code1);
    // Repeated termination must be a complete idempotent no-op.
    lineage.terminateSubtreeCascade(CascadeOps, TEST_STACK_CAP, 0, code2);

    // Reference balance, single-release, & drained overflow queue invariants.
    inline for (0..NODE_N) |i| {
        ziguard.assert(
            c_nodes[i].refs_acquired == c_nodes[i].refs_released,
            "INV-GST-010: cascade balances all acquired child references",
        );
        ziguard.assert(
            c_nodes[i].release_count <= 1 and !c_nodes[i].ov_queued,
            "INV-GST-010: single release & overflow queue fully drained",
        );
    }

    // Disconnected node 6 stays completely untouched.
    ziguard.assert(
        c_nodes[6].state == .valid and c_nodes[6].release_count == 0 and
            c_nodes[6].reap_count == 0,
        "INV-GST-010: sibling/disconnected nodes are untouched by cascade",
    );

    // Root 0 is dying, marked dying before release, keeps original exit_code,
    // and is NEVER auto-reaped across ALL topologies (including cycles!).
    ziguard.assert(
        c_nodes[0].state == .dying and c_nodes[0].exit_code == code1 and
            c_nodes[0].dying_seq > 0 and
            c_nodes[0].dying_seq < c_nodes[0].release_seq and
            c_nodes[0].release_count == 1 and
            c_nodes[0].reap_count == 0,
        "INV-GST-010: root marks .dying, keeps exit_code, never auto-reaps",
    );

    if (topo == 0) {
        const exp_r: u8 = @intFromBool(c_nodes[1].auto_reap);
        ziguard.assert(
            c_nodes[1].state == .dying and c_nodes[1].release_count == 1 and
                c_nodes[1].exit_code == code1 and
                c_nodes[1].reap_count == exp_r and
                c_nodes[0].dying_seq < c_nodes[1].dying_seq and
                c_nodes[1].release_seq < c_nodes[0].release_seq,
            "INV-GST-010: exact stack_cap chain terminates & reaps bottom-up",
        );
    } else if (topo == 1) {
        inline for (1..4) |i| {
            const exp_r: u8 = @intFromBool(c_nodes[i].auto_reap);
            ziguard.assert(
                c_nodes[i].state == .dying and c_nodes[i].release_count == 1 and
                    c_nodes[i].exit_code == code1 and
                    c_nodes[i].reap_count == exp_r and
                    c_nodes[i].release_seq < c_nodes[0].release_seq,
                "INV-GST-010: > stack_cap nodes drain before root & reap 1x",
            );
        }
        ziguard.assert(
            c_nodes[2].parent_detached and c_nodes[3].parent_detached,
            "INV-GST-010: overflow descendants detach parent before release",
        );
    } else if (topo == 2) {
        inline for (1..4) |i| {
            const exp_r: u8 = @intFromBool(c_nodes[i].auto_reap);
            ziguard.assert(
                c_nodes[i].state == .dying and c_nodes[i].release_count == 1 and
                    c_nodes[i].reap_count == exp_r and
                    c_nodes[i].release_seq < c_nodes[0].release_seq,
                "INV-GST-010: fanout terminates & reaps every descendant once",
            );
        }
        ziguard.assert(
            c_nodes[3].parent_detached,
            "INV-GST-010: overflow grandchild detaches parent safely",
        );
    } else if (topo == 3 or topo == 5) {
        // Cycles to root (topo 3) or active non-root stack frame (topo 5).
        inline for (1..3) |i| {
            const exp_r: u8 = @intFromBool(c_nodes[i].auto_reap);
            ziguard.assert(
                c_nodes[i].state == .dying and c_nodes[i].release_count == 1 and
                    c_nodes[i].reap_count == exp_r and
                    c_nodes[i].release_seq < c_nodes[0].release_seq,
                "INV-GST-010: stack-frame cycle terminates safely without UAF",
            );
        }
    } else if (topo == 4) {
        inline for (1..6) |i| {
            const exp_r: u8 = @intFromBool(c_nodes[i].auto_reap);
            ziguard.assert(
                c_nodes[i].state == .dying and c_nodes[i].release_count == 1 and
                    c_nodes[i].exit_code == code1 and
                    c_nodes[i].reap_count == exp_r and
                    c_nodes[i].release_seq < c_nodes[0].release_seq,
                "INV-GST-010: branching overflow drains every grandchild once",
            );
        }
        inline for (2..6) |i| {
            ziguard.assert(
                c_nodes[i].parent_detached,
                "INV-GST-010: branching overflow detaches every parent link",
            );
        }
    } else {
        // Topo 6: edge back to queued overflow node 3 (0->1, 1->{2,3}, 2->3).
        inline for (1..4) |i| {
            const exp_r: u8 = @intFromBool(c_nodes[i].auto_reap);
            ziguard.assert(
                c_nodes[i].state == .dying and c_nodes[i].release_count == 1 and
                    c_nodes[i].exit_code == code1 and
                    c_nodes[i].reap_count == exp_r and
                    c_nodes[i].release_seq < c_nodes[0].release_seq,
                "INV-GST-010: queued overflow cycle never prematurely reaps",
            );
        }
        ziguard.assert(
            c_nodes[2].parent_detached and c_nodes[3].parent_detached,
            "INV-GST-010: overflow cycle nodes detach parent safely",
        );
    }

    ziguard.cover(topo == 0 and c_nodes[0].auto_reap and c_nodes[1].auto_reap);
    ziguard.cover(topo == 1 and c_nodes[2].auto_reap and c_nodes[3].auto_reap);
    ziguard.cover(topo == 2);
    ziguard.cover(topo == 3 and c_nodes[0].auto_reap);
    ziguard.cover(topo == 4 and c_nodes[5].auto_reap);
    ziguard.cover(topo == 5 and c_nodes[1].auto_reap);
    ziguard.cover(topo == 6 and c_nodes[3].auto_reap);
}
