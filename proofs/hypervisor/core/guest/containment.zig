// Formal verification proofs for GAP-002 containment policy & ancestor walk.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const policy = @import("hv").containment_policy;

pub const panic = ziguard.panic;

pub export fn proof_sbi_policy_monotonic_and_fail_closed() void {
    const fid = ziguard.any(usize);
    const a1 = ziguard.any(usize);
    const m1 = ziguard.any(sbi.ContainmentMode);
    const m2 = ziguard.any(sbi.ContainmentMode);

    ziguard.assert(
        policy.isMonotonicDecision(fid, a1, m1, m2),
        "INV-CNT-001: containment policy is monotonic across modes",
    );

    const D = sbi.DIOSIX;
    const dec = policy.evaluateDiosixSbi(fid, a1, m1);

    // Unknown FIDs fail closed with not_supported + trap in every mode.
    const is_unknown = !policy.isKnownDiosixFid(fid);
    if (is_unknown) {
        ziguard.assert(
            !dec.allowed and dec.not_supported and dec.record_trap,
            "INV-CNT-001: unknown FIDs fail closed with trap in all modes",
        );
    }

    // GAP-002 privileged FIDs require .normal mode and record a trap on denial.
    const is_normal_only = fid == D.RUN or
        fid == D.MAP_CHILD_MEM or
        fid == D.START or
        fid == D.MAP_CHILD_MMIO or
        fid == D.DELEGATE_CHILD_IRQ or
        fid == D.SNAPSHOT or
        ((fid == D.SEAL_CHARTER or fid == D.SEAL_MISSION) and a1 != 0);
    if (is_normal_only) {
        if (m1 == .normal) {
            ziguard.assert(
                dec.allowed and !dec.not_supported,
                "INV-CNT-001: GAP-002 FIDs permitted in normal mode",
            );
        } else {
            ziguard.assert(
                !dec.allowed and !dec.not_supported and dec.record_trap,
                "INV-CNT-001: GAP-002 FIDs denied with trap outside normal",
            );
        }
    }

    // Silent-denial polling/rx channels never emit trap storms in .jail.
    const is_silent_jail = fid == D.NET_SEND or
        fid == D.NET_RECV or
        fid == D.NET_POLL or
        fid == D.WHISPER_RECV or
        fid == D.CTRL_RECV;
    if (is_silent_jail and m1 == .jail) {
        ziguard.assert(
            !dec.allowed and !dec.record_trap and !dec.not_supported,
            "INV-CNT-001: polling/rx channels deny silently in jail",
        );
    }

    ziguard.cover(is_unknown and m1 == .normal);
    ziguard.cover(is_normal_only and m1 == .restricted);
    ziguard.cover(is_silent_jail and m1 == .jail);
    ziguard.cover(fid == D.SEAL_CHARTER and a1 == 0 and m1 == .restricted);
}

pub export fn proof_all_diosix_fids_accounted_and_fail_closed() void {
    const fid = ziguard.any(usize);
    const a1 = ziguard.any(usize);
    const m1 = ziguard.any(sbi.ContainmentMode);
    const m2 = ziguard.any(sbi.ContainmentMode);
    const dec = policy.evaluateDiosixSbi(fid, a1, m1);

    // Every FID in `interface.sbi.DIOSIX` is explicitly accounted for via
    // comptime reflection over `@typeInfo(sbi.DIOSIX).@"struct".decl_names`.
    inline for (@typeInfo(sbi.DIOSIX).@"struct".decl_names) |name| {
        const known_fid: usize = @field(sbi.DIOSIX, name);
        if (fid == known_fid) {
            if (policy.isReservedGuiFid(known_fid)) {
                ziguard.assert(
                    !dec.allowed and dec.not_supported and !dec.record_trap,
                    "INV-CNT-003: reserved GUI FIDs deny without trap",
                );
            } else {
                ziguard.assert(
                    !dec.not_supported,
                    "INV-CNT-003: live Diosix FID never returns not_supported",
                );
                if (m1 == .normal) {
                    ziguard.assert(
                        dec.allowed,
                        "INV-CNT-003: live Diosix FID is permitted in normal",
                    );
                }
            }
            ziguard.assert(
                policy.isMonotonicDecision(known_fid, a1, m1, m2),
                "INV-CNT-003: every declared Diosix FID obeys monotonicity",
            );
        }
    }

    // Any gap or out-of-range FID fails closed with not_supported + trap.
    const is_unknown = !policy.isKnownDiosixFid(fid);
    if (is_unknown) {
        ziguard.assert(
            !dec.allowed and dec.not_supported and dec.record_trap,
            "INV-CNT-003: unknown/gap FID fails closed with trap in all modes",
        );
    }

    const is_gui = policy.isReservedGuiFid(fid);
    const is_live = !is_unknown and !is_gui;
    ziguard.cover(is_live and m1 == .normal);
    ziguard.cover(is_live and !dec.allowed and m1 == .jail);
    ziguard.cover(is_gui);
    ziguard.cover(is_unknown and fid < sbi.DIOSIX.CTRL_RECV);
    ziguard.cover(is_unknown and fid > sbi.DIOSIX.CTRL_RECV);
}

pub export fn proof_set_mode_transition_no_downgrade() void {
    const is_self = ziguard.any(bool);
    const is_root = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const target_own = ziguard.any(sbi.ContainmentMode);
    const caller_eff = ziguard.any(sbi.ContainmentMode);
    const req_mode = ziguard.any(sbi.ContainmentMode);

    const allowed = policy.evaluateSetModeTransition(
        is_self,
        is_root,
        sealed,
        target_own,
        caller_eff,
        req_mode,
    );

    if (is_self and is_root and sealed) {
        ziguard.assert(
            !allowed,
            "INV-CNT-001: sealed active Root cannot self-contain",
        );
    }
    if (is_self and @backingInt(req_mode) < @backingInt(target_own)) {
        ziguard.assert(
            !allowed,
            "INV-CNT-001: guest cannot downgrade its own containment mode",
        );
    }
    if (!is_self and
        (caller_eff == .jail or
            @backingInt(req_mode) < @backingInt(caller_eff)))
    {
        ziguard.assert(
            !allowed,
            "INV-CNT-001: parent cannot weaken child below own effective mode",
        );
    }

    // Non-downgrading atomic escalation helper.
    const cur_raw = ziguard.any(u8);
    const min_mode = ziguard.any(sbi.ContainmentMode);
    if (policy.nextEscalatedRaw(cur_raw, min_mode)) |next_raw| {
        ziguard.assert(
            next_raw == @backingInt(min_mode) and next_raw > cur_raw,
            "INV-CNT-001: escalation strictly increases mode without downgrade",
        );
    } else {
        ziguard.assert(
            cur_raw >= @backingInt(min_mode),
            "INV-CNT-001: no-op escalation only when already >= min_mode",
        );
    }

    ziguard.cover(is_self and allowed);
    ziguard.cover(is_self and !allowed and is_root and sealed);
    ziguard.cover(!is_self and allowed);
    ziguard.cover(!is_self and !allowed and caller_eff == .jail);
}

const NODE_COUNT: usize = 4;
const WALK_MAX_DEPTH: usize = 4;

const ProofNode = struct {
    own_mode: sbi.ContainmentMode,
    has_parent: bool,
    parent_idx: u8,
    valid: bool,
};

const ProofGraph = struct {
    nodes: [NODE_COUNT]ProofNode = undefined,
    acquired: [NODE_COUNT]u8 = @splat(0),
    released: [NODE_COUNT]u8 = @splat(0),
};

var proof_graph: ProofGraph = .{};

const ProofAdapter = struct {
    pub const NodePtr = u8;

    pub fn ownMode(idx: NodePtr) sbi.ContainmentMode {
        return proof_graph.nodes[idx].own_mode;
    }

    pub fn hasParent(idx: NodePtr) bool {
        return proof_graph.nodes[idx].has_parent;
    }

    pub fn isValid(idx: NodePtr) bool {
        return proof_graph.nodes[idx].valid;
    }

    pub fn acquireParent(idx: NodePtr) ?NodePtr {
        const node = proof_graph.nodes[idx];
        if (!node.has_parent) return null;
        if (node.parent_idx >= NODE_COUNT) return null;
        proof_graph.acquired[node.parent_idx] += 1;
        return node.parent_idx;
    }

    pub fn release(idx: NodePtr) void {
        ziguard.assert(
            proof_graph.released[idx] < proof_graph.acquired[idx],
            "INV-CNT-002: ancestor walk never double-releases a node ref",
        );
        proof_graph.released[idx] += 1;
    }
};

pub export fn proof_ancestor_walk_sound_and_ref_balanced() void {
    proof_graph = .{};
    inline for (0..NODE_COUNT) |i| {
        proof_graph.nodes[i] = .{
            .own_mode = ziguard.any(sbi.ContainmentMode),
            .has_parent = ziguard.any(bool),
            .parent_idx = ziguard.anyRange(u8, 0, NODE_COUNT),
            .valid = ziguard.any(bool),
        };
    }
    const charter_sealed = ziguard.any(bool);

    const eff = policy.resolveEffectiveMode(
        ProofAdapter,
        WALK_MAX_DEPTH,
        0,
        charter_sealed,
    );

    // Every acquired reference across all 4 nodes is balanced by a release.
    inline for (0..NODE_COUNT) |i| {
        ziguard.assert(
            proof_graph.acquired[i] == proof_graph.released[i],
            "INV-CNT-002: ancestor walk balances all acquired node refcounts",
        );
    }

    // Effective mode is never weaker than start node's own mode.
    const n0 = proof_graph.nodes[0];
    ziguard.assert(
        @backingInt(eff) >= @backingInt(n0.own_mode),
        "INV-CNT-002: effective mode is at least as strict as own mode",
    );

    // Disappearing / broken parent pointer fails closed to .jail.
    if (n0.has_parent and n0.parent_idx >= NODE_COUNT) {
        ziguard.assert(
            eff == .jail,
            "INV-CNT-002: broken parent pointer fails closed to jail",
        );
    }

    // Invalid (dying) direct parent fails closed to .jail.
    if (n0.has_parent and n0.parent_idx < NODE_COUNT) {
        const p = proof_graph.nodes[n0.parent_idx];
        if (!p.valid) {
            ziguard.assert(
                eff == .jail,
                "INV-CNT-002: invalid ancestor state fails closed to jail",
            );
        } else if (p.has_parent or !charter_sealed) {
            ziguard.assert(
                @backingInt(eff) >= @backingInt(p.own_mode),
                "INV-CNT-002: valid non-decoupled parent mode is inherited",
            );
        }
    }

    // Sealed Charter decouples jailed top-level Root from child subtrees.
    const decoupled_root = charter_sealed and
        n0.own_mode == .normal and
        n0.has_parent and n0.parent_idx == 1 and
        proof_graph.nodes[1].valid and !proof_graph.nodes[1].has_parent and
        proof_graph.nodes[1].own_mode == .jail;
    if (decoupled_root) {
        ziguard.assert(
            eff == .normal,
            "INV-CNT-002: sealed Charter decouples Root jail from child",
        );
    }

    // Cycle 0 -> 1 -> 0 hits max_depth and fails closed to .jail.
    const two_cycle = n0.own_mode == .normal and
        n0.has_parent and n0.parent_idx == 1 and
        proof_graph.nodes[1].valid and
        proof_graph.nodes[1].own_mode == .normal and
        proof_graph.nodes[1].has_parent and
        proof_graph.nodes[1].parent_idx == 0;
    if (two_cycle) {
        ziguard.assert(
            eff == .jail,
            "INV-CNT-002: cycle in parent chain fails closed to jail",
        );
    }

    // Sibling isolation: jailed sibling node 2 does not affect 0 -> 1.
    const sibling_isolated = !charter_sealed and
        n0.own_mode == .normal and
        n0.has_parent and n0.parent_idx == 1 and
        proof_graph.nodes[1].valid and !proof_graph.nodes[1].has_parent and
        proof_graph.nodes[1].own_mode == .normal and
        proof_graph.nodes[2].own_mode == .jail;
    if (sibling_isolated) {
        ziguard.assert(
            eff == .normal,
            "INV-CNT-002: jailed sibling never contaminates unaffected branch",
        );
    }

    ziguard.cover(decoupled_root);
    ziguard.cover(two_cycle);
    ziguard.cover(sibling_isolated);
    ziguard.cover(n0.own_mode == .normal and n0.has_parent and
        n0.parent_idx == 1 and proof_graph.nodes[1].valid and
        proof_graph.nodes[1].own_mode == .restricted and
        !proof_graph.nodes[1].has_parent and !charter_sealed and
        eff == .restricted);
    ziguard.cover(n0.own_mode == .normal and n0.has_parent and
        n0.parent_idx == NODE_COUNT and eff == .jail);
    ziguard.cover(n0.own_mode == .normal and n0.has_parent and
        n0.parent_idx == 1 and !proof_graph.nodes[1].valid and eff == .jail);
}
