// Formal verification proofs for Guest VM state transitions, capability
// delegation rules, CID/vCore classification, and gateway port allowlists
// (`hypervisor/core/guest.zig`, INV-GST-001..003).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_guest_state_transitions_and_trust_flags() void {
    // 1. CBMC-chosen multi-step guest lifecycle & trust/delegation state
    //    machine proving reachability, .dying irreversibility, & revocation.
    const Op = enum(u8) {
        to_valid,
        to_restarting,
        to_dying,
        revoke_trust,
    };
    var state: guest.GuestState = ziguard.any(guest.GuestState);
    var ever_dying: bool = (state == .dying);

    const init_trusted = ziguard.any(bool);
    const has_pt = ziguard.any(bool);
    var trust_slot: bool = init_trusted;
    var del_slot: bool = guest.initialCanDelegatePassthrough(
        init_trusted,
        has_pt,
    );
    var ever_revoked = false;

    ziguard.assert(
        !del_slot or (init_trusted and has_pt),
        "INV-GST-002: delegation requires both trusted and host passthrough",
    );
    ziguard.assert(
        !(init_trusted and has_pt) or del_slot,
        "INV-GST-002: trusted guest with host passthrough can delegate",
    );

    var saw_restart_to_valid = false;
    var saw_restart_rejected = false;
    var saw_valid_to_dying = false;

    for (0..5) |_| {
        const op = ziguard.any(Op);
        switch (op) {
            .to_valid => {
                const ok = guest.isValidStateTransition(state, .valid);
                ziguard.assert(
                    ok == guest.canResetState(state),
                    "INV-GST-001: canResetState matches valid transition",
                );
                if (ok) {
                    if (state == .restarting) saw_restart_to_valid = true;
                    state = .valid;
                }
            },
            .to_restarting => {
                const ok = guest.isValidStateTransition(state, .restarting);
                if (state == .restarting) {
                    saw_restart_rejected = true;
                    ziguard.assert(
                        !ok,
                        "INV-GST-001: restarting forbids self-restarting",
                    );
                }
                if (ok) state = .restarting;
            },
            .to_dying => {
                const ok = guest.isValidStateTransition(state, .dying);
                ziguard.assert(
                    ok == guest.canBeginTerminate(state),
                    "INV-GST-001: canBeginTerminate matches dying transition",
                );
                if (ok) {
                    if (state == .valid) saw_valid_to_dying = true;
                    state = .dying;
                    ever_dying = true;
                }
            },
            .revoke_trust => {
                guest.revokeTrustFlags(&trust_slot, &del_slot);
                ever_revoked = true;
            },
        }

        // Universal reachability & irreversibility invariants at every step.
        if (ever_dying) {
            ziguard.assert(
                state == .dying and
                    !guest.isValidStateTransition(state, .valid) and
                    !guest.isValidStateTransition(state, .restarting) and
                    !guest.isValidStateTransition(state, .dying) and
                    !guest.canAcquireLiveState(state) and
                    !guest.canResetState(state) and
                    !guest.canBeginTerminate(state),
                "INV-GST-001: .dying is strictly absorbing and irreversible",
            );
        }
        if (state == .restarting) {
            ziguard.assert(
                !guest.canAcquireLiveState(state) and
                    guest.canResetState(state) and
                    guest.canBeginTerminate(state),
                "INV-GST-001: restarting blocks live acquire, allows reset/die",
            );
        }
        if (state == .valid) {
            ziguard.assert(
                guest.canAcquireLiveState(state) and
                    guest.canResetState(state) and
                    guest.canBeginTerminate(state),
                "INV-GST-001: valid guest permits acquire, reset, & terminate",
            );
        }
        ziguard.assert(
            !del_slot or trust_slot,
            "INV-GST-002: delegation never persists without trust",
        );
        if (ever_revoked) {
            ziguard.assert(
                !trust_slot and !del_slot,
                "INV-GST-002: revokeTrustFlags permanently clears both flags",
            );
        }
    }

    ziguard.cover(saw_restart_to_valid);
    ziguard.cover(saw_restart_rejected);
    ziguard.cover(saw_valid_to_dying);
    ziguard.cover(ever_revoked and init_trusted and has_pt);
}

pub export fn proof_guest_cid_vcore_and_gateway_ports() void {
    // 1. Total overflow-free CID classification across full usize domain.
    const cid = ziguard.any(usize);
    const target = guest.classifyCid(cid);
    switch (target) {
        .parent => ziguard.assert(
            cid == guest.CID_PARENT,
            "INV-GST-003: .parent matches CID_PARENT exactly",
        ),
        .self => ziguard.assert(
            cid == guest.CID_SELF,
            "INV-GST-003: .self matches CID_SELF exactly",
        ),
        .child_static => |idx| ziguard.assert(
            idx < guest.STATIC_CHILD_HANDLES and
                cid == idx + guest.CID_FIRST_CHILD,
            "INV-GST-003: static child index is in-bounds and bijective",
        ),
        .child_dynamic => |d| ziguard.assert(
            d.handle_idx >= guest.STATIC_CHILD_HANDLES and
                d.handle_idx < guest.MAX_CHILD_HANDLES and
                d.bucket < guest.DYNAMIC_CHILD_BUCKETS and
                d.bucket == d.handle_idx % guest.DYNAMIC_CHILD_BUCKETS and
                cid == d.handle_idx + guest.CID_FIRST_CHILD,
            "INV-GST-003: dynamic child handle & bucket are strictly bounded",
        ),
        .invalid => ziguard.assert(
            cid >= guest.CID_FIRST_CHILD + guest.MAX_CHILD_HANDLES,
            "INV-GST-003: invalid CID iff >= CID_FIRST_CHILD + MAX_HANDLES",
        ),
    }

    // 2. Total vCore ID classification across full u32 domain.
    const vid = ziguard.any(u32);
    switch (guest.classifyVcoreId(vid)) {
        .static_slot => |s| ziguard.assert(
            s < guest.STATIC_VCORES and s == vid,
            "INV-GST-003: static vCore slot is strictly < STATIC_VCORES",
        ),
        .dynamic_bucket => |b| ziguard.assert(
            vid >= guest.STATIC_VCORES and
                b < guest.VCORE_HASH_BUCKETS and
                b == vid % guest.VCORE_HASH_BUCKETS,
            "INV-GST-003: dynamic vCore bucket is strictly bounded",
        ),
    }

    // 3. Gateway port allowlist across ALL counts 0..10 (incl. truncation &
    //    corrupt counts).
    var slots: [guest.MAX_ALLOWED_GW_PORTS]u16 = @splat(0);
    var count: u8 = 0;
    const probe = ziguard.any(u16);
    const def_ok = guest.isDefaultGatewayPort(probe);
    ziguard.assert(
        guest.isGatewayPortAllowedRaw(&slots, &count, probe) == def_ok,
        "INV-GST-003: empty gateway port allowlist falls back to defaults",
    );
    ziguard.assert(
        !guest.isDefaultGatewayPort(22) and guest.isDefaultGatewayPort(53),
        "INV-GST-003: default gateway allowlist permits DNS and blocks SSH",
    );

    const custom_len = ziguard.anyRange(usize, 0, 10);
    var raw_ports: [10]u16 = undefined;
    for (0..10) |i| raw_ports[i] = ziguard.any(u16);

    guest.setAllowedGatewayPortsRaw(&slots, &count, raw_ports[0..custom_len]);
    const exp_count: usize = @min(custom_len, guest.MAX_ALLOWED_GW_PORTS);
    ziguard.assert(
        count == exp_count,
        "INV-GST-003: gateway allowlist clamps count to MAX_ALLOWED_GW_PORTS",
    );
    for (0..guest.MAX_ALLOWED_GW_PORTS) |i| {
        if (i < exp_count) {
            ziguard.assert(
                slots[i] == raw_ports[i],
                "INV-GST-003: active gateway port slots match prefix exact",
            );
        } else {
            ziguard.assert(
                slots[i] == 0,
                "INV-GST-003: unused gateway port slots are zeroed",
            );
        }
    }

    // Exact membership check for ALL valid counts 0..MAX_ALLOWED_GW_PORTS.
    const exp_allowed: bool = if (exp_count == 0)
        def_ok
    else blk: {
        var matched = false;
        for (0..guest.MAX_ALLOWED_GW_PORTS) |i| {
            if (i < exp_count and raw_ports[i] == probe) matched = true;
        }
        break :blk matched;
    };
    ziguard.assert(
        guest.isGatewayPortAllowedRaw(&slots, &count, probe) == exp_allowed,
        "INV-GST-003: custom allowlist matches exact set for all counts 0..8",
    );

    // Explicitly verify truncated ports beyond MAX_ALLOWED_GW_PORTS are denied
    // when distinct from the retained prefix.
    if (custom_len > guest.MAX_ALLOWED_GW_PORTS) {
        const trunc_idx = ziguard.anyRange(
            usize,
            guest.MAX_ALLOWED_GW_PORTS,
            custom_len - 1,
        );
        const trunc_port = raw_ports[trunc_idx];
        var in_prefix = false;
        for (0..guest.MAX_ALLOWED_GW_PORTS) |i| {
            if (raw_ports[i] == trunc_port) in_prefix = true;
        }
        const trunc_allowed = guest.isGatewayPortAllowedRaw(
            &slots,
            &count,
            trunc_port,
        );
        ziguard.assert(
            trunc_allowed == in_prefix,
            "INV-GST-003: truncated ports past MAX_ALLOWED_GW_PORTS denied",
        );
    }

    // Corrupt count > MAX_ALLOWED_GW_PORTS clamps and returns exact match!
    var corrupt_cnt: u8 = ziguard.any(u8);
    const corrupt_got = guest.isGatewayPortAllowedRaw(
        &slots,
        &corrupt_cnt,
        probe,
    );
    const exp_corrupt: bool = if (corrupt_cnt == 0)
        def_ok
    else blk: {
        const n: usize = @min(corrupt_cnt, guest.MAX_ALLOWED_GW_PORTS);
        var matched = false;
        for (0..guest.MAX_ALLOWED_GW_PORTS) |i| {
            if (i < n and slots[i] == probe) matched = true;
        }
        break :blk matched;
    };
    ziguard.assert(
        corrupt_got == exp_corrupt,
        "INV-GST-003: corrupt count clamps to MAX_ALLOWED_GW_PORTS exactly",
    );

    ziguard.cover(target == .parent);
    ziguard.cover(target == .self);
    ziguard.cover(target == .child_static);
    ziguard.cover(target == .child_dynamic);
    ziguard.cover(target == .invalid);
    ziguard.cover(vid < guest.STATIC_VCORES);
    ziguard.cover(vid >= guest.STATIC_VCORES);
    ziguard.cover(custom_len == 0);
    ziguard.cover(custom_len == 5 and exp_allowed);
    ziguard.cover(custom_len > guest.MAX_ALLOWED_GW_PORTS);
    ziguard.cover(corrupt_cnt > guest.MAX_ALLOWED_GW_PORTS and corrupt_got);
}
