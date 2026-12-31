// Formal verification proofs for M-mode escape, probing, and spoofing tripwire
// sensors (`hypervisor/core/guest/tripwire.zig`, INV-TWR-001..004).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const hal = hv.hal;
const guest = hv.guest;
const queues = hv.queues;
const tripwire = hv.guest_tripwire;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_tripwire_counters_encoding_and_saturation() void {
    // 1. packTrapExitCode & flagForTrapKind totality and pairwise disjointness.
    const kind = ziguard.any(sbi.SecurityTrapKind);
    const kind2 = ziguard.any(sbi.SecurityTrapKind);
    const subcode = ziguard.any(u32);
    const packed_code = tripwire.packTrapExitCode(kind, subcode);
    ziguard.assert(
        (packed_code & 0xff) == @as(u32, @backingInt(kind)) and
            ((packed_code >> 8) & 0xffff) == (subcode & 0xffff) and
            (packed_code >> 24) == 0,
        "INV-TWR-001: packTrapExitCode packs kind & 16-bit subcode losslessly",
    );
    const flag = tripwire.flagForTrapKind(kind);
    const flag2 = tripwire.flagForTrapKind(kind2);
    ziguard.assert(
        (kind == .none and flag == 0) or
            (kind != .none and flag != 0 and @popCount(flag) == 1),
        "INV-TWR-001: every non-none trap kind maps to a single bit",
    );
    if (kind != .none and kind2 != .none and kind != kind2) {
        ziguard.assert(
            flag != flag2,
            "INV-TWR-001: distinct non-none trap kinds map to disjoint flags",
        );
    }

    // 2. Policy predicates fail closed.
    const has_p = ziguard.any(bool);
    const trusted = ziguard.any(bool);
    const steward = ziguard.any(bool);
    const standby = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    ziguard.assert(
        tripwire.shouldRecordUntrustedViolation(has_p, trusted, steward) ==
            (has_p and !trusted and !steward),
        "INV-TWR-001: only untrusted non-steward children accrue SBI traps",
    );
    ziguard.assert(
        tripwire.isProtectedStewardGuest(steward, standby, sealed) ==
            ((steward or standby) and sealed),
        "INV-TWR-001: auto-jail shield requires sealed Charter & Steward/Root",
    );

    // 3. Saturating u16-in-u32 increment never wraps (even on corrupt u32).
    var raw_u32: u32 = ziguard.any(u32);
    const before_clamped = tripwire.clampAtomicU16(&raw_u32);
    const after_inc = tripwire.atomicIncSatU16InU32(&raw_u32);
    const exp_inc: u16 = before_clamped +| 1;
    ziguard.assert(
        after_inc == exp_inc and after_inc >= before_clamped and
            tripwire.clampAtomicU16(&raw_u32) == after_inc,
        "INV-TWR-002: atomicIncSatU16InU32 is strictly monotonic & never wraps",
    );

    // 4. Saturating u64 flow counters & exact saturating spoof/SYN increments.
    var stats = tripwire.GuestFlowStats{
        .tx_packets = ziguard.any(u64),
        .tx_bytes = ziguard.any(u64),
        .rx_packets = ziguard.any(u64),
        .rx_bytes = ziguard.any(u64),
        .lateral_probes = ziguard.any(u32),
        .spoof_drops = ziguard.any(u32),
        .upward_syn_probes = ziguard.any(u32),
    };
    const txp0 = stats.tx_packets;
    const txb0 = stats.tx_bytes;
    const rxp0 = stats.rx_packets;
    const rxb0 = stats.rx_bytes;
    const tx_len = ziguard.any(usize);
    const rx_len = ziguard.any(usize);
    tripwire.recordFlowTxRaw(&stats, tx_len);
    tripwire.recordFlowRxRaw(&stats, rx_len);
    ziguard.assert(
        stats.tx_packets == (txp0 +| 1) and stats.tx_packets >= txp0 and
            stats.tx_bytes == (txb0 +| @as(u64, @intCast(tx_len))) and
            stats.tx_bytes >= txb0 and
            stats.rx_packets == (rxp0 +| 1) and stats.rx_packets >= rxp0 and
            stats.rx_bytes == (rxb0 +| @as(u64, @intCast(rx_len))) and
            stats.rx_bytes >= rxb0,
        "INV-TWR-002: TX/RX packet and byte counters saturate monotonically",
    );

    const sp0 = tripwire.clampAtomicU16(&stats.spoof_drops);
    const sp1 = tripwire.recordSpoofDropRaw(&stats);
    const syn0 = tripwire.clampAtomicU16(&stats.upward_syn_probes);
    const syn1 = tripwire.recordUpwardSynProbeRaw(&stats);
    ziguard.assert(
        sp1 == (sp0 +| 1) and syn1 == (syn0 +| 1),
        "INV-TWR-002: spoof_drops & upward_syn_probes increment saturating",
    );

    // 5. Snapshot and full 4-word mask reset zeroization.
    const cid_in = ziguard.any(u64);
    const snap = tripwire.snapshotFlowStatsRaw(cid_in, &stats);
    ziguard.assert(
        snap.target_cid == cid_in and snap.tx_packets == stats.tx_packets and
            snap.tx_bytes == stats.tx_bytes and
            snap.rx_packets == stats.rx_packets and
            snap.rx_bytes == stats.rx_bytes and
            snap.spoof_drops == sp1 and snap.upward_syn_probes == syn1,
        "INV-TWR-004: snapshotFlowStatsRaw reports exact clamped counters",
    );

    var traps: u32 = ziguard.any(u32);
    var flags: u32 = ziguard.any(u32);
    for (&stats.lateral_peer_mask) |*w| w.* = ziguard.any(u64);
    tripwire.resetTripwireStateRaw(&traps, &flags, &stats);
    for (stats.lateral_peer_mask) |w| {
        ziguard.assert(
            w == 0,
            "INV-TWR-004: resetTripwireStateRaw zeroes every lateral mask word",
        );
    }
    const snap_zero = tripwire.snapshotFlowStatsRaw(guest.CID_SELF, &stats);
    ziguard.assert(
        traps == 0 and flags == 0 and snap_zero.tx_packets == 0 and
            snap_zero.tx_bytes == 0 and snap_zero.rx_packets == 0 and
            snap_zero.rx_bytes == 0 and snap_zero.lateral_probes == 0 and
            snap_zero.spoof_drops == 0 and snap_zero.distinct_peers == 0 and
            snap_zero.upward_syn_probes == 0,
        "INV-TWR-004: resetTripwireStateRaw clears all traps, flags, & stats",
    );

    ziguard.cover(kind != .none and kind2 != .none and kind != kind2);
    ziguard.cover(before_clamped == std.math.maxInt(u16));
    ziguard.cover(before_clamped < std.math.maxInt(u16));
    ziguard.cover(sp0 < std.math.maxInt(u16));
    ziguard.cover(sp0 == std.math.maxInt(u16));
    ziguard.cover(syn0 < std.math.maxInt(u16));
    ziguard.cover(syn0 == std.math.maxInt(u16));
    ziguard.cover(txb0 == std.math.maxInt(u64) and tx_len > 0);
    ziguard.cover(kind == .east_west_lateral_scan);
}

const MockTrapState = struct {
    has_parent: bool,
    is_trusted: bool,
    is_steward: bool,
    is_standby_root: bool,
    charter_sealed: bool,
    local_cid: usize = 7,
    own_mode: sbi.ContainmentMode,
    traps: u32,
    flags: u32,
    stats: tripwire.GuestFlowStats = .{},
    parent_events: queues.EventQueueCap(4) = .{},
    parent_refs: u32 = 0,
    jail_calls: u32 = 0,
};

const MockTrapOps = struct {
    pub const Ctx = *MockTrapState;
    pub const ParentTok = u8;

    pub fn acquireParent(s: Ctx) ?ParentTok {
        if (!s.has_parent) return null;
        s.parent_refs += 1;
        return 1;
    }
    pub fn releaseParent(s: Ctx, tok: ParentTok) void {
        ziguard.assert(
            tok == 1 and s.parent_refs > 0,
            "INV-TWR-003: parent refcount release is strictly balanced",
        );
        s.parent_refs -= 1;
    }
    pub fn trapsPtr(s: Ctx) *u32 {
        return &s.traps;
    }
    pub fn flagsPtr(s: Ctx) *u32 {
        return &s.flags;
    }
    pub fn statsPtr(s: Ctx) *tripwire.GuestFlowStats {
        return &s.stats;
    }
    pub fn localCid(s: Ctx) usize {
        return s.local_cid;
    }
    pub fn isProtectedSteward(s: Ctx) bool {
        return tripwire.isProtectedStewardGuest(
            s.is_steward,
            s.is_standby_root,
            s.charter_sealed,
        );
    }
    pub fn loadOwnMode(s: Ctx) sbi.ContainmentMode {
        return s.own_mode;
    }
    pub fn setOwnModeJail(s: Ctx) void {
        s.own_mode = .jail;
        s.jail_calls += 1;
    }
    pub fn pushParentSecurityEvent(
        s: Ctx,
        _: ParentTok,
        ev: sbi.Event,
    ) void {
        s.parent_events.push(ev);
    }
    pub fn canRecordUntrustedViolation(s: Ctx) bool {
        return tripwire.shouldRecordUntrustedViolation(
            s.has_parent,
            s.is_trusted,
            s.is_steward,
        );
    }
    pub fn fireLateralTrap(s: Ctx, subcode: u32, distinct: u16) void {
        tripwire.recordSecurityTrapWith(
            MockTrapOps,
            s,
            .east_west_lateral_scan,
            subcode,
            distinct,
            false,
        );
    }
};

pub export fn proof_tripwire_trap_escalation_and_lateral_scan() void {
    hal.proof.initHavoc();

    // 1. Symbolic state transition of recordSecurityTrapWith.
    const init_traps = ziguard.anyRange(u32, 0, 4);
    const init_flags = ziguard.any(u32);
    const init_mode = ziguard.any(sbi.ContainmentMode);
    const kind = ziguard.any(sbi.SecurityTrapKind);
    const subcode = ziguard.any(u32);
    const detail = ziguard.any(u64);
    const immediate = ziguard.any(bool);

    var st = MockTrapState{
        .has_parent = ziguard.any(bool),
        .is_trusted = ziguard.any(bool),
        .is_steward = ziguard.any(bool),
        .is_standby_root = ziguard.any(bool),
        .charter_sealed = ziguard.any(bool),
        .own_mode = init_mode,
        .traps = init_traps,
        .flags = init_flags,
    };
    const was_aj = (init_flags & sbi.ContainmentFlags.AUTO_JAILED_ON_TRAP) != 0;
    const is_prot = tripwire.isProtectedStewardGuest(
        st.is_steward,
        st.is_standby_root,
        st.charter_sealed,
    );

    tripwire.recordSecurityTrapWith(
        MockTrapOps,
        &st,
        kind,
        subcode,
        detail,
        immediate,
    );
    ziguard.assert(
        st.parent_refs == 0 and st.parent_events.getCount() <= 4,
        "INV-TWR-003: parent refcount balanced & alert ring strictly bounded",
    );

    if (!st.has_parent) {
        ziguard.assert(
            st.traps == init_traps and st.flags == init_flags and
                st.own_mode == init_mode and st.parent_events.getCount() == 0,
            "INV-TWR-003: root/orphan guest trap is a safe no-op",
        );
    } else {
        const exp_cnt: u16 = @intCast(init_traps + 1);
        const kflag = tripwire.flagForTrapKind(kind);
        ziguard.assert(
            tripwire.clampAtomicU16(&st.traps) == exp_cnt and
                (tripwire.loadSecurityTrapFlagsRaw(&st.flags) & kflag) == kflag,
            "INV-TWR-003: child trap increments counter and latches kind flag",
        );
        const expect_ev = !was_aj or immediate;
        const exp_cnt_ev: usize = if (expect_ev) 1 else 0;
        ziguard.assert(
            st.parent_events.getCount() == exp_cnt_ev,
            "INV-TWR-003: post-auto-jail spam suppressed unless immediate",
        );
        if (expect_ev) {
            const ev = st.parent_events.peekFiltered(0).?;
            ziguard.assert(
                ev.cid == st.local_cid and
                    ev.event_type ==
                        @backingInt(sbi.EventType.child_security_trap) and
                    ev.exit_code == tripwire.packTrapExitCode(kind, subcode) and
                    ev._reserved == detail,
                "INV-TWR-003: parent alert carries authentic child CID & code",
            );
        }
        const should_jail = !is_prot and
            (immediate or exp_cnt >= tripwire.AUTO_JAIL_TRAP_THRESHOLD);
        if (should_jail) {
            ziguard.assert(
                st.own_mode == .jail and
                    (st.flags & sbi.ContainmentFlags.AUTO_JAILED_ON_TRAP) != 0,
                "INV-TWR-003: threshold or immediate trap auto-jails child",
            );
        } else {
            ziguard.assert(
                st.own_mode == init_mode and st.jail_calls == 0,
                "INV-TWR-003: sealed Steward or sub-threshold never auto-jails",
            );
        }
    }

    // 2. Full-usize lateral probe bounds & underflow safety.
    var lat_bounds = MockTrapState{
        .has_parent = true,
        .is_trusted = false,
        .is_steward = false,
        .is_standby_root = false,
        .charter_sealed = false,
        .own_mode = .normal,
        .traps = 0,
        .flags = 0,
    };
    const cid_a = ziguard.any(usize);
    tripwire.recordLateralProbeWith(MockTrapOps, &lat_bounds, cid_a);
    const after_a = tripwire.countDistinctPeers(
        &lat_bounds.stats.lateral_peer_mask,
    );
    ziguard.assert(
        lat_bounds.stats.lateral_probes == 1 and lat_bounds.traps == 0 and
            (if (cid_a < guest.CID_FIRST_CHILD) after_a == 0 else after_a == 1),
        "INV-TWR-004: lateral probe rejects < CID_FIRST_CHILD & never panics",
    );

    // 3. Exact distinct-peer threshold: 3 repeats to same peer stay at 0 traps;
    //    1st and 2nd distinct stay at 0; 3rd distinct fires once; 4th stays 1.
    var lat = MockTrapState{
        .has_parent = true,
        .is_trusted = ziguard.any(bool),
        .is_steward = ziguard.any(bool),
        .is_standby_root = false,
        .charter_sealed = false,
        .own_mode = .normal,
        .traps = 0,
        .flags = 0,
    };
    const cid_b = ziguard.anyRange(usize, 2, 65);
    const cid_c = ziguard.anyRange(usize, 66, 129);
    const cid_d = ziguard.anyRange(usize, 130, 193);
    const cid_e = ziguard.anyRange(usize, 194, 257);

    tripwire.recordLateralProbeWith(MockTrapOps, &lat, cid_b);
    ziguard.assert(
        tripwire.countDistinctPeers(&lat.stats.lateral_peer_mask) == 1 and
            lat.traps == 0,
        "INV-TWR-004: 1st distinct peer never fires lateral trap",
    );
    tripwire.recordLateralProbeWith(MockTrapOps, &lat, cid_b);
    tripwire.recordLateralProbeWith(MockTrapOps, &lat, cid_b);
    ziguard.assert(
        lat.stats.lateral_probes == 3 and
            tripwire.countDistinctPeers(&lat.stats.lateral_peer_mask) == 1 and
            lat.traps == 0,
        "INV-TWR-004: 3 repeated probes to same peer never fire lateral trap",
    );

    tripwire.recordLateralProbeWith(MockTrapOps, &lat, cid_c);
    ziguard.assert(
        tripwire.countDistinctPeers(&lat.stats.lateral_peer_mask) == 2 and
            lat.traps == 0,
        "INV-TWR-004: 2nd distinct peer remains below lateral threshold",
    );

    tripwire.recordLateralProbeWith(MockTrapOps, &lat, cid_d);
    const d_3 = tripwire.countDistinctPeers(&lat.stats.lateral_peer_mask);
    const untrusted_child = !lat.is_trusted and !lat.is_steward;
    ziguard.assert(
        d_3 == tripwire.LATERAL_SCAN_DISTINCT_PEERS and lat.parent_refs == 0,
        "INV-TWR-004: 3rd disjoint peer reaches LATERAL_SCAN_DISTINCT_PEERS",
    );
    if (untrusted_child) {
        ziguard.assert(
            lat.traps == 1 and
                (lat.flags & sbi.ContainmentFlags.TRAP_LATERAL_SCAN) != 0 and
                lat.parent_events.getCount() == 1,
            "INV-TWR-004: 3rd distinct peer fires untrusted lateral trap once",
        );
    } else {
        ziguard.assert(
            lat.traps == 0 and lat.parent_events.getCount() == 0,
            "INV-TWR-004: trusted or steward guest never fires lateral trap",
        );
    }

    // 4th distinct peer in word 3 confirms once-only trap latching.
    tripwire.recordLateralProbeWith(MockTrapOps, &lat, cid_e);
    ziguard.assert(
        tripwire.countDistinctPeers(&lat.stats.lateral_peer_mask) == 4 and
            lat.traps == (if (untrusted_child) @as(u32, 1) else @as(u32, 0)),
        "INV-TWR-004: 4th distinct peer does not re-fire latched lateral trap",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(!st.has_parent);
    ziguard.cover(st.has_parent and !is_prot and
        init_traps + 1 == tripwire.AUTO_JAIL_TRAP_THRESHOLD and !immediate);
    ziguard.cover(st.has_parent and is_prot and immediate);
    ziguard.cover(st.has_parent and was_aj and !immediate);
    ziguard.cover(cid_a < guest.CID_FIRST_CHILD);
    ziguard.cover(untrusted_child and lat.traps == 1);
    ziguard.cover(!untrusted_child and lat.traps == 0);
}
