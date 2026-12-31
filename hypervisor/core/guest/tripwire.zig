// M-mode Escape, Probing, and Spoofing Tripwire Sensors.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");
const quota_mod = @import("quota.zig");
const containment_mod = @import("containment.zig");
const sbi = @import("interface").sbi;

pub const AUTO_JAIL_TRAP_THRESHOLD: u16 = 3;
pub const LATERAL_SCAN_DISTINCT_PEERS: u16 = 3;
pub const LATERAL_MASK_WORDS: usize = 4;

pub const GuestFlowStats = struct {
    tx_packets: u64 = 0,
    tx_bytes: u64 = 0,
    rx_packets: u64 = 0,
    rx_bytes: u64 = 0,
    lateral_probes: u32 = 0,
    spoof_drops: u32 = 0,
    upward_syn_probes: u32 = 0,
    lateral_peer_mask: [LATERAL_MASK_WORDS]u64 = @splat(0),
};

pub fn packTrapExitCode(kind: sbi.SecurityTrapKind, subcode: u32) u32 {
    return @as(u32, @backingInt(kind)) | ((subcode & 0xffff) << 8);
}

pub fn flagForTrapKind(kind: sbi.SecurityTrapKind) u32 {
    return switch (kind) {
        .none => 0,
        .sbi_privilege_violation => sbi.ContainmentFlags.TRAP_SBI_VIOLATION,
        .stage2_guard_fault => sbi.ContainmentFlags.TRAP_STAGE2_GUARD,
        .l2_frame_spoof => sbi.ContainmentFlags.TRAP_L2_SPOOF,
        .upward_port_probe => sbi.ContainmentFlags.TRAP_UPWARD_PROBE,
        .east_west_lateral_scan => sbi.ContainmentFlags.TRAP_LATERAL_SCAN,
    };
}

/// Returns true iff an untrusted non-steward child VM should accrue
/// privilege-violation or lateral-scan traps.
pub fn shouldRecordUntrustedViolation(
    has_parent: bool,
    is_trusted: bool,
    is_steward: bool,
) bool {
    return has_parent and !is_trusted and !is_steward;
}

/// Returns true iff a Steward or Standby Root is shielded from automatic
/// trap-triggered jailing under a sealed Charter.
pub fn isProtectedStewardGuest(
    is_steward: bool,
    is_standby_root: bool,
    charter_sealed: bool,
) bool {
    return (is_steward or is_standby_root) and charter_sealed;
}

/// Atomically increments a u32 counter saturating at `maxInt(u16)` without
/// ever wrapping back to 0.
pub fn atomicIncSatU16InU32(ptr: *u32) u16 {
    var cur = @atomicLoad(u32, ptr, .acquire);
    while (true) {
        if (cur == std.math.maxInt(u16)) return std.math.maxInt(u16);
        const next: u32 = if (cur > std.math.maxInt(u16))
            std.math.maxInt(u16)
        else
            cur + 1;
        if (@cmpxchgWeak(
            u32,
            ptr,
            cur,
            next,
            .acq_rel,
            .acquire,
        )) |observed| {
            cur = observed;
            continue;
        }
        return @intCast(next);
    }
}

/// Atomically adds `delta` to a u64 counter, saturating at `maxInt(u64)`
/// without wraparound.
pub fn atomicAddSatU64(ptr: *u64, delta: u64) u64 {
    var cur = @atomicLoad(u64, ptr, .acquire);
    if (delta == 0) return cur;
    while (cur < std.math.maxInt(u64)) {
        const next = cur +| delta;
        if (@cmpxchgWeak(
            u64,
            ptr,
            cur,
            next,
            .acq_rel,
            .acquire,
        )) |observed| {
            cur = observed;
            continue;
        }
        return next;
    }
    return std.math.maxInt(u64);
}

pub fn clampAtomicU16(ptr: *const u32) u16 {
    const raw = @atomicLoad(u32, ptr, .acquire);
    const capped: u32 = @min(raw, @as(u32, std.math.maxInt(u16)));
    return @intCast(capped);
}

pub fn loadSecurityTrapFlagsRaw(ptr: *const u32) u32 {
    return @atomicLoad(u32, ptr, .acquire);
}

pub fn loadSecurityTrapCount(g: *const guest_mod.Guest) u16 {
    return clampAtomicU16(&g.security_traps);
}

pub fn loadSecurityTrapFlags(g: *const guest_mod.Guest) u32 {
    return loadSecurityTrapFlagsRaw(&g.security_trap_flags);
}

pub fn resetTripwireStateRaw(
    traps: *u32,
    flags: *u32,
    stats: *GuestFlowStats,
) void {
    @atomicStore(u32, traps, 0, .release);
    @atomicStore(u32, flags, 0, .release);
    @atomicStore(u64, &stats.tx_packets, 0, .release);
    @atomicStore(u64, &stats.tx_bytes, 0, .release);
    @atomicStore(u64, &stats.rx_packets, 0, .release);
    @atomicStore(u64, &stats.rx_bytes, 0, .release);
    @atomicStore(u32, &stats.lateral_probes, 0, .release);
    @atomicStore(u32, &stats.spoof_drops, 0, .release);
    @atomicStore(u32, &stats.upward_syn_probes, 0, .release);
    for (&stats.lateral_peer_mask) |*w| {
        @atomicStore(u64, w, 0, .release);
    }
}

pub fn resetTripwireState(g: *guest_mod.Guest) void {
    resetTripwireStateRaw(
        &g.security_traps,
        &g.security_trap_flags,
        &g.flow_stats,
    );
}

/// Core M-mode security trap state machine: increments saturating trap count,
/// latches trap-kind flag, pushes bounded parent alert event (suppressing
/// post-auto-jail spam), and enforces auto-jail threshold while respecting
/// sealed Constitutional Stewards.
pub fn recordSecurityTrapWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    kind: sbi.SecurityTrapKind,
    subcode: u32,
    detail: u64,
    auto_jail_immediate: bool,
) void {
    const parent = Ops.acquireParent(ctx) orelse return;
    defer Ops.releaseParent(ctx, parent);
    const count = atomicIncSatU16InU32(Ops.trapsPtr(ctx));
    const kind_flag = flagForTrapKind(kind);
    const flags_ptr = Ops.flagsPtr(ctx);
    const prev_flags = if (kind_flag != 0)
        @atomicRmw(u32, flags_ptr, .Or, kind_flag, .acq_rel)
    else
        loadSecurityTrapFlagsRaw(flags_ptr);

    const is_protected_steward = Ops.isProtectedSteward(ctx);
    const already_auto_jailed =
        (prev_flags & sbi.ContainmentFlags.AUTO_JAILED_ON_TRAP) != 0;

    // Suppress redundant trap queue pushes once a child is already auto-jailed
    // so one noisy compromised child cannot evict sibling trap records.
    if (!already_auto_jailed or auto_jail_immediate) {
        Ops.pushParentSecurityEvent(ctx, parent, .{
            .cid = @intCast(Ops.localCid(ctx)),
            .event_type = @backingInt(sbi.EventType.child_security_trap),
            .exit_code = packTrapExitCode(kind, subcode),
            ._reserved = detail,
        });
    }

    if (!is_protected_steward and
        (auto_jail_immediate or count >= AUTO_JAIL_TRAP_THRESHOLD))
    {
        const old_aj = @atomicRmw(
            u32,
            flags_ptr,
            .Or,
            sbi.ContainmentFlags.AUTO_JAILED_ON_TRAP,
            .acq_rel,
        );
        if ((old_aj & sbi.ContainmentFlags.AUTO_JAILED_ON_TRAP) == 0 or
            Ops.loadOwnMode(ctx) != .jail)
        {
            Ops.setOwnModeJail(ctx);
        }
    }
}

const GuestTrapOps = struct {
    pub const Ctx = *guest_mod.Guest;
    pub const ParentTok = *guest_mod.Guest;

    pub fn acquireParent(g: Ctx) ?ParentTok {
        return g.acquireParent();
    }
    pub fn releaseParent(_: Ctx, p: ParentTok) void {
        p.releaseRef();
    }
    pub fn trapsPtr(g: Ctx) *u32 {
        return &g.security_traps;
    }
    pub fn flagsPtr(g: Ctx) *u32 {
        return &g.security_trap_flags;
    }
    pub fn statsPtr(g: Ctx) *GuestFlowStats {
        return &g.flow_stats;
    }
    pub fn localCid(g: Ctx) usize {
        return g.local_cid;
    }
    pub fn isProtectedSteward(g: Ctx) bool {
        return isProtectedStewardGuest(
            g.loadSteward(),
            g.loadStandbyRoot(),
            @import("../sbi/charter.zig").isCharterSealed(),
        );
    }
    pub fn loadOwnMode(g: Ctx) sbi.ContainmentMode {
        return containment_mod.loadGuestOwnMode(g);
    }
    pub fn setOwnModeJail(g: Ctx) void {
        containment_mod.setGuestContainmentMode(g, .jail);
    }
    pub fn pushParentSecurityEvent(_: Ctx, p: ParentTok, ev: sbi.Event) void {
        p.security_events.push(ev);
    }
    pub fn canRecordUntrustedViolation(g: Ctx) bool {
        return shouldRecordUntrustedViolation(
            g.hasParent(),
            g.loadTrusted(),
            g.loadSteward(),
        );
    }
    pub fn fireLateralTrap(g: Ctx, subcode: u32, distinct: u16) void {
        recordSecurityTrap(
            g,
            .east_west_lateral_scan,
            subcode,
            distinct,
            false,
        );
    }
};

pub fn recordSecurityTrap(
    g: *guest_mod.Guest,
    kind: sbi.SecurityTrapKind,
    subcode: u32,
    detail: u64,
    auto_jail_immediate: bool,
) void {
    recordSecurityTrapWith(
        GuestTrapOps,
        g,
        kind,
        subcode,
        detail,
        auto_jail_immediate,
    );
}

pub fn recordUntrustedSbiViolation(
    g: *guest_mod.Guest,
    fid: usize,
    detail: u64,
) void {
    if (GuestTrapOps.canRecordUntrustedViolation(g)) {
        recordSecurityTrap(
            g,
            .sbi_privilege_violation,
            @truncate(fid),
            detail,
            false,
        );
    }
}

pub fn recordFlowTxRaw(stats: *GuestFlowStats, byte_len: usize) void {
    _ = atomicAddSatU64(&stats.tx_packets, 1);
    _ = atomicAddSatU64(&stats.tx_bytes, @as(u64, @intCast(byte_len)));
}

pub fn recordFlowRxRaw(stats: *GuestFlowStats, byte_len: usize) void {
    _ = atomicAddSatU64(&stats.rx_packets, 1);
    _ = atomicAddSatU64(&stats.rx_bytes, @as(u64, @intCast(byte_len)));
}

pub fn recordSpoofDropRaw(stats: *GuestFlowStats) u16 {
    return atomicIncSatU16InU32(&stats.spoof_drops);
}

pub fn recordUpwardSynProbeRaw(stats: *GuestFlowStats) u16 {
    return atomicIncSatU16InU32(&stats.upward_syn_probes);
}

pub fn recordGuestTx(g: *guest_mod.Guest, byte_len: usize) void {
    recordFlowTxRaw(&g.flow_stats, byte_len);
}

pub fn recordGuestRx(g: *guest_mod.Guest, byte_len: usize) void {
    recordFlowRxRaw(&g.flow_stats, byte_len);
}

pub fn recordSpoofDrop(g: *guest_mod.Guest) void {
    _ = recordSpoofDropRaw(&g.flow_stats);
}

pub fn recordUpwardSynProbe(g: *guest_mod.Guest) void {
    _ = recordUpwardSynProbeRaw(&g.flow_stats);
}

pub fn countDistinctPeers(mask: *const [LATERAL_MASK_WORDS]u64) u16 {
    var total: u16 = 0;
    for (mask) |*w| {
        const loaded = @atomicLoad(u64, w, .acquire);
        total +|= @intCast(@popCount(loaded));
    }
    return total;
}

/// Core lateral-probe sensor: records saturating probe count, marks the
/// 256-bit peer bitmap without OOB shifts, and latches one lateral-scan trap
/// once an untrusted non-steward child reaches `LATERAL_SCAN_DISTINCT_PEERS`.
pub fn recordLateralProbeWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    target_peer_cid: usize,
) void {
    const stats = Ops.statsPtr(ctx);
    _ = atomicIncSatU16InU32(&stats.lateral_probes);
    if (target_peer_cid < guest_mod.CID_FIRST_CHILD) return;
    const peer_off = (target_peer_cid - guest_mod.CID_FIRST_CHILD) %
        (LATERAL_MASK_WORDS * 64);
    const word_idx = peer_off / 64;
    const bit_idx: u6 = @truncate(peer_off % 64);
    const bit: u64 = @as(u64, 1) << bit_idx;
    _ = @atomicRmw(
        u64,
        &stats.lateral_peer_mask[word_idx],
        .Or,
        bit,
        .acq_rel,
    );
    const distinct = countDistinctPeers(&stats.lateral_peer_mask);
    if (Ops.canRecordUntrustedViolation(ctx) and
        distinct >= LATERAL_SCAN_DISTINCT_PEERS)
    {
        const prev_fl = @atomicRmw(
            u32,
            Ops.flagsPtr(ctx),
            .Or,
            sbi.ContainmentFlags.TRAP_LATERAL_SCAN,
            .acq_rel,
        );
        if ((prev_fl & sbi.ContainmentFlags.TRAP_LATERAL_SCAN) == 0) {
            Ops.fireLateralTrap(ctx, @truncate(target_peer_cid), distinct);
        }
    }
}

/// Counts an unauthorized sibling-subnet probe and fires an M-mode trap once
/// when an untrusted non-steward child reaches `LATERAL_SCAN_DISTINCT_PEERS`.
pub fn recordLateralProbe(g: *guest_mod.Guest, target_peer_cid: usize) void {
    recordLateralProbeWith(GuestTrapOps, g, target_peer_cid);
}

pub fn snapshotFlowStatsRaw(
    target_cid: u64,
    stats: *const GuestFlowStats,
) sbi.FlowStatsArgs {
    return .{
        .target_cid = target_cid,
        .tx_packets = @atomicLoad(u64, &stats.tx_packets, .acquire),
        .tx_bytes = @atomicLoad(u64, &stats.tx_bytes, .acquire),
        .rx_packets = @atomicLoad(u64, &stats.rx_packets, .acquire),
        .rx_bytes = @atomicLoad(u64, &stats.rx_bytes, .acquire),
        .lateral_probes = clampAtomicU16(&stats.lateral_probes),
        .spoof_drops = clampAtomicU16(&stats.spoof_drops),
        .distinct_peers = countDistinctPeers(&stats.lateral_peer_mask),
        .upward_syn_probes = clampAtomicU16(&stats.upward_syn_probes),
    };
}

pub fn snapshotFlowStats(
    caller: *const guest_mod.Guest,
    target: *const guest_mod.Guest,
) sbi.FlowStatsArgs {
    const cid: u64 = if (target == caller)
        guest_mod.CID_SELF
    else
        @intCast(target.local_cid);
    return snapshotFlowStatsRaw(cid, &target.flow_stats);
}

test "guest/tripwire: records parent traps and auto-jails on threshold" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    containment_mod.resetContainmentStateForTest();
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
    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();

    recordSecurityTrap(child, .sbi_privilege_violation, 19, 0, false);
    recordSecurityTrap(child, .l2_frame_spoof, 0x8100, 64, false);
    try t.expectEqual(@as(u16, 2), loadSecurityTrapCount(child));
    try t.expectEqual(
        sbi.ContainmentMode.normal,
        containment_mod.effectiveContainmentMode(child),
    );
    try t.expectEqual(@as(usize, 2), root.security_events.getCount());
    try t.expectEqual(@as(usize, 0), root.events.getCount());

    recordSecurityTrap(child, .upward_port_probe, 22, 22, false);
    try t.expectEqual(@as(u16, 3), loadSecurityTrapCount(child));
    try t.expectEqual(
        sbi.ContainmentMode.jail,
        containment_mod.effectiveContainmentMode(child),
    );
    try t.expect(
        (loadSecurityTrapFlags(child) &
            sbi.ContainmentFlags.AUTO_JAILED_ON_TRAP) != 0,
    );

    // Subsequent post-jail non-immediate traps do not spam security_events.
    recordSecurityTrap(child, .sbi_privilege_violation, 20, 0, false);
    try t.expectEqual(@as(usize, 3), root.security_events.getCount());

    const ev = root.security_events.pop().?;
    try t.expectEqual(
        @backingInt(sbi.EventType.child_security_trap),
        ev.event_type,
    );
    try t.expectEqual(
        packTrapExitCode(.sbi_privilege_violation, 19),
        ev.exit_code,
    );

    // Distinct peers CID 10 and CID 74 (= 10 + 64) do not alias in 256-bit
    // peer mask.
    while (root.security_events.pop() != null) {}
    const lat = try root.createChild(false, .riscv64, 1);
    defer lat.deinit();
    recordLateralProbe(lat, 10);
    recordLateralProbe(lat, 74);
    const fs_before = snapshotFlowStats(root, lat);
    try t.expectEqual(@as(u16, 2), fs_before.lateral_probes);
    try t.expectEqual(@as(u16, 2), fs_before.distinct_peers);
    try t.expectEqual(@as(u16, 0), loadSecurityTrapCount(lat));

    recordLateralProbe(lat, 12);
    const fs_after = snapshotFlowStats(root, lat);
    try t.expectEqual(@as(u16, 3), fs_after.distinct_peers);
    try t.expectEqual(@as(u16, 1), loadSecurityTrapCount(lat));
}
