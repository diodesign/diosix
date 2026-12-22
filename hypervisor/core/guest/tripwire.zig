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

fn flagForTrapKind(kind: sbi.SecurityTrapKind) u32 {
    return switch (kind) {
        .none => 0,
        .sbi_privilege_violation => sbi.ContainmentFlags.TRAP_SBI_VIOLATION,
        .stage2_guard_fault => sbi.ContainmentFlags.TRAP_STAGE2_GUARD,
        .l2_frame_spoof => sbi.ContainmentFlags.TRAP_L2_SPOOF,
        .upward_port_probe => sbi.ContainmentFlags.TRAP_UPWARD_PROBE,
        .east_west_lateral_scan => sbi.ContainmentFlags.TRAP_LATERAL_SCAN,
    };
}

fn atomicIncSatU16InU32(ptr: *u32) u16 {
    var cur = @atomicLoad(u32, ptr, .acquire);
    while (true) {
        const next: u32 = if (cur >= std.math.maxInt(u16))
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

pub fn loadSecurityTrapCount(g: *const guest_mod.Guest) u16 {
    const raw = @atomicLoad(u32, &g.security_traps, .acquire);
    const clamped: u32 = @min(raw, @as(u32, std.math.maxInt(u16)));
    return @intCast(clamped);
}

pub fn loadSecurityTrapFlags(g: *const guest_mod.Guest) u32 {
    return @atomicLoad(u32, &g.security_trap_flags, .acquire);
}

pub fn resetTripwireState(g: *guest_mod.Guest) void {
    @atomicStore(u32, &g.security_traps, 0, .release);
    @atomicStore(u32, &g.security_trap_flags, 0, .release);
    @atomicStore(u64, &g.flow_stats.tx_packets, 0, .release);
    @atomicStore(u64, &g.flow_stats.tx_bytes, 0, .release);
    @atomicStore(u64, &g.flow_stats.rx_packets, 0, .release);
    @atomicStore(u64, &g.flow_stats.rx_bytes, 0, .release);
    @atomicStore(u32, &g.flow_stats.lateral_probes, 0, .release);
    @atomicStore(u32, &g.flow_stats.spoof_drops, 0, .release);
    @atomicStore(u32, &g.flow_stats.upward_syn_probes, 0, .release);
    for (&g.flow_stats.lateral_peer_mask) |*w| {
        @atomicStore(u64, w, 0, .release);
    }
}

/// Records an M-mode security trap event for a child VM into its parent's
/// dedicated `security_events` queue and auto-jails on threshold or
/// high-confidence escape trap (respecting sealed Constitutional Stewards).
pub fn recordSecurityTrap(
    g: *guest_mod.Guest,
    kind: sbi.SecurityTrapKind,
    subcode: u32,
    detail: u64,
    auto_jail_immediate: bool,
) void {
    const parent = g.acquireParent() orelse return;
    defer parent.releaseRef();
    const count = atomicIncSatU16InU32(&g.security_traps);
    const kind_flag = flagForTrapKind(kind);
    const prev_flags = if (kind_flag != 0)
        @atomicRmw(u32, &g.security_trap_flags, .Or, kind_flag, .acq_rel)
    else
        loadSecurityTrapFlags(g);

    const is_protected_steward = (g.loadSteward() or g.loadStandbyRoot()) and
        @import("../sbi/charter.zig").isCharterSealed();
    const already_auto_jailed =
        (prev_flags & sbi.ContainmentFlags.AUTO_JAILED_ON_TRAP) != 0;

    // Suppress redundant trap queue pushes once a child is already auto-jailed
    // so one noisy compromised child cannot evict sibling trap records.
    if (!already_auto_jailed or auto_jail_immediate) {
        parent.security_events.push(.{
            .cid = @intCast(g.local_cid),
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
            &g.security_trap_flags,
            .Or,
            sbi.ContainmentFlags.AUTO_JAILED_ON_TRAP,
            .acq_rel,
        );
        if ((old_aj & sbi.ContainmentFlags.AUTO_JAILED_ON_TRAP) == 0 or
            containment_mod.loadGuestOwnMode(g) != .jail)
        {
            containment_mod.setGuestContainmentMode(g, .jail);
        }
    }
}

/// Records an SBI privilege-violation trap only when an untrusted non-steward
/// child VM attempts a restricted or unknown hypercall.
pub fn recordUntrustedSbiViolation(
    g: *guest_mod.Guest,
    fid: usize,
    detail: u64,
) void {
    if (g.hasParent() and !g.loadTrusted() and !g.loadSteward()) {
        recordSecurityTrap(
            g,
            .sbi_privilege_violation,
            @truncate(fid),
            detail,
            false,
        );
    }
}

pub fn recordGuestTx(g: *guest_mod.Guest, byte_len: usize) void {
    _ = @atomicRmw(u64, &g.flow_stats.tx_packets, .Add, 1, .acq_rel);
    _ = @atomicRmw(
        u64,
        &g.flow_stats.tx_bytes,
        .Add,
        @as(u64, @intCast(byte_len)),
        .acq_rel,
    );
}

pub fn recordGuestRx(g: *guest_mod.Guest, byte_len: usize) void {
    _ = @atomicRmw(u64, &g.flow_stats.rx_packets, .Add, 1, .acq_rel);
    _ = @atomicRmw(
        u64,
        &g.flow_stats.rx_bytes,
        .Add,
        @as(u64, @intCast(byte_len)),
        .acq_rel,
    );
}

pub fn recordSpoofDrop(g: *guest_mod.Guest) void {
    _ = atomicIncSatU16InU32(&g.flow_stats.spoof_drops);
}

pub fn recordUpwardSynProbe(g: *guest_mod.Guest) void {
    _ = atomicIncSatU16InU32(&g.flow_stats.upward_syn_probes);
}

fn countDistinctPeers(mask: *const [LATERAL_MASK_WORDS]u64) u16 {
    var total: u16 = 0;
    for (mask) |*w| {
        const loaded = @atomicLoad(u64, w, .acquire);
        total +|= @intCast(@popCount(loaded));
    }
    return total;
}

/// Counts an unauthorized sibling-subnet probe and fires an M-mode trap once
/// when an untrusted non-steward child reaches `LATERAL_SCAN_DISTINCT_PEERS`.
pub fn recordLateralProbe(g: *guest_mod.Guest, target_peer_cid: usize) void {
    _ = atomicIncSatU16InU32(&g.flow_stats.lateral_probes);
    if (target_peer_cid < guest_mod.CID_FIRST_CHILD) return;
    const peer_off = (target_peer_cid - guest_mod.CID_FIRST_CHILD) %
        (LATERAL_MASK_WORDS * 64);
    const word_idx = peer_off / 64;
    const bit_idx: u6 = @truncate(peer_off % 64);
    const bit: u64 = @as(u64, 1) << bit_idx;
    _ = @atomicRmw(
        u64,
        &g.flow_stats.lateral_peer_mask[word_idx],
        .Or,
        bit,
        .acq_rel,
    );
    const distinct = countDistinctPeers(&g.flow_stats.lateral_peer_mask);
    if (g.hasParent() and !g.loadTrusted() and !g.loadSteward() and
        distinct >= LATERAL_SCAN_DISTINCT_PEERS)
    {
        const prev_fl = @atomicRmw(
            u32,
            &g.security_trap_flags,
            .Or,
            sbi.ContainmentFlags.TRAP_LATERAL_SCAN,
            .acq_rel,
        );
        if ((prev_fl & sbi.ContainmentFlags.TRAP_LATERAL_SCAN) == 0) {
            recordSecurityTrap(
                g,
                .east_west_lateral_scan,
                @truncate(target_peer_cid),
                distinct,
                false,
            );
        }
    }
}

fn clampAtomicU16(ptr: *const u32) u16 {
    const raw = @atomicLoad(u32, ptr, .acquire);
    const capped: u32 = @min(raw, @as(u32, std.math.maxInt(u16)));
    return @intCast(capped);
}

pub fn snapshotFlowStats(
    caller: *const guest_mod.Guest,
    target: *const guest_mod.Guest,
) sbi.FlowStatsArgs {
    return .{
        .target_cid = if (target == caller)
            guest_mod.CID_SELF
        else
            target.local_cid,
        .tx_packets = @atomicLoad(u64, &target.flow_stats.tx_packets, .acquire),
        .tx_bytes = @atomicLoad(u64, &target.flow_stats.tx_bytes, .acquire),
        .rx_packets = @atomicLoad(u64, &target.flow_stats.rx_packets, .acquire),
        .rx_bytes = @atomicLoad(u64, &target.flow_stats.rx_bytes, .acquire),
        .lateral_probes = clampAtomicU16(&target.flow_stats.lateral_probes),
        .spoof_drops = clampAtomicU16(&target.flow_stats.spoof_drops),
        .distinct_peers = countDistinctPeers(
            &target.flow_stats.lateral_peer_mask,
        ),
        .upward_syn_probes = clampAtomicU16(
            &target.flow_stats.upward_syn_probes,
        ),
    };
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
