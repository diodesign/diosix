// Pure GAP-002 containment policy matrix, transitions, and ancestor walk.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sbi = @import("interface").sbi;

pub const MAX_TREE_DEPTH: usize = 256;

pub const PolicyDecision = struct {
    allowed: bool,
    not_supported: bool = false,
    record_trap: bool = false,
};

/// Central fail-closed containment policy for every `DIOSIX.*` SBI FID
/// (`INV-CNT-001`). Unknown FIDs always fail closed (`not_supported = true`,
/// `record_trap = true`) in all containment modes.
pub fn evaluateDiosixSbi(
    fid: usize,
    a1: usize,
    mode: sbi.ContainmentMode,
) PolicyDecision {
    const D = sbi.DIOSIX;
    return switch (fid) {
        D.TERMINATE,
        D.YIELD,
        D.DROP_TRUST,
        D.GET_INFO,
        D.SET_QUOTA,
        D.POLL_EVENT,
        D.GET_MANIFEST,
        D.UNMAP_CHILD_MEM,
        D.CONTAINMENT,
        D.GET_ENTROPY,
        => .{ .allowed = true },

        D.NET_SEND,
        D.NET_RECV,
        D.NET_POLL,
        D.WHISPER_RECV,
        D.CTRL_RECV,
        => if (mode == .jail)
            .{ .allowed = false, .record_trap = false }
        else
            .{ .allowed = true },

        D.GET_HV_INFO,
        D.SET_MANIFEST,
        D.RATIFY_CHARTER,
        D.WHISPER_SEND,
        D.RESET_STEWARD,
        D.REQUEST_ROOT_FAILOVER,
        D.CONSOLE_WRITE,
        D.CONSOLE_READ,
        D.SET_NET_POLICY,
        D.VOTE_MISSION,
        D.LIST_CHILDREN,
        D.CTRL_SEND,
        => if (mode == .jail)
            .{ .allowed = false, .record_trap = true }
        else
            .{ .allowed = true },

        D.SEAL_CHARTER,
        D.SEAL_MISSION,
        => if (a1 == 0)
            (if (mode == .jail)
                .{ .allowed = false, .record_trap = true }
            else
                .{ .allowed = true })
        else if (mode != .normal)
            .{ .allowed = false, .record_trap = true }
        else
            .{ .allowed = true },

        D.RUN,
        D.MAP_CHILD_MEM,
        D.START,
        D.MAP_CHILD_MMIO,
        D.DELEGATE_CHILD_IRQ,
        D.SNAPSHOT,
        => if (mode != .normal)
            .{ .allowed = false, .record_trap = true }
        else
            .{ .allowed = true },

        D.GPU_READ_SCANOUT,
        D.INPUT_SEND_EVENT,
        D.GPU_MAP_SCANOUT,
        => .{
            .allowed = false,
            .not_supported = true,
            .record_trap = false,
        },

        else => .{
            .allowed = false,
            .not_supported = true,
            .record_trap = true,
        },
    };
}

/// Returns true iff `fid` is one of the 3 reserved GUI-branch scanout/input
/// FIDs that return `SBI_ERR_NOT_SUPPORTED` without recording a security trap.
pub fn isReservedGuiFid(fid: usize) bool {
    const D = sbi.DIOSIX;
    return fid == D.GPU_READ_SCANOUT or
        fid == D.INPUT_SEND_EVENT or
        fid == D.GPU_MAP_SCANOUT;
}

/// Returns true iff `fid` matches any FID declared in `interface.sbi.DIOSIX`.
/// Generated at comptime from `@typeInfo(sbi.DIOSIX).@"struct".decl_names` so
/// new FIDs can never silently drift out of sync with the containment matrix.
pub fn isKnownDiosixFid(fid: usize) bool {
    inline for (@typeInfo(sbi.DIOSIX).@"struct".decl_names) |name| {
        if (fid == @field(sbi.DIOSIX, name)) return true;
    }
    return false;
}

comptime {
    @setEvalBranchQuota(10_000);
    const names = @typeInfo(sbi.DIOSIX).@"struct".decl_names;
    for (names, 0..) |name, i| {
        const fid: usize = @field(sbi.DIOSIX, name);
        for (names[i + 1 ..]) |other| {
            if (fid == @field(sbi.DIOSIX, other)) {
                @compileError("Duplicate Diosix SBI FID: " ++ name);
            }
        }
        const nq = evaluateDiosixSbi(fid, 0, .normal);
        const nw = evaluateDiosixSbi(fid, 1, .normal);
        if (isReservedGuiFid(fid)) {
            if (nq.allowed or !nq.not_supported or nq.record_trap or
                nw.allowed or !nw.not_supported or nw.record_trap)
            {
                @compileError("Reserved GUI FID policy drift: " ++ name);
            }
        } else if (!nq.allowed or nq.not_supported or
            !nw.allowed or nw.not_supported)
        {
            @compileError("Live Diosix FID missing from policy: " ++ name);
        }
        const modes = [_]sbi.ContainmentMode{ .normal, .restricted, .jail };
        for ([_]usize{ 0, 1 }) |a1| {
            for (modes) |m1| {
                for (modes) |m2| {
                    if (!isMonotonicDecision(fid, a1, m1, m2)) {
                        @compileError("Non-monotonic policy FID: " ++ name);
                    }
                }
            }
        }
    }
}

/// Pure executable monotonicity predicate (`INV-CNT-001`): a stricter
/// containment mode (`m2 >= m1`) may never permit an SBI call denied in `m1`.
pub fn isMonotonicDecision(
    fid: usize,
    a1: usize,
    m1: sbi.ContainmentMode,
    m2: sbi.ContainmentMode,
) bool {
    if (@backingInt(m1) > @backingInt(m2)) return true;
    const d1 = evaluateDiosixSbi(fid, a1, m1);
    const d2 = evaluateDiosixSbi(fid, a1, m2);
    return !d2.allowed or d1.allowed;
}

/// Pure `CONTAINMENT.set_mode` transition guard (`INV-CNT-001`): forbids
/// self-downgrade, sealed active-Root self-containment, jailed parent changes,
/// and placing a child in a weaker mode than the caller's effective mode.
pub fn evaluateSetModeTransition(
    is_self: bool,
    target_is_active_root: bool,
    charter_sealed: bool,
    target_own: sbi.ContainmentMode,
    caller_eff: sbi.ContainmentMode,
    req_mode: sbi.ContainmentMode,
) bool {
    if (is_self) {
        if (target_is_active_root and charter_sealed) return false;
        return @backingInt(req_mode) >= @backingInt(target_own);
    }
    if (caller_eff == .jail) return false;
    return @backingInt(req_mode) >= @backingInt(caller_eff);
}

/// Returns the escalated raw mode byte when `cur_raw < min_mode`, or `null`
/// if the current mode is already at least as strict as `min_mode`.
pub fn nextEscalatedRaw(cur_raw: u8, min_mode: sbi.ContainmentMode) ?u8 {
    const req = @backingInt(min_mode);
    return if (cur_raw < req) req else null;
}

/// Comptime-generic refcounted ancestor walk (`INV-CNT-002`). Walks from
/// `start` upward up to `max_depth` hops, taking the strictest mode
/// (`jail > restricted > normal`), failing closed to `.jail` on broken parent
/// pointers, invalid/dying ancestors, or depth exhaustion, and decoupling
/// top-level Root once `charter_sealed` is true.
pub fn resolveEffectiveMode(
    comptime Adapter: type,
    comptime max_depth: usize,
    start: Adapter.NodePtr,
    charter_sealed: bool,
) sbi.ContainmentMode {
    var eff: u8 = @backingInt(Adapter.ownMode(start));
    if (eff == @backingInt(sbi.ContainmentMode.jail)) return .jail;

    var cur_opt = Adapter.acquireParent(start);
    if (cur_opt == null and Adapter.hasParent(start)) return .jail;

    var hops: usize = 0;
    while (cur_opt) |cur| {
        if (hops >= max_depth or !Adapter.isValid(cur)) {
            Adapter.release(cur);
            return .jail;
        }
        const next = Adapter.acquireParent(cur);
        if (next == null and Adapter.hasParent(cur)) {
            Adapter.release(cur);
            return .jail;
        }
        if (next == null and charter_sealed) {
            Adapter.release(cur);
            break;
        }
        const m = @backingInt(Adapter.ownMode(cur));
        if (m > eff) eff = m;
        if (eff == @backingInt(sbi.ContainmentMode.jail)) {
            if (next) |n| Adapter.release(n);
            Adapter.release(cur);
            break;
        }
        Adapter.release(cur);
        cur_opt = next;
        hops += 1;
    }
    return std.enums.fromInt(sbi.ContainmentMode, eff) orelse .jail;
}

test "containment/policy: matrix monotonicity, transitions, and walk" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const D = sbi.DIOSIX;

    const normal_only = [_]usize{
        D.RUN,
        D.MAP_CHILD_MEM,
        D.START,
        D.MAP_CHILD_MMIO,
        D.DELEGATE_CHILD_IRQ,
        D.SNAPSHOT,
    };
    for (normal_only) |fid| {
        try t.expect(evaluateDiosixSbi(fid, 0, .normal).allowed);
        try t.expect(!evaluateDiosixSbi(fid, 0, .restricted).allowed);
        try t.expect(!evaluateDiosixSbi(fid, 0, .jail).allowed);
    }

    // SEAL_CHARTER / SEAL_MISSION allow query (a1=0) in .restricted, block
    // write (a1!=0) outside .normal, and deny both in .jail.
    try t.expect(evaluateDiosixSbi(D.SEAL_CHARTER, 0, .restricted).allowed);
    try t.expect(!evaluateDiosixSbi(D.SEAL_CHARTER, 1, .restricted).allowed);
    try t.expect(!evaluateDiosixSbi(D.SEAL_CHARTER, 0, .jail).allowed);
    try t.expect(evaluateDiosixSbi(D.SEAL_MISSION, 0, .restricted).allowed);
    try t.expect(!evaluateDiosixSbi(D.SEAL_MISSION, 1, .restricted).allowed);

    // Silent jail denial on polling/receive channels vs trap on unknown FID.
    const nr = evaluateDiosixSbi(D.NET_RECV, 0, .jail);
    try t.expect(!nr.allowed and !nr.record_trap and !nr.not_supported);
    const unk = evaluateDiosixSbi(999, 0, .normal);
    try t.expect(!unk.allowed and unk.not_supported and unk.record_trap);

    // Monotonicity across all FIDs 0..45 and a1 in {0, 1}.
    const modes = [_]sbi.ContainmentMode{ .normal, .restricted, .jail };
    for (0..45) |fid| {
        for ([_]usize{ 0, 1 }) |a1| {
            for (modes) |m1| {
                for (modes) |m2| {
                    try t.expect(isMonotonicDecision(fid, a1, m1, m2));
                }
            }
        }
    }

    // Set-mode transition guard & non-downgrading escalation.
    try t.expect(!evaluateSetModeTransition(
        true,
        true,
        true,
        .normal,
        .normal,
        .restricted,
    ));
    try t.expect(!evaluateSetModeTransition(
        true,
        false,
        false,
        .jail,
        .jail,
        .restricted,
    ));
    try t.expect(!evaluateSetModeTransition(
        false,
        false,
        false,
        .normal,
        .restricted,
        .normal,
    ));
    try t.expect(evaluateSetModeTransition(
        false,
        false,
        false,
        .jail,
        .restricted,
        .restricted,
    ));
    try t.expectEqual(@as(?u8, null), nextEscalatedRaw(2, .restricted));
    try t.expectEqual(@as(?u8, 2), nextEscalatedRaw(1, .jail));
}
