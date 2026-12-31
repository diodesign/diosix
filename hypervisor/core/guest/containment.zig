// M-mode Bidirectional Subtree Containment.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const hal = @import("../hal.zig");
const guest_mod = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");
const quota_mod = @import("quota.zig");
const sbi = @import("interface").sbi;
pub const policy = @import("containment/policy.zig");

const GuestAdapter = struct {
    pub const NodePtr = *const guest_mod.Guest;

    pub fn ownMode(n: NodePtr) sbi.ContainmentMode {
        return loadGuestOwnMode(n);
    }

    pub fn hasParent(n: NodePtr) bool {
        return n.hasParent();
    }

    pub fn isValid(n: NodePtr) bool {
        return n.loadState() == .valid;
    }

    pub fn acquireParent(n: NodePtr) ?NodePtr {
        return n.acquireParent();
    }

    pub fn release(n: NodePtr) void {
        @constCast(n).releaseRef();
    }
};

var global_containment_epoch: u64 = 0;
var global_root_heartbeat_ticks: u64 = 0;

pub const EnforceDecision = struct {
    allowed: bool,
    record_trap: bool,
    not_supported: bool,
};

/// Atomically increments a monotonic u64 counter, saturating at `maxInt(u64)`
/// without wraparound or arithmetic overflow panic.
pub fn saturatingIncrementU64(ptr: *u64) u64 {
    var cur = @atomicLoad(u64, ptr, .acquire);
    while (cur < std.math.maxInt(u64)) {
        const next = cur + 1;
        if (@cmpxchgWeak(u64, ptr, cur, next, .acq_rel, .acquire)) |obs| {
            cur = obs;
            continue;
        }
        return next;
    }
    return std.math.maxInt(u64);
}

pub fn resetContainmentStateForTest() void {
    if (!builtin.is_test and hal.backend != .proof) {
        @compileError("resetContainmentStateForTest is test/proof-only");
    }
    @atomicStore(u64, &global_containment_epoch, 0, .release);
    @atomicStore(u64, &global_root_heartbeat_ticks, 0, .release);
}

pub fn seedContainmentStateForTest(epoch: u64, ticks: u64) void {
    if (!builtin.is_test and hal.backend != .proof) {
        @compileError("seedContainmentStateForTest is test/proof-only");
    }
    @atomicStore(u64, &global_containment_epoch, epoch, .release);
    @atomicStore(u64, &global_root_heartbeat_ticks, ticks, .release);
}

pub fn recordRootHeartbeat() void {
    _ = saturatingIncrementU64(&global_root_heartbeat_ticks);
}

pub fn getRootHeartbeatTicks() u64 {
    return @atomicLoad(u64, &global_root_heartbeat_ticks, .acquire);
}

pub fn getContainmentEpoch() u64 {
    return @atomicLoad(u64, &global_containment_epoch, .acquire);
}

pub fn bumpContainmentEpoch() u64 {
    return saturatingIncrementU64(&global_containment_epoch);
}

/// Decodes a raw containment mode byte fail-closed (unknown values -> `.jail`).
pub fn decodeRawMode(raw: u8) sbi.ContainmentMode {
    return std.enums.fromInt(sbi.ContainmentMode, raw) orelse .jail;
}

pub fn loadModeFromRaw(raw_ptr: *const u8) sbi.ContainmentMode {
    return decodeRawMode(@atomicLoad(u8, raw_ptr, .acquire));
}

pub fn loadGuestOwnMode(g: *const guest_mod.Guest) sbi.ContainmentMode {
    return loadModeFromRaw(&g.containment_mode);
}

/// Computes effective authority-containment mode by walking ancestors and
/// taking the strictest mode (`jail > restricted > normal`) with refcounted
/// parent acquisition per hop. Once the Charter is sealed, Root's own
/// containment mode does not inherit down into Stewards or child subtrees.
pub fn effectiveContainmentMode(g: *const guest_mod.Guest) sbi.ContainmentMode {
    const charter_sealed = @import("../sbi/charter.zig").isCharterSealed();
    return policy.resolveEffectiveMode(
        GuestAdapter,
        policy.MAX_TREE_DEPTH,
        g,
        charter_sealed,
    );
}

/// Evaluates the centralized `DIOSIX.*` containment policy for guest `g`.
pub fn checkDiosixCall(
    g: *const guest_mod.Guest,
    fid: usize,
    a1: usize,
) policy.PolicyDecision {
    return policy.evaluateDiosixSbi(fid, a1, effectiveContainmentMode(g));
}

/// Evaluates enforcement outcome for a `DIOSIX.*` hypercall given an already-
/// resolved effective containment mode.
pub fn evaluateEnforceDiosixCall(
    eff_mode: sbi.ContainmentMode,
    fid: usize,
    a1: usize,
) EnforceDecision {
    const dec = policy.evaluateDiosixSbi(fid, a1, eff_mode);
    return .{
        .allowed = dec.allowed,
        .record_trap = !dec.allowed and dec.record_trap,
        .not_supported = dec.not_supported,
    };
}

/// Enforces the centralized `DIOSIX.*` containment policy for guest `g`,
/// recording a security trap when `PolicyDecision.record_trap` is set.
pub fn enforceDiosixCall(
    g: *guest_mod.Guest,
    fid: usize,
    a1: usize,
    detail: usize,
) bool {
    const dec = evaluateEnforceDiosixCall(effectiveContainmentMode(g), fid, a1);
    if (!dec.allowed) {
        if (dec.record_trap) {
            guest_mod.tripwire_mod.recordUntrustedSbiViolation(g, fid, detail);
        }
        return false;
    }
    return true;
}

/// Exchanges a raw containment mode slot, bumping `global_containment_epoch`
/// iff the stored byte actually changed.
pub fn setModeRaw(raw_ptr: *u8, mode: sbi.ContainmentMode) bool {
    const next = @backingInt(mode);
    const prev = @atomicRmw(u8, raw_ptr, .Xchg, next, .acq_rel);
    if (prev != next) {
        _ = bumpContainmentEpoch();
        return true;
    }
    return false;
}

/// Set `target`'s own containment mode, bumping `global_containment_epoch`
/// only when the stored mode actually changes.
pub fn setGuestContainmentMode(
    target: *guest_mod.Guest,
    mode: sbi.ContainmentMode,
) void {
    _ = setModeRaw(&target.containment_mode, mode);
}

/// Atomically escalates a raw mode slot to at least `min_mode` without ever
/// downgrading a stricter existing mode, bumping epoch iff escalated.
pub fn escalateModeRaw(raw_ptr: *u8, min_mode: sbi.ContainmentMode) bool {
    var cur = @atomicLoad(u8, raw_ptr, .acquire);
    while (policy.nextEscalatedRaw(cur, min_mode)) |req| {
        if (@cmpxchgWeak(u8, raw_ptr, cur, req, .acq_rel, .acquire)) |obs| {
            cur = obs;
            continue;
        }
        _ = bumpContainmentEpoch();
        return true;
    }
    return false;
}

/// Atomically escalate `target`'s own containment mode to at least `min_mode`
/// without ever downgrading a stricter existing mode.
pub fn escalateGuestContainmentMode(
    target: *guest_mod.Guest,
    min_mode: sbi.ContainmentMode,
) bool {
    return escalateModeRaw(&target.containment_mode, min_mode);
}

test "guest/containment: subtree containment inheritance isolates siblings" {
    _ = policy;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    resetContainmentStateForTest();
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
    const c1 = try root.createChild(false, .riscv64, 1);
    defer c1.deinit();
    const gc1 = try c1.createChild(false, .riscv64, 1);
    defer gc1.deinit();
    const c2 = try root.createChild(false, .riscv64, 1);
    defer c2.deinit();

    // Parent containment propagates down c1 -> gc1, leaving sibling c2 normal.
    const e0 = getContainmentEpoch();
    setGuestContainmentMode(c1, .jail);
    try t.expectEqual(e0 + 1, getContainmentEpoch());
    setGuestContainmentMode(c1, .jail);
    try t.expectEqual(e0 + 1, getContainmentEpoch());
    try t.expect(!escalateGuestContainmentMode(c1, .restricted));
    try t.expectEqual(sbi.ContainmentMode.jail, loadGuestOwnMode(c1));
    try t.expect(escalateGuestContainmentMode(c2, .restricted));
    try t.expectEqual(sbi.ContainmentMode.restricted, loadGuestOwnMode(c2));
    setGuestContainmentMode(c2, .normal);
    try t.expectEqual(sbi.ContainmentMode.jail, effectiveContainmentMode(c1));
    try t.expectEqual(sbi.ContainmentMode.jail, effectiveContainmentMode(gc1));
    try t.expectEqual(sbi.ContainmentMode.normal, effectiveContainmentMode(c2));
}
