// M-mode Bidirectional Subtree Containment.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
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

pub fn resetContainmentStateForTest() void {
    @atomicStore(u64, &global_containment_epoch, 0, .release);
    @atomicStore(u64, &global_root_heartbeat_ticks, 0, .release);
}

pub fn recordRootHeartbeat() void {
    _ = @atomicRmw(u64, &global_root_heartbeat_ticks, .Add, 1, .acq_rel);
}

pub fn getRootHeartbeatTicks() u64 {
    return @atomicLoad(u64, &global_root_heartbeat_ticks, .acquire);
}

pub fn getContainmentEpoch() u64 {
    return @atomicLoad(u64, &global_containment_epoch, .acquire);
}

pub fn bumpContainmentEpoch() u64 {
    return @atomicRmw(u64, &global_containment_epoch, .Add, 1, .acq_rel) + 1;
}

pub fn loadGuestOwnMode(g: *const guest_mod.Guest) sbi.ContainmentMode {
    const raw = @atomicLoad(u8, &g.containment_mode, .acquire);
    return std.enums.fromInt(sbi.ContainmentMode, raw) orelse .jail;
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

/// Enforces the centralized `DIOSIX.*` containment policy for guest `g`,
/// recording a security trap when `PolicyDecision.record_trap` is set.
pub fn enforceDiosixCall(
    g: *guest_mod.Guest,
    fid: usize,
    a1: usize,
    detail: usize,
) bool {
    const dec = checkDiosixCall(g, fid, a1);
    if (!dec.allowed) {
        if (dec.record_trap) {
            guest_mod.tripwire_mod.recordUntrustedSbiViolation(g, fid, detail);
        }
        return false;
    }
    return true;
}

/// Set `target`'s own containment mode, bumping `global_containment_epoch`
/// only when the stored mode actually changes.
pub fn setGuestContainmentMode(
    target: *guest_mod.Guest,
    mode: sbi.ContainmentMode,
) void {
    const next = @backingInt(mode);
    const prev = @atomicRmw(
        u8,
        &target.containment_mode,
        .Xchg,
        next,
        .acq_rel,
    );
    if (prev != next) _ = bumpContainmentEpoch();
}

/// Atomically escalate `target`'s own containment mode to at least `min_mode`
/// without ever downgrading a stricter existing mode.
pub fn escalateGuestContainmentMode(
    target: *guest_mod.Guest,
    min_mode: sbi.ContainmentMode,
) bool {
    var cur = @atomicLoad(u8, &target.containment_mode, .acquire);
    while (policy.nextEscalatedRaw(cur, min_mode)) |req| {
        if (@cmpxchgWeak(
            u8,
            &target.containment_mode,
            cur,
            req,
            .acq_rel,
            .acquire,
        )) |observed| {
            cur = observed;
            continue;
        }
        _ = bumpContainmentEpoch();
        return true;
    }
    return false;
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
