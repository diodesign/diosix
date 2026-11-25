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

const MAX_TREE_DEPTH: usize = 256;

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
/// taking the strictest mode (`jail > restricted > normal`) with single-load
/// atomic reads per hop so sibling branches remain unaffected.
pub fn effectiveContainmentMode(g: *const guest_mod.Guest) sbi.ContainmentMode {
    var eff: u8 = @backingInt(loadGuestOwnMode(g));
    var cur_opt = @atomicLoad(?*guest_mod.Guest, &g.parent, .acquire);
    var hops: usize = 0;
    while (cur_opt) |cur| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) return .jail;
        const m = @backingInt(loadGuestOwnMode(cur));
        if (m > eff) eff = m;
        if (eff == @backingInt(sbi.ContainmentMode.jail)) break;
        cur_opt = @atomicLoad(?*guest_mod.Guest, &cur.parent, .acquire);
    }
    return std.enums.fromInt(sbi.ContainmentMode, eff) orelse .jail;
}

pub fn setGuestContainmentMode(
    target: *guest_mod.Guest,
    mode: sbi.ContainmentMode,
) void {
    @atomicStore(u8, &target.containment_mode, @backingInt(mode), .release);
    _ = bumpContainmentEpoch();
}

test "guest/containment: subtree containment inheritance isolates siblings" {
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
    setGuestContainmentMode(c1, .jail);
    try t.expectEqual(sbi.ContainmentMode.jail, effectiveContainmentMode(c1));
    try t.expectEqual(sbi.ContainmentMode.jail, effectiveContainmentMode(gc1));
    try t.expectEqual(sbi.ContainmentMode.normal, effectiveContainmentMode(c2));
}
