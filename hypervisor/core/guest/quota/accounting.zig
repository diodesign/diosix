// Atomic hierarchical RAM, vCPU, and descendant quota accounting helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../../guest.zig");

pub const MAX_TREE_DEPTH: usize = 256;

pub fn atomicAddUsize(ptr: *usize, delta: usize) void {
    if (delta == 0) return;
    _ = @atomicRmw(usize, ptr, .Add, delta, .monotonic);
}

fn atomicSubSat(comptime T: type, ptr: *T, delta: T) void {
    if (delta == 0) return;
    var cur = @atomicLoad(T, ptr, .monotonic);
    while (cur > 0) {
        const next = cur -| delta;
        if (@cmpxchgWeak(T, ptr, cur, next, .monotonic, .monotonic)) |actual| {
            cur = actual;
        } else {
            return;
        }
    }
}

pub fn atomicSubSatUsize(ptr: *usize, delta: usize) void {
    atomicSubSat(usize, ptr, delta);
}

pub fn atomicAddU32(ptr: *u32, delta: u32) void {
    if (delta == 0) return;
    _ = @atomicRmw(u32, ptr, .Add, delta, .monotonic);
}

pub fn atomicSubSatU32(ptr: *u32, delta: u32) void {
    atomicSubSat(u32, ptr, delta);
}

pub fn checkQuota(
    self: *const guest_mod.Guest,
    ram_pages: usize,
    vcpus: usize,
    depth: usize,
) bool {
    var cur: ?*const guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) return false;
        const used_ram = @atomicLoad(usize, &g.quotas.used_ram_pages, .acquire);
        const max_ram = @atomicLoad(usize, &g.quotas.max_ram_pages, .acquire);
        const new_ram = std.math.add(usize, used_ram, ram_pages) catch
            return false;
        if (new_ram > max_ram) return false;

        const used_v = @atomicLoad(usize, &g.quotas.used_vcpus, .acquire);
        const max_v = @atomicLoad(usize, &g.quotas.max_vcpus, .acquire);
        const new_v = std.math.add(usize, used_v, vcpus) catch return false;
        if (new_v > max_v) return false;

        const max_d = @atomicLoad(usize, &g.quotas.max_child_depth, .acquire);
        if (depth > max_d) return false;

        const used_desc = @atomicLoad(
            usize,
            &g.quotas.used_descendants,
            .acquire,
        );
        const max_desc = @atomicLoad(
            usize,
            &g.quotas.max_descendants,
            .acquire,
        );
        const new_desc = std.math.add(usize, used_desc, 1) catch return false;
        if (new_desc > max_desc) return false;

        cur = g.loadParent();
    }
    return true;
}

pub fn checkRamQuota(self: *const guest_mod.Guest, ram_pages: usize) bool {
    var cur: ?*const guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) return false;
        const used_ram = @atomicLoad(usize, &g.quotas.used_ram_pages, .acquire);
        const max_ram = @atomicLoad(usize, &g.quotas.max_ram_pages, .acquire);
        const new_ram = std.math.add(usize, used_ram, ram_pages) catch
            return false;
        if (new_ram > max_ram) return false;
        cur = g.loadParent();
    }
    return true;
}

pub fn checkVcpuQuota(self: *const guest_mod.Guest, vcpus: usize) bool {
    var cur: ?*const guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) return false;
        const used_v = @atomicLoad(usize, &g.quotas.used_vcpus, .acquire);
        const max_v = @atomicLoad(usize, &g.quotas.max_vcpus, .acquire);
        const new_v = std.math.add(usize, used_v, vcpus) catch return false;
        if (new_v > max_v) return false;
        cur = g.loadParent();
    }
    return true;
}

fn tryReserveSingleRam(ptr: *usize, max_ptr: *const usize, pages: usize) bool {
    if (pages == 0) return true;
    var cur = @atomicLoad(usize, ptr, .acquire);
    while (true) {
        const max_p = @atomicLoad(usize, max_ptr, .acquire);
        const next = std.math.add(usize, cur, pages) catch return false;
        if (next > max_p) return false;
        if (@cmpxchgWeak(
            usize,
            ptr,
            cur,
            next,
            .acq_rel,
            .acquire,
        )) |observed| {
            cur = observed;
            continue;
        }
        return true;
    }
}

/// Atomically reserves `ram_pages` along `self` and every ancestor, rolling
/// back partial reservations on any limit violation so SMP vCPUs never race.
pub fn tryReserveRamQuota(
    self: *guest_mod.Guest,
    ram_pages: usize,
) bool {
    if (ram_pages == 0) return true;
    var chain: [MAX_TREE_DEPTH]*guest_mod.Guest = undefined;
    var reserved_depth: usize = 0;
    var cur: ?*guest_mod.Guest = self;
    while (cur) |g| {
        if (reserved_depth >= MAX_TREE_DEPTH or
            !tryReserveSingleRam(
                &g.quotas.used_ram_pages,
                &g.quotas.max_ram_pages,
                ram_pages,
            ))
        {
            while (reserved_depth > 0) {
                reserved_depth -= 1;
                atomicSubSatUsize(
                    &chain[reserved_depth].quotas.used_ram_pages,
                    ram_pages,
                );
            }
            return false;
        }
        chain[reserved_depth] = g;
        reserved_depth += 1;
        cur = g.loadParent();
    }
    return true;
}

pub fn consumeQuota(
    self: *guest_mod.Guest,
    ram_pages: usize,
    vcpus: usize,
) void {
    var cur: ?*guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) break;
        if (ram_pages > 0) {
            _ = @atomicRmw(
                usize,
                &g.quotas.used_ram_pages,
                .Add,
                ram_pages,
                .monotonic,
            );
        }
        if (vcpus > 0) {
            _ = @atomicRmw(
                usize,
                &g.quotas.used_vcpus,
                .Add,
                vcpus,
                .monotonic,
            );
        }
        cur = g.loadParent();
    }
}

pub fn releaseQuota(
    self: *guest_mod.Guest,
    ram_pages: usize,
    vcpus: usize,
) void {
    var cur: ?*guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) break;
        atomicSubSatUsize(&g.quotas.used_ram_pages, ram_pages);
        atomicSubSatUsize(&g.quotas.used_vcpus, vcpus);
        cur = g.loadParent();
    }
}

test "guest/quota/accounting: atomic RAM reservation prevents overshoot" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const physmem = @import("../../physmem.zig");
    const scheduler = @import("../../scheduler.zig");
    const quota_mod = @import("../quota.zig");
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 64);
    defer phys.deinit();

    const p = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer p.deinit();
    p.quotas.max_ram_pages = 8;
    const c = try p.createChild(false, .riscv64, 1);
    defer c.deinit();
    c.quotas.max_ram_pages = 6;

    try t.expect(tryReserveRamQuota(c, 5));
    try t.expect(!tryReserveRamQuota(c, 2));
    try t.expectEqual(@as(usize, 5), c.quotas.used_ram_pages);
    try t.expectEqual(@as(usize, 5), p.quotas.used_ram_pages);
    releaseQuota(c, 5, 0);
    try t.expectEqual(@as(usize, 0), c.quotas.used_ram_pages);
}
