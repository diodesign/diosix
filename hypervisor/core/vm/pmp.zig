// Strict fail-closed Physical Memory Protection (PMP) fallback policy.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../physmem.zig");
const pmp = @import("../../hardware/native/cpu/riscv64/pmp.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vm = @import("../vm.zig");

const HOST_CLINT_PROTECT_BYTES: usize = 0x1_0000;

fn overlapsAnyReserved(base: usize, size: usize) bool {
    const probe = physmem.Region{ .base = base, .size = size };
    for (physmem.getReservedRegions()) |rsv| {
        if (probe.overlaps(rsv)) return true;
    }
    return false;
}

/// Builds a fail-closed `PMPConfig` for `.pmp_fallback` mode.
/// - Always denies all M-mode private regions (`hv_region`, `meta_region`,
///   dynamic slabs) and host UART (and CLINT for trusted guests).
/// - For `!is_trusted`, NEVER installs `ALL_PHYSICAL_MEMORY` RWX; strictly
///   allows only `[base_hpa, base_hpa + range_size)` when non-empty and
///   verified disjoint from M-mode/UART/reserved ranges. `PMPConfig.apply()`
///   appends the final NAPOT deny-all rule.
pub fn buildPmpFallbackConfig(
    allocator: std.mem.Allocator,
    is_trusted: bool,
    base_hpa: usize,
    range_size: usize,
) !pmp.PMPConfig {
    var cfg = try pmp.PMPConfig.init(allocator);
    errdefer cfg.deinit();

    var priv: [3]physmem.Region = undefined;
    const priv_cnt = physmem.collectMmodePrivateRegions(&priv);
    for (priv[0..priv_cnt]) |reg| {
        try cfg.addRegion(reg.base, reg.size, pmp.PMPAccess.none);
    }

    if (riscv.uart_base) |uart| {
        const uart_page = std.mem.alignBackward(usize, uart, physmem.PageSize);
        try cfg.addRegion(uart_page, physmem.PageSize, pmp.PMPAccess.none);
    }

    if (is_trusted) {
        if (riscv.clint_base) |clint| {
            if (cfg.regions.items.len + 2 <= pmp.MAX_REGIONS) {
                const clint_sz =
                    if (riscv.clint_size >= pmp.PMP_GRANULE_BYTES and
                    (riscv.clint_size & pmp.PMP_ALIGN_MASK) == 0)
                        riscv.clint_size
                    else
                        HOST_CLINT_PROTECT_BYTES;
                try cfg.addRegion(clint, clint_sz, pmp.PMPAccess.none);
            }
        }
        try cfg.addRegion(0, vm.ALL_PHYSICAL_MEMORY, pmp.PMPAccess.rwx);
        return cfg;
    }

    if (base_hpa != 0 and range_size > 0) {
        _ = std.math.add(usize, base_hpa, range_size) catch
            return error.InvalidAddress;
        if ((base_hpa & 3) != 0 or (range_size & 3) != 0) {
            return error.InvalidAlignment;
        }
        if (physmem.isHypervisorMemory(base_hpa, range_size) or
            physmem.isHostUart(base_hpa, range_size) or
            overlapsAnyReserved(base_hpa, range_size))
        {
            return error.AccessDenied;
        }
        try cfg.addRegion(base_hpa, range_size, pmp.PMPAccess.rwx);
    }

    return cfg;
}

/// Binds a contiguous RAM block `[base_hpa, base_hpa + num_pages*4K)` to a
/// `.pmp_fallback` guest and rebuilds its fail-closed PMP allowlist.
pub fn configurePmpRam(
    self: *vm.GuestSpace,
    base_hpa: usize,
    num_pages: usize,
) !void {
    if (num_pages == 0 or (base_hpa & (physmem.PageSize - 1)) != 0) {
        return error.InvalidAddress;
    }
    const size = std.math.mul(usize, num_pages, physmem.PageSize) catch
        return error.InvalidAddress;
    _ = std.math.add(usize, base_hpa, size) catch return error.InvalidAddress;

    const s = self.lock.lock();
    defer self.lock.unlock(s);
    if (self.mode != .pmp_fallback) return error.UnsupportedMode;

    var new_cfg = try buildPmpFallbackConfig(
        self.allocator,
        self.is_trusted,
        base_hpa,
        size,
    );
    errdefer new_cfg.deinit();

    if (self.pmp_config) |*old| old.deinit();
    self.pmp_config = new_cfg;
    self.base_gpa = base_hpa;
    self.base_hpa = base_hpa;
    self.range_size = size;
    self.allocated_pages = num_pages;
    self.is_ram_allocated = true;
}

/// Rebuilds the PMP rules after `dropTrust` revokes hardware privilege,
/// removing `ALL_PHYSICAL_MEMORY` RWX and locking to `[base_hpa, +range_size)`.
pub fn rebuildUntrustedLocked(self: *vm.GuestSpace) void {
    const new_cfg = buildPmpFallbackConfig(
        self.allocator,
        false,
        self.base_hpa,
        self.range_size,
    ) catch blk: {
        // Fail closed: zero-allow config (deny-all via PMPConfig.apply()).
        break :blk pmp.PMPConfig.init(self.allocator) catch return;
    };
    if (self.pmp_config) |*old| old.deinit();
    self.pmp_config = new_cfg;
    if (self.pmp_config) |*p| p.apply();
}

test "DSX-002: untrusted PMP fallback forbids ALL_PHYSICAL_MEMORY & frees all" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;
    const saved_u = riscv.uart_base;
    defer riscv.uart_base = saved_u;
    riscv.uart_base = 0x1000_0000;

    var phys_test = try physmem.initForTest(alloc, 32);
    defer phys_test.deinit();

    const free_before = physmem.phys_mem_state.free_pages;
    const guest_hpa = try physmem.allocContiguousPages(4);
    const guest_sz: usize = 4 * physmem.PageSize;

    var space = try vm.GuestSpace.initPmpFallback(
        alloc,
        false,
        guest_hpa,
        0,
        0,
    );
    try configurePmpRam(&space, guest_hpa, 4);

    // Inspect PMP entries: zero ALL_PHYSICAL_MEMORY RWX; guest allow matches
    // strictly [guest_hpa, guest_hpa + guest_sz).
    const regs = space.pmp_config.?.regions.items;
    var found_guest_allow = false;
    var found_hv_deny = false;
    var found_uart_deny = false;
    for (regs) |r| {
        if ((r.flags & pmp.PMPAccess.rwx_mask) != 0) {
            try testing.expect(r.size != vm.ALL_PHYSICAL_MEMORY);
            try testing.expectEqual(guest_hpa, r.base);
            try testing.expectEqual(guest_sz, r.size);
            found_guest_allow = true;
        } else if (r.base == physmem.getHvRegion().base) {
            found_hv_deny = true;
        } else if (r.base == 0x1000_0000) {
            found_uart_deny = true;
        }
    }
    try testing.expect(found_guest_allow);
    try testing.expect(found_hv_deny);
    try testing.expect(found_uart_deny);

    // Mapping outside [guest_hpa, guest_hpa + guest_sz) must fail closed.
    try testing.expectError(
        error.AccessDenied,
        space.map(0x9000_0000, 0x9000_0000, physmem.PageSize, 0),
    );

    // Reject building an untrusted PMP allowlist overlapping M-mode DRAM.
    const hv = physmem.getHvRegion();
    try testing.expectError(
        error.AccessDenied,
        buildPmpFallbackConfig(alloc, false, hv.base, physmem.PageSize),
    );

    // Deinit must return all 4 allocated pages, not just 1 page.
    space.deinit();
    try testing.expectEqual(free_before, physmem.phys_mem_state.free_pages);

    // Trusted PMP space loses ALL_PHYSICAL_MEMORY RWX upon dropTrustUnmapMmio.
    const trust_hpa = try physmem.allocContiguousPages(2);
    var tspace = try vm.GuestSpace.initPmpFallback(
        alloc,
        true,
        trust_hpa,
        trust_hpa,
        2 * physmem.PageSize,
    );
    tspace.allocated_pages = 2;
    tspace.is_ram_allocated = true;
    defer tspace.deinit();
    tspace.dropTrustUnmapMmio();
    for (tspace.pmp_config.?.regions.items) |r| {
        try testing.expect(r.size != vm.ALL_PHYSICAL_MEMORY);
    }
}

test "DSX-002: SMP DROP_TRUST PMP shootdown reloads remote hart & CLINT size" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const pcore = @import("../pcore.zig");
    const guest = @import("../guest.zig");
    const vcore = @import("../vcore.zig");

    riscv.initMockHardware();
    pcore.resetForTest();
    defer {
        riscv.initMockHardware();
        pcore.resetForTest();
    }

    const saved_c = riscv.clint_base;
    const saved_csz = riscv.clint_size;
    defer {
        riscv.clint_base = saved_c;
        riscv.clint_size = saved_csz;
    }
    riscv.clint_base = 0x0200_0000;
    riscv.clint_size = 0x2_0000;

    // Non-H-extension host (PMP fallback mode).
    riscv.csr.test_misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.gc;
    try testing.expect(!riscv.hasHExtension());

    var phys_test = try physmem.initForTest(alloc, 64);
    defer phys_test.deinit();

    // Verify dynamic CLINT size propagates to both PMP fallback and H-shield.
    var cfg_clint = try buildPmpFallbackConfig(alloc, true, 0, 0);
    defer cfg_clint.deinit();
    var found_clint = false;
    for (cfg_clint.regions.items) |r| {
        if (r.base == 0x0200_0000) {
            try testing.expectEqual(@as(usize, 0x2_0000), r.size);
            found_clint = true;
        }
    }
    try testing.expect(found_clint);
    var shield: [pmp.MAX_REGIONS]pmp.Region = undefined;
    const scnt = pcore.buildHModePmpShield(&shield);
    var found_shield_clint = false;
    for (shield[0..scnt]) |r| {
        if (r.base == 0x0200_0000) {
            try testing.expectEqual(@as(usize, 0x2_0000), r.size);
            found_shield_clint = true;
        }
    }
    try testing.expect(found_shield_clint);

    // Register 2 physical harts; Hart 1 is actively running vCPU 1 of a
    // trusted PMP-fallback guest with ALL_PHYSICAL_MEMORY RWX active.
    pcore.registerStaticCore(0, 0, riscv.getCPUContext());
    @memset(std.mem.asBytes(&pcore.static_contexts[1]), 0);
    pcore.registerStaticCore(1, 1, &pcore.static_contexts[1]);

    const trust_hpa = try physmem.allocContiguousPages(2);
    const g = try guest.createGuest(
        alloc,
        true,
        true,
        null,
        trust_hpa,
        trust_hpa,
        2 * physmem.PageSize,
        .riscv64,
    );
    defer {
        pcore.static_contexts[1].active_vcore = null;
        pcore.resetForTest();
        g.deinit();
    }
    g.space.allocated_pages = 2;
    g.space.is_ram_allocated = true;
    try testing.expectEqual(.pmp_fallback, g.space.mode);

    var vc1 = vcore.VirtualCore.init(1, g, trust_hpa, trust_hpa, .normal);
    pcore.static_contexts[1].active_vcore = &vc1;
    g.space.apply(0);
    try testing.expect(pmp.test_last_applied_had_all_mem.load(.acquire));

    const Shared = struct {
        gen_before: u64,
        returned: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        reloaded: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        remote_had_all: std.atomic.Value(bool) =
            std.atomic.Value(bool).init(true),
    };
    var shared = Shared{ .gen_before = pcore.tlb_shootdown_gen.load(.acquire) };
    const Worker = struct {
        fn run(st: *Shared) void {
            while (pcore.tlb_shootdown_gen.load(.acquire) <= st.gen_before) {
                std.atomic.spinLoopHint();
            }
            std.debug.assert(!st.returned.load(.acquire));
            const before_cnt = pmp.test_apply_count.load(.acquire);
            pcore.acknowledgeCoreShootdown(&pcore.static_contexts[1]);
            const after_cnt = pmp.test_apply_count.load(.acquire);
            st.remote_had_all.store(
                pmp.test_last_applied_had_all_mem.load(.acquire),
                .release,
            );
            st.reloaded.store(after_cnt > before_cnt, .release);
        }
    };
    const thr = try std.Thread.spawn(.{}, Worker.run, .{&shared});
    g.space.dropTrustUnmapMmio();
    shared.returned.store(true, .release);
    thr.join();

    try testing.expect(shared.reloaded.load(.acquire));
    try testing.expect(!shared.remote_had_all.load(.acquire));
    try testing.expectEqual(
        pcore.tlb_shootdown_gen.load(.acquire),
        pcore.getTlbAckGen(&pcore.static_contexts[1]).load(.acquire),
    );
}
