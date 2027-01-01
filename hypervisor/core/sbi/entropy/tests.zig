// Unit tests for M-mode cryptographic entropy pool, DRBG, and GET_ENTROPY SBI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const dt = @import("../../dt.zig");
const guest = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const vcore = @import("../../vcore.zig");
const sbi_core = @import("../../sbi.zig");
const entropy = @import("../entropy.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");

test "DSX-031 & DSX-011: unseeded fails closed, Zkr/FDT seeding & per-VM DRBG" {
    const t = std.testing;
    const alloc = t.allocator;

    riscv.initMockHardware();
    entropy.resetForTest();
    defer entropy.resetForTest();

    var phys = try physmem.initForTest(alloc, 128);
    defer phys.deinit();

    const g1 = try guest.createGuest(
        alloc,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g1.deinit();
    const g2 = try guest.createGuest(
        alloc,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g2.deinit();

    // 1. Unseeded: Zkr seed returns DEAD, DTB seed returns false, SBI fails.
    try t.expect(!entropy.isSeeded());
    try t.expectEqual(entropy.SEED_CSR_DEAD, entropy.readSeedCsrForGuest(g1));
    var dtb_seed: [entropy.DTB_RNG_SEED_LEN]u8 = @splat(0);
    try t.expect(!entropy.fillDtbRngSeed(g1.id, &dtb_seed));

    const pg = try physmem.allocPage();
    try g1.space.map(
        0x8000_0000,
        pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(pg);
    var vc1 = vcore.VirtualCore.init(0, g1, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    entropy.handleGetEntropy(&vc1, &ctx, g1, 0x8000_0000, 64);
    const err_failed: usize = @bitCast(sbi_core.SBI_ERR_FAILED);
    try t.expectEqual(err_failed, ctx[sbi_core.A0_REG]);

    // 2. Host FDT /chosen/rng-seed < 32 bytes is rejected (still unseeded).
    const tree_short = try dt.DeviceTree.init(alloc);
    defer tree_short.deinit();
    try tree_short.editProperty(
        "/chosen",
        "rng-seed",
        try dt.DeviceTreeProperty.fromBytes(alloc, "too-short-seed"),
    );
    entropy.initFromHostBoot(tree_short);
    try t.expect(!entropy.isSeeded());
    try t.expectError(
        error.NotFound,
        tree_short.getProperty("/chosen", "rng-seed"),
    );

    // 3. Host Zkr ES16 with WAIT retries seeds root pool and sets hw_zkr.
    const MockZkr = struct {
        var step: u16 = 0;
        fn read() ?u64 {
            step +%= 1;
            if ((step % 3) == 1) {
                return (entropy.SEED_OPST_WAIT << entropy.SEED_OPST_SHIFT);
            }
            const ent: u64 = (@as(u64, step) *% 0x9e37) &
                entropy.SEED_ENTROPY_MASK;
            return (entropy.SEED_OPST_ES16 << entropy.SEED_OPST_SHIFT) | ent;
        }
    };
    MockZkr.step = 0;
    entropy.test_zkr_hook = MockZkr.read;
    const tree_ok = try dt.DeviceTree.init(alloc);
    defer tree_ok.deinit();
    entropy.initFromHostBoot(tree_ok);
    try t.expect(entropy.isSeeded());
    try t.expect(entropy.hasHardwareZkr());

    // 4. Per-VM DRBG produces ES16 non-repeating outputs and distinct streams.
    const s1 = entropy.readSeedCsrForGuest(g1);
    const s2 = entropy.readSeedCsrForGuest(g1);
    try t.expectEqual(entropy.SEED_CSR_ES16, s1 & ~entropy.SEED_ENTROPY_MASK);
    try t.expectEqual(entropy.SEED_CSR_ES16, s2 & ~entropy.SEED_ENTROPY_MASK);

    var out1: [64]u8 = undefined;
    var out2: [64]u8 = undefined;
    entropy.handleGetEntropy(&vc1, &ctx, g1, 0x8000_0000, 64);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 64), ctx[sbi_core.A1_REG]);
    try g1.space.copyFromGuest(&out1, 0x8000_0000);
    try g2.rng.fillBytes(g2.id, &out2);
    try t.expect(!std.mem.eql(u8, &out1, &out2));

    // 5. Invalid lengths and null/overflow GPA rejected before DRBG access.
    const err_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);
    const err_addr: usize = @bitCast(sbi_core.SBI_ERR_INVALID_ADDRESS);
    entropy.handleGetEntropy(&vc1, &ctx, g1, 0x8000_0000, 0);
    try t.expectEqual(err_param, ctx[sbi_core.A0_REG]);
    entropy.handleGetEntropy(
        &vc1,
        &ctx,
        g1,
        0x8000_0000,
        entropy.MAX_ENTROPY_BYTES + 1,
    );
    try t.expectEqual(err_param, ctx[sbi_core.A0_REG]);
    entropy.handleGetEntropy(&vc1, &ctx, g1, 0, 16);
    try t.expectEqual(err_addr, ctx[sbi_core.A0_REG]);
    entropy.handleGetEntropy(&vc1, &ctx, g1, std.math.maxInt(usize) - 4, 16);
    try t.expectEqual(err_addr, ctx[sbi_core.A0_REG]);

    // 6. DTB seed fills 64 distinct bytes per invocation.
    var d1: [entropy.DTB_RNG_SEED_LEN]u8 = undefined;
    var d2: [entropy.DTB_RNG_SEED_LEN]u8 = undefined;
    try t.expect(entropy.fillDtbRngSeed(1, &d1));
    try t.expect(entropy.fillDtbRngSeed(1, &d2));
    try t.expect(!std.mem.eql(u8, &d1, &d2));
}
