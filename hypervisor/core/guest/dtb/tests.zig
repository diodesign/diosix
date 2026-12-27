// Unit tests for RISC-V guest DTB synthesis, entropy seeding, and ISA masking.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const dt = @import("../../dt.zig");
const dtb = @import("../dtb.zig");
const guest = @import("../../guest.zig");
const hal = @import("../../hal.zig");
const entropy = @import("../../sbi/entropy.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const fp = @import("../../../hardware/native/cpu/riscv64/xint/fp.zig");

test "DSX-076: guest DTB bootargs never emit mitigations=off" {
    const a = std.testing.allocator;
    const P = dt.DeviceTreeProperty;
    for ([_]guest.TargetArch{ .riscv64, .riscv32 }) |arch| {
        const tree = try dt.DeviceTree.init(a);
        defer tree.deinit();
        try tree.editProperty("/", "#address-cells", try P.fromU32(a, 2));
        try tree.editProperty("/", "#size-cells", try P.fromU32(a, 2));
        try tree.editProperty("/cpus/cpu@0", "reg", try P.fromU32(a, 0));
        var harts: [2]usize = @splat(0);
        const blob = try dtb.buildRiscvGuestDtb(
            a,
            tree,
            arch,
            0x8000_0000,
            0x1000_0000,
            1,
            "diosix.mode=live",
            &harts,
        );
        defer a.free(blob);
        const args = try (try tree.getProperty("/chosen", "bootargs")).asText();
        try std.testing.expect(
            std.mem.indexOf(u8, args, "mitigations=off") == null,
        );
    }
}

test "buildRiscvGuestDtb rewrites memory, bootargs, rng-seed, and CPU ISA" {
    const allocator = std.testing.allocator;
    const P = dt.DeviceTreeProperty;
    const tree = try dt.DeviceTree.init(allocator);
    defer tree.deinit();

    entropy.resetForTest();
    defer entropy.resetForTest();

    try tree.editProperty("/", "#address-cells", try P.fromU32(allocator, 2));
    try tree.editProperty("/", "#size-cells", try P.fromU32(allocator, 2));
    try tree.editProperty("/cpus/cpu@0", "reg", try P.fromU32(allocator, 0));
    try tree.editProperty(
        "/chosen",
        "stdout-path",
        try P.fromText(allocator, "/soc/serial@10000000:115200n8"),
    );
    try tree.editProperty(
        "/soc/serial@10000000",
        "compatible",
        try P.fromText(allocator, "ns16550a"),
    );
    var hart_ids: [4]usize = @splat(99);
    const blob = try dtb.buildRiscvGuestDtb(
        allocator,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "diosix.mode=live",
        &hart_ids,
    );
    defer allocator.free(blob);

    try std.testing.expectEqual(@as(usize, 0), hart_ids[0]);
    const bootargs = try (try tree.getProperty("/chosen", "bootargs")).asText();
    try std.testing.expect(
        std.mem.indexOf(u8, bootargs, "diosix.mode=live") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, bootargs, "console=hvc0") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, bootargs, "ipv6.disable=1") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, bootargs, "earlycon") == null);
    try std.testing.expectError(
        error.NotFound,
        tree.getProperty("/chosen", "stdout-path"),
    );
    try std.testing.expect(!tree.nodeExists("/soc/serial@10000000"));
    try std.testing.expectError(
        error.NotFound,
        tree.getProperty("/chosen", "rng-seed"),
    );

    // DSX-011: Hardware-seeded DTB gets fresh 64-byte /chosen/rng-seed.
    const hw_seed: [32]u8 = @splat(0x5a);
    try std.testing.expect(entropy.seedFromHardwareBytes(&hw_seed));

    const blob_a = try dtb.buildRiscvGuestDtb(
        allocator,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "diosix.mode=live",
        &hart_ids,
    );
    defer allocator.free(blob_a);
    const seed_a_prop = try tree.getProperty("/chosen", "rng-seed");
    try std.testing.expect(seed_a_prop.data != null);
    try std.testing.expectEqual(
        entropy.DTB_RNG_SEED_LEN,
        seed_a_prop.data.?.len,
    );
    var seed_a_copy: [entropy.DTB_RNG_SEED_LEN]u8 = undefined;
    @memcpy(&seed_a_copy, seed_a_prop.data.?);

    const blob_b = try dtb.buildRiscvGuestDtb(
        allocator,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "diosix.mode=live",
        &hart_ids,
    );
    defer allocator.free(blob_b);
    const seed_b_prop = try tree.getProperty("/chosen", "rng-seed");
    try std.testing.expect(seed_b_prop.data != null);
    try std.testing.expectEqual(
        entropy.DTB_RNG_SEED_LEN,
        seed_b_prop.data.?.len,
    );
    try std.testing.expect(!std.mem.eql(u8, &seed_a_copy, seed_b_prop.data.?));

    // DSX-032: VLEN > 256 strips 'v' from riscv,isa and riscv,isa-extensions
    // while keeping multi-letter extensions like svpbmt intact.
    const saved_misa = hal.mock.state.misa;
    const saved_vlenb = riscv.riscv_host_vlenb;
    const saved_vs = riscv.riscv_guest_vs_supported;
    const saved_fs = riscv.riscv_guest_fs_supported;
    defer {
        hal.mock.state.misa = saved_misa;
        riscv.riscv_host_vlenb = saved_vlenb;
        riscv.riscv_guest_vs_supported = saved_vs;
        riscv.riscv_guest_fs_supported = saved_fs;
    }
    fp.configureHostFpVecForTest(
        riscv.csr.MISA_MXL_64 | riscv.IsaExtension.h |
            riscv.IsaExtension.gc | riscv.IsaExtension.v,
        64,
    );
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa",
        try P.fromText(allocator, "rv64imafdcv_svpbmt_zicsr"),
    );
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa-extensions",
        try P.fromBytes(
            allocator,
            "i\x00m\x00a\x00f\x00d\x00c\x00v\x00svpbmt\x00",
        ),
    );
    const blob_v = try dtb.buildRiscvGuestDtb(
        allocator,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "",
        &hart_ids,
    );
    defer allocator.free(blob_v);
    const isa_out =
        try (try tree.getProperty("/cpus/cpu@0", "riscv,isa")).asText();
    try std.testing.expectEqualStrings("rv64imafdc_svpbmt_zicsr", isa_out);
    const exts_out =
        (try tree.getProperty("/cpus/cpu@0", "riscv,isa-extensions")).data.?;
    try std.testing.expectEqualStrings(
        "i\x00m\x00a\x00f\x00d\x00c\x00svpbmt\x00",
        exts_out,
    );
}

test "DSX-032: strip all multi-letter vector & FP extensions on VLEN>256" {
    const allocator = std.testing.allocator;
    const P = dt.DeviceTreeProperty;
    const tree = try dt.DeviceTree.init(allocator);
    defer tree.deinit();

    const saved_misa = hal.mock.state.misa;
    const saved_vlenb = riscv.riscv_host_vlenb;
    const saved_vs = riscv.riscv_guest_vs_supported;
    const saved_fs = riscv.riscv_guest_fs_supported;
    defer {
        hal.mock.state.misa = saved_misa;
        riscv.riscv_host_vlenb = saved_vlenb;
        riscv.riscv_guest_vs_supported = saved_vs;
        riscv.riscv_guest_fs_supported = saved_fs;
    }

    try tree.editProperty("/", "#address-cells", try P.fromU32(allocator, 2));
    try tree.editProperty("/", "#size-cells", try P.fromU32(allocator, 2));
    try tree.editProperty("/cpus/cpu@0", "reg", try P.fromU32(allocator, 0));

    // 1. VLEN=512 (vlenb=64): strip v, zve*, zvl*, zv* from both properties.
    fp.configureHostFpVecForTest(
        riscv.csr.MISA_MXL_64 | riscv.IsaExtension.h |
            riscv.IsaExtension.gc | riscv.IsaExtension.v,
        64,
    );
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa",
        try P.fromText(
            allocator,
            "rv64imafdcvh_zicbom_zve32f_zve32x_zve64f_zve64d_zve64x_" ++
                "zvl512b_zvbb_zvbc_zvkb_zvkg_zvkned_zvksed_zvkt_zvfh_svpbmt",
        ),
    );
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa-extensions",
        try P.fromBytes(
            allocator,
            "i\x00m\x00a\x00f\x00d\x00c\x00v\x00h\x00zicbom\x00" ++
                "zve32f\x00zve32x\x00zve64f\x00zve64d\x00zve64x\x00" ++
                "zvl512b\x00zvbb\x00zvbc\x00zvkb\x00zvkg\x00zvkned\x00" ++
                "zvksed\x00zvkt\x00zvfh\x00svpbmt\x00",
        ),
    );
    var hart_ids: [4]usize = @splat(99);
    const b1 = try dtb.buildRiscvGuestDtb(
        allocator,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "",
        &hart_ids,
    );
    defer allocator.free(b1);
    const isa1 =
        try (try tree.getProperty("/cpus/cpu@0", "riscv,isa")).asText();
    try std.testing.expectEqualStrings("rv64imafdch_zicbom_svpbmt", isa1);
    const exts1 =
        (try tree.getProperty("/cpus/cpu@0", "riscv,isa-extensions")).data.?;
    try std.testing.expectEqualStrings(
        "i\x00m\x00a\x00f\x00d\x00c\x00h\x00zicbom\x00svpbmt\x00",
        exts1,
    );

    // 2. Underscore-delimited `_v_` + `zve*` + `zvl512b` + `zicntr`.
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa",
        try P.fromText(
            allocator,
            "rv64imafdc_v_zve32x_zve64d_zvl512b_zicntr",
        ),
    );
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa-extensions",
        try P.fromBytes(
            allocator,
            "i\x00m\x00a\x00f\x00d\x00c\x00v\x00zve32x\x00zve64d\x00" ++
                "zvl512b\x00zicntr\x00",
        ),
    );
    const b2 = try dtb.buildRiscvGuestDtb(
        allocator,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "",
        &hart_ids,
    );
    defer allocator.free(b2);
    const isa2 =
        try (try tree.getProperty("/cpus/cpu@0", "riscv,isa")).asText();
    try std.testing.expectEqualStrings("rv64imafdc_zicntr", isa2);
    const exts2 =
        (try tree.getProperty("/cpus/cpu@0", "riscv,isa-extensions")).data.?;
    try std.testing.expectEqualStrings(
        "i\x00m\x00a\x00f\x00d\x00c\x00zicntr\x00",
        exts2,
    );

    // 3. F-only host (no D, no V): strip d/zcd/zve64d while keeping f/zfa.
    fp.configureHostFpVecForTest(
        riscv.csr.MISA_MXL_64 | riscv.IsaExtension.h |
            riscv.IsaExtension.i | riscv.IsaExtension.m |
            riscv.IsaExtension.a | riscv.IsaExtension.f |
            riscv.IsaExtension.c,
        0,
    );
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa",
        try P.fromText(allocator, "rv64imafdc_zcd_zfa_zve64d_zicntr"),
    );
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa-extensions",
        try P.fromBytes(
            allocator,
            "i\x00m\x00a\x00f\x00d\x00c\x00zcd\x00zfa\x00zve64d\x00zicntr\x00",
        ),
    );
    const b3 = try dtb.buildRiscvGuestDtb(
        allocator,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "",
        &hart_ids,
    );
    defer allocator.free(b3);
    const isa3 =
        try (try tree.getProperty("/cpus/cpu@0", "riscv,isa")).asText();
    try std.testing.expectEqualStrings("rv64imafc_zfa_zicntr", isa3);
    const exts3 =
        (try tree.getProperty("/cpus/cpu@0", "riscv,isa-extensions")).data.?;
    try std.testing.expectEqualStrings(
        "i\x00m\x00a\x00f\x00c\x00zfa\x00zicntr\x00",
        exts3,
    );

    // 4. No-FP host (no F, no D, no V): strip f/d/zcf/zcd/zfa/zfh/zfhmin.
    fp.configureHostFpVecForTest(
        riscv.csr.MISA_MXL_64 | riscv.IsaExtension.h |
            riscv.IsaExtension.i | riscv.IsaExtension.m |
            riscv.IsaExtension.a | riscv.IsaExtension.c,
        0,
    );
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa",
        try P.fromText(
            allocator,
            "rv64imafdc_zcf_zcd_zfa_zfh_zfhmin_zicntr",
        ),
    );
    try tree.editProperty(
        "/cpus/cpu@0",
        "riscv,isa-extensions",
        try P.fromBytes(
            allocator,
            "i\x00m\x00a\x00f\x00d\x00c\x00zcf\x00zcd\x00zfa\x00" ++
                "zfh\x00zfhmin\x00zicntr\x00",
        ),
    );
    const b4 = try dtb.buildRiscvGuestDtb(
        allocator,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "",
        &hart_ids,
    );
    defer allocator.free(b4);
    const isa4 =
        try (try tree.getProperty("/cpus/cpu@0", "riscv,isa")).asText();
    try std.testing.expectEqualStrings("rv64imac_zicntr", isa4);
    const exts4 =
        (try tree.getProperty("/cpus/cpu@0", "riscv,isa-extensions")).data.?;
    try std.testing.expectEqualStrings(
        "i\x00m\x00a\x00c\x00zicntr\x00",
        exts4,
    );
}

test "GAP-015: preserve host timebase and skip monitor/disabled CPUs" {
    const t = std.testing;
    const alloc = t.allocator;
    const P = dt.DeviceTreeProperty;
    const tree = try dt.DeviceTree.init(alloc);
    defer tree.deinit();

    try tree.editProperty("/", "#address-cells", try P.fromU32(alloc, 2));
    try tree.editProperty("/", "#size-cells", try P.fromU32(alloc, 2));
    try tree.editProperty(
        "/cpus",
        "timebase-frequency",
        try P.fromU32(alloc, 4_000_000),
    );
    // Hart 0: E51 monitor core without MMU.
    try tree.editProperty("/cpus/cpu@0", "reg", try P.fromU32(alloc, 0));
    try tree.editProperty(
        "/cpus/cpu@0",
        "mmu-type",
        try P.fromText(alloc, "riscv,none"),
    );
    // Hart 1: disabled application core.
    try tree.editProperty("/cpus/cpu@1", "reg", try P.fromU32(alloc, 1));
    try tree.editProperty(
        "/cpus/cpu@1",
        "status",
        try P.fromText(alloc, "disabled"),
    );
    // Hart 2: enabled Sv39 application core.
    try tree.editProperty("/cpus/cpu@2", "reg", try P.fromU32(alloc, 2));
    try tree.editProperty(
        "/cpus/cpu@2",
        "mmu-type",
        try P.fromText(alloc, "riscv,sv39"),
    );
    try tree.editProperty(
        "/cpus/cpu@2",
        "status",
        try P.fromText(alloc, "okay"),
    );

    var hart_ids: [4]usize = @splat(99);
    const blob = try dtb.buildRiscvGuestDtb(
        alloc,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "",
        &hart_ids,
    );
    defer alloc.free(blob);

    const tb =
        try (try tree.getProperty("/cpus", "timebase-frequency")).asU32();
    try t.expectEqual(@as(u32, 4_000_000), tb);
    try t.expect(!tree.nodeExists("/cpus/cpu@0"));
    try t.expect(!tree.nodeExists("/cpus/cpu@1"));
    try t.expect(tree.nodeExists("/cpus/cpu@2"));
    try t.expectEqual(@as(usize, 2), hart_ids[0]);
}
