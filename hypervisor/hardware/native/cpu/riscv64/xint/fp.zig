// Floating-Point and Vector Register Context Save & Restore for Virtual Cores.
//
// Probes host F/D and RVV `vlenb` capabilities, masks unsupported `MSTATUS` /
// `vsstatus` / `sstatus` extension bits so guests never share unsaved physical
// registers (e.g., VLEN > 256 bits or missing FP units), and supports both D
// (`fsd`/`fld`) and F-only (`fsw`/`flw`) context switching.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config");
const hal = @import("../../../../../core/hal.zig");
const riscv = @import("../mod.zig");
const vcore = @import("../../../../../core/vcore.zig");

const F32_VALUE_MASK: u64 = 0xffff_ffff;

/// Returns true if the host CPU has F or D floating-point registers that are
/// safely context-switched per virtual core.
pub inline fn hostSupportsGuestFp() bool {
    const misa = riscv.readMisa();
    return riscv.riscv_guest_fs_supported and
        (misa & (riscv.IsaExtension.f | riscv.IsaExtension.d)) != 0;
}

/// Returns true if the host CPU supports double-precision (D) FP save/restore.
pub inline fn hostSupportsGuestFpD() bool {
    return hostSupportsGuestFp() and
        (riscv.readMisa() & riscv.IsaExtension.d) != 0;
}

/// Returns true if the host CPU supports single-precision (F) without D.
pub inline fn hostSupportsGuestFpFOnly() bool {
    const misa = riscv.readMisa();
    return hostSupportsGuestFp() and
        (misa & riscv.IsaExtension.d) == 0 and
        (misa & riscv.IsaExtension.f) != 0;
}

/// Returns true iff host RVV is present and `vlenb` fits within `VectorState`.
pub inline fn hostSupportsGuestVector() bool {
    if (config.legacy_cpu) return false;
    const misa = riscv.readMisa();
    if ((misa & riscv.IsaExtension.v) == 0) return false;
    return riscv.riscv_guest_vs_supported and
        riscv.riscv_host_vlenb > 0 and
        riscv.riscv_host_vlenb <= riscv.MAX_VLEN_BYTES;
}

/// Probes physical host FP (F/D) and Vector (`vlenb`) support once at boot.
/// Disables guest RVV (`riscv_guest_vs_supported = false`) whenever `vlenb`
/// is 0, traps, or exceeds `MAX_VLEN_BYTES` (32 bytes = VLEN 256).
pub fn probeHostFpAndVector() void {
    const misa = riscv.readMisa();
    riscv.riscv_guest_fs_supported =
        (misa & (riscv.IsaExtension.f | riscv.IsaExtension.d)) != 0;
    riscv.riscv_host_vlenb = 0;
    riscv.riscv_guest_vs_supported = false;

    if (config.legacy_cpu or (misa & riscv.IsaExtension.v) == 0) return;
    if (comptime builtin.is_test) {
        riscv.riscv_host_vlenb = 16;
        riscv.riscv_guest_vs_supported = true;
        return;
    }

    const pcpu = riscv.getCPUContext();
    const old_mstatus = riscv.readMstatus();
    riscv.writeMstatus(old_mstatus | riscv.MSTATUS.VS_DIRTY);
    pcpu.probing_active = true;
    pcpu.probe_failed = false;
    const vlenb = asm volatile (
        \\.option push
        \\.option arch, +v
        \\csrr %[ret], vlenb
        \\.option pop
        : [ret] "=r" (-> usize),
    );
    pcpu.probing_active = false;
    riscv.writeMstatus(old_mstatus);

    if (!pcpu.probe_failed) {
        riscv.riscv_host_vlenb = vlenb;
        riscv.riscv_guest_vs_supported =
            (vlenb > 0 and vlenb <= riscv.MAX_VLEN_BYTES);
    }
}

/// Helper for host unit tests to simulate arbitrary host `misa` and `vlenb`.
pub fn configureHostFpVecForTest(misa: usize, vlenb: usize) void {
    if (comptime hal.backend != .mock) return;
    hal.mock.state.misa = misa;
    riscv.riscv_guest_fs_supported =
        (misa & (riscv.IsaExtension.f | riscv.IsaExtension.d)) != 0;
    riscv.riscv_host_vlenb = vlenb;
    riscv.riscv_guest_vs_supported = !config.legacy_cpu and
        (misa & riscv.IsaExtension.v) != 0 and
        vlenb > 0 and vlenb <= riscv.MAX_VLEN_BYTES;
}

/// Sanitizes guest `mstatus`: always sets `TW`, enables `FS_DIRTY` / `VS_DIRTY`
/// solely for extensions safely isolated by context switching, and clears
/// `FS` / `VS` to Off (0) for unsupported extensions.
pub fn sanitizeGuestMstatus(val: u64) u64 {
    var out = (val & ~@as(u64, riscv.MSTATUS.FS_MASK | riscv.MSTATUS.VS_MASK)) |
        riscv.MSTATUS.TW;
    if (hostSupportsGuestFp()) out |= riscv.MSTATUS.FS_DIRTY;
    if (hostSupportsGuestVector()) out |= riscv.MSTATUS.VS_DIRTY;
    return out;
}

/// Masks unsupported `FS` / `VS` fields out of guest `vsstatus` / `sstatus`.
pub fn sanitizeGuestSstatus(val: u64) u64 {
    var out = val;
    if (!hostSupportsGuestFp()) out &= ~@as(u64, riscv.MSTATUS.FS_MASK);
    if (!hostSupportsGuestVector()) out &= ~@as(u64, riscv.MSTATUS.VS_MASK);
    return out;
}

fn enableSupportedMstatusBits() void {
    var ms = riscv.readMstatus() &
        ~@as(usize, riscv.MSTATUS.FS_MASK | riscv.MSTATUS.VS_MASK);
    if (hostSupportsGuestFp()) ms |= riscv.MSTATUS.FS_DIRTY;
    if (hostSupportsGuestVector()) ms |= riscv.MSTATUS.VS_DIRTY;
    riscv.writeMstatus(ms);
}

/// Capture physical F/D and Vector register state into `vc`.
pub fn saveFpAndVectorState(vc: *vcore.VirtualCore) void {
    enableSupportedMstatusBits();

    if (comptime builtin.is_test) {
        if (hostSupportsGuestFpD()) {
            vc.fp_state = riscv.mock.mock_hw_fp_state;
        } else if (hostSupportsGuestFpFOnly()) {
            for (0..riscv.NUM_FP_REGS) |i| {
                vc.fp_state.fregs[i] =
                    riscv.mock.mock_hw_fp_state.fregs[i] & F32_VALUE_MASK;
            }
            vc.fp_state.fcsr = riscv.mock.mock_hw_fp_state.fcsr;
        }
        if (hostSupportsGuestVector()) {
            vc.vec_state = riscv.mock.mock_hw_vec_state;
        }
        return;
    }

    if (hostSupportsGuestFpD()) {
        const fp = &vc.fp_state;
        asm volatile (
            \\.option push
            \\.option arch, +f, +d
            \\fsd f0, 0(a0); fsd f1, 8(a0)
            \\fsd f2, 16(a0); fsd f3, 24(a0)
            \\fsd f4, 32(a0); fsd f5, 40(a0)
            \\fsd f6, 48(a0); fsd f7, 56(a0)
            \\fsd f8, 64(a0); fsd f9, 72(a0)
            \\fsd f10, 80(a0); fsd f11, 88(a0)
            \\fsd f12, 96(a0); fsd f13, 104(a0)
            \\fsd f14, 112(a0); fsd f15, 120(a0)
            \\fsd f16, 128(a0); fsd f17, 136(a0)
            \\fsd f18, 144(a0); fsd f19, 152(a0)
            \\fsd f20, 160(a0); fsd f21, 168(a0)
            \\fsd f22, 176(a0); fsd f23, 184(a0)
            \\fsd f24, 192(a0); fsd f25, 200(a0)
            \\fsd f26, 208(a0); fsd f27, 216(a0)
            \\fsd f28, 224(a0); fsd f29, 232(a0)
            \\fsd f30, 240(a0); fsd f31, 248(a0)
            \\frcsr t0
            \\sd t0, 256(a0)
            \\.option pop
            :
            : [fp] "{a0}" (fp),
            : .{ .x5 = true, .memory = true });
    } else if (hostSupportsGuestFpFOnly()) {
        @memset(&vc.fp_state.fregs, 0);
        const fp = &vc.fp_state;
        asm volatile (
            \\.option push
            \\.option arch, +f
            \\fsw f0, 0(a0); fsw f1, 8(a0)
            \\fsw f2, 16(a0); fsw f3, 24(a0)
            \\fsw f4, 32(a0); fsw f5, 40(a0)
            \\fsw f6, 48(a0); fsw f7, 56(a0)
            \\fsw f8, 64(a0); fsw f9, 72(a0)
            \\fsw f10, 80(a0); fsw f11, 88(a0)
            \\fsw f12, 96(a0); fsw f13, 104(a0)
            \\fsw f14, 112(a0); fsw f15, 120(a0)
            \\fsw f16, 128(a0); fsw f17, 136(a0)
            \\fsw f18, 144(a0); fsw f19, 152(a0)
            \\fsw f20, 160(a0); fsw f21, 168(a0)
            \\fsw f22, 176(a0); fsw f23, 184(a0)
            \\fsw f24, 192(a0); fsw f25, 200(a0)
            \\fsw f26, 208(a0); fsw f27, 216(a0)
            \\fsw f28, 224(a0); fsw f29, 232(a0)
            \\fsw f30, 240(a0); fsw f31, 248(a0)
            \\frcsr t0
            \\sd t0, 256(a0)
            \\.option pop
            :
            : [fp] "{a0}" (fp),
            : .{ .x5 = true, .memory = true });
    }

    if (hostSupportsGuestVector()) {
        const vec = &vc.vec_state;
        asm volatile (
            \\.option push
            \\.option arch, +v
            \\csrr t1, vlenb
            \\beqz t1, 1f
            \\li t2, 32
            \\bgtu t1, t2, 1f
            \\csrr t0, vl
            \\sd t0, 1024(a0)
            \\csrr t0, vtype
            \\sd t0, 1032(a0)
            \\csrr t0, vcsr
            \\sd t0, 1040(a0)
            \\csrr t0, vstart
            \\sd t0, 1048(a0)
            \\csrw vstart, zero
            \\slli t1, t1, 3
            \\mv t0, a0
            \\vs8r.v v0, (t0)
            \\add t0, t0, t1
            \\vs8r.v v8, (t0)
            \\add t0, t0, t1
            \\vs8r.v v16, (t0)
            \\add t0, t0, t1
            \\vs8r.v v24, (t0)
            \\1:
            \\.option pop
            :
            : [vec] "{a0}" (vec),
            : .{ .x5 = true, .x6 = true, .x7 = true, .memory = true });
    }
}

/// Restore physical F/D and Vector register state from `vc`.
pub fn restoreFpAndVectorState(vc: *const vcore.VirtualCore) void {
    enableSupportedMstatusBits();

    if (comptime builtin.is_test) {
        if (hostSupportsGuestFpD()) {
            riscv.mock.mock_hw_fp_state = vc.fp_state;
        } else if (hostSupportsGuestFpFOnly()) {
            for (0..riscv.NUM_FP_REGS) |i| {
                riscv.mock.mock_hw_fp_state.fregs[i] =
                    vc.fp_state.fregs[i] & F32_VALUE_MASK;
            }
            riscv.mock.mock_hw_fp_state.fcsr = vc.fp_state.fcsr;
        }
        if (hostSupportsGuestVector()) {
            riscv.mock.mock_hw_vec_state = vc.vec_state;
        }
        return;
    }

    if (hostSupportsGuestFpD()) {
        const fp = &vc.fp_state;
        asm volatile (
            \\.option push
            \\.option arch, +f, +d
            \\fld f0, 0(a0); fld f1, 8(a0)
            \\fld f2, 16(a0); fld f3, 24(a0)
            \\fld f4, 32(a0); fld f5, 40(a0)
            \\fld f6, 48(a0); fld f7, 56(a0)
            \\fld f8, 64(a0); fld f9, 72(a0)
            \\fld f10, 80(a0); fld f11, 88(a0)
            \\fld f12, 96(a0); fld f13, 104(a0)
            \\fld f14, 112(a0); fld f15, 120(a0)
            \\fld f16, 128(a0); fld f17, 136(a0)
            \\fld f18, 144(a0); fld f19, 152(a0)
            \\fld f20, 160(a0); fld f21, 168(a0)
            \\fld f22, 176(a0); fld f23, 184(a0)
            \\fld f24, 192(a0); fld f25, 200(a0)
            \\fld f26, 208(a0); fld f27, 216(a0)
            \\fld f28, 224(a0); fld f29, 232(a0)
            \\fld f30, 240(a0); fld f31, 248(a0)
            \\ld t0, 256(a0)
            \\fscsr t0
            \\.option pop
            :
            : [fp] "{a0}" (fp),
            : .{ .x5 = true, .memory = true });
    } else if (hostSupportsGuestFpFOnly()) {
        const fp = &vc.fp_state;
        asm volatile (
            \\.option push
            \\.option arch, +f
            \\flw f0, 0(a0); flw f1, 8(a0)
            \\flw f2, 16(a0); flw f3, 24(a0)
            \\flw f4, 32(a0); flw f5, 40(a0)
            \\flw f6, 48(a0); flw f7, 56(a0)
            \\flw f8, 64(a0); flw f9, 72(a0)
            \\flw f10, 80(a0); flw f11, 88(a0)
            \\flw f12, 96(a0); flw f13, 104(a0)
            \\flw f14, 112(a0); flw f15, 120(a0)
            \\flw f16, 128(a0); flw f17, 136(a0)
            \\flw f18, 144(a0); flw f19, 152(a0)
            \\flw f20, 160(a0); flw f21, 168(a0)
            \\flw f22, 176(a0); flw f23, 184(a0)
            \\flw f24, 192(a0); flw f25, 200(a0)
            \\flw f26, 208(a0); flw f27, 216(a0)
            \\flw f28, 224(a0); flw f29, 232(a0)
            \\flw f30, 240(a0); flw f31, 248(a0)
            \\ld t0, 256(a0)
            \\fscsr t0
            \\.option pop
            :
            : [fp] "{a0}" (fp),
            : .{ .x5 = true, .memory = true });
    }

    if (hostSupportsGuestVector()) {
        const vec = &vc.vec_state;
        asm volatile (
            \\.option push
            \\.option arch, +v
            \\csrr t1, vlenb
            \\beqz t1, 1f
            \\li t2, 32
            \\bgtu t1, t2, 1f
            \\csrw vstart, zero
            \\slli t1, t1, 3
            \\mv t0, a0
            \\vl8r.v v0, (t0)
            \\add t0, t0, t1
            \\vl8r.v v8, (t0)
            \\add t0, t0, t1
            \\vl8r.v v16, (t0)
            \\add t0, t0, t1
            \\vl8r.v v24, (t0)
            \\ld t0, 1024(a0)
            \\ld t1, 1032(a0)
            \\vsetvl zero, t0, t1
            \\ld t0, 1040(a0)
            \\csrw vcsr, t0
            \\ld t0, 1048(a0)
            \\csrw vstart, t0
            \\1:
            \\.option pop
            :
            : [vec] "{a0}" (vec),
            : .{ .x5 = true, .x6 = true, .x7 = true, .memory = true });
    }
}

test "DSX-032: VLEN > 256 disables MSTATUS.VS and F-only isolates f0..f31" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const physmem = @import("../../../../../core/physmem.zig");
    const guest_mod = @import("../../../../../core/guest.zig");

    riscv.initMockHardware();
    defer riscv.initMockHardware();

    var phys_test = try physmem.initForTest(t.allocator, 256);
    defer phys_test.deinit();
    const g = try guest_mod.createGuest(
        t.allocator,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g.deinit();
    var vc0 = vcore.VirtualCore.init(0, g, 0x8000_0000, 0, .normal);
    var vc1 = vcore.VirtualCore.init(1, g, 0x8000_0000, 0, .normal);

    // 1. VLEN = 512 (vlenb = 64 > MAX_VLEN_BYTES=32) disables VS cleanly.
    const full_misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.h |
        riscv.IsaExtension.gc | riscv.IsaExtension.v;
    configureHostFpVecForTest(full_misa, 64);
    try t.expect(!hostSupportsGuestVector());
    try t.expect(hostSupportsGuestFpD());

    const ms_512 = sanitizeGuestMstatus(
        riscv.MSTATUS.MPP_SUPERVISOR | riscv.MSTATUS.VS_DIRTY,
    );
    try t.expectEqual(@as(u64, 0), ms_512 & riscv.MSTATUS.VS_MASK);
    try t.expectEqual(
        @as(u64, riscv.MSTATUS.FS_DIRTY),
        ms_512 & riscv.MSTATUS.FS_MASK,
    );
    const vs_512 = sanitizeGuestSstatus(
        riscv.SSTATUS.SPIE | riscv.MSTATUS.VS_DIRTY | riscv.MSTATUS.FS_DIRTY,
    );
    try t.expectEqual(@as(u64, 0), vs_512 & riscv.MSTATUS.VS_MASK);

    // 2. F-only core (misa.F set, misa.D clear) saves & restores f0..f31
    // without leaking across sibling vCores.
    const f_only_misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.h |
        riscv.IsaExtension.i | riscv.IsaExtension.m | riscv.IsaExtension.a |
        riscv.IsaExtension.f | riscv.IsaExtension.c;
    configureHostFpVecForTest(f_only_misa, 0);
    try t.expect(hostSupportsGuestFpFOnly());
    try t.expect(!hostSupportsGuestFpD());

    riscv.mock.mock_hw_fp_state.fregs[0] = 0x3f80_0000;
    riscv.mock.mock_hw_fp_state.fcsr = 0x15;
    saveFpAndVectorState(&vc0);
    restoreFpAndVectorState(&vc1);
    try t.expectEqual(@as(u64, 0), riscv.mock.mock_hw_fp_state.fregs[0]);
    try t.expectEqual(@as(u64, 0), riscv.mock.mock_hw_fp_state.fcsr);
    restoreFpAndVectorState(&vc0);
    try t.expectEqual(
        @as(u64, 0x3f80_0000),
        riscv.mock.mock_hw_fp_state.fregs[0],
    );
    try t.expectEqual(@as(u64, 0x15), riscv.mock.mock_hw_fp_state.fcsr);

    // 3. No F/D/V extensions -> both FS and VS cleared to Off (0).
    const int_only_misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.h |
        riscv.IsaExtension.i | riscv.IsaExtension.m | riscv.IsaExtension.a;
    configureHostFpVecForTest(int_only_misa, 0);
    const ms_int = sanitizeGuestMstatus(
        riscv.MSTATUS.FS_DIRTY | riscv.MSTATUS.VS_DIRTY,
    );
    try t.expectEqual(@as(u64, 0), ms_int & riscv.MSTATUS.FS_MASK);
    try t.expectEqual(@as(u64, 0), ms_int & riscv.MSTATUS.VS_MASK);
}
