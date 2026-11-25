// Floating-Point and Vector Register Context Save & Restore for Virtual Cores.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../mod.zig");
const vcore = @import("../../../../../core/vcore.zig");

/// Capture physical F/D and Vector register state into `vc`.
pub fn saveFpAndVectorState(vc: *vcore.VirtualCore) void {
    const misa = riscv.readMisa();
    const mstatus_enable = riscv.MSTATUS.FS_DIRTY | riscv.MSTATUS.VS_DIRTY;
    riscv.writeMstatus(riscv.readMstatus() | mstatus_enable);

    if (comptime builtin.is_test) {
        if ((misa & riscv.IsaExtension.d) != 0) {
            vc.fp_state = riscv.mock.mock_hw_fp_state;
        }
        if ((misa & riscv.IsaExtension.v) != 0) {
            vc.vec_state = riscv.mock.mock_hw_vec_state;
        }
        return;
    }

    if ((misa & riscv.IsaExtension.d) != 0) {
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
    }

    if ((misa & riscv.IsaExtension.v) != 0) {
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
    const misa = riscv.readMisa();
    const mstatus_enable = riscv.MSTATUS.FS_DIRTY | riscv.MSTATUS.VS_DIRTY;
    riscv.writeMstatus(riscv.readMstatus() | mstatus_enable);

    if (comptime builtin.is_test) {
        if ((misa & riscv.IsaExtension.d) != 0) {
            riscv.mock.mock_hw_fp_state = vc.fp_state;
        }
        if ((misa & riscv.IsaExtension.v) != 0) {
            riscv.mock.mock_hw_vec_state = vc.vec_state;
        }
        return;
    }

    if ((misa & riscv.IsaExtension.d) != 0) {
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
    }

    if ((misa & riscv.IsaExtension.v) != 0) {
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

test "xint/fp: declarations compile" {
    std.testing.refAllDecls(@This());
}
