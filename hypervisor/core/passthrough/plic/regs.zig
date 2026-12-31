// Physical PLIC MMIO register offsets and hardware IRQ programming helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../hal.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const fdt_ctx = @import("fdt.zig");

pub const proof_mmio =
    if (hal.backend == .proof) @import("proof.zig") else struct {};

pub const PLIC_PRIORITY_BASE: usize = 0x000000;
pub const PLIC_ENABLE_BASE: usize = 0x002000;
pub const PLIC_ENABLE_CTX_STRIDE: usize = 0x80;
pub const PLIC_CONTEXT_BASE: usize = 0x200000;
pub const PLIC_CONTEXT_STRIDE: usize = 0x1000;
pub const PLIC_CONTEXT_OFFSET_MASK: u32 = 0xfff;
pub const PLIC_REG_THRESHOLD: usize = 0x0;
pub const PLIC_REG_CLAIM_COMPLETE: usize = 0x4;

pub fn regPtr(base: usize, offset: usize) *volatile u32 {
    return @ptrFromInt(base + offset);
}

pub fn readReg(base: usize, offset: usize) u32 {
    if (comptime hal.backend == .proof) return proof_mmio.readReg(base, offset);
    return regPtr(base, offset).*;
}

pub fn writeReg(base: usize, offset: usize, val: u32) void {
    if (comptime hal.backend == .proof) {
        proof_mmio.writeReg(base, offset, val);
        return;
    }
    regPtr(base, offset).* = val;
}

pub fn enableOff(ctx: u32, irq: u32) usize {
    const word = irq / 32;
    return PLIC_ENABLE_BASE + (@as(usize, ctx) * PLIC_ENABLE_CTX_STRIDE) +
        (@as(usize, word) * @sizeOf(u32));
}

pub fn claimOff(ctx: u32) usize {
    return PLIC_CONTEXT_BASE + (@as(usize, ctx) * PLIC_CONTEXT_STRIDE) +
        PLIC_REG_CLAIM_COMPLETE;
}

/// Programs priority >= 1, clears all Root VM S-mode context enable bits so
/// S-mode cannot double-claim, sets M-mode threshold to 0, and enables `m_ctx`.
pub fn configureIrq(
    base: usize,
    ctx_map: *const fdt_ctx.PlicContextMap,
    m_ctx: u32,
    phys_irq: u32,
) void {
    const bit: u5 = @truncate(phys_irq % 32);
    const mask: u32 = @as(u32, 1) << bit;
    const prio_off = PLIC_PRIORITY_BASE + (@as(usize, phys_irq) * @sizeOf(u32));
    if (readReg(base, prio_off) == 0) writeReg(base, prio_off, 1);

    if (ctx_map.has_fdt_map) {
        for (ctx_map.s_contexts[0..ctx_map.s_ctx_count]) |s_ctx| {
            const off = enableOff(s_ctx, phys_irq);
            writeReg(base, off, readReg(base, off) & ~mask);
        }
    } else {
        const max_s_ctx: u32 = 64;
        const cpu_cnt: u32 =
            std.math.cast(u32, riscv.getOnlineCpuCount()) orelse max_s_ctx;
        const s_limit: u32 = @min(max_s_ctx, cpu_cnt *| 2 +| 2);
        var s_ctx: u32 = 1;
        while (s_ctx < s_limit) : (s_ctx += 2) {
            const off = enableOff(s_ctx, phys_irq);
            writeReg(base, off, readReg(base, off) & ~mask);
        }
    }

    const thresh_off = PLIC_CONTEXT_BASE +
        (@as(usize, m_ctx) * PLIC_CONTEXT_STRIDE) + PLIC_REG_THRESHOLD;
    writeReg(base, thresh_off, 0);

    const m_off = enableOff(m_ctx, phys_irq);
    writeReg(base, m_off, readReg(base, m_off) | mask);
}

/// Disables `phys_irq` on `m_ctx` and completes it if currently `in_flight`.
pub fn releaseIrq(
    base: usize,
    m_ctx: u32,
    phys_irq: u32,
    in_flight: bool,
) void {
    const bit: u5 = @truncate(phys_irq % 32);
    const mask: u32 = @as(u32, 1) << bit;
    const m_off = enableOff(m_ctx, phys_irq);
    writeReg(base, m_off, readReg(base, m_off) & ~mask);
    if (in_flight) writeReg(base, claimOff(m_ctx), phys_irq);
}

test "passthrough plic regs declarations" {
    std.testing.refAllDecls(@This());
}
