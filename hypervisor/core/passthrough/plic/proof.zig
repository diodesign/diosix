// Bounded sparse PLIC MMIO register shadow for `.proof` builds (CBMC).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const hal = @import("../../hal.zig");

comptime {
    if (hal.backend != .proof) {
        @compileError("plic/proof.zig may only be analyzed in .proof builds");
    }
}

const ziguard = @import("ziguard");

pub const MAX_PLIC_REGS: usize = 12;
const PLIC_CONTEXT_BASE: usize = 0x20_0000;
const PLIC_CONTEXT_STRIDE: usize = 0x1000;
const PLIC_CONTEXT_OFFSET_MASK: usize = 0xfff;
const PLIC_REG_CLAIM_COMPLETE: usize = 0x4;

pub const RegSlot = struct {
    used: bool = false,
    offset: usize = 0,
    val: u32 = 0,
};

pub const PlicProofState = struct {
    regs: [MAX_PLIC_REGS]RegSlot = @splat(.{}),
    pending_claim_ctx: u32 = 0,
    pending_claim_irq: u32 = 0,
    last_completed_ctx: u32 = 0,
    last_completed_irq: u32 = 0,
    complete_count: u32 = 0,
    write_count: u32 = 0,
};

pub var state: PlicProofState = .{};

pub fn reset() void {
    state = .{};
}

pub fn setPendingClaim(m_ctx: u32, phys_irq: u32) void {
    state.pending_claim_ctx = m_ctx;
    state.pending_claim_irq = phys_irq;
}

fn isClaimCompleteOff(offset: usize) ?u32 {
    if (offset < PLIC_CONTEXT_BASE) return null;
    const rel = offset - PLIC_CONTEXT_BASE;
    if ((rel & PLIC_CONTEXT_OFFSET_MASK) != PLIC_REG_CLAIM_COMPLETE) {
        return null;
    }
    return @intCast(rel / PLIC_CONTEXT_STRIDE);
}

pub fn readShadow(offset: usize) u32 {
    var out: u32 = 0;
    inline for (0..MAX_PLIC_REGS) |i| {
        if (state.regs[i].used and state.regs[i].offset == offset) {
            out = state.regs[i].val;
        }
    }
    return out;
}

pub fn writeShadow(offset: usize, val: u32) void {
    var found = false;
    inline for (0..MAX_PLIC_REGS) |i| {
        if (state.regs[i].used and state.regs[i].offset == offset) {
            state.regs[i].val = val;
            found = true;
        }
    }
    if (found) return;
    var inserted = false;
    inline for (0..MAX_PLIC_REGS) |i| {
        if (!inserted and !state.regs[i].used) {
            state.regs[i] = .{ .used = true, .offset = offset, .val = val };
            inserted = true;
        }
    }
    ziguard.assert(
        inserted,
        "INV-PLC-005: proof PLIC register shadow capacity exceeded",
    );
}

pub fn readReg(base: usize, offset: usize) u32 {
    ziguard.assert(
        base != 0 and (offset & 3) == 0,
        "INV-PLC-005: PLIC register read requires non-zero base & 4B align",
    );
    if (isClaimCompleteOff(offset)) |ctx| {
        if (ctx == state.pending_claim_ctx and state.pending_claim_irq != 0) {
            const irq = state.pending_claim_irq;
            state.pending_claim_irq = 0;
            return irq;
        }
        return 0;
    }
    return readShadow(offset);
}

pub fn writeReg(base: usize, offset: usize, val: u32) void {
    ziguard.assert(
        base != 0 and (offset & 3) == 0,
        "INV-PLC-005: PLIC register write requires non-zero base & 4B align",
    );
    state.write_count +|= 1;
    if (isClaimCompleteOff(offset)) |ctx| {
        state.last_completed_ctx = ctx;
        state.last_completed_irq = val;
        state.complete_count +|= 1;
        return;
    }
    writeShadow(offset, val);
}
