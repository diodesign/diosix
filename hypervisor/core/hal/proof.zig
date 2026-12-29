// Adversarial symbolic verification HAL backend (.proof, CBMC / ziguard).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv_isa = @import("interface").riscv;
const hal = @import("../hal.zig");

comptime {
    if (hal.backend != .proof) {
        @compileError("hal/proof.zig may only be analyzed in .proof builds");
    }
}

const ziguard = @import("ziguard");
const PmpIndex = hal.PmpIndex;

pub const ProofState = struct {
    havoc_unwritten_csrs: bool = true,
    csr_written_mask: u32 = 0,
    misa: usize = 0,
    hgatp_vmid_max: u16 = 0,
    mstatus: usize = 0,
    mepc: usize = 0,
    mie_csr: usize = 0,
    mip_csr: usize = 0,
    menvcfg: usize = 0,
    medeleg: usize = 0,
    mideleg: usize = 0,
    mstateen0: usize = 0,
    hstatus: usize = 0,
    henvcfg: usize = 0,
    hgatp: usize = 0,
    hedeleg: usize = 0,
    hideleg: usize = 0,
    hvip: usize = 0,
    vsstatus: u64 = 0,
    sstatus: u64 = 0,
    senvcfg: u64 = 0,
    // Strict IRQ tracking (INV-HAL-001).
    mie: bool = false,
    mie_at_reset: bool = false,
    irq_depth: u8 = 0,
    irq_disable_count: u32 = 0,
    irq_restore_count: u32 = 0,
    // Monotonic temporal ordering sequence.
    event_seq: u32 = 0,
    last_irq_disable_seq: u32 = 0,
    last_irq_restore_seq: u32 = 0,
    last_hfence_all_seq: u32 = 0,
    last_hfence_vmid_seq: u32 = 0,
    last_sfence_vma_seq: u32 = 0,
    last_pmp_clear_seq: u32 = 0,
    last_shootdown_seq: u32 = 0,
    // Fence & PMP shadows.
    hfence_gvma_all_count: u32 = 0,
    hfence_gvma_vmid_count: u32 = 0,
    hfence_gvma_gpa_count: u32 = 0,
    sfence_vma_count: u32 = 0,
    fence_i_count: u32 = 0,
    last_hfence_vmid: u16 = 0,
    last_hfence_gpa: usize = 0,
    pmp_addr: [16]usize = @splat(0),
    pmp_cfg: [16]u8 = @splat(0),
    pmp_clear_count: u32 = 0,
    pmp_write_addr_count: u32 = 0,
    pmp_write_cfg_count: u32 = 0,
    pmp_written_addr_mask: u16 = 0,
    pmp_written_cfg_mask: u16 = 0,
    remote_shootdown_count: u32 = 0,
    on_remote_shootdown: ?*const fn () void = null,
    // Extended CSR & fence shadows.
    mscratch: usize = 0,
    mcounteren: usize = 0,
    hcounteren: usize = 0,
    hstateen0: usize = 0,
    mscratch_write_count: u32 = 0,
    mcounteren_write_count: u32 = 0,
    hcounteren_write_count: u32 = 0,
    hstateen0_write_count: u32 = 0,
    fence_count: u32 = 0,
    last_fence_seq: u32 = 0,
};

pub const CsrBit = struct {
    pub const mstatus: u32 = 1 << 0;
    pub const mepc: u32 = 1 << 1;
    pub const mie: u32 = 1 << 2;
    pub const mip: u32 = 1 << 3;
    pub const menvcfg: u32 = 1 << 4;
    pub const medeleg: u32 = 1 << 5;
    pub const mideleg: u32 = 1 << 6;
    pub const mstateen0: u32 = 1 << 7;
    pub const hstatus: u32 = 1 << 8;
    pub const henvcfg: u32 = 1 << 9;
    pub const hgatp: u32 = 1 << 10;
    pub const hedeleg: u32 = 1 << 11;
    pub const hideleg: u32 = 1 << 12;
    pub const hvip: u32 = 1 << 13;
    pub const vsstatus: u32 = 1 << 14;
    pub const sstatus: u32 = 1 << 15;
    pub const senvcfg: u32 = 1 << 16;
    pub const mscratch: u32 = 1 << 17;
    pub const mcounteren: u32 = 1 << 18;
    pub const hcounteren: u32 = 1 << 19;
    pub const hstateen0: u32 = 1 << 20;
};

pub var state: ProofState = .{};

fn nextSeq() u32 {
    state.event_seq +|= 1;
    return state.event_seq;
}

fn readShadowUsize(bit: u32, shadow: usize) usize {
    if (state.havoc_unwritten_csrs and (state.csr_written_mask & bit) == 0) {
        return ziguard.any(usize);
    }
    return shadow;
}

fn readShadowU64(bit: u32, shadow: u64) u64 {
    if (state.havoc_unwritten_csrs and (state.csr_written_mask & bit) == 0) {
        return ziguard.any(u64);
    }
    return shadow;
}

fn readUnmodeledUsize() usize {
    return if (state.havoc_unwritten_csrs) ziguard.any(usize) else 0;
}

/// Initializes capability CSRs and initial MIE bit symbolically and resets all
/// shadow registers, counters, and timestamps. Call first in every HAL harness.
pub fn initHavoc() void {
    const init_mie = ziguard.any(bool);
    state = .{};
    state.misa = ziguard.any(usize);
    state.hgatp_vmid_max = ziguard.any(u16);
    state.mie = init_mie;
    state.mie_at_reset = init_mie;
}

/// Call at the end of every HAL-using proof harness to prove balanced locks.
pub fn assertQuiescent() void {
    ziguard.assert(
        state.irq_depth == 0 and state.mie == state.mie_at_reset,
        "INV-HAL-001: unbalanced IRQ disable/restore at harness exit",
    );
}

// ---- IRQs & Spin ----

pub inline fn disableInterrupts() usize {
    ziguard.assert(
        state.irq_depth < std.math.maxInt(u8),
        "INV-HAL-001: IRQ nesting depth overflow",
    );
    const prev_mie = state.mie;
    const raw = readShadowUsize(CsrBit.mstatus, state.mstatus);
    const prev_mstatus = if (prev_mie)
        (raw | riscv_isa.MSTATUS.MIE)
    else
        (raw & ~@as(usize, riscv_isa.MSTATUS.MIE));
    state.mie = false;
    if ((state.csr_written_mask & CsrBit.mstatus) != 0) {
        state.mstatus &= ~@as(usize, riscv_isa.MSTATUS.MIE);
    }
    state.irq_depth += 1;
    state.irq_disable_count +|= 1;
    state.last_irq_disable_seq = nextSeq();
    return prev_mstatus;
}

pub inline fn restoreInterrupts(prev: usize) void {
    ziguard.assert(
        state.irq_depth > 0,
        "INV-HAL-001: unmatched restoreInterrupts with irq_depth == 0",
    );
    state.irq_depth -= 1;
    if ((prev & riscv_isa.MSTATUS.MIE) != 0) {
        state.mie = true;
        if ((state.csr_written_mask & CsrBit.mstatus) != 0) {
            state.mstatus |= riscv_isa.MSTATUS.MIE;
        }
    }
    state.irq_restore_count +|= 1;
    state.last_irq_restore_seq = nextSeq();
}

pub inline fn spinLoopHint() void {}

// ---- Capabilities & VMID ----

pub inline fn readMisa() usize {
    return state.misa;
}

pub inline fn getHgatpVmidMax() u16 {
    return state.hgatp_vmid_max;
}

pub inline fn setHgatpVmidMax(val: u16) void {
    state.hgatp_vmid_max = val;
}

// ---- M-mode CSRs ----

pub inline fn readMstatus() usize {
    const raw = readShadowUsize(CsrBit.mstatus, state.mstatus);
    return if (state.mie)
        (raw | riscv_isa.MSTATUS.MIE)
    else
        (raw & ~@as(usize, riscv_isa.MSTATUS.MIE));
}
pub inline fn writeMstatus(val: usize) void {
    state.mstatus = val;
    state.csr_written_mask |= CsrBit.mstatus;
    state.mie = (val & riscv_isa.MSTATUS.MIE) != 0;
}
pub inline fn readMepc() usize {
    return readShadowUsize(CsrBit.mepc, state.mepc);
}
pub inline fn writeMepc(val: usize) void {
    state.mepc = val;
    state.csr_written_mask |= CsrBit.mepc;
}
pub inline fn readMcause() usize {
    return readUnmodeledUsize();
}
pub inline fn readMtval() usize {
    return readUnmodeledUsize();
}
pub inline fn readMie() usize {
    return readShadowUsize(CsrBit.mie, state.mie_csr);
}
pub inline fn writeMie(val: usize) void {
    state.mie_csr = val;
    state.csr_written_mask |= CsrBit.mie;
}
pub inline fn readMip() usize {
    return readShadowUsize(CsrBit.mip, state.mip_csr);
}
pub inline fn writeMip(val: usize) void {
    state.mip_csr = val;
    state.csr_written_mask |= CsrBit.mip;
}
pub inline fn readMhartid() usize {
    return readUnmodeledUsize();
}
pub inline fn writeMscratch(val: usize) void {
    state.mscratch = val;
    state.csr_written_mask |= CsrBit.mscratch;
    state.mscratch_write_count +|= 1;
}
pub inline fn readMenvcfg() usize {
    return readShadowUsize(CsrBit.menvcfg, state.menvcfg);
}
pub inline fn writeMenvcfg(val: usize) void {
    state.menvcfg = val;
    state.csr_written_mask |= CsrBit.menvcfg;
}
pub inline fn writeMcounteren(val: usize) void {
    state.mcounteren = val;
    state.csr_written_mask |= CsrBit.mcounteren;
    state.mcounteren_write_count +|= 1;
}
pub inline fn readMedeleg() usize {
    return readShadowUsize(CsrBit.medeleg, state.medeleg);
}
pub inline fn writeMedeleg(val: usize) void {
    state.medeleg = val;
    state.csr_written_mask |= CsrBit.medeleg;
}
pub inline fn readMideleg() usize {
    return readShadowUsize(CsrBit.mideleg, state.mideleg);
}
pub inline fn writeMideleg(val: usize) void {
    state.mideleg = val;
    state.csr_written_mask |= CsrBit.mideleg;
}
pub inline fn readMtval2() usize {
    return readUnmodeledUsize();
}
pub inline fn readMtinst() usize {
    return readUnmodeledUsize();
}
pub inline fn readMstateen0() usize {
    return readShadowUsize(CsrBit.mstateen0, state.mstateen0);
}
pub inline fn writeMstateen0(val: usize) void {
    state.mstateen0 = val;
    state.csr_written_mask |= CsrBit.mstateen0;
}
pub inline fn readMvendorid() usize {
    return readUnmodeledUsize();
}
pub inline fn readMarchid() usize {
    return readUnmodeledUsize();
}
pub inline fn readMimpid() usize {
    return readUnmodeledUsize();
}

// ---- H-extension CSRs ----

pub inline fn readHstatus() usize {
    return readShadowUsize(CsrBit.hstatus, state.hstatus);
}
pub inline fn writeHstatus(val: usize) void {
    state.hstatus = val;
    state.csr_written_mask |= CsrBit.hstatus;
}
pub inline fn writeHcounteren(val: usize) void {
    state.hcounteren = val;
    state.csr_written_mask |= CsrBit.hcounteren;
    state.hcounteren_write_count +|= 1;
}
pub inline fn readHenvcfg() usize {
    return readShadowUsize(CsrBit.henvcfg, state.henvcfg);
}
pub inline fn writeHenvcfg(val: usize) void {
    state.henvcfg = val;
    state.csr_written_mask |= CsrBit.henvcfg;
}
pub inline fn readHgatp() usize {
    return readShadowUsize(CsrBit.hgatp, state.hgatp);
}
pub inline fn writeHgatp(val: usize) void {
    state.hgatp = val;
    state.csr_written_mask |= CsrBit.hgatp;
}
pub inline fn readHedeleg() usize {
    return readShadowUsize(CsrBit.hedeleg, state.hedeleg);
}
pub inline fn writeHedeleg(val: usize) void {
    state.hedeleg = val;
    state.csr_written_mask |= CsrBit.hedeleg;
}
pub inline fn readHideleg() usize {
    return readShadowUsize(CsrBit.hideleg, state.hideleg);
}
pub inline fn writeHideleg(val: usize) void {
    state.hideleg = val;
    state.csr_written_mask |= CsrBit.hideleg;
}
pub inline fn readHvip() usize {
    return readShadowUsize(CsrBit.hvip, state.hvip);
}
pub inline fn writeHvip(val: usize) void {
    state.hvip = val;
    state.csr_written_mask |= CsrBit.hvip;
}
pub inline fn readHtval() usize {
    return readUnmodeledUsize();
}
pub inline fn readHtinst() usize {
    return readUnmodeledUsize();
}
pub inline fn writeHstateen0(val: usize) void {
    state.hstateen0 = val;
    state.csr_written_mask |= CsrBit.hstateen0;
    state.hstateen0_write_count +|= 1;
}

// ---- VS-mode & S-mode CSRs ----

pub inline fn readVsstatus() u64 {
    return readShadowU64(CsrBit.vsstatus, state.vsstatus);
}
pub inline fn writeVsstatus(val: u64) void {
    state.vsstatus = val;
    state.csr_written_mask |= CsrBit.vsstatus;
}
pub inline fn readSstatus() u64 {
    return readShadowU64(CsrBit.sstatus, state.sstatus);
}
pub inline fn writeSstatus(val: u64) void {
    state.sstatus = val;
    state.csr_written_mask |= CsrBit.sstatus;
}
pub inline fn readSenvcfg() u64 {
    return readShadowU64(CsrBit.senvcfg, state.senvcfg);
}
pub inline fn writeSenvcfg(val: u64) void {
    state.senvcfg = val;
    state.csr_written_mask |= CsrBit.senvcfg;
}

// ---- Time & Fences ----

pub inline fn readTime() u64 {
    return ziguard.any(u64);
}

pub inline fn fence() void {
    state.fence_count +|= 1;
    state.last_fence_seq = nextSeq();
}

pub inline fn flushIcache() void {
    state.fence_i_count +|= 1;
}

pub inline fn hfenceGvma() void {
    state.hfence_gvma_all_count +|= 1;
    state.last_hfence_all_seq = nextSeq();
}

pub inline fn hfenceGvmaVmidRaw(vmid: u16) void {
    state.hfence_gvma_vmid_count +|= 1;
    state.last_hfence_vmid = vmid;
    state.last_hfence_vmid_seq = nextSeq();
}

pub inline fn hfenceGvmaGpaVmidRaw(gpa: usize, vmid: u16) void {
    state.hfence_gvma_gpa_count +|= 1;
    state.last_hfence_gpa = gpa;
    state.last_hfence_vmid = vmid;
    state.last_hfence_vmid_seq = nextSeq();
}

pub inline fn sfenceVma() void {
    state.sfence_vma_count +|= 1;
    state.last_sfence_vma_seq = nextSeq();
}

// ---- PMP Registers ----

pub inline fn clearAllPmp() void {
    state.pmp_addr = @splat(0);
    state.pmp_cfg = @splat(0);
    state.pmp_written_addr_mask = 0;
    state.pmp_written_cfg_mask = 0;
    state.pmp_clear_count +|= 1;
    state.last_pmp_clear_seq = nextSeq();
}

pub inline fn writePmpAddr(index: PmpIndex, value: usize) void {
    state.pmp_addr[index] = value;
    state.pmp_written_addr_mask |= @as(u16, 1) << index;
    state.pmp_write_addr_count +|= 1;
}

pub inline fn writePmpCfg(index: PmpIndex, cfg: u8) void {
    state.pmp_cfg[index] = cfg;
    state.pmp_written_cfg_mask |= @as(u16, 1) << index;
    state.pmp_write_cfg_count +|= 1;
}

// ---- Shootdown Witness ----

pub inline fn notifyRemoteStage2Shootdown() void {
    state.remote_shootdown_count +|= 1;
    state.last_shootdown_seq = nextSeq();
    if (state.on_remote_shootdown) |cb| cb();
}
