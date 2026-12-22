// RV64 Fast-Path Direct RAM Load & Store JIT Emitter Helpers.
//
// Emits host RV64 load and store sequences for direct-mapped guest RAM
// regions with optional dynamic bounds checks and SoftTLB fallback.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("interface").riscv;
const softtlb_mod = @import("../../../softtlb.zig");
const decoder_rv32 = @import("../../decoders/rv32.zig");
const rv64 = @import("../../emitters/rv64.zig");
const cache_mod = @import("../cache.zig");
const block_mod = @import("../block.zig");
const emit_tlb = @import("tlb.zig");

const TranslationBlock = block_mod.TranslationBlock;
const PTE = softtlb_mod.PTE;
const T0 = block_mod.HOST_REG_T0;
const T1 = block_mod.HOST_REG_T1;
const S11 = block_mod.HOST_REG_S11;
const OFF_T0 = block_mod.VCPU_OFF_T0;
const OFF_T1 = block_mod.VCPU_OFF_T1;
const OFF_S11 = block_mod.VCPU_OFF_S11;

pub const MemOp = emit_tlb.MemOp;
pub const INSN_PLACEHOLDER = emit_tlb.INSN_PLACEHOLDER;
pub const WORD_BITS = emit_tlb.WORD_BITS;

pub const emitSoftTlbLoad = emit_tlb.emitSoftTlbLoad;
pub const emitSoftTlbStore = emit_tlb.emitSoftTlbStore;
pub const emitSoftTlbAtomic = emit_tlb.emitSoftTlbAtomic;

inline fn emit(tb: *TranslationBlock, off: *usize, insn: u32) void {
    rv64.emit(tb.host_code, off, insn);
}

inline fn canUseFastRegion(
    tlb: *const softtlb_mod.SoftTlb,
    region: softtlb_mod.SoftTlb.DirectMappingRegion,
    priv: u8,
    is_write: bool,
    access_bytes: u32,
) bool {
    if ((@as(u64, region.hpa_start) >> WORD_BITS) != 0) return false;
    if (region.vaddr_end <= region.vaddr_start) return false;
    const span: usize = region.vaddr_end - region.vaddr_start;
    if (span < access_bytes) return false;
    // DSX-009: Verify the entire region span stays inside guest RAM bounds.
    if (tlb.guest_hpa_base == 0 or region.hpa_start < tlb.guest_hpa_base) {
        return false;
    }
    const hpa_off = region.hpa_start - tlb.guest_hpa_base;
    const hpa_end_off = std.math.add(usize, hpa_off, span) catch return false;
    if (hpa_end_off > tlb.guest_ram_size) return false;

    const req_flag: u8 = if (is_write) PTE.W else PTE.R;
    if ((region.flags & req_flag) == 0) return false;
    if (priv == riscv.PRIV_USER and (region.flags & PTE.U) == 0) return false;
    return true;
}

pub fn emitLoad(
    eng: anytype,
    tb: *TranslationBlock,
    off: *usize,
    pc: u32,
    op: u3,
    rd: u5,
    rs1: u5,
    offset: i32,
) void {
    const imm = @as(i12, @truncate(offset));
    const tlb_addr = @intFromPtr(&eng.tlb.entries[0]);
    const access_bytes = emit_tlb.memOpBytes(op);
    if (eng.tlb.getDirectMappingRegion(pc)) |region| {
        if (canUseFastRegion(
            eng.tlb,
            region,
            eng.vcpu.privilege_mode,
            false,
            access_bytes,
        )) {
            tb.is_fast_path = true;
            tb.is_global = false;
            emitFastLoadWithFallback(
                tlb_addr,
                tb,
                off,
                pc,
                op,
                rd,
                rs1,
                imm,
                region.vaddr_start,
                region.vaddr_end,
                region.hpa_start,
            );
            return;
        }
    }
    emitSoftTlbLoad(tlb_addr, tb, off, pc, op, rd, rs1, imm);
}

pub fn emitStore(
    eng: anytype,
    tb: *TranslationBlock,
    off: *usize,
    pc: u32,
    op: u3,
    rs1: u5,
    rs2: u5,
    offset: i32,
) void {
    const imm = @as(i12, @truncate(offset));
    const tlb_addr = @intFromPtr(&eng.tlb.entries[0]);
    const access_bytes = emit_tlb.memOpBytes(op);
    if (eng.tlb.getDirectMappingRegion(pc)) |region| {
        if (canUseFastRegion(
            eng.tlb,
            region,
            eng.vcpu.privilege_mode,
            true,
            access_bytes,
        )) {
            tb.is_fast_path = true;
            tb.is_global = false;
            emitFastStoreWithFallback(
                tlb_addr,
                tb,
                off,
                pc,
                op,
                rs1,
                rs2,
                imm,
                region.vaddr_start,
                region.vaddr_end,
                region.hpa_start,
            );
            return;
        }
    }
    emitSoftTlbStore(tlb_addr, tb, off, pc, op, rs1, rs2, imm);
}

pub fn emitAmo(
    tlb_addr: usize,
    tb: *TranslationBlock,
    off: *usize,
    pc: u32,
    funct5: u5,
    d: decoder_rv32.AmoType,
) void {
    emitSoftTlbAtomic(
        tlb_addr,
        tb,
        off,
        pc,
        funct5,
        d.aq,
        d.rl,
        d.rd,
        d.rs1,
        d.rs2,
    );
}

const FastRangePatches = struct {
    align_bne_pos: ?usize = null,
    bgeu_patch_pos: usize,
};

fn emitFastRangeCheckAndHpa(
    tb: *TranslationBlock,
    off: *usize,
    op: u3,
    rs1: u5,
    imm: i12,
    vaddr_start: u32,
    vaddr_end: u32,
    hpa_start: usize,
) FastRangePatches {
    emit_tlb.emitEffectiveGva(tb, off, T0, rs1, imm);

    // DSX-082: Route misaligned accesses to the slow path so strict RV64
    // hardware without misaligned load/store support never traps in M-mode.
    const access_bytes = emit_tlb.memOpBytes(op);
    var align_bne_pos: ?usize = null;
    if (access_bytes > 1) {
        emit(tb, off, rv64.andi(T1, T0, @intCast(access_bytes - 1)));
        align_bne_pos = off.*;
        emit(tb, off, INSN_PLACEHOLDER);
    }

    const vstart = rv64.splitImm32(vaddr_start);
    emit(tb, off, rv64.lui(T1, vstart.upper));
    emit(tb, off, rv64.addiw(T1, T1, vstart.lower));
    emit(tb, off, rv64.subw(T1, T0, T1));

    const span = vaddr_end -% vaddr_start;
    const bound = if (span >= access_bytes) span - access_bytes else 0;
    const size_sp = rv64.splitImm32(bound);
    emit(tb, off, rv64.lui(T0, size_sp.upper));
    emit(tb, off, rv64.addiw(T0, T0, size_sp.lower));

    emit(tb, off, rv64.slli(T1, T1, WORD_BITS));
    emit(tb, off, rv64.srli(T1, T1, WORD_BITS));
    emit(tb, off, rv64.slli(T0, T0, WORD_BITS));
    emit(tb, off, rv64.srli(T0, T0, WORD_BITS));

    const bgeu_patch_pos = off.*;
    emit(tb, off, INSN_PLACEHOLDER);

    const hpa_sp = rv64.splitImm32(@truncate(hpa_start));
    emit(tb, off, rv64.lui(T0, hpa_sp.upper));
    emit(tb, off, rv64.addiw(T0, T0, hpa_sp.lower));
    emit(tb, off, rv64.slli(T0, T0, WORD_BITS));
    emit(tb, off, rv64.srli(T0, T0, WORD_BITS));
    emit(tb, off, rv64.add(T0, T0, T1));
    return .{
        .align_bne_pos = align_bne_pos,
        .bgeu_patch_pos = bgeu_patch_pos,
    };
}

pub fn emitFastLoadWithFallback(
    tlb_addr: usize,
    tb: *TranslationBlock,
    off: *usize,
    current_pc: u32,
    op: u3,
    rd: u5,
    rs1: u5,
    imm: i12,
    vaddr_start: u32,
    vaddr_end: u32,
    hpa_start: usize,
) void {
    const is_fp = (op == MemOp.FLW or op == MemOp.FLD);
    if ((@as(u64, hpa_start) >> WORD_BITS) != 0) {
        emitSoftTlbLoad(tlb_addr, tb, off, current_pc, op, rd, rs1, imm);
        return;
    }

    emit(tb, off, rv64.sd(S11, T0, OFF_T0));
    emit(tb, off, rv64.sd(S11, T1, OFF_T1));

    const patches = emitFastRangeCheckAndHpa(
        tb,
        off,
        op,
        rs1,
        imm,
        vaddr_start,
        vaddr_end,
        hpa_start,
    );

    emit_tlb.emitLoadFromT0(tb, off, op, rd, T1);
    if (!is_fp) {
        if (rd == T0) {
            emit(tb, off, rv64.addi(T0, T1, 0));
            emit(tb, off, rv64.sd(S11, T0, OFF_T0));
        } else if (rd == S11) {
            emit(tb, off, rv64.sd(S11, T1, OFF_S11));
        }
    }

    if (is_fp or rd != T1) emit(tb, off, rv64.ld(T1, S11, OFF_T1));
    if (is_fp or rd != T0) emit(tb, off, rv64.ld(T0, S11, OFF_T0));

    const jal_done_pos = off.*;
    emit(tb, off, INSN_PLACEHOLDER);

    const slow_path_target = off.*;
    if (patches.align_bne_pos) |align_pos| {
        const align_rel = @as(i32, @intCast(slow_path_target - align_pos));
        std.mem.writeInt(
            u32,
            tb.host_code[align_pos..][0..4],
            rv64.bne(T1, 0, @as(i13, @truncate(align_rel))),
            .little,
        );
    }
    const bgeu_rel =
        @as(i32, @intCast(slow_path_target - patches.bgeu_patch_pos));
    std.mem.writeInt(
        u32,
        tb.host_code[patches.bgeu_patch_pos..][0..4],
        rv64.bgeu(T1, T0, @as(i13, @truncate(bgeu_rel))),
        .little,
    );

    emit_tlb.emitSoftTlbLoadBody(
        tlb_addr,
        tb,
        off,
        current_pc,
        op,
        rd,
        rs1,
        imm,
    );

    const done_target = off.*;
    const jal_rel = @as(i32, @intCast(done_target - jal_done_pos));
    std.mem.writeInt(
        u32,
        tb.host_code[jal_done_pos..][0..4],
        rv64.jal(0, @as(i21, @truncate(jal_rel))),
        .little,
    );
}

pub fn emitFastStoreWithFallback(
    tlb_addr: usize,
    tb: *TranslationBlock,
    off: *usize,
    current_pc: u32,
    op: u3,
    rs1: u5,
    rs2: u5,
    imm: i12,
    vaddr_start: u32,
    vaddr_end: u32,
    hpa_start: usize,
) void {
    if ((@as(u64, hpa_start) >> WORD_BITS) != 0) {
        emitSoftTlbStore(tlb_addr, tb, off, current_pc, op, rs1, rs2, imm);
        return;
    }

    emit(tb, off, rv64.sd(S11, T0, OFF_T0));
    emit(tb, off, rv64.sd(S11, T1, OFF_T1));

    const patches = emitFastRangeCheckAndHpa(
        tb,
        off,
        op,
        rs1,
        imm,
        vaddr_start,
        vaddr_end,
        hpa_start,
    );

    emit_tlb.emitStoreToT0(tb, off, op, rs2, true);
    emit_tlb.emitInvalidateReservationGen(tb, off);
    emit(tb, off, rv64.ld(T1, S11, OFF_T1));
    emit(tb, off, rv64.ld(T0, S11, OFF_T0));

    const jal_done_pos = off.*;
    emit(tb, off, INSN_PLACEHOLDER);

    const slow_path_target = off.*;
    if (patches.align_bne_pos) |align_pos| {
        const align_rel = @as(i32, @intCast(slow_path_target - align_pos));
        std.mem.writeInt(
            u32,
            tb.host_code[align_pos..][0..4],
            rv64.bne(T1, 0, @as(i13, @truncate(align_rel))),
            .little,
        );
    }
    const bgeu_rel =
        @as(i32, @intCast(slow_path_target - patches.bgeu_patch_pos));
    std.mem.writeInt(
        u32,
        tb.host_code[patches.bgeu_patch_pos..][0..4],
        rv64.bgeu(T1, T0, @as(i13, @truncate(bgeu_rel))),
        .little,
    );

    emit_tlb.emitSoftTlbStoreBody(
        tlb_addr,
        tb,
        off,
        current_pc,
        op,
        rs1,
        rs2,
        imm,
    );

    const done_target = off.*;
    const jal_rel = @as(i32, @intCast(done_target - jal_done_pos));
    std.mem.writeInt(
        u32,
        tb.host_code[jal_done_pos..][0..4],
        rv64.jal(0, @as(i21, @truncate(jal_rel))),
        .little,
    );
}

test "emitSoftTlbLoadWithFallback emits valid sequence" {
    _ = emit_tlb;
    const cache_inst = try std.testing.allocator.create(cache_mod.Cache);
    defer std.testing.allocator.destroy(cache_inst);
    var raw_pool: [4096]u8 align(4096) = undefined;
    cache_inst.initOnPtr(&raw_pool);
    const tb = try cache_inst.allocateBlock(0x8000_0000, 0, false, 1024);
    var off: usize = 0;

    emitSoftTlbLoad(0, tb, &off, 0x8000_0000, MemOp.LW, 10, 2, 8);
    const after_load = off;
    try std.testing.expect(after_load > 0);
    emitSoftTlbStore(0, tb, &off, 0x8000_0004, MemOp.SW, 2, 10, 8);
    try std.testing.expect(off > after_load);

    // GAP-020: Fast-path load into x0 must still emit translation + T1 load.
    const before_fast_x0 = off;
    emitFastLoadWithFallback(
        0,
        tb,
        &off,
        0x8000_0008,
        MemOp.LW,
        0,
        10,
        0,
        0x8000_0000,
        0x8000_1000,
        0x8000_0000,
    );
    try std.testing.expect(off > before_fast_x0);
    std.testing.refAllDecls(@This());
}
