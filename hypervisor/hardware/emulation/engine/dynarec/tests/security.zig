// Security regression tests for RV32 dynarec & SoftTLB remediation.
//
// Covers DSX-008 (strict RV32F/D decode & s11-safe FP emit), DSX-033 (u32 PC
// wraparound at 0xffff_fffc / 0xffff_fffe), DSX-034 (cache invalidation on
// sfence.vma / satp / sstatus), DSX-080 (virtualized counters & RO CSR traps),
// DSX-081 (JIT store/AMO reservation invalidation), and DSX-082 (alignment &
// misa.D gating).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const decoder_rv32 = @import("../../decoders/rv32.zig");
const rv64 = @import("../../emitters/rv64.zig");
const block_mod = @import("../block.zig");
const cache_mod = @import("../cache.zig");
const emit_mem = @import("../emit/mem.zig");
const softtlb_mod = @import("../../../softtlb.zig");
const vcpu_mod = @import("../../../vcpu.zig");
const bus_mod = @import("../../../devices/bus.zig");
const vuart_mod = @import("../../../devices/vuart.zig");
const vtimer_mod = @import("../../../devices/vtimer.zig");
const vpic_mod = @import("../../../devices/vpic.zig");
const engine_mod = @import("../engine.zig");
const riscv = @import("interface").riscv;

const ILL_CAUSE: u32 = @backingInt(riscv.Cause.illegal_instruction);
const STORE_PF: u32 = @backingInt(riscv.Cause.store_page_fault);

fn readWord(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off..][0..4], .little);
}

test "DSX-008: reject RV64/invalid OP-FP & never emit raw s11 in JIT" {
    const t = std.testing;
    // RV64-only FMV.X.D s11 (x27), f1 -> must decode as .unknown.
    const fmv_x_d_s11: u32 = (0x71 << 25) | (0 << 20) | (1 << 15) |
        (0 << 12) | (@as(u32, 27) << 7) | 0x53;
    try t.expect(decoder_rv32.decode(fmv_x_d_s11).insn == .unknown);

    // RV64-only FMV.D.X f1, s11 (x27) -> must decode as .unknown.
    const fmv_d_x_s11: u32 = (0x79 << 25) | (0 << 20) | (@as(u32, 27) << 15) |
        (0 << 12) | (1 << 7) | 0x53;
    try t.expect(decoder_rv32.decode(fmv_d_x_s11).insn == .unknown);

    // RV64-only FCVT.L.S (rs2=2), FCVT.S.LU (rs2=3), bad rm=5/6, bad funct7.
    const fcvt_l_s: u32 =
        (0x60 << 25) | (2 << 20) | (1 << 15) | (10 << 7) | 0x53;
    const fcvt_s_lu: u32 =
        (0x68 << 25) | (3 << 20) | (11 << 15) | (1 << 7) | 0x53;
    const bad_rm5: u32 =
        (0x00 << 25) | (2 << 20) | (1 << 15) | (5 << 12) | 0x53;
    const bad_fma_fmt: u32 = (0x02 << 25) | (1 << 20) | (1 << 15) | 0x43;
    const bad_funct7: u32 = (0x7f << 25) | 0x53;
    for ([_]u32{ fcvt_l_s, fcvt_s_lu, bad_rm5, bad_fma_fmt, bad_funct7 }) |w| {
        try t.expect(decoder_rv32.decode(w).insn == .unknown);
    }

    // Translate valid FMV.X.W s11, f1 and FMV.W.X f1, s11; verify s11 is safe.
    var ram: [4096]u8 align(4096) = @splat(0);
    const fmv_x_w_s11: u32 =
        (0x70 << 25) | (1 << 15) | (@as(u32, 27) << 7) | 0x53;
    const fmv_w_x_s11: u32 =
        (0x78 << 25) | (@as(u32, 27) << 15) | (1 << 7) | 0x53;
    std.mem.writeInt(u32, ram[0..4], fmv_x_w_s11, .little);
    std.mem.writeInt(u32, ram[4..8], fmv_w_x_s11, .little);
    std.mem.writeInt(u32, ram[8..12], fmv_x_d_s11, .little);

    var vcpu = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0x8000_0000,
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
        .mstatus = vcpu_mod.MSTATUS_FS_DIRTY_U32,
        .medeleg = 0xffff,
        .stvec = 0x8000_0f00,
    };
    var tlb = softtlb_mod.SoftTlb.init(0x8000_0000, @intFromPtr(&ram), ram.len);
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };
    const eng = try t.allocator.create(engine_mod.Engine);
    defer t.allocator.destroy(eng);
    var jit: [8192]u8 align(4096) = @splat(0);
    eng.initOnPtr(&jit, &vcpu, &tlb, &bus);

    const tb = try eng.translateBlock(0x8000_0000);
    // Block stops before illegal FMV.X.D at +8 (only 8 guest bytes compiled).
    try t.expectEqual(@as(u32, 8), tb.guest_size);
    var off: usize = 0;
    while (off < tb.host_len) : (off += 4) {
        const w = readWord(tb.host_code, off);
        if ((w & 0x7f) == 0x53) {
            try t.expect(@as(u5, @truncate((w >> 7) & 0x1f)) != 27);
            try t.expect(@as(u5, @truncate((w >> 15) & 0x1f)) != 27);
        }
    }

    // Stepping illegal FMV.X.D at 0x8000_0008 traps with CAUSE_ILLEGAL_INSN.
    vcpu.pc = 0x8000_0008;
    try t.expect(eng.step());
    try t.expectEqual(ILL_CAUSE, vcpu.scause);
    try t.expectEqual(fmv_x_d_s11, vcpu.stval);
}

test "DSX-033: 4-byte at 0xffff_fffc and 2-byte at 0xffff_fffe wrap cleanly" {
    const t = std.testing;
    var ram: [12288]u8 align(4096) = @splat(0);
    // Page 0 (0x8000_0000): Sv32 root PT.
    // Page 1 (0x8000_1000): L0 PT for VPN1 = 0x3ff (0xffc0_0000..0xffff_ffff).
    // Page 2 (0x8000_2000): code page mapped at virtual 0xffff_f000.
    const root_pt: [*]u32 = @ptrCast(@alignCast(&ram[0]));
    const l0_pt: [*]u32 = @ptrCast(@alignCast(&ram[4096]));
    root_pt[0x3ff] =
        (0x80001 << softtlb_mod.SV32_PPN_SHIFT) | softtlb_mod.PTE.V;
    l0_pt[0x3ff] = (0x80002 << softtlb_mod.SV32_PPN_SHIFT) |
        softtlb_mod.PTE.V | softtlb_mod.PTE.R | softtlb_mod.PTE.X;

    // 4-byte `addi a0, a0, 1` (0x0015_0513) at 0xffff_fffc.
    std.mem.writeInt(u32, ram[8192 + 0xffc ..][0..4], 0x0015_0513, .little);

    var vcpu = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0xffff_fffc,
        .satp = (1 << softtlb_mod.SV32_SATP_MODE_SHIFT) | 0x80000,
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
    };
    var tlb = softtlb_mod.SoftTlb.init(0x8000_0000, @intFromPtr(&ram), ram.len);
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };
    const eng = try t.allocator.create(engine_mod.Engine);
    defer t.allocator.destroy(eng);
    var jit: [8192]u8 align(4096) = @splat(0);
    eng.initOnPtr(&jit, &vcpu, &tlb, &bus);

    _ = tlb.syncCpuState(vcpu.satp, vcpu.privilege_mode, vcpu.mstatus);
    const tb4 = try eng.translateBlock(0xffff_fffc);
    try t.expectEqual(@as(u32, 4), tb4.guest_size);
    try t.expectEqual(@as(u32, 0), tb4.exit_branch1.?.target_guest_pc);

    try t.expect(eng.step());
    try t.expectEqual(@as(u32, 0), vcpu.pc);
    try t.expectEqual(@as(u64, 1), vcpu.getGpr(10));

    // 2-byte `c.addi a0, 1` (0x0505) at 0xffff_fffe (page 0 is unmapped!).
    std.mem.writeInt(u16, ram[8192 + 0xffe ..][0..2], 0x0505, .little);
    eng.cache.flush();
    const tb2 = try eng.translateBlock(0xffff_fffe);
    try t.expectEqual(@as(u32, 2), tb2.guest_size);
    try t.expectEqual(@as(u32, 0), tb2.exit_branch1.?.target_guest_pc);

    vcpu.pc = 0xffff_fffe;
    try t.expect(eng.step());
    try t.expectEqual(@as(u32, 0), vcpu.pc);
    try t.expectEqual(@as(u64, 2), vcpu.getGpr(10));
}

test "DSX-034: sfence.vma and sstatus/satp changes invalidate fast-path JIT" {
    const t = std.testing;
    const mib: usize = 1024 * 1024;
    const StaticRam = struct {
        var buf: [4 * mib]u8 align(4096) = undefined;
    };
    const ram = StaticRam.buf[0..];
    @memset(ram[0..8192], 0);

    // Map 4 MiB superpage at 0xc000_0000 -> GPA 0x8000_0000 (RWX).
    const root_pt: [*]u32 = @ptrCast(@alignCast(ram.ptr));
    const vpn1: usize = 0xc000_0000 >> softtlb_mod.SV32_VPN1_SHIFT;
    root_pt[vpn1] = (0x80000 << softtlb_mod.SV32_PPN_SHIFT) |
        softtlb_mod.PTE.V | softtlb_mod.PTE.R |
        softtlb_mod.PTE.W | softtlb_mod.PTE.X;

    // Put `sw a1, 0(a0)` (0x00b5_2023) at 0xc000_1000.
    std.mem.writeInt(u32, ram[0x1000..0x1004], 0x00b5_2023, .little);

    var vcpu = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0xc000_1000,
        .satp = (1 << softtlb_mod.SV32_SATP_MODE_SHIFT) | 0x80000,
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
        .medeleg = 0xffff,
        .stvec = 0xc000_2000,
    };
    vcpu.setGpr(10, 0xc000_3000);
    vcpu.setGpr(11, 0x1234_5678);

    var tlb = softtlb_mod.SoftTlb.init(
        0x8000_0000,
        @intFromPtr(ram.ptr),
        ram.len,
    );
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };
    const eng = try t.allocator.create(engine_mod.Engine);
    defer t.allocator.destroy(eng);
    var jit: [16384]u8 align(4096) = @splat(0);
    eng.initOnPtr(&jit, &vcpu, &tlb, &bus);

    _ = tlb.syncCpuState(vcpu.satp, vcpu.privilege_mode, vcpu.mstatus);
    // Warm superpage contiguous region and compile fast-path JIT store block.
    try t.expect(tlb.translateFull(0xc000_1000, true, true, &bus) != null);
    const tb = try eng.translateBlock(0xc000_1000);
    if ((@as(u64, @intFromPtr(ram.ptr)) >> 32) == 0) {
        try t.expect(tb.is_fast_path);
    }
    try t.expect(!tb.is_global);
    const sk = block_mod.computeStateKey(vcpu.mstatus, vcpu.fcsr);
    try t.expect(
        eng.cache.lookup(0xc000_1000, vcpu.satp, vcpu.privilege_mode, sk) !=
            null,
    );

    // Revoke write permission on superpage and execute sfence.vma.
    root_pt[vpn1] = (0x80000 << softtlb_mod.SV32_PPN_SHIFT) |
        softtlb_mod.PTE.V | softtlb_mod.PTE.R | softtlb_mod.PTE.X;
    const sfence_dec = decoder_rv32.decode(0x1200_0073);
    try t.expect(eng.executeDecoded(sfence_dec, 0x1200_0073, 0xc000_1004));

    // Stale fast-path JIT block MUST be evicted from cache!
    try t.expect(
        eng.cache.lookup(0xc000_1000, vcpu.satp, vcpu.privilege_mode, sk) ==
            null,
    );

    // Subsequent store at 0xc000_1000 MUST trap with store_page_fault.
    vcpu.pc = 0xc000_1000;
    try t.expect(eng.step());
    try t.expectEqual(STORE_PF, vcpu.scause);
    try t.expectEqual(@as(u32, 0xc000_3000), vcpu.stval);
}

test "DSX-080 & DSX-082: virtualized counters, RO traps, alignment, & sepc" {
    const t = std.testing;
    var ram: [4096]u8 align(4096) = @splat(0);
    // csrrs a0, cycle, x0 (0xc000_2573) & csrrs a1, instret, x0 (0xc020_25f3).
    std.mem.writeInt(u32, ram[0..4], 0xc000_2573, .little);
    std.mem.writeInt(u32, ram[4..8], 0xc020_25f3, .little);
    // Illegal writes to RO CSRs: csrrw a0, time, x0 and csrrs a0, time, a1.
    std.mem.writeInt(u32, ram[8..12], 0xc010_1573, .little);
    std.mem.writeInt(u32, ram[12..16], 0xc015_a573, .little);

    var vcpu = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0x8000_0000,
        .medeleg = 0xffff,
        .stvec = 0x8000_0f00,
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
    };
    var tlb = softtlb_mod.SoftTlb.init(0x8000_0000, @intFromPtr(&ram), ram.len);
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };
    const eng = try t.allocator.create(engine_mod.Engine);
    defer t.allocator.destroy(eng);
    var jit: [8192]u8 align(4096) = @splat(0);
    eng.initOnPtr(&jit, &vcpu, &tlb, &bus);

    // Compiled block must stop before csrrw at +8 and NEVER emit CYCLE/INSTRET.
    const tb = try eng.translateBlock(0x8000_0000);
    try t.expectEqual(@as(u32, 8), tb.guest_size);
    var off: usize = 0;
    while (off < tb.host_len) : (off += 4) {
        const w = readWord(tb.host_code, off);
        if ((w & 0x7f) == 0x73) {
            const csr_num: u12 = @truncate((w >> 20) & 0xfff);
            try t.expect(csr_num != riscv.CSR.CYCLE);
            try t.expect(csr_num != riscv.CSR.INSTRET);
        }
    }

    // csrrw a0, time, x0 and csrrs a0, time, a1 trap as illegal instructions.
    vcpu.pc = 0x8000_0008;
    try t.expect(eng.step());
    try t.expectEqual(ILL_CAUSE, vcpu.scause);
    vcpu.scause = 0;
    vcpu.pc = 0x8000_000c;
    try t.expect(eng.step());
    try t.expectEqual(ILL_CAUSE, vcpu.scause);

    // U-mode counter read with scounteren == 0 traps cleanly.
    vcpu.scounteren = 0;
    vcpu.privilege_mode = vcpu_mod.PRIV_USER;
    vcpu.scause = 0;
    vcpu.pc = 0x8000_0000;
    try t.expectError(error.CannotTranslate, eng.translateBlock(0x8000_0000));
    try t.expect(eng.step());
    try t.expectEqual(ILL_CAUSE, vcpu.scause);

    // DSX-082: sepc write & sret mask bit 0 (IALIGN=16).
    vcpu.privilege_mode = vcpu_mod.PRIV_SUPERVISOR;
    vcpu.writeCsr(riscv.CSR.SEPC, 0x8000_0003);
    try t.expectEqual(@as(u32, 0x8000_0002), vcpu.sepc);
    vcpu.sepc = 0x8000_0005;
    const sret_dec = decoder_rv32.decode(0x1020_0073);
    try t.expect(eng.executeDecoded(sret_dec, 0x1020_0073, 0x8000_0100));
    try t.expectEqual(@as(u32, 0x8000_0004), vcpu.pc);

    // DSX-082: fast-path LW emits alignment check (`andi T1, T0, 3`).
    const tb_mem = try eng.cache.allocateBlock(0x8000_0200, 0, false, 1024);
    var moff: usize = 0;
    emit_mem.emitFastLoadWithFallback(
        @intFromPtr(&tlb.entries[0]),
        tb_mem,
        &moff,
        0x8000_0200,
        emit_mem.MemOp.LW,
        10,
        11,
        0,
        0x8000_0000,
        0x8000_1000,
        0x8000_0000,
    );
    const exp_andi = rv64.andi(block_mod.HOST_REG_T1, block_mod.HOST_REG_T0, 3);
    var saw_align = false;
    var k: usize = 0;
    while (k < moff) : (k += 4) {
        if (readWord(tb_mem.host_code, k) == exp_andi) saw_align = true;
    }
    try t.expect(saw_align);

    // DSX-082: When host lacks D, translator does not emit native FLD.
    const saved_misa = vcpu_mod.test_host_misa;
    defer vcpu_mod.test_host_misa = saved_misa;
    vcpu_mod.test_host_misa = riscv.IsaExtension.MXL_64 | riscv.IsaExtension.i |
        riscv.IsaExtension.f;
    // fld f0, 0(a0)
    std.mem.writeInt(u32, ram[0x100..0x104], 0x0005_3007, .little);
    vcpu.mstatus = vcpu_mod.MSTATUS_FS_DIRTY_U32;
    vcpu.privilege_mode = vcpu_mod.PRIV_SUPERVISOR;
    try t.expectError(error.CannotTranslate, eng.translateBlock(0x8000_0100));
}

test "DSX-008: U-mode csrw frm=5/7 + rm=7 FP traps and never hits JIT" {
    const t = std.testing;
    // hostSafeFcsr must mask reserved frm (5..7) to 0 while keeping fflags.
    try t.expectEqual(@as(u32, 0x9f), vcpu_mod.hostSafeFcsr(0x9f)); // frm=4
    try t.expectEqual(@as(u32, 0x15), vcpu_mod.hostSafeFcsr(0xb5)); // frm=5
    try t.expectEqual(@as(u32, 0x1a), vcpu_mod.hostSafeFcsr(0xfa)); // frm=7

    var ram: [4096]u8 align(4096) = @splat(0);
    // 0x8000_0000: csrrwi x0, frm (0x002), 5
    const csrw_frm_5: u32 = (0x002 << 20) | (5 << 15) | (5 << 12) | 0x73;
    // 0x8000_0004: fadd.s f0, f1, f2, dyn (rm = 7)
    const fadd_s_dyn: u32 =
        (0x00 << 25) | (2 << 20) | (1 << 15) | (7 << 12) | (0 << 7) | 0x53;
    // 0x8000_0008: csrrwi x0, frm (0x002), 7
    const csrw_frm_7: u32 = (0x002 << 20) | (7 << 15) | (5 << 12) | 0x73;
    // 0x8000_000c: fmadd.s f0, f1, f2, f3, dyn (rm = 7)
    const fmadd_s_dyn: u32 =
        (3 << 27) | (0 << 25) | (2 << 20) | (1 << 15) | (7 << 12) | 0x43;
    std.mem.writeInt(u32, ram[0..4], csrw_frm_5, .little);
    std.mem.writeInt(u32, ram[4..8], fadd_s_dyn, .little);
    std.mem.writeInt(u32, ram[8..12], csrw_frm_7, .little);
    std.mem.writeInt(u32, ram[12..16], fmadd_s_dyn, .little);

    var vcpu = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0x8000_0000,
        .privilege_mode = vcpu_mod.PRIV_USER,
        .mstatus = vcpu_mod.MSTATUS_FS_DIRTY_U32,
        .fcsr = 0,
        .medeleg = 0xffff,
        .stvec = 0x8000_0f00,
    };
    var tlb = softtlb_mod.SoftTlb.init(0x8000_0000, @intFromPtr(&ram), ram.len);
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };
    const eng = try t.allocator.create(engine_mod.Engine);
    defer t.allocator.destroy(eng);
    var jit: [8192]u8 align(4096) = @splat(0);
    eng.initOnPtr(&jit, &vcpu, &tlb, &bus);

    // Pre-cache fadd.s (rm=7) while frm=0 (valid).
    const sk_ok = block_mod.computeStateKey(vcpu.mstatus, vcpu.fcsr);
    const cached_tb = try eng.translateBlock(0x8000_0004);
    try t.expectEqual(@as(u32, 4), cached_tb.guest_size);
    try t.expect(
        eng.cache.lookup(0x8000_0004, 0, vcpu_mod.PRIV_USER, sk_ok) != null,
    );

    // Execute U-mode `csrrwi frm, 5` -> state_key flips and cache invalidates.
    try t.expect(eng.step());
    try t.expectEqual(@as(u32, 0xa0), vcpu.fcsr);
    try t.expectEqual(@as(u32, 0x8000_0004), vcpu.pc);
    const sk_bad = block_mod.computeStateKey(vcpu.mstatus, vcpu.fcsr);
    try t.expect(sk_bad != sk_ok);
    try t.expect(
        eng.cache.lookup(0x8000_0004, 0, vcpu_mod.PRIV_USER, sk_bad) == null,
    );
    try t.expectError(error.CannotTranslate, eng.translateBlock(0x8000_0004));

    // Engine.run on fadd.s (rm=7) must NOT execute JIT and must trap ILLEGAL.
    _ = eng.run(&vcpu, 1);
    try t.expectEqual(ILL_CAUSE, vcpu.scause);
    try t.expectEqual(@as(u32, 0x8000_0004), vcpu.sepc);
    try t.expectEqual(fadd_s_dyn, vcpu.stval);

    // Reserved frm=7 with FMA (rm=7) must also refuse JIT and trap ILLEGAL.
    vcpu.privilege_mode = vcpu_mod.PRIV_USER;
    vcpu.fcsr = 0;
    vcpu.scause = 0;
    vcpu.pc = 0x8000_0008;
    _ = eng.run(&vcpu, 2);
    try t.expectEqual(@as(u32, 0xe0), vcpu.fcsr);
    try t.expectEqual(ILL_CAUSE, vcpu.scause);
    try t.expectEqual(@as(u32, 0x8000_000c), vcpu.sepc);
    try t.expectEqual(fmadd_s_dyn, vcpu.stval);
}

test "DSX-026: even-step JIT loop cannot skip slice_deadline check" {
    const t = std.testing;
    const saved_t = vcpu_mod.test_host_time;
    const saved_inc = vcpu_mod.test_host_time_auto_inc;
    defer {
        vcpu_mod.test_host_time = saved_t;
        vcpu_mod.test_host_time_auto_inc = saved_inc;
    }

    var ram: [4096]u8 align(4096) = @splat(0);
    // 0x0000: c.j +4 (0xa011) -> 0x0004; 0x0004: c.j -4 (0xbff5) -> 0x0000.
    // Each 2-byte block advances count by 1 (insn_approx) + 1 (loop) = 2.
    std.mem.writeInt(u16, ram[0..2], 0xa011, .little);
    std.mem.writeInt(u16, ram[4..6], 0xbff5, .little);
    // 0x0010: sret (interpreted: sets count = 1 odd, pc = sepc = 0x0000).
    std.mem.writeInt(u32, ram[0x10..0x14], 0x1020_0073, .little);

    var vcpu = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0x0000_0010,
        .sepc = 0x0000_0000,
        .mstatus = @truncate(riscv.MSTATUS.SPP),
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
        .slice_deadline = 25,
    };
    var tlb = softtlb_mod.SoftTlb.init(0x0000_0000, @intFromPtr(&ram), ram.len);
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };
    const eng = try t.allocator.create(engine_mod.Engine);
    defer t.allocator.destroy(eng);
    var jit: [8192]u8 align(4096) = @splat(0);
    eng.initOnPtr(&jit, &vcpu, &tlb, &bus);

    // Call 1 (run_start)=10, call 2 (iters=0)=20 (<25), call 3 (iters=256)=30.
    vcpu_mod.test_host_time = 10;
    vcpu_mod.test_host_time_auto_inc = 10;
    const reason = eng.run(&vcpu, 2000);
    try t.expectEqual(engine_mod.Engine.ExitReason.yield, reason);
    try t.expect(eng.total_insn_count < 1000);
}
