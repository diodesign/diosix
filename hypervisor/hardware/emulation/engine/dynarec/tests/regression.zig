// Regression tests for RV32 dynarec x0 loads, runtime mstatus.FS dirty
// tracking across cached JIT blocks, and per-hart SEIP synchronization.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const decoder_rv32 = @import("../../decoders/rv32.zig");
const rv64 = @import("../../emitters/rv64.zig");
const block_mod = @import("../block.zig");
const softtlb_mod = @import("../../../softtlb.zig");
const vcpu_mod = @import("../../../vcpu.zig");
const bus_mod = @import("../../../devices/bus.zig");
const vuart_mod = @import("../../../devices/vuart.zig");
const vtimer_mod = @import("../../../devices/vtimer.zig");
const vpic_mod = @import("../../../devices/vpic.zig");
const vsock_mod = @import("../../../devices/vsock.zig");
const engine_mod = @import("../engine.zig");
const riscv = @import("interface").riscv;

const LOAD_AF: u32 = @backingInt(riscv.Cause.load_access);
const ILL_CAUSE: u32 = @backingInt(riscv.Cause.illegal_instruction);
const MSTATUS_FS_CLEAN_U32: u32 = 2 << 13;

fn readWord(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off..][0..4], .little);
}

test "GAP-020: integer load targeting x0 faults and triggers MMIO side effect" {
    const t = std.testing;
    var ram: [4096]u8 align(4096) = @splat(0);
    // `lw x0, 0(a0)`: imm=0, rs1=10(a0), funct3=2, rd=0, opcode=0x03.
    const lw_x0_a0: u32 = (10 << 15) | (2 << 12) | (0 << 7) | 0x03;
    std.mem.writeInt(u32, ram[0..4], lw_x0_a0, .little);

    var vcpu = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0x8000_0000,
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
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

    // 1. JIT translation must NOT skip `lw x0, 0(a0)`; it must emit load -> T1.
    const tb = try eng.translateBlock(0x8000_0000);
    try t.expectEqual(@as(u32, 4), tb.guest_size);
    const exp_lw_t1 = rv64.lw(block_mod.HOST_REG_T1, block_mod.HOST_REG_T0, 0);
    var saw_lw_t1 = false;
    var off: usize = 0;
    while (off < tb.host_len) : (off += 4) {
        if (readWord(tb.host_code, off) == exp_lw_t1) saw_lw_t1 = true;
    }
    try t.expect(saw_lw_t1);

    // 2. Unmapped bare-mode address (0x0) must raise load_access with x0 == 0.
    vcpu.setGpr(10, 0x0000_0000);
    try t.expect(eng.step());
    try t.expectEqual(LOAD_AF, vcpu.scause);
    try t.expectEqual(@as(u32, 0x0000_0000), vcpu.stval);
    try t.expectEqual(@as(u64, 0), vcpu.getGpr(0));

    // 3. MMIO read-to-clear side effect (PLIC claim) must occur into x0.
    const irq_id: u32 = 10;
    pic.write(irq_id * vpic_mod.BYTES_PER_WORD, 5);
    pic.write(
        vpic_mod.PLIC_ENABLE_BASE + (1 * vpic_mod.PLIC_ENABLE_CTX_STRIDE),
        @as(u32, 1) << irq_id,
    );
    pic.setPending(irq_id);
    try t.expect(pic.hasDeliverableIrqForHart(0));

    vcpu.pc = 0x8000_0000;
    vcpu.scause = 0;
    vcpu.setGpr(
        10,
        bus_mod.MMIO_PLIC_BASE + vpic_mod.PLIC_CONTEXT_BASE +
            (1 * vpic_mod.PLIC_CONTEXT_STRIDE) +
            vpic_mod.PLIC_REG_CLAIM_COMPLETE,
    );
    try t.expect(eng.step());
    try t.expectEqual(@as(u32, 0), vcpu.scause);
    try t.expectEqual(irq_id, pic.getClaimedIrq(1));
    try t.expect(!pic.hasDeliverableIrqForHart(0));
    try t.expectEqual(@as(u64, 0), vcpu.getGpr(0));
}

test "GAP-021: cached FP JIT block marks mstatus.FS DIRTY on every execution" {
    const t = std.testing;
    var ram: [4096]u8 align(4096) = @splat(0);
    // 0x8000_0000: fadd.s f2, f0, f1 (writes FP register f2).
    const fadd_s: u32 =
        (0x00 << 25) | (1 << 20) | (0 << 15) | (0 << 12) | (2 << 7) | 0x53;
    // 0x8000_0100: fsw f2, 0(a0) (store only, does NOT modify FP state).
    const fsw_s: u32 = (2 << 20) | (10 << 15) | (2 << 12) | 0x27;
    std.mem.writeInt(u32, ram[0..4], fadd_s, .little);
    std.mem.writeInt(u32, ram[0x100..0x104], fsw_s, .little);

    var vcpu = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0x8000_0000,
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
        .mstatus = MSTATUS_FS_CLEAN_U32,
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

    // 1. Translation must NOT mutate mstatus.FS at compile time.
    const tb = try eng.translateBlock(0x8000_0000);
    try t.expect(tb.writes_fp);
    try t.expectEqual(
        MSTATUS_FS_CLEAN_U32,
        vcpu.mstatus & vcpu_mod.MSTATUS_FS_MASK_U32,
    );

    // Verify emitted RV64 code includes runtime sw to VCPU_OFF_MSTATUS.
    const exp_sw = rv64.sw(
        block_mod.HOST_REG_S11,
        block_mod.HOST_REG_T0,
        block_mod.VCPU_OFF_MSTATUS,
    );
    var saw_mstatus_sw = false;
    var off: usize = 0;
    while (off < tb.host_len) : (off += 4) {
        if (readWord(tb.host_code, off) == exp_sw) saw_mstatus_sw = true;
    }
    try t.expect(saw_mstatus_sw);

    // 2. First execution of cached block transitions FS CLEAN -> DIRTY.
    _ = eng.run(&vcpu, 1);
    try t.expectEqual(
        vcpu_mod.MSTATUS_FS_DIRTY_U32,
        vcpu.mstatus & vcpu_mod.MSTATUS_FS_MASK_U32,
    );

    // 3. Reset FS back to CLEAN (simulating lazy FPU context switch) and
    //    re-run the SAME cached block -> must transition FS -> DIRTY again!
    vcpu.mstatus = (vcpu.mstatus & ~vcpu_mod.MSTATUS_FS_MASK_U32) |
        MSTATUS_FS_CLEAN_U32;
    vcpu.pc = 0x8000_0000;
    const sk = block_mod.computeStateKey(vcpu.mstatus, vcpu.fcsr);
    try t.expectEqual(
        tb,
        eng.cache.lookup(0x8000_0000, vcpu.satp, vcpu.privilege_mode, sk).?,
    );
    _ = eng.run(&vcpu, 1);
    try t.expectEqual(
        vcpu_mod.MSTATUS_FS_DIRTY_U32,
        vcpu.mstatus & vcpu_mod.MSTATUS_FS_MASK_U32,
    );

    // 4. FP store (`fsw`) must NOT set writes_fp or dirty mstatus.FS.
    vcpu.mstatus = MSTATUS_FS_CLEAN_U32;
    const tb_store = try eng.translateBlock(0x8000_0100);
    try t.expect(!tb_store.writes_fp);
    try t.expectEqual(
        MSTATUS_FS_CLEAN_U32,
        vcpu.mstatus & vcpu_mod.MSTATUS_FS_MASK_U32,
    );
}

test "GAP-025: Engine.run sets and clears MIP_SEIP strictly per hart" {
    const t = std.testing;
    var ram: [4096]u8 align(4096) = @splat(0);
    // `pause` (0x0100_000f) exits Engine.run cleanly after IRQ sync.
    std.mem.writeInt(u32, ram[0..4], 0x0100_000f, .little);

    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var vsock = vsock_mod.VirtioVsock{};
    var bus = bus_mod.Bus{
        .uart = &uart,
        .timer = &timer,
        .pic = &pic,
        .vsock = &vsock,
    };

    // Route IRQ_VIRTIO_VSOCK exclusively to hart 0 (context 1).
    pic.write(bus_mod.IRQ_VIRTIO_VSOCK * vpic_mod.BYTES_PER_WORD, 5);
    pic.write(
        vpic_mod.PLIC_ENABLE_BASE + (1 * vpic_mod.PLIC_ENABLE_CTX_STRIDE),
        @as(u32, 1) << bus_mod.IRQ_VIRTIO_VSOCK,
    );
    @atomicStore(u32, &vsock.interrupt_status, 1, .seq_cst);

    var vcpu0 = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0x8000_0000,
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
    };
    var vcpu1 = vcpu_mod.VCpu{
        .id = 1,
        .pc = 0x8000_0000,
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
    };
    var tlb0 = softtlb_mod.SoftTlb.init(0x8000_0000, @intFromPtr(&ram), 4096);
    var tlb1 = softtlb_mod.SoftTlb.init(0x8000_0000, @intFromPtr(&ram), 4096);
    const eng0 = try t.allocator.create(engine_mod.Engine);
    defer t.allocator.destroy(eng0);
    const eng1 = try t.allocator.create(engine_mod.Engine);
    defer t.allocator.destroy(eng1);
    var jit0: [4096]u8 align(4096) = @splat(0);
    var jit1: [4096]u8 align(4096) = @splat(0);
    eng0.initOnPtr(&jit0, &vcpu0, &tlb0, &bus);
    eng1.initOnPtr(&jit1, &vcpu1, &tlb1, &bus);

    // Hart 0 receives SEIP; hart 1 does NOT.
    _ = eng0.run(&vcpu0, 1);
    _ = eng1.run(&vcpu1, 1);
    try t.expect((vcpu0.getMip() & riscv.MIP.SEIP) != 0);
    try t.expect((vcpu1.getMip() & riscv.MIP.SEIP) == 0);

    // Clear pending device IRQ -> Engine.run must clear SEIP on hart 0.
    @atomicStore(u32, &vsock.interrupt_status, 0, .seq_cst);
    vcpu0.pc = 0x8000_0000;
    _ = eng0.run(&vcpu0, 1);
    try t.expect((vcpu0.getMip() & riscv.MIP.SEIP) == 0);
}

test "GAP-115: RV32V encodings trap as illegal while flw/fld/fsw/fsd work" {
    const t = std.testing;
    var ram: [4096]u8 align(4096) = @splat(0);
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

    const opc_op_v: u32 = 0x57;
    const opc_load_fp: u32 = 0x07;
    const opc_store_fp: u32 = 0x27;

    // 1. ALL OPC_OP_V encodings (funct3 0..7, incl. vsetvli) trap illegal.
    for (0..8) |f3| {
        const raw: u32 = (@as(u32, @intCast(f3)) << 12) |
            (10 << 15) | (10 << 7) | opc_op_v;
        try t.expect(decoder_rv32.decode(raw).insn == .unknown);
        std.mem.writeInt(u32, ram[0..4], raw, .little);
        eng.cache.flush();
        vcpu.pc = 0x8000_0000;
        vcpu.scause = 0;
        vcpu.stval = 0;
        try t.expectError(
            error.CannotTranslate,
            eng.translateBlock(0x8000_0000),
        );
        try t.expect(eng.step());
        try t.expectEqual(ILL_CAUSE, vcpu.scause);
        try t.expectEqual(raw, vcpu.stval);
    }

    // 2. ALL non-flw/fld LOAD_FP & STORE_FP funct3 values trap illegal.
    for ([_]u32{ 0, 1, 4, 5, 6, 7 }) |f3| {
        for ([_]u32{ opc_load_fp, opc_store_fp }) |opc| {
            const raw: u32 = (f3 << 12) | (10 << 15) | (1 << 7) | opc;
            try t.expect(decoder_rv32.decode(raw).insn == .unknown);
            std.mem.writeInt(u32, ram[0..4], raw, .little);
            eng.cache.flush();
            vcpu.pc = 0x8000_0000;
            vcpu.scause = 0;
            vcpu.stval = 0;
            try t.expectError(
                error.CannotTranslate,
                eng.translateBlock(0x8000_0000),
            );
            try t.expect(eng.step());
            try t.expectEqual(ILL_CAUSE, vcpu.scause);
            try t.expectEqual(raw, vcpu.stval);
        }
    }

    // 3. Valid flw/fsw/fld/fsd still decode and execute cleanly.
    const fsw_insn: u32 = (1 << 20) | (10 << 15) | (2 << 12) | opc_store_fp;
    const flw_insn: u32 = (10 << 15) | (2 << 12) | (2 << 7) | opc_load_fp;
    const fsd_insn: u32 = (3 << 20) | (10 << 15) | (3 << 12) | opc_store_fp;
    const fld_insn: u32 = (10 << 15) | (3 << 12) | (4 << 7) | opc_load_fp;
    std.mem.writeInt(u32, ram[0..4], fsw_insn, .little);
    std.mem.writeInt(u32, ram[4..8], flw_insn, .little);
    std.mem.writeInt(u32, ram[8..12], fsd_insn, .little);
    std.mem.writeInt(u32, ram[12..16], fld_insn, .little);

    vcpu.setGpr(10, 0x8000_0100);
    vcpu.fpregs[1] = 0xffff_ffff_3f80_0000; // 1.0f NaN-boxed.
    vcpu.fpregs[2] = 0;
    vcpu.fpregs[3] = 0x4009_21fb_5444_2d18; // pi (f64).
    vcpu.fpregs[4] = 0;
    vcpu.scause = 0;
    vcpu.pc = 0x8000_0000;
    for (0..4) |_| {
        try t.expect(eng.step());
        try t.expectEqual(@as(u32, 0), vcpu.scause);
    }
    try t.expectEqual(@as(u64, 0xffff_ffff_3f80_0000), vcpu.fpregs[2]);
    try t.expectEqual(@as(u64, 0x4009_21fb_5444_2d18), vcpu.fpregs[4]);
}
