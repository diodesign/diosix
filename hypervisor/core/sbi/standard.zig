// Standard RISC-V SBI v2.0 extension handlers (IPI, RFENCE, HSM, DBCN).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../hal.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const scheduler = @import("../scheduler.zig");
const pcore = @import("../pcore.zig");
const sbi_core = @import("../sbi.zig");
pub const hsm = @import("standard/hsm.zig");
pub const handleHSM = hsm.handleHSM;
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

fn readLegacyHartMask(vc: *vcore.VirtualCore, mask_ptr: usize) !usize {
    if (mask_ptr == 0) return std.math.maxInt(usize);
    if (vc.exec_path == .emulated) {
        if (vc.exec_path.emulated.engine) |eng| {
            const res = eng.tlb.readU32(@truncate(mask_ptr), eng.bus);
            if (res.trap != null) return error.InvalidAddress;
            return res.val;
        }
        return 0;
    }
    if (!@import("builtin").is_test and riscv.hasHExtension()) {
        const pcpu = pcore.this();
        const old_mstatus = riscv.readMstatus();
        pcpu.probing_active = true;
        pcpu.probe_failed = false;
        defer {
            pcpu.probing_active = false;
            riscv.writeMstatus(old_mstatus);
        }
        var val: usize = 0;
        for (0..@sizeOf(usize)) |i| {
            const b = riscv.hlv_bu(mask_ptr +% i);
            if (pcpu.probe_failed) return error.InvalidAddress;
            val |= @as(usize, b) << @intCast(i * 8);
        }
        return val;
    }
    return vc.getGuest().space.readGuestStruct(usize, mask_ptr) catch
        error.InvalidAddress;
}

pub fn handleLegacySendIpi(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
) void {
    const mask_ptr = context[@backingInt(arch.Register.a0)];
    const hart_mask = readLegacyHartMask(vc, mask_ptr) catch {
        sbi_core.setResult(vc, context, interface.ERR_INVALID_ADDRESS, 0);
        return;
    };
    const g = vc.getGuest();
    for (0..@bitSizeOf(usize)) |vid| {
        if ((hart_mask & (@as(usize, 1) << @intCast(vid))) != 0) {
            if (g.findVcore(vid)) |target_vc| {
                if (target_vc.exec_path == .emulated) {
                    if (target_vc.exec_path.emulated.vcpu) |v| {
                        v.setMipBit(sbi_core.MIP_SSIP_BIT);
                    }
                }
                _ = @atomicRmw(
                    bool,
                    &target_vc.pending_ipi,
                    .Xchg,
                    true,
                    .acq_rel,
                );
                if (target_vc.tryWake()) {
                    target_vc.setBlockedCpu(null);
                    scheduler.queue(target_vc);
                }
                if (target_vc.getRunningCpu()) |target_cpu| {
                    pcore.sendIpiToCpu(target_cpu);
                } else {
                    pcore.wakeIdleCores();
                }
            }
        }
    }
    sbi_core.setResult(vc, context, sbi_core.SBI_SUCCESS, 0);
}

fn sendIpiToTargetVcore(target_vc: *vcore.VirtualCore, broadcast: bool) void {
    if (target_vc.getState() == .stopped) return;
    if (target_vc.exec_path == .emulated) {
        if (target_vc.exec_path.emulated.vcpu) |v| {
            v.setMipBit(sbi_core.MIP_SSIP_BIT);
        }
    }
    _ = @atomicRmw(bool, &target_vc.pending_ipi, .Xchg, true, .acq_rel);
    var ipi_sent = false;
    if (target_vc.tryWake()) {
        scheduler.queue(target_vc);
        ipi_sent = true;
    }
    if (target_vc.getRunningCpu()) |target_cpu| {
        if (target_cpu != pcore.this().cpu_core_id) {
            pcore.sendIpiToCpu(target_cpu);
            ipi_sent = true;
        } else if (!broadcast) {
            if (riscv.hasHExtension()) {
                riscv.writeHvip(riscv.readHvip() | riscv.HVIP.VSSIP);
            }
            ipi_sent = true;
        }
    }
    if (!ipi_sent) pcore.wakeIdleCores();
}

pub fn handleIPI(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    function: usize,
    hart_mask: usize,
    hart_mask_base: usize,
) void {
    if (function != interface.IPI.SEND_IPI) {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        return;
    }
    const g = vc.getGuest();
    const base: usize = if (vc.exec_path == .emulated)
        (hart_mask_base & sbi_core.RV32_WORD_MASK)
    else
        hart_mask_base;
    if (base == sbi_core.RV32_WORD_MASK or
        hart_mask_base == std.math.maxInt(usize))
    {
        const vs = g.vcores_lock.lock();
        defer g.vcores_lock.unlock(vs);
        var it = g.vcores.start;
        while (it) |node| : (it = node.next) {
            if (node.contents.id == vc.id) continue;
            sendIpiToTargetVcore(node.contents, true);
        }
    } else {
        const mask: usize = if (vc.exec_path == .emulated)
            (hart_mask & sbi_core.RV32_WORD_MASK)
        else
            hart_mask;
        for (0..@bitSizeOf(usize)) |bit_pos| {
            if ((mask & (@as(usize, 1) << @intCast(bit_pos))) != 0) {
                const hid = std.math.add(usize, base, bit_pos) catch continue;
                if (g.findVcore(hid)) |target_vc| {
                    sendIpiToTargetVcore(target_vc, false);
                }
            }
        }
    }
    sbi_core.setResult(vc, context, sbi_core.SBI_SUCCESS, 0);
}

fn flushEmulatedVcoreTlb(
    self_vc: *vcore.VirtualCore,
    target_vc: *vcore.VirtualCore,
) void {
    if (target_vc == self_vc) {
        if (target_vc.exec_path.emulated.engine) |eng| {
            eng.tlb.flush();
            eng.cache.flush();
        }
    } else if (target_vc.exec_path == .emulated) {
        if (target_vc.exec_path.emulated.vcpu) |v| v.setNeedsTlbFlush();
        if (target_vc.getRunningCpu()) |target_cpu| {
            if (target_cpu != pcore.this().cpu_core_id) {
                pcore.sendIpiToCpu(target_cpu);
            }
        }
    }
}

fn queueNativeRfence(
    self_vc: *vcore.VirtualCore,
    target_vc: *vcore.VirtualCore,
    need_vf: bool,
    need_fi: bool,
) void {
    if (target_vc == self_vc) {
        if (need_vf) self_vc.pending_vfence.store(true, .release);
        if (need_fi) self_vc.pending_fence_i.store(true, .release);
        self_vc.servicePendingGuestFences();
        return;
    }
    if (target_vc.getState() == .stopped) return;
    if (need_vf) target_vc.pending_vfence.store(true, .release);
    if (need_fi) target_vc.pending_fence_i.store(true, .release);
    if (target_vc.getRunningCpu()) |target_cpu| {
        if (target_cpu != pcore.this().cpu_core_id) {
            pcore.sendIpiToCpu(target_cpu);
        }
    }
}

/// Routes legacy v0.1 remote fence calls through `handleRFENCE` scoped strictly
/// to the calling guest's own active vCPUs (DSX-074).
pub fn handleLegacyRFENCE(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    extension: usize,
) void {
    const mask_ptr = context[@backingInt(arch.Register.a0)];
    const hart_mask = readLegacyHartMask(vc, mask_ptr) catch {
        sbi_core.setResult(vc, context, interface.ERR_INVALID_ADDRESS, 0);
        return;
    };
    const E = interface.EXT;
    const R = interface.RFENCE;
    const fid: usize = switch (extension) {
        E.LEGACY_REMOTE_FENCE_I => R.REMOTE_FENCE_I,
        E.LEGACY_REMOTE_SFENCE_VMA_ASID => R.REMOTE_SFENCE_VMA_ASID,
        else => R.REMOTE_SFENCE_VMA,
    };
    const base: usize = if (mask_ptr == 0) std.math.maxInt(usize) else 0;
    handleRFENCE(vc, context, fid, hart_mask, base);
}

pub fn handleRFENCE(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    function: usize,
    hart_mask: usize,
    hart_mask_base: usize,
) void {
    const R = interface.RFENCE;
    switch (function) {
        R.REMOTE_FENCE_I,
        R.REMOTE_SFENCE_VMA,
        R.REMOTE_SFENCE_VMA_ASID,
        => {},
        else => {
            sbi_core.setResult(vc, context, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
            return;
        },
    }
    const g = vc.getGuest();
    const is_bcast = hart_mask_base == std.math.maxInt(usize) or
        (vc.exec_path == .emulated and
            (hart_mask_base & sbi_core.RV32_WORD_MASK) ==
                sbi_core.RV32_WORD_MASK);

    if (vc.exec_path == .emulated) {
        if (is_bcast) {
            const vs = g.vcores_lock.lock();
            defer g.vcores_lock.unlock(vs);
            var it = g.vcores.start;
            while (it) |node| : (it = node.next) {
                flushEmulatedVcoreTlb(vc, node.contents);
            }
        } else {
            const mask: usize = hart_mask & sbi_core.RV32_WORD_MASK;
            const base_val: usize = hart_mask_base & sbi_core.RV32_WORD_MASK;
            for (0..@bitSizeOf(usize)) |bit_pos| {
                if ((mask & (@as(usize, 1) << @intCast(bit_pos))) != 0) {
                    const hid = std.math.add(usize, base_val, bit_pos) catch
                        continue;
                    if (g.findVcore(hid)) |tvc| flushEmulatedVcoreTlb(vc, tvc);
                }
            }
        }
    } else {
        const need_fi = (function == interface.RFENCE.REMOTE_FENCE_I);
        const need_vf = (function != interface.RFENCE.REMOTE_FENCE_I);
        if (is_bcast) {
            const vs = g.vcores_lock.lock();
            defer g.vcores_lock.unlock(vs);
            var it = g.vcores.start;
            while (it) |node| : (it = node.next) {
                queueNativeRfence(vc, node.contents, need_vf, need_fi);
            }
        } else {
            for (0..@bitSizeOf(usize)) |bit_pos| {
                const bit = @as(usize, 1) << @intCast(bit_pos);
                if ((hart_mask & bit) != 0) {
                    const hid = std.math.add(
                        usize,
                        hart_mask_base,
                        bit_pos,
                    ) catch continue;
                    if (g.findVcore(hid)) |tvc| {
                        queueNativeRfence(vc, tvc, need_vf, need_fi);
                    }
                }
            }
        }
    }
    sbi_core.setResult(vc, context, sbi_core.SBI_SUCCESS, 0);
}

pub fn handleDebugConsole(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    function: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    const g = vc.getGuest();
    const gpa: usize = if (vc.exec_path == .emulated or
        (a2 != 0 and a2 != std.math.maxInt(usize)))
        @truncate((a1 & sbi_core.RV32_WORD_MASK) |
            ((@as(u64, a2) & sbi_core.RV32_WORD_MASK) <<
                sbi_core.RV32_HIGH_SHIFT))
    else
        a1;

    switch (function) {
        interface.DBCN.CONSOLE_WRITE => {
            const num_bytes: usize = @min(a0, sbi_core.DBCN_MAX_WRITE_BYTES);
            _ = std.math.add(usize, gpa, num_bytes) catch {
                sbi_core.setResult(
                    vc,
                    context,
                    sbi_core.SBI_ERR_INVALID_ADDRESS,
                    0,
                );
                return;
            };
            var written: usize = 0;
            var buf: [sbi_core.DBCN_CHUNK_BUFFER_SIZE]u8 = undefined;
            while (written < num_bytes) {
                const chunk: usize = @min(num_bytes - written, buf.len);
                g.space.copyFromGuest(buf[0..chunk], gpa + written) catch {
                    sbi_core.setResult(
                        vc,
                        context,
                        sbi_core.SBI_ERR_INVALID_ADDRESS,
                        written,
                    );
                    return;
                };
                _ = g.console_tx.pushSlice(buf[0..chunk]);
                written += chunk;
            }
            sbi_core.setResult(vc, context, sbi_core.SBI_SUCCESS, written);
        },
        interface.DBCN.CONSOLE_READ => {
            const num_bytes: usize = @min(a0, sbi_core.DBCN_MAX_WRITE_BYTES);
            _ = std.math.add(usize, gpa, num_bytes) catch {
                sbi_core.setResult(
                    vc,
                    context,
                    sbi_core.SBI_ERR_INVALID_ADDRESS,
                    0,
                );
                return;
            };
            var read: usize = 0;
            while (read < num_bytes) : (read += 1) {
                const b = g.console_rx.popByte() orelse break;
                const char_byte: [1]u8 = .{b};
                g.space.copyToGuest(gpa + read, &char_byte) catch {
                    sbi_core.setResult(
                        vc,
                        context,
                        sbi_core.SBI_ERR_INVALID_ADDRESS,
                        read,
                    );
                    return;
                };
            }
            sbi_core.setResult(vc, context, sbi_core.SBI_SUCCESS, read);
        },
        interface.DBCN.CONSOLE_WRITE_BYTE => {
            const b: u8 = @truncate(a0);
            g.console_tx.pushByte(b);
            sbi_core.setResult(vc, context, sbi_core.SBI_SUCCESS, 0);
        },
        else => sbi_core.setResult(
            vc,
            context,
            sbi_core.SBI_ERR_NOT_SUPPORTED,
            0,
        ),
    }
}

test "DSX-074: legacy & native RFENCE scoped to caller harts + VS-stage" {
    _ = hsm;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const guest = @import("../guest.zig");
    const physmem = @import("../physmem.zig");
    const dispatch = @import("../pcore/dispatch.zig");

    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();

    const root = try guest.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const rvc = try root.addVcore(0, 0x8000_0000, 0, .normal, null);
    rvc.setState(.running);
    rvc.setRunningCpu(3);

    // 1. Single-vCPU leaf calling LEGACY_REMOTE_SFENCE_VMA must send ZERO IPIs
    // to any physical hart and must NOT flush G-stage (hfence.gvma).
    const leaf = try root.createChild(false, .riscv64, 1);
    defer leaf.deinit();
    const lvc0 = leaf.findVcore(0).?;
    lvc0.setState(.running);
    lvc0.setRunningCpu(0);

    dispatch.resetTestIpiCounters();
    const g_all = &hal.mock.state.hfence_gvma_all_count;
    g_all.store(0, .release);
    vcore.test_hfence_vvma_count = 0;
    vcore.test_fence_i_count = 0;

    var ctx: riscv.ThreadContext = @splat(0);
    ctx[sbi_core.A7_REG] = interface.EXT.LEGACY_REMOTE_SFENCE_VMA;
    ctx[sbi_core.A0_REG] = 0; // null mask = all harts of caller guest
    sbi_core.handle(lvc0, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 0), dispatch.test_ipi_sent_count);
    try t.expectEqual(@as(u64, 0), dispatch.test_ipi_target_mask);
    try t.expectEqual(@as(usize, 0), g_all.load(.acquire));
    try t.expectEqual(@as(usize, 1), vcore.test_hfence_vvma_count);
    try t.expect(!rvc.pending_vfence.load(.acquire));

    // 2. Multi-vCPU guest: RFENCE targets ONLY sibling vCPU 1 on CPU 2 (never
    // Root VM on CPU 3) and sets remote pending_vfence / pending_fence_i flags.
    const lvc1 = try leaf.addVcore(1, 0x8000_0000, 0, .normal, null);
    lvc1.setState(.running);
    lvc1.setRunningCpu(2);

    dispatch.resetTestIpiCounters();
    ctx[sbi_core.A7_REG] = interface.EXT.RFENCE;
    ctx[sbi_core.A6_REG] = interface.RFENCE.REMOTE_SFENCE_VMA;
    ctx[sbi_core.A0_REG] = 0b10; // vCPU 1 only
    ctx[sbi_core.A1_REG] = 0;
    sbi_core.handle(lvc0, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 1), dispatch.test_ipi_sent_count);
    try t.expectEqual(@as(u64, 1 << 2), dispatch.test_ipi_target_mask);
    try t.expect(lvc1.pending_vfence.load(.acquire));
    try t.expect(!lvc1.pending_fence_i.load(.acquire));
    try t.expect(!rvc.pending_vfence.load(.acquire));

    // Servicing on remote hart clears flag and performs VS-stage hfence.vvma.
    const vvma_before = vcore.test_hfence_vvma_count;
    lvc1.servicePendingGuestFences();
    try t.expectEqual(vvma_before + 1, vcore.test_hfence_vvma_count);
    try t.expect(!lvc1.pending_vfence.load(.acquire));

    // REMOTE_FENCE_I sets pending_fence_i and triggers fence.i on service.
    dispatch.resetTestIpiCounters();
    ctx[sbi_core.A6_REG] = interface.RFENCE.REMOTE_FENCE_I;
    ctx[sbi_core.A0_REG] = 0b10;
    ctx[sbi_core.A1_REG] = 0;
    sbi_core.handle(lvc0, &ctx);
    try t.expect(lvc1.pending_fence_i.load(.acquire));
    const fi_before = vcore.test_fence_i_count;
    lvc1.servicePendingGuestFences();
    try t.expectEqual(fi_before + 1, vcore.test_fence_i_count);
    try t.expect(!lvc1.pending_fence_i.load(.acquire));

    // GAP-112: IPI and RFENCE reject unknown a6 FIDs with NOT_SUPPORTED.
    const not_sup: usize = @bitCast(sbi_core.SBI_ERR_NOT_SUPPORTED);
    dispatch.resetTestIpiCounters();
    ctx[sbi_core.A7_REG] = interface.EXT.IPI;
    ctx[sbi_core.A6_REG] = 1;
    ctx[sbi_core.A0_REG] = 0b10;
    ctx[sbi_core.A1_REG] = 0;
    sbi_core.handle(lvc0, &ctx);
    try t.expectEqual(not_sup, ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 0), dispatch.test_ipi_sent_count);

    ctx[sbi_core.A7_REG] = interface.EXT.RFENCE;
    for ([_]usize{
        interface.RFENCE.REMOTE_HFENCE_GVMA_VMID,
        interface.RFENCE.REMOTE_HFENCE_VVMA,
        99,
    }) |bad_fid| {
        ctx[sbi_core.A6_REG] = bad_fid;
        sbi_core.handle(lvc0, &ctx);
        try t.expectEqual(not_sup, ctx[sbi_core.A0_REG]);
        try t.expectEqual(@as(usize, 0), dispatch.test_ipi_sent_count);
    }
}
