// Standard RISC-V SBI v2.0 extension handlers (IPI, RFENCE, HSM, DBCN).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const scheduler = @import("../scheduler.zig");
const pcore = @import("../pcore.zig");
const sbi_core = @import("../sbi.zig");
pub const dbcn = @import("standard/dbcn.zig");
pub const hsm = @import("standard/hsm.zig");
pub const handleDebugConsole = dbcn.handleDebugConsole;
pub const handleHSM = hsm.handleHSM;
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

/// Returns true iff `[mask_ptr, mask_ptr + @sizeOf(usize))` does not wrap
/// around the address space (or `mask_ptr == 0` meaning broadcast).
pub fn validateLegacyMaskSpan(mask_ptr: usize) bool {
    if (mask_ptr == 0) return true;
    return (std.math.add(usize, mask_ptr, @sizeOf(usize) - 1) catch null) !=
        null;
}

/// Returns true iff `hart_mask_base` requests broadcast across all guest harts
/// (`maxInt(usize)` on RV64, or `0xffff_ffff` when running RV32 emulated).
pub fn isHartMaskBroadcast(is_emulated: bool, hart_mask_base: usize) bool {
    return hart_mask_base == std.math.maxInt(usize) or
        (is_emulated and
            (hart_mask_base & sbi_core.RV32_WORD_MASK) ==
                sbi_core.RV32_WORD_MASK);
}

/// Maps a legacy SBI v0.1 remote fence extension ID to its v2.0 RFENCE FID.
pub fn legacyRfenceFid(extension: usize) usize {
    const E = interface.EXT;
    const R = interface.RFENCE;
    return switch (extension) {
        E.LEGACY_REMOTE_FENCE_I => R.REMOTE_FENCE_I,
        E.LEGACY_REMOTE_SFENCE_VMA_ASID => R.REMOTE_SFENCE_VMA_ASID,
        else => R.REMOTE_SFENCE_VMA,
    };
}

/// Delivers an IPI to a single non-stopped target vCore of the caller guest.
pub fn sendIpiToTargetWith(
    comptime Ops: type,
    target_vc: Ops.VCorePtr,
    broadcast: bool,
) void {
    if (Ops.isStopped(target_vc)) return;
    if (Ops.isEmulated(target_vc)) Ops.setEmulatedSsip(target_vc);
    Ops.markPendingIpi(target_vc);
    var ipi_sent = false;
    if (Ops.tryWakeAndQueue(target_vc)) ipi_sent = true;
    if (Ops.getRunningCpu(target_vc)) |target_cpu| {
        if (target_cpu != Ops.currentCpuId()) {
            Ops.sendPhysicalIpi(target_cpu);
            ipi_sent = true;
        } else if (!broadcast) {
            Ops.injectLocalVssip();
            ipi_sent = true;
        }
    }
    if (!ipi_sent) Ops.wakeIdleCores();
}

/// Legacy v0.1 `LEGACY_SEND_IPI` handler parameterized over operations.
pub fn handleLegacySendIpiWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    mask_ptr: usize,
) void {
    if (!validateLegacyMaskSpan(mask_ptr)) {
        Ops.setResult(vc, ctx, interface.ERR_INVALID_ADDRESS, 0);
        return;
    }
    const hart_mask = Ops.readLegacyHartMask(vc, mask_ptr) catch {
        Ops.setResult(vc, ctx, interface.ERR_INVALID_ADDRESS, 0);
        return;
    };
    comptime std.debug.assert(Ops.MASK_BITS <= @bitSizeOf(usize));
    for (0..Ops.MASK_BITS) |vid| {
        if ((hart_mask & (@as(usize, 1) << @intCast(vid))) != 0) {
            if (Ops.findGuestVcore(vc, vid)) |target_vc| {
                sendIpiToTargetWith(Ops, target_vc, false);
            }
        }
    }
    Ops.setResult(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

/// Standard SBI v2.0 `IPI.SEND_IPI` handler parameterized over operations.
pub fn handleIpiWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    function: usize,
    hart_mask: usize,
    hart_mask_base: usize,
) void {
    if (function != interface.IPI.SEND_IPI) {
        Ops.setResult(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        return;
    }
    const is_emu = Ops.isEmulated(vc);
    if (isHartMaskBroadcast(is_emu, hart_mask_base)) {
        Ops.broadcastIpiToOtherGuestVcores(vc);
    } else {
        const base: usize = if (is_emu)
            (hart_mask_base & sbi_core.RV32_WORD_MASK)
        else
            hart_mask_base;
        const mask: usize = if (is_emu)
            (hart_mask & sbi_core.RV32_WORD_MASK)
        else
            hart_mask;
        comptime std.debug.assert(Ops.MASK_BITS <= @bitSizeOf(usize));
        for (0..Ops.MASK_BITS) |bit_pos| {
            if ((mask & (@as(usize, 1) << @intCast(bit_pos))) != 0) {
                const hid = std.math.add(usize, base, bit_pos) catch continue;
                if (Ops.findGuestVcore(vc, hid)) |target_vc| {
                    sendIpiToTargetWith(Ops, target_vc, false);
                }
            }
        }
    }
    Ops.setResult(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

/// Applies an RFENCE operation to one target vCore of the caller guest.
pub fn applyRfenceTargetWith(
    comptime Ops: type,
    self_vc: Ops.VCorePtr,
    target_vc: Ops.VCorePtr,
    is_emu: bool,
    need_vf: bool,
    need_fi: bool,
) void {
    if (is_emu) {
        if (target_vc == self_vc) {
            Ops.flushEmulatedSelfTlb(self_vc);
        } else if (Ops.isEmulated(target_vc)) {
            Ops.markEmulatedNeedsTlbFlush(target_vc);
            if (Ops.getRunningCpu(target_vc)) |target_cpu| {
                if (target_cpu != Ops.currentCpuId()) {
                    Ops.sendPhysicalIpi(target_cpu);
                }
            }
        }
        return;
    }
    if (target_vc == self_vc) {
        if (need_vf) Ops.markPendingVfence(self_vc);
        if (need_fi) Ops.markPendingFenceI(self_vc);
        Ops.serviceSelfPendingFences(self_vc);
        return;
    }
    if (Ops.isStopped(target_vc)) return;
    if (need_vf) Ops.markPendingVfence(target_vc);
    if (need_fi) Ops.markPendingFenceI(target_vc);
    if (Ops.getRunningCpu(target_vc)) |target_cpu| {
        if (target_cpu != Ops.currentCpuId()) {
            Ops.sendPhysicalIpi(target_cpu);
        }
    }
}

/// Legacy v0.1 remote fence handler routed through `handleRfenceWith` scoped
/// strictly to the calling guest's own active vCPUs (DSX-074).
pub fn handleLegacyRfenceWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    extension: usize,
    mask_ptr: usize,
) void {
    if (!validateLegacyMaskSpan(mask_ptr)) {
        Ops.setResult(vc, ctx, interface.ERR_INVALID_ADDRESS, 0);
        return;
    }
    const hart_mask = Ops.readLegacyHartMask(vc, mask_ptr) catch {
        Ops.setResult(vc, ctx, interface.ERR_INVALID_ADDRESS, 0);
        return;
    };
    const fid = legacyRfenceFid(extension);
    const base: usize = if (mask_ptr == 0) std.math.maxInt(usize) else 0;
    handleRfenceWith(Ops, vc, ctx, fid, hart_mask, base);
}

/// Standard SBI v2.0 RFENCE handler parameterized over operations.
pub fn handleRfenceWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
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
            Ops.setResult(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
            return;
        },
    }
    const is_emu = Ops.isEmulated(vc);
    const need_fi = (function == R.REMOTE_FENCE_I);
    const need_vf = (function != R.REMOTE_FENCE_I);
    if (isHartMaskBroadcast(is_emu, hart_mask_base)) {
        Ops.broadcastRfenceToAllGuestVcores(vc, is_emu, need_vf, need_fi);
    } else {
        const mask: usize = if (is_emu)
            (hart_mask & sbi_core.RV32_WORD_MASK)
        else
            hart_mask;
        const base: usize = if (is_emu)
            (hart_mask_base & sbi_core.RV32_WORD_MASK)
        else
            hart_mask_base;
        comptime std.debug.assert(Ops.MASK_BITS <= @bitSizeOf(usize));
        for (0..Ops.MASK_BITS) |bit_pos| {
            const bit = @as(usize, 1) << @intCast(bit_pos);
            if ((mask & bit) != 0) {
                const hid = std.math.add(usize, base, bit_pos) catch continue;
                if (Ops.findGuestVcore(vc, hid)) |tvc| {
                    applyRfenceTargetWith(
                        Ops,
                        vc,
                        tvc,
                        is_emu,
                        need_vf,
                        need_fi,
                    );
                }
            }
        }
    }
    Ops.setResult(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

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
            const b = riscv.hlv_bu(mask_ptr + i);
            if (pcpu.probe_failed) return error.InvalidAddress;
            val |= @as(usize, b) << @intCast(i * 8);
        }
        return val;
    }
    return vc.getGuest().space.readGuestStruct(usize, mask_ptr) catch
        error.InvalidAddress;
}

const NativeStandardOps = struct {
    pub const VCorePtr = *vcore.VirtualCore;
    pub const CtxPtr = *riscv.ThreadContext;
    pub const MASK_BITS: usize = @bitSizeOf(usize);
    const V = VCorePtr;

    pub const setResult = sbi_core.setResult;
    pub const readLegacyHartMask = @import("standard.zig").readLegacyHartMask;
    pub fn isEmulated(vc: V) bool {
        return vc.exec_path == .emulated;
    }
    pub fn isStopped(vc: V) bool {
        return vc.getState() == .stopped;
    }
    pub fn setEmulatedSsip(vc: V) void {
        if (vc.exec_path.emulated.vcpu) |v| v.setMipBit(sbi_core.MIP_SSIP_BIT);
    }
    pub fn markPendingIpi(vc: V) void {
        _ = @atomicRmw(bool, &vc.pending_ipi, .Xchg, true, .acq_rel);
    }
    pub fn tryWakeAndQueue(vc: V) bool {
        if (vc.tryWake()) {
            scheduler.queue(vc);
            return true;
        }
        return false;
    }
    pub fn getRunningCpu(vc: V) ?usize {
        return vc.getRunningCpu();
    }
    pub fn currentCpuId() usize {
        return pcore.this().cpu_core_id;
    }
    pub const sendPhysicalIpi = pcore.sendIpiToCpu;
    pub fn injectLocalVssip() void {
        if (riscv.hasHExtension()) {
            riscv.writeHvip(riscv.readHvip() | riscv.HVIP.VSSIP);
        }
    }
    pub const wakeIdleCores = pcore.wakeIdleCores;
    pub fn findGuestVcore(vc: V, vid: usize) ?V {
        return vc.getGuest().findVcore(vid);
    }
    pub fn broadcastIpiToOtherGuestVcores(vc: V) void {
        const g = vc.getGuest();
        const vs = g.vcores_lock.lock();
        defer g.vcores_lock.unlock(vs);
        var it = g.vcores.start;
        while (it) |node| : (it = node.next) {
            if (node.contents.id == vc.id) continue;
            sendIpiToTargetWith(NativeStandardOps, node.contents, true);
        }
    }
    pub fn flushEmulatedSelfTlb(vc: V) void {
        if (vc.exec_path.emulated.engine) |eng| {
            eng.tlb.flush();
            eng.cache.flush();
        }
    }
    pub fn markEmulatedNeedsTlbFlush(vc: V) void {
        if (vc.exec_path.emulated.vcpu) |v| v.setNeedsTlbFlush();
    }
    pub fn markPendingVfence(vc: V) void {
        vc.pending_vfence.store(true, .release);
    }
    pub fn markPendingFenceI(vc: V) void {
        vc.pending_fence_i.store(true, .release);
    }
    pub fn serviceSelfPendingFences(vc: V) void {
        vc.servicePendingGuestFences();
    }
    pub fn broadcastRfenceToAllGuestVcores(
        vc: V,
        is_emu: bool,
        need_vf: bool,
        need_fi: bool,
    ) void {
        const g = vc.getGuest();
        const vs = g.vcores_lock.lock();
        defer g.vcores_lock.unlock(vs);
        var it = g.vcores.start;
        while (it) |node| : (it = node.next) {
            applyRfenceTargetWith(
                NativeStandardOps,
                vc,
                node.contents,
                is_emu,
                need_vf,
                need_fi,
            );
        }
    }
};

pub fn handleLegacySendIpi(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
) void {
    handleLegacySendIpiWith(
        NativeStandardOps,
        vc,
        context,
        context[@backingInt(arch.Register.a0)],
    );
}

pub fn handleIPI(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    function: usize,
    hart_mask: usize,
    hart_mask_base: usize,
) void {
    handleIpiWith(
        NativeStandardOps,
        vc,
        context,
        function,
        hart_mask,
        hart_mask_base,
    );
}

pub fn handleLegacyRFENCE(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    extension: usize,
) void {
    handleLegacyRfenceWith(
        NativeStandardOps,
        vc,
        context,
        extension,
        context[@backingInt(arch.Register.a0)],
    );
}

pub fn handleRFENCE(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    function: usize,
    hart_mask: usize,
    hart_mask_base: usize,
) void {
    handleRfenceWith(
        NativeStandardOps,
        vc,
        context,
        function,
        hart_mask,
        hart_mask_base,
    );
}

test "sbi/standard declarations and submodule tests" {
    _ = dbcn;
    _ = hsm;
    _ = @import("standard/tests.zig");
    std.testing.refAllDecls(@This());
}
