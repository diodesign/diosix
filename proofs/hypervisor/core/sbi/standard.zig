// Formal verification proofs for standard RISC-V SBI IPI, RFENCE, Legacy IPI/
// RFENCE, and Debug Console (DBCN) handlers (`hypervisor/core/sbi/standard.zig`
// and `hypervisor/core/sbi/standard/dbcn.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const standard = hv.sbi_standard;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

// vCore indices: 0 = caller self, 1 = sibling active/blocked/stopped,
// 2 = sibling stopped, 3 = foreign-guest vCore (MUST NEVER be touched!).
const VcModel = struct {
    stopped: bool = false,
    blocked: bool = false,
    running_cpu: ?usize = null,
    is_emu: bool = false,
    pending_ipi: bool = false,
    emu_ssip: bool = false,
    woke_queued: u8 = 0,
    pending_vf: bool = false,
    pending_fi: bool = false,
    self_fenced: u8 = 0,
    emu_tlb_flushed: u8 = 0,
    emu_needs_flush: u8 = 0,
};

const StdState = struct {
    vcs: [4]VcModel = .{ .{}, .{}, .{}, .{} },
    cur_cpu: usize = 0,
    legacy_mask: usize = 0,
    mask_fault: bool = false,

    phys_ipi_mask: u8 = 0,
    local_vssip: u8 = 0,
    wake_idle: u8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var sst: StdState = .{};

const MockStdOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const MASK_BITS: usize = 8;

    pub fn setResult(_: u8, _: u8, err: isize, val: usize) void {
        sst.replied = true;
        sst.reply_err = err;
        sst.reply_val = val;
    }
    pub fn readLegacyHartMask(_: u8, mask_ptr: usize) anyerror!usize {
        if (mask_ptr == 0) return std.math.maxInt(usize);
        if (sst.mask_fault) return error.InvalidAddress;
        return sst.legacy_mask;
    }
    pub fn isEmulated(vc: u8) bool {
        return sst.vcs[vc].is_emu;
    }
    pub fn isStopped(vc: u8) bool {
        return sst.vcs[vc].stopped;
    }
    pub fn setEmulatedSsip(vc: u8) void {
        sst.vcs[vc].emu_ssip = true;
    }
    pub fn markPendingIpi(vc: u8) void {
        sst.vcs[vc].pending_ipi = true;
    }
    pub fn tryWakeAndQueue(vc: u8) bool {
        if (sst.vcs[vc].blocked) {
            sst.vcs[vc].blocked = false;
            sst.vcs[vc].woke_queued += 1;
            return true;
        }
        return false;
    }
    pub fn getRunningCpu(vc: u8) ?usize {
        return sst.vcs[vc].running_cpu;
    }
    pub fn currentCpuId() usize {
        return sst.cur_cpu;
    }
    pub fn sendPhysicalIpi(cpu: usize) void {
        ziguard.assert(
            cpu != sst.cur_cpu and cpu < 8,
            "INV-STD-001: physical IPI only sent to remote CPU",
        );
        sst.phys_ipi_mask |= @as(u8, 1) << @intCast(cpu);
    }
    pub fn injectLocalVssip() void {
        sst.local_vssip += 1;
    }
    pub fn wakeIdleCores() void {
        sst.wake_idle += 1;
    }
    pub fn findGuestVcore(caller: u8, vid: usize) ?u8 {
        ziguard.assert(caller == 0, "INV-STD-002: scoped to caller guest");
        if (vid < 3) return @intCast(vid);
        return null;
    }
    pub fn broadcastIpiToOtherGuestVcores(caller: u8) void {
        ziguard.assert(caller == 0, "INV-STD-002: broadcast caller");
        for ([_]u8{ 1, 2 }) |vid| {
            standard.sendIpiToTargetWith(MockStdOps, vid, true);
        }
    }
    pub fn flushEmulatedSelfTlb(vc: u8) void {
        sst.vcs[vc].emu_tlb_flushed += 1;
    }
    pub fn markEmulatedNeedsTlbFlush(vc: u8) void {
        sst.vcs[vc].emu_needs_flush += 1;
    }
    pub fn markPendingVfence(vc: u8) void {
        sst.vcs[vc].pending_vf = true;
    }
    pub fn markPendingFenceI(vc: u8) void {
        sst.vcs[vc].pending_fi = true;
    }
    pub fn serviceSelfPendingFences(vc: u8) void {
        sst.vcs[vc].self_fenced += 1;
    }
    pub fn broadcastRfenceToAllGuestVcores(
        caller: u8,
        is_emu: bool,
        need_vf: bool,
        need_fi: bool,
    ) void {
        ziguard.assert(caller == 0, "INV-STD-002: rfence broadcast caller");
        for ([_]u8{ 0, 1, 2 }) |vid| {
            standard.applyRfenceTargetWith(
                MockStdOps,
                caller,
                vid,
                is_emu,
                need_vf,
                need_fi,
            );
        }
    }
};

fn assertForeignUntouched() void {
    const f = sst.vcs[3];
    ziguard.assert(
        !f.pending_ipi and !f.emu_ssip and f.woke_queued == 0 and
            !f.pending_vf and !f.pending_fi and f.self_fenced == 0 and
            f.emu_tlb_flushed == 0 and f.emu_needs_flush == 0,
        "INV-STD-002: foreign guest vCore never touched by IPI or RFENCE",
    );
}

fn assertStoppedUntouched(vc: VcModel) void {
    ziguard.assert(
        !vc.pending_ipi and !vc.emu_ssip and vc.woke_queued == 0 and
            !vc.pending_vf and !vc.pending_fi,
        "INV-STD-003: stopped vCore never receives IPI or native RFENCE",
    );
}

pub export fn proof_standard_ipi_isolation() void {
    const is_emu = ziguard.any(bool);
    const v1_stopped = ziguard.any(bool);
    const v1_blocked = !v1_stopped and ziguard.any(bool);
    const v1_running = !v1_stopped and !v1_blocked and ziguard.any(bool);
    const v1_cpu: ?usize = if (v1_running)
        ziguard.anyRange(usize, 0, 2)
    else
        null;

    // 1. Standard v2.0 IPI across unconstrained FID, mask, and base.
    const ipi_fid = ziguard.any(usize);
    const hmask = ziguard.any(usize);
    const hbase = ziguard.any(usize);

    sst = .{
        .cur_cpu = 0,
        .vcs = .{
            .{ .is_emu = is_emu, .running_cpu = 0 },
            .{
                .is_emu = is_emu,
                .stopped = v1_stopped,
                .blocked = v1_blocked,
                .running_cpu = v1_cpu,
            },
            .{ .is_emu = is_emu, .stopped = true },
            .{ .is_emu = is_emu, .running_cpu = 3 },
        },
    };

    standard.handleIpiWith(MockStdOps, 0, 0, ipi_fid, hmask, hbase);
    assertForeignUntouched();
    assertStoppedUntouched(sst.vcs[2]);
    if (v1_stopped) assertStoppedUntouched(sst.vcs[1]);

    if (ipi_fid != iface.IPI.SEND_IPI) {
        ziguard.assert(
            sst.replied and sst.reply_err == sbi.SBI_ERR_NOT_SUPPORTED and
                sst.phys_ipi_mask == 0 and sst.local_vssip == 0 and
                !sst.vcs[0].pending_ipi and !sst.vcs[1].pending_ipi,
            "INV-STD-004: unknown IPI FID returns NOT_SUPPORTED with 0 effects",
        );
    } else {
        // Bug #3 regression: native RV64 base == 0xffff_ffff is NOT bcast.
        const exp_bcast = (hbase == std.math.maxInt(usize)) or
            (is_emu and (hbase & 0xffff_ffff) == 0xffff_ffff);
        if (!is_emu and hbase == 0xffff_ffff) {
            ziguard.assert(
                !exp_bcast and !sst.vcs[1].pending_ipi,
                "INV-STD-005: RV64 base=0xffff_ffff is NOT a broadcast IPI",
            );
        }
        ziguard.assert(
            sst.replied and sst.reply_err == sbi.SBI_SUCCESS and
                (sst.phys_ipi_mask & (1 << 3)) == 0,
            "INV-STD-002: valid IPI succeeds without touching foreign CPU 3",
        );
        if (exp_bcast) {
            const hit1 = !v1_stopped;
            const exp_phys: u8 = if (hit1 and v1_cpu != null and v1_cpu.? != 0)
                (@as(u8, 1) << @intCast(v1_cpu.?))
            else
                0;
            ziguard.assert(
                !sst.vcs[0].pending_ipi and !sst.vcs[0].emu_ssip and
                    sst.vcs[1].pending_ipi == hit1 and
                    sst.vcs[1].emu_ssip == (hit1 and is_emu) and
                    sst.vcs[1].woke_queued ==
                        @intFromBool(hit1 and v1_blocked) and
                    sst.phys_ipi_mask == exp_phys and sst.local_vssip == 0,
                "INV-STD-005: broadcast IPI targets active sibling, skips self",
            );
        } else {
            const eff_base: usize = if (is_emu)
                (hbase & 0xffff_ffff)
            else
                hbase;
            const eff_mask: usize = if (is_emu)
                (hmask & 0xffff_ffff)
            else
                hmask;
            const t0 = eff_base == 0 and (eff_mask & 1) != 0;
            const t1 = (eff_base == 0 and (eff_mask & 2) != 0) or
                (eff_base == 1 and (eff_mask & 1) != 0);
            const hit1 = t1 and !v1_stopped;
            const exp_phys: u8 = if (hit1 and v1_cpu != null and v1_cpu.? != 0)
                (@as(u8, 1) << @intCast(v1_cpu.?))
            else
                0;
            const exp_loc: u8 = @as(u8, @intFromBool(t0)) +
                @as(u8, @intFromBool(hit1 and v1_cpu == 0));
            const exp_wake: u8 = @intFromBool(
                hit1 and !v1_blocked and v1_cpu == null,
            );
            ziguard.assert(
                sst.vcs[0].pending_ipi == t0 and
                    sst.vcs[0].emu_ssip == (t0 and is_emu) and
                    sst.vcs[1].pending_ipi == hit1 and
                    sst.vcs[1].emu_ssip == (hit1 and is_emu) and
                    sst.vcs[1].woke_queued ==
                        @intFromBool(hit1 and v1_blocked) and
                    sst.phys_ipi_mask == exp_phys and
                    sst.local_vssip == exp_loc and sst.wake_idle == exp_wake,
                "INV-STD-005: targeted IPI delivers exact set and side effects",
            );
        }
    }

    // 2. Legacy SEND_IPI span wraparound & stopped-vCore guard (Bugs #4 & #5).
    const lptr = ziguard.any(usize);
    const lmask = ziguard.any(usize);
    const lfault = ziguard.any(bool);
    sst = .{
        .cur_cpu = 0,
        .legacy_mask = lmask,
        .mask_fault = lfault,
        .vcs = .{
            .{ .is_emu = is_emu, .running_cpu = 0 },
            .{ .is_emu = is_emu, .stopped = true, .running_cpu = 1 },
            .{ .is_emu = is_emu, .stopped = false, .running_cpu = 2 },
            .{ .is_emu = is_emu, .running_cpu = 3 },
        },
    };
    standard.handleLegacySendIpiWith(MockStdOps, 0, 0, lptr);
    assertForeignUntouched();
    assertStoppedUntouched(sst.vcs[1]);
    const span_ok = (lptr == 0) or
        (lptr <= std.math.maxInt(usize) - (@sizeOf(usize) - 1));
    if (!span_ok or (lptr != 0 and lfault)) {
        ziguard.assert(
            sst.replied and sst.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                sst.phys_ipi_mask == 0 and !sst.vcs[2].pending_ipi,
            "INV-STD-006: wrapping or faulting legacy mask fails closed",
        );
    } else {
        ziguard.assert(
            sst.replied and sst.reply_err == sbi.SBI_SUCCESS,
            "INV-STD-006: valid legacy IPI succeeds",
        );
        if (lptr == 0 or (lmask & 0b100) != 0) {
            ziguard.assert(
                sst.vcs[2].pending_ipi and (sst.phys_ipi_mask & (1 << 2)) != 0,
                "INV-STD-006: active target receives legacy IPI on remote CPU",
            );
        }
        if (lptr == 0 or (lmask & 0b1) != 0) {
            ziguard.assert(
                sst.vcs[0].pending_ipi and sst.local_vssip == 1,
                "INV-STD-006: self legacy IPI injects local VSSIP, no phys IPI",
            );
        }
    }

    ziguard.cover(!is_emu and ipi_fid == 0 and hbase == 0xffff_ffff);
    ziguard.cover(is_emu and ipi_fid == 0 and
        (hbase & 0xffff_ffff) == 0xffff_ffff);
    ziguard.cover(!span_ok);
    ziguard.cover(ipi_fid != iface.IPI.SEND_IPI);
}

pub export fn proof_standard_rfence_isolation() void {
    const is_emu = ziguard.any(bool);
    const rf_fid = ziguard.any(usize);
    const hmask = ziguard.any(usize);
    const hbase = ziguard.any(usize);
    const lptr = ziguard.any(usize);
    const lmask = ziguard.any(usize);
    const lfault = ziguard.any(bool);
    const span_ok = (lptr == 0) or
        (lptr <= std.math.maxInt(usize) - (@sizeOf(usize) - 1));

    sst = .{
        .cur_cpu = 0,
        .vcs = .{
            .{ .is_emu = is_emu, .running_cpu = 0 },
            .{ .is_emu = is_emu, .stopped = false, .running_cpu = 2 },
            .{ .is_emu = is_emu, .stopped = true, .running_cpu = 1 },
            .{ .is_emu = is_emu, .running_cpu = 3 },
        },
    };
    standard.handleRfenceWith(MockStdOps, 0, 0, rf_fid, hmask, hbase);
    assertForeignUntouched();
    if (!is_emu) assertStoppedUntouched(sst.vcs[2]);
    const R = iface.RFENCE;
    const rf_supported = (rf_fid == R.REMOTE_FENCE_I or
        rf_fid == R.REMOTE_SFENCE_VMA or rf_fid == R.REMOTE_SFENCE_VMA_ASID);
    if (!rf_supported) {
        ziguard.assert(
            sst.replied and sst.reply_err == sbi.SBI_ERR_NOT_SUPPORTED and
                sst.phys_ipi_mask == 0 and !sst.vcs[1].pending_vf and
                !sst.vcs[1].pending_fi,
            "INV-STD-007: unsupported/HFENCE RFENCE FID rejected cleanly",
        );
    } else {
        const exp_bcast = (hbase == std.math.maxInt(usize)) or
            (is_emu and (hbase & 0xffff_ffff) == 0xffff_ffff);
        const eff_base: usize = if (is_emu) (hbase & 0xffff_ffff) else hbase;
        const eff_mask: usize = if (is_emu) (hmask & 0xffff_ffff) else hmask;
        const t0 = exp_bcast or (eff_base == 0 and (eff_mask & 1) != 0);
        const t1 = exp_bcast or (eff_base == 0 and (eff_mask & 2) != 0) or
            (eff_base == 1 and (eff_mask & 1) != 0);
        const t2 = exp_bcast or (eff_base == 0 and (eff_mask & 4) != 0) or
            (eff_base == 1 and (eff_mask & 2) != 0) or
            (eff_base == 2 and (eff_mask & 1) != 0);
        const need_fi = (rf_fid == R.REMOTE_FENCE_I);
        const need_vf = (rf_fid != R.REMOTE_FENCE_I);

        ziguard.assert(
            sst.replied and sst.reply_err == sbi.SBI_SUCCESS and
                (sst.phys_ipi_mask & (1 << 3)) == 0,
            "INV-STD-007: supported RFENCE scoped strictly to caller guest",
        );
        if (!is_emu) {
            const exp_phys: u8 = if (t1) (1 << 2) else 0;
            ziguard.assert(
                sst.vcs[0].pending_fi == (t0 and need_fi) and
                    sst.vcs[0].pending_vf == (t0 and need_vf) and
                    sst.vcs[0].self_fenced == @intFromBool(t0) and
                    sst.vcs[1].pending_fi == (t1 and need_fi) and
                    sst.vcs[1].pending_vf == (t1 and need_vf) and
                    sst.phys_ipi_mask == exp_phys,
                "INV-STD-007: native RFENCE delivers exact fi/vf/IPI targets",
            );
        } else {
            const exp_phys: u8 = (if (t1) @as(u8, 1 << 2) else 0) |
                (if (t2) @as(u8, 1 << 1) else 0);
            ziguard.assert(
                sst.vcs[0].emu_tlb_flushed == @intFromBool(t0) and
                    sst.vcs[1].emu_needs_flush == @intFromBool(t1) and
                    sst.vcs[2].emu_needs_flush == @intFromBool(t2) and
                    sst.phys_ipi_mask == exp_phys,
                "INV-STD-007: emulated RFENCE flushes exact targets and IPIs",
            );
        }
    }

    const lext = ziguard.any(usize);
    const E = iface.EXT;
    const exp_lfid: usize = if (lext == E.LEGACY_REMOTE_FENCE_I)
        R.REMOTE_FENCE_I
    else if (lext == E.LEGACY_REMOTE_SFENCE_VMA_ASID)
        R.REMOTE_SFENCE_VMA_ASID
    else
        R.REMOTE_SFENCE_VMA;
    ziguard.assert(
        standard.legacyRfenceFid(lext) == exp_lfid,
        "INV-STD-007: legacyRfenceFid maps extension to exact v2.0 FID",
    );

    sst = .{
        .cur_cpu = 0,
        .legacy_mask = lmask,
        .mask_fault = lfault,
        .vcs = .{
            .{ .is_emu = is_emu, .running_cpu = 0 },
            .{ .is_emu = is_emu, .stopped = false, .running_cpu = 2 },
            .{ .is_emu = is_emu, .stopped = true, .running_cpu = 1 },
            .{ .is_emu = is_emu, .running_cpu = 3 },
        },
    };
    standard.handleLegacyRfenceWith(MockStdOps, 0, 0, lext, lptr);
    assertForeignUntouched();
    if (!is_emu) assertStoppedUntouched(sst.vcs[2]);
    if (!span_ok or (lptr != 0 and lfault)) {
        ziguard.assert(
            sst.replied and sst.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                sst.phys_ipi_mask == 0 and !sst.vcs[0].pending_fi and
                !sst.vcs[0].pending_vf and !sst.vcs[1].pending_fi and
                !sst.vcs[1].pending_vf and sst.vcs[0].emu_tlb_flushed == 0 and
                sst.vcs[1].emu_needs_flush == 0,
            "INV-STD-007: legacy RFENCE rejects wrapping/faulting mask",
        );
    } else {
        const l_bcast = (lptr == 0);
        const l_mask: usize = if (is_emu) (lmask & 0xffff_ffff) else lmask;
        const lt0 = l_bcast or (l_mask & 1) != 0;
        const lt1 = l_bcast or (l_mask & 2) != 0;
        const lt2 = l_bcast or (l_mask & 4) != 0;
        const l_fi = (lext == E.LEGACY_REMOTE_FENCE_I);
        const l_vf = !l_fi;
        ziguard.assert(
            sst.replied and sst.reply_err == sbi.SBI_SUCCESS,
            "INV-STD-007: legacy RFENCE succeeds",
        );
        if (!is_emu) {
            const exp_phys: u8 = if (lt1) (1 << 2) else 0;
            ziguard.assert(
                sst.vcs[0].pending_fi == (lt0 and l_fi) and
                    sst.vcs[0].pending_vf == (lt0 and l_vf) and
                    sst.vcs[0].self_fenced == @intFromBool(lt0) and
                    sst.vcs[1].pending_fi == (lt1 and l_fi) and
                    sst.vcs[1].pending_vf == (lt1 and l_vf) and
                    sst.phys_ipi_mask == exp_phys,
                "INV-STD-007: legacy RFENCE delivers exact native targets",
            );
        } else {
            const exp_phys: u8 = (if (lt1) @as(u8, 1 << 2) else 0) |
                (if (lt2) @as(u8, 1 << 1) else 0);
            ziguard.assert(
                sst.vcs[0].emu_tlb_flushed == @intFromBool(lt0) and
                    sst.vcs[1].emu_needs_flush == @intFromBool(lt1) and
                    sst.vcs[2].emu_needs_flush == @intFromBool(lt2) and
                    sst.phys_ipi_mask == exp_phys,
                "INV-STD-007: legacy RFENCE delivers exact emu targets",
            );
        }
    }

    ziguard.cover(rf_fid == R.REMOTE_HFENCE_GVMA_VMID);
    ziguard.cover(rf_fid == R.REMOTE_FENCE_I and !is_emu);
    ziguard.cover(rf_fid == R.REMOTE_SFENCE_VMA and is_emu);
    ziguard.cover(lptr == 0 and lext == E.LEGACY_REMOTE_FENCE_I and !is_emu);
    ziguard.cover(lptr != 0 and !lfault and span_ok and
        lext == E.LEGACY_REMOTE_SFENCE_VMA_ASID and !is_emu);
    ziguard.cover(!span_ok);
}
