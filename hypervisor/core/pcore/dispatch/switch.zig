// H-mode defense-in-depth PMP shield construction and vCore context switching.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const pmp = @import("../../../hardware/native/cpu/riscv64/pmp.zig");
const vcore = @import("../../vcore.zig");
const physmem = @import("../../physmem.zig");
const pcore = @import("../../pcore.zig");

pub const HOST_CLINT_PROTECT_BYTES: usize = 0x1_0000;

const ProdSwitchOps = struct {
    pub const VCorePtr = *vcore.VirtualCore;

    pub fn currentCore() *riscv.CpuContext {
        return pcore.this();
    }
    pub fn readTime() u64 {
        return riscv.readTime();
    }
    pub fn vcoreOpaque(vc: VCorePtr) *anyopaque {
        return @ptrCast(vc);
    }
    pub fn vcoreGetRunningCpu(vc: VCorePtr) ?usize {
        return vc.getRunningCpu();
    }
    pub fn vcoreSetRunningCpu(vc: VCorePtr, cpu_id: ?usize) void {
        vc.setRunningCpu(cpu_id);
    }
    pub fn vcoreSetRunningState(vc: VCorePtr) void {
        @atomicStore(vcore.VirtualCoreState, &vc.state, .running, .seq_cst);
    }
    pub fn vcoreLoadLastDispatched(vc: VCorePtr) u64 {
        return @atomicLoad(u64, &vc.last_dispatched_time, .monotonic);
    }
    pub fn vcoreStoreLastDispatched(vc: VCorePtr, t: u64) void {
        @atomicStore(u64, &vc.last_dispatched_time, t, .monotonic);
    }
    pub fn vcoreNeedsHModePmpShield(vc: VCorePtr) bool {
        return vc.guest.space.mode == .h_paging and vc.exec_path == .native;
    }
    pub fn applyHModePmpShield() void {
        var regs: [pmp.MAX_REGIONS]pmp.Region = undefined;
        const cnt = buildHModePmpShield(&regs);
        pmp.applyRegions(regs[0..cnt], false, false);
    }
    pub fn vcoreApplyGuestSpace(vc: VCorePtr) void {
        vc.guest.space.apply(vc.guest.vmid);
    }
    pub fn vcoreDrainPendingVseip(vc: VCorePtr) void {
        vc.drainPendingVseip();
    }
    pub fn vcoreServicePendingGuestFences(vc: VCorePtr) void {
        vc.servicePendingGuestFences();
    }
    pub fn vcoreIsEmulated(vc: VCorePtr) bool {
        return vc.exec_path == .emulated;
    }
    pub fn vcoreBindEmulatedRegs(vc: VCorePtr, cpu: *riscv.CpuContext) void {
        vc.context[@backingInt(riscv.Register.tp)] = @intFromPtr(cpu);
        vc.context[@backingInt(riscv.Register.a0)] = @intFromPtr(vc);
    }
    pub fn warnMisaligned(addr: usize) void {
        @import("../../debug.zig").printf(
            "!!! contextSwitch given misaligned to_vcore 0x{x}\n",
            .{addr},
        );
    }
    pub fn isMisaligned(vc: VCorePtr) bool {
        return (@intFromPtr(vc) & (@alignOf(vcore.VirtualCore) - 1)) != 0;
    }
};

/// Builds the defense-in-depth PMP rule table active in H-extension mode:
/// denies all M-mode private regions (`hv_region`, `meta_region`, dynamic
/// slabs), physical host UART, and CLINT before permitting Stage-2-checked
/// physical access.
pub fn buildHModePmpShield(out: *[pmp.MAX_REGIONS]pmp.Region) usize {
    var priv_raw: [3]physmem.Region = undefined;
    const priv_cnt = physmem.collectMmodePrivateRegions(&priv_raw);
    var priv_spans: [3]pmp.shield.Span = undefined;
    for (0..priv_cnt) |i| {
        priv_spans[i] = .{ .base = priv_raw[i].base, .size = priv_raw[i].size };
    }
    const uart_span: ?pmp.shield.Span = if (physmem.hostUartRegion()) |u_reg|
        .{ .base = u_reg.base, .size = u_reg.size }
    else
        null;
    const clint_span: ?pmp.shield.Span = if (riscv.clint_base) |clint| blk: {
        const clint_sz = if (riscv.clint_size >= pmp.PMP_GRANULE_BYTES and
            (riscv.clint_size & pmp.PMP_ALIGN_MASK) == 0)
            riscv.clint_size
        else
            HOST_CLINT_PROTECT_BYTES;
        break :blk .{ .base = clint, .size = clint_sz };
    } else null;
    return pmp.shield.buildHModeShield(
        priv_spans[0..priv_cnt],
        uart_span,
        clint_span,
        out,
    );
}

pub fn contextSwitchWith(comptime Ops: type, to_vcore: Ops.VCorePtr) void {
    const cpu = Ops.currentCore();
    const disp_time = Ops.readTime();
    const vc_opaque = Ops.vcoreOpaque(to_vcore);
    if (cpu.loadActiveVcore()) |active| {
        if (active == vc_opaque and
            Ops.vcoreGetRunningCpu(to_vcore) == cpu.cpu_core_id)
        {
            Ops.vcoreSetRunningState(to_vcore);
            if (Ops.vcoreLoadLastDispatched(to_vcore) == 0) {
                Ops.vcoreStoreLastDispatched(to_vcore, disp_time);
            }
            Ops.vcoreDrainPendingVseip(to_vcore);
            Ops.vcoreServicePendingGuestFences(to_vcore);
            return;
        }
    }
    if (Ops.isMisaligned(to_vcore)) Ops.warnMisaligned(@intFromPtr(vc_opaque));
    cpu.storeActiveVcore(vc_opaque);
    Ops.vcoreSetRunningCpu(to_vcore, cpu.cpu_core_id);
    Ops.vcoreSetRunningState(to_vcore);
    Ops.vcoreStoreLastDispatched(to_vcore, disp_time);

    if (Ops.vcoreNeedsHModePmpShield(to_vcore)) Ops.applyHModePmpShield();

    Ops.vcoreApplyGuestSpace(to_vcore);
    Ops.vcoreDrainPendingVseip(to_vcore);
    Ops.vcoreServicePendingGuestFences(to_vcore);
    if (Ops.vcoreIsEmulated(to_vcore)) Ops.vcoreBindEmulatedRegs(to_vcore, cpu);
}

pub fn contextSwitch(to_vcore: *vcore.VirtualCore) void {
    contextSwitchWith(ProdSwitchOps, to_vcore);
}
