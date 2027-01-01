// Formal verification proofs for H-mode defense-in-depth PMP shield
// construction and vCore context switching
// (`hypervisor/core/pcore/dispatch/switch.zig`, INV-DSP-004).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const pmp = hv.pmp;
const physmem = hv.physmem;
const pcore = hv.pcore;
const dispatch = hv.pcore_dispatch;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

var active_token_a: u64 = 0;

const MockSwitchVcore = struct {
    running_cpu: ?usize = null,
    state_running: bool = false,
    last_disp: u64 = 0,
    h_paging: bool = true,
    is_emu: bool = false,
    misaligned: bool = false,
    space_applied: u8 = 0,
    vseip_drained: u8 = 0,
    fences_serviced: u8 = 0,
    emu_bound: u8 = 0,
    bound_cpu: ?*riscv.CpuContext = null,
};

var sw_step_seq: u8 = 0;
var sw_shield_seq: u8 = 0;
var sw_space_seq: u8 = 0;
var sw_shield_calls: u8 = 0;
var sw_warn_calls: u8 = 0;
var sw_last_warn_addr: usize = 0;

const MockSwitchOps = struct {
    pub const VCorePtr = *MockSwitchVcore;
    var time_val: u64 = 0;

    pub fn currentCore() *riscv.CpuContext {
        return pcore.this();
    }
    pub fn readTime() u64 {
        return time_val;
    }
    pub fn vcoreOpaque(vc: VCorePtr) *anyopaque {
        return @ptrCast(vc);
    }
    pub fn vcoreGetRunningCpu(vc: VCorePtr) ?usize {
        return vc.running_cpu;
    }
    pub fn vcoreSetRunningCpu(vc: VCorePtr, cpu_id: ?usize) void {
        vc.running_cpu = cpu_id;
    }
    pub fn vcoreSetRunningState(vc: VCorePtr) void {
        vc.state_running = true;
    }
    pub fn vcoreLoadLastDispatched(vc: VCorePtr) u64 {
        return vc.last_disp;
    }
    pub fn vcoreStoreLastDispatched(vc: VCorePtr, t: u64) void {
        vc.last_disp = t;
    }
    pub fn vcoreNeedsHModePmpShield(vc: VCorePtr) bool {
        return vc.h_paging and !vc.is_emu;
    }
    pub fn applyHModePmpShield() void {
        sw_step_seq += 1;
        sw_shield_seq = sw_step_seq;
        sw_shield_calls += 1;
    }
    pub fn vcoreApplyGuestSpace(vc: VCorePtr) void {
        sw_step_seq += 1;
        sw_space_seq = sw_step_seq;
        vc.space_applied += 1;
    }
    pub fn vcoreDrainPendingVseip(vc: VCorePtr) void {
        vc.vseip_drained += 1;
    }
    pub fn vcoreServicePendingGuestFences(vc: VCorePtr) void {
        vc.fences_serviced += 1;
    }
    pub fn vcoreIsEmulated(vc: VCorePtr) bool {
        return vc.is_emu;
    }
    pub fn vcoreBindEmulatedRegs(vc: VCorePtr, cpu: *riscv.CpuContext) void {
        vc.emu_bound += 1;
        vc.bound_cpu = cpu;
    }
    pub fn warnMisaligned(addr: usize) void {
        sw_warn_calls += 1;
        sw_last_warn_addr = addr;
    }
    pub fn isMisaligned(vc: VCorePtr) bool {
        return vc.misaligned;
    }
};

const VALID_CLINT_SZ: usize = 0x2_0000;

pub export fn proof_dispatch_pmp_shield_and_context_switch() void {
    hal.proof.initHavoc();

    // 1. H-mode PMP shield construction denies all 3 M-mode private regions,
    //    UART (with page-rounded size), & CLINT (valid distinct vs fallback).
    physmem.phys_mem_state = .{};
    const has_hv = ziguard.any(bool);
    const has_meta = ziguard.any(bool);
    const has_slab = ziguard.any(bool);
    const has_uart = ziguard.any(bool);
    const wide_uart = ziguard.any(bool);
    const has_clint = ziguard.any(bool);
    const clint_sel = ziguard.any(u2);
    const clint_sz_in: usize = switch (clint_sel) {
        0 => 0,
        1 => 3,
        2 => 6,
        3 => VALID_CLINT_SZ,
    };
    if (has_hv) {
        physmem.phys_mem_state.hv_region =
            .{ .base = 0x8000_0000, .size = 0x40_0000 };
    }
    if (has_meta) {
        physmem.phys_mem_state.meta_region =
            .{ .base = 0x8040_0000, .size = 0x10_0000 };
    }
    if (has_slab) {
        physmem.phys_mem_state.dyn_slab_region =
            .{ .base = 0x8050_0000, .size = 0x20_0000 };
    }
    riscv.uart_base = if (has_uart) 0x1000_0000 else null;
    riscv.uart_size = if (wide_uart) 0x2000 else 0x100;
    const exp_uart_sz: usize = if (wide_uart) 0x2000 else physmem.PageSize;
    riscv.clint_base = if (has_clint) 0x0200_0000 else null;
    riscv.clint_size = clint_sz_in;
    const exp_clint_sz: usize = if (clint_sel == 3)
        VALID_CLINT_SZ
    else
        dispatch.HOST_CLINT_PROTECT_BYTES;

    var shield_regs: [pmp.MAX_REGIONS]pmp.Region = undefined;
    const cnt = dispatch.buildHModePmpShield(&shield_regs);
    const exp_denies: usize = @as(usize, @intFromBool(has_hv)) +
        @as(usize, @intFromBool(has_meta)) +
        @as(usize, @intFromBool(has_slab)) +
        @as(usize, @intFromBool(has_uart)) +
        @as(usize, @intFromBool(has_clint));
    ziguard.assert(
        cnt == exp_denies + 1 and cnt <= pmp.MAX_REGIONS,
        "INV-DSP-004: H-mode PMP shield has exact deny count + catch-all",
    );
    var saw_hv = false;
    var saw_meta = false;
    var saw_slab = false;
    var saw_clint = false;
    var saw_uart = false;
    for (0..cnt - 1) |i| {
        const r = shield_regs[i];
        ziguard.assert(
            r.flags == pmp.PMPAccess.none,
            "INV-DSP-004: every shield prefix entry denies guest access",
        );
        if (has_hv and r.base == 0x8000_0000 and r.size == 0x40_0000) {
            saw_hv = true;
        }
        if (has_meta and r.base == 0x8040_0000 and r.size == 0x10_0000) {
            saw_meta = true;
        }
        if (has_slab and r.base == 0x8050_0000 and r.size == 0x20_0000) {
            saw_slab = true;
        }
        if (has_clint and r.base == 0x0200_0000) {
            saw_clint = true;
            ziguard.assert(
                r.size == exp_clint_sz,
                "INV-DSP-004: CLINT deny uses exact valid or fallback size",
            );
        }
        if (has_uart and r.base == 0x1000_0000) {
            saw_uart = true;
            ziguard.assert(
                r.size == exp_uart_sz,
                "INV-DSP-004: UART deny uses exact page-rounded size",
            );
        }
    }
    const catch_all = shield_regs[cnt - 1];
    ziguard.assert(
        catch_all.base == 0 and catch_all.size == std.math.maxInt(usize) and
            catch_all.flags == pmp.PMPAccess.rwx,
        "INV-DSP-004: trailing shield entry is full-space RWX catch-all",
    );
    ziguard.assert(
        (!has_hv or saw_hv) and (!has_meta or saw_meta) and
            (!has_slab or saw_slab) and (!has_clint or saw_clint) and
            (!has_uart or saw_uart),
        "INV-DSP-004: every populated private/MMIO region is denied",
    );

    // 2. contextSwitchWith: non-zero cpu_core_id, fast vs full switch,
    //    exact misaligned addr, and shield strictly before guest space apply.
    const cpu = pcore.this();
    const cpu_id = ziguard.anyRange(usize, 1, pcore.TABLE_ROWS - 1);
    pcore.registerStaticCore(cpu_id, cpu_id, cpu);
    var vc = MockSwitchVcore{
        .running_cpu = if (ziguard.any(bool)) cpu_id else null,
        .last_disp = if (ziguard.any(bool)) 0 else 777,
        .h_paging = ziguard.any(bool),
        .is_emu = ziguard.any(bool),
        .misaligned = ziguard.any(bool),
    };
    const same_active = ziguard.any(bool);
    cpu.storeActiveVcore(
        if (same_active) @ptrCast(&vc) else &active_token_a,
    );
    const disp_t: u64 = ziguard.anyRange(u64, 1, 1000);
    MockSwitchOps.time_val = disp_t;
    sw_step_seq = 0;
    sw_shield_seq = 0;
    sw_space_seq = 0;
    sw_shield_calls = 0;
    sw_warn_calls = 0;
    sw_last_warn_addr = 0;
    const prev_disp = vc.last_disp;
    const fast_path = same_active and vc.running_cpu == cpu_id;

    dispatch.contextSwitchWith(MockSwitchOps, &vc);

    ziguard.assert(
        vc.state_running and vc.vseip_drained == 1 and
            vc.fences_serviced == 1 and
            cpu.loadActiveVcore() == @as(?*anyopaque, @ptrCast(&vc)) and
            vc.running_cpu == cpu_id,
        "INV-DSP-004: contextSwitch binds vCore to cpu_id & drains/fences",
    );
    if (fast_path) {
        const exp_disp = if (prev_disp == 0) disp_t else prev_disp;
        ziguard.assert(
            vc.last_disp == exp_disp and sw_shield_calls == 0 and
                vc.space_applied == 0 and vc.emu_bound == 0,
            "INV-DSP-004: same-vCore fast path skips space/PMP reload",
        );
    } else {
        const need_shield = vc.h_paging and !vc.is_emu;
        ziguard.assert(
            vc.last_disp == disp_t and
                sw_shield_calls == @intFromBool(need_shield) and
                vc.space_applied == 1 and
                (!need_shield or
                    (sw_shield_seq > 0 and sw_shield_seq < sw_space_seq)) and
                vc.emu_bound == @intFromBool(vc.is_emu) and
                (!vc.is_emu or vc.bound_cpu == cpu) and
                sw_warn_calls == @intFromBool(vc.misaligned) and
                (!vc.misaligned or sw_last_warn_addr == @intFromPtr(&vc)),
            "INV-DSP-004: full switch orders shield<space, warns exact addr",
        );
    }

    ziguard.cover(has_hv and has_meta and has_slab and has_uart and
        has_clint and clint_sz_in == 3);
    ziguard.cover(has_clint and clint_sz_in == 0);
    ziguard.cover(has_clint and clint_sz_in == 6);
    ziguard.cover(has_clint and clint_sz_in == VALID_CLINT_SZ and
        has_uart and wide_uart);
    ziguard.cover(fast_path and prev_disp == 0);
    ziguard.cover(!fast_path and vc.h_paging and !vc.is_emu and vc.misaligned);
    ziguard.cover(!fast_path and vc.is_emu);
    hal.proof.assertQuiescent();
}
