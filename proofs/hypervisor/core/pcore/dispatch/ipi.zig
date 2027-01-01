// Formal verification proofs for physical core IPI routing, idle-core wakeups,
// parking, and synchronous Stage-2 TLB shootdown barriers
// (`hypervisor/core/pcore/dispatch.zig`, INV-DSP-001..003).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const pcore = hv.pcore;
const dispatch = hv.pcore_dispatch;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

var static_ctx_1: riscv.CpuContext = undefined;
var dyn_node_35: pcore.DynamicCoreNode = undefined;
var active_token_a: u64 = 0;
var active_token_b: u64 = 0;

const MockDispState = struct {
    msip_available_mask: u8 = 0xff,
    ipi_mask: u8 = 0,
    ipi_count: u16 = 0,
    hf_at_first_ipi: u32 = 0,
    sf_at_first_ipi: u32 = 0,
    pmp_reload_count: u16 = 0,
    last_pmp_reload_sfence_count: u32 = 0,
    shootdown_spins: u16 = 0,
    lock_contention_spins: u16 = 0,
    park_spins: u16 = 0,
    remote_ack_on_spin: u8 = 1,
    remote_park_on_spin: u8 = 1,
    skip_emu_runner: bool = true,
    c1_parked_expect: bool = false,
    checked_dirty_on_spin1: bool = false,
};

var md: MockDispState = .{};

fn hartToBit(hart: usize) u8 {
    return switch (hart) {
        0 => 1 << 0,
        1 => 1 << 1,
        35 => 1 << 2,
        else => 1 << 3,
    };
}

const MockDispOps = struct {
    pub fn currentCore() *riscv.CpuContext {
        return pcore.this();
    }
    pub fn ringHartIpi(hw_hart: usize) bool {
        const bit = hartToBit(hw_hart);
        if ((md.msip_available_mask & bit) == 0) return false;
        if (md.ipi_count == 0) {
            md.hf_at_first_ipi = hal.proof.state.hfence_gvma_all_count;
            md.sf_at_first_ipi = hal.proof.state.sfence_vma_count;
        }
        md.ipi_mask |= bit;
        md.ipi_count +|= 1;
        return true;
    }
    pub fn applyActivePmpIfFallback(ctx: *riscv.CpuContext) void {
        if (ctx.loadActiveVcore() != null) {
            md.last_pmp_reload_sfence_count = hal.proof.state.sfence_vma_count;
            md.pmp_reload_count +|= 1;
        }
    }
    pub fn shouldSkipEmulationRunner(ctx: *riscv.CpuContext) bool {
        return md.skip_emu_runner and
            @atomicLoad(bool, &ctx.in_emulation_runner, .acquire);
    }
    pub fn onShootdownSpin(spin: usize) void {
        if (spin == 0) {
            // Contended on tlb_shootdown_lock: initiator MUST have already
            // serviced its local shootdown to prevent AB/BA deadlock.
            ziguard.assert(
                !pcore.this().gstage_dirty and
                    pcore.getTlbAckGen(pcore.this()).load(.acquire) >=
                        pcore.tlb_shootdown_gen.load(.acquire),
                "INV-DSP-003: lock-contention spin acknowledges local first",
            );
            md.lock_contention_spins +|= 1;
            dispatch.tlb_shootdown_lock.lock_value.store(0, .release);
            return;
        }
        md.shootdown_spins +|= 1;
        // DSX-006: On spin 1, verify exact dirty flags set by initiator and
        // clear dirty WITHOUT bumping ack_gen so barrier cannot release early.
        if (spin == 1) {
            const d1 = static_ctx_1.takeGstageDirty();
            const d35 = dyn_node_35.context.takeGstageDirty();
            ziguard.assert(
                d1 == !md.c1_parked_expect and d35,
                "INV-DSP-003: shootdown marks unparked remote cores dirty",
            );
            md.checked_dirty_on_spin1 = true;
        }
        if (spin >= md.remote_ack_on_spin) {
            _ = dispatch.acknowledgeCoreShootdownWith(
                MockDispOps,
                &static_ctx_1,
            );
            _ = dispatch.acknowledgeCoreShootdownWith(
                MockDispOps,
                &dyn_node_35.context,
            );
        }
    }
    pub fn onParkSpin(spin: usize) void {
        md.park_spins +|= 1;
        if (spin + 1 >= md.remote_park_on_spin) {
            static_ctx_1.is_parked = true;
            dyn_node_35.context.is_parked = true;
        }
    }
};

fn setupThreeCores(
    c1_idle: bool,
    c35_idle: bool,
    c1_parked: bool,
    c35_parked: bool,
) void {
    md = .{};

    const c0 = pcore.this();
    c0.active_vcore = &active_token_a;
    c0.gstage_dirty = false;
    c0.in_emulation_runner = false;
    pcore.registerStaticCore(0, 0, c0);

    static_ctx_1.active_vcore = if (c1_idle) null else &active_token_b;
    static_ctx_1.gstage_dirty = false;
    static_ctx_1.in_emulation_runner = false;
    pcore.registerStaticCore(1, 1, &static_ctx_1);
    static_ctx_1.is_parked = c1_parked;

    dyn_node_35.id = 35;
    dyn_node_35.hart_id = 35;
    dyn_node_35.next = null;
    dyn_node_35.heap_mem = &.{};
    dyn_node_35.tlb_ack_gen.store(0, .release);
    dyn_node_35.context.cpu_core_id = 35;
    dyn_node_35.context.hardware_hart_id = 35;
    dyn_node_35.context.active_vcore = if (c35_idle) null else &active_token_b;
    dyn_node_35.context.is_parked = c35_parked;
    dyn_node_35.context.gstage_dirty = false;
    dyn_node_35.context.in_emulation_runner = false;
    pcore.core_table[35 % pcore.TABLE_ROWS].dynamic_head = &dyn_node_35;
    pcore.online_core_count.store(3, .release);
}

pub export fn proof_dispatch_ipi_idle_and_park() void {
    hal.proof.initHavoc();
    const c1_idle = ziguard.any(bool);
    const c35_idle = ziguard.any(bool);
    const c1_parked = ziguard.any(bool);
    const c35_parked = ziguard.any(bool);
    setupThreeCores(c1_idle, c35_idle, c1_parked, c35_parked);

    // 1. Self-IPI suppression & unicast vs partial-MSIP broadcast fallback.
    const tgt_sel = ziguard.any(u2);
    const target_cpu: usize = switch (tgt_sel) {
        0 => 0, // self
        1 => 1, // remote static
        2 => 35, // remote dynamic
        3 => 99, // unknown -> broadcast fallback
    };
    const mask_sel = ziguard.any(u2);
    const avail_mask: u8 = switch (mask_sel) {
        0 => 0xff, // all harts reachable
        1 => hartToBit(35), // hart 1 MSIP fails -> fallback reaches 35
        2 => hartToBit(1), // hart 35 MSIP fails -> fallback reaches 1
        3 => 0x00, // all MSIP unavailable
    };
    md.msip_available_mask = avail_mask;

    dispatch.sendIpiToCpuWith(MockDispOps, target_cpu);
    ziguard.assert(
        (md.ipi_mask & hartToBit(0)) == 0,
        "INV-DSP-001: sendIpiToCpu never sends a self-IPI to hart 0",
    );
    const remote_avail = avail_mask & (hartToBit(1) | hartToBit(35));
    if (target_cpu == 0) {
        ziguard.assert(
            md.ipi_count == 0,
            "INV-DSP-001: self target emits zero IPIs",
        );
    } else if (target_cpu == 1) {
        if ((avail_mask & hartToBit(1)) != 0) {
            ziguard.assert(
                md.ipi_mask == hartToBit(1) and md.ipi_count == 1,
                "INV-DSP-001: reachable static target sends unicast IPI only",
            );
        } else {
            ziguard.assert(
                md.ipi_mask == remote_avail,
                "INV-DSP-001: unreachable static target falls back broadcast",
            );
        }
    } else if (target_cpu == 35) {
        if ((avail_mask & hartToBit(35)) != 0) {
            ziguard.assert(
                md.ipi_mask == hartToBit(35) and md.ipi_count == 1,
                "INV-DSP-001: reachable dynamic target sends unicast IPI only",
            );
        } else {
            ziguard.assert(
                md.ipi_mask == remote_avail,
                "INV-DSP-001: unreachable dynamic target falls back broadcast",
            );
        }
    } else {
        ziguard.assert(
            md.ipi_mask == remote_avail,
            "INV-DSP-001: unknown target broadcasts to reachable remote harts",
        );
    }

    // 2. Idle-core detection & selective wakeup.
    const has_idle = dispatch.hasIdleOtherCoreWith(MockDispOps);
    ziguard.assert(
        has_idle == (c1_idle or c35_idle),
        "INV-DSP-002: hasIdleOtherCore exact across static & dynamic cores",
    );
    md.ipi_mask = 0;
    md.ipi_count = 0;
    md.msip_available_mask = 0xff;
    dispatch.wakeIdleCoresWith(MockDispOps);
    const exp_wake: u8 =
        (if (c1_idle) hartToBit(1) else 0) |
        (if (c35_idle) hartToBit(35) else 0);
    ziguard.assert(
        md.ipi_mask == exp_wake,
        "INV-DSP-002: wakeIdleCores rings MSIP for idle remote cores only",
    );

    // 3. Park barrier sets host_stopping and waits until all remotes park
    //    or exits cleanly at max_spins timeout if a remote never parks.
    const never_park = ziguard.any(bool);
    md.remote_park_on_spin = if (never_park) 10 else ziguard.anyRange(u8, 1, 2);
    md.park_spins = 0;
    dispatch.parkOtherCoresWith(MockDispOps, 3);
    if (never_park and (!c1_parked or !c35_parked)) {
        ziguard.assert(
            pcore.host_stopping.load(.acquire) and md.park_spins == 3,
            "INV-DSP-002: parkOtherCores exits bounded on timeout",
        );
    } else {
        ziguard.assert(
            pcore.host_stopping.load(.acquire) and
                static_ctx_1.is_parked and dyn_node_35.context.is_parked,
            "INV-DSP-002: parkOtherCores sets host_stopping & parks remotes",
        );
    }

    // Clean dynamic pointer before reset.
    pcore.core_table[35 % pcore.TABLE_ROWS].dynamic_head = null;
    dispatch.resetTestIpiCounters();
    ziguard.cover(target_cpu == 0);
    ziguard.cover(target_cpu == 1 and mask_sel == 1);
    ziguard.cover(target_cpu == 35 and mask_sel == 0);
    ziguard.cover(target_cpu == 99 and mask_sel == 0);
    ziguard.cover(has_idle and !c1_idle and c35_idle);
    ziguard.cover(!c1_parked and !c35_parked and !never_park and
        md.park_spins > 0);
    ziguard.cover(never_park and (!c1_parked or !c35_parked));
    hal.proof.assertQuiescent();
}

pub export fn proof_dispatch_shootdown_barrier_and_ack() void {
    hal.proof.initHavoc();
    const c1_parked = ziguard.any(bool);
    const c35_emu = ziguard.any(bool);
    setupThreeCores(false, false, c1_parked, false);
    dyn_node_35.context.in_emulation_runner = c35_emu;

    // 1. Direct acknowledgeCoreShootdownWith monotonicity & non-H PMP reload.
    const tgen = ziguard.anyRange(u64, 0, 100);
    const prev_ack = ziguard.anyRange(u64, 0, 100);
    const init_dirty = ziguard.any(bool);
    pcore.tlb_shootdown_gen.store(tgen, .release);
    pcore.getTlbAckGen(&static_ctx_1).store(prev_ack, .release);
    static_ctx_1.gstage_dirty = init_dirty;

    const hf_before = hal.proof.state.hfence_gvma_all_count;
    const sf_before = hal.proof.state.sfence_vma_count;
    const pmp_before = md.pmp_reload_count;
    const flushed = dispatch.acknowledgeCoreShootdownWith(
        MockDispOps,
        &static_ctx_1,
    );
    const need_flush = init_dirty or prev_ack < tgen;
    const after_ack = pcore.getTlbAckGen(&static_ctx_1).load(.acquire);
    ziguard.assert(
        flushed == need_flush and !static_ctx_1.gstage_dirty,
        "INV-DSP-003: ack flushes iff dirty or stale and clears dirty bit",
    );
    ziguard.assert(
        after_ack >= prev_ack,
        "INV-DSP-003: tlb_ack_gen never regresses even when dirty & ahead",
    );
    if (need_flush) {
        ziguard.assert(
            after_ack == @max(prev_ack, tgen),
            "INV-DSP-003: flushed core advances ack_gen to max(acked, target)",
        );
        if (riscv.hasHExtension()) {
            ziguard.assert(
                hal.proof.state.hfence_gvma_all_count == hf_before + 1,
                "INV-DSP-003: H-extension shootdown issues hfence.gvma",
            );
        } else {
            ziguard.assert(
                hal.proof.state.sfence_vma_count == sf_before + 1 and
                    md.pmp_reload_count == pmp_before + 1 and
                    md.last_pmp_reload_sfence_count == sf_before,
                "INV-DSP-003: non-H shootdown reloads PMP before sfence.vma",
            );
        }
    } else {
        ziguard.assert(
            hal.proof.state.hfence_gvma_all_count == hf_before and
                hal.proof.state.sfence_vma_count == sf_before,
            "INV-DSP-003: clean up-to-date core skips redundant TLB fence",
        );
    }

    // 2. Synchronous multi-core shootdown barrier (including DSX-006 check
    //    and tlb_shootdown_lock contention deadlock-avoidance).
    const lock_contended = ziguard.any(bool);
    pcore.tlb_shootdown_gen.store(5, .release);
    pcore.getTlbAckGen(pcore.this()).store(5, .release);
    pcore.getTlbAckGen(&static_ctx_1).store(5, .release);
    pcore.getTlbAckGen(&dyn_node_35.context).store(5, .release);
    pcore.this().gstage_dirty = lock_contended;
    if (lock_contended) {
        dispatch.tlb_shootdown_lock.lock_value.store(1, .release);
    }
    md.ipi_mask = 0;
    md.ipi_count = 0;
    md.shootdown_spins = 0;
    md.lock_contention_spins = 0;
    md.c1_parked_expect = c1_parked;
    md.checked_dirty_on_spin1 = false;
    md.remote_ack_on_spin = 2; // Spin 1 clears dirty only; spin 2 acks!
    const hf_pre = hal.proof.state.hfence_gvma_all_count;
    const sf_pre = hal.proof.state.sfence_vma_count;

    dispatch.invalidateRemoteStage2TlbsWith(MockDispOps);
    const final_gen = pcore.tlb_shootdown_gen.load(.acquire);
    const exp_init_fences: u32 = 1 + @as(u32, @intFromBool(lock_contended));
    ziguard.assert(
        final_gen == 6 and
            pcore.getTlbAckGen(pcore.this()).load(.acquire) == 6 and
            !pcore.this().gstage_dirty and
            md.ipi_mask == (hartToBit(1) | hartToBit(35)) and
            md.lock_contention_spins == @intFromBool(lock_contended),
        "INV-DSP-003: shootdown bumps gen, broadcasts remotes, & unlocks",
    );
    if (riscv.hasHExtension()) {
        ziguard.assert(
            md.hf_at_first_ipi == hf_pre + exp_init_fences,
            "INV-DSP-003: initiator issues local hfence.gvma before IPI",
        );
    } else {
        ziguard.assert(
            md.sf_at_first_ipi == sf_pre + exp_init_fences,
            "INV-DSP-003: initiator issues local sfence.vma before IPI",
        );
    }
    if (!c1_parked or !c35_emu) {
        ziguard.assert(
            md.checked_dirty_on_spin1,
            "INV-DSP-003: remote spin verifies gstage_dirty on unparked cores",
        );
    } else {
        ziguard.assert(
            !static_ctx_1.gstage_dirty and dyn_node_35.context.gstage_dirty,
            "INV-DSP-003: parked core stays clean while unparked marked dirty",
        );
    }
    if (!c1_parked) {
        ziguard.assert(
            pcore.getTlbAckGen(&static_ctx_1).load(.acquire) >=
                final_gen and md.shootdown_spins >= 2,
            "INV-DSP-003: unparked remote core must ack gen (not raw dirty)",
        );
    }
    if (!c35_emu) {
        ziguard.assert(
            pcore.getTlbAckGen(&dyn_node_35.context).load(.acquire) >=
                final_gen and md.shootdown_spins >= 2,
            "INV-DSP-003: non-emulating dynamic remote core must ack gen",
        );
    }

    // 2b. Verify saturating nextShootdownGen at maxInt(u64) - 1 & maxInt(u64)
    //     never wraps to 0 (single-core fast return avoids 36x loop unwind).
    const sat_start = ziguard.any(bool);
    const sat_base: u64 = if (sat_start)
        std.math.maxInt(u64)
    else
        std.math.maxInt(u64) - 1;
    pcore.online_core_count.store(1, .release);
    pcore.tlb_shootdown_gen.store(sat_base, .release);
    pcore.getTlbAckGen(pcore.this()).store(sat_base, .release);
    dispatch.invalidateRemoteStage2TlbsWith(MockDispOps);
    ziguard.assert(
        pcore.tlb_shootdown_gen.load(.acquire) == std.math.maxInt(u64) and
            pcore.getTlbAckGen(pcore.this()).load(.acquire) ==
                std.math.maxInt(u64),
        "INV-DSP-003: nextShootdownGen saturates at maxInt(u64)",
    );
    pcore.online_core_count.store(3, .release);

    // 3. Local shootdown wrappers & proof-mode remote shootdown witness.
    pcore.this().storeActiveVcore(null);
    pcore.this().gstage_dirty = false;
    pcore.getTlbAckGen(pcore.this()).store(std.math.maxInt(u64), .release);
    ziguard.assert(
        !dispatch.serviceLocalStage2ShootdownChecked() and
            !dispatch.acknowledgeCoreShootdownChecked(pcore.this()),
        "INV-DSP-003: up-to-date local shootdown wrappers return false",
    );
    dispatch.serviceLocalStage2Shootdown();
    dispatch.acknowledgeCoreShootdown(pcore.this());

    const witness_before = hal.proof.state.remote_shootdown_count;
    dispatch.invalidateRemoteStage2Tlbs();
    ziguard.assert(
        hal.proof.state.remote_shootdown_count == witness_before + 1,
        "INV-DSP-003: proof wrapper notifies HAL shootdown witness",
    );

    pcore.core_table[35 % pcore.TABLE_ROWS].dynamic_head = null;
    ziguard.cover(need_flush and riscv.hasHExtension());
    ziguard.cover(need_flush and !riscv.hasHExtension());
    ziguard.cover(!need_flush);
    ziguard.cover(init_dirty and prev_ack > tgen);
    ziguard.cover(sat_start and !c1_parked);
    ziguard.cover(!sat_start and !c1_parked and c35_emu);
    ziguard.cover(lock_contended and !c1_parked);
    hal.proof.assertQuiescent();
}
