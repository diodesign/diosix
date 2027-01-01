// Formal verification proofs for VirtualCore scheduler ordering, native/
// emulated initialization, register scrubbing, WFI wake state machine,
// VSEIP/fence draining, reset, and DSX-073 zeroizing teardown
// (`hypervisor/core/vcore.zig`, INV-VCR-001..004).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const guest = hv.guest;
const vcore = hv.vcore;
const vm = @import("vcore/mock.zig");
const MockVcoreOps = vm.MockVcoreOps;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_vcore_order_init_and_accessors() void {
    hal.proof.initHavoc();
    const gp = vm.fakeGuestPtr();

    // 1. Strict total order properties of compareSchedulerVcores.
    var vcs: [3]vcore.VirtualCore = undefined;
    for (0..3) |i| {
        vcs[i] = vcore.VirtualCore.initRaw(
            ziguard.any(u8),
            gp,
            ziguard.any(u8),
            .riscv64,
            0,
            0x8000_0000,
            0x9000_0000,
            .normal,
        );
        vcs[i].vruntime = ziguard.any(u64);
    }

    const c00 = vcore.compareSchedulerVcores(&vcs[0], &vcs[0]);
    const c01 = vcore.compareSchedulerVcores(&vcs[0], &vcs[1]);
    const c10 = vcore.compareSchedulerVcores(&vcs[1], &vcs[0]);
    const c12 = vcore.compareSchedulerVcores(&vcs[1], &vcs[2]);
    const c02 = vcore.compareSchedulerVcores(&vcs[0], &vcs[2]);
    ziguard.assert(
        c00 == 0 and c01 != 0 and c01 == -c10,
        "INV-VCR-001: compareSchedulerVcores is irreflexive & antisymmetric",
    );
    if (c01 < 0 and c12 < 0) {
        ziguard.assert(
            c02 < 0,
            "INV-VCR-001: compareSchedulerVcores is strictly transitive",
        );
    }
    if (vcs[0].vruntime < vcs[1].vruntime) {
        ziguard.assert(
            c01 == -1,
            "INV-VCR-001: lower vruntime strictly orders first",
        );
    }

    // 2. Native vs emulated initialization, FS dirty bit, and GPR scrubbing.
    const is_native = ziguard.any(bool);
    const is_high = ziguard.any(bool);
    const fs_sup = ziguard.any(bool);
    riscv.riscv_guest_fs_supported = fs_sup;
    const id: usize = ziguard.any(u16);
    const gid: usize = ziguard.any(u16);
    const hgatp: u64 = ziguard.any(u64);
    const entry: usize = ziguard.any(usize);
    const dtb: usize = ziguard.any(usize);

    var vc = vcore.VirtualCore.initRaw(
        id,
        gp,
        gid,
        if (is_native) .riscv64 else .riscv32,
        hgatp,
        entry,
        dtb,
        if (is_high) .high else .normal,
    );
    const exp_weight = if (is_high) vcore.WEIGHT_HIGH else vcore.WEIGHT_NORMAL;
    ziguard.assert(
        vc.weight == exp_weight and
            vc.getState() == .stopped and vc.getGuest() == gp and
            vc.getRunningCpu() == null and vc.getBlockedCpu() == null and
            !vc.isInRunTree(),
        "INV-VCR-002: initRaw sets weight, stopped state, & clean links",
    );

    if (is_native) {
        const exp_fs: u64 = if (fs_sup) riscv.MSTATUS.FS_DIRTY else 0;
        const exp_mstatus: u64 = riscv.MSTATUS.MPP_SUPERVISOR |
            riscv.MSTATUS.MPIE | riscv.MSTATUS.MPV | exp_fs;
        const exp_hstatus: u64 = riscv.HSTATUS.SPV | riscv.HSTATUS.SPVP;
        const exp_vsstatus: u64 = riscv.SSTATUS.SPIE | exp_fs;
        const exp_vsenvcfg: u64 = riscv.ENVCFG.STCE |
            riscv.ENVCFG.CACHE_OPS_ALL;
        const m = vc.getNativeMachine();
        const gs = vc.getNativeGuestState();
        const ctx = vc.getNativeContext();
        ziguard.assert(
            vc.requiredExtensions() == riscv.IsaExtension.i and
                vc.getNativeSiselect().* == 0 and
                m.mepc == entry and m.hgatp == hgatp and m.hvip == 0 and
                m.mstatus == exp_mstatus and m.hstatus == exp_hstatus and
                m.hedeleg == vcore.HEDELEG_GUEST_DELEGATE and
                m.hideleg == vcore.HIDELEG_VS_INTERRUPTS and
                gs.vsstatus == exp_vsstatus and
                gs.vsenvcfg == exp_vsenvcfg and
                gs.vstimecmp == riscv.TIMER_INFINITY and
                ctx[@backingInt(riscv.Register.a0)] == id and
                ctx[@backingInt(riscv.Register.a1)] == dtb,
            "INV-VCR-002: native init configures all CSRs and a0/a1 exact",
        );
        // Dirty GPRs, CSRs, FP, and vector state must be scrubbed.
        ctx[5] = 0xdead_beef;
        ctx[31] = 0x1234_5678;
        m.mstatus = 0;
        m.hstatus = 0;
        gs.vsstatus = 0;
        gs.vsenvcfg = 0;
        vc.fp_state.fregs[0] = 0xaaaa_bbbb;
        vc.fp_state.fcsr = 0x55;
        vc.vec_state.vregs[0] = 0xcc;
        vc.vec_state.vl = 32;
        vc.configureNativeStateRaw(hgatp, entry, dtb);
        ziguard.assert(
            ctx[5] == 0 and ctx[31] == 0 and
                m.mstatus == exp_mstatus and m.hstatus == exp_hstatus and
                m.hedeleg == vcore.HEDELEG_GUEST_DELEGATE and
                m.hideleg == vcore.HIDELEG_VS_INTERRUPTS and
                gs.vsstatus == exp_vsstatus and
                gs.vsenvcfg == exp_vsenvcfg and
                vc.fp_state.fregs[0] == 0 and vc.fp_state.fcsr == 0 and
                vc.vec_state.vregs[0] == 0 and vc.vec_state.vl == 0 and
                ctx[@backingInt(riscv.Register.a0)] == id and
                ctx[@backingInt(riscv.Register.a1)] == dtb,
            "INV-VCR-002: configureNativeStateRaw scrubs GPR/FP/vec & CSRs",
        );
    } else {
        ziguard.assert(
            vc.requiredExtensions() == 0 and
                vc.machine.mepc == 0 and
                vc.guest_state.vstimecmp == riscv.TIMER_INFINITY,
            "INV-VCR-002: emulated init zeros machine state & sets timer inf",
        );
    }

    // 3. Atomic state/CPU/tree accessors and NO_CPU sentinel handling.
    const st = ziguard.any(vcore.VirtualCoreState);
    vc.setState(st);
    vc.setRunningCpu(3);
    vc.setBlockedCpu(2);
    vc.setInRunTree(true);
    ziguard.assert(
        vc.getState() == st and vc.getRunningCpu() == 3 and
            vc.getBlockedCpu() == 2 and vc.isInRunTree(),
        "INV-VCR-002: accessors round-trip non-null values",
    );
    vc.setRunningCpu(null);
    vc.setBlockedCpu(null);
    vc.setInRunTree(false);
    ziguard.assert(
        vc.getRunningCpu() == null and vc.getBlockedCpu() == null and
            !vc.isInRunTree(),
        "INV-VCR-002: accessors map null <-> NO_CPU cleanly",
    );

    ziguard.cover(c01 < 0 and c12 < 0);
    ziguard.cover(is_native and fs_sup);
    ziguard.cover(!is_native and is_high);
    hal.proof.assertQuiescent();
}

pub export fn proof_vcore_wake_vseip_fences_and_reset() void {
    hal.proof.initHavoc();
    const gp = vm.fakeGuestPtr();
    vm.mv = .{};

    vm.mock_pcpu.cpu_core_id = 1;
    vm.mock_pcpu.blocked_lock.lock_value.store(0, .release);
    vm.mock_pcpu.blocked_queue.init();

    const is_native = ziguard.any(bool);
    var vc = vcore.VirtualCore.initRaw(
        7,
        gp,
        2,
        if (is_native) .riscv64 else .riscv32,
        0x1111,
        0x8000,
        0x9000,
        .normal,
    );

    // 1. tryWakeWith: at-most-once CAS, blocked_queue removal, NEVER resurrect
    //    .stopped, invalid guest -> .stopped, emulated virtual_time monotonic.
    const init_wfi = ziguard.any(bool);
    const init_state = ziguard.any(vcore.VirtualCoreState);
    const init_blocked_cpu = ziguard.any(bool);
    const init_vt: u64 = ziguard.any(u16);
    vm.mv.guest_valid = ziguard.any(bool);
    vm.mv.pcpu_known = ziguard.any(bool);
    vm.mv.host_time = ziguard.any(u16);

    vc.setState(init_state);
    vc.wfi_blocked = init_wfi;
    vc.virtual_time = init_vt;
    if (init_blocked_cpu) {
        vc.blocked_node = .{ .contents = @ptrCast(&vc) };
        vm.mock_pcpu.blocked_queue.pushEnd(&vc.blocked_node);
        vc.setBlockedCpu(1);
    }

    const woke = vc.tryWakeWith(MockVcoreOps);
    const woke_again = vc.tryWakeWith(MockVcoreOps);
    ziguard.assert(
        !woke_again,
        "INV-VCR-003: second tryWakeWith always returns false",
    );
    if (!init_wfi) {
        ziguard.assert(
            !woke and vc.getState() == init_state,
            "INV-VCR-003: tryWakeWith is no-op when wfi_blocked == false",
        );
    } else {
        ziguard.assert(
            !vc.wfi_blocked and vc.getBlockedCpu() == null,
            "INV-VCR-003: tryWakeWith clears wfi_blocked and blocked_cpu",
        );
        if (init_blocked_cpu and vm.mv.pcpu_known) {
            ziguard.assert(
                vm.mock_pcpu.blocked_queue.count() == 0,
                "INV-VCR-003: tryWakeWith unlinks node from blocked_queue",
            );
        }
        if (!vm.mv.guest_valid) {
            ziguard.assert(
                !woke and vc.getState() == .stopped,
                "INV-VCR-003: invalid guest transitions to .stopped on wake",
            );
        } else if (init_state == .stopped) {
            ziguard.assert(
                !woke and vc.getState() == .stopped,
                "INV-VCR-003: tryWakeWith NEVER resurrects a .stopped vCore",
            );
        } else {
            ziguard.assert(
                woke and vc.getState() == .ready,
                "INV-VCR-003: valid non-stopped vCore wakes to .ready",
            );
            if (!is_native) {
                ziguard.assert(
                    vc.virtual_time == @max(init_vt, vm.mv.host_time),
                    "INV-VCR-003: emulated virtual_time advances monotonically",
                );
            }
        }
    }

    // 2. drainPendingVseipWith: level vs edge trigger & H-ext CSR write.
    vm.mv.host_passthrough = ziguard.any(bool);
    const init_vseip = ziguard.any(bool);
    const init_hvip: u64 = ziguard.any(u16);
    vc.pending_vseip.store(init_vseip, .release);
    vc.machine.hvip = init_hvip;
    vc.drainPendingVseipWith(MockVcoreOps);
    if (!is_native) {
        ziguard.assert(
            vc.pending_vseip.load(.acquire) == init_vseip and
                vc.machine.hvip == init_hvip,
            "INV-VCR-003: drainPendingVseipWith is no-op on emulated vCore",
        );
    } else {
        const exp_rem = if (vm.mv.host_passthrough) init_vseip else false;
        const exp_hvip = if (init_vseip)
            (init_hvip | riscv.HVIP.VSEIP)
        else
            init_hvip;
        ziguard.assert(
            vc.pending_vseip.load(.acquire) == exp_rem and
                vc.machine.hvip == exp_hvip,
            "INV-VCR-003: VSEIP level/edge semantics and hvip fold exact",
        );
        if (init_vseip and riscv.hasHExtension()) {
            ziguard.assert(
                hal.proof.state.hvip == exp_hvip,
                "INV-VCR-003: H-ext drain writes hvip hardware CSR",
            );
        }
    }

    // 3. servicePendingGuestFencesWith: atomic consume & exact fence routing.
    const need_vvma = ziguard.any(bool);
    const need_fi = ziguard.any(bool);
    vc.pending_vfence.store(need_vvma, .release);
    vc.pending_fence_i.store(need_fi, .release);
    vc.servicePendingGuestFencesWith(MockVcoreOps);
    ziguard.assert(
        !vc.pending_vfence.load(.acquire) and
            !vc.pending_fence_i.load(.acquire),
        "INV-VCR-003: fence flags are atomically cleared",
    );
    if (!need_vvma and !need_fi) {
        ziguard.assert(
            vm.mv.emu_flush_calls == 0 and vm.mv.vvma_calls == 0 and
                vm.mv.fence_i_calls == 0,
            "INV-VCR-003: zero pending fences emits zero hardware flushes",
        );
    } else if (!is_native) {
        ziguard.assert(
            vm.mv.emu_flush_calls == 1 and vm.mv.vvma_calls == 0 and
                vm.mv.fence_i_calls == 0,
            "INV-VCR-003: emulated vCore flushes software TLB/cache once",
        );
    } else {
        ziguard.assert(
            vm.mv.emu_flush_calls == 0 and
                vm.mv.vvma_calls == @intFromBool(need_vvma) and
                vm.mv.fence_i_calls == @intFromBool(need_fi),
            "INV-VCR-003: native vCore dispatches exact vvma/fence.i",
        );
    }

    // 4. resetWith: scrubs GPRs, FP/vec, pending flags, & applies symbolic
    //    entry/dtb on both native and emulated vCores.
    if (is_native) {
        vc.getNativeSiselect().* = 0x55;
    } else {
        vc.exec_path.emulated.exit_count = 42;
        vc.exec_path.emulated.preempt_pending.store(true, .release);
    }
    vc.context[5] = 0xdead_beef;
    vc.context[31] = 0x1234_5678;
    vc.fp_state.fregs[0] = 0xaaaa_bbbb;
    vc.fp_state.fcsr = 0x55;
    vc.vec_state.vregs[0] = 0xcc;
    vc.vec_state.vl = 16;
    vc.pending_vseip.store(true, .release);
    vc.pending_vfence.store(true, .release);
    vc.pending_fence_i.store(true, .release);
    vc.pending_ipi = true;
    vc.runqueue_entered_at = 555;
    vc.wait_ticks = 999;
    vc.active_ticks = 888;
    vc.is_queued = true;
    vc.setInRunTree(true);
    vc.setRunningCpu(0);
    vm.mv.hgatp = 0x2222;
    const reset_entry = ziguard.any(usize);
    const reset_dtb = ziguard.any(usize);
    vc.resetWith(MockVcoreOps, reset_entry, reset_dtb);
    ziguard.assert(
        vc.getState() == .stopped and !vc.wfi_blocked and !vc.is_queued and
            !vc.isInRunTree() and vc.getRunningCpu() == null and
            vc.getBlockedCpu() == null and vc.runqueue_entered_at == 0 and
            vc.wait_ticks == 0 and vc.active_ticks == 0 and
            vc.virtual_time == 0 and !vc.pending_ipi and
            !vc.pending_vseip.load(.acquire) and
            !vc.pending_vfence.load(.acquire) and
            !vc.pending_fence_i.load(.acquire) and
            vc.context[5] == 0 and vc.context[31] == 0 and
            vc.fp_state.fregs[0] == 0 and vc.fp_state.fcsr == 0 and
            vc.vec_state.vregs[0] == 0 and vc.vec_state.vl == 0 and
            vm.mv.deinit_emu_calls == @intFromBool(!is_native),
        "INV-VCR-004: resetWith scrubs GPRs/FP/vec/pending & tears down emu",
    );
    if (is_native) {
        ziguard.assert(
            vc.getNativeSiselect().* == 0 and vc.machine.hgatp == 0x2222 and
                vc.machine.mepc == reset_entry and
                vc.context[@backingInt(riscv.Register.a0)] == 7 and
                vc.context[@backingInt(riscv.Register.a1)] == reset_dtb,
            "INV-VCR-004: native reset sets mepc/a0/a1, siselect, & hgatp",
        );
    } else {
        const emu = vc.exec_path.emulated;
        ziguard.assert(
            emu.entry == reset_entry and emu.dtb == reset_dtb and
                emu.exit_count == 0 and !emu.preempt_pending.load(.acquire),
            "INV-VCR-004: emulated reset sets entry/dtb & clears counters",
        );
    }

    ziguard.cover(init_wfi and init_state == .stopped and vm.mv.guest_valid);
    ziguard.cover(woke and is_native and vm.mv.host_passthrough and init_vseip);
    ziguard.cover(woke and !is_native and need_vvma);
    ziguard.cover(is_native and need_vvma and need_fi);
    hal.proof.assertQuiescent();
}
