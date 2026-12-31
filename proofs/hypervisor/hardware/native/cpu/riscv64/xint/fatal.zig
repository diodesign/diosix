// Formal verification proofs for fatal trap blast-radius containment and
// recursive/multi-hart fatal-dump mutual exclusion
// (`hypervisor/hardware/native/cpu/riscv64/xint/fatal.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const pcore = hv.pcore;
const riscv = hv.riscv;
const xint_fatal = hv.xint_fatal;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_fatal_blast_radius_containment() void {
    const has_pt = ziguard.any(bool);
    const is_root = ziguard.any(bool);
    const has_vc = ziguard.any(bool);
    const raw_priv = ziguard.anyRange(u2, 0, 3);
    const priv = std.enums.fromInt(riscv.PrivilegeMode, raw_priv) orelse .user;

    // 1. Guest crash containment: non-passthrough guests never escalate.
    const crash_act = xint_fatal.classifyGuestCrash(has_pt, is_root);
    if (!has_pt) {
        const want_crash: xint_fatal.CrashAction = if (is_root)
            .terminate_or_restart_root
        else
            .terminate_child_and_schedule;
        ziguard.assert(
            crash_act == want_crash and crash_act != .escalate_fatal,
            "INV-TRP-007: non-passthrough guest crash never escalates to fatal",
        );
    } else {
        ziguard.assert(
            crash_act == .escalate_fatal,
            "INV-TRP-007: passthrough guest crash escalates to fatalException",
        );
    }

    // 2. Fatal trap blast-radius isolation across all privilege & guest modes.
    const fatal_act = xint_fatal.classifyFatalTrap(
        priv,
        has_vc,
        has_pt,
        is_root,
    );
    if (priv == .machine) {
        ziguard.assert(
            fatal_act == .halt_hypervisor,
            "INV-TRP-007: M-mode fatal trap unconditionally halts hypervisor",
        );
    } else if (!has_vc) {
        ziguard.assert(
            fatal_act == .halt_no_vcore,
            "INV-TRP-007: orphan guest trap without active vCore halts host",
        );
    } else if (!has_pt) {
        const want_fatal: xint_fatal.FatalAction = if (is_root)
            .terminate_or_restart_root
        else
            .terminate_child_and_schedule;
        ziguard.assert(
            fatal_act == want_fatal,
            "INV-TRP-007: non-passthrough guest crash never halts hypervisor",
        );
    } else {
        ziguard.assert(
            fatal_act == .terminate_passthrough_root_and_halt,
            "INV-TRP-007: passthrough root crash tears down subtree and halts",
        );
    }

    ziguard.cover(crash_act == .terminate_child_and_schedule);
    ziguard.cover(crash_act == .terminate_or_restart_root);
    ziguard.cover(crash_act == .escalate_fatal);
    ziguard.cover(fatal_act == .halt_hypervisor);
    ziguard.cover(fatal_act == .halt_no_vcore);
    ziguard.cover(fatal_act == .terminate_child_and_schedule);
    ziguard.cover(fatal_act == .terminate_or_restart_root);
    ziguard.cover(fatal_act == .terminate_passthrough_root_and_halt);
}

pub export fn proof_fatal_guard_exclusion_and_recursion() void {
    const cpu_a = ziguard.any(usize);
    const cpu_b = ziguard.any(usize);

    const r1 = xint_fatal.enterFatalGuard(cpu_a);
    ziguard.assert(
        r1 == .acquired,
        "INV-TRP-008: first hart entering fatal guard always acquires safely",
    );

    const r2 = xint_fatal.enterFatalGuard(cpu_b);
    ziguard.assert(
        r2 != .acquired,
        "INV-TRP-008: fatal guard enforces strict single-hart mutual exclusion",
    );

    const same_in_bounds = cpu_a == cpu_b and cpu_a < pcore.MAX_SYSTEM_CORES;
    if (same_in_bounds) {
        ziguard.assert(
            r2 == .recursive_on_cpu,
            "INV-TRP-008: same in-bounds hart triggers recursive_on_cpu trap",
        );
    } else {
        ziguard.assert(
            r2 == .held_by_other_cpu,
            "INV-TRP-008: distinct or OOB hart sees held_by_other_cpu safely",
        );
    }

    ziguard.cover(same_in_bounds);
    ziguard.cover(cpu_a != cpu_b and cpu_a < pcore.MAX_SYSTEM_CORES and
        cpu_b < pcore.MAX_SYSTEM_CORES);
    ziguard.cover(cpu_a >= pcore.MAX_SYSTEM_CORES);
    ziguard.cover(cpu_b >= pcore.MAX_SYSTEM_CORES);
}
