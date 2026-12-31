// Fatal exception diagnostics and unrecoverable guest crash handling.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const debug = @import("../../../../../core/debug.zig");
const riscv = @import("../mod.zig");
const xint = @import("../xint.zig");
const pcore = @import("../../../../../core/pcore.zig");
const vcore = @import("../../../../../core/vcore.zig");
const sbi = @import("../../../../../core/sbi.zig");
const scheduler = @import("../../../../../core/scheduler.zig");

var fatal_exception_active = std.atomic.Value(bool).init(false);
var cpu_in_fatal = std.mem.zeroes([pcore.MAX_SYSTEM_CORES]bool);

/// Containment action for an unreflectable guest vCPU crash.
pub const CrashAction = enum {
    terminate_child_and_schedule,
    terminate_or_restart_root,
    escalate_fatal,
};

/// Containment and host-halt action for a fatal M-mode or guest trap.
pub const FatalAction = enum {
    terminate_child_and_schedule,
    terminate_or_restart_root,
    halt_hypervisor,
    terminate_passthrough_root_and_halt,
    halt_no_vcore,
};

/// Outcome of acquiring the per-core recursion & global fatal-dump guard.
pub const FatalGuardOutcome = enum {
    acquired,
    recursive_on_cpu,
    held_by_other_cpu,
};

/// Pure blast-radius policy for unreflectable guest crashes: non-passthrough
/// guests are always isolated without escalating to host-fatal halt paths.
pub fn classifyGuestCrash(
    has_host_passthrough: bool,
    is_active_root: bool,
) CrashAction {
    if (!has_host_passthrough) {
        return if (is_active_root)
            .terminate_or_restart_root
        else
            .terminate_child_and_schedule;
    }
    return .escalate_fatal;
}

/// Pure blast-radius policy for `fatalException`: guarantees non-passthrough
/// guest crashes never halt the hypervisor, while M-mode traps always halt.
pub fn classifyFatalTrap(
    privilege_mode: riscv.PrivilegeMode,
    has_active_vcore: bool,
    has_host_passthrough: bool,
    is_active_root: bool,
) FatalAction {
    if (privilege_mode == .machine) return .halt_hypervisor;
    if (!has_active_vcore) return .halt_no_vcore;
    if (!has_host_passthrough) {
        return if (is_active_root)
            .terminate_or_restart_root
        else
            .terminate_child_and_schedule;
    }
    return .terminate_passthrough_root_and_halt;
}

/// Enforces per-hart recursion detection and single-hart mutual exclusion for
/// the fatal diagnostic console dump path.
pub fn enterFatalGuard(cpu_id: usize) FatalGuardOutcome {
    if (cpu_id < cpu_in_fatal.len) {
        if (cpu_in_fatal[cpu_id]) return .recursive_on_cpu;
        cpu_in_fatal[cpu_id] = true;
    }
    if (fatal_exception_active.swap(true, .seq_cst)) {
        return .held_by_other_cpu;
    }
    return .acquired;
}

/// Handles a guest vCPU crash that could not be reflected to S/VS-mode.
pub fn handleGuestCrash(
    vc: *vcore.VirtualCore,
    irq: xint.IRQ,
    context: *riscv.ThreadContext,
) void {
    const g = vc.getGuest();
    switch (classifyGuestCrash(g.hasHostPassthrough(), g.isActiveRoot())) {
        .terminate_or_restart_root => sbi.terminateOrRestart(g, 1),
        .terminate_child_and_schedule => {
            g.terminateWithCode(1);
            scheduler.schedule();
        },
        .escalate_fatal => fatalException(irq, context),
    }
}

/// Handle an unrecoverable exception in M-mode or an unhandled guest crash.
pub fn fatalException(
    irq: xint.IRQ,
    context: ?*riscv.ThreadContext,
) void {
    const pcpu = pcore.this();
    const active_vc: ?*vcore.VirtualCore =
        if (pcpu.loadActiveVcore()) |vc_raw|
            @ptrCast(@alignCast(vc_raw))
        else
            null;
    const has_pt = if (active_vc) |vc|
        vc.getGuest().hasHostPassthrough()
    else
        false;
    const is_root = if (active_vc) |vc|
        vc.getGuest().isActiveRoot()
    else
        false;

    const action = classifyFatalTrap(
        irq.privilege_mode,
        active_vc != null,
        has_pt,
        is_root,
    );
    switch (action) {
        .terminate_child_and_schedule, .terminate_or_restart_root => {
            const g = active_vc.?.getGuest();
            debug.printf(
                "\nChild guest VM (ID {}) crashed at PC 0x{x} " ++
                    "(cause: {s}, MTVAL: 0x{x}). Terminating subtree.\n",
                .{
                    g.id,
                    irq.pc,
                    @tagName(irq.cause),
                    riscv.readMtval(),
                },
            );
            if (action == .terminate_or_restart_root) {
                sbi.terminateOrRestart(g, 1);
            } else {
                g.terminateWithCode(1);
                scheduler.schedule();
            }
            return;
        },
        else => {},
    }

    switch (enterFatalGuard(pcpu.cpu_core_id)) {
        .recursive_on_cpu => {
            const rec_msg = "\n!REC!\n";
            for (rec_msg) |ch| debug.hw_putchar(ch);
            while (true) {}
        },
        .held_by_other_cpu => while (true) {},
        .acquired => {},
    }

    debug.releaseLocksForCrash();
    debug.printf("\nBug! Fatal exception\n", .{});
    debug.printf(
        "Cause: {s} (0x{x})\n",
        .{ @tagName(irq.cause), @backingInt(irq.cause) },
    );
    debug.printf("Privilege: {s}\n", .{@tagName(irq.privilege_mode)});
    debug.printf("PC: 0x{x}, SP: 0x{x}\n", .{ irq.pc, irq.sp });
    debug.printf(
        "MTVAL2: 0x{x}, HTVAL: 0x{x}, MTVAL: 0x{x}\n",
        .{ riscv.readMtval2(), riscv.readHtval(), riscv.readMtval() },
    );

    if (context) |ctx| {
        debug.printf("Registers:\n", .{});
        debug.printf(
            " ra: 0x{x}, gp: 0x{x}, tp: 0x{x}\n",
            .{ ctx[1], ctx[3], ctx[4] },
        );
        debug.printf(
            " t0: 0x{x}, t1: 0x{x}, t2: 0x{x}\n",
            .{ ctx[5], ctx[6], ctx[7] },
        );
        debug.printf(" s0/fp: 0x{x}, s1: 0x{x}\n", .{ ctx[8], ctx[9] });
        debug.printf(
            " a0: 0x{x}, a1: 0x{x}, a2: 0x{x}, a3: 0x{x}\n",
            .{ ctx[10], ctx[11], ctx[12], ctx[13] },
        );
        debug.printf(
            " a4: 0x{x}, a5: 0x{x}, a6: 0x{x}, a7: 0x{x}\n",
            .{ ctx[14], ctx[15], ctx[16], ctx[17] },
        );
        debug.printf(
            " s2-s11: 0x{x} 0x{x} 0x{x} 0x{x} 0x{x} " ++
                "0x{x} 0x{x} 0x{x} 0x{x} 0x{x}\n",
            .{
                ctx[18], ctx[19], ctx[20], ctx[21], ctx[22],
                ctx[23], ctx[24], ctx[25], ctx[26], ctx[27],
            },
        );
        debug.printf(
            " t3-t6: 0x{x} 0x{x} 0x{x} 0x{x}\n",
            .{ ctx[28], ctx[29], ctx[30], ctx[31] },
        );
    }

    switch (action) {
        .halt_hypervisor => {
            debug.printf("Hypervisor crashed. Halting.\n", .{});
            pcore.parkOtherCores();
            while (true) {
                riscv.pause();
            }
        },
        .terminate_passthrough_root_and_halt => {
            debug.printf(
                "Guest environment crashed. Terminating subtree.\n",
                .{},
            );
            sbi.terminateOrRestart(active_vc.?.getGuest(), 1);
            debug.printf("Root VM crashed. Halting host.\n", .{});
            pcore.parkOtherCores();
            while (true) {
                riscv.pause();
            }
        },
        .halt_no_vcore => {
            debug.printf(
                "No active vcore found for guest crash. Halting.\n",
                .{},
            );
            pcore.parkOtherCores();
            while (true) {
                riscv.pause();
            }
        },
        .terminate_child_and_schedule, .terminate_or_restart_root => {},
    }
}

test "fatal: crash containment classification and recursion guard" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    defer {
        fatal_exception_active.store(false, .seq_cst);
        cpu_in_fatal = std.mem.zeroes([pcore.MAX_SYSTEM_CORES]bool);
    }
    try t.expectEqual(
        CrashAction.terminate_child_and_schedule,
        classifyGuestCrash(false, false),
    );
    try t.expectEqual(
        CrashAction.terminate_or_restart_root,
        classifyGuestCrash(false, true),
    );
    try t.expectEqual(
        CrashAction.escalate_fatal,
        classifyGuestCrash(true, true),
    );
    try t.expectEqual(
        FatalAction.halt_hypervisor,
        classifyFatalTrap(.machine, true, false, false),
    );
    try t.expectEqual(
        FatalAction.terminate_child_and_schedule,
        classifyFatalTrap(.supervisor, true, false, false),
    );
    try t.expectEqual(FatalGuardOutcome.acquired, enterFatalGuard(0));
    try t.expectEqual(FatalGuardOutcome.recursive_on_cpu, enterFatalGuard(0));
    try t.expectEqual(FatalGuardOutcome.held_by_other_cpu, enterFatalGuard(1));
}
