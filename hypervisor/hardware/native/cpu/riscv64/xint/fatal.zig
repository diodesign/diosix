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

/// Handles a guest vCPU crash that could not be reflected to S/VS-mode.
pub fn handleGuestCrash(
    vc: *vcore.VirtualCore,
    irq: xint.IRQ,
    context: *riscv.ThreadContext,
) void {
    const g = vc.getGuest();
    if (!g.hasHostPassthrough()) {
        if (g.isActiveRoot()) {
            sbi.terminateOrRestart(g, 1);
        } else {
            g.terminateWithCode(1);
            scheduler.schedule();
        }
        return;
    }
    fatalException(irq, context);
}

/// Handle an unrecoverable exception in M-mode or an unhandled guest crash.
pub fn fatalException(
    irq: xint.IRQ,
    context: ?*riscv.ThreadContext,
) void {
    if (irq.privilege_mode != .machine) {
        const pcpu = pcore.this();
        if (pcpu.loadActiveVcore()) |vc_raw| {
            const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));
            const g = vc.getGuest();
            if (!g.hasHostPassthrough()) {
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
                if (g.isActiveRoot()) {
                    sbi.terminateOrRestart(g, 1);
                } else {
                    g.terminateWithCode(1);
                    scheduler.schedule();
                }
                return;
            }
        }
    }

    const cpu_id = pcore.this().cpu_core_id;
    if (cpu_id < cpu_in_fatal.len) {
        if (cpu_in_fatal[cpu_id]) {
            const rec_msg = "\n!REC!\n";
            for (rec_msg) |ch| debug.hw_putchar(ch);
            while (true) {}
        }
        cpu_in_fatal[cpu_id] = true;
    }

    if (fatal_exception_active.swap(true, .seq_cst)) {
        while (true) {}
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

    if (irq.privilege_mode == .machine) {
        debug.printf("Hypervisor crashed. Halting.\n", .{});
        pcore.parkOtherCores();
        while (true) {
            riscv.pause();
        }
    } else {
        debug.printf("Guest environment crashed. Terminating subtree.\n", .{});
        const pcpu = pcore.this();
        if (pcpu.loadActiveVcore()) |vc_raw| {
            const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));
            const g = vc.getGuest();
            sbi.terminateOrRestart(g, 1);
            if (g.hasHostPassthrough()) {
                debug.printf("Root VM crashed. Halting host.\n", .{});
                pcore.parkOtherCores();
                while (true) {
                    riscv.pause();
                }
            }
        } else {
            debug.printf(
                "No active vcore found for guest crash. Halting.\n",
                .{},
            );
            pcore.parkOtherCores();
            while (true) {
                riscv.pause();
            }
        }
    }
}
