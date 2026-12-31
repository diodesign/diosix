// Exception handling, G-stage fault dispatch, and guest reflection on RISC-V.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const emulation = @import("emulation");
const debug = @import("../../../../../core/debug.zig");
const hal = @import("../../../../../core/hal.zig");
const interface = @import("interface").riscv;
const riscv = @import("../mod.zig");
const sv39x4 = @import("../sv39x4.zig");
const xint = @import("../xint.zig");
const csr_emu = @import("csr.zig");
const mmio_emu = @import("mmio.zig");
const fatal = @import("fatal.zig");
const pcore = @import("../../../../../core/pcore.zig");
const vcore = @import("../../../../../core/vcore.zig");
const guest_mod = @import("../../../../../core/guest.zig");
const sbi = @import("../../../../../core/sbi.zig");
const charter = @import("../../../../../core/sbi/charter.zig");
const scheduler = @import("../../../../../core/scheduler.zig");

pub const fatalException = fatal.fatalException;
pub const handleGuestCrash = fatal.handleGuestCrash;

const STVEC_MODE_MASK: usize = 0b11;

/// Handle a synchronous exception trapped to M-mode.
pub fn handleException(irq: xint.IRQ, context: *riscv.ThreadContext) void {
    if (irq.privilege_mode == .machine) {
        if (irq.irq_type == .exception and
            irq.cause != .machine_environment_call)
        {
            fatalException(irq, context);
            return;
        }
    }

    switch (irq.cause) {
        .illegal_instruction, .virtual_instruction => {
            const pcpu = pcore.this();
            const vc_raw = pcpu.loadActiveVcore() orelse {
                fatalException(irq, context);
                return;
            };
            const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));

            const instr: usize = blk: {
                if (irq.val != 0) break :blk irq.val;
                if (riscv.hasHExtension()) {
                    break :blk csr_emu.fetchGuestInstruction(irq.pc);
                }
                break :blk 0;
            };

            if (csr_emu.emulateInstruction(
                vc,
                instr,
                context,
                irq.privilege_mode,
            ) == .handled) {
                return;
            }

            var reflect_irq = irq;
            reflect_irq.val = instr;
            reflectExceptionToGuest(vc, reflect_irq) catch |err| {
                debug.printf("Reflection failed: {s}\n", .{@errorName(err)});
                handleGuestCrash(vc, irq, context);
            };
        },
        .machine_environment_call,
        .supervisor_environment_call,
        .virtual_supervisor_environment_call,
        => {
            const pcpu = pcore.this();
            if (pcpu.loadActiveVcore()) |vc_raw| {
                const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));
                if (vc.exec_path == .emulated) {
                    vc.getNativeMachine().mepc += riscv.Instr.INSN_SIZE_BYTES;
                    scheduler.schedule();
                } else if (irq.cause == .machine_environment_call) {
                    debug.printf(
                        "Unhandled M-mode ecall from native guest\n",
                        .{},
                    );
                    handleGuestCrash(vc, irq, context);
                } else {
                    sbi.handle(vc, context);
                }
            }
        },
        .guest_instruction_page_fault,
        .guest_load_page_fault,
        .guest_store_page_fault,
        => {
            if (irq.irq_type == .exception) {
                handleGuestPageFault(irq, context);
            }
        },
        else => {
            if (irq.irq_type == .exception) {
                const pcpu = pcore.this();
                if (pcpu.loadActiveVcore()) |vc_raw| {
                    const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));
                    reflectExceptionToGuest(vc, irq) catch |err| {
                        debug.printf(
                            "Reflection failed: {s}\n",
                            .{@errorName(err)},
                        );
                        handleGuestCrash(vc, irq, context);
                    };
                } else {
                    fatalException(irq, context);
                }
            }
        },
    }
}

fn reflectAccessFault(
    vc: *vcore.VirtualCore,
    irq: xint.IRQ,
    context: *riscv.ThreadContext,
) void {
    var access_irq = irq;
    access_irq.cause = switch (irq.cause) {
        .guest_instruction_page_fault => .instruction_access,
        .guest_load_page_fault => .load_access,
        .guest_store_page_fault => .store_access,
        else => .load_access,
    };
    reflectExceptionToGuest(vc, access_irq) catch {
        handleGuestCrash(vc, irq, context);
    };
}

pub fn requiredStage2Perm(cause: riscv.Cause) u64 {
    return switch (cause) {
        .guest_instruction_page_fault => sv39x4.PTEFlags.execute,
        .guest_load_page_fault => sv39x4.PTEFlags.read,
        .guest_store_page_fault => sv39x4.PTEFlags.write,
        else => 0,
    };
}

fn resolveGuestSpaceFault(
    g: *guest_mod.Guest,
    gpa: usize,
    req_perm: u64,
    allow_megapage: bool,
) !usize {
    const s = g.space.lock.lock();
    defer g.space.lock.unlock(s);
    if (g.space.mode != .h_paging) return error.NotSupported;
    const pt = &(g.space.paging orelse return error.NotSupported);
    if (pt.walkLeaf(gpa)) |leaf| {
        if ((leaf.pte & sv39x4.PTEFlags.valid) != 0) {
            if (req_perm != 0 and (leaf.pte & req_perm) != req_perm) {
                return error.AccessDenied;
            }
            return 0;
        }
    } else |_| {}
    return pt.resolveFaultPagesWithPolicy(
        gpa,
        g.space.is_trusted,
        g.hasHostPassthrough(),
        req_perm,
        allow_megapage,
    );
}

fn handleGuestPageFault(irq: xint.IRQ, context: *riscv.ThreadContext) void {
    const pcpu = pcore.this();
    const vc_raw = pcpu.loadActiveVcore() orelse return;
    const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));

    if (!riscv.hasHExtension()) {
        var reflected_irq = irq;
        reflected_irq.cause = switch (irq.cause) {
            .guest_instruction_page_fault => .instruction_page_fault,
            .guest_load_page_fault => .load_page_fault,
            .guest_store_page_fault => .store_page_fault,
            else => irq.cause,
        };
        reflectExceptionToGuest(vc, reflected_irq) catch |err| {
            debug.printf("Reflection failed: {s}\n", .{@errorName(err)});
            handleGuestCrash(vc, irq, context);
        };
        return;
    }

    // Use mtval2 exclusively for G-stage faults so a stale htval cannot
    // misdirect faults at GPA 0x0.
    const gpa = riscv.readMtval2() << interface.HTVAL_GPA_SHIFT;
    const g = vc.getGuest();
    if (!g.hasHostPassthrough() and
        mmio_emu.emulateStage2MmioFault(vc, irq, gpa, context, 0))
    {
        _ = @atomicRmw(u64, &g.quotas.mmio_traps, .Add, 1, .monotonic);
        return;
    }

    const is_virtual_mmio = !g.hasHostPassthrough() and blk: {
        const g32 = std.math.cast(u32, gpa) orelse break :blk false;
        break :blk emulation.Bus.isMmioAddr(g32);
    };
    if (is_virtual_mmio) {
        reflectAccessFault(vc, irq, context);
        return;
    }

    _ = @atomicRmw(u64, &g.quotas.stage2_faults, .Add, 1, .monotonic);
    const is_anon_dram = (g.space.base_hpa == 0 and
        gpa >= g.space.base_gpa and
        (gpa - g.space.base_gpa) < g.space.range_size);
    const was_unmapped = is_anon_dram and
        ((g.space.translateGPA(gpa) catch null) == null);

    var reserved: usize = 0;
    if (was_unmapped) {
        if (g.tryReserveRamQuota(sv39x4.MEGAPAGE_PAGES)) {
            reserved = sv39x4.MEGAPAGE_PAGES;
        } else if (g.tryReserveRamQuota(1)) {
            reserved = 1;
        } else {
            debug.printf("Fault: GPA 0x{x} exceeded guest RAM quota\n", .{gpa});
            g.onMemoryPoolExhausted();
            if (!g.hasHostPassthrough()) {
                scheduler.schedule();
                return;
            }
        }
    }

    const req_perm = requiredStage2Perm(irq.cause);
    const allow_2m = (reserved == sv39x4.MEGAPAGE_PAGES);
    const mapped_pages = resolveGuestSpaceFault(
        g,
        gpa,
        req_perm,
        allow_2m,
    ) catch |err| {
        if (reserved > 0) g.releaseQuota(reserved, 0);
        if (err == error.OutOfMemory) {
            g.onMemoryPoolExhausted();
            if (!g.hasHostPassthrough()) {
                scheduler.schedule();
                return;
            }
        }
        if (!g.hasHostPassthrough()) {
            const is_sealed_steward =
                (g.loadSteward() or g.loadStandbyRoot()) and
                charter.isCharterSealed();
            if (is_sealed_steward) {
                reflectAccessFault(vc, irq, context);
                return;
            }
            debug.printf(
                "Fault: Guest VM (ID {}, CID {}) faulted GPA 0x{x} " ++
                    "({s}; range 0x{x}..0x{x}).\n",
                .{
                    g.id,
                    g.local_cid,
                    gpa,
                    @errorName(err),
                    g.space.base_gpa,
                    g.space.base_gpa +| g.space.range_size,
                },
            );
            if (g.isActiveRoot()) {
                sbi.terminateOrRestart(g, 1);
            } else {
                guest_mod.tripwire_mod.recordSecurityTrap(
                    g,
                    .stage2_guard_fault,
                    0,
                    gpa,
                    true,
                );
                g.terminateWithCode(1);
                scheduler.schedule();
            }
            return;
        }
        debug.printf(
            "Fault: GPA 0x{x} resolution failed: {s}\n",
            .{ gpa, @errorName(err) },
        );
        reflectAccessFault(vc, irq, context);
        return;
    };

    if (reserved > 0) {
        if (mapped_pages < reserved) {
            g.releaseQuota(reserved - mapped_pages, 0);
        } else if (mapped_pages > reserved) {
            g.consumeQuota(mapped_pages - reserved, 0);
        }
    } else if (was_unmapped and mapped_pages > 0) {
        g.consumeQuota(mapped_pages, 0);
    }

    if (g.vmid != 0 and hal.getHgatpVmidMax() > 0) {
        if (mapped_pages > 1) {
            riscv.hfenceGvmaVmid(g.vmid);
        } else {
            riscv.hfenceGvmaGpaVmid(gpa, g.vmid);
        }
    } else {
        riscv.hfenceGvma();
    }
}

/// Updates native `MachineState` and `GuestState` to reflect a synchronous
/// exception to guest supervisor (VS/S-mode), failing closed on NULL `vstvec`.
pub fn reflectExceptionToNativeState(
    ms: *riscv.MachineState,
    gs: *riscv.GuestState,
    irq: xint.IRQ,
) error{InvalidAddress}!void {
    gs.vsepc = irq.pc;
    // Virtual instruction exceptions (cause 22) must be reflected to the
    // guest as illegal instruction (cause 2) per the RISC-V H-extension spec.
    gs.vscause = if (irq.cause == .virtual_instruction)
        @backingInt(riscv.Cause.illegal_instruction)
    else
        @backingInt(irq.cause);
    gs.vstval = irq.val;

    // Update VSSTATUS/SSTATUS: SPP = prev priv, SPIE = old SIE, SIE = 0.
    const sie_active = (gs.vsstatus & riscv.SSTATUS.SIE) != 0;
    gs.vsstatus &= ~@as(
        usize,
        riscv.SSTATUS.SIE | riscv.SSTATUS.SPIE | riscv.MSTATUS.SPP,
    );
    if (irq.privilege_mode == .supervisor) {
        gs.vsstatus |= riscv.MSTATUS.SPP;
    }
    if (sie_active) {
        gs.vsstatus |= riscv.SSTATUS.SPIE;
    }

    // Enter Supervisor mode (MPP = 1) on mret.
    ms.mstatus &= ~@as(usize, riscv.MSTATUS.MPP_MASK);
    ms.mstatus |= riscv.MSTATUS.MPP_SUPERVISOR;

    if (riscv.hasHExtension()) {
        ms.mstatus |= riscv.MSTATUS.MPV;
    }

    const base = gs.vstvec & ~STVEC_MODE_MASK;
    if (base == 0) {
        debug.printf(
            "FATAL: Reflecting exception to NULL vstvec — returning error.\n",
            .{},
        );
        return error.InvalidAddress;
    }

    // Synchronous exceptions always jump to the base address.
    ms.mepc = base;

    if (riscv.hasHExtension()) {
        ms.hstatus |= riscv.HSTATUS.SPV | riscv.HSTATUS.SPVP;
    }
}

/// Reflect a synchronous exception back to the guest supervisor (VS/S-mode).
pub fn reflectExceptionToGuest(
    vc: *vcore.VirtualCore,
    irq: xint.IRQ,
) !void {
    if (vc.exec_path == .emulated) {
        debug.printf(
            "FATAL: reflectExceptionToGuest called for emulated vCore! " ++
                "cause={}\n",
            .{irq.cause},
        );
        return error.EmulatedVCoreFault;
    }
    return reflectExceptionToNativeState(
        vc.getNativeMachine(),
        vc.getNativeGuestState(),
        irq,
    );
}

test "exception: reflectExceptionToGuest maps virtual_instruction" {
    _ = fatal;
    std.testing.refAllDecls(@This());
    _ = mmio_emu;
    riscv.initMockHardware();
    const physmem = @import("../../../../../core/physmem.zig");
    var phys_test = try physmem.initForTest(std.testing.allocator, 2048);
    defer phys_test.deinit();
    const g = try guest_mod.createGuest(
        std.testing.allocator,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g.deinit();
    var vc = vcore.VirtualCore.init(0, g, 0x80000000, 0x80001000, .normal);

    // NULL vstvec must return error without prematurely killing guest state.
    try std.testing.expectError(
        error.InvalidAddress,
        reflectExceptionToGuest(&vc, .{
            .severity = .fatal,
            .privilege_mode = .supervisor,
            .irq_type = .exception,
            .cause = .illegal_instruction,
            .pc = 0x80001000,
            .sp = 0x80009000,
            .val = 0,
        }),
    );
    try std.testing.expectEqual(guest_mod.GuestState.valid, g.loadState());

    vc.getNativeGuestState().vstvec = 0x80200001; // vectored mode bit set
    vc.getNativeGuestState().vsstatus = riscv.SSTATUS.SIE;

    const irq = xint.IRQ{
        .severity = .fatal,
        .privilege_mode = .supervisor,
        .irq_type = .exception,
        .cause = .virtual_instruction,
        .pc = 0x80001234,
        .sp = 0x80009000,
        .val = riscv.Instr.WFI,
    };

    try reflectExceptionToGuest(&vc, irq);
    const gs = vc.getNativeGuestState();
    try std.testing.expectEqual(@as(u64, 0x80001234), gs.vsepc);
    try std.testing.expectEqual(
        @as(u64, @backingInt(riscv.Cause.illegal_instruction)),
        gs.vscause,
    );
    try std.testing.expectEqual(@as(u64, riscv.Instr.WFI), gs.vstval);
    try std.testing.expectEqual(
        @as(u64, 0x80200000),
        vc.getNativeMachine().mepc,
    );
    try std.testing.expect((gs.vsstatus & riscv.SSTATUS.SIE) == 0);
    try std.testing.expect((gs.vsstatus & riscv.SSTATUS.SPIE) != 0);
}
