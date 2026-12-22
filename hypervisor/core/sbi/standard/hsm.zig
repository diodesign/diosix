// Standard RISC-V SBI Hart State Management (HSM) extension handler.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../../vcore.zig");
const scheduler = @import("../../scheduler.zig");
const pcore = @import("../../pcore.zig");
const glue = @import("../../emulation.zig");
const sbi_core = @import("../../sbi.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

const HSM_SUSPEND_NON_RETENTIVE_BIT: usize = 0x8000_0000;

fn hasPendingSuspendWakeup(vc: *vcore.VirtualCore) bool {
    if (@atomicLoad(bool, &vc.pending_ipi, .acquire)) return true;
    if (vc.pending_vseip.load(.acquire)) return true;
    if (vc.guest.pic.hasDeliverableIrqForHart(vc.id)) return true;
    if (vc.exec_path == .emulated) {
        if (vc.exec_path.emulated.vcpu) |v| {
            const mip_mask: u32 = @truncate(
                arch.MIP.SSIP | arch.MIP.STIP | arch.MIP.SEIP,
            );
            if ((v.getMip() & mip_mask) != 0) return true;
            const mtimecmp = if (vc.exec_path.emulated.engine) |eng|
                eng.bus.timer.getMtimecmp(vc.id)
            else
                riscv.TIMER_INFINITY;
            const guest_target: u64 = @min(v.vstimecmp, mtimecmp);
            if (guest_target != riscv.TIMER_INFINITY and
                v.readGuestTime() >= guest_target)
            {
                return true;
            }
        }
        return false;
    }
    if (vc.timer_scheduled and riscv.readTime() >= vc.timer_target) return true;
    const hvip = vc.getNativeMachine().hvip;
    const mask = riscv.HVIP.VSSIP | riscv.HVIP.VSTIP | riscv.HVIP.VSEIP;
    if ((hvip & mask) != 0) return true;
    return false;
}

fn handleHartSuspend(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    suspend_type: usize,
) void {
    if (vc.exec_path == .native) {
        vc.getNativeMachine().mepc += sbi_core.ECALL_INSTRUCTION_SIZE_BYTES;
    }
    if ((suspend_type & HSM_SUSPEND_NON_RETENTIVE_BIT) != 0) {
        if (vc.exec_path == .native) {
            riscv.writeMepc(vc.getNativeMachine().mepc);
        }
        sbi_core.setResult(vc, context, interface.ERR_NOT_SUPPORTED, 0);
        return;
    }
    if (suspend_type != 0) {
        if (vc.exec_path == .native) {
            riscv.writeMepc(vc.getNativeMachine().mepc);
        }
        sbi_core.setResult(vc, context, interface.ERR_INVALID_PARAM, 0);
        return;
    }

    sbi_core.setResult(vc, context, interface.SUCCESS, 0);
    if (hasPendingSuspendWakeup(vc)) {
        if (vc.exec_path == .native) {
            riscv.writeMepc(vc.getNativeMachine().mepc);
        }
        return;
    }

    const pc = pcore.this();
    {
        const bf = pc.blocked_lock.lock();
        defer pc.blocked_lock.unlock(bf);
        if (vc.getState() == .stopped or vc.getGuest().loadState() != .valid) {
            return;
        }
        vc.setState(.blocked);
        @atomicStore(u64, &vc.last_queued_time, riscv.readTime(), .release);
        vc.blocked_node.contents = @ptrCast(vc);
        pc.blocked_queue.pushEnd(&vc.blocked_node);
        vc.setBlockedCpu(pc.cpu_core_id);
        @atomicStore(bool, &vc.wfi_blocked, true, .seq_cst);
    }
    if (hasPendingSuspendWakeup(vc)) {
        if (vc.tryWake()) scheduler.queue(vc);
    }
    scheduler.yield(vc);
}

pub fn handleHSM(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    function: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    const g = vc.getGuest();
    switch (function) {
        interface.HSM.HART_START => {
            if ((a1 & 1) != 0) {
                sbi_core.setResult(
                    vc,
                    context,
                    interface.ERR_INVALID_ADDRESS,
                    0,
                );
                return;
            }
            const target_vc = g.findVcore(a0) orelse {
                sbi_core.setResult(vc, context, interface.ERR_INVALID_PARAM, 0);
                return;
            };
            // Atomically claim `.stopped -> .blocked` so concurrent HART_START
            // callers cannot race and corrupt target_vc state.
            if (@cmpxchgStrong(
                vcore.VirtualCoreState,
                &target_vc.state,
                .stopped,
                .blocked,
                .acq_rel,
                .acquire,
            ) != null) {
                sbi_core.setResult(
                    vc,
                    context,
                    interface.ERR_ALREADY_AVAILABLE,
                    0,
                );
                return;
            }
            if (g.loadState() != .valid) {
                target_vc.setState(.stopped);
                sbi_core.setResult(vc, context, interface.ERR_DENIED, 0);
                return;
            }
            if (target_vc.exec_path == .emulated) {
                target_vc.exec_path.emulated.entry = a1;
                if (target_vc.exec_path.emulated.vcpu == null) {
                    glue.init(target_vc) catch {
                        target_vc.setState(.stopped);
                        sbi_core.setResult(
                            vc,
                            context,
                            interface.ERR_FAILED,
                            0,
                        );
                        return;
                    };
                }
                if (target_vc.exec_path.emulated.vcpu) |tv| {
                    tv.pc = @truncate(a1);
                    tv.setReg(@backingInt(arch.Register.a0), a0);
                    tv.setReg(@backingInt(arch.Register.a1), a2);
                    tv.privilege_mode = arch.PRIV_SUPERVISOR;
                    tv.satp = 0;
                    tv.medeleg = 0xffff;
                    tv.mideleg = 0xffff;
                    tv.mstatus = (1 << riscv.SSTATUS.SPP_SHIFT) |
                        riscv.SSTATUS.SPIE;
                    tv.vstimecmp = riscv.TIMER_INFINITY;
                    tv.clearMipBit(sbi_core.MIP_STIP_BIT);
                    tv.clearMipBit(sbi_core.MIP_SSIP_BIT);
                    tv.running = true;
                }
            } else {
                target_vc.configureNativeState(a1, a2);
            }
            const queued = blk: {
                const ls = g.lifecycle_lock.lock();
                defer g.lifecycle_lock.unlock(ls);
                if (g.loadState() != .valid) {
                    target_vc.setState(.stopped);
                    break :blk false;
                }
                target_vc.setState(.ready);
                scheduler.queue(target_vc);
                break :blk true;
            };
            if (!queued) {
                sbi_core.setResult(vc, context, interface.ERR_DENIED, 0);
                return;
            }
            pcore.wakeIdleCores();
            sbi_core.setResult(vc, context, interface.SUCCESS, 0);
        },
        interface.HSM.HART_STOP => {
            if (vc.exec_path == .native) {
                vc.getNativeMachine().mepc +=
                    sbi_core.ECALL_INSTRUCTION_SIZE_BYTES;
            }
            sbi_core.setResult(vc, context, interface.SUCCESS, 0);
            vc.setState(.stopped);
            scheduler.yield(vc);
        },
        interface.HSM.HART_SUSPEND => handleHartSuspend(vc, context, a0),
        interface.HSM.HART_GET_STATUS => {
            if (g.findVcore(a0)) |target_vc| {
                const status: usize = switch (target_vc.getState()) {
                    .ready, .running => interface.HSM.STATUS_STARTED,
                    .blocked => interface.HSM.STATUS_SUSPENDED,
                    .stopped => interface.HSM.STATUS_STOPPED,
                };
                sbi_core.setResult(vc, context, interface.SUCCESS, status);
            } else {
                sbi_core.setResult(vc, context, interface.ERR_INVALID_PARAM, 0);
            }
        },
        else => sbi_core.setResult(vc, context, interface.ERR_NOT_SUPPORTED, 0),
    }
}

test "SBI Standard HSM status query & DSX-029 concurrent HART_START" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;
    const guest = @import("../../guest.zig");
    const physmem = @import("../../physmem.zig");
    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const g = try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer g.deinit();
    const vc = try g.addVcore(0, 0x8000_0000, 0, .normal, null);
    var ctx: riscv.ThreadContext = @splat(0);

    handleHSM(vc, &ctx, interface.HSM.HART_GET_STATUS, 0, 0, 0);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(
        interface.HSM.STATUS_STOPPED,
        ctx[@backingInt(arch.Register.a1)],
    );

    vc.setState(.ready);
    handleHSM(vc, &ctx, interface.HSM.HART_GET_STATUS, 0, 0, 0);
    try testing.expectEqual(
        interface.HSM.STATUS_STARTED,
        ctx[@backingInt(arch.Register.a1)],
    );

    // DSX-029: Concurrent HSM.HART_START on same stopped vCore allows exactly
    // one caller to succeed; the second gets ERR_ALREADY_AVAILABLE.
    scheduler.init();
    scheduler.initCpu();
    const vc1 = try g.addVcore(1, 0, 0, .normal, null);
    vc1.setState(.stopped);
    const Race = struct {
        start: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        ok_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
        busy_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
        vc0: *vcore.VirtualCore,
    };
    var race = Race{ .vc0 = vc };
    const Worker = struct {
        fn run(r: *Race) void {
            while (!r.start.load(.acquire)) std.atomic.spinLoopHint();
            var lctx: riscv.ThreadContext = @splat(0);
            handleHSM(
                r.vc0,
                &lctx,
                interface.HSM.HART_START,
                1,
                0x8020_0000,
                0,
            );
            const rc: isize = @bitCast(lctx[@backingInt(arch.Register.a0)]);
            if (rc == interface.SUCCESS) {
                _ = r.ok_count.fetchAdd(1, .acq_rel);
            } else if (rc == interface.ERR_ALREADY_AVAILABLE) {
                _ = r.busy_count.fetchAdd(1, .acq_rel);
            }
        }
    };
    const t1 = try std.Thread.spawn(.{}, Worker.run, .{&race});
    const t2 = try std.Thread.spawn(.{}, Worker.run, .{&race});
    race.start.store(true, .release);
    t1.join();
    t2.join();
    try testing.expectEqual(@as(u32, 1), race.ok_count.load(.acquire));
    try testing.expectEqual(@as(u32, 1), race.busy_count.load(.acquire));
    scheduler.dequeue(vc1);

    // GAP-014: HART_SUSPEND(0) uses WFI sleep path, reports STATUS_SUSPENDED,
    // and wakes cleanly via tryWake(); unknown/non-retentive types rejected.
    const not_sup: usize = @bitCast(interface.ERR_NOT_SUPPORTED);
    const inv_param: usize = @bitCast(interface.ERR_INVALID_PARAM);
    handleHSM(vc, &ctx, interface.HSM.HART_SUSPEND, 0x8000_0000, 0, 0);
    try testing.expectEqual(not_sup, ctx[@backingInt(arch.Register.a0)]);
    handleHSM(vc, &ctx, interface.HSM.HART_SUSPEND, 1, 0, 0);
    try testing.expectEqual(inv_param, ctx[@backingInt(arch.Register.a0)]);

    pcore.registerStaticCore(0, 0, pcore.this());
    vc.setState(.running);
    pcore.this().storeActiveVcore(vc);
    defer pcore.this().storeActiveVcore(null);
    vc.setRunningCpu(pcore.this().cpu_core_id);
    handleHSM(vc, &ctx, interface.HSM.HART_SUSPEND, 0, 0, 0);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(vcore.VirtualCoreState.blocked, vc.getState());
    try testing.expect(@atomicLoad(bool, &vc.wfi_blocked, .acquire));
    try testing.expectEqual(@as(usize, 1), pcore.this().blocked_queue.count());

    handleHSM(vc, &ctx, interface.HSM.HART_GET_STATUS, 0, 0, 0);
    try testing.expectEqual(
        interface.HSM.STATUS_SUSPENDED,
        ctx[@backingInt(arch.Register.a1)],
    );
    try testing.expect(vc.tryWake());
    try testing.expectEqual(vcore.VirtualCoreState.ready, vc.getState());
    try testing.expectEqual(@as(usize, 0), pcore.this().blocked_queue.count());

    // GAP-014: Stopped vCore returns early from HART_SUSPEND without blocking.
    vc.setState(.stopped);
    handleHSM(vc, &ctx, interface.HSM.HART_SUSPEND, 0, 0, 0);
    try testing.expectEqual(vcore.VirtualCoreState.stopped, vc.getState());
    try testing.expect(!@atomicLoad(bool, &vc.wfi_blocked, .acquire));
    try testing.expectEqual(@as(usize, 0), pcore.this().blocked_queue.count());
}
