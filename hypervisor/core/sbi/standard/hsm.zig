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
        interface.HSM.HART_STOP, interface.HSM.HART_SUSPEND => {
            if (vc.exec_path == .native) {
                vc.getNativeMachine().mepc +=
                    sbi_core.ECALL_INSTRUCTION_SIZE_BYTES;
            }
            vc.setState(if (function == interface.HSM.HART_STOP)
                .stopped
            else
                .blocked);
            sbi_core.setResult(vc, context, interface.SUCCESS, 0);
            scheduler.yield(vc);
        },
        interface.HSM.HART_GET_STATUS => {
            if (g.findVcore(a0)) |target_vc| {
                const status: usize = switch (target_vc.getState()) {
                    .ready, .running, .blocked => interface.HSM.STATUS_STARTED,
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
}
