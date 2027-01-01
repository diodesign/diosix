// Diosix SBI parent-to-child serial console I/O handlers.
//
// Allows a parent VM (or Root VM) to read a child guest's SBI DBCN / legacy
// console output stream (console_tx) and inject console input (console_rx)
// while enforcing confidential and sealed-Steward isolation boundaries.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const pcore = @import("../pcore.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const emulation = @import("emulation");
const interface = @import("interface").sbi;

const VCore = vcore.VirtualCore;
const Ctx = riscv.ThreadContext;
const Guest = guest.Guest;

/// Pure isolation predicate for parent/self serial console access.
pub fn canAccessGuestConsoleFrom(
    is_self: bool,
    is_direct_child: bool,
    target_conf: bool,
    target_steward: bool,
    target_standby: bool,
    charter_sealed: bool,
) bool {
    if (!is_self and !is_direct_child) return false;
    if (!is_self) {
        if (target_conf) return false;
        if ((target_steward or target_standby) and charter_sealed) {
            return false;
        }
    }
    return true;
}

pub fn handleConsoleReadWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    context: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.CONSOLE_READ, 0, 0)) {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    var cargs = Ops.readConsoleArgs(g, a0) catch {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const cid = std.math.cast(usize, cargs.target_cid) orelse {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const target = Ops.acquireGuestByCid(g, cid) orelse {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer Ops.releaseRef(target);

    if (!canAccessGuestConsoleFrom(
        target == g,
        Ops.isDirectChild(g, target),
        Ops.isConfidential(target),
        Ops.isSteward(target),
        Ops.isStandbyRoot(target),
        Ops.isCharterSealed(),
    )) {
        Ops.recordViolation(g, interface.DIOSIX.CONSOLE_READ, cid);
        Ops.setResult(vc, context, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    const req_len = std.math.cast(usize, cargs.max_len) orelse {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    if (req_len > interface.MAX_CONSOLE_IO_BYTES) {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (req_len == 0) {
        cargs.actual_len = Ops.consoleTxCount(target);
        Ops.writeConsoleArgs(g, a0, cargs) catch {
            Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
        Ops.setResult(vc, context, sbi_core.SBI_SUCCESS, 0);
        return;
    }

    const data_ptr = std.math.cast(usize, cargs.data_ptr) orelse {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if (data_ptr == 0) {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    _ = std.math.add(usize, data_ptr, req_len) catch {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };

    var total_read: usize = 0;
    var chunk_buf: [sbi_core.DBCN_CHUNK_BUFFER_SIZE]u8 = undefined;
    defer Ops.zeroBytes(&chunk_buf);
    while (total_read < req_len) {
        const want: usize = @min(req_len - total_read, chunk_buf.len);
        const got = Ops.popConsoleTxSlice(target, chunk_buf[0..want]);
        if (got == 0) break;
        Ops.copyToGuest(g, data_ptr + total_read, chunk_buf[0..got]) catch {
            Ops.setResult(
                vc,
                context,
                sbi_core.SBI_ERR_INVALID_ADDRESS,
                total_read,
            );
            return;
        };
        total_read += got;
        if (got < want) break;
    }

    cargs.actual_len = total_read;
    Ops.writeConsoleArgs(g, a0, cargs) catch {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    Ops.setResult(vc, context, sbi_core.SBI_SUCCESS, total_read);
}

pub fn handleConsoleWriteWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    context: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.CONSOLE_WRITE, 0, 0)) {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    var cargs = Ops.readConsoleArgs(g, a0) catch {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const cid = std.math.cast(usize, cargs.target_cid) orelse {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const target = Ops.acquireGuestByCid(g, cid) orelse {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer Ops.releaseRef(target);

    if (!canAccessGuestConsoleFrom(
        target == g,
        Ops.isDirectChild(g, target),
        Ops.isConfidential(target),
        Ops.isSteward(target),
        Ops.isStandbyRoot(target),
        Ops.isCharterSealed(),
    )) {
        Ops.recordViolation(g, interface.DIOSIX.CONSOLE_WRITE, cid);
        Ops.setResult(vc, context, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    const req_len = std.math.cast(usize, cargs.max_len) orelse {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const data_ptr = std.math.cast(usize, cargs.data_ptr) orelse {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if (req_len == 0 or req_len > interface.MAX_CONSOLE_IO_BYTES or
        data_ptr == 0)
    {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    _ = std.math.add(usize, data_ptr, req_len) catch {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };

    var written: usize = 0;
    var chunk_buf: [sbi_core.DBCN_CHUNK_BUFFER_SIZE]u8 = undefined;
    defer Ops.zeroBytes(&chunk_buf);
    while (written < req_len) {
        const chunk: usize = @min(req_len - written, chunk_buf.len);
        Ops.copyFromGuest(g, chunk_buf[0..chunk], data_ptr + written) catch {
            Ops.setResult(
                vc,
                context,
                sbi_core.SBI_ERR_INVALID_ADDRESS,
                written,
            );
            return;
        };
        Ops.pushConsoleRxSlice(target, chunk_buf[0..chunk]);
        written += chunk;
    }

    Ops.notifyConsoleInput(target);
    cargs.actual_len = written;
    Ops.writeConsoleArgs(g, a0, cargs) catch {
        Ops.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    Ops.setResult(vc, context, sbi_core.SBI_SUCCESS, written);
}

const NativeConsoleOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *Ctx;
    pub const GuestPtr = *Guest;

    pub const setResult = sbi_core.setResult;
    pub const enforceDiosixCall = guest.containment_mod.enforceDiosixCall;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const isCharterSealed = charter.isCharterSealed;

    pub fn readConsoleArgs(
        g: GuestPtr,
        a0: usize,
    ) anyerror!interface.ConsoleArgs {
        return g.space.readGuestStruct(interface.ConsoleArgs, a0);
    }
    pub fn writeConsoleArgs(
        g: GuestPtr,
        a0: usize,
        cargs: interface.ConsoleArgs,
    ) anyerror!void {
        return g.space.writeGuestStruct(interface.ConsoleArgs, a0, cargs);
    }
    pub fn acquireGuestByCid(g: GuestPtr, cid: usize) ?GuestPtr {
        return g.acquireGuestByCid(cid);
    }
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn isDirectChild(parent: GuestPtr, child: GuestPtr) bool {
        return child.loadParent() == parent;
    }
    pub fn isConfidential(g: GuestPtr) bool {
        return g.loadConfidential();
    }
    pub fn isSteward(g: GuestPtr) bool {
        return g.loadSteward();
    }
    pub fn isStandbyRoot(g: GuestPtr) bool {
        return g.loadStandbyRoot();
    }
    pub fn consoleTxCount(target: GuestPtr) usize {
        return target.console_tx.getCount();
    }
    pub fn popConsoleTxSlice(target: GuestPtr, out: []u8) usize {
        return target.console_tx.popSlice(out);
    }
    pub fn pushConsoleRxSlice(target: GuestPtr, data: []const u8) void {
        _ = target.console_rx.pushSlice(data);
    }
    pub fn copyToGuest(
        g: GuestPtr,
        gpa: usize,
        data: []const u8,
    ) anyerror!void {
        return g.space.copyToGuest(gpa, data);
    }
    pub fn copyFromGuest(
        g: GuestPtr,
        dst: []u8,
        gpa: usize,
    ) anyerror!void {
        return g.space.copyFromGuest(dst, gpa);
    }
    pub fn zeroBytes(buf: []u8) void {
        std.crypto.secureZero(u8, buf);
    }
    pub fn notifyConsoleInput(target: GuestPtr) void {
        if (!target.loadHostPassthrough() and target.uart.hasPendingIrq()) {
            target.pic.setPending(emulation.IRQ_UART0);
            if (!builtin.is_test) {
                const my_cpu = pcore.this().cpu_core_id;
                const vs = target.vcores_lock.lock();
                defer target.vcores_lock.unlock(vs);
                var it = target.vcores.start;
                while (it) |node| : (it = node.next) {
                    if (node.contents.getRunningCpu()) |cpu| {
                        if (cpu != my_cpu) pcore.sendIpiToCpu(cpu);
                    }
                }
            }
        }
        target.wakeBlockedVcores();
    }
};

pub fn handleConsoleRead(
    vc: *VCore,
    context: *Ctx,
    g: *Guest,
    a0: usize,
) void {
    handleConsoleReadWith(NativeConsoleOps, vc, context, g, a0);
}

pub fn handleConsoleWrite(
    vc: *VCore,
    context: *Ctx,
    g: *Guest,
    a0: usize,
) void {
    handleConsoleWriteWith(NativeConsoleOps, vc, context, g, a0);
}

test "sbi/console tests" {
    _ = @import("console/tests.zig");
    std.testing.refAllDecls(@This());
}
