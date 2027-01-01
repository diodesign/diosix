// RISC-V Supervisor Binary Interface (SBI) implementation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("vcore.zig");
const guest = @import("guest.zig");
const debug = @import("debug.zig");
const scheduler = @import("scheduler.zig");
const pcore = @import("pcore.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;
const config = @import("config");
const charter = @import("sbi/charter.zig");
const diosix_sbi = @import("sbi/diosix.zig");
const standard = @import("sbi/standard.zig");

pub const RV32_WORD_MASK: u64 = 0xffff_ffff;
pub const RV32_HIGH_SHIFT: u6 = 32;
pub const ECALL_INSTRUCTION_SIZE_BYTES: usize = 4;
pub const MIP_SSIP_BIT: u6 = arch.MIP.SSIP_BIT;
pub const MIP_STIP_BIT: u6 = arch.MIP.STIP_BIT;
pub const DBCN_CHUNK_BUFFER_SIZE: usize = 256;
pub const DBCN_MAX_WRITE_BYTES: usize = 4096;

pub const DEFAULT_ROOT_RAM_BYTES: usize =
    if (@hasDecl(config, "root_ram_max_mb"))
        @as(usize, config.root_ram_max_mb) * 1024 * 1024
    else
        512 * 1024 * 1024;
pub const DEFAULT_CHILD_RAM_BYTES: usize =
    if (@hasDecl(config, "child_ram_default_mb"))
        @as(usize, config.child_ram_default_mb) * 1024 * 1024
    else
        256 * 1024 * 1024;
pub const MAX_FOREIGN_MAP_SIZE_BYTES: usize = 512 * 1024 * 1024;
pub const DIOSIX_CHILD_MEM_BASE: usize = 0x200000000;
pub const DIOSIX_CHILD_MEM_MAX_SIZE: usize = 256 * 1024 * 1024;
pub const MAX_MANIFEST_SIZE_BYTES: usize = guest.MAX_MANIFEST_SIZE_BYTES;
pub const MAX_USER_CID_DISCRIMINATOR: usize =
    guest.CID_FIRST_CHILD + guest.MAX_CHILD_HANDLES;
pub const DEFAULT_VERSION_MAJOR: u16 = interface.DEFAULT_VERSION_MAJOR;
pub const DEFAULT_VERSION_MINOR: u16 = interface.DEFAULT_VERSION_MINOR;

comptime {
    std.debug.assert(DEFAULT_ROOT_RAM_BYTES > 0);
    std.debug.assert(DEFAULT_CHILD_RAM_BYTES > 0);
}

// SBI Error Codes.
pub const SBI_SUCCESS = interface.SUCCESS;
pub const SBI_ERR_FAILED = interface.ERR_FAILED;
pub const SBI_ERR_NOT_SUPPORTED = interface.ERR_NOT_SUPPORTED;
pub const SBI_ERR_INVALID_PARAM = interface.ERR_INVALID_PARAM;
pub const SBI_ERR_DENIED = interface.ERR_DENIED;
pub const SBI_ERR_INVALID_ADDRESS = interface.ERR_INVALID_ADDRESS;
pub const SBI_ERR_ALREADY_AVAILABLE = interface.ERR_ALREADY_AVAILABLE;

pub const A0_REG = @backingInt(arch.Register.a0);
pub const A1_REG = @backingInt(arch.Register.a1);
pub const A2_REG = @backingInt(arch.Register.a2);
pub const A6_REG = @backingInt(arch.Register.a6);
pub const A7_REG = @backingInt(arch.Register.a7);

pub var test_host_reboot_count: usize = 0;
pub var test_host_shutdown_count: usize = 0;

/// Returns true iff `ext` is one of the 17 supported SBI extensions.
pub fn isSupportedExtension(ext: usize) bool {
    const E = interface.EXT;
    return switch (ext) {
        E.BASE,
        E.TIME,
        E.SRST,
        E.HSM,
        E.DBCN,
        E.IPI,
        E.RFENCE,
        E.DIOSIX,
        E.LEGACY_SET_TIMER,
        E.LEGACY_CONSOLE_PUTCHAR,
        E.LEGACY_CONSOLE_GETCHAR,
        E.LEGACY_CLEAR_IPI,
        E.LEGACY_SEND_IPI,
        E.LEGACY_REMOTE_FENCE_I,
        E.LEGACY_REMOTE_SFENCE_VMA,
        E.LEGACY_REMOTE_SFENCE_VMA_ASID,
        E.LEGACY_SHUTDOWN,
        => true,
        else => false,
    };
}

/// Decodes the 64-bit guest `stime` from RV32 (`a0` low, `a1` high) or RV64.
pub fn decodeTimerStime(is_emulated: bool, a0: usize, a1: usize) u64 {
    if (is_emulated) {
        return (@as(u64, a0) & RV32_WORD_MASK) |
            ((@as(u64, a1) & RV32_WORD_MASK) << RV32_HIGH_SHIFT);
    }
    return @as(u64, a0);
}

/// Caps a guest timer target at `now +| TIMESLICE_TICKS` without overflow.
pub fn computeTimerDeadline(now: u64, target: u64) u64 {
    return @min(target, now +| riscv.TIMESLICE_TICKS);
}

/// Returns true iff `handleWith` must advance native `mepc` by 4 bytes after
/// completing `(extension, function)`.
pub fn shouldAdvanceMepc(
    extension: usize,
    function: usize,
    self_terminated: bool,
) bool {
    const E = interface.EXT;
    const did_yield = self_terminated or
        (extension == E.DIOSIX and function == interface.DIOSIX.YIELD) or
        (extension == E.HSM and
            (function == interface.HSM.HART_STOP or
                function == interface.HSM.HART_SUSPEND));
    return !did_yield;
}

/// Top-level RISC-V SBI EID/FID dispatcher parameterized over hardware/guest
/// operations so CBMC verifies exact routing, validation, and `mepc` handling.
pub fn handleWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
) void {
    const E = interface.EXT;
    const ext = Ops.readReg(ctx, A7_REG);
    const func = Ops.readReg(ctx, A6_REG);
    const a0 = Ops.readReg(ctx, A0_REG);
    const a1 = Ops.readReg(ctx, A1_REG);
    const a2 = Ops.readReg(ctx, A2_REG);

    switch (ext) {
        E.BASE => handleBaseWith(Ops, vc, ctx, func, a0),
        E.TIME, E.LEGACY_SET_TIMER => {
            if (ext == E.TIME and func != interface.TIME.SET_TIMER) {
                Ops.setResult(vc, ctx, SBI_ERR_NOT_SUPPORTED, 0);
            } else {
                const is_emu = Ops.isEmulated(vc);
                const stime = decodeTimerStime(is_emu, a0, a1);
                const scheduled =
                    (stime != 0 and stime != riscv.TIMER_INFINITY);
                const now = Ops.readTime();
                const host_target = if (is_emu)
                    stime +| Ops.emuTimeOffset(vc)
                else
                    stime;
                const deadline = computeTimerDeadline(now, host_target);
                Ops.programTimer(vc, stime, scheduled, deadline);
                Ops.setResult(vc, ctx, SBI_SUCCESS, 0);
            }
        },
        E.SRST => {
            if (func != interface.SRST.SYSTEM_RESET) {
                Ops.setResult(vc, ctx, SBI_ERR_NOT_SUPPORTED, 0);
            } else if (a0 > interface.SRST.TYPE_WARM_REBOOT) {
                Ops.setResult(vc, ctx, SBI_ERR_INVALID_PARAM, 0);
            } else {
                const code: usize =
                    if (a0 == interface.SRST.TYPE_SHUTDOWN) 0 else 1;
                Ops.terminateOrRestart(vc, code);
            }
        },
        E.HSM => Ops.handleHSM(vc, ctx, func, a0, a1, a2),
        E.DBCN => Ops.handleDebugConsole(vc, ctx, func, a0, a1, a2),
        E.IPI => Ops.handleIPI(vc, ctx, func, a0, a1),
        E.RFENCE => Ops.handleRFENCE(vc, ctx, func, a0, a1),
        E.LEGACY_CONSOLE_PUTCHAR => Ops.pushConsoleTx(vc, @truncate(a0)),
        E.LEGACY_CONSOLE_GETCHAR => {
            const ch: isize = if (Ops.popConsoleRx(vc)) |b|
                @as(isize, b)
            else
                -1;
            Ops.setRawA0(vc, ctx, @bitCast(ch));
        },
        E.LEGACY_CLEAR_IPI => {
            Ops.clearVirtualIpi(vc);
            Ops.setResult(vc, ctx, SBI_SUCCESS, 0);
        },
        E.LEGACY_SEND_IPI => Ops.handleLegacySendIpi(vc, ctx),
        E.LEGACY_REMOTE_FENCE_I,
        E.LEGACY_REMOTE_SFENCE_VMA,
        E.LEGACY_REMOTE_SFENCE_VMA_ASID,
        => Ops.handleLegacyRFENCE(vc, ctx, ext),
        E.LEGACY_SHUTDOWN => Ops.terminateOrRestart(vc, 0),
        E.DIOSIX => Ops.handleDiosix(vc, ctx, func, a0, a1, a2),
        else => Ops.setResult(vc, ctx, SBI_ERR_NOT_SUPPORTED, 0),
    }

    if (!Ops.isEmulated(vc) and
        shouldAdvanceMepc(ext, func, Ops.isSelfTerminated(vc)))
    {
        Ops.advanceMepc(vc, ECALL_INSTRUCTION_SIZE_BYTES);
    }
}

fn handleBaseWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    func: usize,
    a0: usize,
) void {
    const B = interface.BASE;
    switch (func) {
        B.GET_SPEC_VERSION => {
            Ops.setResult(vc, ctx, SBI_SUCCESS, interface.SPEC_VERSION);
        },
        B.GET_IMPL_ID => {
            Ops.setResult(vc, ctx, SBI_SUCCESS, interface.IMPL_ID);
        },
        B.GET_IMPL_VERSION => {
            Ops.setResult(vc, ctx, SBI_SUCCESS, interface.IMPL_VERSION);
        },
        B.PROBE_EXTENSION => {
            const sup: usize = if (isSupportedExtension(a0)) 1 else 0;
            Ops.setResult(vc, ctx, SBI_SUCCESS, sup);
        },
        B.GET_MVENDORID => {
            Ops.setResult(vc, ctx, SBI_SUCCESS, Ops.readMvendorid());
        },
        B.GET_MARCHID => {
            Ops.setResult(vc, ctx, SBI_SUCCESS, Ops.readMarchid());
        },
        B.GET_MIMPID => {
            Ops.setResult(vc, ctx, SBI_SUCCESS, Ops.readMimpid());
        },
        else => Ops.setResult(vc, ctx, SBI_ERR_NOT_SUPPORTED, 0),
    }
}

/// Root failover, sealed-Charter shutdown-quorum guard, and guest termination
/// state machine parameterized over runtime operations.
pub fn terminateOrRestartWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    exit_code: usize,
) void {
    const is_root = Ops.isActiveRoot(g);
    const sealed = Ops.isCharterSealed();
    const host_reset_ok = is_root and (!sealed or
        Ops.checkAndConsumeHostShutdown(guest.CID_SELF) or
        Ops.checkAndConsumeHostShutdown(0));

    if (is_root and !host_reset_ok) {
        if (Ops.acquireStandbyRoot(g)) |standby| {
            defer Ops.releaseRef(standby);
            if (Ops.promoteStandbyRoot(g, standby)) {
                Ops.incrementFailoverEpoch();
                Ops.releaseAllPassthrough(g);
                Ops.terminateWithCode(g, exit_code);
                Ops.schedule();
                return;
            }
        }
    }
    if (!Ops.isRestarting(g)) {
        if (Ops.isActiveRoot(g)) {
            if (host_reset_ok and exit_code == 0) {
                Ops.hostShutdown();
            } else if (host_reset_ok) {
                Ops.hostReboot();
            } else {
                Ops.terminateWithCode(
                    g,
                    if (exit_code == 0) 1 else exit_code,
                );
                Ops.schedule();
                return;
            }
        }
        Ops.terminateWithCode(g, exit_code);
        Ops.schedule();
    }
}

const NativeSbiOps = struct {
    pub const VCorePtr = *vcore.VirtualCore;
    pub const CtxPtr = *riscv.ThreadContext;
    const V = VCorePtr;
    const C = CtxPtr;

    pub fn readReg(ctx: C, idx: usize) usize {
        return ctx[idx];
    }
    pub fn isEmulated(vc: V) bool {
        return vc.exec_path == .emulated;
    }
    pub fn isSelfTerminated(vc: V) bool {
        return vc.getGuest().loadState() != .valid;
    }
    pub fn setResult(vc: V, ctx: C, err: isize, val: usize) void {
        @import("sbi.zig").setResult(vc, ctx, err, val);
    }
    pub fn setRawA0(vc: V, ctx: C, raw: usize) void {
        ctx[A0_REG] = raw;
        if (vc.exec_path == .native) {
            vc.getNativeContext()[A0_REG] = raw;
        } else if (vc.exec_path == .emulated) {
            if (vc.exec_path.emulated.vcpu) |v| {
                v.setGpr(A0_REG, @truncate(raw));
            }
        }
    }
    pub const readMvendorid = riscv.readMvendorid;
    pub const readMarchid = riscv.readMarchid;
    pub const readMimpid = riscv.readMimpid;
    pub const readTime = riscv.readTime;
    pub fn emuTimeOffset(vc: V) u64 {
        return vc.guest.emu_time_offset.load(.acquire);
    }
    pub fn programTimer(vc: V, stime: u64, sched: bool, deadline: u64) void {
        if (vc.exec_path == .emulated) {
            vc.timer_target = stime;
            vc.timer_scheduled = sched;
            if (vc.exec_path.emulated.vcpu) |v| {
                v.vstimecmp = stime;
                v.clearMipBit(MIP_STIP_BIT);
            }
            if (sched) riscv.setTimer(deadline);
        } else {
            vc.getNativeGuestState().vstimecmp = stime;
            vc.timer_target = stime;
            vc.timer_scheduled = sched;
            vc.getNativeMachine().hvip &= ~@as(usize, riscv.HVIP.VSTIP);
            if (!config.legacy_cpu and riscv.riscv_supports_sstc) {
                riscv.writeVstimecmp(stime);
                riscv.writeHvip(vc.getNativeMachine().hvip);
            } else if (riscv.hasHExtension()) {
                riscv.writeHvip(vc.getNativeMachine().hvip);
            }
            if (sched) riscv.setTimer(deadline);
        }
    }
    pub fn pushConsoleTx(vc: V, b: u8) void {
        vc.getGuest().console_tx.pushByte(b);
    }
    pub fn popConsoleRx(vc: V) ?u8 {
        return vc.getGuest().console_rx.popByte();
    }
    pub fn clearVirtualIpi(vc: V) void {
        if (vc.exec_path == .emulated) {
            if (vc.exec_path.emulated.vcpu) |v| v.clearMipBit(MIP_SSIP_BIT);
        } else {
            vc.getNativeMachine().hvip &= ~@as(usize, riscv.HVIP.VSSIP);
            if (riscv.hasHExtension()) {
                riscv.writeHvip(vc.getNativeMachine().hvip);
            } else {
                riscv.writeMip(riscv.readMip() & ~@as(usize, riscv.MIP.SSIP));
            }
        }
        _ = @atomicRmw(bool, &vc.pending_ipi, .Xchg, false, .acq_rel);
    }
    pub const handleHSM = standard.handleHSM;
    pub const handleDebugConsole = standard.handleDebugConsole;
    pub const handleIPI = standard.handleIPI;
    pub const handleRFENCE = standard.handleRFENCE;
    pub const handleLegacySendIpi = standard.handleLegacySendIpi;
    pub const handleLegacyRFENCE = standard.handleLegacyRFENCE;
    pub const handleDiosix = diosix_sbi.handleDiosix;
    pub fn terminateOrRestart(vc: V, code: usize) void {
        @import("sbi.zig").terminateOrRestart(vc.getGuest(), code);
    }
    pub fn advanceMepc(vc: V, delta: usize) void {
        vc.getNativeMachine().mepc += delta;
        riscv.writeMepc(vc.getNativeMachine().mepc);
    }
};

const NativeTerminateOps = struct {
    pub const GuestPtr = *guest.Guest;
    const G = GuestPtr;
    pub fn isActiveRoot(g: G) bool {
        return g.isActiveRoot();
    }
    pub const isCharterSealed = charter.isCharterSealed;
    pub fn checkAndConsumeHostShutdown(cid: usize) bool {
        return charter.checkAndConsumeQuorumOp(cid, .host_shutdown);
    }
    pub fn acquireStandbyRoot(g: G) ?G {
        return g.acquireStandbyRoot();
    }
    pub fn releaseRef(g: G) void {
        g.releaseRef();
    }
    pub fn promoteStandbyRoot(old: G, standby: G) bool {
        return if (guest.Guest.promoteStandbyRoot(old, standby)) |_|
            true
        else |_|
            false;
    }
    pub fn incrementFailoverEpoch() void {
        _ = charter.incrementFailoverEpoch();
    }
    pub const releaseAllPassthrough =
        @import("passthrough.zig").releaseAllForGuest;
    pub fn isRestarting(g: G) bool {
        return g.loadState() == .restarting;
    }
    pub fn hostShutdown() void {
        debug.printf("Root VM exited 0. Powering off host.\n", .{});
        if (builtin.is_test) test_host_shutdown_count += 1;
        riscv.shutdown();
    }
    pub fn hostReboot() void {
        debug.printf("Root VM exited non-zero. Rebooting host.\n", .{});
        if (builtin.is_test) test_host_reboot_count += 1;
        riscv.reboot();
    }
    pub fn terminateWithCode(g: G, code: usize) void {
        g.terminateWithCode(code);
    }
    pub fn schedule() void {
        if (!builtin.is_test) scheduler.schedule();
    }
};

pub fn handle(vc: *vcore.VirtualCore, context: *riscv.ThreadContext) void {
    handleWith(NativeSbiOps, vc, context);
}

pub fn setResult(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    err: isize,
    val: usize,
) void {
    const raw_err: usize = @bitCast(err);
    context[A0_REG] = raw_err;
    context[A1_REG] = val;
    if (vc.exec_path == .native) {
        vc.getNativeContext()[A0_REG] = raw_err;
        vc.getNativeContext()[A1_REG] = val;
    } else if (vc.exec_path == .emulated) {
        if (vc.exec_path.emulated.vcpu) |v| {
            v.setGpr(A0_REG, @truncate(raw_err));
            v.setGpr(A1_REG, @truncate(val));
        }
    }
}

pub fn deliverToQueue(target: anytype, q: anytype, data: []const u8) void {
    if (q.push(data)) target.wakeBlockedVcores();
}

pub fn terminateOrRestart(g: *guest.Guest, exit_code: usize) void {
    terminateOrRestartWith(NativeTerminateOps, g, exit_code);
}

pub const ParsedVersion = struct { major: u16, minor: u16, patch: u16 };

pub fn parseVersionString(raw: []const u8) ParsedVersion {
    var core = std.mem.trim(u8, raw, " \t\r\n");
    if (std.mem.indexOfAny(u8, core, "-+")) |sep| core = core[0..sep];
    const fallback = ParsedVersion{
        .major = DEFAULT_VERSION_MAJOR,
        .minor = DEFAULT_VERSION_MINOR,
        .patch = 0,
    };
    var it = std.mem.splitScalar(u8, core, '.');
    const major_str = it.next() orelse return fallback;
    const minor_str = it.next() orelse return fallback;
    const patch_str = it.next();
    return .{
        .major = std.fmt.parseInt(u16, major_str, 10) catch fallback.major,
        .minor = std.fmt.parseInt(u16, minor_str, 10) catch fallback.minor,
        .patch = if (patch_str) |ps|
            (std.fmt.parseInt(u16, ps, 10) catch 0)
        else
            0,
    };
}

pub fn broadcastPhysicalIPI() void {
    pcore.broadcastIpi();
}

test "sbi core declarations and submodule tests" {
    std.testing.refAllDecls(@This());
    _ = charter;
    _ = diosix_sbi;
    _ = standard;
    _ = @import("sbi/ipc.zig");
    _ = @import("sbi/console.zig");
    _ = @import("sbi/info.zig");
    _ = @import("sbi/mission.zig");
    _ = @import("sbi/mission/tally.zig");
    _ = @import("sbi/tests.zig");
}
