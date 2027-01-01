// M-mode SBI handler for child VM pause, resume, and arch/device snapshots.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const fp = @import("../../hardware/native/cpu/riscv64/xint/fp.zig");
const pcore = @import("../pcore.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const scheduler = @import("../scheduler.zig");
const sbi_core = @import("../sbi.zig");
const ipc = @import("ipc.zig");
const devices = @import("snapshot/devices.zig");
const policy = @import("snapshot/policy.zig");
pub const arch = @import("snapshot/arch.zig");
const interface = @import("interface").sbi;
const snap_abi = interface.snapshot;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

pub const RestoredVcpuControl = arch.RestoredVcpuControl;
pub const computeRestoredVcpuControl = arch.computeRestoredVcpuControl;
pub const saveChildArchStateWith = arch.saveChildArchStateWith;
pub const restoreChildArchStateWith = arch.restoreChildArchStateWith;

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

/// Revokes parent foreign maps and re-queues runnable vCPUs of `child`.
pub fn resumeChildVcpusWith(comptime Ops: type, child: Ops.GuestPtr) isize {
    if (arch.isSnapshotForbiddenWith(Ops, child)) {
        return sbi_core.SBI_ERR_DENIED;
    }
    if (Ops.acquireParent(child)) |parent| {
        defer Ops.releaseRef(parent);
        Ops.revokeParentForeignMaps(parent, child);
    }
    const ls = Ops.lockLifecycle(child);
    defer Ops.unlockLifecycle(child, ls);
    if (arch.isSnapshotForbiddenWith(Ops, child) or
        Ops.loadGuestState(child) != .valid)
    {
        return sbi_core.SBI_ERR_DENIED;
    }
    const vs = Ops.lockVcores(child);
    defer Ops.unlockVcores(child, vs);
    const n = Ops.vcoreIterCount(child);
    for (0..n) |idx| {
        if (Ops.vcoreMepcAt(child, idx) != 0) {
            Ops.queueResumedVcpu(child, idx);
        }
    }
    return sbi_core.SBI_SUCCESS;
}

/// `DIOSIX.SNAPSHOT` handler parameterized over runtime operations.
pub fn handleSnapshotWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    if (!Ops.enforceSnapshotContainment(g)) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const args = Ops.readSnapshotArgs(g, a0) catch {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    const op = std.enums.fromInt(snap_abi.SnapshotOp, args.op) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const cid = std.math.cast(usize, args.target_cid) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const child = Ops.acquireGuestByCid(g, cid) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    defer Ops.releaseRef(child);

    if (cid < guest.CID_FIRST_CHILD or !Ops.isDirectChild(g, child)) {
        Ops.recordViolation(g, interface.DIOSIX.SNAPSHOT, cid);
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    if (arch.isSnapshotForbiddenWith(Ops, child)) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    if (Ops.effectiveContainmentMode(child) == .jail and
        (op == .restore_arch or op == .resume_guest))
    {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const vcnt = Ops.getVcoreCount(child);
    if (Ops.targetArch(child) != .riscv64 or vcnt == 0 or
        vcnt > snap_abi.MAX_SNAPSHOT_VCPUS)
    {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
    }

    switch (op) {
        .pause => {
            Ops.stopChild(child);
            Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
        },
        .resume_guest => {
            Ops.reply(vc, ctx, resumeChildVcpusWith(Ops, child), 0);
        },
        .save_arch => {
            const rc = arch.saveChildArchStateWith(
                Ops,
                g,
                child,
                args.data_ptr,
                args.data_len,
            );
            Ops.reply(vc, ctx, rc, 0);
        },
        .restore_arch => {
            const rc = arch.restoreChildArchStateWith(
                Ops,
                g,
                child,
                args.data_ptr,
                args.data_len,
            );
            Ops.reply(vc, ctx, rc, 0);
        },
    }
}

fn vcoreAt(child: *Guest, idx: usize) ?*VCore {
    var cur: usize = 0;
    var it = child.vcores.start;
    while (it) |node| : ({
        it = node.next;
        cur += 1;
    }) {
        if (cur == idx) return node.contents;
    }
    return null;
}

const NativeSnapshotOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *ThreadCtx;
    pub const GuestPtr = *Guest;
    pub const ArchStatePtr = *snap_abi.SnapshotArchState;

    pub const reply = @import("snapshot.zig").reply;
    pub const readTime = riscv.readTime;
    pub const hostSupportsGuestFp = fp.hostSupportsGuestFp;
    pub const hostSupportsGuestVector = fp.hostSupportsGuestVector;
    pub const revokeParentForeignMaps = ipc.revokeParentForeignMaps;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const effectiveContainmentMode =
        guest.containment_mod.effectiveContainmentMode;
    pub const validateDevices = devices.validateDevices;
    pub const saveDevices = devices.saveDevices;
    pub const restoreDevices = devices.restoreDevices;

    pub fn enforceSnapshotContainment(g: GuestPtr) bool {
        return guest.containment_mod.enforceDiosixCall(
            g,
            interface.DIOSIX.SNAPSHOT,
            0,
            0,
        );
    }
    pub fn readSnapshotArgs(g: GuestPtr, a0: usize) !snap_abi.SnapshotArgs {
        return g.space.readGuestStruct(snap_abi.SnapshotArgs, a0);
    }
    pub fn acquireGuestByCid(g: GuestPtr, cid: usize) ?GuestPtr {
        return g.acquireGuestByCid(cid);
    }
    pub fn acquireParent(c: GuestPtr) ?GuestPtr {
        return c.acquireParent();
    }
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn isDirectChild(p: GuestPtr, c: GuestPtr) bool {
        return c.loadParent() == p;
    }
    pub fn securityFlags(c: GuestPtr) policy.ChildSecurityFlags {
        return .{
            .is_confidential = c.loadConfidential(),
            .is_steward = c.loadSteward(),
            .is_standby_root = c.loadStandbyRoot(),
            .is_dma_trusted = c.loadDmaTrusted(),
        };
    }
    pub fn targetArch(c: GuestPtr) guest.TargetArch {
        return c.target_arch;
    }
    pub fn loadGuestState(c: GuestPtr) guest.GuestState {
        return c.loadState();
    }
    pub fn getVcoreCount(c: GuestPtr) usize {
        return c.getVcoreCount();
    }
    pub fn vcoreIterCount(c: GuestPtr) usize {
        return c.getVcoreCount();
    }
    pub fn stopChild(c: GuestPtr) void {
        c.stop();
    }
    pub fn invalidateRemoteStage2Tlbs() void {
        if (!builtin.is_test) pcore.invalidateRemoteStage2Tlbs();
    }
    pub fn lockLifecycle(c: GuestPtr) usize {
        return c.lifecycle_lock.lock();
    }
    pub fn unlockLifecycle(c: GuestPtr, s: usize) void {
        c.lifecycle_lock.unlock(s);
    }
    pub fn lockVcores(c: GuestPtr) usize {
        return c.vcores_lock.lock();
    }
    pub fn unlockVcores(c: GuestPtr, s: usize) void {
        c.vcores_lock.unlock(s);
    }
    pub fn createArchState(g: GuestPtr) !ArchStatePtr {
        const p = try g.allocator.create(snap_abi.SnapshotArchState);
        p.* = .{};
        return p;
    }
    pub fn destroyArchStateZeroed(g: GuestPtr, p: ArchStatePtr) void {
        std.crypto.secureZero(u8, std.mem.asBytes(p));
        g.allocator.destroy(p);
    }
    pub fn copyArchStateToGuest(
        g: GuestPtr,
        gpa: usize,
        p: ArchStatePtr,
    ) !void {
        return g.space.copyToGuest(gpa, std.mem.asBytes(p));
    }
    pub fn copyArchStateFromGuest(
        g: GuestPtr,
        gpa: usize,
        p: ArchStatePtr,
    ) !void {
        return g.space.copyFromGuest(std.mem.asBytes(p), gpa);
    }
    pub fn loadInitialEntry(c: GuestPtr) u64 {
        return @atomicLoad(usize, &c.initial_entry_point, .acquire);
    }
    pub fn loadInitialDtb(c: GuestPtr) u64 {
        return @atomicLoad(usize, &c.initial_dtb_ptr, .acquire);
    }
    pub fn setInitialEntryDtb(p: ArchStatePtr, entry: u64, dtb: u64) void {
        p.initial_entry_point = entry;
        p.initial_dtb_ptr = dtb;
    }
    pub fn storeInitialEntryDtb(c: GuestPtr, entry: u64, dtb: u64) void {
        @atomicStore(usize, &c.initial_entry_point, @intCast(entry), .release);
        @atomicStore(usize, &c.initial_dtb_ptr, @intCast(dtb), .release);
    }
    pub fn setSnapVcpuCount(p: ArchStatePtr, n: u32) void {
        p.vcpu_count = n;
    }
    pub fn snapMagic(p: ArchStatePtr) u64 {
        return p.magic;
    }
    pub fn snapVersion(p: ArchStatePtr) u32 {
        return p.version;
    }
    pub fn snapVcpuCount(p: ArchStatePtr) u32 {
        return p.vcpu_count;
    }
    pub fn snapInitialEntry(p: ArchStatePtr) u64 {
        return p.initial_entry_point;
    }
    pub fn snapInitialDtb(p: ArchStatePtr) u64 {
        return p.initial_dtb_ptr;
    }
    pub fn snapVcpuMstatus(p: ArchStatePtr, idx: usize) u64 {
        return p.vcpus[idx].mstatus;
    }
    pub fn snapVcpuHstatus(p: ArchStatePtr, idx: usize) u64 {
        return p.vcpus[idx].hstatus;
    }
    pub fn snapVcpuHvip(p: ArchStatePtr, idx: usize) u64 {
        return p.vcpus[idx].hvip;
    }
    pub fn snapVcpuMepc(p: ArchStatePtr, idx: usize) u64 {
        return p.vcpus[idx].mepc;
    }
    pub fn snapVcpuRunnable(p: ArchStatePtr, idx: usize) u8 {
        return p.vcpus[idx].is_runnable;
    }
    pub fn snapVcpuTimerDelta(p: ArchStatePtr, idx: usize) u64 {
        return p.vcpus[idx].timer_delta;
    }
    pub fn vcoreStateAt(c: GuestPtr, idx: usize) vcore.VirtualCoreState {
        const cvc = vcoreAt(c, idx) orelse return .stopped;
        return cvc.getState();
    }
    pub fn vcoreMepcAt(c: GuestPtr, idx: usize) u64 {
        const cvc = vcoreAt(c, idx) orelse return 0;
        return cvc.machine.mepc;
    }
    pub fn captureVcpu(
        c: GuestPtr,
        idx: usize,
        p: ArchStatePtr,
        was_runnable: bool,
        now: u64,
    ) void {
        const cvc = vcoreAt(c, idx) orelse return;
        p.vcpus[idx] = .{
            .context = cvc.context,
            .mepc = cvc.machine.mepc,
            .mstatus = cvc.machine.mstatus,
            .hstatus = cvc.machine.hstatus,
            .hvip = cvc.machine.hvip,
            .siselect = if (cvc.exec_path == .native)
                cvc.exec_path.native.siselect
            else
                0,
            .vsstatus = cvc.guest_state.vsstatus,
            .vsie = cvc.guest_state.vsie,
            .vstvec = cvc.guest_state.vstvec,
            .vsscratch = cvc.guest_state.vsscratch,
            .vsepc = cvc.guest_state.vsepc,
            .vscause = cvc.guest_state.vscause,
            .vstval = cvc.guest_state.vstval,
            .vsatp = cvc.guest_state.vsatp,
            .vstimecmp = cvc.guest_state.vstimecmp,
            .vsenvcfg = cvc.guest_state.vsenvcfg,
            .fregs = cvc.fp_state.fregs,
            .fcsr = cvc.fp_state.fcsr,
            .vregs = cvc.vec_state.vregs,
            .vl = cvc.vec_state.vl,
            .vtype = cvc.vec_state.vtype,
            .vcsr = cvc.vec_state.vcsr,
            .vstart = cvc.vec_state.vstart,
            .timer_delta = cvc.timer_target -| now,
            .virtual_time = @atomicLoad(u64, &cvc.virtual_time, .acquire),
            .timer_scheduled = if (cvc.timer_scheduled) 1 else 0,
            .is_runnable = if (was_runnable) 1 else 0,
        };
    }
    pub fn applyRestoredVcpu(
        c: GuestPtr,
        idx: usize,
        p: ArchStatePtr,
        ctrl: RestoredVcpuControl,
    ) void {
        const cvc = vcoreAt(c, idx) orelse return;
        const hgatp_val = if (c.space.mode == .h_paging)
            (if (c.space.paging) |*pt| pt.hgatp(c.vmid) else 0)
        else
            0;
        const sv = p.vcpus[idx];
        cvc.context = sv.context;
        cvc.context[0] = 0;
        cvc.machine = .{
            .mepc = sv.mepc,
            .mstatus = ctrl.mstatus,
            .hstatus = ctrl.hstatus,
            .hgatp = hgatp_val,
            .hvip = ctrl.hvip,
            .hedeleg = vcore.HEDELEG_GUEST_DELEGATE,
            .hideleg = vcore.HIDELEG_VS_INTERRUPTS,
        };
        cvc.guest_state = .{
            .vsstatus = fp.sanitizeGuestSstatus(sv.vsstatus),
            .vsie = sv.vsie,
            .vstvec = sv.vstvec,
            .vsscratch = sv.vsscratch,
            .vsepc = sv.vsepc,
            .vscause = sv.vscause,
            .vstval = sv.vstval,
            .vsatp = sv.vsatp,
            .vstimecmp = sv.vstimecmp,
            .vsenvcfg = sv.vsenvcfg,
        };
        cvc.fp_state = .{ .fregs = sv.fregs, .fcsr = sv.fcsr };
        cvc.vec_state = .{
            .vregs = sv.vregs,
            .vl = sv.vl,
            .vtype = sv.vtype,
            .vcsr = sv.vcsr,
            .vstart = sv.vstart,
        };
        if (cvc.exec_path == .native) {
            cvc.exec_path.native.siselect = @intCast(sv.siselect);
        }
        cvc.timer_scheduled = (sv.timer_scheduled != 0);
        cvc.timer_target = ctrl.timer_target;
        @atomicStore(u64, &cvc.virtual_time, sv.virtual_time, .release);
        @atomicStore(bool, &cvc.wfi_blocked, false, .seq_cst);
        @atomicStore(bool, &cvc.pending_ipi, false, .seq_cst);
        cvc.pending_vseip.store(false, .release);
        cvc.setState(ctrl.state);
        if (ctrl.state == .ready) scheduler.queue(cvc);
    }
    pub fn queueResumedVcpu(c: GuestPtr, idx: usize) void {
        const cvc = vcoreAt(c, idx) orelse return;
        @atomicStore(bool, &cvc.wfi_blocked, false, .seq_cst);
        cvc.setState(.ready);
        scheduler.queue(cvc);
    }
    pub fn rekeyRng(c: GuestPtr) void {
        c.rng.rekey();
    }
};

pub fn restoreChildArchState(
    g: *Guest,
    child: *Guest,
    data_ptr: u64,
    data_len: u64,
) isize {
    return arch.restoreChildArchStateWith(
        NativeSnapshotOps,
        g,
        child,
        data_ptr,
        data_len,
    );
}

pub fn resumeChildVcpus(child: *Guest) isize {
    return resumeChildVcpusWith(NativeSnapshotOps, child);
}

pub fn handleSnapshot(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    a0: usize,
) void {
    handleSnapshotWith(NativeSnapshotOps, vc, ctx, g, a0);
}

test "sbi/snapshot module declarations" {
    _ = arch;
    _ = devices;
    _ = policy;
    _ = @import("snapshot/tests.zig");
    std.testing.refAllDecls(@This());
}
