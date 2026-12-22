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
const interface = @import("interface").sbi;
const snap_abi = interface.snapshot;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

fn isSnapshotForbiddenForChild(child: *const Guest) bool {
    return child.loadConfidential() or
        child.loadSteward() or
        child.loadStandbyRoot() or
        child.loadDmaTrusted();
}

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

fn sanitizeMstatus(saved_mstatus: u64) u64 {
    const mpp_raw = saved_mstatus & riscv.MSTATUS.MPP_MASK;
    const mpp: u64 = if (mpp_raw == riscv.MSTATUS.MPP_USER)
        riscv.MSTATUS.MPP_USER
    else
        riscv.MSTATUS.MPP_SUPERVISOR;
    const safe_trans = saved_mstatus & (riscv.MSTATUS.SUM | riscv.MSTATUS.MXR);
    return fp.sanitizeGuestMstatus(
        mpp | safe_trans | riscv.MSTATUS.MPIE | riscv.MSTATUS.MPV,
    );
}

fn sanitizeHstatus(saved_hstatus: u64) u64 {
    const safe_bits = saved_hstatus & (riscv.HSTATUS.SPVP | riscv.HSTATUS.GVA);
    return riscv.HSTATUS.SPV | safe_bits;
}

fn saveChildArchState(
    g: *Guest,
    child: *Guest,
    data_ptr: u64,
    data_len: u64,
) isize {
    if (data_ptr == 0 or data_len != @sizeOf(snap_abi.SnapshotArchState)) {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }
    var run_mask: u8 = 0;
    var any_active = false;
    var idx: usize = 0;
    {
        const vs = child.vcores_lock.lock();
        defer child.vcores_lock.unlock(vs);
        var it = child.vcores.start;
        while (it) |node| : ({
            it = node.next;
            idx += 1;
        }) {
            if (idx >= snap_abi.MAX_SNAPSHOT_VCPUS) break;
            const cur_st = node.contents.getState();
            if (cur_st != .stopped) {
                run_mask |= @as(u8, 1) << @intCast(idx);
                any_active = true;
            }
        }
    }

    child.stop();
    if (!builtin.is_test) {
        pcore.invalidateRemoteStage2Tlbs();
    }

    const arch_st = g.allocator.create(snap_abi.SnapshotArchState) catch
        return sbi_core.SBI_ERR_FAILED;
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(arch_st));
        g.allocator.destroy(arch_st);
    }
    arch_st.* = .{};
    arch_st.initial_entry_point =
        @atomicLoad(usize, &child.initial_entry_point, .acquire);
    arch_st.initial_dtb_ptr =
        @atomicLoad(usize, &child.initial_dtb_ptr, .acquire);

    const now = riscv.readTime();
    idx = 0;
    {
        const vs = child.vcores_lock.lock();
        defer child.vcores_lock.unlock(vs);
        var it = child.vcores.start;
        while (it) |node| : ({
            it = node.next;
            idx += 1;
        }) {
            if (idx >= snap_abi.MAX_SNAPSHOT_VCPUS) break;
            const cvc = node.contents;
            const was_runnable = if (any_active)
                ((run_mask & (@as(u8, 1) << @intCast(idx))) != 0)
            else
                (cvc.machine.mepc != 0);
            arch_st.vcpus[idx] = .{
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
    }
    arch_st.vcpu_count = @intCast(idx);
    devices.saveDevices(child, arch_st);

    g.space.copyToGuest(@intCast(data_ptr), std.mem.asBytes(arch_st)) catch
        return sbi_core.SBI_ERR_INVALID_ADDRESS;
    return sbi_core.SBI_SUCCESS;
}

pub fn restoreChildArchState(
    g: *Guest,
    child: *Guest,
    data_ptr: u64,
    data_len: u64,
) isize {
    if (data_ptr == 0 or data_len != @sizeOf(snap_abi.SnapshotArchState)) {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }
    const arch_st = g.allocator.create(snap_abi.SnapshotArchState) catch
        return sbi_core.SBI_ERR_FAILED;
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(arch_st));
        g.allocator.destroy(arch_st);
    }

    g.space.copyFromGuest(std.mem.asBytes(arch_st), @intCast(data_ptr)) catch
        return sbi_core.SBI_ERR_INVALID_ADDRESS;
    if (arch_st.magic != snap_abi.SNAPSHOT_ARCH_MAGIC or
        arch_st.version != snap_abi.SNAPSHOT_ARCH_VERSION or
        arch_st.vcpu_count != child.getVcoreCount() or
        !devices.validateDevices(child, arch_st))
    {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }

    if (isSnapshotForbiddenForChild(child)) return sbi_core.SBI_ERR_DENIED;
    child.stop();
    if (!builtin.is_test) {
        pcore.invalidateRemoteStage2Tlbs();
    }
    ipc.revokeParentForeignMaps(g, child);

    const ls = child.lifecycle_lock.lock();
    defer child.lifecycle_lock.unlock(ls);
    if (child.loadState() != .valid) return sbi_core.SBI_ERR_DENIED;
    if (arch_st.vcpu_count != child.getVcoreCount()) {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }

    @atomicStore(
        usize,
        &child.initial_entry_point,
        @intCast(arch_st.initial_entry_point),
        .release,
    );
    @atomicStore(
        usize,
        &child.initial_dtb_ptr,
        @intCast(arch_st.initial_dtb_ptr),
        .release,
    );

    const hgatp_val = if (child.space.mode == .h_paging)
        (if (child.space.paging) |*p| p.hgatp(child.vmid) else 0)
    else
        0;
    const now = riscv.readTime();
    devices.restoreDevices(child, arch_st);
    // DSX-011/DSX-031: Rekey per-VM DRBG on snapshot restore / live-clone so
    // cloned VMs never share cryptographic output streams.
    child.rng.rekey();

    const vs = child.vcores_lock.lock();
    defer child.vcores_lock.unlock(vs);
    var idx: usize = 0;
    var it = child.vcores.start;
    while (it) |node| : ({
        it = node.next;
        idx += 1;
    }) {
        const cvc = node.contents;
        const sv = arch_st.vcpus[idx];
        cvc.context = sv.context;
        cvc.context[0] = 0;
        cvc.machine = .{
            .mepc = sv.mepc,
            .mstatus = sanitizeMstatus(sv.mstatus),
            .hstatus = sanitizeHstatus(sv.hstatus),
            .hgatp = hgatp_val,
            .hvip = sv.hvip &
                (riscv.HVIP.VSSIP | riscv.HVIP.VSTIP | riscv.HVIP.VSEIP),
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
        cvc.timer_target = now +| sv.timer_delta;
        @atomicStore(u64, &cvc.virtual_time, sv.virtual_time, .release);
        @atomicStore(bool, &cvc.wfi_blocked, false, .seq_cst);
        @atomicStore(bool, &cvc.pending_ipi, false, .seq_cst);
        cvc.pending_vseip.store(false, .release);
        const st: vcore.VirtualCoreState =
            if (sv.is_runnable != 0 and sv.mepc != 0) .ready else .stopped;
        cvc.setState(st);
        if (st == .ready) scheduler.queue(cvc);
    }
    return sbi_core.SBI_SUCCESS;
}

pub fn resumeChildVcpus(child: *Guest) isize {
    if (isSnapshotForbiddenForChild(child)) return sbi_core.SBI_ERR_DENIED;
    if (child.acquireParent()) |parent| {
        defer parent.releaseRef();
        ipc.revokeParentForeignMaps(parent, child);
    }
    const ls = child.lifecycle_lock.lock();
    defer child.lifecycle_lock.unlock(ls);
    if (child.loadState() != .valid) return sbi_core.SBI_ERR_DENIED;
    const vs = child.vcores_lock.lock();
    defer child.vcores_lock.unlock(vs);
    var it = child.vcores.start;
    while (it) |node| : (it = node.next) {
        const cvc = node.contents;
        if (cvc.machine.mepc != 0) {
            @atomicStore(bool, &cvc.wfi_blocked, false, .seq_cst);
            cvc.setState(.ready);
            scheduler.queue(cvc);
        }
    }
    return sbi_core.SBI_SUCCESS;
}

pub fn handleSnapshot(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    a0: usize,
) void {
    if (guest.containment_mod.effectiveContainmentMode(g) != .normal) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SNAPSHOT,
            0,
        );
        return reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const args = g.space.readGuestStruct(snap_abi.SnapshotArgs, a0) catch
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    const op = std.enums.fromInt(snap_abi.SnapshotOp, args.op) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const cid = std.math.cast(usize, args.target_cid) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const child = g.acquireGuestByCid(cid) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    defer child.releaseRef();

    if (cid < guest.CID_FIRST_CHILD or child.loadParent() != g) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SNAPSHOT,
            cid,
        );
        return reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    if (isSnapshotForbiddenForChild(child)) {
        return reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    if (guest.containment_mod.effectiveContainmentMode(child) == .jail and
        (op == .restore_arch or op == .resume_guest))
    {
        return reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const vcnt = child.getVcoreCount();
    if (child.target_arch != .riscv64 or vcnt == 0 or
        vcnt > snap_abi.MAX_SNAPSHOT_VCPUS)
    {
        return reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
    }

    switch (op) {
        .pause => {
            child.stop();
            reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
        },
        .resume_guest => {
            reply(vc, ctx, resumeChildVcpus(child), 0);
        },
        .save_arch => {
            const rc = saveChildArchState(
                g,
                child,
                args.data_ptr,
                args.data_len,
            );
            reply(vc, ctx, rc, 0);
        },
        .restore_arch => {
            const rc = restoreChildArchState(
                g,
                child,
                args.data_ptr,
                args.data_len,
            );
            reply(vc, ctx, rc, 0);
        },
    }
}

test "sbi/snapshot module declarations" {
    _ = devices;
    _ = @import("snapshot/tests.zig");
    std.testing.refAllDecls(@This());
}
