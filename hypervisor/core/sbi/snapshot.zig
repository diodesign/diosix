// M-mode SBI handler for child VM pause, resume, and arch/device snapshots.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const fp = @import("../../hardware/native/cpu/riscv64/xint/fp.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const pcore = @import("../pcore.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const scheduler = @import("../scheduler.zig");
const physmem = @import("../physmem.zig");
const sbi_core = @import("../sbi.zig");
const ipc = @import("ipc.zig");
const devices = @import("snapshot/devices.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;
const snap_abi = interface.snapshot;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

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
    arch_st.initial_entry_point = child.initial_entry_point;
    arch_st.initial_dtb_ptr = child.initial_dtb_ptr;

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
                .virtual_time = cvc.virtual_time,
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

    child.stop();
    if (!builtin.is_test) {
        pcore.invalidateRemoteStage2Tlbs();
    }

    const ls = child.lifecycle_lock.lock();
    defer child.lifecycle_lock.unlock(ls);
    if (child.loadState() != .valid) return sbi_core.SBI_ERR_DENIED;
    if (arch_st.vcpu_count != child.getVcoreCount()) {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }

    child.initial_entry_point = @intCast(arch_st.initial_entry_point);
    child.initial_dtb_ptr = @intCast(arch_st.initial_dtb_ptr);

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
        cvc.virtual_time = sv.virtual_time;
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
    if (ipc.isChildConfidentialLocked(child) or child.is_dma_trusted) {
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

test "sbi/snapshot: round-trip save, jail block, & privilege sanitization" {
    _ = devices;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    scheduler.init();
    scheduler.initCpu();
    var phys = try physmem.initForTest(alloc, 2048);
    defer phys.deinit();

    const parent =
        try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer parent.deinit();
    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();
    const cvc = child.vcores.start.?.contents;
    cvc.machine.mepc = 0xe000_1234;
    cvc.context[@backingInt(arch.Register.sp)] = 0xe00f_ff00;
    cvc.state = .ready;
    child.net_dev.queues[0].num = 64;
    child.net_dev.queues[0].desc_gpa = 0xe000_8000;
    child.net_dev.queues[0].driver_gpa = 0xe001_0000;
    child.net_dev.queues[0].device_gpa = 0xe002_0000;
    child.net_dev.queues[0].ready = true;
    child.net_dev.queues[0].last_used_idx = 11;

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    for (0..5) |pi| {
        const hp = try physmem.allocPage();
        const gpa = 0x8000_0000 + pi * physmem.PageSize;
        try parent.space.map(gpa, hp, physmem.PageSize, rw);
        physmem.decrementPageRef(hp);
    }

    const s_args = snap_abi.SnapshotArgs{
        .target_cid = child.local_cid,
        .op = @backingInt(snap_abi.SnapshotOp.save_arch),
        .data_ptr = 0x8000_1000,
        .data_len = @sizeOf(snap_abi.SnapshotArchState),
    };
    try parent.space.writeGuestStruct(
        snap_abi.SnapshotArgs,
        0x8000_0000,
        s_args,
    );
    var vc = vcore.VirtualCore.init(0, parent, 0x8000_0000, 0, .normal);
    var ctx: ThreadCtx = @splat(0);
    ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.SNAPSHOT;
    ctx[@backingInt(arch.Register.a0)] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    const a0i = @backingInt(arch.Register.a0);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);

    // Poison guest RAM snapshot with MPP_MACHINE and restore -> must clamp!
    const snap_st = try alloc.create(snap_abi.SnapshotArchState);
    defer alloc.destroy(snap_st);
    try parent.space.copyFromGuest(std.mem.asBytes(snap_st), 0x8000_1000);
    snap_st.vcpus[0].mstatus |= riscv.MSTATUS.MPP_MACHINE;
    const a2i = @backingInt(arch.Register.a2);
    snap_st.vcpus[0].context[a2i] = 0x1234_5678;
    try parent.space.copyToGuest(0x8000_1000, std.mem.asBytes(snap_st));

    const r_args = snap_abi.SnapshotArgs{
        .target_cid = child.local_cid,
        .op = @backingInt(snap_abi.SnapshotOp.restore_arch),
        .data_ptr = 0x8000_1000,
        .data_len = @sizeOf(snap_abi.SnapshotArchState),
    };
    try parent.space.writeGuestStruct(
        snap_abi.SnapshotArgs,
        0x8000_0000,
        r_args,
    );
    ctx[a0i] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);
    try t.expectEqual(@as(u64, 0x1234_5678), cvc.context[a2i]);
    const mpp_bits = cvc.machine.mstatus & riscv.MSTATUS.MPP_MASK;
    try t.expect(mpp_bits != riscv.MSTATUS.MPP_MACHINE);
    try t.expectEqual(@as(u16, 11), child.net_dev.queues[0].last_used_idx);

    child.containment_mode = 2; // Jail blocks restore/resume, allows save.
    ctx[a0i] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    try t.expectEqual(denied, ctx[a0i]);

    const res_args = snap_abi.SnapshotArgs{
        .target_cid = child.local_cid,
        .op = @backingInt(snap_abi.SnapshotOp.resume_guest),
    };
    try parent.space.writeGuestStruct(
        snap_abi.SnapshotArgs,
        0x8000_0000,
        res_args,
    );
    ctx[a0i] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    try t.expectEqual(denied, ctx[a0i]);

    try parent.space.writeGuestStruct(
        snap_abi.SnapshotArgs,
        0x8000_0000,
        s_args,
    );
    ctx[a0i] = 0x8000_0000;
    sbi_core.handle(&vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);
    _ = devices;
}
