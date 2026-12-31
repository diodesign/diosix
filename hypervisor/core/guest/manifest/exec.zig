// Guest VM DRAM fault helpers, virtual device setup, and execution lifecycle.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const hal = @import("../../hal.zig");
const physmem = @import("../../physmem.zig");
const scheduler = @import("../../scheduler.zig");
const guest_mod = @import("../../guest.zig");
const vcore = @import("../../vcore.zig");
const pcore = @import("../../pcore.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const emulation = @import("emulation");
const net_mod = @import("../net.zig");

pub const STOP_IPI_RETRY_SPINS: usize = 1024;
const STOP_BATCH_CAP: usize = 64;

pub const FaultQuotaAdjust = union(enum) {
    none,
    release: usize,
    consume: usize,
};

/// Overflow-safe DRAM GPA range membership check for on-demand fault mapping.
pub fn isGpaInDramRange(
    page_gpa: usize,
    base_gpa: usize,
    range_size: usize,
) bool {
    return range_size != 0 and page_gpa >= base_gpa and
        (page_gpa - base_gpa) < range_size;
}

/// Computes post-fault RAM quota delta between pre-reserved and mapped pages.
pub fn reconcileFaultQuota(reserved: usize, mapped: usize) FaultQuotaAdjust {
    if (mapped < reserved) return .{ .release = reserved - mapped };
    if (mapped > reserved) return .{ .consume = mapped - reserved };
    return .none;
}

/// Advances a DRAM fault cursor by one 4 KiB page or 2 MiB megapage, returning
/// `null` on address-space wraparound.
pub fn nextDramFaultGpa(page_gpa: usize, mapped: usize) ?usize {
    if (mapped > 1) {
        const mega_base = std.mem.alignBackward(
            usize,
            page_gpa,
            sv39x4.MEGAPAGE_SIZE,
        );
        return std.math.add(usize, mega_base, sv39x4.MEGAPAGE_SIZE) catch null;
    }
    return std.math.add(usize, page_gpa, physmem.PageSize) catch null;
}

/// Returns true iff a vCore snapshot indicates execution was ever started.
pub fn isVcoreStartedSnapshot(
    state: vcore.VirtualCoreState,
    last_queued_time: u64,
    last_dispatched_time: u64,
) bool {
    return state != .stopped or last_queued_time != 0 or
        last_dispatched_time != 0;
}

/// Returns true iff `stop()` must keep waiting for a remote or queued vCore.
pub fn isVcoreActiveForStop(
    running_cpu: ?usize,
    my_cpu: usize,
    is_queued: bool,
) bool {
    const remote_run = (running_cpu != null and running_cpu.? != my_cpu);
    return remote_run or is_queued;
}

/// Returns the post-reset target state for a vCore during guest reset:
/// primary vCore becomes `.ready`; secondary vCores remain `.stopped`.
pub fn resetTargetVcoreState(is_primary: bool) vcore.VirtualCoreState {
    return if (is_primary) .ready else .stopped;
}

/// Comptime-generic vCore reset driver: resets every vCore in list order,
/// transitions primary to `.ready` and secondaries to `.stopped`, and queues
/// the primary vCore iff `queue_primary` is true and at least one exists.
pub fn resetVcoreListWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    entry: usize,
    dtb: usize,
    queue_primary: bool,
) void {
    var is_primary = true;
    var primary_vc: ?Ops.VcorePtr = null;
    var cur = Ops.firstVcore(ctx);
    while (cur) |vc| : (cur = Ops.nextVcore(ctx, vc)) {
        Ops.resetVcore(ctx, vc, entry, dtb);
        Ops.setVcoreState(ctx, vc, resetTargetVcoreState(is_primary));
        if (is_primary) primary_vc = vc;
        is_primary = false;
    }
    if (queue_primary) {
        if (primary_vc) |pvc| Ops.queueVcore(ctx, pvc);
    }
}

/// Locked guest reset state machine: fails closed on `.dying`, resets devices
/// and vCores, and enqueues primary iff `queue_primary` is true.
pub fn executeResetForRunLocked(
    comptime Ops: type,
    ctx: Ops.Ctx,
    entry: usize,
    dtb: usize,
    queue_primary: bool,
) bool {
    if (!guest_mod.canResetState(Ops.loadState(ctx))) return false;
    Ops.resetGuestDevices(ctx, entry, dtb);
    Ops.resetVcores(ctx, entry, dtb, queue_primary);
    return true;
}

fn ensureGuestDramRangeMapped(
    g: *guest_mod.Guest,
    addr: usize,
    len: usize,
    req_perm: u64,
) bool {
    if (len == 0 or g.space.mode != .h_paging or g.space.base_hpa != 0) {
        return true;
    }
    const end = std.math.add(usize, addr, len) catch return false;
    var page_gpa = std.mem.alignBackward(usize, addr, physmem.PageSize);
    while (page_gpa < end) {
        if (g.space.translateGpaSpan(page_gpa, false) catch null) |span| {
            page_gpa = std.math.add(usize, page_gpa, span.max_chunk) catch
                break;
            continue;
        }
        if (!isGpaInDramRange(page_gpa, g.space.base_gpa, g.space.range_size)) {
            return false;
        }
        var reserved: usize = 0;
        if (g.tryReserveRamQuota(sv39x4.MEGAPAGE_PAGES)) {
            reserved = sv39x4.MEGAPAGE_PAGES;
        } else if (g.tryReserveRamQuota(1)) {
            reserved = 1;
        } else {
            return false;
        }
        const allow_2m = (reserved == sv39x4.MEGAPAGE_PAGES);
        const mapped = g.space.handleFaultPages(
            page_gpa,
            req_perm,
            allow_2m,
            g.loadHostPassthrough(),
        ) catch {
            g.releaseQuota(reserved, 0);
            return false;
        };
        switch (reconcileFaultQuota(reserved, mapped)) {
            .none => {},
            .release => |n| g.releaseQuota(n, 0),
            .consume => |n| g.consumeQuota(n, 0),
        }
        if (!builtin.is_test) {
            if (g.vmid != 0 and hal.getHgatpVmidMax() > 0) {
                if (mapped > 1) {
                    riscv.hfenceGvmaVmid(g.vmid);
                } else {
                    riscv.hfenceGvmaGpaVmid(page_gpa, g.vmid);
                }
            } else {
                pcore.this().markGstageDirty();
            }
        }
        page_gpa = nextDramFaultGpa(page_gpa, mapped) orelse break;
    }
    return true;
}

pub fn guestReadMemory(ctx: *anyopaque, gpa: u64, buf: []u8) bool {
    const g: *guest_mod.Guest = @ptrCast(@alignCast(ctx));
    const addr: usize = std.math.cast(usize, gpa) orelse return false;
    if (!ensureGuestDramRangeMapped(g, addr, buf.len, sv39x4.PTEFlags.read)) {
        return false;
    }
    g.space.copyFromGuest(buf, addr) catch return false;
    return true;
}

pub fn guestWriteMemory(ctx: *anyopaque, gpa: u64, buf: []const u8) bool {
    const g: *guest_mod.Guest = @ptrCast(@alignCast(ctx));
    const addr: usize = std.math.cast(usize, gpa) orelse return false;
    const rw_perm = sv39x4.PTEFlags.read | sv39x4.PTEFlags.write;
    if (!ensureGuestDramRangeMapped(g, addr, buf.len, rw_perm)) return false;
    g.space.copyToGuest(addr, buf) catch return false;
    return true;
}

pub fn initVirtualDevices(self: *guest_mod.Guest) void {
    const mem = emulation.MemoryAccessor{
        .ctx = self,
        .readFn = guestReadMemory,
        .writeFn = guestWriteMemory,
    };
    self.vsock = emulation.VirtioVsock{
        .guest_cid = self.local_cid,
        .mem = mem,
        .route_fn = guest_mod.lineage_mod.routeVsockPacket,
    };
    self.blk = emulation.VirtioBlk.init(self.space.base_gpa, mem);
    self.net_dev = emulation.VirtioNet.init(self.local_cid, mem);
    self.net_dev.tx_ctx = self;
    self.net_dev.tx_fn = net_mod.onVirtioNetTx;
}

pub fn hasAnyVcoreStarted(self: *const guest_mod.Guest) bool {
    if (@atomicLoad(usize, &self.initial_entry_point, .acquire) != 0) {
        return true;
    }
    const vs = @constCast(self).vcores_lock.lock();
    defer @constCast(self).vcores_lock.unlock(vs);
    var it = self.vcores.start;
    while (it) |node| : (it = node.next) {
        const vc = node.contents;
        if (isVcoreStartedSnapshot(
            vc.getState(),
            @atomicLoad(u64, &vc.last_queued_time, .monotonic),
            @atomicLoad(u64, &vc.last_dispatched_time, .monotonic),
        )) {
            return true;
        }
    }
    return false;
}

pub fn stop(self: *guest_mod.Guest) void {
    const my_cpu = if (builtin.is_test)
        0
    else
        riscv.getCPUContext().cpu_core_id;

    {
        const vs = self.vcores_lock.lock();
        defer self.vcores_lock.unlock(vs);
        var it = self.vcores.start;
        while (it) |node| : (it = node.next) {
            const vc = node.contents;
            @atomicStore(vcore.VirtualCoreState, &vc.state, .stopped, .seq_cst);
            if (@atomicLoad(bool, &vc.wfi_blocked, .acquire)) {
                _ = vc.tryWake();
            }
            @atomicStore(vcore.VirtualCoreState, &vc.state, .stopped, .seq_cst);
            @atomicStore(bool, &vc.wfi_blocked, false, .release);
            scheduler.dequeue(vc);
            if (!builtin.is_test) {
                if (vc.getRunningCpu()) |home_cpu| {
                    if (home_cpu != my_cpu) pcore.sendIpiToCpu(home_cpu);
                }
            }
        }
    }

    if (builtin.is_test) return;

    var spins: usize = 0;
    while (true) {
        pcore.serviceLocalStage2Shootdown();
        var batch: [STOP_BATCH_CAP]*vcore.VirtualCore = undefined;
        var batch_len: usize = 0;
        var any_active = false;
        {
            const vs = self.vcores_lock.lock();
            defer self.vcores_lock.unlock(vs);
            var it = self.vcores.start;
            while (it) |node| : (it = node.next) {
                const vc = node.contents;
                if (isVcoreActiveForStop(
                    vc.getRunningCpu(),
                    my_cpu,
                    @atomicLoad(bool, &vc.is_queued, .acquire),
                )) {
                    any_active = true;
                    if (batch_len < STOP_BATCH_CAP) {
                        batch[batch_len] = vc;
                        batch_len += 1;
                    }
                }
            }
        }
        if (!any_active) break;
        for (batch[0..batch_len]) |vc| {
            if (@atomicLoad(bool, &vc.is_queued, .acquire)) {
                scheduler.dequeue(vc);
            }
            if ((spins % STOP_IPI_RETRY_SPINS) == 0) {
                if (vc.getRunningCpu()) |cur_cpu| {
                    if (cur_cpu != my_cpu) pcore.sendIpiToCpu(cur_cpu);
                }
            }
        }
        spins +%= 1;
        std.atomic.spinLoopHint();
    }
}

const GuestResetOps = struct {
    pub const Ctx = *guest_mod.Guest;

    pub fn loadState(self: *guest_mod.Guest) guest_mod.GuestState {
        return self.loadState();
    }

    pub fn resetGuestDevices(
        self: *guest_mod.Guest,
        entry: usize,
        dtb: usize,
    ) void {
        @atomicStore(usize, &self.initial_entry_point, entry, .release);
        @atomicStore(usize, &self.initial_dtb_ptr, dtb, .release);
        guest_mod.tripwire_mod.resetTripwireState(self);
        if (self.acquireParentAllowDying()) |p| {
            defer p.releaseRef();
            p.security_events.purgeCid(self.local_cid);
            p.ctrl_rx.purgeCid(self.local_cid);
        }
        self.ctrl_rx.clear();
        self.uart = .{
            .guest_id = self.id,
            .out_ctx = self,
            .out_ctx_fn = guest_mod.Guest.guestUartOutputCtx,
            .in_ctx_fn = guest_mod.Guest.guestUartInputCtx,
            .peek_in_ctx_fn = guest_mod.Guest.guestUartHasInputCtx,
        };
        self.console_rx.clear();
        self.timer.reset();
        self.pic.reset();
        self.reservations.reset();
        self.rng.rekey();
    }

    pub fn resetVcores(
        self: *guest_mod.Guest,
        entry: usize,
        dtb: usize,
        queue_primary: bool,
    ) void {
        const VcNode = @import("../../dsa.zig").LinkedList(
            *vcore.VirtualCore,
        ).Node;
        const GPtr = *guest_mod.Guest;
        const VcOps = struct {
            pub const Ctx = GPtr;
            pub const VcorePtr = *VcNode;
            pub fn firstVcore(g: GPtr) ?VcorePtr {
                return g.vcores.start;
            }
            pub fn nextVcore(_: GPtr, n: VcorePtr) ?VcorePtr {
                return n.next;
            }
            pub fn resetVcore(_: GPtr, n: VcorePtr, e: usize, d: usize) void {
                n.contents.reset(e, d);
            }
            pub fn setVcoreState(
                _: GPtr,
                n: VcorePtr,
                st: vcore.VirtualCoreState,
            ) void {
                n.contents.setState(st);
            }
            pub fn queueVcore(_: GPtr, n: VcorePtr) void {
                scheduler.queue(n.contents);
            }
        };
        const vs = self.vcores_lock.lock();
        defer self.vcores_lock.unlock(vs);
        resetVcoreListWith(VcOps, self, entry, dtb, queue_primary);
    }
};

fn resetForRunLocked(
    self: *guest_mod.Guest,
    entry: usize,
    dtb: usize,
    queue_primary: bool,
) bool {
    return executeResetForRunLocked(
        GuestResetOps,
        self,
        entry,
        dtb,
        queue_primary,
    );
}

/// Resets the guest for execution while enforcing `.dying` as irreversible.
pub fn tryResetForRun(self: *guest_mod.Guest, entry: usize, dtb: usize) bool {
    const ls = self.lifecycle_lock.lock();
    defer self.lifecycle_lock.unlock(ls);
    return resetForRunLocked(self, entry, dtb, false);
}

/// Resets and enqueues vCPU 0 atomically under `lifecycle_lock` so a concurrent
/// `terminateWithCode` can never resurrect a dying guest into the scheduler.
pub fn tryResetAndQueuePrimary(
    self: *guest_mod.Guest,
    entry: usize,
    dtb: usize,
) bool {
    const ls = self.lifecycle_lock.lock();
    defer self.lifecycle_lock.unlock(ls);
    return resetForRunLocked(self, entry, dtb, true);
}

pub fn resetForRun(self: *guest_mod.Guest, entry: usize, dtb: usize) void {
    _ = tryResetForRun(self, entry, dtb);
}

test "manifest/exec declarations" {
    std.testing.refAllDecls(@This());
}
