// Guest VM manifest storage and execution lifecycle state helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");
const guest_mod = @import("../guest.zig");
const vcore = @import("../vcore.zig");
const sbi = @import("interface").sbi;
const pcore = @import("../pcore.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const emulation = @import("emulation");
const quota_mod = @import("quota.zig");
pub const net_mod = @import("net.zig");

pub const STOP_IPI_RETRY_SPINS: usize = 1024;
const STOP_BATCH_CAP: usize = 64;
pub const NetPort = net_mod.NetPort;
pub const deliverToChildUpstream = net_mod.deliverToChildUpstream;
pub const deliverToParentDownstream = net_mod.deliverToParentDownstream;
pub const routeEthernetFrameOnPort = net_mod.routeEthernetFrameOnPort;
pub const routeEthernetFrame = net_mod.routeEthernetFrame;
pub const onVirtioNetTx = net_mod.onVirtioNetTx;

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
        if (g.space.range_size == 0 or page_gpa < g.space.base_gpa or
            (page_gpa - g.space.base_gpa) >= g.space.range_size)
        {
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
        if (mapped < reserved) {
            g.releaseQuota(reserved - mapped, 0);
        } else if (mapped > reserved) {
            g.consumeQuota(mapped - reserved, 0);
        }
        if (!builtin.is_test) {
            if (g.vmid != 0 and riscv.csr.hgatp_vmid_max > 0) {
                if (mapped > 1) {
                    riscv.hfenceGvmaVmid(g.vmid);
                } else {
                    riscv.hfenceGvmaGpaVmid(page_gpa, g.vmid);
                }
            } else {
                pcore.this().markGstageDirty();
            }
        }
        if (mapped > 1) {
            const mega_base = std.mem.alignBackward(
                usize,
                page_gpa,
                sv39x4.MEGAPAGE_SIZE,
            );
            page_gpa = std.math.add(
                usize,
                mega_base,
                sv39x4.MEGAPAGE_SIZE,
            ) catch break;
        } else {
            page_gpa = std.math.add(usize, page_gpa, physmem.PageSize) catch
                break;
        }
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
        .router = emulation.global_vsock_router,
        .route_fn = guest_mod.lineage_mod.routeVsockPacket,
    };
    emulation.global_vsock_router.register(&self.vsock);
    self.blk = emulation.VirtioBlk.init(self.space.base_gpa, mem);
    self.net_dev = emulation.VirtioNet.init(self.local_cid, mem);
    self.net_dev.tx_ctx = self;
    self.net_dev.tx_fn = onVirtioNetTx;
}

fn freeManifestPages(hpa: usize, pages: usize) void {
    if (hpa == 0 or pages == 0) return;
    for (0..pages) |i| {
        physmem.decrementPageRef(hpa + (i * physmem.PageSize));
    }
}

fn swapManifestPages(
    self: *guest_mod.Guest,
    new_hpa: usize,
    new_len: usize,
    new_pages: usize,
    sync_net_policy: bool,
) void {
    const old = blk: {
        const s = self.manifest_lock.lock();
        defer self.manifest_lock.unlock(s);
        const prev = .{
            .hpa = self.manifest_hpa,
            .pages = self.manifest_pages,
        };
        self.manifest_hpa = new_hpa;
        self.manifest_len = new_len;
        self.manifest_pages = new_pages;
        if (sync_net_policy and new_hpa != 0 and new_len > 0) {
            const slice = @as([*]const u8, @ptrFromInt(new_hpa))[0..new_len];
            net_mod.syncNetPolicyFromManifest(self, slice);
        }
        break :blk prev;
    };
    if (old.pages > 0) {
        freeManifestPages(old.hpa, old.pages);
        self.releaseQuota(old.pages, 0);
    }
}

/// Replaces `self`'s manifest in a single buddy-page allocation charged to
/// `self`'s RAM quota (avoiding M-mode per-CPU heap exhaustion and double
/// allocation). Only syncs network router/IP policy when `sync_net_policy`
/// is true (parent-only, never `CID_SELF`).
pub fn setManifestFromGuest(
    self: *guest_mod.Guest,
    src_space: *const @import("../vm.zig").GuestSpace,
    src_gpa: usize,
    data_len: usize,
    sync_net_policy: bool,
) !void {
    if (data_len == 0 or data_len > guest_mod.MAX_MANIFEST_SIZE_BYTES) {
        return error.ManifestTooLarge;
    }
    const num_pages = std.mem.alignForward(
        usize,
        data_len,
        physmem.PageSize,
    ) / physmem.PageSize;
    if (!self.tryReserveRamQuota(num_pages)) return error.OutOfMemory;
    errdefer self.releaseQuota(num_pages, 0);

    const hpa = try physmem.allocContiguousPages(num_pages);
    errdefer freeManifestPages(hpa, num_pages);

    const dst = @as([*]u8, @ptrFromInt(hpa))[0..data_len];
    try src_space.copyFromGuest(dst, src_gpa);
    swapManifestPages(self, hpa, data_len, num_pages, sync_net_policy);
}

pub fn setManifest(self: *guest_mod.Guest, data: []const u8) !void {
    if (data.len == 0 or data.len > guest_mod.MAX_MANIFEST_SIZE_BYTES) {
        return error.ManifestTooLarge;
    }
    const num_pages = std.mem.alignForward(
        usize,
        data.len,
        physmem.PageSize,
    ) / physmem.PageSize;
    if (!self.tryReserveRamQuota(num_pages)) return error.OutOfMemory;
    errdefer self.releaseQuota(num_pages, 0);

    const hpa = try physmem.allocContiguousPages(num_pages);
    errdefer freeManifestPages(hpa, num_pages);

    @memcpy(@as([*]u8, @ptrFromInt(hpa))[0..data.len], data);
    swapManifestPages(self, hpa, data.len, num_pages, false);
}

/// Copies `self`'s manifest directly to `dst_space` without heap allocation,
/// pinning buddy page refcounts outside `manifest_lock`.
pub fn copyManifestToGuest(
    self: *guest_mod.Guest,
    dst_space: *const @import("../vm.zig").GuestSpace,
    dst_gpa: usize,
    max_len: usize,
) !struct { actual_len: usize, copied_len: usize } {
    const Snap = struct { hpa: usize, len: usize, pages: usize };
    const snap: Snap = blk: {
        const s = self.manifest_lock.lock();
        defer self.manifest_lock.unlock(s);
        if (self.manifest_hpa == 0 or self.manifest_len == 0) {
            break :blk .{ .hpa = 0, .len = 0, .pages = 0 };
        }
        for (0..self.manifest_pages) |i| {
            const p = self.manifest_hpa + (i * physmem.PageSize);
            physmem.incrementPageRef(p);
        }
        break :blk .{
            .hpa = self.manifest_hpa,
            .len = self.manifest_len,
            .pages = self.manifest_pages,
        };
    };
    defer freeManifestPages(snap.hpa, snap.pages);

    if (snap.len == 0 or max_len == 0 or dst_gpa == 0) {
        return .{ .actual_len = snap.len, .copied_len = 0 };
    }
    const copy_len: usize = @min(max_len, snap.len);
    const src = @as([*]const u8, @ptrFromInt(snap.hpa))[0..copy_len];
    try dst_space.copyToGuest(dst_gpa, src);
    return .{ .actual_len = snap.len, .copied_len = copy_len };
}

pub fn clearManifest(self: *guest_mod.Guest) void {
    swapManifestPages(self, 0, 0, 0, false);
}

pub fn readManifest(self: *guest_mod.Guest, out_buf: []u8) ?usize {
    const s = self.manifest_lock.lock();
    defer self.manifest_lock.unlock(s);
    if (self.manifest_hpa != 0 and self.manifest_len > 0) {
        const ptr: [*]const u8 = @ptrFromInt(self.manifest_hpa);
        const m = ptr[0..self.manifest_len];
        const copy_len: usize = @min(out_buf.len, m.len);
        @memcpy(out_buf[0..copy_len], m[0..copy_len]);
        return m.len;
    }
    return null;
}

pub fn getManifestLength(self: *guest_mod.Guest) usize {
    const s = self.manifest_lock.lock();
    defer self.manifest_lock.unlock(s);
    return self.manifest_len;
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
        if (vc.getState() != .stopped or
            @atomicLoad(u64, &vc.last_queued_time, .monotonic) != 0 or
            @atomicLoad(u64, &vc.last_dispatched_time, .monotonic) != 0)
        {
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

    // Pass 1: mark every vCore stopped, wake from WFI, and dequeue under lock.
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

    // Pass 2: wait unconditionally (with periodic IPIs and local shootdown
    // servicing) until zero remote harts execute or hold any vCore queued.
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
                const run_cpu = vc.getRunningCpu();
                const remote_run = (run_cpu != null and run_cpu.? != my_cpu);
                const queued = @atomicLoad(bool, &vc.is_queued, .acquire);
                if (remote_run or queued) {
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

fn resetForRunLocked(
    self: *guest_mod.Guest,
    entry: usize,
    dtb: usize,
    queue_primary: bool,
) bool {
    if (self.loadState() == .dying) return false;
    @atomicStore(usize, &self.initial_entry_point, entry, .release);
    @atomicStore(usize, &self.initial_dtb_ptr, dtb, .release);
    guest_mod.tripwire_mod.resetTripwireState(self);
    if (self.loadParent()) |p| {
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
    const vs = self.vcores_lock.lock();
    defer self.vcores_lock.unlock(vs);
    var is_primary = true;
    var primary_vc: ?*vcore.VirtualCore = null;
    var it = self.vcores.start;
    while (it) |node| : (it = node.next) {
        const vc = node.contents;
        vc.reset(entry, dtb);
        vc.setState(if (is_primary) .ready else .stopped);
        if (is_primary) primary_vc = vc;
        is_primary = false;
    }
    if (queue_primary) {
        if (primary_vc) |pvc| scheduler.queue(pvc);
    }
    return true;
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

test "guest/manifest module declarations" {
    _ = net_mod;
    std.testing.refAllDecls(@This());
}
