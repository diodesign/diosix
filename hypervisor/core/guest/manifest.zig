// Guest VM manifest storage and execution lifecycle re-exports.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../physmem.zig");
const guest_mod = @import("../guest.zig");
const vm_space = @import("../vm.zig");
pub const net_mod = @import("net.zig");
pub const exec = @import("manifest/exec.zig");

pub const STOP_IPI_RETRY_SPINS: usize = exec.STOP_IPI_RETRY_SPINS;
pub const FaultQuotaAdjust = exec.FaultQuotaAdjust;
pub const NetPort = net_mod.NetPort;
pub const deliverToChildUpstream = net_mod.deliverToChildUpstream;
pub const deliverToParentDownstream = net_mod.deliverToParentDownstream;
pub const routeEthernetFrameOnPort = net_mod.routeEthernetFrameOnPort;
pub const routeEthernetFrame = net_mod.routeEthernetFrame;
pub const onVirtioNetTx = net_mod.onVirtioNetTx;

pub const guestReadMemory = exec.guestReadMemory;
pub const guestWriteMemory = exec.guestWriteMemory;
pub const initVirtualDevices = exec.initVirtualDevices;
pub const hasAnyVcoreStarted = exec.hasAnyVcoreStarted;
pub const stop = exec.stop;
pub const tryResetForRun = exec.tryResetForRun;
pub const tryResetAndQueuePrimary = exec.tryResetAndQueuePrimary;
pub const resetForRun = exec.resetForRun;

pub const ManifestMeta = struct {
    hpa: usize = 0,
    len: usize = 0,
    pages: usize = 0,
};

pub const ManifestCopyResult = struct {
    actual_len: usize,
    copied_len: usize,
};

/// Validates manifest byte length in `(0, MAX_MANIFEST_SIZE_BYTES]` and returns
/// the exact contiguous page count required.
pub fn validateManifestPages(data_len: usize) error{ManifestTooLarge}!usize {
    if (data_len == 0 or data_len > guest_mod.MAX_MANIFEST_SIZE_BYTES) {
        return error.ManifestTooLarge;
    }
    return std.mem.alignForward(usize, data_len, physmem.PageSize) /
        physmem.PageSize;
}

/// Swaps manifest metadata under `manifest_lock`, returning the old slot.
pub fn swapManifestMetaLocked(
    hpa_ptr: *usize,
    len_ptr: *usize,
    pages_ptr: *usize,
    next: ManifestMeta,
) ManifestMeta {
    const prev = ManifestMeta{
        .hpa = hpa_ptr.*,
        .len = len_ptr.*,
        .pages = pages_ptr.*,
    };
    hpa_ptr.* = next.hpa;
    len_ptr.* = next.len;
    pages_ptr.* = next.pages;
    return prev;
}

/// Computes bounded manifest copy-out lengths; returns zero copied bytes when
/// manifest is empty, `max_len == 0`, or `dst_gpa == 0`.
pub fn planManifestCopyToGuest(
    meta: ManifestMeta,
    dst_gpa: usize,
    max_len: usize,
) ManifestCopyResult {
    if (meta.hpa == 0 or meta.len == 0) {
        return .{ .actual_len = 0, .copied_len = 0 };
    }
    if (max_len == 0 or dst_gpa == 0) {
        return .{ .actual_len = meta.len, .copied_len = 0 };
    }
    return .{
        .actual_len = meta.len,
        .copied_len = @min(max_len, meta.len),
    };
}

/// Computes bounded host-buffer read lengths for `readManifest`.
pub fn computeManifestReadLen(
    meta: ManifestMeta,
    out_cap: usize,
) ?ManifestCopyResult {
    if (meta.hpa == 0 or meta.len == 0) return null;
    return .{
        .actual_len = meta.len,
        .copied_len = @min(out_cap, meta.len),
    };
}

/// Transactional manifest replacement driver guaranteeing zero page/quota
/// leaks across validation, quota, allocation, and copy failure paths.
pub fn replaceManifestWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    data_len: usize,
    sync_net_policy: bool,
) Ops.Err!void {
    const num_pages = try validateManifestPages(data_len);
    if (!Ops.tryReserveQuota(ctx, num_pages)) return error.OutOfMemory;
    errdefer Ops.releaseQuota(ctx, num_pages);

    const hpa = try Ops.allocPages(ctx, num_pages);
    errdefer Ops.freePages(ctx, hpa, num_pages);

    try Ops.populate(ctx, hpa, data_len);
    const old = Ops.swapLocked(
        ctx,
        .{ .hpa = hpa, .len = data_len, .pages = num_pages },
        sync_net_policy,
    );
    if (old.pages > 0) {
        Ops.freePages(ctx, old.hpa, old.pages);
        Ops.releaseQuota(ctx, old.pages);
    }
}

/// Pinned manifest copy-out driver guaranteeing balanced page refcounts even
/// when `copyOut` faults.
pub fn copyManifestWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    dst_gpa: usize,
    max_len: usize,
) Ops.Err!ManifestCopyResult {
    const snap = Ops.pinSnapshotLocked(ctx);
    defer Ops.unpinPages(ctx, snap.hpa, snap.pages);

    const plan = planManifestCopyToGuest(snap, dst_gpa, max_len);
    if (plan.copied_len == 0) return plan;
    try Ops.copyOut(ctx, snap.hpa, dst_gpa, plan.copied_len);
    return plan;
}

fn freeManifestPages(hpa: usize, pages: usize) void {
    if (hpa == 0 or pages == 0) return;
    for (0..pages) |i| {
        physmem.decrementPageRef(hpa + (i * physmem.PageSize));
    }
}

fn swapManifestLocked(
    self: *guest_mod.Guest,
    next: ManifestMeta,
    sync_net_policy: bool,
) ManifestMeta {
    const s = self.manifest_lock.lock();
    defer self.manifest_lock.unlock(s);
    const prev = swapManifestMetaLocked(
        &self.manifest_hpa,
        &self.manifest_len,
        &self.manifest_pages,
        next,
    );
    if (sync_net_policy and next.hpa != 0 and next.len > 0) {
        const slice = @as([*]const u8, @ptrFromInt(next.hpa))[0..next.len];
        net_mod.syncNetPolicyFromManifest(self, slice);
    }
    return prev;
}

const ManifestSource = union(enum) {
    host_slice: []const u8,
    guest_space: struct { space: *const vm_space.GuestSpace, gpa: usize },
};

const GuestReplaceCtx = struct {
    g: *guest_mod.Guest,
    src: ManifestSource,
};

const GuestReplaceOps = struct {
    pub const Ctx = GuestReplaceCtx;
    pub const Err = anyerror;
    pub fn tryReserveQuota(c: Ctx, pages: usize) bool {
        return c.g.tryReserveRamQuota(pages);
    }
    pub fn releaseQuota(c: Ctx, pages: usize) void {
        c.g.releaseQuota(pages, 0);
    }
    pub fn allocPages(_: Ctx, pages: usize) !usize {
        return physmem.allocContiguousPages(pages);
    }
    pub fn freePages(_: Ctx, hpa: usize, pages: usize) void {
        freeManifestPages(hpa, pages);
    }
    pub fn populate(c: Ctx, hpa: usize, len: usize) !void {
        const dst = @as([*]u8, @ptrFromInt(hpa))[0..len];
        switch (c.src) {
            .host_slice => |s| @memcpy(dst, s[0..len]),
            .guest_space => |gs| try gs.space.copyFromGuest(dst, gs.gpa),
        }
    }
    pub fn swapLocked(c: Ctx, next: ManifestMeta, sync: bool) ManifestMeta {
        return swapManifestLocked(c.g, next, sync);
    }
};

/// Replaces `self`'s manifest in a single buddy-page allocation charged to
/// `self`'s RAM quota. Only syncs network router/IP policy when
/// `sync_net_policy` is true (parent-only, never `CID_SELF`).
pub fn setManifestFromGuest(
    self: *guest_mod.Guest,
    src_space: *const vm_space.GuestSpace,
    src_gpa: usize,
    data_len: usize,
    sync_net_policy: bool,
) !void {
    try replaceManifestWith(
        GuestReplaceOps,
        .{ .g = self, .src = .{ .guest_space = .{
            .space = src_space,
            .gpa = src_gpa,
        } } },
        data_len,
        sync_net_policy,
    );
}

pub fn setManifest(self: *guest_mod.Guest, data: []const u8) !void {
    try replaceManifestWith(
        GuestReplaceOps,
        .{ .g = self, .src = .{ .host_slice = data } },
        data.len,
        false,
    );
}

/// Copies `self`'s manifest directly to `dst_space` without heap allocation,
/// pinning buddy page refcounts outside `manifest_lock`.
pub fn copyManifestToGuest(
    self: *guest_mod.Guest,
    dst_space: *const vm_space.GuestSpace,
    dst_gpa: usize,
    max_len: usize,
) !ManifestCopyResult {
    const CopyCtx = struct {
        g: *guest_mod.Guest,
        dst_space: *const vm_space.GuestSpace,
    };
    const Ops = struct {
        pub const Ctx = CopyCtx;
        pub const Err = anyerror;
        pub fn pinSnapshotLocked(c: CopyCtx) ManifestMeta {
            const s = c.g.manifest_lock.lock();
            defer c.g.manifest_lock.unlock(s);
            if (c.g.manifest_hpa == 0 or c.g.manifest_len == 0) return .{};
            for (0..c.g.manifest_pages) |i| {
                physmem.incrementPageRef(
                    c.g.manifest_hpa + (i * physmem.PageSize),
                );
            }
            return .{
                .hpa = c.g.manifest_hpa,
                .len = c.g.manifest_len,
                .pages = c.g.manifest_pages,
            };
        }
        pub fn unpinPages(_: CopyCtx, hpa: usize, pages: usize) void {
            freeManifestPages(hpa, pages);
        }
        pub fn copyOut(c: CopyCtx, hpa: usize, gpa: usize, len: usize) !void {
            const src = @as([*]const u8, @ptrFromInt(hpa))[0..len];
            try c.dst_space.copyToGuest(gpa, src);
        }
    };
    return copyManifestWith(
        Ops,
        .{ .g = self, .dst_space = dst_space },
        dst_gpa,
        max_len,
    );
}

pub fn clearManifest(self: *guest_mod.Guest) void {
    const old = swapManifestLocked(self, .{}, false);
    if (old.pages > 0) {
        freeManifestPages(old.hpa, old.pages);
        self.releaseQuota(old.pages, 0);
    }
}

pub fn readManifest(self: *guest_mod.Guest, out_buf: []u8) ?usize {
    const s = self.manifest_lock.lock();
    defer self.manifest_lock.unlock(s);
    const plan = computeManifestReadLen(
        .{
            .hpa = self.manifest_hpa,
            .len = self.manifest_len,
            .pages = self.manifest_pages,
        },
        out_buf.len,
    ) orelse return null;
    const ptr: [*]const u8 = @ptrFromInt(self.manifest_hpa);
    @memcpy(out_buf[0..plan.copied_len], ptr[0..plan.copied_len]);
    return plan.actual_len;
}

pub fn getManifestLength(self: *guest_mod.Guest) usize {
    const s = self.manifest_lock.lock();
    defer self.manifest_lock.unlock(s);
    return self.manifest_len;
}

test "guest/manifest module declarations" {
    _ = net_mod;
    _ = exec;
    std.testing.refAllDecls(@This());
}
