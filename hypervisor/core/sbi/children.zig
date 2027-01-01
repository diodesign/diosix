// Diosix SBI Direct Child Enumeration Handler (`DIOSIX.LIST_CHILDREN`, FID 38).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const dsa = @import("../dsa.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const sbi_core = @import("../sbi.zig");
const interface = @import("interface").sbi;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

/// Pure snapshot of a direct child's fields used to build `ChildSummary`.
pub const ChildSummaryInput = struct {
    cid: u64 = 0,
    vcpus: u64 = 0,
    range_size: usize = 0,
    used_ram: usize = 0,
    max_ram: usize = 0,
    upstream_cid: u64 = 0,
    pcpu_quota_pct: u32 = 0,
    assigned_ipv4: u32 = 0,
    target_arch: u8 = 0,
    containment_mode: u8 = 0,
    is_trusted: bool = false,
    is_steward: bool = false,
    is_standby_root: bool = false,
    is_confidential: bool = false,
    is_net_isolated: bool = false,
    is_net_router: bool = false,
    is_dma_trusted: bool = false,
};

/// Computes reported effective RAM pages for a direct child VM.
pub fn computeEffectiveRamPages(
    range_size: usize,
    used_ram: usize,
    max_ram: usize,
) usize {
    const max_u = std.math.maxInt(usize);
    if (range_size > 0) return range_size / physmem.PageSize;
    if (used_ram > 0 and used_ram != max_u) return used_ram;
    if (max_ram > 0 and max_ram != max_u) return max_ram;
    return sbi_core.DEFAULT_CHILD_RAM_BYTES / physmem.PageSize;
}

/// Packs a `ChildSummaryInput` snapshot into the C-ABI `ChildSummary` wire
/// format with zeroed reserved bytes.
pub fn buildChildSummary(in: ChildSummaryInput) interface.ChildSummary {
    const F = interface.ChildSummaryFlags;
    var flags: u32 = 0;
    if (in.is_trusted) flags |= F.TRUSTED;
    if (in.is_steward) flags |= F.STEWARD;
    if (in.is_standby_root) flags |= F.STANDBY_ROOT;
    if (in.is_confidential) flags |= F.CONFIDENTIAL;
    if (in.is_net_isolated) flags |= F.NET_ISOLATED;
    if (in.is_net_router) flags |= F.NET_ROUTER;
    if (in.is_dma_trusted) flags |= F.DMA_TRUSTED;

    return .{
        .cid = in.cid,
        .vcpus = in.vcpus,
        .ram_pages = computeEffectiveRamPages(
            in.range_size,
            in.used_ram,
            in.max_ram,
        ),
        .upstream_cid = in.upstream_cid,
        .pcpu_quota_pct = in.pcpu_quota_pct,
        .flags = flags,
        .assigned_ipv4 = in.assigned_ipv4,
        .target_arch = in.target_arch,
        .containment_mode = in.containment_mode,
    };
}

/// Enumerates direct active children of `g` under tree lock and writes a
/// paginated batch of `ChildSummary` records into `args.entries_ptr`.
pub fn handleListChildrenWith(
    comptime Ops: type,
    comptime max_batch: usize,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    args_gpa: usize,
) void {
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.LIST_CHILDREN, 0, 0)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    var args = Ops.readListChildrenArgs(g, args_gpa) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };

    const batch_cap: usize = @min(@as(usize, args.max_entries), max_batch);
    var dst_gpa: usize = 0;
    if (batch_cap > 0) {
        dst_gpa = std.math.cast(usize, args.entries_ptr) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
        if (dst_gpa == 0) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        }
        const cap_bytes = batch_cap * @sizeOf(interface.ChildSummary);
        _ = std.math.add(usize, dst_gpa, cap_bytes) catch {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
    }

    var summaries: [max_batch]interface.ChildSummary = undefined;
    defer Ops.zeroBytes(std.mem.asBytes(&summaries));
    var returned: usize = 0;
    var total: usize = 0;

    {
        const s = Ops.lockTree(g);
        defer Ops.unlockTree(g, s);
        var it = Ops.firstChild(g);
        while (it) |node| : (it = Ops.nextChild(node)) {
            if (!Ops.isChildValid(node)) continue;
            if (total >= args.start_index and returned < batch_cap) {
                summaries[returned] = buildChildSummary(
                    Ops.snapshotChild(node),
                );
                returned += 1;
            }
            total += 1;
        }
    }

    if (returned > 0) {
        const bytes_len = returned * @sizeOf(interface.ChildSummary);
        const raw = std.mem.sliceAsBytes(summaries[0..returned]);
        Ops.copyToGuest(g, dst_gpa, raw[0..bytes_len]) catch {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
    }

    args.returned_count = @intCast(returned);
    args.total_count = @intCast(@min(total, std.math.maxInt(u32)));
    Ops.writeListChildrenArgs(g, args_gpa, args) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, returned);
}

const NativeChildrenOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *ThreadCtx;
    pub const GuestPtr = *Guest;
    pub const LockToken = usize;
    pub const ChildNode = *dsa.LinkedList(*Guest).Node;

    pub const reply = @import("children.zig").reply;
    pub const enforceDiosixCall = guest.containment_mod.enforceDiosixCall;

    pub fn readListChildrenArgs(
        g: GuestPtr,
        gpa: usize,
    ) anyerror!interface.ListChildrenArgs {
        return g.space.readGuestStruct(interface.ListChildrenArgs, gpa);
    }
    pub fn writeListChildrenArgs(
        g: GuestPtr,
        gpa: usize,
        args: interface.ListChildrenArgs,
    ) anyerror!void {
        return g.space.writeGuestStruct(interface.ListChildrenArgs, gpa, args);
    }
    pub fn copyToGuest(
        g: GuestPtr,
        gpa: usize,
        data: []const u8,
    ) anyerror!void {
        return g.space.copyToGuest(gpa, data);
    }
    pub fn zeroBytes(buf: []u8) void {
        std.crypto.secureZero(u8, buf);
    }
    pub fn lockTree(g: GuestPtr) LockToken {
        return g.tree_lock.lock();
    }
    pub fn unlockTree(g: GuestPtr, token: LockToken) void {
        g.tree_lock.unlock(token);
    }
    pub fn firstChild(g: GuestPtr) ?ChildNode {
        return g.children.start;
    }
    pub fn nextChild(node: ChildNode) ?ChildNode {
        return node.next;
    }
    pub fn isChildValid(node: ChildNode) bool {
        return node.contents.loadState() == .valid;
    }
    pub fn snapshotChild(node: ChildNode) ChildSummaryInput {
        const child = node.contents;
        return .{
            .cid = child.local_cid,
            .vcpus = child.getVcoreCount(),
            .range_size = child.space.range_size,
            .used_ram = @atomicLoad(
                usize,
                &child.quotas.used_ram_pages,
                .acquire,
            ),
            .max_ram = @atomicLoad(
                usize,
                &child.quotas.max_ram_pages,
                .acquire,
            ),
            .upstream_cid = child.getNetUpstreamCid(),
            .pcpu_quota_pct = @atomicLoad(
                u32,
                &child.quotas.pcpu_quota_pct,
                .acquire,
            ),
            .assigned_ipv4 = @atomicLoad(
                u32,
                &child.net_assigned_ipv4,
                .acquire,
            ),
            .target_arch = @backingInt(child.target_arch),
            .containment_mode = @backingInt(
                guest.containment_mod.loadGuestOwnMode(child),
            ),
            .is_trusted = child.loadTrusted(),
            .is_steward = child.loadSteward(),
            .is_standby_root = child.loadStandbyRoot(),
            .is_confidential = child.loadConfidential(),
            .is_net_isolated = child.isNetIsolated(),
            .is_net_router = child.isNetRouter(),
            .is_dma_trusted = child.loadDmaTrusted(),
        };
    }
};

/// Enumerates direct active children of `g` under `g.tree_lock` and writes a
/// paginated batch of `ChildSummary` records into `args.entries_ptr`.
pub fn handleListChildren(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    args_gpa: usize,
) void {
    handleListChildrenWith(
        NativeChildrenOps,
        interface.MAX_LIST_CHILDREN_BATCH,
        vc,
        ctx,
        g,
        args_gpa,
    );
}

test "sbi/children declarations and ram computation" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(
        @as(usize, 4),
        computeEffectiveRamPages(4 * physmem.PageSize, 10, 20),
    );
    try t.expectEqual(
        @as(usize, 10),
        computeEffectiveRamPages(0, 10, 20),
    );
    try t.expectEqual(
        @as(usize, 20),
        computeEffectiveRamPages(0, 0, 20),
    );
    try t.expectEqual(
        sbi_core.DEFAULT_CHILD_RAM_BYTES / physmem.PageSize,
        computeEffectiveRamPages(0, std.math.maxInt(usize), 0),
    );
}
