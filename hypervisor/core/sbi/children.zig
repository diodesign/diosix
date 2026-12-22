// Diosix SBI Direct Child Enumeration Handler (`DIOSIX.LIST_CHILDREN`, FID 38).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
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

fn summarizeChildLocked(child: *const Guest) interface.ChildSummary {
    const F = interface.ChildSummaryFlags;
    var flags: u32 = 0;
    if (child.loadTrusted()) flags |= F.TRUSTED;
    if (child.loadSteward()) flags |= F.STEWARD;
    if (child.loadStandbyRoot()) flags |= F.STANDBY_ROOT;
    if (child.loadConfidential()) flags |= F.CONFIDENTIAL;
    if (child.isNetIsolated()) flags |= F.NET_ISOLATED;
    if (child.isNetRouter()) flags |= F.NET_ROUTER;
    if (child.loadDmaTrusted()) {
        flags |= F.DMA_TRUSTED;
    }

    const max_u = std.math.maxInt(usize);
    const used_ram = @atomicLoad(usize, &child.quotas.used_ram_pages, .acquire);
    const max_ram = @atomicLoad(usize, &child.quotas.max_ram_pages, .acquire);
    const eff_ram: usize = if (child.space.range_size > 0)
        child.space.range_size / physmem.PageSize
    else if (used_ram > 0 and used_ram != max_u)
        used_ram
    else if (max_ram > 0 and max_ram != max_u)
        max_ram
    else
        sbi_core.DEFAULT_CHILD_RAM_BYTES / physmem.PageSize;

    return .{
        .cid = child.local_cid,
        .vcpus = child.getVcoreCount(),
        .ram_pages = eff_ram,
        .upstream_cid = child.getNetUpstreamCid(),
        .pcpu_quota_pct = @atomicLoad(
            u32,
            &child.quotas.pcpu_quota_pct,
            .acquire,
        ),
        .flags = flags,
        .assigned_ipv4 = @atomicLoad(u32, &child.net_assigned_ipv4, .acquire),
        .target_arch = @backingInt(child.target_arch),
        .containment_mode = @backingInt(
            guest.containment_mod.loadGuestOwnMode(child),
        ),
    };
}

/// Enumerates direct active children of `g` under `g.tree_lock` and writes a
/// paginated batch of `ChildSummary` records into `args.entries_ptr`.
pub fn handleListChildren(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    args_gpa: usize,
) void {
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.LIST_CHILDREN,
            0,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    var args = g.space.readGuestStruct(
        interface.ListChildrenArgs,
        args_gpa,
    ) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };

    const batch_cap: usize = @min(
        @as(usize, args.max_entries),
        interface.MAX_LIST_CHILDREN_BATCH,
    );
    if (batch_cap > 0 and args.entries_ptr == 0) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }

    var summaries: [interface.MAX_LIST_CHILDREN_BATCH]interface.ChildSummary =
        undefined;
    var returned: usize = 0;
    var total: usize = 0;

    {
        const s = g.tree_lock.lock();
        defer g.tree_lock.unlock(s);
        var it = g.children.start;
        while (it) |node| : (it = node.next) {
            const child = node.contents;
            if (child.loadState() != .valid) continue;
            if (total >= args.start_index and returned < batch_cap) {
                summaries[returned] = summarizeChildLocked(child);
                returned += 1;
            }
            total += 1;
        }
    }

    if (returned > 0) {
        const bytes_len = returned * @sizeOf(interface.ChildSummary);
        const raw = std.mem.sliceAsBytes(summaries[0..returned]);
        const dst_gpa = std.math.cast(usize, args.entries_ptr) orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
        g.space.copyToGuest(dst_gpa, raw[0..bytes_len]) catch {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
    }

    args.returned_count = @intCast(returned);
    args.total_count = @intCast(@min(total, std.math.maxInt(u32)));
    g.space.writeGuestStruct(interface.ListChildrenArgs, args_gpa, args) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    reply(vc, ctx, sbi_core.SBI_SUCCESS, returned);
}
