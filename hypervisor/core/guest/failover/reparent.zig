// Standby Root failover child reparenting, depth propagation, and CID remaps.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../../guest.zig");
const lineage = @import("../lineage.zig");
const quota_mod = @import("../quota.zig");
const plan = @import("plan.zig");
const sbi = @import("interface").sbi;
pub const core = @import("reparent/core.zig");

pub const CidRemap = plan.CidRemap;
pub const computeChildDescendantTransfer = core.computeChildDescendantTransfer;
pub const reparentChildStepWith = core.reparentChildStepWith;
pub const reparentChildrenLoopWith = core.reparentChildrenLoopWith;

/// Infallibly restores `child` back into its exact original CID slot on
/// `parent` while `parent.tree_lock` is held and `failover_reparenting` blocks
/// concurrent handle allocations.
pub fn restoreExactCidLocked(
    parent: *guest_mod.Guest,
    child: *guest_mod.Guest,
    orig_cid: usize,
) void {
    child.local_cid = orig_cid;
    child.vsock.guest_cid = orig_cid;
    if (orig_cid < sbi.CID_FIRST_CHILD) return;
    const handle_idx = orig_cid - sbi.CID_FIRST_CHILD;
    if (handle_idx < lineage.STATIC_CHILD_HANDLES) {
        parent.child_static_handles[handle_idx] = child;
        child.child_handle_next = null;
        return;
    }
    if (handle_idx < lineage.MAX_CHILD_HANDLES) {
        const bucket = handle_idx % lineage.DYNAMIC_CHILD_BUCKETS;
        child.child_handle_next = parent.child_dynamic_buckets[bucket];
        parent.child_dynamic_buckets[bucket] = child;
    }
}

pub fn countUsedChildHandlesLocked(g: *const guest_mod.Guest) usize {
    var used: usize = 0;
    for (g.child_static_handles) |slot| if (slot != null) {
        used += 1;
    };
    for (g.child_dynamic_buckets) |head| {
        var cur = head;
        while (cur) |c| : (cur = c.child_handle_next) used += 1;
    }
    return used;
}

pub fn countTransferableChildrenLocked(
    old_root: *const guest_mod.Guest,
    standby: *const guest_mod.Guest,
) usize {
    var count: usize = 0;
    var it = old_root.children.start;
    while (it) |node| : (it = node.next) if (node.contents != standby) {
        count += 1;
    };
    return count;
}

/// Recursively updates `quotas.current_depth` for `g` and its descendants
/// (bounded by `plan.MAX_REPARENT_DEPTH`) so depth invariants stay exact after
/// Standby Root promotion (DSX-007).
pub fn updateSubtreeDepth(g: *guest_mod.Guest, depth: usize) void {
    @atomicStore(usize, &g.quotas.current_depth, depth, .release);
    const next_depth = plan.nextReparentDepth(depth) orelse return;
    var batch: [64]*guest_mod.Guest = undefined;
    var cursor: usize = 0;
    while (true) {
        var count: usize = 0;
        var seen: usize = 0;
        var has_more = false;
        {
            const s = g.tree_lock.lock();
            defer g.tree_lock.unlock(s);
            var it = g.children.start;
            while (it) |n| : (it = n.next) {
                if (seen >= cursor) {
                    if (count < batch.len) {
                        if (n.contents.tryAcquireRef()) {
                            batch[count] = n.contents;
                            count += 1;
                        }
                    } else {
                        has_more = true;
                        break;
                    }
                }
                seen += 1;
            }
        }
        for (batch[0..count]) |c| {
            defer c.releaseRef();
            updateSubtreeDepth(c, next_depth);
        }
        if (!has_more or count == 0) break;
        cursor += count;
    }
}

pub fn copyAtomicUsize(dst: *usize, src: *const usize) void {
    @atomicStore(usize, dst, @atomicLoad(usize, src, .acquire), .release);
}

fn tryAssignStaticCidLocked(
    standby: *guest_mod.Guest,
    child: *guest_mod.Guest,
    prev_cid: usize,
) bool {
    const idx = plan.staticCidSlotIndex(
        prev_cid,
        lineage.STATIC_CHILD_HANDLES,
    ) orelse return false;
    if (standby.child_static_handles[idx] != null) return false;
    standby.child_static_handles[idx] = child;
    child.child_handle_next = null;
    child.local_cid = prev_cid;
    return true;
}

fn remapNetUpstreamCommitted(
    records: []const CommittedChild,
    dyn: []const CidRemap,
    stk: []const CidRemap,
) void {
    for (records) |rec| {
        if (rec.child.loadState() != .valid) continue;
        const up = rec.child.getNetUpstreamCid();
        if (plan.resolveNetUpstreamCid(up, dyn, stk)) |nc| {
            rec.child.setNetUpstreamCid(nc);
        }
    }
}

const GuestNode = @import("../../dsa.zig").LinkedList(*guest_mod.Guest).Node;

const ChildQuotaTransfer = struct {
    pcpu: u32 = 0,
    ram: usize = 0,
    desc: usize = 0,
    vcpus: usize = 0,
    used_ram: usize = 0,
};

const CommittedChild = struct {
    child: *guest_mod.Guest,
    prev_cid: usize,
    new_cid: usize,
    tr: ChildQuotaTransfer,
};
const PoppedChild = struct { child: *guest_mod.Guest, prev_cid: usize };

fn applyTransferDeltas(
    q: *quota_mod.QuotaSet,
    tr: ChildQuotaTransfer,
    comptime add: bool,
) void {
    const qm = quota_mod;
    const u32_op = if (add) qm.atomicAddU32 else qm.atomicSubSatU32;
    const sz_op = if (add) qm.atomicAddUsize else qm.atomicSubSatUsize;
    u32_op(&q.delegated_pcpu_pct, tr.pcpu);
    sz_op(&q.delegated_ram_pages, tr.ram);
    sz_op(&q.used_descendants, tr.desc);
    sz_op(&q.used_vcpus, tr.vcpus);
    sz_op(&q.used_ram_pages, tr.used_ram);
}

fn attachChildNodeLocked(
    parent: *guest_mod.Guest,
    ch: *guest_mod.Guest,
    node: *GuestNode,
    comptime push_end: bool,
) void {
    node.next = null;
    node.previous = null;
    const chs = &parent.children;
    if (push_end) chs.pushEnd(node) else chs.pushStart(node);
    ch.child_node = node;
}

const CommitHook = fn (*guest_mod.Guest, *guest_mod.Guest) void;
const TestHook = if (@import("builtin").is_test) ?*const CommitHook else void;

const ReparentLoopCtx = struct {
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
    cur_node: ?*GuestNode = null,
    sq: usize = 0,
    cq: usize = 0,
    ts: usize = 0,
    remaps: *std.ArrayList(CidRemap),
    stack_remaps: *plan.RemapFallback(64),
    committed: *std.ArrayList(CommittedChild),
    stack_com: *[64]CommittedChild,
    stack_com_cnt: *usize,
    on_first_commit: TestHook = if (@import("builtin").is_test) null else {},
};

const ReparentLoopOps = struct {
    pub const Ctx = *ReparentLoopCtx;
    pub const Child = *guest_mod.Guest;
    pub const Err = anyerror;

    pub fn popNextTransferableChild(c: Ctx) ?PoppedChild {
        while (true) {
            const popped = blk: {
                const s = c.old_root.tree_lock.lock();
                defer c.old_root.tree_lock.unlock(s);
                var it = c.old_root.children.start;
                while (it) |n| : (it = n.next) {
                    if (n.contents == c.standby) continue;
                    c.old_root.children.remove(n);
                    n.contents.child_node = null;
                    break :blk .{
                        .node = n,
                        .alive = n.contents.tryAcquireRefAllowDying(),
                    };
                }
                break :blk null;
            } orelse return null;
            if (!popped.alive) {
                c.old_root.allocator.destroy(popped.node);
                continue;
            }
            const ch = popped.node.contents;
            const prev_cid = ch.local_cid;
            c.old_root.freeChildHandle(ch);
            c.cur_node = popped.node;
            return .{ .child = ch, .prev_cid = prev_cid };
        }
    }
    pub fn releaseCurrentChild(_: Ctx, ch: Child) void {
        ch.releaseRef();
    }
    pub fn isChildValidLocked(c: Ctx, ch: Child) bool {
        c.sq = c.standby.quota_lock.lock();
        c.cq = ch.quota_lock.lock();
        if (ch.loadState() != .valid) {
            ch.quota_lock.unlock(c.cq);
            c.standby.quota_lock.unlock(c.sq);
            return false;
        }
        return true;
    }
    pub fn discardSkippedNode(c: Ctx, _: Child) void {
        if (c.cur_node) |n| {
            c.old_root.allocator.destroy(n);
            c.cur_node = null;
        }
    }
    pub fn allocCidOnStandbyLocked(c: Ctx, ch: Child, p_cid: usize) !usize {
        if (c.stack_com_cnt.* >= c.stack_com.len) {
            c.committed.ensureUnusedCapacity(c.standby.allocator, 1) catch |e| {
                ch.quota_lock.unlock(c.cq);
                c.standby.quota_lock.unlock(c.sq);
                return e;
            };
        }
        c.ts = c.standby.tree_lock.lock();
        if (tryAssignStaticCidLocked(c.standby, ch, p_cid)) return p_cid;
        return lineage.allocChildHandleLocked(c.standby, ch, true) catch |e| {
            c.standby.tree_lock.unlock(c.ts);
            ch.quota_lock.unlock(c.cq);
            c.standby.quota_lock.unlock(c.sq);
            return e;
        };
    }
    pub fn rollbackChildToOldRoot(c: Ctx, ch: Child, p_cid: usize) void {
        const oq = c.old_root.quota_lock.lock();
        const cq = ch.quota_lock.lock();
        defer {
            ch.quota_lock.unlock(cq);
            c.old_root.quota_lock.unlock(oq);
        }
        if (ch.loadParent() != c.old_root or ch.loadState() != .valid) {
            discardSkippedNode(c, ch);
            return;
        }
        const os = c.old_root.tree_lock.lock();
        restoreExactCidLocked(c.old_root, ch, p_cid);
        if (c.cur_node) |n| {
            attachChildNodeLocked(c.old_root, ch, n, false);
            c.cur_node = null;
        }
        c.old_root.tree_lock.unlock(os);
    }
    pub fn commitChildToStandbyLocked(
        c: Ctx,
        ch: Child,
        p_cid: usize,
        n_cid: usize,
    ) ChildQuotaTransfer {
        defer {
            c.standby.tree_lock.unlock(c.ts);
            ch.quota_lock.unlock(c.cq);
            c.standby.quota_lock.unlock(c.sq);
        }
        ch.local_cid = n_cid;
        if (n_cid != p_cid) ch.vsock.guest_cid = n_cid;
        @atomicStore(?*guest_mod.Guest, &ch.parent, c.standby, .release);
        const cqu = &ch.quotas;
        const squ = &c.standby.quotas;
        const tr = ChildQuotaTransfer{
            .pcpu = quota_mod.reparentChildPcpu(c.standby, ch),
            .ram = quota_mod.reparentChildRam(c.standby, ch),
            .desc = computeChildDescendantTransfer(
                @atomicLoad(usize, &cqu.used_descendants, .acquire),
            ),
            .vcpus = quota_mod.reparentChildVcpus(c.standby, ch),
            .used_ram = @atomicLoad(usize, &cqu.used_ram_pages, .acquire),
        };
        quota_mod.atomicAddUsize(&squ.used_descendants, tr.desc);
        quota_mod.atomicAddUsize(&squ.used_ram_pages, tr.used_ram);
        if (c.cur_node) |n| {
            attachChildNodeLocked(c.standby, ch, n, true);
            c.cur_node = null;
        }
        return tr;
    }
    pub fn debitOldRootLocked(c: Ctx, tr: ChildQuotaTransfer) void {
        const oq = c.old_root.quota_lock.lock();
        defer c.old_root.quota_lock.unlock(oq);
        applyTransferDeltas(&c.old_root.quotas, tr, false);
    }
    pub fn finishReparentedChild(
        c: Ctx,
        ch: Child,
        p_cid: usize,
        n_cid: usize,
        tr: ChildQuotaTransfer,
    ) void {
        if (!ch.tryAcquireRefAllowDying()) return;
        const rec: CommittedChild = .{
            .child = ch,
            .prev_cid = p_cid,
            .new_cid = n_cid,
            .tr = tr,
        };
        if (c.stack_com_cnt.* < c.stack_com.len) {
            c.stack_com[c.stack_com_cnt.*] = rec;
            c.stack_com_cnt.* += 1;
        } else c.committed.appendAssumeCapacity(rec);
        if (comptime @import("builtin").is_test) {
            if (c.on_first_commit) |cb| {
                if (c.stack_com_cnt.* == 1 and c.committed.items.len == 0) {
                    cb(c.standby, ch);
                }
            }
        }
    }
    pub fn popCommittedForRollback(c: Ctx) ?CommittedChild {
        if (c.committed.items.len > 0) return c.committed.pop();
        if (c.stack_com_cnt.* > 0) {
            c.stack_com_cnt.* -= 1;
            return c.stack_com[c.stack_com_cnt.*];
        }
        return null;
    }
    pub fn rollbackCommittedChild(c: Ctx, rec: CommittedChild) void {
        const ch = rec.child;
        defer ch.releaseRef();
        const oq = c.old_root.quota_lock.lock();
        const sq = c.standby.quota_lock.lock();
        const cq = ch.quota_lock.lock();
        defer {
            ch.quota_lock.unlock(cq);
            c.standby.quota_lock.unlock(sq);
            c.old_root.quota_lock.unlock(oq);
        }
        if (ch.loadParent() != c.standby) return;
        var detached: ?*GuestNode = null;
        c.standby.freeChildHandle(ch);
        {
            const ts = c.standby.tree_lock.lock();
            defer c.standby.tree_lock.unlock(ts);
            if (ch.child_node) |n| {
                c.standby.children.remove(n);
                ch.child_node = null;
                detached = n;
            }
        }
        if (ch.loadState() != .valid) {
            if (detached) |n| c.old_root.allocator.destroy(n);
            const q = &ch.quotas;
            const rem: ChildQuotaTransfer = .{
                .pcpu = @atomicLoad(u32, &q.committed_pcpu_pct, .acquire),
                .ram = @atomicLoad(usize, &q.committed_ram_pages, .acquire),
                .desc = computeChildDescendantTransfer(
                    @atomicLoad(usize, &q.used_descendants, .acquire),
                ),
                .vcpus = @atomicLoad(usize, &q.used_vcpus, .acquire),
                .used_ram = @atomicLoad(usize, &q.used_ram_pages, .acquire),
            };
            applyTransferDeltas(&c.standby.quotas, rem, false);
            @atomicStore(u32, &q.pcpu_quota_pct, 0, .release);
            @atomicStore(u32, &q.committed_pcpu_pct, 0, .release);
            @atomicStore(usize, &q.committed_ram_pages, 0, .release);
            @atomicStore(?*guest_mod.Guest, &ch.parent, null, .release);
            return;
        }
        applyTransferDeltas(&c.standby.quotas, rec.tr, false);
        applyTransferDeltas(&c.old_root.quotas, rec.tr, true);
        @atomicStore(?*guest_mod.Guest, &ch.parent, c.old_root, .release);
        const os = c.old_root.tree_lock.lock();
        defer c.old_root.tree_lock.unlock(os);
        restoreExactCidLocked(c.old_root, ch, rec.prev_cid);
        if (detached) |n| attachChildNodeLocked(c.old_root, ch, n, false);
    }
    pub fn finalizeAllCommitted(c: Ctx) void {
        const ch_mod = @import("../../sbi/charter.zig");
        const slices = [_][]const CommittedChild{
            c.stack_com[0..c.stack_com_cnt.*],
            c.committed.items,
        };
        for (slices) |slice| for (slice) |rec| {
            rec.child.ctrl_rx.clear();
            if (rec.new_cid != rec.prev_cid) {
                const m = CidRemap{
                    .old_cid = rec.prev_cid,
                    .new_cid = rec.new_cid,
                };
                c.remaps.append(c.standby.allocator, m) catch {
                    _ = c.stack_remaps.push(m.old_cid, m.new_cid);
                };
                if (rec.child.loadSteward()) {
                    ch_mod.clearStewardVote(rec.prev_cid);
                }
            }
        };
        if (c.remaps.items.len > 0 or c.stack_remaps.len > 0) {
            for (slices) |slice| remapNetUpstreamCommitted(
                slice,
                c.remaps.items,
                c.stack_remaps.slice(),
            );
        }
    }
};

fn reparentAllChildrenImpl(
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
    on_first_commit: TestHook,
) !void {
    var remaps = std.ArrayList(CidRemap).empty;
    defer remaps.deinit(standby.allocator);
    var stack_remaps = plan.RemapFallback(64){};
    var committed = std.ArrayList(CommittedChild).empty;
    defer {
        for (committed.items) |r| r.child.releaseRef();
        committed.deinit(standby.allocator);
    }
    var stack_com: [64]CommittedChild = undefined;
    var stack_com_cnt: usize = 0;
    defer for (stack_com[0..stack_com_cnt]) |r| r.child.releaseRef();
    var ctx = ReparentLoopCtx{
        .old_root = old_root,
        .standby = standby,
        .remaps = &remaps,
        .stack_remaps = &stack_remaps,
        .committed = &committed,
        .stack_com = &stack_com,
        .stack_com_cnt = &stack_com_cnt,
        .on_first_commit = on_first_commit,
    };
    try reparentChildrenLoopWith(ReparentLoopOps, &ctx);
}

pub fn reparentAllChildrenAndRemap(
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
) !void {
    const hook = if (@import("builtin").is_test) null else {};
    return reparentAllChildrenImpl(old_root, standby, hook);
}

pub fn testReparentWithCommit(
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
    comptime on_first_commit: ?CommitHook,
) !void {
    comptime std.debug.assert(@import("builtin").is_test);
    const hook: ?*const CommitHook = if (on_first_commit) |cb| &cb else null;
    return reparentAllChildrenImpl(old_root, standby, hook);
}

test "failover/reparent declarations" {
    _ = core;
    std.testing.refAllDecls(@This());
}
