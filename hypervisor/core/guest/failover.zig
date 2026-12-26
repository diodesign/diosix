// Steward reset and Standby Root failover for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const guest_mod = @import("../guest.zig");
const lineage = @import("lineage.zig");
const pcore = @import("../pcore.zig");
const quota_mod = @import("quota.zig");
const sbi = @import("interface").sbi;

var failover_lock = atomic.SpinLock.init();

fn acquireFailoverLock() usize {
    while (true) {
        pcore.serviceLocalStage2Shootdown();
        if (failover_lock.tryLock()) |flags| return flags;
        std.atomic.spinLoopHint();
    }
}

fn hasAnyActiveVcore(self: *guest_mod.Guest) bool {
    const vs = self.vcores_lock.lock();
    defer self.vcores_lock.unlock(vs);
    var it = self.vcores.start;
    while (it) |node| : (it = node.next) {
        const vc = node.contents;
        if (vc.getState() != .stopped) return true;
        if (!builtin.is_test and
            (vc.getRunningCpu() != null or
                @atomicLoad(bool, &vc.is_queued, .acquire)))
        {
            return true;
        }
    }
    return false;
}

/// Non-destructively reset a Steward VM back to its SHA-384-verified golden
/// image and boot entry point without disturbing any of its child Leaf VMs.
pub fn resetSteward(self: *guest_mod.Guest, override_entry: usize) !void {
    // Stop outside golden_busy so a Steward vCPU executing SEAL_CHARTER cannot
    // deadlock against stop(); re-verify once golden_busy is held (DSX-024).
    while (true) {
        self.stop();
        guest_mod.golden_mod.acquireGoldenOp(self);
        if (!hasAnyActiveVcore(self)) break;
        guest_mod.golden_mod.releaseGoldenOp(self);
    }
    defer guest_mod.golden_mod.releaseGoldenOp(self);

    if (self.loadState() == .dying) return error.GuestDying;
    const restored =
        try guest_mod.golden_mod.wipeAndReloadStewardLocked(self);
    _ = @atomicRmw(usize, &self.steward_reset_count, .Add, 1, .acq_rel);
    @import("../sbi/mission.zig").clearGuestMissionVote(self);
    self.events.clear();
    self.security_events.clear();
    self.net_rx.clear();
    self.whisper_rx.clear();
    self.console_tx.clear();
    const entry = if (override_entry != 0) override_entry else restored.entry;
    _ = self.tryResetForRun(entry, restored.dtb);
}

/// Acquire a refcounted handle to a healthy warm Standby Root VM among this
/// Root VM's direct children. Caller MUST invoke `releaseRef()` on non-null.
pub fn acquireStandbyRoot(self: *guest_mod.Guest) ?*guest_mod.Guest {
    const s = self.tree_lock.lock();
    defer self.tree_lock.unlock(s);
    var it = self.children.start;
    while (it) |node| : (it = node.next) {
        const child = node.contents;
        const c_mode = guest_mod.containment_mod.loadGuestOwnMode(child);
        if (child.loadStandbyRoot() and child.loadState() == .valid and
            c_mode != .jail and child.tryAcquireRef())
        {
            return child;
        }
    }
    return null;
}

fn countUsedChildHandlesLocked(g: *const guest_mod.Guest) usize {
    var used: usize = 0;
    for (g.child_static_handles) |slot| {
        if (slot != null) used += 1;
    }
    for (g.child_dynamic_buckets) |head| {
        var cur = head;
        while (cur) |c| : (cur = c.child_handle_next) used += 1;
    }
    return used;
}

fn countTransferableChildrenLocked(
    old_root: *const guest_mod.Guest,
    standby: *const guest_mod.Guest,
) usize {
    var count: usize = 0;
    var it = old_root.children.start;
    while (it) |node| : (it = node.next) {
        if (node.contents != standby) count += 1;
    }
    return count;
}

const MAX_REPARENT_DEPTH: usize = 32;

/// Recursively updates `quotas.current_depth` for `node` and its descendants
/// (bounded by `MAX_REPARENT_DEPTH`) so depth invariants stay exact after
/// Standby Root promotion (DSX-007).
fn updateSubtreeDepth(g: *guest_mod.Guest, depth: usize) void {
    @atomicStore(usize, &g.quotas.current_depth, depth, .release);
    if (depth >= MAX_REPARENT_DEPTH) return;
    // Snapshot up to 64 direct children under tree_lock to avoid nested locks.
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
            updateSubtreeDepth(c, depth + 1);
        }
        if (!has_more or count == 0) break;
        cursor += count;
    }
}

const CidRemap = struct { old_cid: usize, new_cid: usize };

fn copyAtomicUsize(dst: *usize, src: *const usize) void {
    @atomicStore(usize, dst, @atomicLoad(usize, src, .acquire), .release);
}

fn tryAssignStaticCidLocked(
    standby: *guest_mod.Guest,
    child: *guest_mod.Guest,
    prev_cid: usize,
) bool {
    if (prev_cid < sbi.CID_FIRST_CHILD) return false;
    const idx = prev_cid - sbi.CID_FIRST_CHILD;
    if (idx >= lineage.STATIC_CHILD_HANDLES) return false;
    if (standby.child_static_handles[idx] != null) return false;
    standby.child_static_handles[idx] = child;
    child.child_handle_next = null;
    child.local_cid = prev_cid;
    return true;
}

fn remapNetUpstreamList(
    guests: []*guest_mod.Guest,
    dyn_remaps: []const CidRemap,
    stack_remaps: []const CidRemap,
) void {
    for (guests) |rg| {
        if (rg.loadState() != .valid) continue;
        const up = rg.getNetUpstreamCid();
        if (up == 0) continue;
        var mapped = false;
        for (dyn_remaps) |r| {
            if (up == r.old_cid) {
                rg.setNetUpstreamCid(r.new_cid);
                mapped = true;
                break;
            }
        }
        if (!mapped) {
            for (stack_remaps) |r| {
                if (up == r.old_cid) {
                    rg.setNetUpstreamCid(r.new_cid);
                    break;
                }
            }
        }
    }
}

/// Promote a designated Standby Root VM (`standby`) to replace `old_root` as
/// the active top-of-tree VM (`CID 1`, `parent = null`, `is_trusted = true`),
/// transferring FDT-allowlisted host peripheral passthrough authority,
/// preserving `committed_ram_pages`, updating subtree depths recursively, and
/// non-destructively re-parenting all surviving Steward and Leaf subtrees.
pub fn promoteStandbyRoot(
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
) !void {
    {
        const f_irq = acquireFailoverLock();
        defer failover_lock.unlock(f_irq);

        if (!old_root.isActiveRoot() or
            old_root.hasParent() or
            !standby.loadStandbyRoot() or
            standby.loadState() != .valid or
            standby.loadParent() != old_root or
            guest_mod.containment_mod.loadGuestOwnMode(standby) == .jail)
        {
            return error.InvalidParam;
        }

        // GAP-015: Block concurrent child creation and quota mutations on
        // `old_root` and `standby` while reparenting.
        old_root.failover_reparenting.store(true, .seq_cst);
        defer old_root.failover_reparenting.store(false, .release);
        standby.failover_reparenting.store(true, .seq_cst);
        defer standby.failover_reparenting.store(false, .release);

        // Quiescence barrier: drain any in-flight `applyQuotaToTarget` or
        // `createChild` holding `old_root.quota_lock` / `standby.quota_lock`.
        {
            const oq = old_root.quota_lock.lock();
            const sq = standby.quota_lock.lock();
            const ok = old_root.loadState() == .valid and
                standby.loadState() == .valid and
                standby.loadParent() == old_root;
            standby.quota_lock.unlock(sq);
            old_root.quota_lock.unlock(oq);
            if (!ok) return error.InvalidParam;
        }

        // Pre-verify handle capacity BEFORE mutating any lineage state.
        const need_slots = blk: {
            const s = old_root.tree_lock.lock();
            defer old_root.tree_lock.unlock(s);
            break :blk countTransferableChildrenLocked(old_root, standby);
        };
        const free_slots = blk: {
            const s = standby.tree_lock.lock();
            defer standby.tree_lock.unlock(s);
            const used = countUsedChildHandlesLocked(standby);
            break :blk lineage.MAX_CHILD_HANDLES -| used;
        };
        if (need_slots > free_slots) return error.QuotaExceeded;

        old_root.freeChildHandle(standby);
        const GuestNode =
            @import("../dsa.zig").LinkedList(*guest_mod.Guest).Node;
        var stby_detached: ?*GuestNode = null;
        {
            const s = old_root.tree_lock.lock();
            defer old_root.tree_lock.unlock(s);
            if (standby.child_node) |stby_node| {
                old_root.children.remove(stby_node);
                standby.child_node = null;
                stby_detached = stby_node;
            }
        }
        if (stby_detached) |stby_node| old_root.allocator.destroy(stby_node);

        const inherited_delegate = old_root.loadCanDelegatePassthrough();
        const inherited_passthrough = old_root.loadHostPassthrough();
        // Promote `standby` quotas atomically under `old_root.quota_lock ->
        // standby.quota_lock`, preserving `standby.quotas.committed_ram_pages`.
        {
            const oq = old_root.quota_lock.lock();
            const sq = standby.quota_lock.lock();
            defer {
                standby.quota_lock.unlock(sq);
                old_root.quota_lock.unlock(oq);
            }
            @atomicStore(?*guest_mod.Guest, &standby.parent, null, .release);
            const oqu = &old_root.quotas;
            const squ = &standby.quotas;
            const stby_pcpu = @atomicRmw(
                u32,
                &squ.committed_pcpu_pct,
                .Xchg,
                0,
                .acq_rel,
            );
            quota_mod.atomicSubSatU32(&oqu.delegated_pcpu_pct, stby_pcpu);
            @atomicStore(usize, &squ.current_depth, 0, .release);
            copyAtomicUsize(&squ.max_ram_pages, &oqu.max_ram_pages);
            copyAtomicUsize(&squ.max_vcpus, &oqu.max_vcpus);
            @atomicStore(u32, &squ.pcpu_quota_pct, 100, .release);
            copyAtomicUsize(&squ.max_child_depth, &oqu.max_child_depth);
            copyAtomicUsize(&squ.max_descendants, &oqu.max_descendants);
        }
        standby.storeStandbyRoot(false);
        standby.storeVotingStake(false);
        standby.storeTrusted(true);
        standby.storeCanDelegatePassthrough(inherited_delegate);
        standby.storeHostPassthrough(inherited_passthrough);
        guest_mod.containment_mod.setGuestContainmentMode(standby, .normal);
        standby.setNetIsolated(false);
        standby.setNetUpstreamCid(0);
        standby.ctrl_rx.clear();
        standby.local_cid = sbi.CID_SELF;
        standby.vsock.guest_cid = sbi.CID_SELF;

        var remaps = std.ArrayList(CidRemap).empty;
        defer remaps.deinit(standby.allocator);
        var stack_remaps: [64]CidRemap = undefined;
        var stack_remap_cnt: usize = 0;

        var reparented = std.ArrayList(*guest_mod.Guest).empty;
        defer {
            for (reparented.items) |rg| rg.releaseRef();
            reparented.deinit(standby.allocator);
        }
        var stack_rep: [64]*guest_mod.Guest = undefined;
        var stack_rep_cnt: usize = 0;
        defer for (stack_rep[0..stack_rep_cnt]) |rg| rg.releaseRef();

        while (true) {
            const popped = blk: {
                const s = old_root.tree_lock.lock();
                defer old_root.tree_lock.unlock(s);
                const n = old_root.children.popStart() orelse break :blk null;
                n.contents.child_node = null;
                break :blk .{
                    .node = n,
                    .alive = n.contents.tryAcquireRefAllowDying(),
                };
            } orelse break;
            const node = popped.node;
            if (!popped.alive) {
                old_root.allocator.destroy(node);
                continue;
            }
            const child = node.contents;
            defer child.releaseRef();
            const prev_cid = child.local_cid;

            // Unlink from `old_root` before inserting into `standby` (DSX-007).
            old_root.freeChildHandle(child);

            // Transfer all quotas, parent, handle, and list link atomically
            // under `standby.quota_lock -> child.quota_lock -> tree_lock`.
            var ch_pcpu: u32 = 0;
            var ch_ram: usize = 0;
            var ch_desc: usize = 0;
            var ch_vcpus: usize = 0;
            var ch_used_ram: usize = 0;
            var new_cid: usize = prev_cid;
            var skipped = false;
            {
                const sq = standby.quota_lock.lock();
                const cq = child.quota_lock.lock();
                var held = true;
                defer if (held) {
                    child.quota_lock.unlock(cq);
                    standby.quota_lock.unlock(sq);
                };
                if (child.loadState() != .valid) {
                    skipped = true;
                } else {
                    const s = standby.tree_lock.lock();
                    var t_held = true;
                    defer if (t_held) standby.tree_lock.unlock(s);
                    const static_ok =
                        tryAssignStaticCidLocked(standby, child, prev_cid);
                    const alloc_res = if (static_ok)
                        prev_cid
                    else
                        lineage.allocChildHandleLocked(standby, child, true);
                    new_cid = alloc_res catch |e| {
                        standby.tree_lock.unlock(s);
                        t_held = false;
                        child.quota_lock.unlock(cq);
                        standby.quota_lock.unlock(sq);
                        held = false;
                        _ = lineage.allocChildHandleForFailover(
                            old_root,
                            child,
                        ) catch {};
                        const os = old_root.tree_lock.lock();
                        old_root.children.pushStart(node);
                        child.child_node = node;
                        old_root.tree_lock.unlock(os);
                        return e;
                    };
                    child.local_cid = new_cid;
                    if (new_cid != prev_cid) child.vsock.guest_cid = new_cid;
                    const GuestPtr = ?*guest_mod.Guest;
                    @atomicStore(GuestPtr, &child.parent, standby, .release);
                    const cqu = &child.quotas;
                    const squ = &standby.quotas;
                    ch_pcpu =
                        @atomicLoad(u32, &cqu.committed_pcpu_pct, .acquire);
                    ch_ram =
                        @atomicLoad(usize, &cqu.committed_ram_pages, .acquire);
                    ch_desc =
                        1 + @atomicLoad(usize, &cqu.used_descendants, .acquire);
                    ch_vcpus = @atomicLoad(usize, &cqu.used_vcpus, .acquire);
                    ch_used_ram =
                        @atomicLoad(usize, &cqu.used_ram_pages, .acquire);
                    quota_mod.atomicAddU32(&squ.delegated_pcpu_pct, ch_pcpu);
                    quota_mod.atomicAddUsize(&squ.delegated_ram_pages, ch_ram);
                    quota_mod.atomicAddUsize(&squ.used_descendants, ch_desc);
                    quota_mod.atomicAddUsize(&squ.used_vcpus, ch_vcpus);
                    quota_mod.atomicAddUsize(&squ.used_ram_pages, ch_used_ram);
                    node.next = null;
                    node.previous = null;
                    standby.children.pushEnd(node);
                    child.child_node = node;
                }
            }
            if (skipped) {
                old_root.allocator.destroy(node);
                continue;
            }
            {
                const oq = old_root.quota_lock.lock();
                defer old_root.quota_lock.unlock(oq);
                const oqu = &old_root.quotas;
                quota_mod.atomicSubSatU32(&oqu.delegated_pcpu_pct, ch_pcpu);
                quota_mod.atomicSubSatUsize(&oqu.delegated_ram_pages, ch_ram);
                quota_mod.atomicSubSatUsize(&oqu.used_descendants, ch_desc);
                quota_mod.atomicSubSatUsize(&oqu.used_vcpus, ch_vcpus);
                quota_mod.atomicSubSatUsize(&oqu.used_ram_pages, ch_used_ram);
            }
            child.ctrl_rx.clear();
            if (child.tryAcquireRefAllowDying()) {
                reparented.append(standby.allocator, child) catch {
                    if (stack_rep_cnt < stack_rep.len) {
                        stack_rep[stack_rep_cnt] = child;
                        stack_rep_cnt += 1;
                    } else {
                        child.releaseRef();
                    }
                };
            }
            if (new_cid != prev_cid) {
                remaps.append(
                    standby.allocator,
                    .{ .old_cid = prev_cid, .new_cid = new_cid },
                ) catch {
                    if (stack_remap_cnt < stack_remaps.len) {
                        stack_remaps[stack_remap_cnt] =
                            .{ .old_cid = prev_cid, .new_cid = new_cid };
                        stack_remap_cnt += 1;
                    }
                };
                if (child.loadSteward()) {
                    @import("../sbi/charter.zig").clearStewardVote(prev_cid);
                }
            }
        }

        // GAP-015: Remap sibling `net_upstream_cid` over refcounted children
        // (never caching raw `*GuestNode` pointers across lock releases).
        if (remaps.items.len > 0 or stack_remap_cnt > 0) {
            remapNetUpstreamList(
                reparented.items,
                remaps.items,
                stack_remaps[0..stack_remap_cnt],
            );
            remapNetUpstreamList(
                stack_rep[0..stack_rep_cnt],
                remaps.items,
                stack_remaps[0..stack_remap_cnt],
            );
        }

        updateSubtreeDepth(standby, 0);

        _ = guest_mod.casGlobalRootVm(old_root, standby);
        old_root.storeTrusted(false);
        old_root.storeCanDelegatePassthrough(false);
        old_root.storeHostPassthrough(false);
    }

    // DSX-029: Stop vCores and execute remote Stage-2 TLB shootdowns inside
    // dropTrust() strictly OUTSIDE failover_lock to prevent SMP A-B deadlocks.
    old_root.stop();
    old_root.dropTrust();
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("failover/tests.zig");
    _ = @import("failover/tests_ha.zig");
}
