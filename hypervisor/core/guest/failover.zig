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

        // GAP-015: Block concurrent child creation on `old_root` and `standby`
        // while counting handle capacity and reparenting `old_root`'s children.
        old_root.failover_reparenting.store(true, .seq_cst);
        defer old_root.failover_reparenting.store(false, .release);
        standby.failover_reparenting.store(true, .seq_cst);
        defer standby.failover_reparenting.store(false, .release);

        // Pre-verify handle capacity BEFORE mutating any lineage state to
        // prevent mid-loop split-brain failure.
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
        @atomicStore(?*guest_mod.Guest, &standby.parent, null, .release);
        standby.storeStandbyRoot(false);
        standby.storeVotingStake(false);
        standby.storeTrusted(true);
        standby.storeCanDelegatePassthrough(inherited_delegate);
        // DSX-007: transfer host peripheral passthrough authority cleanly
        // (FDT-allowlisted & critical-MMIO shielded by DSX-010 in fault.zig).
        standby.storeHostPassthrough(inherited_passthrough);
        guest_mod.containment_mod.setGuestContainmentMode(standby, .normal);
        standby.setNetIsolated(false);
        standby.setNetUpstreamCid(0);
        standby.ctrl_rx.clear();
        standby.local_cid = sbi.CID_SELF;
        standby.vsock.guest_cid = sbi.CID_SELF;

        // DSX-007: preserve `standby.quotas.committed_ram_pages` and existing
        // subtree accounting rather than zeroing them on promotion.
        @atomicStore(usize, &standby.quotas.current_depth, 0, .release);
        @atomicStore(
            usize,
            &standby.quotas.max_ram_pages,
            @atomicLoad(usize, &old_root.quotas.max_ram_pages, .acquire),
            .release,
        );
        @atomicStore(
            usize,
            &standby.quotas.max_vcpus,
            @atomicLoad(usize, &old_root.quotas.max_vcpus, .acquire),
            .release,
        );
        @atomicStore(u32, &standby.quotas.pcpu_quota_pct, 100, .release);
        @atomicStore(
            usize,
            &standby.quotas.max_child_depth,
            @atomicLoad(usize, &old_root.quotas.max_child_depth, .acquire),
            .release,
        );
        @atomicStore(
            usize,
            &standby.quotas.max_descendants,
            @atomicLoad(usize, &old_root.quotas.max_descendants, .acquire),
            .release,
        );

        const CidRemap = struct { old_cid: usize, new_cid: usize };
        var remaps = std.ArrayList(CidRemap).empty;
        defer remaps.deinit(standby.allocator);
        var stack_remaps: [64]CidRemap = undefined;
        var stack_remap_cnt: usize = 0;
        var first_reparented: ?*GuestNode = null;

        while (blk: {
            const s = old_root.tree_lock.lock();
            const n = old_root.children.popStart();
            old_root.tree_lock.unlock(s);
            break :blk n;
        }) |node| {
            const child = node.contents;
            const prev_cid = child.local_cid;

            // DSX-007: unlink `child` from `old_root`'s static/dynamic handle
            // table BEFORE inserting it into `standby`, so `freeChildHandle`
            // never clobbers `child.child_handle_next` in `standby`'s buckets.
            old_root.freeChildHandle(child);

            const assigned_static = blk: {
                const s = standby.tree_lock.lock();
                defer standby.tree_lock.unlock(s);
                if (prev_cid >= sbi.CID_FIRST_CHILD and
                    (prev_cid - sbi.CID_FIRST_CHILD) <
                        lineage.STATIC_CHILD_HANDLES and
                    standby.child_static_handles[
                        prev_cid - sbi.CID_FIRST_CHILD
                    ] == null)
                {
                    standby.child_static_handles[
                        prev_cid - sbi.CID_FIRST_CHILD
                    ] = child;
                    child.child_handle_next = null;
                    child.local_cid = prev_cid;
                    break :blk true;
                }
                break :blk false;
            };
            const new_cid = if (assigned_static)
                prev_cid
            else
                lineage.allocChildHandleForFailover(standby, child) catch |e| {
                    _ = old_root.allocChildHandle(child) catch {};
                    const s = old_root.tree_lock.lock();
                    old_root.children.pushStart(node);
                    old_root.tree_lock.unlock(s);
                    return e;
                };

            child.local_cid = new_cid;
            child.ctrl_rx.clear();
            @atomicStore(?*guest_mod.Guest, &child.parent, standby, .release);
            node.next = null;
            node.previous = null;
            {
                const s = standby.tree_lock.lock();
                standby.children.pushEnd(node);
                child.child_node = node;
                if (first_reparented == null) first_reparented = node;
                standby.tree_lock.unlock(s);
            }
            if (new_cid != prev_cid) {
                child.vsock.guest_cid = new_cid;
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

            const ch_desc = @atomicLoad(
                usize,
                &child.quotas.used_descendants,
                .acquire,
            );
            quota_mod.atomicAddUsize(
                &standby.quotas.used_descendants,
                1 + ch_desc,
            );
            quota_mod.atomicAddUsize(
                &standby.quotas.used_vcpus,
                @atomicLoad(usize, &child.quotas.used_vcpus, .acquire),
            );
            quota_mod.atomicAddUsize(
                &standby.quotas.used_ram_pages,
                @atomicLoad(usize, &child.quotas.used_ram_pages, .acquire),
            );
            quota_mod.atomicAddU32(
                &standby.quotas.delegated_pcpu_pct,
                @atomicLoad(u32, &child.quotas.pcpu_quota_pct, .acquire),
            );
            quota_mod.atomicAddUsize(
                &standby.quotas.delegated_ram_pages,
                @atomicLoad(usize, &child.quotas.committed_ram_pages, .acquire),
            );
        }

        // GAP-015: Remap sibling `net_upstream_cid` across reparented children
        // when CID collisions occurred during reparenting.
        if (remaps.items.len > 0 or stack_remap_cnt > 0) {
            const s = standby.tree_lock.lock();
            defer standby.tree_lock.unlock(s);
            var it = first_reparented;
            while (it) |n| : (it = n.next) {
                const up = n.contents.getNetUpstreamCid();
                if (up == 0) continue;
                var mapped = false;
                for (remaps.items) |r| {
                    if (up == r.old_cid) {
                        n.contents.setNetUpstreamCid(r.new_cid);
                        mapped = true;
                        break;
                    }
                }
                if (!mapped) {
                    for (stack_remaps[0..stack_remap_cnt]) |r| {
                        if (up == r.old_cid) {
                            n.contents.setNetUpstreamCid(r.new_cid);
                            break;
                        }
                    }
                }
            }
        }

        // DSX-007: recursively normalize current_depth across the entire
        // promoted tree (both pre-existing standby children & reparented ones).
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
