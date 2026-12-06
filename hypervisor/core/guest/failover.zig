// Steward reset and Standby Root failover for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const emulation = @import("emulation");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const atomic = @import("../atomic.zig");
const guest_mod = @import("../guest.zig");
const lineage = @import("lineage.zig");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");
const quota_mod = @import("quota.zig");
const sbi = @import("interface").sbi;

var failover_lock = atomic.SpinLock.init();

/// Non-destructively reset a Steward VM back to its golden boot entry point
/// without terminating or disturbing any of its child Leaf VMs.
pub fn resetSteward(self: *guest_mod.Guest, override_entry: usize) void {
    self.stop();
    _ = @atomicRmw(usize, &self.steward_reset_count, .Add, 1, .acq_rel);
    @import("../sbi/mission.zig").clearGuestMissionVote(self);
    self.events.clear();
    self.security_events.clear();
    self.net_rx.clear();
    self.whisper_rx.clear();
    self.console_tx.clear();
    const entry = if (override_entry != 0)
        override_entry
    else
        self.initial_entry_point;
    self.resetForRun(entry, self.initial_dtb_ptr);
    if (!builtin.is_test) {
        if (riscv.hasHExtension()) riscv.hfenceGvma() else riscv.sfenceVma();
    }
}

/// Locate a healthy warm Standby Root VM among this Root VM's direct children.
/// Checks the standby's own containment mode so a quarantined failing Root
/// cannot block promotion of an unjailed Standby Root.
pub fn findStandbyRoot(self: *guest_mod.Guest) ?*guest_mod.Guest {
    const s = self.tree_lock.lock();
    defer self.tree_lock.unlock(s);
    var it = self.children.start;
    while (it) |node| {
        const child = node.contents;
        const c_mode = guest_mod.containment_mod.loadGuestOwnMode(child);
        if (child.is_standby_root and child.loadState() == .valid and
            c_mode != .jail)
        {
            return child;
        }
        it = node.next;
    }
    return null;
}

/// Promote a designated Standby Root VM (`standby`) to replace `old_root` as
/// the active top-of-tree VM (`CID 1`, `parent = null`, `is_trusted = true`)
/// and non-destructively re-parent all surviving Steward and Leaf subtrees.
pub fn promoteStandbyRoot(
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
) !void {
    const f_irq = failover_lock.lock();
    defer failover_lock.unlock(f_irq);

    if (!old_root.isActiveRoot() or
        old_root.hasParent() or
        !standby.is_standby_root or
        standby.loadState() != .valid or
        standby.loadParent() != old_root or
        guest_mod.containment_mod.loadGuestOwnMode(standby) == .jail)
    {
        return error.InvalidParam;
    }

    old_root.stop();

    old_root.freeChildHandle(standby);
    if (standby.child_node) |stby_node| {
        const s = old_root.tree_lock.lock();
        old_root.children.remove(stby_node);
        old_root.tree_lock.unlock(s);
        old_root.allocator.destroy(stby_node);
        standby.child_node = null;
    }

    @atomicStore(?*guest_mod.Guest, &standby.parent, null, .release);
    standby.is_standby_root = false;
    standby.has_voting_stake = false;
    standby.storeTrusted(true);
    guest_mod.containment_mod.setGuestContainmentMode(standby, .normal);
    standby.setNetIsolated(false);
    standby.setNetUpstreamCid(0);
    emulation.global_vsock_router.unregisterDevice(&standby.vsock);
    standby.local_cid = sbi.CID_SELF;
    standby.vsock.guest_cid = sbi.CID_SELF;
    emulation.global_vsock_router.register(&standby.vsock);

    standby.quotas.current_depth = 0;
    standby.quotas.max_ram_pages = old_root.quotas.max_ram_pages;
    standby.quotas.max_vcpus = old_root.quotas.max_vcpus;
    standby.quotas.pcpu_quota_pct = 100;
    standby.quotas.delegated_pcpu_pct = 0;
    standby.quotas.committed_ram_pages = 0;
    standby.quotas.delegated_ram_pages = 0;
    standby.quotas.max_child_depth = old_root.quotas.max_child_depth;
    standby.quotas.max_descendants = old_root.quotas.max_descendants;

    while (blk: {
        const s = old_root.tree_lock.lock();
        const n = old_root.children.popStart();
        old_root.tree_lock.unlock(s);
        break :blk n;
    }) |node| {
        const child = node.contents;
        const prev_cid = child.local_cid;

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
            standby.allocChildHandle(child) catch |err| {
                const s = old_root.tree_lock.lock();
                old_root.children.pushStart(node);
                old_root.tree_lock.unlock(s);
                return err;
            };

        child.local_cid = prev_cid;
        old_root.freeChildHandle(child);
        child.local_cid = new_cid;
        @atomicStore(?*guest_mod.Guest, &child.parent, standby, .release);
        node.next = null;
        node.previous = null;
        {
            const s = standby.tree_lock.lock();
            standby.children.pushEnd(node);
            standby.tree_lock.unlock(s);
        }
        if (new_cid != prev_cid) {
            emulation.global_vsock_router.unregisterDevice(&child.vsock);
            child.vsock.guest_cid = new_cid;
            emulation.global_vsock_router.register(&child.vsock);
            if (child.is_steward) {
                @import("../sbi/charter.zig").clearStewardVote(prev_cid);
            }
        }

        quota_mod.atomicAddUsize(
            &standby.quotas.used_descendants,
            1 + child.quotas.used_descendants,
        );
        quota_mod.atomicAddUsize(
            &standby.quotas.used_vcpus,
            child.quotas.used_vcpus,
        );
        quota_mod.atomicAddUsize(
            &standby.quotas.used_ram_pages,
            child.quotas.used_ram_pages,
        );
        quota_mod.atomicAddU32(
            &standby.quotas.delegated_pcpu_pct,
            child.quotas.pcpu_quota_pct,
        );
        quota_mod.atomicAddUsize(
            &standby.quotas.delegated_ram_pages,
            child.quotas.committed_ram_pages,
        );
    }

    _ = guest_mod.casGlobalRootVm(old_root, standby);

    old_root.dropTrust();
    old_root.has_host_passthrough = false;
}

test "Steward reset and Standby Root failover promotion" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;

    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const root = try guest_mod.createGuest(
        alloc,
        true,
        true,
        null,
        0x80000000,
        0,
        0x10000,
        .riscv64,
    );
    defer root.deinit();
    _ = try root.addVcore(0, 0x80200000, 0x81000000, .normal, null);

    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    const standby = try root.createChild(true, .riscv64, 1);
    defer standby.deinit();
    standby.is_standby_root = true;

    const steward = try root.createChild(true, .riscv64, 1);
    defer steward.deinit();
    steward.is_steward = true;
    steward.initial_entry_point = 0xe0000000;
    steward.initial_dtb_ptr = 0xe0100000;

    resetSteward(steward, 0);
    try testing.expectEqual(@as(usize, 1), steward.steward_reset_count);

    try testing.expectEqual(standby, findStandbyRoot(root));
    try promoteStandbyRoot(root, standby);

    try testing.expect(!standby.hasParent());
    try testing.expect(standby.isActiveRoot());
    try testing.expect(!root.isActiveRoot());
    try testing.expect(!root.has_host_passthrough);
    try testing.expect(standby.loadTrusted());
    try testing.expect(!root.loadTrusted());
    try testing.expectEqual(standby, guest_mod.loadGlobalRootVm());
    try testing.expectEqual(standby, steward.loadParent());

    @import("../sbi.zig").terminateOrRestart(root, 1);
    try testing.expectEqual(
        guest_mod.GuestLifecycleState.dying,
        root.loadState(),
    );
    try testing.expectEqual(standby, guest_mod.loadGlobalRootVm());
    try testing.expectEqual(
        guest_mod.GuestLifecycleState.valid,
        standby.loadState(),
    );
}
