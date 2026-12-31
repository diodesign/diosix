// Unit tests for multi-child + Standby Root rollback on failover error.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../../hardware/native/cpu/riscv64/mod.zig");
const guest_mod = @import("../../../guest.zig");
const failover = @import("../../failover.zig");
const lineage = @import("../../lineage.zig");
const quota_mod = @import("../../quota.zig");
const pcore = @import("../../../pcore.zig");
const physmem = @import("../../../physmem.zig");
const scheduler = @import("../../../scheduler.zig");

test "DSX-029: 2-child failover rollback restores c0, c1, & standby" {
    const t = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const root = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0x8000_0000,
        0,
        0x1_0000,
        .riscv64,
    );
    defer root.deinit();
    _ = try root.addVcore(0, 0, 0, .normal, null);
    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    const stby = try root.createChild(false, .riscv64, 1);
    defer stby.deinit();
    stby.is_standby_root = true;
    const c0 = try root.createChild(false, .riscv64, 1);
    defer c0.deinit();
    const c1 = try root.createChild(false, .riscv64, 2);
    defer c1.deinit();
    const stby_cid = stby.local_cid;
    const c0_cid = c0.local_cid;
    const c1_cid = c1.local_cid;
    const r_vc0 = root.quotas.used_vcpus;
    const r_pcpu0 = root.quotas.delegated_pcpu_pct;

    // Fill standby to MAX_CHILD_HANDLES - 1 so c0 commits and c1 fails.
    const fill_n = lineage.MAX_CHILD_HANDLES - 1;
    var dummies = try t.allocator.alloc(guest_mod.Guest, fill_n);
    defer t.allocator.free(dummies);
    for (0..fill_n) |i| {
        dummies[i] = undefined;
        dummies[i].local_cid = 0;
        dummies[i].child_handle_next = null;
        _ = try stby.allocChildHandle(&dummies[i]);
    }
    defer for (0..fill_n) |i| stby.freeChildHandle(&dummies[i]);

    try t.expectError(
        error.QuotaExceeded,
        failover.testPromoteBypassCap(root, stby, null),
    );
    try t.expectEqual(root, guest_mod.loadGlobalRootVm());
    try t.expect(root.loadTrusted() and !stby.loadTrusted());
    try t.expectEqual(root, stby.loadParent());
    try t.expectEqual(root, c0.loadParent());
    try t.expectEqual(root, c1.loadParent());
    try t.expectEqual(stby_cid, stby.local_cid);
    try t.expectEqual(c0_cid, c0.local_cid);
    try t.expectEqual(c0_cid, c0.vsock.guest_cid);
    try t.expectEqual(c1_cid, c1.local_cid);
    try t.expectEqual(c1_cid, c1.vsock.guest_cid);
    try t.expectEqual(stby, root.getGuestByCid(stby_cid).?);
    try t.expectEqual(c0, root.getGuestByCid(c0_cid).?);
    try t.expectEqual(c1, root.getGuestByCid(c1_cid).?);
    try t.expectEqual(r_vc0, root.quotas.used_vcpus);
    try t.expectEqual(r_pcpu0, root.quotas.delegated_pcpu_pct);
    try t.expectEqual(@as(usize, 1), stby.quotas.used_vcpus);
    try t.expectEqual(@as(u32, 0), stby.quotas.delegated_pcpu_pct);
}

test "R1-B2: c0 terminating before c1 rollback never double-debits or leaks" {
    const t = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const root = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0x8000_0000,
        0,
        0x1_0000,
        .riscv64,
    );
    defer root.deinit();
    _ = try root.addVcore(0, 0, 0, .normal, null);
    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    const stby = try root.createChild(false, .riscv64, 1);
    defer stby.deinit();
    stby.is_standby_root = true;
    // Give standby an existing child s_keep so any double-debit of standby
    // quotas is caught instead of saturating at zero.
    const s_keep = try stby.createChild(false, .riscv64, 1);
    defer s_keep.deinit();
    const s_pcpu0 = stby.quotas.delegated_pcpu_pct;
    const s_vc0 = stby.quotas.used_vcpus;
    try t.expect(s_pcpu0 > 0);

    const c0 = try root.createChild(false, .riscv64, 1);
    defer c0.deinit();
    const c1 = try root.createChild(false, .riscv64, 2);
    defer c1.deinit();
    const stby_cid = stby.local_cid;
    const c0_cid = c0.local_cid;
    const c1_cid = c1.local_cid;
    const c0_pcpu = c0.quotas.committed_pcpu_pct;
    const r_vc_before = root.quotas.used_vcpus;
    const r_pcpu_before = root.quotas.delegated_pcpu_pct;

    // Fill standby to MAX_CHILD_HANDLES - 1 (s_keep holds 1 slot), leaving 1
    // slot for c0. After c0 commits, our hook terminates c0 and plugs its
    // freed slot so c1 still fails and triggers rollbackCommittedChild(c0).
    const fill_n = lineage.MAX_CHILD_HANDLES - 2;
    var dummies = try t.allocator.alloc(guest_mod.Guest, fill_n);
    defer t.allocator.free(dummies);
    for (0..fill_n) |i| {
        dummies[i] = undefined;
        dummies[i].local_cid = 0;
        dummies[i].child_handle_next = null;
        _ = try stby.allocChildHandle(&dummies[i]);
    }
    defer for (0..fill_n) |i| stby.freeChildHandle(&dummies[i]);

    const Hook = struct {
        var plug: guest_mod.Guest = undefined;
        var plugged: bool = false;
        fn onFirstCommit(standby: *guest_mod.Guest, ch: *guest_mod.Guest) void {
            ch.terminateWithCode(0);
            plug = undefined;
            plug.local_cid = 0;
            plug.child_handle_next = null;
            _ = lineage.allocChildHandleForFailover(standby, &plug) catch
                unreachable;
            plugged = true;
        }
    };
    Hook.plugged = false;
    defer if (Hook.plugged) stby.freeChildHandle(&Hook.plug);

    try t.expectError(
        error.QuotaExceeded,
        failover.testPromoteBypassCap(root, stby, Hook.onFirstCommit),
    );
    try t.expect(Hook.plugged);
    try t.expectEqual(root, guest_mod.loadGlobalRootVm());
    try t.expectEqual(guest_mod.GuestState.dying, c0.loadState());
    try t.expect(c0.loadParent() == null);
    try t.expect(root.getGuestByCid(c0_cid) == null);
    try t.expect(stby.getGuestByCid(c0_cid) != c0);
    try t.expect(stby.getGuestByCid(c0.local_cid) != c0);
    var it = root.children.start;
    while (it) |n| : (it = n.next) {
        try t.expect(n.contents != c0);
    }
    try t.expectEqual(root, stby.loadParent());
    try t.expectEqual(root, c1.loadParent());
    try t.expectEqual(stby, root.getGuestByCid(stby_cid).?);
    try t.expectEqual(c1, root.getGuestByCid(c1_cid).?);
    // Standby NOT double-debited; root does NOT leak dead c0's quotas.
    try t.expectEqual(s_pcpu0, stby.quotas.delegated_pcpu_pct);
    try t.expectEqual(s_vc0, stby.quotas.used_vcpus);
    try t.expectEqual(r_pcpu_before - c0_pcpu, root.quotas.delegated_pcpu_pct);
    try t.expectEqual(r_vc_before - 1, root.quotas.used_vcpus);
}

test "R4-B3: dying c0 pre-rollback detaches cleanly without double-debit" {
    const t = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const root = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0x8000_0000,
        0,
        0x1_0000,
        .riscv64,
    );
    defer root.deinit();
    _ = try root.addVcore(0, 0, 0, .normal, null);
    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    const stby = try root.createChild(false, .riscv64, 1);
    defer stby.deinit();
    stby.is_standby_root = true;
    const s_keep = try stby.createChild(false, .riscv64, 1);
    defer s_keep.deinit();
    const s_pcpu0 = stby.quotas.delegated_pcpu_pct;
    const s_vc0 = stby.quotas.used_vcpus;
    try t.expect(s_pcpu0 > 0);
    try t.expect(quota_mod.pcpu_mod.satisfiesNodeInvariant(
        quota_mod.loadPcpuNode(stby),
    ));

    const c0 = try root.createChild(false, .riscv64, 1);
    var c0_freed = false;
    defer if (!c0_freed) c0.deinit();
    const c1 = try root.createChild(false, .riscv64, 2);
    defer c1.deinit();
    const stby_cid = stby.local_cid;
    const c0_cid = c0.local_cid;
    const c1_cid = c1.local_cid;
    const c0_pcpu = c0.quotas.committed_pcpu_pct;
    const r_vc_before = root.quotas.used_vcpus;
    const r_pcpu_before = root.quotas.delegated_pcpu_pct;

    const fill_n = lineage.MAX_CHILD_HANDLES - 2;
    var dummies = try t.allocator.alloc(guest_mod.Guest, fill_n);
    defer t.allocator.free(dummies);
    for (0..fill_n) |i| {
        dummies[i] = undefined;
        dummies[i].local_cid = 0;
        dummies[i].child_handle_next = null;
        _ = try stby.allocChildHandle(&dummies[i]);
    }
    defer for (0..fill_n) |i| stby.freeChildHandle(&dummies[i]);

    // Simulate another hart setting c0.state = .dying BEFORE c1 fails and
    // BEFORE c0 calls stopAndReleaseResources / reclaimCommittedFromParent.
    const Hook = struct {
        fn onFirstCommit(_: *guest_mod.Guest, ch: *guest_mod.Guest) void {
            @atomicStore(guest_mod.GuestState, &ch.state, .dying, .seq_cst);
        }
    };

    try t.expectError(
        error.QuotaExceeded,
        failover.testPromoteBypassCap(root, stby, Hook.onFirstCommit),
    );
    try t.expectEqual(root, guest_mod.loadGlobalRootVm());
    try t.expectEqual(guest_mod.GuestState.dying, c0.loadState());
    try t.expect(c0.loadParent() == null);
    try t.expect(c0.child_node == null);
    try t.expectEqual(@as(u32, 0), c0.quotas.committed_pcpu_pct);
    try t.expectEqual(@as(usize, 0), c0.quotas.committed_ram_pages);
    try t.expect(root.getGuestByCid(c0_cid) == null);
    try t.expect(stby.getGuestByCid(c0.local_cid) != c0);
    var it = root.children.start;
    while (it) |n| : (it = n.next) try t.expect(n.contents != c0);
    var sit = stby.children.start;
    while (sit) |n| : (sit = n.next) try t.expect(n.contents != c0);
    try t.expectEqual(root, stby.loadParent());
    try t.expectEqual(root, c1.loadParent());
    try t.expectEqual(stby, root.getGuestByCid(stby_cid).?);
    try t.expectEqual(c1, root.getGuestByCid(c1_cid).?);
    try t.expect(quota_mod.pcpu_mod.satisfiesNodeInvariant(
        quota_mod.loadPcpuNode(stby),
    ));
    try t.expectEqual(s_pcpu0, stby.quotas.delegated_pcpu_pct);
    try t.expectEqual(s_vc0, stby.quotas.used_vcpus);
    try t.expectEqual(r_pcpu_before - c0_pcpu, root.quotas.delegated_pcpu_pct);
    try t.expectEqual(r_vc_before - 1, root.quotas.used_vcpus);

    // Late reclaim/destroyStorage on c0 after rollback must be a no-op with
    // zero double-debit on standby or old_root.
    try t.expect(quota_mod.reclaimCommittedFromParent(c0) == null);
    c0_freed = true;
    c0.deinit();
    try t.expectEqual(s_pcpu0, stby.quotas.delegated_pcpu_pct);
    try t.expectEqual(s_vc0, stby.quotas.used_vcpus);
    try t.expectEqual(r_pcpu_before - c0_pcpu, root.quotas.delegated_pcpu_pct);
    try t.expectEqual(r_vc_before - 1, root.quotas.used_vcpus);
}

test "R4-B3: reclaim captures null next_ancestor under lock before re-attach" {
    const t = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const root = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0x8000_0000,
        0,
        0x1_0000,
        .riscv64,
    );
    defer root.deinit();
    _ = try root.addVcore(0, 0, 0, .normal, null);
    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    const stby = try root.createChild(false, .riscv64, 1);
    defer stby.deinit();
    stby.is_standby_root = true;
    const c0 = try root.createChild(false, .riscv64, 1);
    defer c0.deinit();
    const c1 = try root.createChild(false, .riscv64, 2);
    defer c1.deinit();

    const fill_n = lineage.MAX_CHILD_HANDLES - 1;
    var dummies = try t.allocator.alloc(guest_mod.Guest, fill_n);
    defer t.allocator.free(dummies);
    for (0..fill_n) |i| {
        dummies[i] = undefined;
        dummies[i].local_cid = 0;
        dummies[i].child_handle_next = null;
        _ = try stby.allocChildHandle(&dummies[i]);
    }
    defer for (0..fill_n) |i| stby.freeChildHandle(&dummies[i]);

    const Hook = struct {
        var saw_parent: ?*guest_mod.Guest = null;
        var saw_next: ?*guest_mod.Guest = null;
        var plug: guest_mod.Guest = undefined;
        var plugged: bool = false;
        fn onFirstCommit(standby: *guest_mod.Guest, ch: *guest_mod.Guest) void {
            if (quota_mod.reclaimCommittedFromParent(ch)) |r| {
                saw_parent = r.parent;
                saw_next = r.next_ancestor;
                r.parent.freeChildHandle(ch);
                const s = r.parent.tree_lock.lock();
                const node = ch.child_node;
                if (node) |n| {
                    r.parent.children.remove(n);
                    ch.child_node = null;
                }
                r.parent.tree_lock.unlock(s);
                if (node) |n| r.parent.allocator.destroy(n);
                if (r.next_ancestor) |anc| anc.releaseRef();
                r.parent.releaseRef();
            }
            plug = undefined;
            plug.local_cid = 0;
            plug.child_handle_next = null;
            _ = lineage.allocChildHandleForFailover(standby, &plug) catch
                unreachable;
            plugged = true;
        }
    };
    Hook.saw_parent = null;
    Hook.saw_next = null;
    Hook.plugged = false;
    defer if (Hook.plugged) stby.freeChildHandle(&Hook.plug);

    try t.expectError(
        error.QuotaExceeded,
        failover.testPromoteBypassCap(root, stby, Hook.onFirstCommit),
    );
    try t.expectEqual(stby, Hook.saw_parent.?);
    try t.expect(Hook.saw_next == null);
    try t.expect(c0.loadParent() == null);
    try t.expectEqual(root, stby.loadParent());
}
