// Guest Virtual Machine control block (Guest).
//
// Manages VM lifecycle, parent/child hierarchical trees, relative Context IDs
// (CIDs), resource quotas, manifest attachments, and inter-VM IPC mailboxes.
// Memory address translation is delegated to GuestSpace in core/vm.zig.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passthrough = @import("passthrough.zig");
const atomic = @import("atomic.zig");
const vcore = @import("vcore.zig");
const physmem = @import("physmem.zig");
const dsa = @import("dsa.zig");
const vm_space = @import("vm.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const scheduler = @import("scheduler.zig");
const pcore = @import("pcore.zig");
const sbi = @import("interface").sbi;
const emulation = @import("emulation");

pub const queues_mod = @import("guest/queues.zig");
pub const quota_mod = @import("guest/quota.zig");
pub const lifecycle_mod = @import("guest/lifecycle.zig");
pub const lineage_mod = @import("guest/lineage.zig");
pub const manifest_mod = @import("guest/manifest.zig");
pub const containment_mod = @import("guest/containment.zig");
pub const tripwire_mod = @import("guest/tripwire.zig");

pub const GuestID = usize;
pub const GuestState = enum(u8) {
    valid,
    dying,
    restarting,

    pub const active = GuestState.valid;
};
pub const GuestLifecycleState = GuestState;
pub const QuotaSet = quota_mod.QuotaSet;
pub const TargetArch = sbi.TargetArch;

pub const CID_PARENT: usize = sbi.CID_PARENT;
pub const CID_SELF: usize = sbi.CID_SELF;
pub const CID_FIRST_CHILD: usize = sbi.CID_FIRST_CHILD;

pub const getActiveGuestCount = lifecycle_mod.getActiveGuestCount;
pub const loadGlobalRootVm = lifecycle_mod.loadGlobalRootVm;
pub const storeGlobalRootVm = lifecycle_mod.storeGlobalRootVm;
pub const casGlobalRootVm = lifecycle_mod.casGlobalRootVm;

pub const STATIC_CHILD_HANDLES: usize = lineage_mod.STATIC_CHILD_HANDLES;
pub const DYNAMIC_CHILD_BUCKETS: usize = lineage_mod.DYNAMIC_CHILD_BUCKETS;
pub const MAX_CHILD_HANDLES: usize = lineage_mod.MAX_CHILD_HANDLES;
pub const max_vcores: usize = 4096;
pub const STATIC_VCORES: usize = lineage_mod.STATIC_VCORES;
pub const VCORE_HASH_BUCKETS: usize = lineage_mod.VCORE_HASH_BUCKETS;

pub const DEFAULT_ROOT_MAX_VCPUS: usize = max_vcores;
pub const MAX_MANIFEST_SIZE_BYTES: usize = 1024 * 1024;
pub const CHILD_RV_BASE_GPA: usize = 0xe0000000;

pub const EventQueue = queues_mod.EventQueue;
pub const MAX_PACKET_LEN: usize = queues_mod.MAX_PACKET_LEN;
pub const Packet = queues_mod.Packet;
pub const PacketQueue = queues_mod.PacketQueue;
pub const WhisperQueue = queues_mod.WhisperQueue;
pub const ConsoleTxRing = queues_mod.ConsoleTxRing;
pub const ConsoleRxRing = queues_mod.ConsoleRxRing;

pub const Guest = struct {
    id: GuestID,
    state: GuestState,
    refcount: std.atomic.Value(u32) = .init(1),
    deinit_started: bool = false,
    auto_reap_on_cascade: bool = false,
    is_trusted: bool,
    has_host_passthrough: bool = false,
    is_dma_trusted: bool = false,
    is_steward: bool = false,
    is_standby_root: bool = false,
    is_confidential: bool = false,
    has_voting_stake: bool = false,
    net_isolated: bool = false,
    net_is_router: bool = false,
    net_upstream_cid: usize = 0,
    net_assigned_ipv4: u32 = 0,
    net_gateway_ipv4: u32 = 0,
    containment_mode: u8 = 0,
    security_traps: u32 = 0,
    security_trap_flags: u32 = 0,
    flow_stats: tripwire_mod.GuestFlowStats = .{},
    target_arch: TargetArch,
    quotas: QuotaSet,
    parent: ?*Guest,
    children: dsa.LinkedList(*Guest),
    child_node: ?*dsa.LinkedList(*Guest).Node = null,
    local_cid: usize = CID_SELF,
    child_static_handles: [STATIC_CHILD_HANDLES]?*Guest = @splat(null),
    child_dynamic_buckets: [DYNAMIC_CHILD_BUCKETS]?*Guest = @splat(null),
    child_handle_next: ?*Guest = null,
    next_static_handle: usize = 0,
    next_dynamic_handle: usize = STATIC_CHILD_HANDLES,
    events: EventQueue = .{},
    security_events: queues_mod.SecurityEventQueue = .{},
    net_rx: PacketQueue = .{},
    whisper_rx: WhisperQueue = .{},
    console_tx: ConsoleTxRing = .{},
    console_rx: ConsoleRxRing = .{},
    initial_entry_point: usize = 0,
    initial_dtb_ptr: usize = 0,
    steward_reset_count: usize = 0,
    mission_vote_hash: [sbi.CHARTER_HASH_LEN]u8 = @splat(0),
    mission_vote_decision: u8 = 0,
    exit_code: usize = 0,
    vcores: dsa.LinkedList(*vcore.VirtualCore),
    space: vm_space.GuestSpace,
    vmid: u16,
    vcore_static: [STATIC_VCORES]?*vcore.VirtualCore = @splat(null),
    vcore_dynamic_buckets: [VCORE_HASH_BUCKETS]?*vcore.VirtualCore =
        @splat(null),
    manifest: ?[]u8 = null,
    manifest_lock: atomic.SpinLock = atomic.SpinLock.init(),
    tree_lock: atomic.SpinLock = atomic.SpinLock.init(),
    vsock: emulation.VirtioVsock = .{},
    blk: emulation.VirtioBlk = .{},
    net_dev: emulation.VirtioNet = .{},
    uart: emulation.VirtualUart = .{},
    timer: emulation.VirtualTimer = .{},
    pic: emulation.VirtualPlic = .{},
    allocator: std.mem.Allocator,
    counted_active: bool = true,

    pub inline fn loadParent(self: *const Guest) ?*Guest {
        return @atomicLoad(?*Guest, &self.parent, .acquire);
    }

    pub inline fn hasParent(self: *const Guest) bool {
        return self.loadParent() != null;
    }

    pub inline fn loadState(self: *const Guest) GuestState {
        return @atomicLoad(GuestState, &self.state, .acquire);
    }

    pub inline fn loadTrusted(self: *const Guest) bool {
        return @atomicLoad(bool, &self.is_trusted, .acquire);
    }

    pub inline fn storeTrusted(self: *Guest, trusted: bool) void {
        @atomicStore(bool, &self.is_trusted, trusted, .release);
    }

    pub inline fn getNetAssignedIpv4(self: *const Guest) u32 {
        return @atomicLoad(u32, &self.net_assigned_ipv4, .acquire);
    }

    pub inline fn setNetAssignedIpv4(self: *Guest, ipv4_be: u32) void {
        @atomicStore(u32, &self.net_assigned_ipv4, ipv4_be, .release);
    }

    pub inline fn getNetGatewayIpv4(self: *const Guest) u32 {
        return @atomicLoad(u32, &self.net_gateway_ipv4, .acquire);
    }

    pub inline fn setNetGatewayIpv4(self: *Guest, ipv4_be: u32) void {
        @atomicStore(u32, &self.net_gateway_ipv4, ipv4_be, .release);
    }

    pub inline fn isNetRouter(self: *const Guest) bool {
        return @atomicLoad(bool, &self.net_is_router, .acquire);
    }

    pub inline fn setNetRouter(self: *Guest, is_router: bool) void {
        @atomicStore(bool, &self.net_is_router, is_router, .release);
    }

    pub inline fn isNetIsolated(self: *const Guest) bool {
        return @atomicLoad(bool, &self.net_isolated, .acquire);
    }

    pub inline fn setNetIsolated(self: *Guest, isolated: bool) void {
        @atomicStore(bool, &self.net_isolated, isolated, .release);
    }

    pub inline fn getNetUpstreamCid(self: *const Guest) usize {
        return @atomicLoad(usize, &self.net_upstream_cid, .acquire);
    }

    pub inline fn setNetUpstreamCid(self: *Guest, cid: usize) void {
        @atomicStore(usize, &self.net_upstream_cid, cid, .release);
    }

    pub const init = lifecycle_mod.initGuest;
    pub const tryAcquireRef = lifecycle_mod.tryAcquireRef;
    pub const releaseRef = lifecycle_mod.releaseRef;
    pub const acquireParent = lifecycle_mod.acquireParent;
    pub const acquireGuestByCid = lifecycle_mod.acquireGuestByCid;
    pub const unregisterResources = lifecycle_mod.unregisterResources;
    pub const deinit = lifecycle_mod.deinitGuest;
    pub const addVcore = lifecycle_mod.addVcore;

    pub const isActiveRoot = lineage_mod.isActiveRoot;
    pub const allocChildHandle = lineage_mod.allocChildHandle;
    pub const freeChildHandle = lineage_mod.freeChildHandle;
    pub const getGuestByCid = lineage_mod.getGuestByCid;
    pub const findVcore = lineage_mod.findVcore;
    pub const createChild = lineage_mod.createChild;
    pub const terminateWithCode = lineage_mod.terminateWithCode;
    pub const resetSteward = lineage_mod.resetSteward;
    pub const findStandbyRoot = lineage_mod.findStandbyRoot;
    pub const promoteStandbyRoot = lineage_mod.promoteStandbyRoot;

    pub const setQuota = quota_mod.setQuota;
    pub const onMemoryPoolExhausted = quota_mod.onMemoryPoolExhausted;
    pub const checkQuota = quota_mod.checkQuota;
    pub const checkRamQuota = quota_mod.checkRamQuota;
    pub const consumeQuota = quota_mod.consumeQuota;
    pub const releaseQuota = quota_mod.releaseQuota;
    pub const tryReserveRamQuota = quota_mod.tryReserveRamQuota;

    pub const setManifest = manifest_mod.setManifest;
    pub const readManifest = manifest_mod.readManifest;
    pub const getManifestLength = manifest_mod.getManifestLength;
    pub const stop = manifest_mod.stop;
    pub const resetForRun = manifest_mod.resetForRun;
    pub const hasAnyVcoreStarted = manifest_mod.hasAnyVcoreStarted;
    pub const checkVcpuQuota = quota_mod.checkVcpuQuota;

    pub fn guestUartOutputCtx(ctx: ?*anyopaque, char: u8) void {
        if (ctx) |ptr| {
            const g: *Guest = @ptrCast(@alignCast(ptr));
            g.console_tx.pushByte(char);
        }
    }

    pub fn guestUartInputCtx(ctx: ?*anyopaque) ?u8 {
        const ptr = ctx orelse return null;
        const g: *Guest = @ptrCast(@alignCast(ptr));
        return g.console_rx.popByte();
    }

    pub fn guestUartHasInputCtx(ctx: ?*anyopaque) bool {
        const ptr = ctx orelse return false;
        const g: *Guest = @ptrCast(@alignCast(ptr));
        return g.console_rx.getCount() > 0;
    }

    pub fn terminate(self: *Guest) void {
        self.terminateWithCode(0);
    }

    pub fn dropTrust(self: *Guest) void {
        self.storeTrusted(false);
        passthrough.releaseAllForGuest(self);
        self.space.dropTrustUnmapMmio();
    }

    pub fn wakeBlockedVcores(self: *Guest) void {
        var woke = false;
        var it = self.vcores.start;
        while (it) |node| : (it = node.next) {
            if (node.contents.tryWake()) {
                scheduler.queue(node.contents);
                woke = true;
            }
        }
        if (woke) pcore.wakeIdleCores();
    }
};

pub const createGuest = lifecycle_mod.createGuest;

test "guest lifecycle, cascading termination, and multicore reset" {
    const testing = std.testing;
    _ = queues_mod;
    _ = quota_mod;
    _ = lifecycle_mod;
    _ = lineage_mod;
    _ = containment_mod;
    _ = tripwire_mod;
    _ = @import("guest/failover.zig");
    _ = @import("guest/dtb.zig");
    std.testing.refAllDecls(@This());
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys_test = try physmem.initForTest(testing.allocator, 256);
    defer phys_test.deinit();

    const parent = try createGuest(
        testing.allocator,
        true,
        true,
        null,
        0,
        0,
        0x10000,
        .riscv64,
    );
    defer parent.deinit();

    const vc0 = try parent.addVcore(0, 0x80200000, 0x81000000, .normal, null);
    const vc1 = try parent.addVcore(1, 0x80200000, 0x81000000, .normal, null);
    vc0.state = .running;
    vc1.state = .running;
    parent.stop();
    try testing.expectEqual(vcore.VirtualCoreState.stopped, vc0.state);
    try testing.expectEqual(vcore.VirtualCoreState.stopped, vc1.state);

    parent.resetForRun(0x80400000, 0x82000000);
    try testing.expectEqual(vcore.VirtualCoreState.ready, vc0.state);
    try testing.expectEqual(vcore.VirtualCoreState.stopped, vc1.state);

    const initial_vcpus = parent.quotas.used_vcpus;
    const child1 = try parent.createChild(false, .riscv64, 1);
    defer child1.deinit();
    const child2 = try parent.createChild(false, .riscv64, 1);
    defer child2.deinit();
    try testing.expectEqual(@as(usize, 2), child1.local_cid);
    try testing.expectEqual(@as(usize, 3), child2.local_cid);
    try testing.expectEqual(@as(usize, 2), parent.children.count());

    child1.terminateWithCode(42);
    try testing.expectEqual(@as(usize, 42), child1.exit_code);
    try testing.expect(parent.getGuestByCid(2) == null);

    child2.terminateWithCode(0);
    try testing.expectEqual(initial_vcpus, parent.quotas.used_vcpus);
    try testing.expectEqual(@as(usize, 2), parent.events.count);

    parent.dropTrust();
    try testing.expect(!parent.loadTrusted() and !parent.space.is_trusted);
}
