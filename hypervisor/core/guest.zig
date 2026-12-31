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
const scheduler = @import("scheduler.zig");
const pcore = @import("pcore.zig");
const sbi = @import("interface").sbi;
const emulation = @import("emulation");
const entropy_mod = @import("sbi/entropy.zig");

pub const queues_mod = @import("guest/queues.zig");
pub const quota_mod = @import("guest/quota.zig");
pub const lifecycle_mod = @import("guest/lifecycle.zig");
pub const lineage_mod = @import("guest/lineage.zig");
pub const manifest_mod = @import("guest/manifest.zig");
pub const containment_mod = @import("guest/containment.zig");
pub const tripwire_mod = @import("guest/tripwire.zig");
pub const golden_mod = @import("guest/golden.zig");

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
pub const MAX_MANIFEST_SIZE_BYTES: usize = 64 * 1024;
pub const MAX_ALLOWED_GW_PORTS: usize = 8;
pub const CHILD_RV_BASE_GPA: usize = 0xe0000000;

pub const EventQueue = queues_mod.EventQueue;
pub const MAX_PACKET_LEN: usize = queues_mod.MAX_PACKET_LEN;
pub const PacketQueue = queues_mod.PacketQueue;
pub const WhisperQueue = queues_mod.WhisperQueue;
pub const CtrlQueue = queues_mod.CtrlQueue;
pub const ConsoleTxRing = queues_mod.ConsoleTxRing;
pub const ConsoleRxRing = queues_mod.ConsoleRxRing;

pub const CidTarget = union(enum) {
    parent,
    self,
    child_static: usize,
    child_dynamic: struct { handle_idx: usize, bucket: usize },
    invalid,
};

pub const VcoreSlot = union(enum) {
    static_slot: usize,
    dynamic_bucket: usize,
};

/// Returns true iff transitioning a guest from `from` to `to` obeys lifecycle
/// monotonicity (`.dying` is strictly absorbing and irreversible).
pub fn isValidStateTransition(from: GuestState, to: GuestState) bool {
    return switch (from) {
        .dying => false,
        .valid => true,
        .restarting => to != .restarting,
    };
}

/// Returns true iff a guest in `state` may accept new live reference counts.
pub fn canAcquireLiveState(state: GuestState) bool {
    return state == .valid;
}

/// Returns true iff a guest in `state` may be reset for execution.
pub fn canResetState(state: GuestState) bool {
    return isValidStateTransition(state, .valid);
}

/// Returns true iff a guest in `state` may begin termination.
pub fn canBeginTerminate(state: GuestState) bool {
    return isValidStateTransition(state, .dying);
}

/// Computes initial passthrough delegation capability: fails closed unless
/// the guest is both trusted and granted host passthrough.
pub fn initialCanDelegatePassthrough(
    is_trusted: bool,
    has_host_passthrough: bool,
) bool {
    return is_trusted and has_host_passthrough;
}

/// Atomically revokes both trust and passthrough delegation capabilities.
pub fn revokeTrustFlags(is_trusted: *bool, can_delegate: *bool) void {
    @atomicStore(bool, is_trusted, false, .release);
    @atomicStore(bool, can_delegate, false, .release);
}

/// Classifies a relative Context ID into parent, self, bounded two-column
/// child table coordinates, or invalid out-of-range.
pub fn classifyCid(cid: usize) CidTarget {
    if (cid == CID_PARENT) return .parent;
    if (cid == CID_SELF) return .self;
    if (cid < CID_FIRST_CHILD) return .invalid;
    const handle_idx = cid - CID_FIRST_CHILD;
    if (handle_idx < STATIC_CHILD_HANDLES) {
        return .{ .child_static = handle_idx };
    }
    if (handle_idx < MAX_CHILD_HANDLES) {
        return .{
            .child_dynamic = .{
                .handle_idx = handle_idx,
                .bucket = handle_idx % DYNAMIC_CHILD_BUCKETS,
            },
        };
    }
    return .invalid;
}

/// Classifies a virtual core ID into its static slot or dynamic hash bucket.
pub fn classifyVcoreId(vid: vcore.VirtualCoreID) VcoreSlot {
    if (vid < STATIC_VCORES) return .{ .static_slot = vid };
    return .{ .dynamic_bucket = vid % VCORE_HASH_BUCKETS };
}

/// Default gateway service port allowlist used when no custom list is set.
pub fn isDefaultGatewayPort(port: u16) bool {
    const ins = manifest_mod.net_mod.inspect;
    return port == ins.PORT_DNS or
        port == ins.PORT_BOOTP_SERVER or
        port == ins.PORT_PKG_PROXY or
        port == ins.PORT_LLM_PROXY or
        port == ins.PORT_BOARD;
}

/// Atomically writes a bounded gateway port allowlist, zeroing unused slots.
pub fn setAllowedGatewayPortsRaw(
    slots: *[MAX_ALLOWED_GW_PORTS]u16,
    count_ptr: *u8,
    ports: []const u16,
) void {
    const count: usize = @min(ports.len, MAX_ALLOWED_GW_PORTS);
    for (0..MAX_ALLOWED_GW_PORTS) |i| {
        const v: u16 = if (i < count) ports[i] else 0;
        @atomicStore(u16, &slots[i], v, .release);
    }
    @atomicStore(u8, count_ptr, @intCast(count), .release);
}

/// Checks whether `port` is allowed by the custom allowlist (or defaults when
/// count == 0), clamping corrupt counts to `MAX_ALLOWED_GW_PORTS`.
pub fn isGatewayPortAllowedRaw(
    slots: *const [MAX_ALLOWED_GW_PORTS]u16,
    count_ptr: *const u8,
    port: u16,
) bool {
    const cnt = @atomicLoad(u8, count_ptr, .acquire);
    if (cnt == 0) return isDefaultGatewayPort(port);
    const n: usize = @min(cnt, MAX_ALLOWED_GW_PORTS);
    for (0..n) |i| {
        const p = @atomicLoad(u16, &slots[i], .acquire);
        if (p == port) return true;
    }
    return false;
}

pub const Guest = struct {
    id: GuestID,
    state: GuestState,
    refcount: std.atomic.Value(u32) = .init(1),
    deinit_started: bool = false,
    auto_reap_on_cascade: bool = false,
    is_trusted: bool,
    has_host_passthrough: bool = false,
    can_delegate_passthrough: bool = false,
    is_dma_trusted: bool = false,
    is_steward: bool = false,
    is_standby_root: bool = false,
    failover_reparenting: std.atomic.Value(bool) = .init(false),
    is_confidential: bool = false,
    confidential_locking: std.atomic.Value(bool) = .init(false),
    foreign_mapped_pages: std.atomic.Value(usize) = .init(0),
    active_foreign_maps: std.atomic.Value(usize) = .init(0),
    in_flight_foreign_maps: std.atomic.Value(u32) = .init(0),
    foreign_revoke_in_progress: std.atomic.Value(u32) = .init(0),
    has_voting_stake: bool = false,
    sealed_stake_pages: std.atomic.Value(u64) = .init(0),
    has_sealed_stake: std.atomic.Value(bool) = .init(false),
    last_failed_mission_sig_tick: std.atomic.Value(u64) = .init(0),
    net_isolated: bool = false,
    net_is_router: bool = false,
    net_upstream_cid: usize = 0,
    net_assigned_ipv4: u32 = 0,
    net_gateway_ipv4: u32 = 0,
    net_allowed_gw_ports: [MAX_ALLOWED_GW_PORTS]u16 = @splat(0),
    net_allowed_gw_port_count: u8 = 0,
    containment_mode: u8 = 0,
    security_traps: u32 = 0,
    security_trap_flags: u32 = 0,
    flow_stats: tripwire_mod.GuestFlowStats = .{},
    target_arch: TargetArch,
    quotas: QuotaSet,
    parent: ?*Guest,
    children: dsa.LinkedList(*Guest),
    child_node: ?*dsa.LinkedList(*Guest).Node = null,
    cascade_overflow_next: ?*Guest = null,
    cascade_overflow_queued: bool = false,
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
    ctrl_rx: CtrlQueue = .{},
    console_tx: ConsoleTxRing = .{},
    console_rx: ConsoleRxRing = .{},
    initial_entry_point: usize = 0,
    initial_dtb_ptr: usize = 0,
    steward_reset_count: usize = 0,
    golden_busy: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    golden_image: golden_mod.GoldenImage = .{},
    mission_vote_hash: [sbi.CHARTER_HASH_LEN]u8 = @splat(0),
    mission_vote_decision: u8 = 0,
    exit_code: usize = 0,
    vcores: dsa.LinkedList(*vcore.VirtualCore),
    vcore_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    space: vm_space.GuestSpace,
    vmid: u16,
    vcore_static: [STATIC_VCORES]?*vcore.VirtualCore = @splat(null),
    vcore_dynamic_buckets: [VCORE_HASH_BUCKETS]?*vcore.VirtualCore =
        @splat(null),
    manifest_hpa: usize = 0,
    manifest_len: usize = 0,
    manifest_pages: usize = 0,
    manifest_lock: atomic.SpinLock = atomic.SpinLock.init(),
    tree_lock: atomic.SpinLock = atomic.SpinLock.init(),
    lifecycle_lock: atomic.SpinLock = atomic.SpinLock.init(),
    quota_lock: atomic.SpinLock = atomic.SpinLock.init(),
    vcores_lock: atomic.SpinLock = atomic.SpinLock.init(),
    vsock: emulation.VirtioVsock = .{},
    blk: emulation.VirtioBlk = .{},
    net_dev: emulation.VirtioNet = .{},
    uart: emulation.VirtualUart = .{},
    timer: emulation.VirtualTimer = .{},
    pic: emulation.VirtualPlic = .{},
    rng: entropy_mod.GuestRng = .{},
    reservations: emulation.ReservationTable = .{},
    emu_time_offset: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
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
    pub inline fn loadHostPassthrough(self: *const Guest) bool {
        return @atomicLoad(bool, &self.has_host_passthrough, .acquire);
    }
    pub inline fn hasHostPassthrough(self: *const Guest) bool {
        return self.loadHostPassthrough();
    }
    pub inline fn storeHostPassthrough(self: *Guest, enabled: bool) void {
        @atomicStore(bool, &self.has_host_passthrough, enabled, .release);
    }
    pub inline fn loadDmaTrusted(self: *const Guest) bool {
        return @atomicLoad(bool, &self.is_dma_trusted, .acquire);
    }
    pub inline fn storeDmaTrusted(self: *Guest, trusted: bool) void {
        @atomicStore(bool, &self.is_dma_trusted, trusted, .release);
    }
    pub inline fn loadSteward(self: *const Guest) bool {
        return @atomicLoad(bool, &self.is_steward, .acquire);
    }
    pub inline fn storeSteward(self: *Guest, enabled: bool) void {
        @atomicStore(bool, &self.is_steward, enabled, .release);
    }
    pub inline fn loadStandbyRoot(self: *const Guest) bool {
        return @atomicLoad(bool, &self.is_standby_root, .acquire);
    }
    pub inline fn storeStandbyRoot(self: *Guest, enabled: bool) void {
        @atomicStore(bool, &self.is_standby_root, enabled, .release);
    }
    pub inline fn loadConfidential(self: *const Guest) bool {
        return @atomicLoad(bool, &self.is_confidential, .acquire);
    }
    pub inline fn storeConfidential(self: *Guest, enabled: bool) void {
        @atomicStore(bool, &self.is_confidential, enabled, .release);
    }
    pub inline fn loadVotingStake(self: *const Guest) bool {
        return @atomicLoad(bool, &self.has_voting_stake, .acquire);
    }
    pub inline fn storeVotingStake(self: *Guest, enabled: bool) void {
        @atomicStore(bool, &self.has_voting_stake, enabled, .release);
    }
    pub inline fn loadCanDelegatePassthrough(self: *const Guest) bool {
        return @atomicLoad(bool, &self.can_delegate_passthrough, .acquire);
    }
    pub inline fn storeCanDelegatePassthrough(self: *Guest, ok: bool) void {
        @atomicStore(bool, &self.can_delegate_passthrough, ok, .release);
    }
    pub inline fn getVcoreCount(self: *const Guest) usize {
        return self.vcore_count.load(.acquire);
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
    pub fn setNetAllowedGatewayPorts(self: *Guest, ports: []const u16) void {
        setAllowedGatewayPortsRaw(
            &self.net_allowed_gw_ports,
            &self.net_allowed_gw_port_count,
            ports,
        );
    }
    pub fn isNetGatewayPortAllowed(self: *const Guest, port: u16) bool {
        return isGatewayPortAllowedRaw(
            &self.net_allowed_gw_ports,
            &self.net_allowed_gw_port_count,
            port,
        );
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
    pub const tryAcquireRefAllowDying = lifecycle_mod.tryAcquireRefAllowDying;
    pub const releaseRef = lifecycle_mod.releaseRef;
    pub const acquireParent = lifecycle_mod.acquireParent;
    pub const acquireParentAllowDying = lifecycle_mod.acquireParentAllowDying;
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
    pub const acquireStandbyRoot = lineage_mod.acquireStandbyRoot;
    pub const promoteStandbyRoot = lineage_mod.promoteStandbyRoot;

    pub const setQuota = quota_mod.setQuota;
    pub const onMemoryPoolExhausted = quota_mod.onMemoryPoolExhausted;
    pub const checkQuota = quota_mod.checkQuota;
    pub const checkRamQuota = quota_mod.checkRamQuota;
    pub const consumeQuota = quota_mod.consumeQuota;
    pub const releaseQuota = quota_mod.releaseQuota;
    pub const tryReserveRamQuota = quota_mod.tryReserveRamQuota;

    pub const setManifest = manifest_mod.setManifest;
    pub const setManifestFromGuest = manifest_mod.setManifestFromGuest;
    pub const copyManifestToGuest = manifest_mod.copyManifestToGuest;
    pub const clearManifest = manifest_mod.clearManifest;
    pub const readManifest = manifest_mod.readManifest;
    pub const getManifestLength = manifest_mod.getManifestLength;
    pub const stop = manifest_mod.stop;
    pub const resetForRun = manifest_mod.resetForRun;
    pub const tryResetForRun = manifest_mod.tryResetForRun;
    pub const tryResetAndQueuePrimary = manifest_mod.tryResetAndQueuePrimary;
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
        revokeTrustFlags(&self.is_trusted, &self.can_delegate_passthrough);
        passthrough.releaseAllForGuest(self);
        self.space.dropTrustUnmapMmio();
    }

    pub fn wakeBlockedVcores(self: *Guest) void {
        var woke = false;
        {
            const vs = self.vcores_lock.lock();
            defer self.vcores_lock.unlock(vs);
            var it = self.vcores.start;
            while (it) |node| : (it = node.next) {
                if (node.contents.tryWake()) {
                    scheduler.queue(node.contents);
                    woke = true;
                }
            }
        }
        if (woke) pcore.wakeIdleCores();
    }
};

pub const createGuest = lifecycle_mod.createGuest;

test "guest module declarations and unit tests" {
    _ = queues_mod;
    _ = quota_mod;
    _ = lifecycle_mod;
    _ = lineage_mod;
    _ = containment_mod;
    _ = tripwire_mod;
    _ = golden_mod;
    _ = @import("guest/failover.zig");
    _ = @import("guest/dtb.zig");
    _ = @import("guest/tests.zig");
    std.testing.refAllDecls(@This());
}
