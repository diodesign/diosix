// Diosix SBI inter-guest memory mapping, manifest, and network handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const child_mem = @import("ipc/child_mem.zig");
const interface = @import("interface").sbi;

pub const overlapsOwnRam = child_mem.overlapsOwnRam;
pub const revokeParentForeignMaps = child_mem.revokeParentForeignMaps;
pub const handleMapChildMem = child_mem.handleMapChildMem;
pub const handleUnmapChildMem = child_mem.handleUnmapChildMem;

inline fn reply(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    err: isize,
    val: usize,
) void {
    sbi_core.setResult(vc, ctx, err, val);
}

/// Pure confidentiality/governance lock predicate for child access checks.
pub fn isChildConfidentialLockedFrom(
    is_steward: bool,
    is_standby_root: bool,
    is_confidential: bool,
    vcore_started: bool,
    charter_sealed: bool,
) bool {
    return ((is_steward or is_standby_root) and charter_sealed) or
        (is_confidential and vcore_started);
}

pub fn isChildConfidentialLocked(child: *const guest.Guest) bool {
    return isChildConfidentialLockedFrom(
        child.loadSteward(),
        child.loadStandbyRoot(),
        child.loadConfidential(),
        child.hasAnyVcoreStarted(),
        charter.isCharterSealed(),
    );
}

/// `DIOSIX.GET_MANIFEST` handler parameterized over runtime operations.
pub fn handleGetManifestWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    var margs = Ops.readManifestArgs(g, a0) catch {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    const cid = std.math.cast(usize, margs.target_cid) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const target = Ops.acquireGuestByCid(g, cid) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    defer Ops.releaseRef(target);

    if (target != g and (!Ops.isDirectChild(g, target) or
        Ops.isChildConfidentialLocked(target)))
    {
        Ops.recordViolation(g, interface.DIOSIX.GET_MANIFEST, cid);
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const max_len = std.math.cast(usize, margs.max_len) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const data_ptr = std.math.cast(usize, margs.data_ptr) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    if (max_len > 0 and data_ptr != 0) {
        _ = std.math.add(usize, data_ptr, max_len) catch {
            return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        };
    }
    const res = Ops.copyManifestToGuest(target, g, data_ptr, max_len) catch {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    margs.actual_len = res.actual_len;
    Ops.writeManifestArgs(g, a0, margs) catch {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, res.copied_len);
}

/// `DIOSIX.SET_MANIFEST` handler parameterized over runtime operations.
pub fn handleSetManifestWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.SET_MANIFEST, 0, 0)) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const margs = Ops.readManifestArgs(g, a0) catch {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    const cid = std.math.cast(usize, margs.target_cid) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const target = Ops.acquireGuestByCid(g, cid) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    defer Ops.releaseRef(target);

    const can_set = if (target == g)
        (Ops.isTrusted(g) or !Ops.hasParent(g))
    else
        (Ops.isDirectChild(g, target) and
            !Ops.isChildConfidentialLocked(target));
    if (!can_set) {
        Ops.recordViolation(g, interface.DIOSIX.SET_MANIFEST, cid);
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const max_len = std.math.cast(usize, margs.max_len) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const data_ptr = std.math.cast(usize, margs.data_ptr) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    if (max_len == 0 or max_len > sbi_core.MAX_MANIFEST_SIZE_BYTES) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    if (data_ptr == 0) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    }
    _ = std.math.add(usize, data_ptr, max_len) catch {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    // DSX-072: Only parent-authored child manifests (target != g) may sync
    // net_is_router/IP policy; blocks trusted-child CID_SELF router promotion.
    Ops.setManifestFromGuest(
        target,
        g,
        data_ptr,
        max_len,
        target != g,
    ) catch |err| {
        const code = switch (err) {
            error.ManifestTooLarge => sbi_core.SBI_ERR_INVALID_PARAM,
            error.OutOfMemory => sbi_core.SBI_ERR_FAILED,
            else => sbi_core.SBI_ERR_INVALID_ADDRESS,
        };
        return Ops.reply(vc, ctx, code, 0);
    };
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

/// `DIOSIX.SET_NET_POLICY` handler parameterized over runtime operations.
pub fn handleSetNetPolicyWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    target_cid: usize,
    flags: usize,
    upstream_cid: usize,
) void {
    if (!Ops.enforceDiosixCall(
        g,
        interface.DIOSIX.SET_NET_POLICY,
        0,
        target_cid,
    )) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    if (target_cid < guest.CID_FIRST_CHILD or
        (flags & ~@as(usize, interface.NetPolicyFlags.ISOLATED)) != 0)
    {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    const child = Ops.acquireGuestByCid(g, target_cid) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    defer Ops.releaseRef(child);

    if (!Ops.isDirectChild(g, child) or Ops.isChildConfidentialLocked(child)) {
        Ops.recordViolation(g, interface.DIOSIX.SET_NET_POLICY, target_cid);
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const norm_upstream: usize = if (upstream_cid == guest.CID_SELF)
        0
    else
        upstream_cid;
    if (norm_upstream != 0) {
        if (norm_upstream == target_cid) {
            return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        }
        const up = Ops.acquireGuestByCid(g, norm_upstream) orelse {
            return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        };
        const up_ok = Ops.isDirectChild(g, up);
        Ops.releaseRef(up);
        if (!up_ok) {
            return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        }
    }
    Ops.setNetIsolated(child, (flags & interface.NetPolicyFlags.ISOLATED) != 0);
    Ops.setNetUpstreamCid(child, norm_upstream);
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

/// `DIOSIX.NET_SEND` handler parameterized over runtime operations.
pub fn handleNetSendWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
    a1: usize,
    dest_cid: usize,
) void {
    if (Ops.isNetIsolated(g) or
        !Ops.enforceDiosixCall(g, interface.DIOSIX.NET_SEND, 0, 0))
    {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const min_eth = guest.manifest_mod.net_mod.ETH_HEADER_LEN;
    if (a1 < min_eth or a1 > guest.MAX_PACKET_LEN) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    _ = std.math.add(usize, a0, a1) catch {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    var frame_buf: Ops.FrameBuf = undefined;
    Ops.copyFrameFromGuest(g, &frame_buf, a0, a1) catch {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    if (!Ops.routeEthernetFrame(g, &frame_buf, a1, dest_cid)) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

const NativeIpcOps = struct {
    pub const VCorePtr = *vcore.VirtualCore;
    pub const CtxPtr = *riscv.ThreadContext;
    pub const GuestPtr = *guest.Guest;
    pub const FrameBuf = [guest.MAX_PACKET_LEN]u8;

    pub const reply = @import("ipc.zig").reply;
    pub const isChildConfidentialLocked =
        @import("ipc.zig").isChildConfidentialLocked;
    pub const enforceDiosixCall = guest.containment_mod.enforceDiosixCall;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;

    pub fn readManifestArgs(
        g: GuestPtr,
        a0: usize,
    ) anyerror!interface.ManifestArgs {
        return g.space.readGuestStruct(interface.ManifestArgs, a0);
    }
    pub fn writeManifestArgs(
        g: GuestPtr,
        a0: usize,
        margs: interface.ManifestArgs,
    ) anyerror!void {
        return g.space.writeGuestStruct(interface.ManifestArgs, a0, margs);
    }
    pub fn acquireGuestByCid(g: GuestPtr, cid: usize) ?GuestPtr {
        return g.acquireGuestByCid(cid);
    }
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn isDirectChild(parent: GuestPtr, child: GuestPtr) bool {
        return child.loadParent() == parent;
    }
    pub fn isTrusted(g: GuestPtr) bool {
        return g.loadTrusted();
    }
    pub fn hasParent(g: GuestPtr) bool {
        return g.hasParent();
    }
    pub fn copyManifestToGuest(
        target: GuestPtr,
        caller: GuestPtr,
        data_ptr: usize,
        max_len: usize,
    ) anyerror!guest.manifest_mod.ManifestCopyResult {
        return target.copyManifestToGuest(&caller.space, data_ptr, max_len);
    }
    pub fn setManifestFromGuest(
        target: GuestPtr,
        caller: GuestPtr,
        data_ptr: usize,
        max_len: usize,
        sync_net_policy: bool,
    ) anyerror!void {
        return target.setManifestFromGuest(
            &caller.space,
            data_ptr,
            max_len,
            sync_net_policy,
        );
    }
    pub fn isNetIsolated(g: GuestPtr) bool {
        return g.isNetIsolated();
    }
    pub fn setNetIsolated(g: GuestPtr, v: bool) void {
        g.setNetIsolated(v);
    }
    pub fn setNetUpstreamCid(g: GuestPtr, cid: usize) void {
        g.setNetUpstreamCid(cid);
    }
    pub fn copyFrameFromGuest(
        g: GuestPtr,
        buf: *FrameBuf,
        a0: usize,
        len: usize,
    ) anyerror!void {
        return g.space.copyFromGuest(buf[0..len], a0);
    }
    pub fn routeEthernetFrame(
        g: GuestPtr,
        buf: *FrameBuf,
        len: usize,
        dest_cid: usize,
    ) bool {
        return guest.manifest_mod.routeEthernetFrame(g, buf[0..len], dest_cid);
    }
};

pub fn handleGetManifest(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
) void {
    handleGetManifestWith(NativeIpcOps, vc, context, g, a0);
}

pub fn handleSetManifest(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
) void {
    handleSetManifestWith(NativeIpcOps, vc, context, g, a0);
}

pub fn handleSetNetPolicy(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    target_cid: usize,
    flags: usize,
    upstream_cid: usize,
) void {
    handleSetNetPolicyWith(
        NativeIpcOps,
        vc,
        context,
        g,
        target_cid,
        flags,
        upstream_cid,
    );
}

pub fn handleNetSend(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
    a1: usize,
    dest_cid: usize,
) void {
    handleNetSendWith(NativeIpcOps, vc, context, g, a0, a1, dest_cid);
}

test "sbi/ipc module declarations" {
    _ = child_mem;
    _ = @import("ipc/tests.zig");
    std.testing.refAllDecls(@This());
}
