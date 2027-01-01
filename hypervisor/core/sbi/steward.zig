// M-mode Autonomic Steward whisper IPC, recovery, and failover handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const passthrough = @import("../passthrough.zig");
const debug = @import("../debug.zig");
const scheduler = @import("../scheduler.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const interface = @import("interface").sbi;

const VCore = vcore.VirtualCore;
const Ctx = riscv.ThreadContext;
const Guest = guest.Guest;
const WHISPER_PREFIX = "whisper:v1:";

inline fn reply(vc: *VCore, ctx: *Ctx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

/// Parses `<sender_cid>` from a `whisper:v1:<type>:<sender_cid>:...` frame
/// using strict ASCII decimal digits to prevent `+`/`_` parser differentials.
pub fn parseWhisperSenderCid(msg: []const u8) ?usize {
    if (!std.mem.startsWith(u8, msg, WHISPER_PREFIX)) return null;
    const rest = msg[WHISPER_PREFIX.len..];
    const type_sep = std.mem.indexOfScalar(u8, rest, ':') orelse return null;
    if (type_sep == 0) return null;
    const after_type = rest[type_sep + 1 ..];
    const cid_end = std.mem.indexOfScalar(u8, after_type, ':') orelse
        after_type.len;
    const sender_str = after_type[0..cid_end];
    if (sender_str.len == 0) return null;
    var acc: usize = 0;
    for (sender_str) |ch| {
        if (ch < '0' or ch > '9') return null;
        const digit: usize = ch - '0';
        if (acc > (std.math.maxInt(usize) - digit) / 10) return null;
        acc = (acc << 3) + (acc << 1) + digit;
    }
    return acc;
}

pub fn handleWhisperSendWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    const g = Ops.getGuest(vc);
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.WHISPER_SEND, 0, a2)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (Ops.hasParent(g) and !Ops.isSteward(g)) {
        Ops.recordViolation(g, interface.DIOSIX.WHISPER_SEND, a2);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (a1 == 0 or a1 > guest.MAX_PACKET_LEN) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const msg_len = a1;
    if (a0 == 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }
    _ = std.math.add(usize, a0, msg_len) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const msg_buf = Ops.allocMsgBuf(g, msg_len) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };
    defer {
        Ops.zeroBytes(msg_buf);
        Ops.freeMsgBuf(g, msg_buf);
    }

    Ops.copyFromGuest(g, msg_buf, a0) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const claimed_cid = Ops.parseWhisperSenderCid(msg_buf) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const dest_cid = a2;
    if (dest_cid == guest.CID_PARENT) {
        const parent = Ops.acquireParent(g) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        defer Ops.releaseRef(parent);
        if (Ops.effectiveContainmentMode(parent) == .jail or
            claimed_cid != Ops.localCid(g))
        {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        Ops.deliverWhisper(parent, msg_buf);
        Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, msg_len);
    } else if (dest_cid >= guest.CID_FIRST_CHILD) {
        if (Ops.hasParent(g)) {
            Ops.recordViolation(g, interface.DIOSIX.WHISPER_SEND, dest_cid);
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        const child = Ops.acquireGuestByCid(g, dest_cid) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        defer Ops.releaseRef(child);
        if (!Ops.isDirectChild(g, child) or
            Ops.effectiveContainmentMode(child) == .jail or
            (!Ops.isSteward(child) and !Ops.isStandbyRoot(child)))
        {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (claimed_cid != guest.CID_PARENT and
            claimed_cid != guest.CID_SELF)
        {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        Ops.deliverWhisper(child, msg_buf);
        Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, msg_len);
    } else {
        Ops.recordViolation(g, interface.DIOSIX.WHISPER_SEND, dest_cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
}

pub fn handleWhisperRecvWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    a0: usize,
    a1: usize,
) void {
    const g = Ops.getGuest(vc);
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.WHISPER_RECV, 0, 0)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const max_len: usize = @min(a1, guest.MAX_PACKET_LEN);
    if (max_len > 0) {
        if (a0 == 0) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        }
        _ = std.math.add(usize, a0, max_len) catch {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
    }
    if (Ops.popWhisperToGuest(g, a0, max_len)) |copy_len| {
        Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, copy_len);
    } else |_| {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    }
}

pub fn handleResetStewardWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    a0: usize,
    a1: usize,
) void {
    const g = Ops.getGuest(vc);
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.RESET_STEWARD, 0, a0)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const target_cid = a0;
    const override_entry = a1;
    if ((override_entry & 1) != 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (Ops.isCharterSealed() and
        (!Ops.isSteward(g) or override_entry != 0))
    {
        Ops.recordViolation(g, interface.DIOSIX.RESET_STEWARD, target_cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const root_parent_opt: ?Ops.GuestPtr = if (!Ops.hasParent(g))
        (if (Ops.tryAcquireRef(g)) g else null)
    else if (Ops.isSteward(g))
        Ops.acquireParent(g)
    else
        null;
    const root_parent = root_parent_opt orelse {
        Ops.recordViolation(g, interface.DIOSIX.RESET_STEWARD, target_cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer Ops.releaseRef(root_parent);

    if (target_cid < guest.CID_FIRST_CHILD) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const target = Ops.acquireGuestByCid(root_parent, target_cid) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer Ops.releaseRef(target);

    if (!Ops.isDirectChild(root_parent, target) or !Ops.isSteward(target)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (target == g) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!Ops.checkAndConsumeQuorumOp(target_cid, .reset_steward)) {
        Ops.logDeniedReset(target_cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    Ops.clearStewardVote(target_cid);
    Ops.resetSteward(target, override_entry) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };
    Ops.requeueStewardVcore(target);
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, Ops.loadStewardResetCount(target));
}

pub fn handleRequestRootFailoverWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    a0: usize,
) void {
    const g = Ops.getGuest(vc);
    if (!Ops.enforceDiosixCall(
        g,
        interface.DIOSIX.REQUEST_ROOT_FAILOVER,
        0,
        a0,
    )) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const requested_standby_cid = a0;
    if (Ops.isCharterSealed() and !Ops.isSteward(g)) {
        Ops.recordViolation(
            g,
            interface.DIOSIX.REQUEST_ROOT_FAILOVER,
            requested_standby_cid,
        );
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const root_vm_opt: ?Ops.GuestPtr = if (Ops.isActiveRoot(g))
        (if (Ops.tryAcquireRef(g)) g else null)
    else if (Ops.isSteward(g))
        Ops.acquireParent(g)
    else
        null;
    const old_root = root_vm_opt orelse {
        Ops.recordViolation(
            g,
            interface.DIOSIX.REQUEST_ROOT_FAILOVER,
            requested_standby_cid,
        );
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer Ops.releaseRef(old_root);
    if (!Ops.isActiveRoot(old_root)) {
        Ops.recordViolation(
            g,
            interface.DIOSIX.REQUEST_ROOT_FAILOVER,
            requested_standby_cid,
        );
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (requested_standby_cid == guest.CID_SELF) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }

    const standby = blk: {
        if (requested_standby_cid >= guest.CID_FIRST_CHILD) {
            break :blk Ops.acquireGuestByCid(
                old_root,
                requested_standby_cid,
            ) orelse {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
                return;
            };
        }
        break :blk Ops.acquireStandbyRoot(old_root) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        };
    };
    defer Ops.releaseRef(standby);

    const expected_aux: u16 = if (requested_standby_cid >=
        guest.CID_FIRST_CHILD)
        std.math.cast(u16, requested_standby_cid) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        }
    else
        0;

    if (!Ops.isStandbyRoot(standby) or
        !Ops.isGuestValid(standby) or
        !Ops.isDirectChild(old_root, standby) or
        Ops.loadGuestOwnMode(standby) == .jail)
    {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (!Ops.checkAndConsumeQuorumOpAux(
        guest.CID_SELF,
        .root_failover,
        expected_aux,
    )) {
        Ops.logDeniedFailover();
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    Ops.promoteStandbyRoot(old_root, standby) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const new_epoch = Ops.incrementFailoverEpoch();
    Ops.releasePassthrough(old_root);
    const self_terminated = g == old_root;
    Ops.terminateOldRoot(old_root);
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, new_epoch);
    Ops.finalizeOldRoot(old_root, self_terminated);
}

const NativeStewardOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *Ctx;
    pub const GuestPtr = *Guest;
    const G = GuestPtr;

    pub const reply = @import("steward.zig").reply;
    pub const enforceDiosixCall = guest.containment_mod.enforceDiosixCall;
    pub const effectiveContainmentMode =
        guest.containment_mod.effectiveContainmentMode;
    pub const loadGuestOwnMode = guest.containment_mod.loadGuestOwnMode;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const isCharterSealed = charter.isCharterSealed;
    pub const parseWhisperSenderCid =
        @import("steward.zig").parseWhisperSenderCid;
    pub const checkAndConsumeQuorumOp = charter.checkAndConsumeQuorumOp;
    pub const checkAndConsumeQuorumOpAux = charter.checkAndConsumeQuorumOpAux;
    pub const clearStewardVote = charter.clearStewardVote;
    pub const incrementFailoverEpoch = charter.incrementFailoverEpoch;
    pub const releasePassthrough = passthrough.releaseAllForGuest;

    pub fn getGuest(vc: VCorePtr) G {
        return vc.getGuest();
    }
    pub fn hasParent(g: G) bool {
        return g.hasParent();
    }
    pub fn isSteward(g: G) bool {
        return g.loadSteward();
    }
    pub fn isStandbyRoot(g: G) bool {
        return g.loadStandbyRoot();
    }
    pub fn isActiveRoot(g: G) bool {
        return g.isActiveRoot();
    }
    pub fn isGuestValid(g: G) bool {
        return g.loadState() == .valid;
    }
    pub fn localCid(g: G) usize {
        return g.local_cid;
    }
    pub fn isDirectChild(parent: G, child: G) bool {
        return child.loadParent() == parent;
    }
    pub fn tryAcquireRef(g: G) bool {
        return g.tryAcquireRef();
    }
    pub fn acquireParent(g: G) ?G {
        return g.acquireParent();
    }
    pub fn acquireGuestByCid(g: G, cid: usize) ?G {
        return g.acquireGuestByCid(cid);
    }
    pub fn acquireStandbyRoot(g: G) ?G {
        return g.acquireStandbyRoot();
    }
    pub fn releaseRef(g: G) void {
        g.releaseRef();
    }
    pub fn allocMsgBuf(g: G, len: usize) anyerror![]u8 {
        return g.allocator.alloc(u8, len);
    }
    pub fn freeMsgBuf(g: G, buf: []u8) void {
        g.allocator.free(buf);
    }
    pub fn zeroBytes(buf: []u8) void {
        std.crypto.secureZero(u8, buf);
    }
    pub fn copyFromGuest(g: G, dst: []u8, gpa: usize) anyerror!void {
        return g.space.copyFromGuest(dst, gpa);
    }
    pub fn deliverWhisper(target: G, msg: []const u8) void {
        sbi_core.deliverToQueue(target, &target.whisper_rx, msg);
    }
    pub fn popWhisperToGuest(g: G, gpa: usize, max_len: usize) anyerror!usize {
        return g.whisper_rx.popToGuest(&g.space, gpa, max_len);
    }
    pub fn logDeniedReset(target_cid: usize) void {
        debug.printf("SBI: RESET_STEWARD CID {} denied\n", .{target_cid});
    }
    pub fn logDeniedFailover() void {
        debug.printf("SBI: REQUEST_ROOT_FAILOVER denied\n", .{});
    }
    pub fn resetSteward(target: G, entry: usize) anyerror!void {
        return target.resetSteward(entry);
    }
    pub fn requeueStewardVcore(target: G) void {
        const vs = target.vcores_lock.lock();
        defer target.vcores_lock.unlock(vs);
        if (target.vcores.start) |vc_node| {
            if (target.loadState() == .valid) {
                scheduler.queue(vc_node.contents);
                sbi_core.broadcastPhysicalIPI();
            }
        }
    }
    pub fn loadStewardResetCount(target: G) usize {
        return @atomicLoad(usize, &target.steward_reset_count, .acquire);
    }
    pub fn promoteStandbyRoot(old_root: G, standby: G) anyerror!void {
        return Guest.promoteStandbyRoot(old_root, standby);
    }
    pub fn terminateOldRoot(old_root: G) void {
        old_root.terminateWithCode(1);
    }
    pub fn finalizeOldRoot(old_root: G, self_terminated: bool) void {
        if (!builtin.is_test and !self_terminated) old_root.deinit();
        if (self_terminated and !builtin.is_test) scheduler.schedule();
    }
};

pub fn handleWhisperSend(
    vc: *VCore,
    ctx: *Ctx,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    handleWhisperSendWith(NativeStewardOps, vc, ctx, a0, a1, a2);
}

pub fn handleWhisperRecv(vc: *VCore, ctx: *Ctx, a0: usize, a1: usize) void {
    handleWhisperRecvWith(NativeStewardOps, vc, ctx, a0, a1);
}

pub fn handleResetSteward(vc: *VCore, ctx: *Ctx, a0: usize, a1: usize) void {
    handleResetStewardWith(NativeStewardOps, vc, ctx, a0, a1);
}

pub fn handleRequestRootFailover(vc: *VCore, ctx: *Ctx, a0: usize) void {
    handleRequestRootFailoverWith(NativeStewardOps, vc, ctx, a0);
}

test "sbi/steward tests" {
    _ = @import("steward/tests.zig");
    std.testing.refAllDecls(@This());
}
