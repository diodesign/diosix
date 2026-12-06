// Diosix SBI inter-guest memory mapping, manifest, and network handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const child_mem = @import("ipc/child_mem.zig");
const interface = @import("interface").sbi;

pub const overlapsOwnRam = child_mem.overlapsOwnRam;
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

pub fn isChildConfidentialLocked(child: *const guest.Guest) bool {
    const sealed = charter.isCharterSealed();
    return ((child.is_steward or child.is_standby_root) and sealed) or
        (child.is_confidential and child.hasAnyVcoreStarted());
}

pub fn handleGetManifest(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
) void {
    var margs = g.space.readGuestStruct(interface.ManifestArgs, a0) catch {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    const cid = std.math.cast(usize, margs.target_cid) orelse {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const target = g.acquireGuestByCid(cid) orelse {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    defer target.releaseRef();

    if (target != g and
        (target.loadParent() != g or isChildConfidentialLocked(target)))
    {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.GET_MANIFEST,
            cid,
        );
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
    const max_len: usize = @intCast(margs.max_len);
    const data_ptr: usize = @intCast(margs.data_ptr);
    const actual_len = target.getManifestLength();
    const alloc_len: usize = @min(max_len, actual_len);
    if (max_len > 0 and data_ptr != 0) {
        _ = std.math.add(usize, data_ptr, max_len) catch {
            return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        };
    }
    if (alloc_len > 0 and data_ptr != 0) {
        const kbuf = target.allocator.alloc(u8, alloc_len) catch {
            return reply(vc, context, sbi_core.SBI_ERR_FAILED, 0);
        };
        defer target.allocator.free(kbuf);

        var copy_len: usize = 0;
        if (target.readManifest(kbuf)) |read_len| {
            copy_len = @min(alloc_len, read_len);
            g.space.copyToGuest(data_ptr, kbuf[0..copy_len]) catch {
                return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            };
            margs.actual_len = read_len;
        } else {
            margs.actual_len = 0;
        }
        g.space.writeGuestStruct(interface.ManifestArgs, a0, margs) catch {
            return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        };
        reply(vc, context, sbi_core.SBI_SUCCESS, copy_len);
    } else {
        margs.actual_len = actual_len;
        g.space.writeGuestStruct(interface.ManifestArgs, a0, margs) catch {
            return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        };
        reply(vc, context, sbi_core.SBI_SUCCESS, 0);
    }
}

pub fn handleSetManifest(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
) void {
    const margs = g.space.readGuestStruct(interface.ManifestArgs, a0) catch {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    const cid = std.math.cast(usize, margs.target_cid) orelse {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const target = g.acquireGuestByCid(cid) orelse {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    defer target.releaseRef();

    const can_set = if (target == g)
        (g.loadTrusted() or !g.hasParent())
    else
        (target.loadParent() == g and !isChildConfidentialLocked(target));
    if (!can_set) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SET_MANIFEST,
            cid,
        );
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
    const max_len: usize = @intCast(margs.max_len);
    const data_ptr: usize = @intCast(margs.data_ptr);
    if (max_len == 0 or max_len > sbi_core.MAX_MANIFEST_SIZE_BYTES) {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    _ = std.math.add(usize, data_ptr, max_len) catch {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    const buf = target.allocator.alloc(u8, max_len) catch {
        return reply(vc, context, sbi_core.SBI_ERR_FAILED, 0);
    };
    defer target.allocator.free(buf);

    g.space.copyFromGuest(buf, data_ptr) catch {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    target.setManifest(buf) catch {
        return reply(vc, context, sbi_core.SBI_ERR_FAILED, 0);
    };
    reply(vc, context, sbi_core.SBI_SUCCESS, 0);
}

pub fn handleSetNetPolicy(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    target_cid: usize,
    flags: usize,
    upstream_cid: usize,
) void {
    if (target_cid < guest.CID_FIRST_CHILD) {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    const child = g.acquireGuestByCid(target_cid) orelse {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    defer child.releaseRef();

    if (child.loadParent() != g or isChildConfidentialLocked(child)) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SET_NET_POLICY,
            target_cid,
        );
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
    const norm_upstream: usize = if (upstream_cid == guest.CID_SELF)
        0
    else
        upstream_cid;
    if (norm_upstream != 0) {
        if (norm_upstream == target_cid) {
            return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        }
        const up = g.acquireGuestByCid(norm_upstream) orelse {
            return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        };
        up.releaseRef();
    }
    child.setNetIsolated((flags & interface.NetPolicyFlags.ISOLATED) != 0);
    child.setNetUpstreamCid(norm_upstream);
    reply(vc, context, sbi_core.SBI_SUCCESS, 0);
}

pub fn handleNetSend(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
    a1: usize,
    dest_cid: usize,
) void {
    if (g.isNetIsolated()) {
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
    const min_eth = guest.manifest_mod.net_mod.ETH_HEADER_LEN;
    if (a1 < min_eth or a1 > guest.MAX_PACKET_LEN) {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    _ = std.math.add(usize, a0, a1) catch {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    var pkt_storage: [guest.MAX_PACKET_LEN]u8 = undefined;
    const pkt_buf = pkt_storage[0..a1];

    g.space.copyFromGuest(pkt_buf, a0) catch {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    if (!guest.manifest_mod.routeEthernetFrame(g, pkt_buf, dest_cid)) {
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
    reply(vc, context, sbi_core.SBI_SUCCESS, 0);
}

test "SBI IPC manifest and network handlers" {
    _ = child_mem;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;
    const arch = @import("interface").riscv;
    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const g = try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer g.deinit();
    const page = try physmem.allocPage();
    try g.space.map(
        0x80000000,
        page,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(page);

    var vc = vcore.VirtualCore.init(0, g, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    const payload = "manifest-test";
    try g.space.copyToGuest(0x80000200, payload);
    const set_args = interface.ManifestArgs{
        .target_cid = guest.CID_SELF,
        .data_ptr = 0x80000200,
        .max_len = payload.len,
        .actual_len = 0,
    };
    try g.space.writeGuestStruct(interface.ManifestArgs, 0x80000000, set_args);
    handleSetManifest(&vc, &ctx, g, 0x80000000);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);

    const get_args = interface.ManifestArgs{
        .target_cid = guest.CID_SELF,
        .data_ptr = 0x80000400,
        .max_len = 4096,
        .actual_len = 0,
    };
    try g.space.writeGuestStruct(interface.ManifestArgs, 0x80000000, get_args);
    handleGetManifest(&vc, &ctx, g, 0x80000000);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(payload.len, ctx[@backingInt(arch.Register.a1)]);

    const c_router = try g.createChild(false, .riscv64, 1);
    defer c_router.deinit();
    const c_app = try g.createChild(false, .riscv64, 1);
    defer c_app.deinit();
    const c_peer = try g.createChild(false, .riscv64, 1);
    defer c_peer.deinit();
    const p_app = try physmem.allocPage();
    try c_app.space.map(
        0x80000000,
        p_app,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(p_app);
    var eth_pkt: [34]u8 = @splat(0);
    eth_pkt[12] = 0x08;
    eth_pkt[13] = 0x00;
    eth_pkt[14] = 0x45;
    try c_app.space.copyToGuest(0x80000000, &eth_pkt);
    var vc_app = vcore.VirtualCore.init(0, c_app, 0x80000000, 0, .normal);

    // Runt Ethernet frames shorter than 14 bytes are rejected before routing.
    const inv_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);
    handleNetSend(&vc_app, &ctx, c_app, 0x80000000, 13, c_router.local_cid);
    try testing.expectEqual(inv_param, ctx[@backingInt(arch.Register.a0)]);

    // Direct sibling-to-sibling frame injection is denied by default.
    handleNetSend(&vc_app, &ctx, c_app, 0x80000000, 34, c_peer.local_cid);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    try testing.expectEqual(denied, ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(@as(usize, 0), c_peer.net_rx.getCount());

    // Designate c_router as upstream gateway for c_app; traffic to c_router
    // is permitted while traffic to unrelated c_peer remains denied.
    handleSetNetPolicy(&vc, &ctx, g, c_app.local_cid, 0, c_router.local_cid);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    handleNetSend(&vc_app, &ctx, c_app, 0x80000000, 34, guest.CID_SELF);
    try testing.expectEqual(denied, ctx[@backingInt(arch.Register.a0)]);
    handleNetSend(&vc_app, &ctx, c_app, 0x80000000, 34, c_router.local_cid);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(@as(usize, 1), c_router.net_rx.getCount());

    // Isolate c_app completely; all outbound frames are denied.
    const iso_flag = interface.NetPolicyFlags.ISOLATED;
    handleSetNetPolicy(&vc, &ctx, g, c_app.local_cid, iso_flag, 0);
    handleNetSend(&vc_app, &ctx, c_app, 0x80000000, 34, guest.CID_SELF);
    try testing.expectEqual(denied, ctx[@backingInt(arch.Register.a0)]);

    // Pre-boot confidential child allows initial load under sealed Charter,
    // then locks permanently once a vCPU start point is recorded.
    const c_conf = try g.createChild(false, .riscv64, 1);
    defer c_conf.deinit();
    c_conf.is_confidential = true;
    try testing.expect(!isChildConfidentialLocked(c_conf));
    c_conf.resetForRun(0x80200000, 0x80100000);
    try testing.expect(isChildConfidentialLocked(c_conf));
}
