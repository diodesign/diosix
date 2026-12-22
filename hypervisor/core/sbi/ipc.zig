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

pub fn isChildConfidentialLocked(child: *const guest.Guest) bool {
    const sealed = charter.isCharterSealed();
    return ((child.loadSteward() or child.loadStandbyRoot()) and sealed) or
        (child.loadConfidential() and child.hasAnyVcoreStarted());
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
    if (max_len > 0 and data_ptr != 0) {
        _ = std.math.add(usize, data_ptr, max_len) catch {
            return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        };
    }
    const res = target.copyManifestToGuest(
        &g.space,
        data_ptr,
        max_len,
    ) catch {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    margs.actual_len = res.actual_len;
    g.space.writeGuestStruct(interface.ManifestArgs, a0, margs) catch {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    reply(vc, context, sbi_core.SBI_SUCCESS, res.copied_len);
}

pub fn handleSetManifest(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
) void {
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SET_MANIFEST,
            0,
        );
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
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
    // DSX-072: Only parent-authored child manifests (target != g) may sync
    // net_is_router/IP policy; blocks trusted-child CID_SELF router promotion.
    target.setManifestFromGuest(
        &g.space,
        data_ptr,
        max_len,
        target != g,
    ) catch |err| {
        const code = switch (err) {
            error.ManifestTooLarge => sbi_core.SBI_ERR_INVALID_PARAM,
            error.OutOfMemory => sbi_core.SBI_ERR_FAILED,
            else => sbi_core.SBI_ERR_INVALID_ADDRESS,
        };
        return reply(vc, context, code, 0);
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
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SET_NET_POLICY,
            target_cid,
        );
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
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
    if (g.isNetIsolated() or
        guest.containment_mod.effectiveContainmentMode(g) == .jail)
    {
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
    c_app.setNetAssignedIpv4((10 << 24) | (0 << 16) | (3 << 8) | 3);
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
    eth_pkt[17] = 20;
    @memcpy(eth_pkt[26..30], &[_]u8{ 10, 0, 3, 3 });
    @memcpy(eth_pkt[30..34], &[_]u8{ 140, 82, 113, 4 });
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

test "DSX-001 & DSX-113: pre-boot MAP_CHILD_MEM revocation and rollback" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const arch = @import("interface").riscv;
    const scheduler = @import("../scheduler.zig");
    scheduler.init();
    scheduler.initCpu();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();

    var phys_test = try physmem.initForTest(alloc, 256);
    defer phys_test.deinit();

    const root = try guest.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    root.quotas.max_ram_pages = 128;
    const root_pg = try physmem.allocPage();
    try root.space.map(
        0x8000_0000,
        root_pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(root_pg);
    var rvc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0i = @backingInt(arch.Register.a0);

    // 1. DSX-001 Confidential child: MAP_CHILD_MEM then START without UNMAP.
    const conf = try root.createChild(false, .riscv64, 1);
    defer conf.deinit();
    conf.is_confidential = true;
    conf.space.setRangeSize(16 * physmem.PageSize);
    conf.quotas.max_ram_pages = 16;

    const map_gpa = sbi_core.DIOSIX_CHILD_MEM_BASE;
    const margs = interface.MapChildMemArgs{
        .child_id = conf.local_cid,
        .child_gpa = conf.space.base_gpa,
        .parent_gpa = map_gpa,
        .size = physmem.PageSize,
        .flags = 0,
    };
    try root.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        margs,
    );
    handleMapChildMem(&rvc, &ctx, root, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), ctx[a0i]);
    _ = try root.space.translateGPAWritable(map_gpa);

    // START without calling UNMAP_CHILD_MEM must synchronously unmap aperture.
    const sargs = interface.StartArgs{
        .child_id = conf.local_cid,
        .entry_point = conf.space.base_gpa,
        .dtb_ptr = 0,
    };
    try root.space.writeGuestStruct(interface.StartArgs, 0x8000_0100, sargs);
    @import("diosix/lifecycle.zig").handleStart(&rvc, &ctx, root, 0x8000_0100);
    try testing.expectEqual(@as(usize, 0), ctx[a0i]);
    try testing.expectError(
        error.TranslationFailed,
        root.space.translateGPA(map_gpa),
    );

    // 2. DSX-001 Steward child across SEAL_CHARTER without UNMAP_CHILD_MEM.
    const stw = try root.createChild(false, .riscv64, 1);
    defer stw.deinit();
    stw.is_steward = true;
    stw.space.setRangeSize(16 * physmem.PageSize);
    stw.quotas.max_ram_pages = 16;

    const smargs = interface.MapChildMemArgs{
        .child_id = stw.local_cid,
        .child_gpa = stw.space.base_gpa,
        .parent_gpa = map_gpa,
        .size = physmem.PageSize,
        .flags = 0,
    };
    try root.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        smargs,
    );
    handleMapChildMem(&rvc, &ctx, root, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), ctx[a0i]);
    _ = try root.space.translateGPAWritable(map_gpa);

    var cargs = interface.CharterArgs{
        .quorum_required = 1,
        .quorum_total = 1,
        .standby_replicas = 0,
    };
    @memset(&cargs.charter_hash, 0x5c);
    try root.space.writeGuestStruct(interface.CharterArgs, 0x8000_0200, cargs);
    charter.handleSealCharter(&rvc, &ctx, 0x8000_0200, 1);
    try testing.expectEqual(@as(usize, 0), ctx[a0i]);
    try testing.expectError(
        error.TranslationFailed,
        root.space.translateGPA(map_gpa),
    );

    // 3. DSX-113: mapBatch4kSlice collision on current iteration `done` must
    // roll back child's allocated page and quota without leaking or clobbering
    // the pre-existing parent mapping.
    const c_roll = try root.createChild(false, .riscv64, 1);
    defer c_roll.deinit();
    c_roll.space.setRangeSize(16 * physmem.PageSize);
    c_roll.quotas.max_ram_pages = 16;
    const conflict_gpa = map_gpa + physmem.PageSize;
    const pre_pg = try physmem.allocPage();
    try root.space.map(
        conflict_gpa,
        pre_pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(pre_pg);
    const used_before = c_roll.quotas.used_ram_pages;
    const col_args = interface.MapChildMemArgs{
        .child_id = c_roll.local_cid,
        .child_gpa = c_roll.space.base_gpa,
        .parent_gpa = map_gpa,
        .size = 2 * physmem.PageSize,
        .flags = 0,
    };
    try root.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        col_args,
    );
    handleMapChildMem(&rvc, &ctx, root, 0x8000_0000);
    const failed: usize = @bitCast(sbi_core.SBI_ERR_FAILED);
    try testing.expectEqual(failed, ctx[a0i]);
    try testing.expectEqual(used_before, c_roll.quotas.used_ram_pages);
    try testing.expectEqual(pre_pg, try root.space.translateGPA(conflict_gpa));
    root.space.unmap(conflict_gpa, physmem.PageSize);
}
