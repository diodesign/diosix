// Typed, Non-Shell Child VM Control RPC over M-Mode VirtIO-vsock (AF_VSOCK).
//
// Replaces inner-VM SSH (`ssh_child`, `dsx ssh <child>`, and route-sync SSH)
// with an explicit enum-dispatched control protocol authenticated by M-mode
// `routeVsockPacket` (`src_cid = 0` for direct parent). Arbitrary shell
// command strings and `argv` fields are unconditionally rejected.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const registry = @import("../registry.zig");
const sysconfig = @import("../sysconfig.zig");
const sysconfig_parser = @import("../sysconfig/parser.zig");
pub const server = @import("vsock_ctrl/server.zig");

pub const AF_VSOCK: u16 = 40;
pub const VMADDR_CID_ANY: u32 = 0xffff_ffff;
pub const MAX_CTRL_FRAME_BYTES: usize = 4096;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const handleCtrlConnection = server.handleCtrlConnection;
pub const runCtrlServer = server.runCtrlServer;

pub const SockaddrVm = extern struct {
    family: u16 = AF_VSOCK,
    reserved1: u16 = 0,
    port: u32 = 0,
    cid: u32 = 0,
    flags: u8 = 0,
    zero: [3]u8 = @splat(0),
};

comptime {
    std.debug.assert(@sizeOf(SockaddrVm) == 16);
}

pub const CtrlOp = enum {
    health,
    status,
    kv_start,
    kv_stop,
    reload_unit,
    route_sync,
};

pub const CtrlRequest = struct {
    op: []const u8,
    unit: []const u8 = "",
    subnet_prefix: []const u8 = "",
    prev_upstream_cid: u32 = 0,
    upstream_cid: u32 = 0,
};

pub const ValidatedCtrlReq = struct {
    op: CtrlOp,
    unit: []const u8 = "",
    subnet_prefix: []const u8 = "",
    prev_upstream_cid: u32 = 0,
    upstream_cid: u32 = 0,
};

pub fn parseAndValidateCtrlRequest(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
) !struct { parsed: std.json.Parsed(CtrlRequest), req: ValidatedCtrlReq } {
    const trimmed = common.trimWhitespace(raw_json);
    if (trimmed.len == 0 or trimmed.len > MAX_CTRL_FRAME_BYTES) {
        return error.InvalidCtrlFrame;
    }
    for (trimmed) |c| {
        if (c < 0x20 or c == 0x7f) return error.InvalidCtrlFrame;
    }
    // `ignore_unknown_fields = false` strictly rejects `cmd`, `argv`, etc.
    const parsed = std.json.parseFromSlice(
        CtrlRequest,
        allocator,
        trimmed,
        .{ .ignore_unknown_fields = false, .allocate = .alloc_always },
    ) catch return error.InvalidCtrlSchema;
    errdefer parsed.deinit();

    const r = parsed.value;
    const op = std.meta.stringToEnum(CtrlOp, r.op) orelse
        return error.UnknownCtrlOp;
    switch (op) {
        .health, .status, .kv_start, .kv_stop => {
            if (r.unit.len > 0 or r.subnet_prefix.len > 0) {
                return error.UnexpectedCtrlField;
            }
        },
        .reload_unit => {
            if (!common.isValidVmIdentifier(r.unit)) {
                return error.InvalidUnitName;
            }
            if (r.subnet_prefix.len > 0) return error.UnexpectedCtrlField;
        },
        .route_sync => {
            if (!sysconfig_parser.isValidSubnetPrefix(r.subnet_prefix)) {
                return error.InvalidSubnetPrefix;
            }
            if (r.upstream_cid > 65535 or r.prev_upstream_cid > 65535) {
                return error.InvalidUpstreamCid;
            }
            if (r.unit.len > 0) return error.UnexpectedCtrlField;
        },
    }
    return .{
        .parsed = parsed,
        .req = .{
            .op = op,
            .unit = r.unit,
            .subnet_prefix = r.subnet_prefix,
            .prev_upstream_cid = r.prev_upstream_cid,
            .upstream_cid = r.upstream_cid,
        },
    };
}

/// Checks guest registry and M-mode containment before permitting parent-to-
/// child control RPCs. Fails closed on missing/corrupt registry or ioctl error.
pub fn resolvePermittedChildCid(
    client: *api.DiosixClient,
    target: []const u8,
) !usize {
    const reg = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return error.RegistryUnavailable;
    defer common.unmapBinaryFile(reg);
    const cid = resolvePermittedCidInRegistry(reg, target) orelse
        return error.ChildControlDenied;
    if (client.dev_fd != null) {
        const cinfo = client.queryContainment(cid) catch
            return error.ContainmentCheckFailed;
        if (cinfo.effectiveMode() == .jail) return error.ChildJailed;
    }
    return cid;
}

pub fn resolvePermittedCidInRegistry(
    reg_text: []const u8,
    target: []const u8,
) ?usize {
    const req_cid = common.parseCid(target) catch 0;
    var iter = registry.GuestRegistryIter.init(reg_text);
    while (iter.next()) |e| {
        if (!common.matchTarget(target, req_cid, e.cid, e.name)) continue;
        if (e.cid < common.CID_FIRST_CHILD) return null;
        if (std.mem.eql(u8, e.status, "stopped")) return null;
        if (e.confidential or e.steward or e.standby_root or
            std.mem.eql(u8, e.trust, "trusted")) return null;
        if (std.mem.eql(u8, e.net_mode, "none")) return null;
        return e.cid;
    }
    return null;
}

pub fn formatCtrlRequestJsonAlloc(
    allocator: std.mem.Allocator,
    req: ValidatedCtrlReq,
) ![]u8 {
    return switch (req.op) {
        .health, .status, .kv_start, .kv_stop => allocator.print(
            "{{\"op\":\"{s}\"}}\n",
            .{@tagName(req.op)},
        ),
        .reload_unit => allocator.print(
            "{{\"op\":\"reload_unit\",\"unit\":\"{s}\"}}\n",
            .{req.unit},
        ),
        .route_sync => allocator.print(
            "{{\"op\":\"route_sync\",\"subnet_prefix\":\"{s}\"," ++
                "\"prev_upstream_cid\":{d},\"upstream_cid\":{d}}}\n",
            .{ req.subnet_prefix, req.prev_upstream_cid, req.upstream_cid },
        ),
    };
}

pub fn readLineBoundedAlloc(
    allocator: std.mem.Allocator,
    fd: i32,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [512]u8 = undefined;
    while (out.items.len < MAX_CTRL_FRAME_BYTES) {
        const rc: isize = @bitCast(
            linux.recvfrom(fd, &buf, buf.len, 0, null, null),
        );
        if (rc == E_INTR) continue;
        if (rc < 0) return error.ReadFailed;
        if (rc == 0) break;
        const n: usize = @intCast(rc);
        if (out.items.len + n > MAX_CTRL_FRAME_BYTES) {
            return error.FrameTooLarge;
        }
        try out.appendSlice(allocator, buf[0..n]);
        if (std.mem.indexOfScalar(u8, out.items, '\n') != null) break;
    }
    return out.toOwnedSlice(allocator);
}

pub fn sendChildCtrlRpcToCid(
    allocator: std.mem.Allocator,
    cid: usize,
    req: ValidatedCtrlReq,
) ![]u8 {
    if (cid < common.CID_FIRST_CHILD or cid > std.math.maxInt(u32)) {
        return error.InvalidChildCid;
    }
    const payload = try formatCtrlRequestJsonAlloc(allocator, req);
    defer allocator.free(payload);

    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(AF_VSOCK, stype, 0));
    if (fd_s < 0) return error.VsockUnavailable;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 5);

    var addr = SockaddrVm{
        .port = sysconfig.VSOCK_CTRL_PORT,
        .cid = @intCast(cid),
    };
    const rc: isize = @bitCast(
        linux.connect(fd, @ptrCast(&addr), @sizeOf(SockaddrVm)),
    );
    if (rc < 0) return error.VsockConnectFailed;
    try net_http.writeAllFd(fd, payload);
    return readLineBoundedAlloc(allocator, fd);
}

pub fn sendRouteSyncRpc(
    allocator: std.mem.Allocator,
    cid: usize,
    prefix: []const u8,
    prev_upstream_cid: usize,
    upstream_cid: usize,
) bool {
    if (@import("builtin").is_test) return false;
    if (!sysconfig_parser.isValidSubnetPrefix(prefix)) return false;
    if (prev_upstream_cid > 65535 or upstream_cid > 65535) return false;
    const resp = sendChildCtrlRpcToCid(allocator, cid, .{
        .op = .route_sync,
        .subnet_prefix = prefix,
        .prev_upstream_cid = @intCast(prev_upstream_cid),
        .upstream_cid = @intCast(upstream_cid),
    }) catch return false;
    defer allocator.free(resp);
    return std.mem.indexOf(u8, resp, "\"ok\":true") != null;
}

pub fn cmdCtrl(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    if (args.len == 0) {
        common.printStr(
            "Usage: dsx ctrl serve [--daemon]\n" ++
                "       dsx ctrl <vm|cid> <health|status|kv_start|kv_stop|" ++
                "reload_unit <unit>>\n",
        );
        return;
    }
    const first = std.mem.span(args[0]);
    if (std.mem.eql(u8, first, "serve")) {
        const daemon = args.len >= 2 and
            (std.mem.eql(u8, std.mem.span(args[1]), "--daemon") or
                std.mem.eql(u8, std.mem.span(args[1]), "-d"));
        runCtrlServer(daemon) catch |e| {
            common.printApiError("Start vsock control server", e);
            common.failExit();
        };
        return;
    }
    if (args.len < 2) {
        common.printStr("Error: Missing control op.\n");
        common.failExit();
        return;
    }
    const allocator = std.heap.page_allocator;
    const op_s = std.mem.span(args[1]);
    const op = std.meta.stringToEnum(CtrlOp, op_s) orelse {
        common.printFmt("Error: Unknown control op '{s}'.\n", .{op_s});
        common.failExit();
        return;
    };
    if (op == .route_sync) {
        common.printStr("Error: route_sync is managed via 'dsx net'.\n");
        common.failExit();
        return;
    }
    var req = ValidatedCtrlReq{ .op = op };
    if (op == .reload_unit) {
        if (args.len < 3) {
            common.printStr("Error: reload_unit requires <unit>.\n");
            common.failExit();
            return;
        }
        const unit = std.mem.span(args[2]);
        if (!common.isValidVmIdentifier(unit)) {
            common.printStr("Error: Invalid unit name.\n");
            common.failExit();
            return;
        }
        req.unit = unit;
    }
    const cid = resolvePermittedChildCid(client, first) catch |e| {
        common.printApiError("Resolve child control target", e);
        common.failExit();
        return;
    };
    const resp = sendChildCtrlRpcToCid(allocator, cid, req) catch |e| {
        common.printApiError("Send vsock control RPC", e);
        common.failExit();
        return;
    };
    defer allocator.free(resp);
    common.printStr(resp);
}

test "agent/vsock_ctrl: rejects cmd/argv, invalid ops, and protected targets" {
    _ = server;
    std.testing.refAllDecls(@This());
    const t = std.testing;

    const ok_h = try parseAndValidateCtrlRequest(
        t.allocator,
        "{\"op\":\"health\"}",
    );
    defer ok_h.parsed.deinit();
    try t.expectEqual(CtrlOp.health, ok_h.req.op);

    try t.expectError(
        error.InvalidCtrlSchema,
        parseAndValidateCtrlRequest(
            t.allocator,
            "{\"op\":\"health\",\"cmd\":\"id\"}",
        ),
    );
    try t.expectError(
        error.InvalidCtrlSchema,
        parseAndValidateCtrlRequest(
            t.allocator,
            "{\"op\":\"health\",\"argv\":[\"/bin/sh\",\"-c\",\"id\"]}",
        ),
    );
    try t.expectError(
        error.UnknownCtrlOp,
        parseAndValidateCtrlRequest(t.allocator, "{\"op\":\"exec\"}"),
    );
    try t.expectError(
        error.InvalidSubnetPrefix,
        parseAndValidateCtrlRequest(
            t.allocator,
            "{\"op\":\"route_sync\",\"subnet_prefix\":\"10.0.3.';id;'\"}",
        ),
    );
    try t.expectError(
        error.InvalidUnitName,
        parseAndValidateCtrlRequest(
            t.allocator,
            "{\"op\":\"reload_unit\",\"unit\":\"../etc/shadow\"}",
        ),
    );

    const reg =
        \\[[guest]]
        \\cid = 2
        \\name = "kv-1"
        \\status = "running"
        \\net_mode = "local"
        \\[[guest]]
        \\cid = 3
        \\name = "vault"
        \\status = "running"
        \\confidential = true
        \\[[guest]]
        \\cid = 4
        \\name = "airgap"
        \\status = "running"
        \\net_mode = "none"
    ;
    try t.expectEqual(
        @as(?usize, 2),
        resolvePermittedCidInRegistry(reg, "kv-1"),
    );
    try t.expectEqual(
        @as(?usize, null),
        resolvePermittedCidInRegistry(reg, "vault"),
    );
    try t.expectEqual(
        @as(?usize, null),
        resolvePermittedCidInRegistry(reg, "airgap"),
    );
}
