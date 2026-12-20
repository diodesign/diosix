// Inner-VM Typed VirtIO-vsock Control Server & Zero-Shell Handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const charter = @import("../../charter.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const kv_service = @import("../kv_service.zig");
const net_http = @import("../../net/http.zig");
const skills_loader = @import("../skills/loader.zig");
const sysconfig = @import("../../sysconfig.zig");
const ctrl = @import("../vsock_ctrl.zig");

const LISTEN_BACKLOG: u32 = 16;

fn applyChildRouteSync(
    allocator: std.mem.Allocator,
    prefix: []const u8,
    prev_up: u32,
    up: u32,
) bool {
    const ip_bin = sysconfig.resolveFirstBin(&.{
        sysconfig.IP_LOCAL_BIN,
        sysconfig.IP_BIN,
        sysconfig.IP_FALLBACK_BIN,
    });
    const dev: [:0]const u8 = "eth0";
    if (prev_up >= common.CID_FIRST_CHILD and prev_up != up) {
        const prev_z = allocator.printSentinel(
            "{s}{d}",
            .{ prefix, prev_up },
            0,
        ) catch return false;
        defer allocator.free(prev_z);
        const del_prev = [_:null]?[*:0]const u8{
            ip_bin.ptr, "route", "del", prev_z.ptr, "dev", dev.ptr, null,
        };
        _ = common.runSubprocess(&del_prev);
    }
    const net_z = allocator.printSentinel("{s}0/24", .{prefix}, 0) catch
        return false;
    defer allocator.free(net_z);
    const root_z = allocator.printSentinel("{s}1", .{prefix}, 0) catch
        return false;
    defer allocator.free(root_z);
    if (up >= common.CID_FIRST_CHILD) {
        const up_z = allocator.printSentinel(
            "{s}{d}",
            .{ prefix, up },
            0,
        ) catch return false;
        defer allocator.free(up_z);
        const a1 = [_:null]?[*:0]const u8{
            ip_bin.ptr, "route", "replace", up_z.ptr, "dev", dev.ptr, null,
        };
        _ = common.runSubprocess(&a1);
        const a2 = [_:null]?[*:0]const u8{
            ip_bin.ptr, "route", "del", root_z.ptr, "dev", dev.ptr, null,
        };
        _ = common.runSubprocess(&a2);
        const a3 = [_:null]?[*:0]const u8{
            ip_bin.ptr, "route", "replace", net_z.ptr, "via", up_z.ptr,
            "dev",      dev.ptr, null,
        };
        _ = common.runSubprocess(&a3);
        const a4 = [_:null]?[*:0]const u8{
            ip_bin.ptr, "route", "replace", "default", "via", up_z.ptr,
            "dev",      dev.ptr, null,
        };
        return common.runSubprocess(&a4) == 0;
    }
    const r1 = [_:null]?[*:0]const u8{
        ip_bin.ptr, "route", "replace", net_z.ptr, "dev", dev.ptr, null,
    };
    _ = common.runSubprocess(&r1);
    const r2 = [_:null]?[*:0]const u8{
        ip_bin.ptr, "route", "replace", root_z.ptr, "dev", dev.ptr, null,
    };
    _ = common.runSubprocess(&r2);
    const r3 = [_:null]?[*:0]const u8{
        ip_bin.ptr, "route", "replace", "default", "via", root_z.ptr,
        "dev",      dev.ptr, null,
    };
    return common.runSubprocess(&r3) == 0;
}

fn reloadVerifiedUnitScript(
    allocator: std.mem.Allocator,
    unit: []const u8,
) bool {
    const active = allocator.create(charter.ParsedCharter) catch return false;
    defer allocator.destroy(active);
    if (!charter_ops.loadActiveCharterFileInto(active)) return false;

    const rel_key = allocator.print("startup/units/{s}.sh", .{unit}) catch
        return false;
    defer allocator.free(rel_key);
    var exp_hex: ?[]const u8 = null;
    for (active.bundle_files[0..active.bundle_file_count]) |*entry| {
        if (std.mem.eql(u8, entry.path(), rel_key)) {
            exp_hex = entry.hex();
            break;
        }
    }
    const want_hex = exp_hex orelse return false;

    const bundle_fd = skills_loader.openAbsoluteDirNoFollow(
        sysconfig.MISSION_BUNDLE_DIR,
    ) catch return false;
    defer _ = linux.close(bundle_fd);
    const units_fd = skills_loader.openPathDirComponentsNoFollow(
        bundle_fd,
        "startup/units",
    ) catch return false;
    defer _ = linux.close(units_fd);
    const leaf_name = allocator.print("{s}.sh", .{unit}) catch return false;
    defer allocator.free(leaf_name);
    const bytes = skills_loader.readRegularFileNoFollow(
        allocator,
        units_fd,
        leaf_name,
        64 * 1024,
    ) catch return false;
    defer allocator.free(bytes);
    var digest: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(bytes, &digest, .{});
    var got_hex: [96]u8 = undefined;
    _ = common.bytesToHex(&digest, &got_hex);
    if (!std.ascii.eqlIgnoreCase(&got_hex, want_hex)) return false;

    const full_p = allocator.printSentinel(
        "{s}/{s}",
        .{ sysconfig.MISSION_BUNDLE_DIR, rel_key },
        0,
    ) catch return false;
    defer allocator.free(full_p);

    const argv = [_:null]?[*:0]const u8{
        sysconfig.SH_BIN_PATH.ptr,
        full_p.ptr,
        null,
    };
    return common.runSubprocess(&argv) == 0;
}

pub fn handleCtrlConnection(
    allocator: std.mem.Allocator,
    cfd: i32,
    peer_cid: u32,
) void {
    if (peer_cid != common.CID_PARENT) {
        net_http.writeAllFd(
            cfd,
            "{\"ok\":false,\"error\":\"unauthorized_peer_cid\"}\n",
        ) catch {};
        return;
    }
    const raw = ctrl.readLineBoundedAlloc(allocator, cfd) catch {
        net_http.writeAllFd(
            cfd,
            "{\"ok\":false,\"error\":\"read_failed\"}\n",
        ) catch {};
        return;
    };
    defer allocator.free(raw);

    const v = ctrl.parseAndValidateCtrlRequest(allocator, raw) catch {
        net_http.writeAllFd(
            cfd,
            "{\"ok\":false,\"error\":\"invalid_ctrl_request\"}\n",
        ) catch {};
        return;
    };
    defer v.parsed.deinit();

    const resp = switch (v.req.op) {
        .health => allocator.print(
            "{{\"ok\":true,\"op\":\"health\",\"status\":\"healthy\"," ++
                "\"uptime_sec\":{d}}}\n",
            .{common.nowMonotonicSec()},
        ) catch return,
        .status => allocator.print(
            "{{\"ok\":true,\"op\":\"status\",\"kv_running\":{}}}\n",
            .{net_http.isPidFileRunning(sysconfig.KV_PID_PATH) != null},
        ) catch return,
        .kv_start => blk: {
            const started = if (kv_service.startKvServerDaemon(null))
                true
            else |_|
                false;
            break :blk allocator.print(
                "{{\"ok\":{},\"op\":\"kv_start\"}}\n",
                .{started},
            ) catch return;
        },
        .kv_stop => allocator.print(
            "{{\"ok\":true,\"op\":\"kv_stop\",\"was_running\":{}}}\n",
            .{kv_service.stopKvServerDaemon()},
        ) catch return,
        .reload_unit => allocator.print(
            "{{\"ok\":{},\"op\":\"reload_unit\"}}\n",
            .{reloadVerifiedUnitScript(allocator, v.req.unit)},
        ) catch return,
        .route_sync => allocator.print(
            "{{\"ok\":{},\"op\":\"route_sync\"}}\n",
            .{applyChildRouteSync(
                allocator,
                v.req.subnet_prefix,
                v.req.prev_upstream_cid,
                v.req.upstream_cid,
            )},
        ) catch return,
    };
    defer allocator.free(resp);
    net_http.writeAllFd(cfd, resp) catch {};
}

pub fn runCtrlServer(daemon: bool) !void {
    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const lfd_s: isize = @bitCast(linux.socket(ctrl.AF_VSOCK, stype, 0));
    if (lfd_s < 0) return error.VsockUnavailable;
    const lfd: i32 = @intCast(lfd_s);
    errdefer _ = linux.close(lfd);

    var addr = ctrl.SockaddrVm{
        .port = sysconfig.VSOCK_CTRL_PORT,
        .cid = ctrl.VMADDR_CID_ANY,
    };
    const b_rc: isize = @bitCast(
        linux.bind(lfd, @ptrCast(&addr), @sizeOf(ctrl.SockaddrVm)),
    );
    if (b_rc < 0) return error.BindFailed;
    const l_rc: isize = @bitCast(linux.listen(lfd, LISTEN_BACKLOG));
    if (l_rc < 0) return error.ListenFailed;

    if (daemon) {
        const is_child = net_http.daemonizeServer(
            lfd,
            sysconfig.VSOCK_CTRL_PID_PATH,
            sysconfig.VSOCK_CTRL_LOG_PATH,
        ) catch |err| {
            _ = linux.close(lfd);
            return err;
        };
        if (!is_child) return;
    }
    defer _ = linux.close(lfd);

    const allocator = std.heap.page_allocator;
    while (true) {
        var peer: ctrl.SockaddrVm = .{};
        var plen: linux.socklen_t = @sizeOf(ctrl.SockaddrVm);
        const cfd_s: isize = @bitCast(linux.accept4(
            lfd,
            @ptrCast(&peer),
            &plen,
            linux.SOCK.CLOEXEC,
        ));
        if (cfd_s < 0) continue;
        const cfd: i32 = @intCast(cfd_s);
        defer _ = linux.close(cfd);
        net_http.setSocketTimeouts(cfd, 5);
        handleCtrlConnection(allocator, cfd, peer.cid);
    }
}

test "agent/vsock_ctrl/server: rejects non-parent peer_cid and serves health" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    var p1: [2]i32 = undefined;
    try t.expectEqual(@as(isize, 0), @as(
        isize,
        @bitCast(linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
            0,
            &p1,
        )),
    ));
    defer {
        _ = linux.close(p1[0]);
        _ = linux.close(p1[1]);
    }
    handleCtrlConnection(t.allocator, p1[0], 2);
    var rbuf: [256]u8 = undefined;
    const n1: isize = @bitCast(linux.read(p1[1], &rbuf, rbuf.len));
    try t.expect(n1 > 0);
    try t.expect(
        std.mem.indexOf(
            u8,
            rbuf[0..@intCast(n1)],
            "unauthorized_peer_cid",
        ) != null,
    );

    var p2: [2]i32 = undefined;
    try t.expectEqual(@as(isize, 0), @as(
        isize,
        @bitCast(linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
            0,
            &p2,
        )),
    ));
    defer {
        _ = linux.close(p2[0]);
        _ = linux.close(p2[1]);
    }
    try net_http.writeAllFd(p2[1], "{\"op\":\"health\"}\n");
    handleCtrlConnection(t.allocator, p2[0], common.CID_PARENT);
    const n2: isize = @bitCast(linux.read(p2[1], &rbuf, rbuf.len));
    try t.expect(n2 > 0);
    try t.expect(
        std.mem.indexOf(
            u8,
            rbuf[0..@intCast(n2)],
            "\"status\":\"healthy\"",
        ) != null,
    );
}
