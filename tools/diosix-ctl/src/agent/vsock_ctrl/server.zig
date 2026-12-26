// Inner-VM Typed Hypervisor Control Server & Zero-Shell Handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const charter = @import("../../charter.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const kv_service = @import("../kv_service.zig");
const net_http = @import("../../net/http.zig");
const skills_loader = @import("../skills/loader.zig");
const sysconfig = @import("../../sysconfig.zig");
const ctrl = @import("../vsock_ctrl.zig");

const IDLE_POLL_NS: isize = 20 * 1_000_000;
const JAILED_POLL_NS: isize = 250 * 1_000_000;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

var stop_requested = std.atomic.Value(bool).init(false);

fn handleStopSignal(_: linux.SIG) callconv(.c) void {
    stop_requested.store(true, .release);
}

fn installStopHandlers() void {
    const sa: linux.Sigaction = .{
        .handler = .{ .handler = handleStopSignal },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.TERM, &sa, null);
    _ = linux.sigaction(linux.SIG.INT, &sa, null);
}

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

/// Executes already SHA-384-verified script bytes via pipe to `/bin/sh -s`
/// so the path is never re-opened (eliminating reload_unit TOCTOU).
pub fn execVerifiedScriptBytes(bytes: []const u8) bool {
    var pfd: [2]linux.fd_t = undefined;
    if (@as(isize, @bitCast(linux.pipe2(&pfd, .{ .CLOEXEC = true }))) < 0) {
        return false;
    }
    const pid_s: isize = @bitCast(linux.fork());
    if (pid_s < 0) {
        _ = linux.close(pfd[0]);
        _ = linux.close(pfd[1]);
        return false;
    }
    if (pid_s == 0) {
        _ = linux.close(pfd[1]);
        _ = linux.dup2(pfd[0], linux.STDIN_FILENO);
        if (pfd[0] > 2) _ = linux.close(pfd[0]);
        const argv = [_:null]?[*:0]const u8{
            sysconfig.SH_BIN_PATH.ptr,
            "-s",
            null,
        };
        const envp = [_:null]?[*:0]const u8{
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            null,
        };
        _ = linux.execve(sysconfig.SH_BIN_PATH.ptr, &argv, &envp);
        linux.exit_group(127);
    }
    _ = linux.close(pfd[0]);
    const write_ok = if (net_http.writeAllFd(pfd[1], bytes))
        true
    else |_|
        false;
    _ = linux.close(pfd[1]);
    if (!write_ok) _ = linux.kill(@intCast(pid_s), linux.SIG.KILL);
    var status: i32 = 0;
    while (true) {
        const wr: isize = @bitCast(linux.waitpid(@intCast(pid_s), &status, 0));
        if (wr == E_INTR) continue;
        if (wr < 0) return false;
        break;
    }
    const st_u: u32 = @bitCast(status);
    return write_ok and linux.W.IFEXITED(st_u) and
        linux.W.EXITSTATUS(st_u) == 0;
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

    return execVerifiedScriptBytes(bytes);
}

pub fn formatKvTokenCtrlJsonAlloc(
    allocator: std.mem.Allocator,
    op_name: []const u8,
    ok: bool,
    kv_running_opt: ?bool,
    kv_token_opt: ?[]const u8,
) ![]u8 {
    if (kv_running_opt) |running| {
        if (running) {
            if (kv_token_opt) |tok| {
                return allocator.print(
                    "{{\"ok\":true,\"op\":\"{s}\",\"kv_running\":true," ++
                        "\"kv_token\":\"{s}\"}}\n",
                    .{ op_name, tok },
                );
            }
        }
        return allocator.print(
            "{{\"ok\":true,\"op\":\"{s}\",\"kv_running\":{}}}\n",
            .{ op_name, running },
        );
    }
    if (ok) {
        if (kv_token_opt) |tok| {
            return allocator.print(
                "{{\"ok\":true,\"op\":\"{s}\",\"kv_token\":\"{s}\"}}\n",
                .{ op_name, tok },
            );
        }
    }
    return allocator.print("{{\"ok\":{},\"op\":\"{s}\"}}\n", .{ ok, op_name });
}

fn appendReqIdSuffix(
    allocator: std.mem.Allocator,
    base_json: []const u8,
    req_id: u64,
) ![]u8 {
    if (req_id == 0) return allocator.dupe(u8, base_json);
    const trimmed = std.mem.trimEnd(u8, base_json, "}\r\n");
    return allocator.print("{s},\"req_id\":{d}}}\n", .{ trimmed, req_id });
}

pub fn handleCtrlRequestAlloc(
    allocator: std.mem.Allocator,
    raw: []const u8,
    peer_cid: u32,
) ![]u8 {
    if (peer_cid != common.CID_PARENT) {
        return allocator.dupe(
            u8,
            "{\"ok\":false,\"error\":\"unauthorized_peer_cid\"}\n",
        );
    }
    const v = ctrl.parseAndValidateCtrlRequest(allocator, raw) catch {
        return allocator.dupe(
            u8,
            "{\"ok\":false,\"error\":\"invalid_ctrl_request\"}\n",
        );
    };
    defer v.parsed.deinit();

    const base = switch (v.req.op) {
        .health => try allocator.print(
            "{{\"ok\":true,\"op\":\"health\",\"status\":\"healthy\"," ++
                "\"uptime_sec\":{d}}}\n",
            .{common.nowMonotonicSec()},
        ),
        .status => blk: {
            const running = net_http.isPidFileRunning(
                sysconfig.KV_PID_PATH,
            ) != null;
            const tok_opt = if (running)
                kv_service.ensureKvTokenAlloc(allocator)
            else
                null;
            defer if (tok_opt) |tok| {
                std.crypto.secureZero(u8, tok);
                allocator.free(tok);
            };
            break :blk try formatKvTokenCtrlJsonAlloc(
                allocator,
                "status",
                true,
                running,
                tok_opt,
            );
        },
        .kv_start => blk: {
            const started = if (kv_service.startKvServerDaemon(null))
                true
            else |_|
                false;
            const tok_opt = if (started)
                kv_service.ensureKvTokenAlloc(allocator)
            else
                null;
            defer if (tok_opt) |tok| {
                std.crypto.secureZero(u8, tok);
                allocator.free(tok);
            };
            break :blk try formatKvTokenCtrlJsonAlloc(
                allocator,
                "kv_start",
                started,
                null,
                tok_opt,
            );
        },
        .kv_stop => try allocator.print(
            "{{\"ok\":true,\"op\":\"kv_stop\",\"was_running\":{}}}\n",
            .{kv_service.stopKvServerDaemon()},
        ),
        .reload_unit => try allocator.print(
            "{{\"ok\":{},\"op\":\"reload_unit\"}}\n",
            .{reloadVerifiedUnitScript(allocator, v.req.unit)},
        ),
        .route_sync => try allocator.print(
            "{{\"ok\":{},\"op\":\"route_sync\"}}\n",
            .{applyChildRouteSync(
                allocator,
                v.req.subnet_prefix,
                v.req.prev_upstream_cid,
                v.req.upstream_cid,
            )},
        ),
    };
    defer allocator.free(base);
    return appendReqIdSuffix(allocator, base, v.req.req_id);
}

fn daemonizeCtrlServer() !bool {
    if (net_http.isPidFileRunning(sysconfig.VSOCK_CTRL_PID_PATH) != null) {
        return false;
    }
    common.ensurePrivateParentDir(sysconfig.VSOCK_CTRL_PID_PATH);
    common.ensurePrivateParentDir(sysconfig.VSOCK_CTRL_LOG_PATH);
    const pid_s: isize = @bitCast(linux.fork());
    if (pid_s < 0) return error.ForkFailed;
    if (pid_s > 0) {
        net_http.writePidFile(sysconfig.VSOCK_CTRL_PID_PATH, @intCast(pid_s));
        return false;
    }
    _ = linux.setsid();
    const nfd_s: isize = @bitCast(linux.open(
        sysconfig.DEV_NULL_PATH,
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    ));
    if (nfd_s >= 0) {
        const nfd: i32 = @intCast(nfd_s);
        _ = linux.dup2(nfd, linux.STDIN_FILENO);
        if (nfd > 2) _ = linux.close(nfd);
    }
    var lbuf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.VSOCK_CTRL_LOG_PATH, &lbuf)) |lz| {
        const lfd_s: isize = @bitCast(linux.open(
            lz.ptr,
            .{
                .ACCMODE = .WRONLY,
                .CREAT = true,
                .APPEND = true,
                .NOFOLLOW = true,
                .CLOEXEC = true,
            },
            common.PRIVATE_FILE_MODE,
        ));
        if (lfd_s >= 0) {
            const lfd: i32 = @intCast(lfd_s);
            _ = linux.dup2(lfd, linux.STDOUT_FILENO);
            _ = linux.dup2(lfd, linux.STDERR_FILENO);
            if (lfd > 2) _ = linux.close(lfd);
        }
    }
    return true;
}

pub fn runCtrlServer(client: *api.DiosixClient, daemon: bool) !void {
    if (daemon) {
        const am_child = try daemonizeCtrlServer();
        if (!am_child) return;
    } else {
        common.ensurePrivateParentDir(sysconfig.VSOCK_CTRL_PID_PATH);
        net_http.writePidFile(sysconfig.VSOCK_CTRL_PID_PATH, linux.getpid());
    }
    stop_requested.store(false, .release);
    installStopHandlers();

    const allocator = std.heap.page_allocator;
    const idle_ts = linux.timespec{ .sec = 0, .nsec = IDLE_POLL_NS };
    const jail_ts = linux.timespec{ .sec = 0, .nsec = JAILED_POLL_NS };
    var rx_buf: [ctrl.MAX_CTRL_FRAME_BYTES]u8 = undefined;

    while (!stop_requested.load(.acquire)) {
        const n = client.ctrlRecv(common.CID_PARENT, &rx_buf) catch |err| {
            _ = linux.nanosleep(
                if (err == error.PermissionDenied) &jail_ts else &idle_ts,
                null,
            );
            continue;
        };
        if (n == 0) {
            _ = linux.nanosleep(&idle_ts, null);
            continue;
        }
        const resp = handleCtrlRequestAlloc(
            allocator,
            rx_buf[0..n],
            common.CID_PARENT,
        ) catch continue;
        defer {
            std.crypto.secureZero(u8, resp);
            allocator.free(resp);
        }
        _ = client.ctrlSend(common.CID_PARENT, resp) catch {};
    }
}

test "agent/vsock_ctrl/server: rejects non-parent peer_cid and serves health" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    const r1 = try handleCtrlRequestAlloc(
        t.allocator,
        "{\"op\":\"health\"}",
        2,
    );
    defer t.allocator.free(r1);
    try t.expect(std.mem.indexOf(u8, r1, "unauthorized_peer_cid") != null);

    const r2 = try handleCtrlRequestAlloc(
        t.allocator,
        "{\"op\":\"health\"}\n",
        common.CID_PARENT,
    );
    defer t.allocator.free(r2);
    try t.expect(std.mem.indexOf(u8, r2, "\"status\":\"healthy\"") != null);

    const tagged = try handleCtrlRequestAlloc(
        t.allocator,
        "{\"op\":\"health\",\"req_id\":42}\n",
        common.CID_PARENT,
    );
    defer t.allocator.free(tagged);
    try t.expect(ctrl.responseMatchesReqId(t.allocator, tagged, 42));
    try t.expect(!ctrl.responseMatchesReqId(t.allocator, tagged, 43));
    try t.expect(execVerifiedScriptBytes("exit 0\n"));
    try t.expect(!execVerifiedScriptBytes("exit 3\n"));

    const ks = try formatKvTokenCtrlJsonAlloc(
        t.allocator,
        "kv_start",
        true,
        null,
        "0123456789abcdef0123456789abcdef",
    );
    defer t.allocator.free(ks);
    try t.expect(
        std.mem.indexOf(u8, ks, "\"kv_token\":\"0123456789abcdef") != null,
    );
    const st_r = try formatKvTokenCtrlJsonAlloc(
        t.allocator,
        "status",
        true,
        true,
        "fedcba9876543210fedcba9876543210",
    );
    defer t.allocator.free(st_r);
    try t.expect(std.mem.indexOf(u8, st_r, "\"kv_running\":true") != null);
    try t.expect(std.mem.indexOf(u8, st_r, "\"kv_token\":\"fedcba") != null);
}
