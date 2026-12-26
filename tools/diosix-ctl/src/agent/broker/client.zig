// UID 1000 Lifecycle Broker Client with Mutual SO_PEERCRED Authentication.
//
// Verifies the listening server's kernel credentials (`cred.uid == 0` and
// `cred.pid > 1`) BEFORE transmitting any request bytes, defeating fake-broker
// spoofing or vote-TOML harvesting.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const capture = @import("../autonomy/capture.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
const limits = @import("limits.zig");
const types = @import("types.zig");

const MAX_BROKER_RESP_BYTES: usize = 64 * 1024;

/// Sends one HTTP/1.1 JSON request over UDS after checking server SO_PEERCRED
/// (`cred.uid == expected_server_uid` AND `cred.pid > 1`).
pub fn requestWithExpectedUid(
    allocator: std.mem.Allocator,
    sock_path: []const u8,
    expected_server_uid: u32,
    method: []const u8,
    path: []const u8,
    req_body: []const u8,
    timeout_sec: i64,
) !net_http.HttpResponse {
    if (!net_http.isValidHttpMethod(method) or path.len == 0 or
        net_http.hasControlOrWhitespace(path))
    {
        return error.InvalidHttpHeader;
    }
    const fd = try net_http.peer.unix.connectUnixSocket(sock_path, timeout_sec);
    defer _ = linux.close(fd);

    const cred = net_http.peer.unix.queryUnixPeerCred(fd) catch
        return error.UntrustedBrokerServer;
    if (cred.uid != expected_server_uid or cred.pid <= 1) {
        return error.UntrustedBrokerServer;
    }

    const req_hdr = if (std.mem.eql(u8, method, "POST"))
        try allocator.print(
            "POST {s} HTTP/1.1\r\nHost: localhost\r\n" ++
                "Content-Type: application/json\r\nContent-Length: {d}\r\n" ++
                "Connection: close\r\n\r\n",
            .{ path, req_body.len },
        )
    else
        try allocator.print(
            "{s} {s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            .{ method, path },
        );
    defer allocator.free(req_hdr);
    try net_http.writeAllFd(fd, req_hdr);
    if (req_body.len > 0) try net_http.writeAllFd(fd, req_body);

    const frame = net_http.readHttpFrame(
        allocator,
        fd,
        MAX_BROKER_RESP_BYTES,
        false,
        timeout_sec,
        timeout_sec,
    ) catch |e| return if (e == error.InvalidHttpRequest)
        error.InvalidHttpResponse
    else
        e;
    defer allocator.free(frame.buf);
    const st = try net_http.parseHttpStatusLine(frame.buf[0..frame.hdr_end]);
    const body = frame.buf[frame.hdr_end + 4 ..];
    const end_idx: usize = if (frame.content_len_opt) |cl| blk: {
        if (body.len < cl) return error.TruncatedHttpBody;
        break :blk cl;
    } else blk: {
        if (body.len > MAX_BROKER_RESP_BYTES) return error.ResponseTooLarge;
        break :blk body.len;
    };
    return .{ .status = st, .body = try allocator.dupe(u8, body[0..end_idx]) };
}

fn callRoute(
    allocator: std.mem.Allocator,
    route: types.BrokerRoute,
    body: []const u8,
) !net_http.HttpResponse {
    return requestWithExpectedUid(
        allocator,
        sysconfig.LIFECYCLE_SOCK_PATH,
        0,
        route.expectedMethod(),
        @tagName(route),
        body,
        limits.limitsFor(route).client_timeout_sec,
    );
}

fn decodeActionResponse(
    allocator: std.mem.Allocator,
    resp: net_http.HttpResponse,
) capture.ActionResult {
    const Wire = struct {
        ok: bool = false,
        exit_code: i32 = 1,
        stdout: []const u8 = "",
        stderr: []const u8 = "",
        truncated: bool = false,
        @"error": []const u8 = "",
        detail: []const u8 = "",
    };
    const p = std.json.parseFromSlice(
        Wire,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    ) catch return capture.makeResult(
        allocator,
        false,
        1,
        "",
        "invalid broker response",
    );
    defer p.deinit();
    const v = p.value;
    if (resp.status >= 400 or !v.ok) {
        const msg = if (v.stderr.len > 0)
            v.stderr
        else if (v.detail.len > 0)
            v.detail
        else if (v.@"error".len > 0)
            v.@"error"
        else
            "broker request denied";
        var res = capture.makeResult(
            allocator,
            false,
            if (v.exit_code != 0) v.exit_code else 1,
            v.stdout,
            msg,
        );
        res.truncated = v.truncated;
        return res;
    }
    var res = capture.makeResult(
        allocator,
        true,
        v.exit_code,
        v.stdout,
        v.stderr,
    );
    res.truncated = v.truncated;
    return res;
}

pub fn pingAt(
    allocator: std.mem.Allocator,
    sock_path: []const u8,
    expected_server_uid: u32,
) bool {
    const resp = requestWithExpectedUid(
        allocator,
        sock_path,
        expected_server_uid,
        "GET",
        "/v1/healthz",
        "",
        3,
    ) catch return false;
    defer resp.deinit(allocator);
    if (resp.status != 200) return false;
    return std.mem.indexOf(u8, resp.body, "\"ok\":true") != null;
}

pub fn ping(allocator: std.mem.Allocator) bool {
    return pingAt(allocator, sysconfig.LIFECYCLE_SOCK_PATH, 0);
}

pub fn isSocketPresent() bool {
    return common.fileExistsPath(sysconfig.LIFECYCLE_SOCK_PATH);
}

pub fn spawnVm(
    allocator: std.mem.Allocator,
    req: types.SpawnReq,
) capture.ActionResult {
    const body = std.json.Stringify.valueAlloc(allocator, req, .{}) catch
        return capture.makeResult(allocator, false, 1, "", "oom");
    defer allocator.free(body);
    const resp = callRoute(allocator, .@"/v1/lifecycle/spawn", body) catch |e|
        return capture.makeResult(allocator, false, 1, "", @errorName(e));
    defer resp.deinit(allocator);
    return decodeActionResponse(allocator, resp);
}

pub const ReconcileClientResp = types.ReconcileClientResp;

pub fn reconcileRoot(allocator: std.mem.Allocator) ?ReconcileClientResp {
    const resp = callRoute(allocator, .@"/v1/lifecycle/reconcile", "{}") catch
        return null;
    defer resp.deinit(allocator);
    if (resp.status != 200) return null;
    const Wire = struct {
        ok: bool = false,
        contract_fulfilled: bool = false,
        task_seeded: bool = false,
        replicas_spawned: usize = 0,
        active_sha384: []const u8 = "",
    };
    const p = std.json.parseFromSlice(
        Wire,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true },
    ) catch return null;
    defer p.deinit();
    var out = ReconcileClientResp{
        .ok = p.value.ok,
        .contract_fulfilled = p.value.contract_fulfilled,
        .task_seeded = p.value.task_seeded,
        .replicas_spawned = p.value.replicas_spawned,
    };
    if (p.value.active_sha384.len == out.active_sha384.len) {
        @memcpy(&out.active_sha384, p.value.active_sha384);
        out.has_active_sha384 = true;
    }
    return out;
}

pub fn stopVm(
    allocator: std.mem.Allocator,
    target: []const u8,
) capture.ActionResult {
    const body = std.json.Stringify.valueAlloc(
        allocator,
        types.StopReq{ .target = target },
        .{},
    ) catch return capture.makeResult(allocator, false, 1, "", "oom");
    defer allocator.free(body);
    const resp = callRoute(allocator, .@"/v1/lifecycle/stop", body) catch |e|
        return capture.makeResult(allocator, false, 1, "", @errorName(e));
    defer resp.deinit(allocator);
    return decodeActionResponse(allocator, resp);
}

pub fn holdVm(
    allocator: std.mem.Allocator,
    target: []const u8,
    mode: []const u8,
) capture.ActionResult {
    const body = std.json.Stringify.valueAlloc(
        allocator,
        types.HoldReq{ .target = target, .mode = mode },
        .{},
    ) catch return capture.makeResult(allocator, false, 1, "", "oom");
    defer allocator.free(body);
    const resp = callRoute(allocator, .@"/v1/lifecycle/hold", body) catch |e|
        return capture.makeResult(allocator, false, 1, "", @errorName(e));
    defer resp.deinit(allocator);
    if (resp.status == 200 and
        std.mem.indexOf(u8, resp.body, "\"ok\":true") != null)
    {
        return capture.makeResult(allocator, true, 0, resp.body, "");
    }
    return decodeActionResponse(allocator, resp);
}

pub fn grantQuota(
    allocator: std.mem.Allocator,
    target: []const u8,
    tokens: []const u8,
    budget_usd: []const u8,
    max_thinking: []const u8,
) capture.ActionResult {
    const body = std.json.Stringify.valueAlloc(allocator, types.GrantQuotaReq{
        .target = target,
        .tokens = tokens,
        .budget_usd = budget_usd,
        .max_thinking = max_thinking,
    }, .{}) catch return capture.makeResult(allocator, false, 1, "", "oom");
    defer allocator.free(body);
    const resp = callRoute(
        allocator,
        .@"/v1/lifecycle/grant-quota",
        body,
    ) catch |e|
        return capture.makeResult(allocator, false, 1, "", @errorName(e));
    defer resp.deinit(allocator);
    if (resp.status == 200 and
        std.mem.indexOf(u8, resp.body, "\"ok\":true") != null)
    {
        return capture.makeResult(allocator, true, 0, resp.body, "");
    }
    return decodeActionResponse(allocator, resp);
}

pub const CharterDeployClientResp = struct {
    ok: bool = false,
    status: []const u8 = "",
    sealed_version: u32 = 0,
};

pub fn deployPendingCharter(allocator: std.mem.Allocator) ?u32 {
    const resp = callRoute(
        allocator,
        .@"/v1/lifecycle/charter/deploy",
        "{}",
    ) catch return null;
    defer resp.deinit(allocator);
    if (resp.status != 200) return null;
    const p = std.json.parseFromSlice(
        CharterDeployClientResp,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true },
    ) catch return null;
    defer p.deinit();
    if (!p.value.ok or !std.mem.eql(u8, p.value.status, "sealed")) return null;
    return p.value.sealed_version;
}

pub fn voteCharter(
    allocator: std.mem.Allocator,
    toml_bytes: []const u8,
    decision: []const u8,
) bool {
    const body = std.json.Stringify.valueAlloc(allocator, types.CharterVoteReq{
        .decision = decision,
        .toml = toml_bytes,
    }, .{}) catch return false;
    defer allocator.free(body);
    const resp = callRoute(
        allocator,
        .@"/v1/lifecycle/charter/vote",
        body,
    ) catch return false;
    defer resp.deinit(allocator);
    return resp.status == 200 and
        std.mem.indexOf(u8, resp.body, "\"ok\":true") != null;
}

pub fn installPkg(
    allocator: std.mem.Allocator,
    pkg_name: []const u8,
) capture.ActionResult {
    const body = std.json.Stringify.valueAlloc(
        allocator,
        types.InstallPkgReq{ .package = pkg_name },
        .{},
    ) catch return capture.makeResult(allocator, false, 1, "", "oom");
    defer allocator.free(body);
    const resp = callRoute(
        allocator,
        .@"/v1/lifecycle/install-pkg",
        body,
    ) catch |e|
        return capture.makeResult(allocator, false, 1, "", @errorName(e));
    defer resp.deinit(allocator);
    return decodeActionResponse(allocator, resp);
}

pub fn delegateTask(
    allocator: std.mem.Allocator,
    target: []const u8,
    task_body: []const u8,
) bool {
    const body = std.json.Stringify.valueAlloc(allocator, types.DelegateTaskReq{
        .target = target,
        .body = task_body,
    }, .{}) catch return false;
    defer allocator.free(body);
    const resp = callRoute(
        allocator,
        .@"/v1/lifecycle/delegate-task",
        body,
    ) catch return false;
    defer resp.deinit(allocator);
    return resp.status == 200 and
        std.mem.indexOf(u8, resp.body, "\"ok\":true") != null;
}

pub fn childCtrl(
    allocator: std.mem.Allocator,
    target: []const u8,
    ctrl_op: []const u8,
    unit: []const u8,
) capture.ActionResult {
    const body = std.json.Stringify.valueAlloc(allocator, types.ChildCtrlReq{
        .target = target,
        .ctrl_op = ctrl_op,
        .unit = unit,
    }, .{}) catch return capture.makeResult(allocator, false, 1, "", "oom");
    defer allocator.free(body);
    const resp = callRoute(
        allocator,
        .@"/v1/lifecycle/child-ctrl",
        body,
    ) catch |e|
        return capture.makeResult(allocator, false, 1, "", @errorName(e));
    defer resp.deinit(allocator);
    return decodeActionResponse(allocator, resp);
}

pub fn inspectDsx(
    allocator: std.mem.Allocator,
    sub_argv: []const []const u8,
) capture.ActionResult {
    const body = std.json.Stringify.valueAlloc(
        allocator,
        types.InspectReq{ .argv = sub_argv },
        .{},
    ) catch return capture.makeResult(allocator, false, 1, "", "oom");
    defer allocator.free(body);
    const resp = callRoute(allocator, .@"/v1/lifecycle/inspect", body) catch |e|
        return capture.makeResult(allocator, false, 1, "", @errorName(e));
    defer resp.deinit(allocator);
    return decodeActionResponse(allocator, resp);
}

pub fn selfSync(allocator: std.mem.Allocator) bool {
    const resp = callRoute(allocator, .@"/v1/lifecycle/self-sync", "{}") catch
        return false;
    defer resp.deinit(allocator);
    return resp.status == 200 and
        std.mem.indexOf(u8, resp.body, "\"ok\":true") != null;
}

test "agent/broker/client: mutual SO_PEERCRED & absent socket fail-closed" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const sock_p = ".zig-cache/test-broker-client.sock";
    _ = linux.unlink(sock_p);
    defer _ = linux.unlink(sock_p);

    // Absent socket fails closed cleanly.
    try t.expect(!pingAt(t.allocator, sock_p, linux.geteuid()));
    var absent_res = stopVm(t.allocator, "nonexistent");
    defer absent_res.deinit(t.allocator);
    try t.expect(!absent_res.ok);

    // Real local UDS listener testing client-side SO_PEERCRED verification.
    const lfd = try net_http.peer.unix.openUnixListener(sock_p, 0o600, null);
    defer _ = linux.close(lfd);
    const MiniSrv = struct {
        fd: i32,
        count: usize,
        fn run(self: *@This()) void {
            var i: usize = 0;
            while (i < self.count) : (i += 1) {
                const cfd_s: isize = @bitCast(
                    linux.accept4(self.fd, null, null, linux.SOCK.CLOEXEC),
                );
                if (cfd_s < 0) return;
                const cfd: i32 = @intCast(cfd_s);
                defer _ = linux.close(cfd);
                var rbuf: [256]u8 = undefined;
                const n: isize = @bitCast(
                    linux.recvfrom(cfd, &rbuf, rbuf.len, 0, null, null),
                );
                if (n > 0) {
                    const ok_js =
                        "{\"ok\":true,\"proto\":1,\"role\":\"root\"," ++
                        "\"pid\":2}\n";
                    net_http.writeHttpResponse(
                        cfd,
                        200,
                        "OK",
                        "application/json",
                        ok_js,
                    ) catch {};
                }
            }
        }
    };
    var srv = MiniSrv{ .fd = lfd, .count = 2 };
    const th = try std.Thread.spawn(.{}, MiniSrv.run, .{&srv});
    defer th.join();

    // Matching expected_server_uid succeeds.
    try t.expect(pingAt(t.allocator, sock_p, linux.geteuid()));
    // Mismatched expected_server_uid fails closed with UntrustedBrokerServer.
    try t.expectError(
        error.UntrustedBrokerServer,
        requestWithExpectedUid(
            t.allocator,
            sock_p,
            linux.geteuid() +% 1,
            "GET",
            "/v1/healthz",
            "",
            3,
        ),
    );
}
