// Recursive Attenuating Alpine APK HTTP Proxy Server.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const image = @import("../image.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const tw = @import("../tripwire.zig");
const cache = @import("cache.zig");
const index = @import("index.zig");
const mission = @import("mission.zig");
const policy = @import("policy.zig");
const repo = @import("repo.zig");
const verify = @import("verify.zig");

const MAX_HTTP_REQ_BODY: usize = 4096;
const MAX_APK_ARTIFACT_BYTES = repo.MAX_APK_ARTIFACT_BYTES;

pub const RepoPath = repo.RepoPath;
pub const isAllowedRepoTuple = repo.isAllowedRepoTuple;
pub const parseRepoPath = repo.parseRepoPath;
pub const resolveBootServerUrl = repo.resolveBootServerUrl;
pub const ensureRepoArtifact = repo.ensureRepoArtifact;

fn checkChildPkgAccess(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    caller_cid: usize,
    rp: RepoPath,
    port: u16,
) !bool {
    if (caller_cid == common.CID_PARENT) return true;
    if (caller_cid < common.CID_FIRST_CHILD) return false;
    const pkg_name = index.parseApkFilenamePkgName(rp.file) orelse return true;

    var self_pol = try policy.loadGuestManifestPolicy(
        allocator,
        client,
        common.CID_SELF,
    );
    defer self_pol.deinit(allocator);
    var child_pol = try policy.loadGuestManifestPolicy(
        allocator,
        client,
        caller_cid,
    );
    defer child_pol.deinit(allocator);

    var graph_opt: ?index.ApkGraph = repo.loadVerifiedIndexGraph(
        allocator,
        client,
        rp,
        port,
    ) catch null;
    defer if (graph_opt) |*g| g.deinit(allocator);

    const g_ptr: ?*const index.ApkGraph = if (graph_opt) |*g| g else null;
    return index.isPackagePermitted(
        allocator,
        g_ptr,
        &self_pol,
        &child_pol,
        pkg_name,
    );
}

fn writeTextResp(cfd: i32, st: u16, reason: []const u8, msg: []const u8) void {
    net_http.writeHttpResponse(cfd, st, reason, "text/plain", msg) catch {};
}

fn writeForbidden(cfd: i32, msg: []const u8) void {
    writeTextResp(cfd, 403, "Forbidden", msg);
}

fn handleServeNodeImage(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    cid: usize,
    is_head: bool,
) void {
    if (!policy.canChildPullNodeImage(allocator, client, cid)) {
        return writeForbidden(cfd, "Child policy denies nested node images\n");
    }
    const data = image.mmapVerifiedNodeImage(
        sysconfig.DEFAULT_IMAGES_DIR,
        "diosix-node.elf",
        !@import("builtin").is_test,
    ) catch return writeTextResp(cfd, 404, "Not Found", "Base image missing\n");
    defer common.unmapBinaryFile(data);
    net_http.writeHttpResponse(
        cfd,
        200,
        "OK",
        "application/octet-stream",
        if (is_head) "" else data,
    ) catch {};
}

fn handlePkgClient(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: ?usize,
    port: u16,
    is_imds: bool,
) void {
    const cid = caller_cid orelse {
        return writeForbidden(cfd, "Peer CID authentication failed\n");
    };
    const req = net_http.readHttpRequestWithDeadlines(
        allocator,
        cfd,
        MAX_HTTP_REQ_BODY,
        5,
        10,
    ) catch return writeTextResp(cfd, 400, "Bad Request", "Malformed HTTP\n");
    defer req.deinit(allocator);
    if (tw.http_trap.interceptHttpRequest(
        allocator,
        client,
        cfd,
        cid,
        &req,
        is_imds,
    )) return;
    if (tw.ids.handlePkgAuxEndpoint(allocator, client, cfd, cid, &req)) return;

    const is_get = std.mem.eql(u8, req.method, "GET");
    const is_head = std.mem.eql(u8, req.method, "HEAD");
    if (!is_get and !is_head) {
        return writeTextResp(cfd, 405, "Method Not Allowed", "GET/HEAD only\n");
    }
    if (std.mem.eql(u8, req.path, "/healthz")) {
        const body = if (is_head) "" else "{\"ok\":true}\n";
        net_http.writeHttpResponse(
            cfd,
            200,
            "OK",
            "application/json",
            body,
        ) catch {};
        return;
    }
    if (std.mem.eql(u8, req.path, "/v1/images/diosix-node.elf")) {
        return handleServeNodeImage(allocator, client, cfd, cid, is_head);
    }
    if (std.mem.startsWith(u8, req.path, "/v1/mission/")) {
        return mission.handleMissionRequest(
            allocator,
            client,
            cfd,
            cid,
            req.path,
            is_head,
        );
    }

    const rp = parseRepoPath(req.path) orelse {
        return writeTextResp(cfd, 404, "Not Found", "Unknown APK repo path\n");
    };
    const allowed = checkChildPkgAccess(allocator, client, cid, rp, port) catch
        false;
    if (!allowed) {
        tw.http_trap.inspectDeniedPkgRequest(allocator, client, cid, rp.file);
        common.printFmt("[pkg] cid={d} {s} {s} -> 403\n", .{
            cid, req.method, req.path,
        });
        return writeForbidden(cfd, "Package denied by parent policy\n");
    }

    const art_path = ensureRepoArtifact(
        allocator,
        client,
        rp,
        false,
        port,
    ) catch |err| {
        const st: u16 = switch (err) {
            error.UpstreamForbidden => 403,
            error.FileNotFound, error.DownloadFailed => 404,
            error.CacheQuotaExceeded => 507,
            else => 502,
        };
        const rsn = switch (st) {
            403 => "Forbidden",
            404 => "Not Found",
            507 => "Insufficient Storage",
            else => "Bad Gateway",
        };
        common.printFmt("[pkg] cid={d} {s} {s} -> {d}\n", .{
            cid, req.method, req.path, st,
        });
        return writeTextResp(cfd, st, rsn, "Package unavailable\n");
    };
    defer allocator.free(art_path);

    _ = repo.verifyDownloadedArtifact(
        allocator,
        client,
        rp,
        art_path,
        port,
    ) catch {
        return writeTextResp(cfd, 502, "Bad Gateway", "APK verify failed\n");
    };
    const data = common.readBinaryFile(art_path, MAX_APK_ARTIFACT_BYTES) catch {
        return writeTextResp(cfd, 404, "Not Found", "Artifact unreadable\n");
    };
    defer common.unmapBinaryFile(data);

    common.printFmt("[pkg] cid={d} {s} {s} -> 200 ({d}B)\n", .{
        cid, req.method, req.path, data.len,
    });
    net_http.writeHttpResponse(
        cfd,
        200,
        "OK",
        "application/octet-stream",
        if (is_head) "" else data,
    ) catch {};
}

const PkgWorkerArg = struct {
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: ?usize,
    port: u16,
    is_imds: bool,
};

fn pkgWorkerMain(arg: PkgWorkerArg) void {
    defer _ = linux.close(arg.cfd);
    handlePkgClient(
        std.heap.page_allocator,
        arg.client,
        arg.cfd,
        arg.caller_cid,
        arg.port,
        arg.is_imds,
    );
}

pub fn runServer(client: *api.DiosixClient, port: u16, daemon: bool) !void {
    if (daemon and
        net_http.isPidFileRunning(sysconfig.PKG_PROXY_PID_PATH) != null)
    {
        return;
    }
    const listener = try net_http.DownstreamListener.openWithUnix(
        port,
        sysconfig.PKG_PROXY_SOCK_PATH,
        0o660,
        net_http.peer.unix.AGENT_GID,
        true,
    );
    if (daemon) {
        const is_child = net_http.peer.daemonizeListener(
            &listener,
            sysconfig.PKG_PROXY_PID_PATH,
            sysconfig.PKG_PROXY_LOG_PATH,
        ) catch |err| {
            listener.close();
            return err;
        };
        if (!is_child) return;
    }
    defer listener.close();

    tw.watchdog.ensureWatchdogDaemonStarted();
    const imds_fd = tw.http_trap.openImdsTrapFd();
    defer if (imds_fd >= 0) {
        _ = linux.close(imds_fd);
    };
    var limiter = net_http.ConnLimiter{
        .max_total = 16,
        .max_per_child_cid = 2,
        .max_per_local = 6,
    };
    while (true) {
        const acc = tw.http_trap.acceptWithImdsTrap(
            &listener,
            imds_fd,
            5,
            2000,
        ) orelse continue;
        net_http.spawnBounded(
            &limiter,
            acc.caller_cid,
            pkgWorkerMain,
            PkgWorkerArg{
                .client = client,
                .cfd = acc.cfd,
                .caller_cid = acc.caller_cid,
                .port = port,
                .is_imds = acc.is_imds,
            },
        ) catch {
            writeTextResp(acc.cfd, 429, "Too Many Requests", "Limit hit\n");
            _ = linux.close(acc.cfd);
        };
    }
}

test "pkg/server: DSX-019 submodule wiring and DSX-044 CID auth" {
    std.testing.refAllDecls(@This());
    _ = cache;
    _ = repo;
    _ = verify;
    const t = std.testing;
    const a = t.allocator;

    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    for ([_][]const u8{
        "/v1/images/diosix-node.elf",
        "/v1/mission/manifest.json",
        "/v3.24/main/riscv64/doas-6.8.2-r8.apk",
    }) |p| {
        var pair: [2]i32 = undefined;
        const st = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
        try t.expectEqual(
            @as(isize, 0),
            @as(isize, @bitCast(linux.socketpair(linux.AF.UNIX, st, 0, &pair))),
        );
        defer {
            _ = linux.close(pair[0]);
            _ = linux.close(pair[1]);
        }
        const req = try a.print("GET {s} HTTP/1.1\r\nHost: l\r\n\r\n", .{p});
        defer a.free(req);
        try net_http.writeAllFd(pair[1], req);
        handlePkgClient(a, &cl, pair[0], common.CID_SELF, 8080, false);
        var rbuf: [256]u8 = undefined;
        const rn: isize = @bitCast(linux.read(pair[1], &rbuf, rbuf.len));
        const r = if (rn > 0) rbuf[0..@intCast(rn)] else "";
        try t.expect(std.mem.indexOf(u8, r, "403 Forbidden") != null);
    }
}
