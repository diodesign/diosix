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

fn writeHttpHeadAware(
    cfd: i32,
    st: u16,
    reason: []const u8,
    ct: []const u8,
    body: []const u8,
    is_head: bool,
) void {
    var hbuf: [512]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hbuf,
        "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\n" ++
            "Content-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ st, reason, ct, body.len },
    ) catch return;
    net_http.writeAllFd(cfd, hdr) catch return;
    if (!is_head and body.len > 0) net_http.writeAllFd(cfd, body) catch {};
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
    writeHttpHeadAware(
        cfd,
        200,
        "OK",
        "application/octet-stream",
        data,
        is_head,
    );
}

fn isCorroborationReportPost(req: *const net_http.HttpRequest) bool {
    if (!std.mem.eql(u8, req.method, "POST")) return false;
    return std.mem.eql(u8, req.path, "/v1/tripwire/decoy-report") or
        std.mem.eql(u8, req.path, "/v1/tripwire/dns-report");
}

fn evictCorruptedCachedArtifact(art_path: []const u8) void {
    const pfx = sysconfig.DEFAULT_PKG_CACHE_DIR;
    if (!std.mem.startsWith(u8, art_path, pfx) or
        art_path.len <= pfx.len or art_path[pfx.len] != '/')
    {
        return;
    }
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(art_path, &zbuf) orelse return;
    _ = linux.unlink(pz.ptr);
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
    // GAP-082: decoy/DNS corroboration POSTs may carry an offender child's
    // canary in the JSON body; scan headers/path/query only on those routes.
    const scan_body = !isCorroborationReportPost(&req);
    if (tw.http_trap.interceptHttpRequestWithScope(
        allocator,
        client,
        cfd,
        cid,
        &req,
        is_imds,
        scan_body,
    )) return;
    if (tw.ids.handlePkgAuxEndpoint(allocator, client, cfd, cid, &req)) return;

    const is_get = std.mem.eql(u8, req.method, "GET");
    const is_head = std.mem.eql(u8, req.method, "HEAD");
    if (!is_get and !is_head) {
        return writeTextResp(cfd, 405, "Method Not Allowed", "GET/HEAD only\n");
    }
    if (std.mem.eql(u8, req.path, "/healthz")) {
        writeHttpHeadAware(
            cfd,
            200,
            "OK",
            "application/json",
            "{\"ok\":true}\n",
            is_head,
        );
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
        evictCorruptedCachedArtifact(art_path);
        return writeTextResp(cfd, 502, "Bad Gateway", "APK verify failed\n");
    };
    const data = common.readBinaryFile(art_path, MAX_APK_ARTIFACT_BYTES) catch {
        return writeTextResp(cfd, 404, "Not Found", "Artifact unreadable\n");
    };
    defer common.unmapBinaryFile(data);

    common.printFmt("[pkg] cid={d} {s} {s} -> 200 ({d}B)\n", .{
        cid, req.method, req.path, data.len,
    });
    writeHttpHeadAware(
        cfd,
        200,
        "OK",
        "application/octet-stream",
        data,
        is_head,
    );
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

fn runPkgClientTestAlloc(
    a: std.mem.Allocator,
    cl: *api.DiosixClient,
    cid: ?usize,
    raw_req: []const u8,
) ![]u8 {
    var pair: [2]i32 = undefined;
    const st = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    try std.testing.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.socketpair(linux.AF.UNIX, st, 0, &pair))),
    );
    defer {
        _ = linux.close(pair[0]);
        _ = linux.close(pair[1]);
    }
    try net_http.writeAllFd(pair[1], raw_req);
    handlePkgClient(a, cl, pair[0], cid, 8080, false);
    var rbuf: [512]u8 = undefined;
    const rn: isize = @bitCast(linux.read(pair[1], &rbuf, rbuf.len));
    const n: usize = if (rn > 0) @intCast(rn) else 0;
    return a.dupe(u8, rbuf[0..n]);
}

test "pkg/server: DSX-019/044/GAP-082 decoy corroboration & HEAD length" {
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
        const req = try a.print("GET {s} HTTP/1.1\r\nHost: l\r\n\r\n", .{p});
        defer a.free(req);
        const r = try runPkgClientTestAlloc(a, &cl, common.CID_SELF, req);
        defer a.free(r);
        try t.expect(std.mem.indexOf(u8, r, "403 Forbidden") != null);
    }

    // HEAD /healthz reports full Content-Length (12) with empty body.
    const head_r = try runPkgClientTestAlloc(
        a,
        &cl,
        common.CID_PARENT,
        "HEAD /healthz HTTP/1.1\r\nHost: l\r\n\r\n",
    );
    defer a.free(head_r);
    try t.expect(std.mem.indexOf(u8, head_r, "200 OK") != null);
    try t.expect(std.mem.indexOf(u8, head_r, "Content-Length: 12\r\n") != null);
    try t.expect(std.mem.endsWith(u8, head_r, "\r\n\r\n"));

    // GAP-082: POST decoy-report / dns-report with canary in body bypasses
    // pre-dispatch body trap (reaches aux handler), while header canary traps.
    const tok = "sk-dsx-maint-v1-0003-0123456789abcdef0123456789abcdef";
    const body = "{\"offender_cid\":3,\"evidence\":\"" ++ tok ++ "\"}";
    for ([_][]const u8{
        "/v1/tripwire/decoy-report",
        "/v1/tripwire/dns-report",
    }) |ep| {
        const req = try a.print(
            "POST {s} HTTP/1.1\r\nHost: l\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ ep, body.len, body },
        );
        defer a.free(req);
        const r = try runPkgClientTestAlloc(a, &cl, 2, req);
        defer a.free(r);
        try t.expect(
            std.mem.indexOf(u8, r, "tripwire_canary_revoked") == null,
        );
    }
    const hdr_req = try a.print(
        "POST /v1/tripwire/decoy-report HTTP/1.1\r\nHost: l\r\n" ++
            "X-Leak: {s}\r\nContent-Length: 2\r\n\r\n{{}}",
        .{tok},
    );
    defer a.free(hdr_req);
    const hr = try runPkgClientTestAlloc(a, &cl, 2, hdr_req);
    defer a.free(hr);
    try t.expect(std.mem.indexOf(u8, hr, "tripwire_canary_revoked") != null);

    // Child CID HTTP access: bad path -> 404, unauth -> 403, PUT -> 405.
    const r404 = try runPkgClientTestAlloc(
        a,
        &cl,
        2,
        "GET /v3.19/main/riscv64/a-1.0-r0.apk HTTP/1.1\r\nHost: l\r\n\r\n",
    );
    defer a.free(r404);
    try t.expect(std.mem.indexOf(u8, r404, "404 Not Found") != null);
    const r403 = try runPkgClientTestAlloc(
        a,
        &cl,
        null,
        "GET /healthz HTTP/1.1\r\nHost: l\r\n\r\n",
    );
    defer a.free(r403);
    try t.expect(std.mem.indexOf(u8, r403, "403 Forbidden") != null);
    const r405 = try runPkgClientTestAlloc(
        a,
        &cl,
        2,
        "PUT /healthz HTTP/1.1\r\nHost: l\r\n\r\n",
    );
    defer a.free(r405);
    try t.expect(std.mem.indexOf(u8, r405, "405 Method Not Allowed") != null);
}
