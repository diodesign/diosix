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
const index = @import("index.zig");
const mission = @import("mission.zig");
const policy = @import("policy.zig");

const MAX_HTTP_REQ_BODY: usize = 4096;
const MAX_APK_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;

pub const RepoPath = struct {
    branch: []const u8,
    repo: []const u8,
    arch: []const u8,
    file: []const u8,
};

pub fn parseRepoPath(url_path: []const u8) ?RepoPath {
    const trimmed = std.mem.trimStart(u8, url_path, "/");
    var it = std.mem.splitScalar(u8, trimmed, '/');
    const branch = it.next() orelse return null;
    const repo = it.next() orelse return null;
    const arch = it.next() orelse return null;
    const file = it.next() orelse return null;
    if (it.next() != null) return null;
    if (!index.isSafeRepoSegment(branch) or
        !index.isSafeRepoSegment(repo) or
        !index.isSafeRepoSegment(arch) or
        !index.isSafeRepoSegment(file))
    {
        return null;
    }
    const is_idx = std.mem.eql(u8, file, "APKINDEX.tar.gz");
    if (!is_idx and index.parseApkFilenamePkgName(file) == null) return null;
    return .{ .branch = branch, .repo = repo, .arch = arch, .file = file };
}

fn joinRepoPath(
    allocator: std.mem.Allocator,
    base_dir: []const u8,
    rp: RepoPath,
) ![]u8 {
    return allocator.print(
        "{s}/{s}/{s}/{s}/{s}",
        .{ base_dir, rp.branch, rp.repo, rp.arch, rp.file },
    );
}

pub fn ensureRepoArtifact(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    rp: RepoPath,
    force_refresh: bool,
    port: u16,
) ![]u8 {
    const cache_path = try joinRepoPath(
        allocator,
        sysconfig.DEFAULT_PKG_CACHE_DIR,
        rp,
    );
    errdefer allocator.free(cache_path);

    if (!force_refresh) {
        var zb: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(cache_path, &zb)) |cz| {
            if (common.fileExistsPath(cz.ptr)) return cache_path;
        }
        const seed_path = try joinRepoPath(
            allocator,
            sysconfig.DEFAULT_APK_SEED_DIR,
            rp,
        );
        if (common.toPathZ(seed_path, &zb)) |sz| {
            if (common.fileExistsPath(sz.ptr)) {
                allocator.free(cache_path);
                return seed_path;
            }
        }
        allocator.free(seed_path);
    }

    net_http.ensureParentDir(cache_path);
    var rnd: [8]u8 = @splat(0x5a);
    common.generateEntropyBytes(&rnd) catch {};
    var tag: [16]u8 = undefined;
    const part_z = try allocator.printSentinel(
        "{s}.part.{s}",
        .{ cache_path, common.bytesToHex(&rnd, &tag) },
        0,
    );
    defer allocator.free(part_z);
    if (part_z.len >= common.MAX_PATH_LEN) return error.PathTooLong;
    var cache_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const cache_z = common.toPathZ(cache_path, &cache_z_buf) orelse
        return error.PathTooLong;

    if (net_http.isHasParent(client)) {
        const parent_ip = net_http.resolveParentIpv4(client);
        const req_path = try allocator.print(
            "/{s}/{s}/{s}/{s}",
            .{ rp.branch, rp.repo, rp.arch, rp.file },
        );
        defer allocator.free(req_path);
        const resp = try net_http.httpClientRequest(
            allocator,
            parent_ip,
            port,
            "GET",
            req_path,
            null,
            "",
            MAX_APK_ARTIFACT_BYTES,
        );
        defer resp.deinit(allocator);
        if (resp.status == 403) return error.UpstreamForbidden;
        if (resp.status == 404) return error.FileNotFound;
        if (resp.status != 200) return error.UpstreamFailed;
        common.writeFile(part_z, resp.body) catch |werr| {
            _ = linux.unlink(part_z.ptr);
            return werr;
        };
    } else {
        var bs_buf: [128]u8 = undefined;
        var fetched_boot = false;
        if (net_http.readNodeEnvValue("BOOT_SERVER", &bs_buf)) |bs_raw| {
            const bs = std.mem.trimEnd(u8, bs_raw, "/");
            if (std.mem.startsWith(u8, bs, "http://")) {
                const boot_url = try allocator.print(
                    "{s}/apk/{s}/{s}/{s}/{s}",
                    .{ bs, rp.branch, rp.repo, rp.arch, rp.file },
                );
                defer allocator.free(boot_url);
                if (image.fetchRemoteFile(boot_url, part_z.ptr)) {
                    fetched_boot = true;
                } else |_| _ = linux.unlink(part_z.ptr);
            }
        }
        if (!fetched_boot) {
            const url = try joinRepoPath(
                allocator,
                sysconfig.ALPINE_CDN_BASE_URL,
                rp,
            );
            defer allocator.free(url);
            image.fetchRemoteFile(url, part_z.ptr) catch {
                _ = linux.unlink(part_z.ptr);
                return error.DownloadFailed;
            };
        }
    }

    if (@as(isize, @bitCast(linux.rename(part_z.ptr, cache_z.ptr))) < 0) {
        _ = linux.unlink(part_z.ptr);
        return error.RenameFailed;
    }
    return cache_path;
}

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

    var graph_opt: ?index.ApkGraph = null;
    defer if (graph_opt) |*g| g.deinit(allocator);

    const idx_rp = RepoPath{
        .branch = rp.branch,
        .repo = rp.repo,
        .arch = rp.arch,
        .file = "APKINDEX.tar.gz",
    };
    if (ensureRepoArtifact(allocator, client, idx_rp, false, port)) |idx_p| {
        defer allocator.free(idx_p);
        if (common.readBinaryFile(idx_p, MAX_APK_ARTIFACT_BYTES)) |gz| {
            defer common.unmapBinaryFile(gz);
            if (index.extractApkIndexFromTarGz(allocator, gz)) |raw_idx| {
                defer allocator.free(raw_idx);
                graph_opt = index.ApkGraph.parse(allocator, raw_idx) catch null;
            } else |_| {}
        } else |_| {}
    } else |_| {}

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
    // DSX-017: serve ONLY root-owned O_NOFOLLOW image under DEFAULT_IMAGES_DIR.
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
            else => 502,
        };
        const rsn = switch (st) {
            403 => "Forbidden",
            404 => "Not Found",
            else => "Bad Gateway",
        };
        common.printFmt("[pkg] cid={d} {s} {s} -> {d}\n", .{
            cid, req.method, req.path, st,
        });
        return writeTextResp(cfd, st, rsn, "Package unavailable\n");
    };
    defer allocator.free(art_path);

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

    // DSX-051: M-mode trap & IDS polling run in isolated `diosix-watchdog`,
    // never co-hosted inside the :8080 HTTP proxy loop.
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

test "pkg/server: parseRepoPath validation and path traversal defense" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a = t.allocator;
    const rp1 = parseRepoPath("/v3.24/main/riscv64/APKINDEX.tar.gz").?;
    try t.expectEqualStrings("v3.24", rp1.branch);
    try t.expectEqualStrings("APKINDEX.tar.gz", rp1.file);
    try t.expectEqualStrings(
        "doas-6.8.2-r8.apk",
        parseRepoPath("/v3.24/main/riscv64/doas-6.8.2-r8.apk").?.file,
    );
    try t.expect(parseRepoPath("/v3.24/main/../etc/passwd") == null);
    try t.expect(parseRepoPath("/v3.24/main/riscv64/random.txt") == null);
    try t.expect(parseRepoPath("/v3.24/main") == null);

    // DSX-044: UID 1000 local caller (CID_SELF) cannot inherit Root cid=0.
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    for ([_][]const u8{
        "/v1/images/diosix-node.elf",
        "/v1/mission/manifest.json",
        "/v3.24/main/riscv64/doas-6.8.2-r8.apk",
    }) |p| {
        var pair: [2]i32 = undefined;
        const st = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
        const sp: isize = @bitCast(
            linux.socketpair(linux.AF.UNIX, st, 0, &pair),
        );
        try t.expectEqual(@as(isize, 0), sp);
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
