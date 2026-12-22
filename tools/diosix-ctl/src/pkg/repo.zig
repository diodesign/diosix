// Alpine APK Repository Path Validation, HTTPS Fetch, & Verified Staging.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");
const image_fetch = @import("../image/fetch.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const cache = @import("cache.zig");
const index = @import("index.zig");
const verify = @import("verify.zig");

pub const MAX_APK_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
const MAX_APK_FILESIZE_STR: [:0]const u8 = "67108864";
const CMDLINE_READ_MAX: usize = 4096;

pub const BoundedCurlArgv = [22:null]?[*:0]const u8;

/// Builds a bounded `curl` argv enforcing `--max-filesize` (`GAP-085`) so a
/// malicious upstream cannot exhaust host disk before verification runs.
pub fn buildBoundedApkCurlArgv(
    curl_bin: [:0]const u8,
    dest_z: [*:0]const u8,
    url_z: [*:0]const u8,
    https_only: bool,
) BoundedCurlArgv {
    const proto: [*:0]const u8 = if (https_only) "=https" else "=http,https";
    return .{
        curl_bin.ptr,        "-fsS",
        "--proto",           proto,
        "--proto-redir",     proto,
        "--max-redirs",      "0",
        "--max-filesize",    MAX_APK_FILESIZE_STR.ptr,
        "--connect-timeout", "15",
        "--speed-limit",     "1024",
        "--speed-time",      "30",
        "--max-time",        "120",
        "-o",                dest_z,
        "--",                url_z,
    };
}

fn fetchBoundedUpstreamApk(
    url: []const u8,
    dest_z: [*:0]const u8,
    allow_insecure_http: bool,
) !void {
    if (!catalog.hasSafeUrlChars(url)) return error.InvalidUrl;
    const is_https = catalog.isValidHttpsUrl(url);
    const is_http = std.mem.startsWith(u8, url, "http://") and url.len > 7;
    if (!is_https and !(allow_insecure_http and is_http)) {
        return error.InsecureUrl;
    }
    var url_z_buf: [catalog.MAX_URL_LEN + 1]u8 = undefined;
    const url_z = common.toPathZ(url, &url_z_buf) orelse
        return error.InvalidUrl;
    const cands = [_][:0]const u8{
        sysconfig.CURL_BIN,
        sysconfig.CURL_LOCAL_BIN,
    };
    for (cands) |cb| {
        if (!common.fileExistsPath(cb.ptr)) continue;
        const argv = buildBoundedApkCurlArgv(cb, dest_z, url_z.ptr, is_https);
        const rc = common.runSubprocess(&argv);
        if (rc == 0) return;
        if (rc >= 128) return error.Interrupted;
        return error.DownloadFailed;
    }
    if (is_https) {
        return image_fetch.fetchRemoteFile(url, dest_z);
    }
    return image_fetch.fetchDevBootServerHttp(url, dest_z);
}

const AllowedBranch = enum { @"v3.24" };
const AllowedRepo = enum { main, community };
const AllowedArch = enum { riscv64 };

pub const RepoPath = struct {
    branch: []const u8,
    repo: []const u8,
    arch: []const u8,
    file: []const u8,
};

pub fn isAllowedRepoTuple(
    branch: []const u8,
    repo: []const u8,
    arch: []const u8,
) bool {
    return std.meta.stringToEnum(AllowedBranch, branch) != null and
        std.meta.stringToEnum(AllowedRepo, repo) != null and
        std.meta.stringToEnum(AllowedArch, arch) != null;
}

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
    if (!isAllowedRepoTuple(branch, repo, arch)) return null;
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

fn hasCmdlineExactToken(raw: []const u8, exact: []const u8) bool {
    var tok = std.mem.tokenizeAny(u8, raw, " \t\n\r");
    while (tok.next()) |item| {
        if (std.mem.eql(u8, item, exact)) return true;
    }
    return false;
}

fn hasInsecureBootServerOverride() bool {
    const raw = common.readBinaryFile(
        sysconfig.PROC_CMDLINE_PATH,
        CMDLINE_READ_MAX,
    ) catch return false;
    defer common.unmapBinaryFile(raw);
    return hasCmdlineExactToken(raw, "diosix.allow_insecure_boot_server=1");
}

/// Validates `BOOT_SERVER` (HTTPS-only by default; plaintext `http://`
/// rejected unless explicit dev opt-in `allow_insecure_dev` is set) (DSX-019).
pub fn resolveBootServerUrl(
    allocator: std.mem.Allocator,
    bs_raw: []const u8,
    rp: RepoPath,
    allow_insecure_dev: bool,
) ![]u8 {
    const bs = std.mem.trimEnd(u8, common.trimWhitespace(bs_raw), "/");
    if (!catalog.hasSafeUrlChars(bs)) return error.InvalidUrl;
    const is_https = catalog.isValidHttpsUrl(bs);
    const is_http = std.mem.startsWith(u8, bs, "http://") and bs.len > 7;
    if (!is_https and !(allow_insecure_dev and is_http)) {
        return error.InsecureBootServer;
    }
    return allocator.print(
        "{s}/apk/{s}/{s}/{s}/{s}",
        .{ bs, rp.branch, rp.repo, rp.arch, rp.file },
    );
}

pub fn loadVerifiedIndexGraph(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    rp: RepoPath,
    port: u16,
) !index.ApkGraph {
    const idx_rp = RepoPath{
        .branch = rp.branch,
        .repo = rp.repo,
        .arch = rp.arch,
        .file = "APKINDEX.tar.gz",
    };
    const idx_p = try ensureRepoArtifact(
        allocator,
        client,
        idx_rp,
        false,
        port,
    );
    defer allocator.free(idx_p);
    const gz = try common.readBinaryFile(idx_p, MAX_APK_ARTIFACT_BYTES);
    defer common.unmapBinaryFile(gz);
    const raw_idx = try verify.verifySignedApkIndex(
        allocator,
        gz,
        &verify.DEFAULT_APK_KEY_DIRS,
    );
    defer allocator.free(raw_idx);
    return index.ApkGraph.parse(allocator, raw_idx);
}

pub fn verifyDownloadedArtifact(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    rp: RepoPath,
    art_path: []const u8,
    port: u16,
) anyerror!u64 {
    const data = try common.readBinaryFile(art_path, MAX_APK_ARTIFACT_BYTES);
    defer common.unmapBinaryFile(data);
    if (std.mem.eql(u8, rp.file, "APKINDEX.tar.gz")) {
        const raw = try verify.verifySignedApkIndex(
            allocator,
            data,
            &verify.DEFAULT_APK_KEY_DIRS,
        );
        allocator.free(raw);
    } else {
        var graph = try loadVerifiedIndexGraph(allocator, client, rp, port);
        defer graph.deinit(allocator);
        const exp_c = graph.lookupChecksum(rp.file);
        try verify.verifySignedApkPackage(
            allocator,
            data,
            exp_c,
            &verify.DEFAULT_APK_KEY_DIRS,
        );
    }
    return data.len;
}

pub fn ensureRepoArtifact(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    rp: RepoPath,
    force_refresh: bool,
    port: u16,
) ![]u8 {
    if (!isAllowedRepoTuple(rp.branch, rp.repo, rp.arch)) {
        return error.DisallowedRepoPath;
    }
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
    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var tag: [16]u8 = undefined;
    const part_z = try allocator.printSentinel(
        "{s}.part.{s}",
        .{ cache_path, common.bytesToHex(&rnd, &tag) },
        0,
    );
    defer allocator.free(part_z);
    if (part_z.len >= common.MAX_PATH_LEN) return error.PathTooLong;
    errdefer _ = linux.unlink(part_z.ptr);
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
        try common.writeFile(part_z, resp.body);
    } else {
        var bs_buf: [128]u8 = undefined;
        var fetched_boot = false;
        if (net_http.readNodeEnvValue("BOOT_SERVER", &bs_buf)) |bs_raw| {
            const dev_http = hasInsecureBootServerOverride();
            if (resolveBootServerUrl(allocator, bs_raw, rp, dev_http)) |burl| {
                defer allocator.free(burl);
                if (fetchBoundedUpstreamApk(burl, part_z.ptr, dev_http)) {
                    fetched_boot = true;
                } else |_| _ = linux.unlink(part_z.ptr);
            } else |_| {}
        }
        if (!fetched_boot) {
            const url = try joinRepoPath(
                allocator,
                sysconfig.ALPINE_CDN_BASE_URL,
                rp,
            );
            defer allocator.free(url);
            fetchBoundedUpstreamApk(url, part_z.ptr, false) catch
                return error.DownloadFailed;
        }
    }

    // DSX-019 / GAP-085: verify signature + APKINDEX C: digest and serialize
    // disk cap enforcement + atomic commit under CacheGuard.
    const art_size = try verifyDownloadedArtifact(
        allocator,
        client,
        rp,
        part_z,
        port,
    );
    var cguard = cache.CacheGuard.acquire();
    defer cguard.release();
    try cache.enforceApkStorageCapsUnlocked(allocator, art_size);
    if (@as(isize, @bitCast(linux.rename(part_z.ptr, cache_z.ptr))) < 0) {
        return error.RenameFailed;
    }
    return cache_path;
}

test "pkg/repo: DSX-019 allowlist and HTTPS-only BOOT_SERVER enforcement" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a = t.allocator;
    const rp1 = parseRepoPath("/v3.24/main/riscv64/APKINDEX.tar.gz").?;
    try t.expectEqualStrings("v3.24", rp1.branch);
    try t.expectEqualStrings("APKINDEX.tar.gz", rp1.file);
    try t.expect(
        parseRepoPath("/v3.24/community/riscv64/a-1.0-r0.apk") != null,
    );
    try t.expect(parseRepoPath("/v3.19/main/riscv64/APKINDEX.tar.gz") == null);
    try t.expect(
        parseRepoPath("/v3.24/testing/riscv64/APKINDEX.tar.gz") == null,
    );
    try t.expect(parseRepoPath("/v3.24/main/x86_64/APKINDEX.tar.gz") == null);
    try t.expect(parseRepoPath("/v3.24/main/../etc/passwd") == null);
    try t.expect(parseRepoPath("/v3.24/main/riscv64/random.txt") == null);

    const https_u = try resolveBootServerUrl(
        a,
        "https://boot.diosix.local/",
        rp1,
        false,
    );
    defer a.free(https_u);
    try t.expectEqualStrings(
        "https://boot.diosix.local/apk/v3.24/main/riscv64/APKINDEX.tar.gz",
        https_u,
    );
    try t.expectError(
        error.InsecureBootServer,
        resolveBootServerUrl(a, "http://10.0.2.2:8000", rp1, false),
    );
    const dev_u = try resolveBootServerUrl(
        a,
        "http://10.0.2.2:8000",
        rp1,
        true,
    );
    defer a.free(dev_u);
    try t.expect(std.mem.startsWith(u8, dev_u, "http://10.0.2.2:8000/apk/"));
    try t.expect(hasCmdlineExactToken(
        "quiet diosix.allow_insecure_boot_server=1 console=hvc0\n",
        "diosix.allow_insecure_boot_server=1",
    ));
    try t.expect(!hasCmdlineExactToken(
        "foo_diosix.allow_insecure_boot_server=1 " ++
            "diosix.allow_insecure_boot_server=10",
        "diosix.allow_insecure_boot_server=1",
    ));
    const ca = buildBoundedApkCurlArgv(
        "/usr/bin/curl",
        "/tmp/p",
        "https://dl-cdn.alpinelinux.org/a",
        true,
    );
    var saw_max_fs = false;
    for (ca, 0..) |it, idx| {
        const ptr = it orelse break;
        if (std.mem.eql(u8, std.mem.span(ptr), "--max-filesize") and
            idx + 1 < ca.len and ca[idx + 1] != null and
            std.mem.eql(
                u8,
                std.mem.span(ca[idx + 1].?),
                MAX_APK_FILESIZE_STR,
            ))
        {
            saw_max_fs = true;
        }
    }
    try t.expect(saw_max_fs);
}
