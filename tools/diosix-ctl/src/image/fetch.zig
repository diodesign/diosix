// Hardened HTTPS-Only Remote Artifact Fetcher (`curl` / GNU `wget`) (DSX-018).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const import_mod = @import("import.zig");

/// `catalog.isValidUrl` caps a URL at `MAX_URL_LEN` bytes; one more holds the
/// NUL terminator, so any validated URL fits.
const URL_Z_BYTES: usize = catalog.MAX_URL_LEN + 1;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const openRegularFileNoFollowStrict =
    import_mod.openRegularFileNoFollowStrict;
pub const copyFdBounded = import_mod.copyFdBounded;

pub const WgetArgvBuf = [13:null]?[*:0]const u8;
pub const CurlArgvBuf = [20:null]?[*:0]const u8;

/// Returns true if `path` is a symlink pointing to BusyBox (whose `wget`
/// lacks GNU `--https-only` and `--max-redirect=0`).
pub fn isBusyBoxSymlink(path: [:0]const u8) bool {
    var target: [256]u8 = undefined;
    const rc: isize = @bitCast(linux.readlink(path.ptr, &target, target.len));
    return rc > 0 and
        std.mem.indexOf(u8, target[0..@intCast(rc)], "busybox") != null;
}

fn findUsableBin(
    cands: []const [:0]const u8,
    reject_busybox: bool,
) ?[:0]const u8 {
    for (cands) |c| {
        if (!common.fileExistsPath(c.ptr)) continue;
        if (reject_busybox and isBusyBoxSymlink(c)) continue;
        return c;
    }
    return null;
}

/// Builds a hardened GNU `wget` argv with HTTPS-only and zero redirects.
pub fn buildWgetArgv(
    wget_bin: [:0]const u8,
    dest_z: [*:0]const u8,
    url_z: [*:0]const u8,
    https_only: bool,
) WgetArgvBuf {
    var argv: WgetArgvBuf = @splat(null);
    var n: usize = 0;
    const head = [_][*:0]const u8{
        wget_bin.ptr, "-q", "-T", "30", "-t", "1", "--max-redirect=0",
    };
    for (head) |a| {
        argv[n] = a;
        n += 1;
    }
    if (https_only) {
        argv[n] = "--https-only";
        n += 1;
    }
    const tail = [_][*:0]const u8{ "-O", dest_z, "--", url_z };
    for (tail) |a| {
        argv[n] = a;
        n += 1;
    }
    return argv;
}

/// Builds a hardened `curl` argv enforcing HTTPS-only, zero redirects, and
/// stall-aware timeouts suitable for multi-hundred-MiB ISO downloads.
pub fn buildCurlArgv(
    curl_bin: [:0]const u8,
    dest_z: [*:0]const u8,
    url_z: [*:0]const u8,
    https_only: bool,
) CurlArgvBuf {
    var argv: CurlArgvBuf = @splat(null);
    var n: usize = 0;
    const proto: [*:0]const u8 = if (https_only) "=https" else "=http,https";
    const items = [_][*:0]const u8{
        curl_bin.ptr,
        "-fsS",
        "--proto",
        proto,
        "--proto-redir",
        proto,
        "--max-redirs",
        "0",
        "--connect-timeout",
        "15",
        "--speed-limit",
        "1024",
        "--speed-time",
        "30",
        "--max-time",
        "1800",
        "-o",
        dest_z,
        "--",
        url_z,
    };
    for (items) |a| {
        argv[n] = a;
        n += 1;
    }
    return argv;
}

fn copyFileUrlNoFollow(local_src: []const u8, dest_z: [*:0]const u8) !void {
    const dest_slice = std.mem.span(dest_z);
    if (std.mem.eql(u8, local_src, dest_slice)) return;
    const src_fd = try openRegularFileNoFollowStrict(
        local_src,
        common.MAX_MEDIA_FILE_SIZE,
    );
    defer _ = linux.close(src_fd);

    const wflags: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .TRUNC = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const dst_rc = linux.open(dest_z, wflags, 0o600);
    const dst_s: isize = @bitCast(dst_rc);
    if (dst_s < 0) {
        return if (linux.errno(dst_rc) == .LOOP)
            error.SymlinkNotAllowed
        else
            error.WriteFailed;
    }
    const dst_fd: i32 = @intCast(dst_s);
    defer _ = linux.close(dst_fd);

    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(
        linux.statx(dst_fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st),
    );
    if (sx < 0 or !st.mask.TYPE or
        !linux.S.ISREG(@as(linux.mode_t, st.mode)))
    {
        return error.NotRegularFile;
    }
    try copyFdBounded(src_fd, dst_fd, common.MAX_MEDIA_FILE_SIZE);
    _ = linux.fsync(dst_fd);
}

fn fetchRemoteWithPolicy(
    url: []const u8,
    dest_z: [*:0]const u8,
    allow_insecure_http: bool,
) !void {
    if (!catalog.hasSafeUrlChars(url)) return error.InvalidUrl;
    var url_z_buf: [URL_Z_BYTES]u8 = undefined;
    const url_z = common.toPathZ(url, &url_z_buf) orelse
        return error.InvalidUrl;

    if (std.mem.startsWith(u8, url, "file://")) {
        if (!catalog.isValidFileUrl(url)) return error.InvalidUrl;
        return copyFileUrlNoFollow(url["file://".len..], dest_z);
    }

    const is_https = catalog.isValidHttpsUrl(url);
    const is_http = std.mem.startsWith(u8, url, "http://") and url.len > 7;
    if (!is_https and !(allow_insecure_http and is_http)) {
        return error.InsecureUrl;
    }

    // Prefer `curl` first (consistent `--proto`/`--max-redirs` on BusyBox
    // images), then fall back to verified non-BusyBox GNU `wget`.
    if (findUsableBin(
        &.{ sysconfig.CURL_BIN, sysconfig.CURL_LOCAL_BIN },
        false,
    )) |curl_bin| {
        const curl_argv = buildCurlArgv(curl_bin, dest_z, url_z.ptr, is_https);
        const curl_rc = common.runSubprocess(&curl_argv);
        if (curl_rc == 0) return;
        if (curl_rc >= 128) return error.Interrupted;
    }

    if (findUsableBin(
        &.{ sysconfig.WGET_LOCAL_BIN, sysconfig.WGET_BIN },
        true,
    )) |wget_bin| {
        const wget_argv = buildWgetArgv(wget_bin, dest_z, url_z.ptr, is_https);
        const wget_rc = common.runSubprocess(&wget_argv);
        if (wget_rc == 0) return;
        if (wget_rc >= 128) return error.Interrupted;
    }

    return error.DownloadFailed;
}

/// Downloads a remote artifact over HTTPS-only (no redirects) or copies from
/// a validated `file:///` path. Plaintext `http://` is always rejected.
pub fn fetchRemoteFile(url: []const u8, dest_z: [*:0]const u8) !void {
    return fetchRemoteWithPolicy(url, dest_z, false);
}

/// Dev-only HTTP fetch gated strictly by explicit operator opt-in (e.g.
/// `diosix.allow_insecure_boot_server=1` for air-gapped QEMU HIL).
pub fn fetchDevBootServerHttp(url: []const u8, dest_z: [*:0]const u8) !void {
    return fetchRemoteWithPolicy(url, dest_z, true);
}

pub const Http200Init = struct {
    body: []const u8,
    content_length: usize,
};

pub fn parseHttp200Headers(hdr: []const u8) !usize {
    const le = std.mem.indexOf(u8, hdr, "\r\n") orelse hdr.len;
    if (!std.mem.startsWith(u8, hdr[0..le], "HTTP/1.1 200 ")) {
        return error.UpstreamFailed;
    }
    var cl_opt: ?usize = null;
    var lines = std.mem.splitSequence(u8, hdr, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (std.mem.indexOfAny(u8, line, "\r\n") != null) {
            return error.InvalidHttpResponse;
        }
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse
            return error.InvalidHttpResponse;
        const name = line[0..colon];
        if (name.len == 0 or name[name.len - 1] == ' ' or
            name[name.len - 1] == '\t')
        {
            return error.InvalidHttpResponse;
        }
        if (std.ascii.eqlIgnoreCase(name, "Transfer-Encoding")) {
            return error.UnsupportedTransferEncoding;
        }
        if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            if (cl_opt != null) return error.InvalidHttpResponse;
            const val = common.trimWhitespace(line[colon + 1 ..]);
            if (val.len == 0) return error.InvalidHttpResponse;
            for (val) |c| {
                if (!std.ascii.isDigit(c)) return error.InvalidHttpResponse;
            }
            const parsed = std.fmt.parseInt(usize, val, 10) catch
                return error.InvalidImageSize;
            if (parsed < 4 or parsed > common.MAX_ELF_FILE_SIZE) {
                return error.InvalidImageSize;
            }
            cl_opt = parsed;
        }
    }
    return cl_opt orelse error.MissingContentLength;
}

pub fn readHttp200InitialBody(sfd: i32, hbuf: *[4096]u8) !Http200Init {
    var hlen: usize = 0;
    while (hlen < hbuf.len) {
        const rr: isize = @bitCast(linux.recvfrom(
            sfd,
            hbuf[hlen..].ptr,
            hbuf.len - hlen,
            0,
            null,
            null,
        ));
        if (rr == E_INTR) continue;
        if (rr <= 0) return error.InvalidHttpResponse;
        hlen += @intCast(rr);
        if (std.mem.indexOf(u8, hbuf[0..hlen], "\r\n\r\n")) |sep| {
            const cl = try parseHttp200Headers(hbuf[0..sep]);
            const body = hbuf[sep + 4 .. hlen];
            if (body.len > cl) return error.InvalidImageSize;
            return .{ .body = body, .content_length = cl };
        }
    }
    return error.InvalidHttpResponse;
}

/// Streams `/v1/images/diosix-node.elf` from parent `:8080` into a root-owned
/// `0644` file under `images_dir` with mandatory `Content-Length`, ELF magic,
/// and pinned SHA-384 checks (failing closed on null/mismatch/truncation).
pub fn fetchAndStageStewardNodeImage(
    parent_ip: u32,
    images_dir: []const u8,
    expected_sha384_opt: ?[]const u8,
) !void {
    if (import_mod.isAgentWritablePath(images_dir)) {
        return error.UntrustedImagePath;
    }
    const expected_sha384 = expected_sha384_opt orelse
        return error.MissingExpectedDigest;
    if (!catalog.isValidSha384Hex(expected_sha384)) {
        return error.InvalidExpectedDigest;
    }
    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const sfd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (sfd_s < 0) return error.SocketFailed;
    const sfd: i32 = @intCast(sfd_s);
    defer _ = linux.close(sfd);
    net_http.setSocketTimeouts(sfd, 30);

    var sa = linux.sockaddr.in{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, sysconfig.DEFAULT_PKG_PORT),
        .addr = parent_ip,
        .zero = @splat(0),
    };
    if (@as(isize, @bitCast(
        linux.connect(sfd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)),
    )) < 0) return error.ConnectFailed;

    var ip_b: [16]u8 = undefined;
    var req_b: [192]u8 = undefined;
    const req = std.fmt.bufPrint(
        &req_b,
        "GET /v1/images/diosix-node.elf HTTP/1.1\r\nHost: {s}:{d}\r\n" ++
            "Connection: close\r\n\r\n",
        .{ net_http.formatIpv4(parent_ip, &ip_b), sysconfig.DEFAULT_PKG_PORT },
    ) catch return error.WriteFailed;
    try net_http.writeAllFd(sfd, req);

    var hbuf: [4096]u8 = undefined;
    const init = try readHttp200InitialBody(sfd, &hbuf);
    var pending = init.body;
    const expected_len = init.content_length;

    var tbuf: [64]u8 = undefined;
    const tmp = try import_mod.openStagedImageTemp(images_dir, &tbuf);
    defer _ = linux.close(tmp.dfd);
    defer _ = linux.close(tmp.wfd);
    errdefer _ = linux.unlinkat(tmp.dfd, tmp.tmp_z.ptr, 0);

    var hasher = std.crypto.hash.sha2.Sha384.init(.{});
    var magic: [4]u8 = undefined;
    var total: usize = 0;
    var chunk: [8192]u8 = undefined;
    while (true) {
        var data: []const u8 = pending;
        if (pending.len > 0) {
            pending = "";
        } else {
            const rr: isize = @bitCast(
                linux.recvfrom(sfd, &chunk, chunk.len, 0, null, null),
            );
            if (rr == E_INTR) continue;
            if (rr < 0) return error.ReadFailed;
            if (rr == 0) break;
            data = chunk[0..@intCast(rr)];
        }
        if (data.len > expected_len -| total) {
            return error.InvalidImageSize;
        }
        if (total < 4) {
            const need: usize = @min(4 - total, data.len);
            @memcpy(magic[total .. total + need], data[0..need]);
        }
        hasher.update(data);
        try net_http.writeAllFd(tmp.wfd, data);
        total += data.len;
    }
    if (total != expected_len) return error.TruncatedResponse;
    if (total < 4 or !std.mem.eql(u8, &magic, "\x7fELF")) {
        return error.InvalidElfHeader;
    }
    var dig: [48]u8 = undefined;
    hasher.final(&dig);
    try import_mod.verifySha384DigestHex(dig, expected_sha384);
    try import_mod.commitStagedImageTemp(tmp, "diosix-node.elf");
}

test "image/fetch: DSX-018 HTTPS-only, BusyBox check, timeouts & O_NOFOLLOW" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const Helper = struct {
        fn has(argv: []const ?[*:0]const u8, needle: []const u8) bool {
            for (argv) |item| {
                const ptr = item orelse break;
                if (std.mem.eql(u8, std.mem.span(ptr), needle)) return true;
            }
            return false;
        }
    };
    try t.expectError(
        error.InsecureUrl,
        fetchRemoteFile("http://insecure.example/a.iso", "/tmp/out"),
    );
    try t.expectError(
        error.InvalidUrl,
        fetchRemoteFile("file:///var/lib/diosix/../etc/passwd", "/tmp/out"),
    );
    const w = buildWgetArgv("/usr/bin/wget", "/tmp/o", "https://a/b", true);
    try t.expect(Helper.has(&w, "--https-only"));
    try t.expect(Helper.has(&w, "--max-redirect=0"));
    try t.expect(Helper.has(&w, "--"));
    const c = buildCurlArgv("/usr/bin/curl", "/tmp/o", "https://a/b", true);
    try t.expect(Helper.has(&c, "=https"));
    try t.expect(Helper.has(&c, "--max-redirs"));
    try t.expect(Helper.has(&c, "0"));
    try t.expect(Helper.has(&c, "--speed-time"));
    try t.expect(Helper.has(&c, "1800"));
    try t.expect(!Helper.has(&c, "-fsSL"));
    try t.expect(!isBusyBoxSymlink("/nonexistent/wget"));

    // file:/// MUST refuse symlink sources via O_NOFOLLOW.
    const reg_p = "/tmp/diosix-fetch-reg.bin";
    const sym_p = "/tmp/diosix-fetch-sym.bin";
    const dst_p = "/tmp/diosix-fetch-dst.bin";
    _ = linux.unlink(reg_p);
    _ = linux.unlink(sym_p);
    _ = linux.unlink(dst_p);
    defer {
        _ = linux.unlink(reg_p);
        _ = linux.unlink(sym_p);
        _ = linux.unlink(dst_p);
    }
    try common.writePrivateFile(reg_p, "OK-BYTES");
    _ = linux.symlink(reg_p, sym_p);
    try t.expectError(
        error.SymlinkNotAllowed,
        fetchRemoteFile("file://" ++ sym_p, dst_p),
    );
    try fetchRemoteFile("file://" ++ reg_p, dst_p);
    const copied = try common.readBinaryFile(dst_p, 64);
    defer common.unmapBinaryFile(copied);
    try t.expectEqualStrings("OK-BYTES", copied);

    try t.expectEqual(
        @as(usize, 1024),
        try parseHttp200Headers("HTTP/1.1 200 OK\r\nContent-Length: 1024"),
    );
    try t.expectError(
        error.MissingContentLength,
        parseHttp200Headers("HTTP/1.1 200 OK\r\nContent-Type: text/plain"),
    );
    try t.expectError(
        error.UnsupportedTransferEncoding,
        parseHttp200Headers(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
        ),
    );
    try t.expectError(
        error.InvalidHttpResponse,
        parseHttp200Headers(
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 10",
        ),
    );
    try t.expectError(
        error.InvalidImageSize,
        parseHttp200Headers("HTTP/1.1 200 OK\r\nContent-Length: 2"),
    );
}
