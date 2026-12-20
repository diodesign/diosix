// Hardened HTTPS-Only Remote Artifact Fetcher (`wget` / `curl`) (DSX-018).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");

/// `catalog.isValidUrl` caps a URL at `MAX_URL_LEN` bytes; one more holds the
/// NUL terminator, so any validated URL fits.
const URL_Z_BYTES: usize = catalog.MAX_URL_LEN + 1;

pub const WgetArgvBuf = [13:null]?[*:0]const u8;
pub const CurlArgvBuf = [16:null]?[*:0]const u8;

/// Builds a hardened HTTPS-only `wget` argv with zero redirects (DSX-018).
pub fn buildWgetArgv(
    wget_bin: [:0]const u8,
    dest_z: [*:0]const u8,
    url_z: [*:0]const u8,
    https_only: bool,
) WgetArgvBuf {
    var argv: WgetArgvBuf = @splat(null);
    var n: usize = 0;
    const head = [_][*:0]const u8{
        wget_bin.ptr, "-q", "-T", "5", "-t", "1", "--max-redirect=0",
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

/// Builds a hardened `curl` argv enforcing HTTPS-only and zero redirects.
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
        "5",
        "--max-time",
        "30",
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
        const local_src = url["file://".len..];
        const dest_slice = std.mem.span(dest_z);
        if (std.mem.eql(u8, local_src, dest_slice)) return;
        const content = try common.readBinaryFile(
            local_src,
            common.MAX_ELF_FILE_SIZE * 4,
        );
        defer common.unmapBinaryFile(content);
        try common.writeFile(dest_slice, content);
        return;
    }

    const is_https = catalog.isValidHttpsUrl(url);
    const is_http = std.mem.startsWith(u8, url, "http://") and url.len > 7;
    if (!is_https and !(allow_insecure_http and is_http)) {
        return error.InsecureUrl;
    }

    const wget_bin = sysconfig.resolveBin(
        sysconfig.WGET_LOCAL_BIN,
        sysconfig.WGET_BIN,
    );
    const wget_argv = buildWgetArgv(wget_bin, dest_z, url_z.ptr, is_https);
    const wget_rc = common.runSubprocess(&wget_argv);
    if (wget_rc == 0) return;
    if (wget_rc >= 128) return error.Interrupted;

    const curl_bin = sysconfig.resolveBin(
        sysconfig.CURL_BIN,
        sysconfig.CURL_LOCAL_BIN,
    );
    const curl_argv = buildCurlArgv(curl_bin, dest_z, url_z.ptr, is_https);
    const curl_rc = common.runSubprocess(&curl_argv);
    if (curl_rc == 0) return;
    if (curl_rc >= 128) return error.Interrupted;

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

fn argvContains(argv: []const ?[*:0]const u8, needle: []const u8) bool {
    for (argv) |item| {
        const ptr = item orelse break;
        if (std.mem.eql(u8, std.mem.span(ptr), needle)) return true;
    }
    return false;
}

test "image/fetch: DSX-018 HTTPS-only and zero-redirect argv hardening" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectError(
        error.InsecureUrl,
        fetchRemoteFile("http://insecure.example/a.iso", "/tmp/out"),
    );
    try t.expectError(
        error.InvalidUrl,
        fetchRemoteFile("file:///var/lib/diosix/../etc/passwd", "/tmp/out"),
    );
    const w = buildWgetArgv("/usr/bin/wget", "/tmp/o", "https://a/b", true);
    try t.expect(argvContains(&w, "--https-only"));
    try t.expect(argvContains(&w, "--max-redirect=0"));
    try t.expect(argvContains(&w, "--"));
    const c = buildCurlArgv("/usr/bin/curl", "/tmp/o", "https://a/b", true);
    try t.expect(argvContains(&c, "=https"));
    try t.expect(argvContains(&c, "--max-redirs"));
    try t.expect(argvContains(&c, "0"));
    try t.expect(!argvContains(&c, "-fsSL"));
}
