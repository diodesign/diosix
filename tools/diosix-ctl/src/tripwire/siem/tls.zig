// TLS 1.3 Webhook & RFC 5425 Syslog Transports for SIEM Export.
//
// Avoids BusyBox `wget` GNU-flag breakage by preferring `curl`, then verified
// GNU `wget`, then `openssl s_client -tls1_3` piped over stdin/stdout.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const models_validate = @import("../../agent/admin/models/validate.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const pipe = @import("pipe.zig");

const OPENSSL_BINS = [_][:0]const u8{
    "/usr/bin/openssl", "/bin/openssl", "/usr/local/bin/openssl",
};
pub const TLS_CMD_TIMEOUT_MS: i64 = 15_000;
pub const runPipedTlsCommandWithTimeout = pipe.runPipedTlsCommandWithTimeout;

fn isBusyBoxSymlink(path: [:0]const u8) bool {
    var target: [256]u8 = undefined;
    const rc: isize = @bitCast(linux.readlink(path.ptr, &target, target.len));
    return rc > 0 and
        std.mem.indexOf(u8, target[0..@intCast(rc)], "busybox") != null;
}

fn findNonBusyboxBin(cands: []const [:0]const u8) ?[:0]const u8 {
    for (cands) |c| {
        if (common.fileExistsPath(c.ptr) and !isBusyBoxSymlink(c)) return c;
    }
    return null;
}

const TlsPeerSpec = struct {
    is_ip: bool,
    needs_brackets: bool = false,
    verify_val: []const u8,
};

fn classifyTlsPeer(host: []const u8) !TlsPeerSpec {
    if (host.len == 0 or host[0] == '-' or net_http.hasControlOrCrlf(host))
        return error.InvalidSinkUrl;
    if (host[0] == '[') {
        if (host.len < 3 or host[host.len - 1] != ']')
            return error.InvalidSinkUrl;
        const bare = host[1 .. host.len - 1];
        if (models_validate.parseIpv6Bytes(bare) == null)
            return error.InvalidSinkUrl;
        return .{ .is_ip = true, .verify_val = bare };
    }
    if (ssh.parseIpv4(host) != null)
        return .{ .is_ip = true, .verify_val = host };
    if (std.mem.indexOfScalar(u8, host, ':') != null) {
        if (models_validate.parseIpv6Bytes(host) == null)
            return error.InvalidSinkUrl;
        return .{ .is_ip = true, .needs_brackets = true, .verify_val = host };
    }
    for (host) |c| {
        if (c <= 0x20 or c >= 0x7f or c == '[' or c == ']' or c == '/')
            return error.InvalidSinkUrl;
    }
    return .{ .is_ip = false, .verify_val = host };
}

pub const OpenSslArgv = struct {
    conn_z: [:0]u8,
    verify_z: [:0]u8,
    argv: [16:null]?[*:0]const u8 = @splat(null),
    len: usize = 0,

    pub fn deinit(self: *OpenSslArgv, a: std.mem.Allocator) void {
        a.free(self.conn_z);
        a.free(self.verify_z);
    }

    pub fn slice(self: *const OpenSslArgv) [*:null]const ?[*:0]const u8 {
        return &self.argv;
    }

    fn push(self: *OpenSslArgv, items: []const [*:0]const u8) void {
        for (items) |it| {
            self.argv[self.len] = it;
            self.len += 1;
        }
    }
};

/// Builds `openssl s_client` argv with strict TLS 1.3, optional pinned
/// connect IP (`-connect <ip>:<port>`), and SAN hostname or IP verification.
pub fn buildOpenSslClientArgsWithConnect(
    alloc: std.mem.Allocator,
    bin: [:0]const u8,
    host: []const u8,
    connect_ip: ?[]const u8,
    connect_is_ipv6: bool,
    port: u16,
    ign_eof: bool,
) !OpenSslArgv {
    const peer = try classifyTlsPeer(host);
    const conn_z = if (connect_ip) |cip| blk: {
        if (cip.len == 0 or net_http.hasControlOrCrlf(cip)) {
            return error.InvalidSinkUrl;
        }
        break :blk if (connect_is_ipv6)
            try alloc.printSentinel("[{s}]:{d}", .{ cip, port }, 0)
        else
            try alloc.printSentinel("{s}:{d}", .{ cip, port }, 0);
    } else if (peer.needs_brackets)
        try alloc.printSentinel("[{s}]:{d}", .{ host, port }, 0)
    else
        try alloc.printSentinel("{s}:{d}", .{ host, port }, 0);
    errdefer alloc.free(conn_z);
    const verify_z = try alloc.printSentinel("{s}", .{peer.verify_val}, 0);
    errdefer alloc.free(verify_z);

    var res = OpenSslArgv{ .conn_z = conn_z, .verify_z = verify_z };
    res.push(&.{ bin.ptr, "s_client", "-quiet" });
    if (ign_eof) res.push(&.{"-ign_eof"});
    res.push(&.{ "-verify_return_error", "-tls1_3", "-connect", conn_z.ptr });
    if (peer.is_ip) {
        res.push(&.{ "-verify_ip", verify_z.ptr });
    } else {
        res.push(&.{
            "-verify_hostname", verify_z.ptr,
            "-servername",      verify_z.ptr,
        });
    }
    res.argv[res.len] = null;
    return res;
}

pub fn buildOpenSslClientArgs(
    alloc: std.mem.Allocator,
    bin: [:0]const u8,
    host: []const u8,
    port: u16,
    ign_eof: bool,
) !OpenSslArgv {
    return buildOpenSslClientArgsWithConnect(
        alloc,
        bin,
        host,
        null,
        false,
        port,
        ign_eof,
    );
}

/// Sends a single RFC 5425 octet-counted TLS 1.3 syslog frame (`<len> <msg>`).
pub fn sendSyslogTls(
    alloc: std.mem.Allocator,
    host: []const u8,
    pinned_ip: []const u8,
    pinned_is_ipv6: bool,
    port: u16,
    line: []const u8,
) !void {
    const bin = findNonBusyboxBin(&OPENSSL_BINS) orelse
        return error.TlsClientUnavailable;
    var ossl = try buildOpenSslClientArgsWithConnect(
        alloc,
        bin,
        host,
        pinned_ip,
        pinned_is_ipv6,
        port,
        false,
    );
    defer ossl.deinit(alloc);
    const frame = try alloc.print("{d} {s}", .{ line.len, line });
    defer alloc.free(frame);
    _ = try runPipedTlsCommandWithTimeout(
        ossl.slice(),
        frame,
        null,
        TLS_CMD_TIMEOUT_MS,
    );
}

fn postHttpsViaOpenSsl(
    alloc: std.mem.Allocator,
    host: []const u8,
    pinned_ip: []const u8,
    pinned_is_ipv6: bool,
    port: u16,
    path: []const u8,
    sig_hex: *const [96]u8,
    body_json: []const u8,
) !void {
    const bin = findNonBusyboxBin(&OPENSSL_BINS) orelse
        return error.TlsClientUnavailable;
    var ossl = try buildOpenSslClientArgsWithConnect(
        alloc,
        bin,
        host,
        pinned_ip,
        pinned_is_ipv6,
        port,
        true,
    );
    defer ossl.deinit(alloc);
    const req = try alloc.print(
        "POST {s} HTTP/1.1\r\nHost: {s}:{d}\r\n" ++
            "Content-Type: application/json\r\n" ++
            "X-Diosix-Signature-384: sha384={s}\r\n" ++
            "Content-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ path, host, port, sig_hex.*, body_json.len, body_json },
    );
    defer {
        std.crypto.secureZero(u8, req);
        alloc.free(req);
    }
    var rbuf: [512]u8 = undefined;
    const n = try runPipedTlsCommandWithTimeout(
        ossl.slice(),
        req,
        &rbuf,
        TLS_CMD_TIMEOUT_MS,
    );
    if (n == 0) return error.WebhookEmptyResponse;
    const sp = std.mem.indexOfScalar(u8, rbuf[0..n], ' ') orelse
        return error.WebhookBadResponse;
    if (n < sp + 4 or rbuf[sp + 1] != '2') return error.WebhookHttpRejected;
}

pub fn formatCurlResolveAlloc(
    alloc: std.mem.Allocator,
    host: []const u8,
    port: u16,
    pinned_ip: []const u8,
    pinned_is_ipv6: bool,
) ![:0]u8 {
    return if (pinned_is_ipv6)
        alloc.printSentinel("{s}:{d}:[{s}]", .{ host, port, pinned_ip }, 0)
    else
        alloc.printSentinel("{s}:{d}:{s}", .{ host, port, pinned_ip }, 0);
}

pub fn buildGnuWgetWebhookArgv(
    wget_bin: [:0]const u8,
    cfg_arg: [:0]const u8,
    post_arg: [:0]const u8,
    url_z: [:0]const u8,
) [15:null]?[*:0]const u8 {
    return .{
        wget_bin.ptr,                "-q",
        "-T",                        "15",
        "-t",                        "1",
        "--max-redirect=0",          "--https-only",
        "--secure-protocol=TLSv1_3", cfg_arg.ptr,
        post_arg.ptr,                "-O",
        "/dev/null",                 "--",
    } ++ .{url_z.ptr};
}

/// Posts an HMAC-SHA384 signed JSON batch over TLS 1.3 using `curl --resolve`,
/// `openssl s_client -connect` (IP-pinned for DNS), or GNU `wget` TLS 1.3.
pub fn postHttpsWebhook(
    alloc: std.mem.Allocator,
    host: []const u8,
    pinned_ip: []const u8,
    pinned_is_ipv6: bool,
    is_ip_literal: bool,
    port: u16,
    path: []const u8,
    url: []const u8,
    sig_hex: *const [96]u8,
    body_json: []const u8,
) !void {
    if (net_http.hasControlOrCrlf(url)) return error.InvalidSinkUrl;
    const curl_bin = findNonBusyboxBin(&.{
        sysconfig.CURL_LOCAL_BIN, sysconfig.CURL_BIN,
    });
    const ossl_bin = if (curl_bin == null)
        findNonBusyboxBin(&OPENSSL_BINS)
    else
        null;
    const gnu_wget = if (curl_bin == null and (is_ip_literal or
        ossl_bin == null))
        findNonBusyboxBin(&.{ sysconfig.WGET_LOCAL_BIN, sysconfig.WGET_BIN })
    else
        null;
    if (curl_bin == null and gnu_wget == null) {
        return postHttpsViaOpenSsl(
            alloc,
            host,
            pinned_ip,
            pinned_is_ipv6,
            port,
            path,
            sig_hex,
            body_json,
        );
    }
    common.ensurePrivateDir(sysconfig.TRIPWIRE_DIR);
    var rnd: [16]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var tag: [32]u8 = undefined;
    _ = common.bytesToHex(&rnd, &tag);
    const dir = sysconfig.TRIPWIRE_DIR;
    const cz = try alloc.printSentinel("{s}/siem-{s}.cfg", .{ dir, tag }, 0);
    defer alloc.free(cz);
    const rz = try alloc.printSentinel("{s}/siem-{s}.req", .{ dir, tag }, 0);
    defer alloc.free(rz);
    var uz_b: [512]u8 = undefined;
    const uz = common.toPathZ(url, &uz_b) orelse return error.InvalidSinkUrl;
    defer {
        _ = linux.unlink(cz.ptr);
        _ = linux.unlink(rz.ptr);
    }
    try common.writePrivateFile(rz, body_json);
    const cfg = if (curl_bin != null) try alloc.print(
        "header = \"Content-Type: application/json\"\n" ++
            "header = \"X-Diosix-Signature-384: sha384={s}\"\n",
        .{sig_hex.*},
    ) else try alloc.print(
        "check_certificate = on\nmax_redirect = 0\n" ++
            "header = Content-Type: application/json\n" ++
            "header = X-Diosix-Signature-384: sha384={s}\n",
        .{sig_hex.*},
    );
    defer {
        std.crypto.secureZero(u8, cfg);
        alloc.free(cfg);
    }
    try common.writePrivateFile(cz, cfg);
    if (curl_bin) |cb| {
        const darg = try alloc.printSentinel("@{s}", .{rz}, 0);
        defer alloc.free(darg);
        var res_arg_opt: ?[:0]u8 = null;
        defer if (res_arg_opt) |ra| alloc.free(ra);
        var argv: [24:null]?[*:0]const u8 = @splat(null);
        const base = [_][*:0]const u8{
            cb.ptr,       "-sS",               "--fail",
            "--proto",    "=https",            "--proto-redir",
            "=https",     "--max-redirs",      "0",
            "--tlsv1.3",  "--connect-timeout", "10",
            "--max-time", "15",                "-K",
            cz.ptr,       "--data-binary",     darg.ptr,
        };
        var n: usize = 0;
        for (base) |b| {
            argv[n] = b;
            n += 1;
        }
        if (!is_ip_literal) {
            const ra = try formatCurlResolveAlloc(
                alloc,
                host,
                port,
                pinned_ip,
                pinned_is_ipv6,
            );
            res_arg_opt = ra;
            argv[n] = "--resolve";
            argv[n + 1] = ra.ptr;
            n += 2;
        }
        argv[n] = "--";
        argv[n + 1] = uz.ptr;
        if (common.runSubprocess(&argv) != 0) return error.WebhookHttpsFailed;
        return;
    }
    const wc = try alloc.printSentinel("--config={s}", .{cz}, 0);
    defer alloc.free(wc);
    const wp = try alloc.printSentinel("--post-file={s}", .{rz}, 0);
    defer alloc.free(wp);
    const argv = buildGnuWgetWebhookArgv(gnu_wget.?, wc, wp, uz);
    if (common.runSubprocess(&argv) != 0) return error.WebhookHttpsFailed;
}

fn argvHas(o: *const OpenSslArgv, fl: []const u8, val: ?[]const u8) bool {
    for (o.argv[0..o.len], 0..) |it, i| {
        if (!std.mem.eql(u8, std.mem.span(it.?), fl)) continue;
        const v = val orelse return true;
        if (i + 1 < o.len and
            std.mem.eql(u8, std.mem.span(o.argv[i + 1].?), v)) return true;
    }
    return false;
}

test "tripwire/siem/tls: DSX-086 verify_hostname/ip, pinning & wget TLS 1.3" {
    _ = pipe;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a = t.allocator;
    const bin: [:0]const u8 = "/usr/bin/openssl";
    try t.expect(!isBusyBoxSymlink("/nonexistent/wget"));
    var d = try buildOpenSslClientArgs(a, bin, "s.ex", 6514, false);
    defer d.deinit(a);
    try t.expect(argvHas(&d, "-verify_return_error", null) and
        argvHas(&d, "-verify_hostname", "s.ex") and
        argvHas(&d, "-servername", "s.ex") and
        argvHas(&d, "-connect", "s.ex:6514"));
    var v4 = try buildOpenSslClientArgs(a, bin, "198.51.100.1", 443, true);
    defer v4.deinit(a);
    try t.expect(argvHas(&v4, "-ign_eof", null) and
        argvHas(&v4, "-verify_ip", "198.51.100.1") and
        !argvHas(&v4, "-servername", null) and
        !argvHas(&v4, "-verify_hostname", null));
    const ip6 = "[2606:4700:4700::1111]";
    var v6 = try buildOpenSslClientArgs(a, bin, ip6, 443, true);
    defer v6.deinit(a);
    try t.expect(argvHas(&v6, "-verify_ip", "2606:4700:4700::1111") and
        argvHas(&v6, "-connect", "[2606:4700:4700::1111]:443") and
        !argvHas(&v6, "-servername", null));
    var pin = try buildOpenSslClientArgsWithConnect(
        a,
        bin,
        "siem.ex",
        "198.51.100.77",
        false,
        6514,
        false,
    );
    defer pin.deinit(a);
    try t.expect(argvHas(&pin, "-connect", "198.51.100.77:6514") and
        argvHas(&pin, "-verify_hostname", "siem.ex") and
        argvHas(&pin, "-servername", "siem.ex"));
    const cr = try formatCurlResolveAlloc(
        a,
        "siem.ex",
        443,
        "198.51.100.77",
        false,
    );
    defer a.free(cr);
    try t.expectEqualStrings("siem.ex:443:198.51.100.77", cr);
    const wg = buildGnuWgetWebhookArgv(
        "/usr/bin/wget",
        "--config=/tmp/c",
        "--post-file=/tmp/p",
        "https://siem.ex/h",
    );
    var saw_tls13 = false;
    for (wg) |it| {
        const ptr = it orelse break;
        if (std.mem.eql(u8, std.mem.span(ptr), "--secure-protocol=TLSv1_3")) {
            saw_tls13 = true;
        }
    }
    try t.expect(saw_tls13);
    try t.expectError(
        error.InvalidSinkUrl,
        buildOpenSslClientArgs(a, bin, "-evil", 443, false),
    );
}
