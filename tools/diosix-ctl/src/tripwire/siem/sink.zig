// SIEM Transport Sinks: O_NOFOLLOW File, RFC 5425 TLS Syslog & HMAC-SHA384.
//
// Enforces TLS (`https://` / `tls://`) by default, blocks SSRF against IMDS,
// bridge subnets, and loopback, and scrubs HMAC secrets after signing.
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
pub const tls = @import("tls.zig");

const SinkScheme = enum { file, http, https, tls, udp, tcp };

pub const SinkUrl = struct {
    scheme: []const u8,
    host: []const u8,
    port: u16,
    path: []const u8,
};

pub fn parseSinkUrl(raw: []const u8) !SinkUrl {
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len == 0) return error.InvalidSinkUrl;
    for (trimmed) |c| {
        if (c <= 0x20 or c >= 0x7f) return error.InvalidSinkUrl;
    }
    if (std.mem.startsWith(u8, trimmed, "file://")) {
        const p = trimmed["file://".len..];
        if (p.len == 0) return error.InvalidSinkUrl;
        return .{ .scheme = "file", .host = "", .port = 0, .path = p };
    }
    if (trimmed[0] == '/') {
        return .{ .scheme = "file", .host = "", .port = 0, .path = trimmed };
    }

    const sep = std.mem.indexOf(u8, trimmed, "://") orelse
        return error.InvalidSinkUrl;
    const scheme = trimmed[0..sep];
    const sch = std.meta.stringToEnum(SinkScheme, scheme) orelse
        return error.UnsupportedSinkScheme;
    if (sch == .file) return error.InvalidSinkUrl;
    const rest = trimmed[sep + 3 ..];
    if (rest.len == 0) return error.InvalidSinkUrl;

    const slash = std.mem.indexOfScalar(u8, rest, '/');
    const auth = if (slash) |si| rest[0..si] else rest;
    const path = if (slash) |si| rest[si..] else "/";
    if (auth.len == 0 or std.mem.indexOfAny(u8, auth, "@?#") != null) {
        return error.InvalidSinkUrl;
    }

    var host: []const u8 = auth;
    var port_str: ?[]const u8 = null;
    if (auth[0] == '[') {
        const rb = std.mem.indexOfScalar(u8, auth, ']') orelse
            return error.InvalidSinkUrl;
        if (rb <= 1) return error.InvalidSinkUrl;
        host = auth[0 .. rb + 1];
        if (rb + 1 < auth.len) {
            if (auth[rb + 1] != ':') return error.InvalidSinkUrl;
            port_str = auth[rb + 2 ..];
            if (port_str.?.len == 0) return error.InvalidSinkUrl;
        }
    } else {
        if (std.mem.indexOfAny(u8, auth, "[]") != null) {
            return error.InvalidSinkUrl;
        }
        if (std.mem.indexOfScalar(u8, auth, ':')) |ci| {
            if (std.mem.indexOfScalar(u8, auth[ci + 1 ..], ':') != null) {
                return error.InvalidSinkUrl;
            }
            host = auth[0..ci];
            port_str = auth[ci + 1 ..];
            if (port_str.?.len == 0) return error.InvalidSinkUrl;
        }
    }
    if (host.len == 0) return error.InvalidSinkUrl;

    const def_port: u16 = switch (sch) {
        .https => 443,
        .http => 80,
        .tls => 6514,
        .udp, .tcp => 514,
        .file => unreachable,
    };
    const port: u16 = if (port_str) |ps|
        std.fmt.parseInt(u16, ps, 10) catch return error.InvalidSinkUrl
    else
        def_port;
    if (port == 0) return error.InvalidSinkUrl;
    return .{ .scheme = scheme, .host = host, .port = port, .path = path };
}

pub fn resolveSinkIpv4Be(host: []const u8) ?u32 {
    if (std.ascii.eqlIgnoreCase(host, "localhost")) {
        return @bitCast([4]u8{ 127, 0, 0, 1 });
    }
    if (ssh.parseIpv4(host)) |ip| return ip;
    const hosts_raw = common.readBinaryFile(
        sysconfig.ETC_HOSTS_PATH,
        65536,
    ) catch return null;
    defer common.unmapBinaryFile(hosts_raw);
    return net_http.parseHostsIpv4(hosts_raw, host);
}

fn isBlockedIpv4Target(ip_be: u32, allow_insecure: bool) bool {
    const b: [4]u8 = @bitCast(ip_be);
    // Unspecified (0/8), link-local/IMDS (169.254/16), multicast (>=224),
    // and default child bridge (10.0.3/24).
    if (b[0] == 0 or b[0] >= 224) return true;
    if (b[0] == 169 and b[1] == 254) return true;
    if (b[0] == 10 and b[1] == 0 and b[2] == 3) return true;
    if (b[0] == 127 and !allow_insecure) return true;

    const sys_cfg = common.loadRuntimeSystemConfig();
    var gw_buf: [32]u8 = undefined;
    const gw_s = std.fmt.bufPrint(&gw_buf, "{s}1", .{
        sys_cfg.subnetPrefix(),
    }) catch return false;
    if (ssh.parseIpv4(gw_s)) |gw_be| {
        const gb: [4]u8 = @bitCast(gw_be);
        if (b[0] == gb[0] and b[1] == gb[1] and b[2] == gb[2]) return true;
    }
    return false;
}

fn isBlockedSinkIpv6(a: *const [16]u8, allow_insecure: bool) bool {
    const z10 = std.mem.allEqual(u8, a[0..10], 0);
    // IPv4-mapped (::ffff:0:0/96) and IPv4-translated (::ffff:0:0:0/96).
    if (z10 and a[10] == 0xff and a[11] == 0xff) {
        return isBlockedIpv4Target(@bitCast(a[12..16].*), allow_insecure);
    }
    if (std.mem.allEqual(u8, a[0..8], 0) and a[8] == 0xff and
        a[9] == 0xff and a[10] == 0 and a[11] == 0)
    {
        return isBlockedIpv4Target(@bitCast(a[12..16].*), allow_insecure);
    }
    // ::/96 (unspecified ::, loopback ::1, deprecated IPv4-compatible).
    if (z10 and a[10] == 0 and a[11] == 0) {
        const lo = std.mem.allEqual(u8, a[12..15], 0) and a[15] == 1;
        return !(lo and allow_insecure);
    }
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48).
    if (a[0] == 0x00 and a[1] == 0x64 and a[2] == 0xff and a[3] == 0x9b) {
        if (std.mem.allEqual(u8, a[4..12], 0)) {
            return isBlockedIpv4Target(@bitCast(a[12..16].*), allow_insecure);
        }
        if (a[4] == 0x00 and a[5] == 0x01) return true;
    }
    // 6to4 (2002::/16) embeds IPv4 in bytes 2..6.
    if (a[0] == 0x20 and a[1] == 0x02 and
        isBlockedIpv4Target(@bitCast(a[2..6].*), allow_insecure)) return true;
    // Link-local (fe80::/10), site-local (fec0::/10), ULA (fc00::/7), mcast.
    if (a[0] == 0xfe and (a[1] & 0x80) != 0) return true;
    if ((a[0] & 0xfe) == 0xfc or a[0] == 0xff) return true;
    return false;
}

/// Validates SIEM sink host & resolved IP against SSRF targets (IMDS,
/// bridge subnets, multicast, and loopback unless `allow_insecure`).
pub fn validateSinkHostSafety(host: []const u8, allow_insecure: bool) !void {
    if (host.len == 0 or net_http.hasControlOrCrlf(host)) {
        return error.InvalidSinkUrl;
    }
    if (std.ascii.eqlIgnoreCase(host, "localhost")) {
        if (!allow_insecure) return error.SinkSsrfBlocked;
        return;
    }
    if (host[0] == '[' or std.mem.indexOfScalar(u8, host, ':') != null) {
        const bare: []const u8 = if (host[0] == '[') blk: {
            if (host.len < 3 or host[host.len - 1] != ']') {
                return error.InvalidSinkUrl;
            }
            break :blk host[1 .. host.len - 1];
        } else host;
        const ip6 = models_validate.parseIpv6Bytes(bare) orelse
            return error.SinkSsrfBlocked;
        if (isBlockedSinkIpv6(&ip6, allow_insecure)) {
            return error.SinkSsrfBlocked;
        }
        return;
    }
    if (resolveSinkIpv4Be(host)) |ip_be| {
        if (isBlockedIpv4Target(ip_be, allow_insecure)) {
            return error.SinkSsrfBlocked;
        }
    }
}

/// Appends `line` + `\n` to a private `0600` regular file using `O_NOFOLLOW`
/// and `statx(AT_EMPTY_PATH)` regular-file verification (`DSX-086`).
pub fn appendLineToFile(path: []const u8, line: []const u8) !void {
    common.ensurePrivateParentDir(path);
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &pbuf) orelse return error.PathTooLong;
    const fd_s: isize = @bitCast(linux.openat(linux.AT.FDCWD, pz.ptr, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    }, 0o600));
    if (fd_s < 0) return error.SinkFileOpenFailed;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(
        linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st),
    );
    if (sx < 0 or !st.mask.TYPE or !linux.S.ISREG(@as(linux.mode_t, st.mode))) {
        return error.SinkNotRegularFile;
    }
    try net_http.writeAllFd(fd, line);
    try net_http.writeAllFd(fd, "\n");
}

fn connectSocketBe(ip_be: u32, port: u16, sock_type: u32) !i32 {
    const fd_s: isize = @bitCast(
        linux.socket(linux.AF.INET, sock_type | linux.SOCK.CLOEXEC, 0),
    );
    if (fd_s < 0) return error.SocketCreateFailed;
    const fd: i32 = @intCast(fd_s);
    errdefer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 5);
    var sa = linux.sockaddr.in{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = ip_be,
        .zero = @splat(0),
    };
    const rc: isize = @bitCast(
        linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)),
    );
    if (rc < 0) return error.SocketConnectFailed;
    return fd;
}

pub fn openTcpSyslogFdWithPolicy(url: []const u8, allow_insecure: bool) !i32 {
    const parsed = try parseSinkUrl(url);
    if (!std.mem.eql(u8, parsed.scheme, "tcp")) {
        return error.UnsupportedSinkScheme;
    }
    if (!allow_insecure) return error.InsecurePlaintextTransport;
    try validateSinkHostSafety(parsed.host, allow_insecure);
    const ip_be = resolveSinkIpv4Be(parsed.host) orelse
        return error.SinkHostUnresolved;
    return connectSocketBe(ip_be, parsed.port, linux.SOCK.STREAM);
}

pub fn sendSyslogTcpFd(fd: i32, line: []const u8) !void {
    try net_http.writeAllFd(fd, line);
    try net_http.writeAllFd(fd, "\n");
}

pub fn sendSyslogLineWithPolicy(
    allocator: std.mem.Allocator,
    url: []const u8,
    line: []const u8,
    allow_insecure: bool,
) !void {
    const parsed = try parseSinkUrl(url);
    const sch = std.meta.stringToEnum(SinkScheme, parsed.scheme) orelse
        return error.UnsupportedSinkScheme;
    if (sch == .file) return appendLineToFile(parsed.path, line);
    try validateSinkHostSafety(parsed.host, allow_insecure);
    if (sch == .tls) {
        return tls.sendSyslogTls(allocator, parsed.host, parsed.port, line);
    }
    if (!allow_insecure) return error.InsecurePlaintextTransport;
    const ip_be = resolveSinkIpv4Be(parsed.host) orelse
        return error.SinkHostUnresolved;
    const stype: u32 = switch (sch) {
        .udp => linux.SOCK.DGRAM,
        .tcp => linux.SOCK.STREAM,
        else => return error.UnsupportedSinkScheme,
    };
    const fd = try connectSocketBe(ip_be, parsed.port, stype);
    defer _ = linux.close(fd);
    if (sch == .tcp) {
        try sendSyslogTcpFd(fd, line);
    } else {
        try net_http.writeAllFd(fd, line);
    }
}

/// Computes CNSA 2.0 HMAC-SHA384 hex tag and scrubs intermediate MAC bytes.
pub fn hmacSha384Hex(
    secret: []const u8,
    payload: []const u8,
    out_hex: *[96]u8,
) void {
    var mac: [48]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    std.crypto.auth.hmac.sha2.HmacSha384.create(&mac, payload, secret);
    _ = common.bytesToHex(&mac, out_hex);
}

pub fn postWebhookBatchWithPolicy(
    allocator: std.mem.Allocator,
    url: []const u8,
    secret: []const u8,
    body_json: []const u8,
    allow_insecure: bool,
) !void {
    const parsed = try parseSinkUrl(url);
    try validateSinkHostSafety(parsed.host, allow_insecure);

    var sig_hex: [96]u8 = undefined;
    defer std.crypto.secureZero(u8, &sig_hex);
    hmacSha384Hex(secret, body_json, &sig_hex);

    if (std.mem.eql(u8, parsed.scheme, "https")) {
        return tls.postHttpsWebhook(
            allocator,
            parsed.host,
            parsed.port,
            parsed.path,
            url,
            &sig_hex,
            body_json,
        );
    }
    if (!std.mem.eql(u8, parsed.scheme, "http")) {
        return error.UnsupportedSinkScheme;
    }
    if (!allow_insecure) return error.InsecurePlaintextTransport;

    const ip_be = resolveSinkIpv4Be(parsed.host) orelse
        return error.SinkHostUnresolved;
    const fd = try connectSocketBe(ip_be, parsed.port, linux.SOCK.STREAM);
    defer _ = linux.close(fd);

    const req = try allocator.print(
        "POST {s} HTTP/1.1\r\nHost: {s}:{d}\r\n" ++
            "Content-Type: application/json\r\n" ++
            "X-Diosix-Signature-384: sha384={s}\r\n" ++
            "Content-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{
            parsed.path,
            parsed.host,
            parsed.port,
            sig_hex[0..],
            body_json.len,
            body_json,
        },
    );
    defer allocator.free(req);
    try net_http.writeAllFd(fd, req);

    var rbuf: [256]u8 = undefined;
    const n_s: isize = @bitCast(linux.read(fd, &rbuf, rbuf.len));
    if (n_s <= 0) return error.WebhookEmptyResponse;
    const resp = rbuf[0..@intCast(n_s)];
    const sp = std.mem.indexOfScalar(u8, resp, ' ') orelse
        return error.WebhookBadResponse;
    if (resp.len < sp + 4 or resp[sp + 1] != '2') {
        return error.WebhookHttpRejected;
    }
}

test "tripwire/siem/sink: TLS default, IPv6 URL/SSRF, O_NOFOLLOW & HMAC" {
    _ = tls;
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expectError(
        error.InsecurePlaintextTransport,
        postWebhookBatchWithPolicy(
            t.allocator,
            "http://198.51.100.10/in",
            "k",
            "{}",
            false,
        ),
    );
    try t.expectError(
        error.InsecurePlaintextTransport,
        sendSyslogLineWithPolicy(
            t.allocator,
            "udp://198.51.100.10:514",
            "x",
            false,
        ),
    );
    const u6_np = try parseSinkUrl("https://[2001:db8::1]/path");
    try t.expectEqualStrings("[2001:db8::1]", u6_np.host);
    try t.expectEqual(@as(u16, 443), u6_np.port);
    try t.expectEqualStrings("/path", u6_np.path);
    const u6_p = try parseSinkUrl("https://[2606:2800::1]:8443/in");
    try t.expectEqualStrings("[2606:2800::1]", u6_p.host);
    try t.expectEqual(@as(u16, 8443), u6_p.port);
    try t.expectError(error.InvalidSinkUrl, parseSinkUrl("https://[]/p"));
    try t.expectError(
        error.InvalidSinkUrl,
        parseSinkUrl("https://[2001:db8::1]bad/p"),
    );

    for ([_][]const u8{
        "169.254.169.254",
        "10.0.3.2",
        "[0:0:0:0:0:ffff:169.254.169.254]",
        "[0:0:0:0:0:ffff:a9fe:a9fe]",
        "[64:ff9b::169.254.169.254]",
        "[fe80::1]",
        "[fc00::1]",
        "[ff02::1]",
        "[::]",
        "[::1%lo]",
    }) |bad| {
        try t.expectError(
            error.SinkSsrfBlocked,
            validateSinkHostSafety(bad, true),
        );
    }
    for ([_][]const u8{ "127.0.0.1", "[0:0:0:0:0:0:0:1]", "[0000::1]" }) |lo| {
        try t.expectError(
            error.SinkSsrfBlocked,
            validateSinkHostSafety(lo, false),
        );
    }
    try validateSinkHostSafety("[2606:4700:4700::1111]", false);

    const tgt = "/tmp/dsx-siem-sink-tgt.log";
    const sym = "/tmp/dsx-siem-sink-sym.log";
    _ = linux.unlink(sym);
    _ = linux.unlink(tgt);
    defer {
        _ = linux.unlink(sym);
        _ = linux.unlink(tgt);
    }
    try common.writePrivateFile(tgt, "");
    _ = linux.symlink(tgt, sym);
    try t.expectError(error.SinkFileOpenFailed, appendLineToFile(sym, "hi"));

    const lfd = try net_http.peer.bindTcpOnAddr(
        0,
        @bitCast([4]u8{ 127, 0, 0, 1 }),
        null,
    );
    defer _ = linux.close(lfd);
    var tsa: linux.sockaddr.in = undefined;
    var tlen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try t.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.getsockname(lfd, @ptrCast(&tsa), &tlen))),
    );
    const wurl = try t.allocator.print(
        "http://127.0.0.1:{d}/ingest",
        .{std.mem.bigToNative(u16, tsa.port)},
    );
    defer t.allocator.free(wurl);
    const payload = "{\"count\":1}";
    var exp_hex: [96]u8 = undefined;
    hmacSha384Hex("test-hmac-secret", payload, &exp_hex);

    const thr = try std.Thread.spawn(.{}, struct {
        fn run(srv: i32, exp: *const [96]u8) void {
            var psa: linux.sockaddr.in = undefined;
            var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const cs: isize = @bitCast(
                linux.accept(srv, @ptrCast(&psa), &plen),
            );
            if (cs < 0) return;
            const cfd: i32 = @intCast(cs);
            defer _ = linux.close(cfd);
            var rb: [2048]u8 = undefined;
            const rn: isize = @bitCast(linux.read(cfd, &rb, rb.len));
            const s = if (rn > 0) rb[0..@intCast(rn)] else "";
            const tag = "X-Diosix-Signature-384: sha384=";
            const ok = std.mem.indexOf(u8, s, tag) != null and
                std.mem.indexOf(u8, s, exp) != null;
            net_http.writeHttpResponse(
                cfd,
                if (ok) 200 else 403,
                if (ok) "OK" else "Forbidden",
                "application/json",
                "{}",
            ) catch {};
        }
    }.run, .{ lfd, &exp_hex });
    try postWebhookBatchWithPolicy(
        t.allocator,
        wurl,
        "test-hmac-secret",
        payload,
        true,
    );
    thr.join();
}
