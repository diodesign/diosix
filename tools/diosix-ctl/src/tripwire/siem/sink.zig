// SIEM Transport Sinks: File Append, UDP/TCP Syslog, and HMAC HTTP Webhooks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");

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
    const rest = trimmed[sep + 3 ..];
    if (rest.len == 0) return error.InvalidSinkUrl;

    const slash = std.mem.indexOfScalar(u8, rest, '/');
    const authority = if (slash) |si| rest[0..si] else rest;
    const path = if (slash) |si| rest[si..] else "/";
    const colon = std.mem.lastIndexOfScalar(u8, authority, ':');
    const host = if (colon) |ci| authority[0..ci] else authority;
    if (host.len == 0) return error.InvalidSinkUrl;

    const default_port: u16 = if (std.mem.eql(u8, scheme, "https"))
        443
    else if (std.mem.eql(u8, scheme, "http"))
        80
    else if (std.mem.eql(u8, scheme, "udp") or
        std.mem.eql(u8, scheme, "tcp"))
        514
    else
        return error.UnsupportedSinkScheme;

    const port: u16 = if (colon) |ci|
        std.fmt.parseInt(u16, authority[ci + 1 ..], 10) catch
            return error.InvalidSinkUrl
    else
        default_port;
    if (port == 0) return error.InvalidSinkUrl;

    return .{
        .scheme = scheme,
        .host = host,
        .port = port,
        .path = path,
    };
}

pub fn resolveSinkIpv4Be(host: []const u8) ?u32 {
    if (std.mem.eql(u8, host, "localhost")) {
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

pub fn appendLineToFile(path: []const u8, line: []const u8) !void {
    net_http.ensureParentDir(path);
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &pbuf) orelse return error.PathTooLong;
    try common.appendFileLine(pz, line);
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

pub fn openTcpSyslogFd(url: []const u8) !i32 {
    const parsed = try parseSinkUrl(url);
    if (!std.mem.eql(u8, parsed.scheme, "tcp")) {
        return error.UnsupportedSinkScheme;
    }
    const ip_be = resolveSinkIpv4Be(parsed.host) orelse
        return error.SinkHostUnresolved;
    return connectSocketBe(ip_be, parsed.port, linux.SOCK.STREAM);
}

pub fn sendSyslogTcpFd(fd: i32, line: []const u8) !void {
    try net_http.writeAllFd(fd, line);
    try net_http.writeAllFd(fd, "\n");
}

pub fn sendSyslogLine(url: []const u8, line: []const u8) !void {
    const parsed = try parseSinkUrl(url);
    if (std.mem.eql(u8, parsed.scheme, "file")) {
        try appendLineToFile(parsed.path, line);
        return;
    }
    const ip_be = resolveSinkIpv4Be(parsed.host) orelse
        return error.SinkHostUnresolved;

    if (std.mem.eql(u8, parsed.scheme, "udp")) {
        const fd = try connectSocketBe(ip_be, parsed.port, linux.SOCK.DGRAM);
        defer _ = linux.close(fd);
        try net_http.writeAllFd(fd, line);
        return;
    }
    if (std.mem.eql(u8, parsed.scheme, "tcp")) {
        const fd = try connectSocketBe(ip_be, parsed.port, linux.SOCK.STREAM);
        defer _ = linux.close(fd);
        try sendSyslogTcpFd(fd, line);
        return;
    }
    return error.UnsupportedSinkScheme;
}

pub fn hmacSha256Hex(
    secret: []const u8,
    payload: []const u8,
    out_hex: *[64]u8,
) void {
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, payload, secret);
    const hex = std.fmt.bytesToHex(mac, .lower);
    out_hex.* = hex;
}

pub fn postWebhookBatch(
    allocator: std.mem.Allocator,
    url: []const u8,
    secret: []const u8,
    body_json: []const u8,
) !void {
    const parsed = try parseSinkUrl(url);
    var sig_hex: [64]u8 = undefined;
    hmacSha256Hex(secret, body_json, &sig_hex);

    if (std.mem.eql(u8, parsed.scheme, "https")) {
        try postHttpsViaWget(allocator, url, &sig_hex, body_json);
        return;
    }
    if (!std.mem.eql(u8, parsed.scheme, "http")) {
        return error.UnsupportedSinkScheme;
    }

    const ip_be = resolveSinkIpv4Be(parsed.host) orelse
        return error.SinkHostUnresolved;
    const fd = try connectSocketBe(ip_be, parsed.port, linux.SOCK.STREAM);
    defer _ = linux.close(fd);

    const req = try allocator.print(
        "POST {s} HTTP/1.1\r\n" ++
            "Host: {s}:{d}\r\n" ++
            "Content-Type: application/json\r\n" ++
            "X-Diosix-Signature-256: sha256={s}\r\n" ++
            "Content-Length: {d}\r\n" ++
            "Connection: close\r\n\r\n{s}",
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

fn postHttpsViaWget(
    allocator: std.mem.Allocator,
    url: []const u8,
    sig_hex: *const [64]u8,
    body_json: []const u8,
) !void {
    if (net_http.hasControlOrCrlf(url)) return error.InvalidSinkUrl;
    net_http.ensureDirRecursive(sysconfig.TRIPWIRE_DIR);
    const pid = linux.getpid();
    const cfg_p = try allocator.print(
        "{s}/siem-{d}.cfg",
        .{ sysconfig.TRIPWIRE_DIR, pid },
    );
    defer allocator.free(cfg_p);
    const req_p = try allocator.print(
        "{s}/siem-{d}.req",
        .{ sysconfig.TRIPWIRE_DIR, pid },
    );
    defer allocator.free(req_p);

    var cfg_z: [common.MAX_PATH_LEN]u8 = undefined;
    var req_z: [common.MAX_PATH_LEN]u8 = undefined;
    var url_z: [512]u8 = undefined;
    const cz = common.toPathZ(cfg_p, &cfg_z) orelse return error.PathTooLong;
    const rz = common.toPathZ(req_p, &req_z) orelse return error.PathTooLong;
    const uz = common.toPathZ(url, &url_z) orelse return error.InvalidSinkUrl;
    defer {
        _ = linux.unlink(cz.ptr);
        _ = linux.unlink(rz.ptr);
    }

    const cfg = try allocator.print(
        "check_certificate = on\n" ++
            "max_redirect = 0\n" ++
            "header = Content-Type: application/json\n" ++
            "header = X-Diosix-Signature-256: sha256={s}\n",
        .{sig_hex.*},
    );
    defer allocator.free(cfg);
    try common.writePrivateFile(cfg_p, cfg);
    try common.writePrivateFile(req_p, body_json);

    const wget_bin = sysconfig.resolveBin(
        sysconfig.WGET_LOCAL_BIN,
        sysconfig.WGET_BIN,
    );
    const wc = try allocator.printSentinel("--config={s}", .{cfg_p}, 0);
    defer allocator.free(wc);
    const wp = try allocator.printSentinel("--post-file={s}", .{req_p}, 0);
    defer allocator.free(wp);
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        wget_bin.ptr,       "-q",           "-T",
        "15",               "-t",           "1",
        "--max-redirect=0", "--https-only", wc.ptr,
        wp.ptr,             "-O",           "/dev/null",
        "--",               uz.ptr,         null,
    };
    if (common.runSubprocess(argv) != 0) return error.WebhookHttpsFailed;
}

test "siem sink UDP syslog and HMAC-SHA256 webhook loopback" {
    const a = std.testing.allocator;
    // 1. Ephemeral UDP loopback syslog test.
    const ufd_s: isize = @bitCast(
        linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0),
    );
    try std.testing.expect(ufd_s >= 0);
    const ufd: i32 = @intCast(ufd_s);
    defer _ = linux.close(ufd);

    var usa = linux.sockaddr.in{
        .family = linux.AF.INET,
        .port = 0,
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
        .zero = @splat(0),
    };
    try std.testing.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.bind(
            ufd,
            @ptrCast(&usa),
            @sizeOf(linux.sockaddr.in),
        ))),
    );
    var ulen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try std.testing.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.getsockname(ufd, @ptrCast(&usa), &ulen))),
    );
    const uport = std.mem.bigToNative(u16, usa.port);
    const uurl = try a.print("udp://127.0.0.1:{d}", .{uport});
    defer a.free(uurl);
    try sendSyslogLine(
        uurl,
        "<82>1 2026-12-05T00:00:00Z diosix tripwire - - test",
    );

    var ubuf: [128]u8 = undefined;
    const un: isize = @bitCast(linux.read(ufd, &ubuf, ubuf.len));
    try std.testing.expect(un > 0);
    try std.testing.expect(
        std.mem.startsWith(u8, ubuf[0..@intCast(un)], "<82>1 "),
    );

    // 2. Ephemeral TCP loopback HMAC-SHA256 webhook server test.
    const lfd = try net_http.peer.bindTcpOnAddr(
        0,
        @bitCast([4]u8{ 127, 0, 0, 1 }),
        null,
    );
    defer _ = linux.close(lfd);
    var tsa: linux.sockaddr.in = undefined;
    var tlen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try std.testing.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.getsockname(lfd, @ptrCast(&tsa), &tlen))),
    );
    const tport = std.mem.bigToNative(u16, tsa.port);
    const wurl = try a.print("http://127.0.0.1:{d}/ingest", .{tport});
    defer a.free(wurl);

    const payload = "{\"count\":1}";
    var expected_hex: [64]u8 = undefined;
    hmacSha256Hex("test-hmac-secret", payload, &expected_hex);

    const thr = try std.Thread.spawn(.{}, struct {
        fn run(srv: i32, exp: *const [64]u8) void {
            var psa: linux.sockaddr.in = undefined;
            var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const cfd_s: isize = @bitCast(
                linux.accept(srv, @ptrCast(&psa), &plen),
            );
            if (cfd_s < 0) return;
            const cfd: i32 = @intCast(cfd_s);
            defer _ = linux.close(cfd);
            var req_buf: [2048]u8 = undefined;
            const rn: isize = @bitCast(linux.read(cfd, &req_buf, req_buf.len));
            const ok = if (rn > 0)
                std.mem.indexOf(u8, req_buf[0..@intCast(rn)], exp) != null
            else
                false;
            if (ok) {
                net_http.writeHttpResponse(
                    cfd,
                    200,
                    "OK",
                    "application/json",
                    "{}",
                ) catch {};
            } else {
                net_http.writeHttpResponse(
                    cfd,
                    403,
                    "Forbidden",
                    "text/plain",
                    "bad",
                ) catch {};
            }
        }
    }.run, .{ lfd, &expected_hex });

    try postWebhookBatch(a, wurl, "test-hmac-secret", payload);
    thr.join();
    try std.testing.expectError(
        error.InvalidSinkUrl,
        parseSinkUrl("http://127.0.0.1/path\r\nX-Evil:1"),
    );
    try std.testing.expectError(
        error.InvalidSinkUrl,
        parseSinkUrl("tcp://127.0.0.1:0"),
    );
    std.testing.refAllDecls(@This());
}
