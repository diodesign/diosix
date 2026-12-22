// Shared Peer-CID Authentication, HTTP/1.1 Transport, and Daemon Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const ssh = @import("../ssh.zig");
pub const client = @import("http/client.zig");
pub const concurrency = @import("http/concurrency.zig");
pub const peer = @import("http/peer.zig");

const MAX_HEADER_BYTES: usize = 16 * 1024;
const IO_CHUNK_BYTES: usize = 8192;
pub const HEADER_READ_TIMEOUT_SEC: i64 = 5;
const SERVER_READ_TIMEOUT_SEC: i64 = 15;
const WRITE_TIMEOUT_MS: i64 = 15_000;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));
const E_AGAIN: isize = -@as(isize, @backingInt(linux.E.AGAIN));
const E_NOTSOCK: isize = -@as(isize, @backingInt(linux.E.NOTSOCK));

pub const HttpResponse = client.HttpResponse;
pub const httpClientRequestWithTimeout = client.httpClientRequestWithTimeout;
pub const httpClientRequest = client.httpClientRequest;
pub const Mutex = concurrency.Mutex;
pub const ConnLimiter = concurrency.ConnLimiter;
pub const spawnBounded = concurrency.spawnBounded;
pub const setSocketTimeouts = peer.setSocketTimeouts;
pub const formatIpv4 = peer.formatIpv4;
pub const parseArpChildCid = peer.parseArpChildCid;
pub const isArpPeerOnDev = peer.isArpPeerOnDev;
pub const resolvePeerChildCid = peer.resolvePeerChildCid;
pub const isPeerFromDiosixBridge = peer.isPeerFromDiosixBridge;
pub const parseHostsIpv4 = peer.parseHostsIpv4;
pub const readNodeEnvValue = peer.readNodeEnvValue;
pub const resolveParentIpv4 = peer.resolveParentIpv4;
pub const isHasParent = peer.isHasParent;
pub const ensureDirRecursive = peer.ensureDirRecursive;
pub const ensureParentDir = peer.ensureParentDir;
pub const bindAndListenTcp = peer.bindAndListenTcp;
pub const DownstreamListener = peer.DownstreamListener;
pub const isPidFileRunning = peer.isPidFileRunning;
pub const writePidFile = peer.writePidFile;
pub const daemonizeDualServer = peer.daemonizeServer;

pub fn daemonizeServer(
    listen_fd: i32,
    pid_path: []const u8,
    log_path: []const u8,
) !bool {
    return peer.daemonizeServer(listen_fd, -1, pid_path, log_path);
}

pub const HttpRequest = struct {
    method: []const u8,
    path: []const u8,
    query: []const u8,
    body: []const u8,
    raw_buf: []u8,

    pub fn headersSlice(self: *const HttpRequest) []const u8 {
        const end = std.mem.indexOf(u8, self.raw_buf, "\r\n\r\n") orelse
            self.raw_buf.len;
        return self.raw_buf[0..end];
    }

    pub fn deinit(self: *const HttpRequest, allocator: std.mem.Allocator) void {
        allocator.free(self.raw_buf);
    }
};

pub fn hasControlOrCrlf(s: []const u8) bool {
    for (s) |c| {
        if (c < 0x20 or c == 0x7f) return true;
    }
    return false;
}

/// Rejects ASCII spaces (`0x20`), tabs, CR/LF, and control bytes to prevent
/// HTTP/1.1 request-line splitting (`DSX-089`).
pub fn hasControlOrWhitespace(s: []const u8) bool {
    for (s) |c| {
        if (c <= 0x20 or c == 0x7f) return true;
    }
    return false;
}

pub fn isValidHttpMethod(method: []const u8) bool {
    if (method.len == 0 or method.len > 16) return false;
    for (method) |c| {
        if (!std.ascii.isUpper(c) and c != '-' and c != '_') return false;
    }
    return true;
}

fn isValidHttpVersion(v: []const u8) bool {
    return std.mem.eql(u8, v, "HTTP/1.1") or std.mem.eql(u8, v, "HTTP/1.0");
}

pub fn parseHttpStatusLine(hdr: []const u8) !u16 {
    const le = std.mem.indexOf(u8, hdr, "\r\n") orelse hdr.len;
    const status_line = hdr[0..le];
    if (hasControlOrCrlf(status_line)) return error.InvalidHttpResponse;
    var tok = std.mem.splitScalar(u8, status_line, ' ');
    const ver = tok.next() orelse return error.InvalidHttpResponse;
    const st_str = tok.next() orelse return error.InvalidHttpResponse;
    if (!isValidHttpVersion(ver)) return error.InvalidHttpResponse;
    if (st_str.len != 3) return error.InvalidHttpResponse;
    for (st_str) |c| {
        if (!std.ascii.isDigit(c)) return error.InvalidHttpResponse;
    }
    const st = std.fmt.parseInt(u16, st_str, 10) catch
        return error.InvalidHttpResponse;
    if (st < 100 or st > 599) return error.InvalidHttpResponse;
    return st;
}

pub fn parseContentLengthHeader(headers: []const u8) !?usize {
    return validateAndParseHeaders(headers);
}

fn validateAndParseHeaders(headers: []const u8) !?usize {
    var cl_seen: ?usize = null;
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    const start_line = lines.next() orelse return error.InvalidHttpHeader;
    if (std.mem.indexOfAny(u8, start_line, "\r\n") != null) {
        return error.InvalidHttpHeader;
    }
    while (lines.next()) |line| {
        if (line.len == 0) return error.InvalidHttpHeader;
        if (std.mem.indexOfAny(u8, line, "\r\n") != null) {
            return error.InvalidHttpHeader;
        }
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse
            return error.InvalidHttpHeader;
        const name = line[0..colon];
        if (name.len == 0) return error.InvalidHttpHeader;
        for (name) |c| {
            if (c <= 0x20 or c == 0x7f) return error.InvalidHttpHeader;
        }
        if (std.ascii.eqlIgnoreCase(name, "Transfer-Encoding")) {
            return error.UnsupportedTransferEncoding;
        }
        if (std.ascii.eqlIgnoreCase(name, "Content-Length")) {
            if (cl_seen != null) return error.InvalidHttpHeader;
            const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
            if (val.len == 0) return error.InvalidHttpHeader;
            for (val) |c| {
                if (!std.ascii.isDigit(c)) return error.InvalidHttpHeader;
            }
            const parsed = std.fmt.parseInt(usize, val, 10) catch
                return error.InvalidHttpHeader;
            cl_seen = parsed;
        }
    }
    return cl_seen;
}

pub fn parseHttpRequestBuffer(
    raw_buf: []u8,
    hdr_end: usize,
    content_len: usize,
) !HttpRequest {
    const hdr_bytes = raw_buf[0..hdr_end];
    const line_end = std.mem.indexOf(u8, hdr_bytes, "\r\n") orelse
        hdr_bytes.len;
    const req_line = hdr_bytes[0..line_end];
    if (hasControlOrCrlf(req_line)) return error.InvalidHttpRequest;
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return error.InvalidHttpRequest;
    const target = parts.next() orelse return error.InvalidHttpRequest;
    const version = parts.next() orelse return error.InvalidHttpRequest;
    if (parts.next() != null) return error.InvalidHttpRequest;
    if (!isValidHttpMethod(method)) return error.InvalidHttpRequest;
    if (target.len == 0 or hasControlOrWhitespace(target)) {
        return error.InvalidHttpRequest;
    }
    if (!isValidHttpVersion(version)) return error.InvalidHttpRequest;
    const qmark = std.mem.indexOfScalar(u8, target, '?');
    const path = if (qmark) |qi| target[0..qi] else target;
    const query = if (qmark) |qi| target[qi + 1 ..] else "";
    const body_start = hdr_end + 4;
    if (raw_buf.len < body_start + content_len) return error.TruncatedHttpBody;
    return .{
        .method = method,
        .path = path,
        .query = query,
        .body = raw_buf[body_start .. body_start + content_len],
        .raw_buf = raw_buf,
    };
}

pub const HttpRawFrame = struct {
    buf: []u8,
    hdr_end: usize,
    content_len_opt: ?usize,
};

fn pollUntilReady(fd: i32, events: i16, deadline_ms: i64) !void {
    while (true) {
        const rem = deadline_ms - common.nowMonotonicMs();
        if (rem <= 0) return error.Timeout;
        const slice: i32 = @intCast(@min(rem, 5000));
        var pfds = [1]linux.pollfd{.{
            .fd = fd,
            .events = events,
            .revents = 0,
        }};
        const prc: isize = @bitCast(linux.poll(&pfds, 1, slice));
        if (prc == E_INTR) continue;
        if (prc < 0) return error.ReadFailed;
        if (prc == 0) continue;
        const mask = events | linux.POLL.HUP | linux.POLL.ERR;
        if ((pfds[0].revents & mask) != 0) return;
    }
}

pub fn readHttpFrame(
    allocator: std.mem.Allocator,
    fd: i32,
    max_body: usize,
    default_zero_cl: bool,
    header_timeout_sec: i64,
    total_timeout_sec: i64,
) !HttpRawFrame {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    var chunk: [IO_CHUNK_BYTES]u8 = undefined;
    var hdr_end_opt: ?usize = null;
    var cl_opt: ?usize = null;
    const hdr_cap = std.math.add(usize, MAX_HEADER_BYTES, 4) catch
        std.math.maxInt(usize);
    const cap = std.math.add(usize, max_body, hdr_cap) catch
        std.math.maxInt(usize);
    const now_ms = common.nowMonotonicMs();
    const hdr_secs: i64 = @max(1, header_timeout_sec);
    const tot_secs: i64 = @max(hdr_secs, total_timeout_sec);
    const hdr_deadline_ms = now_ms +| (hdr_secs *| 1000);
    const total_deadline_ms = now_ms +| (tot_secs *| 1000);

    while (true) {
        if (hdr_end_opt) |hend| {
            if (cl_opt) |cl| {
                const need = std.math.add(usize, hend + 4, cl) catch
                    return error.BodyTooLarge;
                if (buf.items.len >= need) break;
            }
        } else if (buf.items.len > MAX_HEADER_BYTES) {
            return error.HeadersTooLarge;
        }
        const cur_deadline = if (hdr_end_opt == null)
            hdr_deadline_ms
        else
            total_deadline_ms;
        try pollUntilReady(fd, linux.POLL.IN, cur_deadline);
        const rs: isize = @bitCast(
            linux.recvfrom(fd, &chunk, chunk.len, 0, null, null),
        );
        if (rs == E_INTR) continue;
        if (rs == E_AGAIN) continue;
        if (rs < 0) return error.ReadFailed;
        if (rs == 0) break;
        const rlen: usize = @intCast(rs);
        if (buf.items.len + rlen > cap) return error.ResponseTooLarge;
        try buf.appendSlice(allocator, chunk[0..rlen]);
        if (hdr_end_opt == null) {
            if (std.mem.indexOf(u8, buf.items, "\r\n\r\n")) |hend| {
                if (hend > MAX_HEADER_BYTES) return error.HeadersTooLarge;
                hdr_end_opt = hend;
                if (try validateAndParseHeaders(buf.items[0..hend])) |cl| {
                    if (cl > max_body) return error.BodyTooLarge;
                    cl_opt = cl;
                } else if (default_zero_cl) {
                    cl_opt = 0;
                }
            }
        }
    }
    const hend = hdr_end_opt orelse return error.InvalidHttpRequest;
    return .{
        .buf = try buf.toOwnedSlice(allocator),
        .hdr_end = hend,
        .content_len_opt = cl_opt,
    };
}

pub fn readHttpRequestWithDeadlines(
    allocator: std.mem.Allocator,
    fd: i32,
    max_body: usize,
    header_timeout_sec: i64,
    total_timeout_sec: i64,
) !HttpRequest {
    const f = try readHttpFrame(
        allocator,
        fd,
        max_body,
        true,
        header_timeout_sec,
        total_timeout_sec,
    );
    errdefer allocator.free(f.buf);
    return parseHttpRequestBuffer(f.buf, f.hdr_end, f.content_len_opt orelse 0);
}

pub fn readHttpRequest(
    allocator: std.mem.Allocator,
    fd: i32,
    max_body: usize,
) !HttpRequest {
    return readHttpRequestWithDeadlines(
        allocator,
        fd,
        max_body,
        HEADER_READ_TIMEOUT_SEC,
        SERVER_READ_TIMEOUT_SEC,
    );
}

pub fn writeAllFd(fd: i32, data: []const u8) !void {
    var deadline_ms = common.nowMonotonicMs() +| WRITE_TIMEOUT_MS;
    var sent: usize = 0;
    var is_socket = true;
    while (sent < data.len) {
        const ptr = data.ptr + sent;
        const rem = @min(data.len - sent, 256 * 1024);
        const rc = if (is_socket)
            linux.sendto(fd, ptr, rem, linux.MSG.NOSIGNAL, null, 0)
        else
            linux.write(fd, ptr, rem);
        const s_rc: isize = @bitCast(rc);
        if (s_rc == E_INTR) continue;
        if (is_socket and s_rc == E_NOTSOCK) {
            is_socket = false;
            continue;
        }
        if (s_rc == E_AGAIN) {
            pollUntilReady(fd, linux.POLL.OUT, deadline_ms) catch
                return error.WriteFailed;
            continue;
        }
        if (s_rc <= 0) return error.WriteFailed;
        sent += @intCast(s_rc);
        deadline_ms = common.nowMonotonicMs() +| WRITE_TIMEOUT_MS;
    }
}

pub fn writeHttpResponse(
    fd: i32,
    status: u16,
    reason: []const u8,
    content_type: []const u8,
    body: []const u8,
) !void {
    var hdr_buf: [512]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\n" ++
            "Content-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, reason, content_type, body.len },
    ) catch return error.HeadersTooLarge;
    try writeAllFd(fd, hdr);
    if (body.len > 0) try writeAllFd(fd, body);
}

test "net/http: ARP MAC-to-CID, /etc/hosts, and HTTP framing" {
    _ = client;
    _ = concurrency;
    _ = peer;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const arp =
        \\IP address HW type Flags HW address Mask Device
        \\10.0.2.2 0x1 0x2 52:54:00:12:35:02 * eth0
        \\10.0.3.2 0x1 0x6 02:00:00:00:00:02 * diosix0
        \\10.0.3.3 0x1 0x0 02:00:00:00:00:03 * diosix0
        \\10.0.3.99 0x1 0x2 02:00:00:00:01:02 * diosix0
        \\10.0.3.100 0x1 0x6 02:00:00:00:01:02 * diosix0
    ;
    try t.expectEqual(@as(?usize, 2), parseArpChildCid(arp, "10.0.3.2"));
    try t.expectEqual(@as(?usize, null), parseArpChildCid(arp, "10.0.3.3"));
    try t.expectEqual(@as(?usize, null), parseArpChildCid(arp, "10.0.2.2"));
    try t.expectEqual(@as(?usize, null), parseArpChildCid(arp, "10.0.3.99"));
    try t.expectEqual(@as(?usize, 258), parseArpChildCid(arp, "10.0.3.100"));
    const hosts =
        \\127.0.0.1 localhost
        \\# comment 10.9.9.9 diosix-parent
        \\10.0.4.1 diosix-parent parent
    ;
    try t.expectEqual(
        ssh.parseIpv4("10.0.4.1"),
        parseHostsIpv4(hosts, "diosix-parent"),
    );
    const req_s = "GET /v1/messages?topic=ops&since=4 HTTP/1.1\r\n" ++
        "Content-Length: 2\r\n\r\nhi";
    const hend = std.mem.indexOf(u8, req_s, "\r\n\r\n").?;
    const raw = try t.allocator.dupe(u8, req_s);
    const parsed = try parseHttpRequestBuffer(raw, hend, 2);
    defer parsed.deinit(t.allocator);
    try t.expectEqualStrings("GET", parsed.method);
    try t.expectEqualStrings("/v1/messages", parsed.path);
    try t.expectEqualStrings("topic=ops&since=4", parsed.query);
    try t.expectEqualStrings("hi", parsed.body);
    try t.expect(
        std.mem.indexOf(u8, parsed.headersSlice(), "Content-Length: 2") != null,
    );

    try t.expectError(
        error.UnsupportedTransferEncoding,
        validateAndParseHeaders(
            "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n" ++
                "Content-Length: 4",
        ),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        validateAndParseHeaders(
            "POST / HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 8",
        ),
    );
    // GAP-063: reject bare LF/CR, leading '+', space before ':', bad versions.
    try t.expectError(
        error.InvalidHttpHeader,
        validateAndParseHeaders(
            "POST / HTTP/1.1\r\nFoo: bar\nTransfer-Encoding: chunked",
        ),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        validateAndParseHeaders("POST / HTTP/1.1\r\nContent-Length: +4"),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        validateAndParseHeaders("POST / HTTP/1.1\r\nContent-Length : 4"),
    );
    const bad_ver = try t.allocator.dupe(
        u8,
        "GET / HTTP/2.0\r\nHost: x\r\n\r\n",
    );
    defer t.allocator.free(bad_ver);
    try t.expectError(
        error.InvalidHttpRequest,
        parseHttpRequestBuffer(bad_ver, bad_ver.len - 4, 0),
    );
    const ctl_req = try t.allocator.dupe(
        u8,
        "GET /\x01x HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    defer t.allocator.free(ctl_req);
    try t.expectError(
        error.InvalidHttpRequest,
        parseHttpRequestBuffer(ctl_req, ctl_req.len - 4, 0),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        httpClientRequest(
            t.allocator,
            0x0100007f,
            80,
            "GET",
            "/v1/messages\r\nX-Evil: 1",
            null,
            "",
            1024,
        ),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        httpClientRequest(
            t.allocator,
            0x0100007f,
            80,
            "POST",
            "/v1/messages",
            "application/json\r\nEvil: 1",
            "{}",
            1024,
        ),
    );
}
