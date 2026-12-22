// HTTP/1.1 Client with Strict Request-Line Validation & Body Truncation Guard.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const net_http = @import("../http.zig");

const CLIENT_TIMEOUT_SEC: i64 = 35;

pub const HttpResponse = struct {
    status: u16,
    body: []u8,

    pub fn deinit(
        self: *const HttpResponse,
        allocator: std.mem.Allocator,
    ) void {
        allocator.free(self.body);
    }
};

pub fn httpClientRequestWithTimeout(
    allocator: std.mem.Allocator,
    ip_be: u32,
    port: u16,
    method: []const u8,
    path: []const u8,
    content_type: ?[]const u8,
    req_body: []const u8,
    max_resp: usize,
    timeout_sec: i64,
) !HttpResponse {
    const ct = content_type orelse "application/octet-stream";
    if (!net_http.isValidHttpMethod(method) or path.len == 0 or
        net_http.hasControlOrWhitespace(path) or
        net_http.hasControlOrCrlf(ct))
    {
        return error.InvalidHttpHeader;
    }
    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return error.SocketFailed;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, timeout_sec);
    var addr: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = ip_be,
        .zero = @splat(0),
    };
    const cs: isize = @bitCast(
        linux.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)),
    );
    if (cs < 0) return error.ConnectFailed;

    var host_buf: [16]u8 = undefined;
    const host_ip = net_http.formatIpv4(ip_be, &host_buf);
    const req_hdr = if (req_body.len > 0)
        try allocator.print(
            "{s} {s} HTTP/1.1\r\nHost: {s}:{d}\r\nContent-Type: {s}\r\n" ++
                "Content-Length: {d}\r\nConnection: close\r\n\r\n",
            .{ method, path, host_ip, port, ct, req_body.len },
        )
    else
        try allocator.print(
            "{s} {s} HTTP/1.1\r\nHost: {s}:{d}\r\nConnection: close\r\n\r\n",
            .{ method, path, host_ip, port },
        );
    defer allocator.free(req_hdr);
    try net_http.writeAllFd(fd, req_hdr);
    if (req_body.len > 0) try net_http.writeAllFd(fd, req_body);

    const frame = net_http.readHttpFrame(
        allocator,
        fd,
        max_resp,
        false,
        timeout_sec,
        timeout_sec,
    ) catch |e| {
        return if (e == error.InvalidHttpRequest)
            error.InvalidHttpResponse
        else
            e;
    };
    defer allocator.free(frame.buf);
    const st = try net_http.parseHttpStatusLine(frame.buf[0..frame.hdr_end]);
    const raw_body = frame.buf[frame.hdr_end + 4 ..];
    const end_idx: usize = if (frame.content_len_opt) |cl| blk: {
        if (raw_body.len < cl) return error.TruncatedHttpBody;
        break :blk cl;
    } else blk: {
        if (raw_body.len > max_resp) return error.ResponseTooLarge;
        break :blk raw_body.len;
    };
    return .{
        .status = st,
        .body = try allocator.dupe(u8, raw_body[0..end_idx]),
    };
}

pub fn httpClientRequest(
    allocator: std.mem.Allocator,
    ip_be: u32,
    port: u16,
    method: []const u8,
    path: []const u8,
    content_type: ?[]const u8,
    req_body: []const u8,
    max_resp: usize,
) !HttpResponse {
    return httpClientRequestWithTimeout(
        allocator,
        ip_be,
        port,
        method,
        path,
        content_type,
        req_body,
        max_resp,
        CLIENT_TIMEOUT_SEC,
    );
}

test "net/http/client: DSX-089 rejects truncated body & whitespace injection" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const lo_be: u32 = @bitCast([4]u8{ 127, 0, 0, 1 });

    // Reject spaces, tabs, and CRLF in method or path (request splitting).
    try t.expectError(
        error.InvalidHttpHeader,
        httpClientRequest(t.allocator, lo_be, 80, "GET ", "/", null, "", 1024),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        httpClientRequest(
            t.allocator,
            lo_be,
            80,
            "GET",
            "/ok HTTP/1.1\r\nX: 1",
            null,
            "",
            1024,
        ),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        httpClientRequest(
            t.allocator,
            lo_be,
            80,
            "GET",
            "/bad path",
            null,
            "",
            1024,
        ),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        httpClientRequest(t.allocator, lo_be, 80, "GET", "", null, "", 1024),
    );

    // Loopback server closes mid-body (Content-Length: 32, sends 5 bytes).
    const lfd = try net_http.peer.bindTcpOnAddr(0, lo_be, null);
    defer _ = linux.close(lfd);
    var sa: linux.sockaddr.in = undefined;
    var slen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try t.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.getsockname(lfd, @ptrCast(&sa), &slen))),
    );
    const port = std.mem.bigToNative(u16, sa.port);

    const thr = try std.Thread.spawn(.{}, struct {
        fn run(srv: i32) void {
            var psa: linux.sockaddr.in = undefined;
            var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const cfd_s: isize = @bitCast(
                linux.accept4(srv, @ptrCast(&psa), &plen, linux.SOCK.CLOEXEC),
            );
            if (cfd_s < 0) return;
            const cfd: i32 = @intCast(cfd_s);
            defer _ = linux.close(cfd);
            var rbuf: [256]u8 = undefined;
            _ = linux.recvfrom(cfd, &rbuf, rbuf.len, 0, null, null);
            const trunc = "HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\nshort";
            _ = linux.sendto(cfd, trunc.ptr, trunc.len, 0, null, 0);
        }
    }.run, .{lfd});
    defer thr.join();

    try t.expectError(
        error.TruncatedHttpBody,
        httpClientRequestWithTimeout(
            t.allocator,
            lo_be,
            port,
            "GET",
            "/trunc",
            null,
            "",
            1024,
            5,
        ),
    );

    // GAP-063: body without Content-Length exceeding max_resp is rejected.
    const thr2 = try std.Thread.spawn(.{}, struct {
        fn run(srv: i32) void {
            var psa: linux.sockaddr.in = undefined;
            var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const cfd_s: isize = @bitCast(
                linux.accept4(srv, @ptrCast(&psa), &plen, linux.SOCK.CLOEXEC),
            );
            if (cfd_s < 0) return;
            const cfd: i32 = @intCast(cfd_s);
            defer _ = linux.close(cfd);
            var rbuf: [256]u8 = undefined;
            _ = linux.recvfrom(cfd, &rbuf, rbuf.len, 0, null, null);
            const big = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" ++
                "0123456789abcdef0123456789abcdef";
            _ = linux.sendto(cfd, big.ptr, big.len, 0, null, 0);
        }
    }.run, .{lfd});
    defer thr2.join();

    try t.expectError(
        error.ResponseTooLarge,
        httpClientRequestWithTimeout(
            t.allocator,
            lo_be,
            port,
            "GET",
            "/over",
            null,
            "",
            16,
            5,
        ),
    );
}
