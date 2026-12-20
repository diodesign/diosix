// Anti-Collusion Message Board HTTP Client Transport.
//
// Routes local board calls over `/run/diosix/board.sock` (SO_PEERCRED auth)
// and parent-board calls from child VMs over `diosix0:8485`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");

const LOCAL_TIMEOUT_SEC: i64 = 15;
const LOOPBACK_BE: u32 = std.mem.nativeToBig(u32, 0x7f000001);

pub fn isLoopbackIpv4(ip_be: u32) bool {
    return ip_be == LOOPBACK_BE;
}

/// Sends an HTTP request to the local Root/Steward board over Unix domain
/// socket (`/run/diosix/board.sock`) authenticated via kernel `SO_PEERCRED`.
pub fn requestLocal(
    allocator: std.mem.Allocator,
    method: []const u8,
    path: []const u8,
    content_type: ?[]const u8,
    req_body: []const u8,
    max_resp: usize,
) !net_http.HttpResponse {
    return net_http.peer.httpUnixClientRequestWithTimeout(
        allocator,
        sysconfig.BOARD_SOCK_PATH,
        method,
        path,
        content_type,
        req_body,
        max_resp,
        LOCAL_TIMEOUT_SEC,
    );
}

/// Sends a board HTTP request either to the parent VM over `diosix0` TCP
/// (`use_parent == true`) or to the local daemon over `BOARD_SOCK_PATH`.
pub fn request(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    use_parent: bool,
    port: u16,
    method: []const u8,
    path: []const u8,
    content_type: ?[]const u8,
    req_body: []const u8,
    max_resp: usize,
) !net_http.HttpResponse {
    if (!use_parent) {
        return requestLocal(
            allocator,
            method,
            path,
            content_type,
            req_body,
            max_resp,
        );
    }
    const ip_be = net_http.resolveParentIpv4(client);
    return net_http.httpClientRequest(
        allocator,
        ip_be,
        port,
        method,
        path,
        content_type,
        req_body,
        max_resp,
    );
}

/// Sends a board HTTP request to `ip_be:port`, transparently routing local
/// loopback calls on the default board port to `BOARD_SOCK_PATH` (DSX-044).
pub fn requestByIp(
    allocator: std.mem.Allocator,
    ip_be: u32,
    port: u16,
    method: []const u8,
    path: []const u8,
    content_type: ?[]const u8,
    req_body: []const u8,
    max_resp: usize,
) !net_http.HttpResponse {
    if (isLoopbackIpv4(ip_be) and port == sysconfig.DEFAULT_BOARD_PORT) {
        return requestLocal(
            allocator,
            method,
            path,
            content_type,
            req_body,
            max_resp,
        );
    }
    return net_http.httpClientRequest(
        allocator,
        ip_be,
        port,
        method,
        path,
        content_type,
        req_body,
        max_resp,
    );
}

test "board/client: identifies loopback IPv4 for UDS routing" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isLoopbackIpv4(std.mem.nativeToBig(u32, 0x7f000001)));
    try t.expect(!isLoopbackIpv4(std.mem.nativeToBig(u32, 0x0a000001)));
}
