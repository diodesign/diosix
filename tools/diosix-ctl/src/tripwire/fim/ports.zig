// Listening TCP/UDP (IPv4 & IPv6) Port Audit for Cooperative Guest Policing.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");

const TCP_STATE_LISTEN = "0A";
const UDP_STATE_UNCONN = "07";
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const DEFAULT_ALLOWED_TCP_PORTS = [_]u16{
    22,
    sysconfig.DEFAULT_DNS_PORT,
    80,
    sysconfig.DEFAULT_PKG_PORT,
    sysconfig.DEFAULT_LLM_PROXY_PORT,
    sysconfig.DEFAULT_BOARD_PORT,
    sysconfig.DEFAULT_SWARM_PORT,
};

pub const DECOY_ALLOWED_PORTS = [_]u16{ 2222, 6379, 8088 };

pub fn loadAllowedPortsAlloc(
    allocator: std.mem.Allocator,
    config_path: []const u8,
) !std.ArrayList(u16) {
    var ports: std.ArrayList(u16) = .empty;
    errdefer ports.deinit(allocator);
    for (DEFAULT_ALLOWED_TCP_PORTS) |p| try ports.append(allocator, p);
    if (!builtin.is_test and
        net_http.isPidFileRunning(sysconfig.DECOY_PID_PATH) != null)
    {
        for (DECOY_ALLOWED_PORTS) |p| try ports.append(allocator, p);
    }

    const raw = common.readBinaryFile(config_path, 4096) catch return ports;
    defer common.unmapBinaryFile(raw);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_line| {
        const stripped = common.stripTomlComment(raw_line);
        const line = common.trimWhitespace(stripped);
        if (line.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = common.trimWhitespace(line[0..eq]);
        if (!std.mem.eql(u8, key, "allow_ports")) continue;
        const csv = common.unquoteToml(line[eq + 1 ..]);
        var it = std.mem.splitScalar(u8, csv, ',');
        while (it.next()) |tok| {
            const tr = common.trimWhitespace(tok);
            const p = std.fmt.parseInt(u16, tr, 10) catch continue;
            if (p > 0) try ports.append(allocator, p);
        }
    }
    return ports;
}

fn isPortAllowed(ports: []const u16, p: u16) bool {
    for (ports) |a| {
        if (a == p) return true;
    }
    return false;
}

fn isZeroRemAddr(rem_addr: []const u8) bool {
    const colon = std.mem.lastIndexOfScalar(u8, rem_addr, ':') orelse
        return false;
    if (colon == 0 or colon + 1 >= rem_addr.len) return false;
    for (rem_addr[0..colon]) |c| {
        if (c != '0') return false;
    }
    for (rem_addr[colon + 1 ..]) |c| {
        if (c != '0') return false;
    }
    return true;
}

fn scanProcNetLine(
    allocator: std.mem.Allocator,
    raw_line: []const u8,
    state_hex: []const u8,
    require_zero_rem: bool,
    allowed_ports: []const u16,
    out_ports: *std.ArrayList(u16),
) !void {
    const line = common.trimWhitespace(raw_line);
    if (line.len == 0) return;
    var tok = std.mem.tokenizeAny(u8, line, " \t");
    _ = tok.next() orelse return;
    const local_addr = tok.next() orelse return;
    const rem_addr = tok.next() orelse return;
    const state = tok.next() orelse return;
    if (!std.ascii.eqlIgnoreCase(state, state_hex)) return;
    if (require_zero_rem and !isZeroRemAddr(rem_addr)) return;
    const colon = std.mem.lastIndexOfScalar(u8, local_addr, ':') orelse return;
    const port = std.fmt.parseInt(
        u16,
        local_addr[colon + 1 ..],
        16,
    ) catch return;
    if (port > 0 and !isPortAllowed(allowed_ports, port) and
        !isPortAllowed(out_ports.items, port))
    {
        try out_ports.append(allocator, port);
    }
}

pub fn scanProcNetText(
    allocator: std.mem.Allocator,
    raw_txt: []const u8,
    state_hex: []const u8,
    require_zero_rem: bool,
    allowed_ports: []const u16,
    out_ports: *std.ArrayList(u16),
) !void {
    var lines = std.mem.splitScalar(u8, raw_txt, '\n');
    while (lines.next()) |raw_line| {
        try scanProcNetLine(
            allocator,
            raw_line,
            state_hex,
            require_zero_rem,
            allowed_ports,
            out_ports,
        );
    }
}

pub fn scanProcNetTcpText(
    allocator: std.mem.Allocator,
    raw_tcp: []const u8,
    allowed_ports: []const u16,
    out_ports: *std.ArrayList(u16),
) !void {
    return scanProcNetText(
        allocator,
        raw_tcp,
        TCP_STATE_LISTEN,
        false,
        allowed_ports,
        out_ports,
    );
}

/// Streams any-sized `/proc/net/{tcp,tcp6,udp,udp6}` table line-by-line.
pub fn scanProcNetFile(
    allocator: std.mem.Allocator,
    path: []const u8,
    state_hex: []const u8,
    require_zero_rem: bool,
    allowed_ports: []const u16,
    out_ports: *std.ArrayList(u16),
) !void {
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &zbuf) orelse return error.PathTooLong;
    const fd_s: isize = @bitCast(
        linux.open(pz.ptr, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0),
    );
    if (fd_s < 0) return error.FileNotFound;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var line_acc: std.ArrayList(u8) = .empty;
    defer line_acc.deinit(allocator);
    var chunk: [4096]u8 = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.read(fd, &chunk, chunk.len));
        if (rc == E_INTR) continue;
        if (rc < 0) return error.ReadFailed;
        if (rc == 0) break;
        for (chunk[0..@intCast(rc)]) |b| {
            if (b == '\n') {
                try scanProcNetLine(
                    allocator,
                    line_acc.items,
                    state_hex,
                    require_zero_rem,
                    allowed_ports,
                    out_ports,
                );
                line_acc.clearRetainingCapacity();
            } else if (line_acc.items.len < 4096) {
                try line_acc.append(allocator, b);
            }
        }
    }
    if (line_acc.items.len > 0) {
        try scanProcNetLine(
            allocator,
            line_acc.items,
            state_hex,
            require_zero_rem,
            allowed_ports,
            out_ports,
        );
    }
}

pub fn scanAllProcNetTables(
    allocator: std.mem.Allocator,
    tcp_path: []const u8,
    default_tcp_path: []const u8,
    allowed_ports: []const u16,
    out_ports: *std.ArrayList(u16),
) !void {
    scanProcNetFile(
        allocator,
        tcp_path,
        TCP_STATE_LISTEN,
        false,
        allowed_ports,
        out_ports,
    ) catch {};
    if (!std.mem.eql(u8, tcp_path, default_tcp_path)) return;
    scanProcNetFile(
        allocator,
        "/proc/net/tcp6",
        TCP_STATE_LISTEN,
        false,
        allowed_ports,
        out_ports,
    ) catch {};
    scanProcNetFile(
        allocator,
        "/proc/net/udp",
        UDP_STATE_UNCONN,
        true,
        allowed_ports,
        out_ports,
    ) catch {};
    scanProcNetFile(
        allocator,
        "/proc/net/udp6",
        UDP_STATE_UNCONN,
        true,
        allowed_ports,
        out_ports,
    ) catch {};
}

test "tripwire/fim/ports: detects IPv4/IPv6 TCP and UDP LISTEN ports" {
    std.testing.refAllDecls(@This());
    var out: std.ArrayList(u16) = .empty;
    defer out.deinit(std.testing.allocator);
    const tcp6 =
        "  sl  local_address rem_address st\n" ++
        "   0: 00000000000000000000000000000000:0016 " ++
        "00000000000000000000000000000000:0000 0A\n" ++
        "   1: 00000000000000000000000000000000:7a69 " ++
        "00000000000000000000000000000000:0000 0A\n";
    try scanProcNetTcpText(
        std.testing.allocator,
        tcp6,
        &DEFAULT_ALLOWED_TCP_PORTS,
        &out,
    );
    const udp =
        "  sl  local_address rem_address st\n" ++
        "   0: 00000000:115c 00000000:0000 07\n" ++
        "   1: 00000000:9999 0A000202:0035 07\n";
    try scanProcNetText(
        std.testing.allocator,
        udp,
        UDP_STATE_UNCONN,
        true,
        &DEFAULT_ALLOWED_TCP_PORTS,
        &out,
    );
    try std.testing.expectEqualSlices(u16, &[_]u16{ 31337, 4444 }, out.items);
}
