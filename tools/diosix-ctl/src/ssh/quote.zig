// SSH Quoting, Known-Hosts Pinning, and Fail-Closed Child SSH Policy.
//
// Inner-VM SSH has been removed for isolation hardening (DSX-016 / DSX-047).
// Only Root-VM owner/principal SSH utility helpers remain here.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");

const MAX_KNOWN_HOSTS_BYTES: usize = 64 * 1024;

/// Fail-closed gate: inner-VM SSH has been removed unconditionally.
pub fn enforceChildSshAccess(
    client: *api.DiosixClient,
    resolved_cid: usize,
    resolved_name: []const u8,
    target_str: []const u8,
) bool {
    _ = client;
    _ = resolved_cid;
    _ = target_str;
    common.printFmt(
        "Error: Inner-VM SSH to guest '{s}' has been removed. " ++
            "Use 'dsx ctrl' (typed M-mode RPC) or 'dsx console'.\n",
        .{resolved_name},
    );
    return false;
}

/// POSIX single-quote escapes `arg` (`'` -> `'\''`).
pub fn quotePosixShellArg(allocator: std.mem.Allocator, arg: []const u8) ![]u8 {
    var safe = arg.len > 0;
    for (arg) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '.' or c == '_' or
            c == '-' or c == '/' or c == ':' or c == '@';
        if (!ok) {
            safe = false;
            break;
        }
    }
    if (safe) return allocator.dupe(u8, arg);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, '\'');
    for (arg) |c| {
        if (c == '\'') {
            try out.appendSlice(allocator, "'\\''");
        } else {
            try out.append(allocator, c);
        }
    }
    try out.append(allocator, '\'');
    return out.toOwnedSlice(allocator);
}

pub fn joinArgs(
    allocator: std.mem.Allocator,
    slice: []const [*:0]const u8,
) ![]u8 {
    if (slice.len == 1) return allocator.dupe(u8, std.mem.span(slice[0]));
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (slice) |arg| {
        const span = std.mem.span(arg);
        const q = try quotePosixShellArg(allocator, span);
        defer allocator.free(q);
        if (out.items.len > 0) try out.append(allocator, ' ');
        try out.appendSlice(allocator, q);
    }
    return out.toOwnedSlice(allocator);
}

/// Matches a `known_hosts` line whose host field contains `host_ip`.
pub fn knownHostLineMatches(raw_line: []const u8, host_ip: []const u8) bool {
    if (host_ip.len == 0) return false;
    var line = common.trimWhitespace(raw_line);
    if (line.len == 0 or line[0] == '#') return false;
    if (line[0] == '@') {
        const marker_end = std.mem.indexOfAny(u8, line, " \t") orelse
            return false;
        line = common.trimWhitespace(line[marker_end..]);
        if (line.len == 0) return false;
    }
    const field_end = std.mem.indexOfAny(u8, line, " \t") orelse return false;
    const hosts = line[0..field_end];
    var h_it = std.mem.splitScalar(u8, hosts, ',');
    while (h_it.next()) |tok| {
        if (std.mem.eql(u8, tok, host_ip)) return true;
        if (tok.len > host_ip.len + 3 and tok[0] == '[' and
            std.mem.startsWith(u8, tok[1..], host_ip) and
            std.mem.startsWith(u8, tok[1 + host_ip.len ..], "]:"))
        {
            return true;
        }
    }
    return false;
}

pub fn hasKnownHostEntryInText(content: []const u8, host_ip: []const u8) bool {
    if (host_ip.len == 0) return false;
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |raw| {
        if (knownHostLineMatches(raw, host_ip)) return true;
    }
    return false;
}

pub const KnownHostStatus = enum {
    pinned,
    absent,
    read_error,
};

pub fn lookupKnownHostStatus(host_ip: []const u8) KnownHostStatus {
    if (@import("builtin").is_test or host_ip.len == 0) return .absent;
    const raw = common.readBinaryFile(
        sysconfig.ROOT_KNOWN_HOSTS_PATH,
        MAX_KNOWN_HOSTS_BYTES,
    ) catch |err| {
        return if (err == error.FileNotFound) .absent else .read_error;
    };
    defer common.unmapBinaryFile(raw);
    return if (hasKnownHostEntryInText(raw, host_ip)) .pinned else .absent;
}

test "ssh/quote: POSIX shell escaping, known_hosts, and fail-closed deny" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const q1 = try quotePosixShellArg(t.allocator, "hello; rm -rf /");
    defer t.allocator.free(q1);
    try t.expectEqualStrings("'hello; rm -rf /'", q1);

    const q2 = try quotePosixShellArg(t.allocator, "a'b");
    defer t.allocator.free(q2);
    try t.expectEqualStrings("'a'\\''b'", q2);

    const kh = "127.0.0.1 ssh-ed25519 AAAATEST\n" ++
        "worker,[10.0.3.3]:2222 ssh-ed25519 AAAATEST\n";
    try t.expect(hasKnownHostEntryInText(kh, "127.0.0.1"));
    try t.expect(hasKnownHostEntryInText(kh, "10.0.3.3"));
    try t.expect(!hasKnownHostEntryInText(kh, "10.0.3.20"));

    // DSX-047: child SSH is unconditionally denied.
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try t.expect(!enforceChildSshAccess(&cl, 4, "web", "web"));
}
