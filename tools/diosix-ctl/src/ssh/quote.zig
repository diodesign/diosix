// SSH Quoting, Known-Hosts Pinning, and Router Chain Detection Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");

const MAX_KNOWN_HOSTS_BYTES: usize = 64 * 1024;
const PROC_ROUTE_READ_MAX: usize = 64 * 1024;

pub const SshDenyReason = enum {
    none,
    confidential,
    net_isolated,
};

pub fn checkRegistrySshDeny(
    reg_content: []const u8,
    target_str: []const u8,
    resolved_cid: usize,
) SshDenyReason {
    var iter = common.GuestRegistryIter.init(reg_content);
    while (iter.next()) |e| {
        if (!common.matchTarget(target_str, resolved_cid, e.cid, e.name)) {
            continue;
        }
        if (e.confidential or e.steward or e.standby_root) {
            return .confidential;
        }
        if (std.mem.eql(u8, e.net_mode, "none")) return .net_isolated;
        return .none;
    }
    return .none;
}

/// Checks local registry & M-mode containment before launching child SSH.
pub fn enforceChildSshAccess(
    client: *api.DiosixClient,
    resolved_cid: usize,
    resolved_name: []const u8,
    target_str: []const u8,
) bool {
    if (common.readBinaryFile(
        common.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |reg_raw| {
        defer common.unmapBinaryFile(reg_raw);
        switch (checkRegistrySshDeny(reg_raw, target_str, resolved_cid)) {
            .confidential => {
                common.printFmt(
                    "Error: Management SSH to confidential guest '{s}' " ++
                        "is prohibited.\n",
                    .{resolved_name},
                );
                return false;
            },
            .net_isolated => {
                common.printFmt(
                    "Error: Guest '{s}' is network-isolated (--net none); " ++
                        "SSH unavailable.\n",
                    .{resolved_name},
                );
                return false;
            },
            .none => {},
        }
    } else |_| {}

    if (resolved_cid >= common.CID_FIRST_CHILD) {
        if (client.queryContainment(resolved_cid)) |cinfo| {
            if (cinfo.effectiveMode() == .jail) {
                common.printFmt(
                    "Error: Guest '{s}' (CID {d}) is in M-mode jail " ++
                        "containment.\n",
                    .{ resolved_name, resolved_cid },
                );
                return false;
            }
        } else |_| {}
    }
    return true;
}

/// POSIX single-quote escapes `arg` (`'` -> `'\''`) so multi-argument SSH
/// invocations cannot inject shell operators on the remote host.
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

/// Matches a `known_hosts` line whose host field contains `host_ip` (plain or
/// bracketed `[host_ip]:port`, across comma-separated host lists).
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

/// Returns true when `/root/.ssh/known_hosts` already pins `host_ip`.
pub fn hasKnownHostEntry(host_ip: []const u8) bool {
    return lookupKnownHostStatus(host_ip) == .pinned;
}

/// Returns true if `cid` routes through a sibling child router VM (`>= 2`).
pub fn isChildRoutedViaRouter(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cid: usize,
    ip_addr: []const u8,
    parse_ipv4_fn: fn ([]const u8) ?u32,
) bool {
    if (cid >= common.CID_FIRST_CHILD) {
        const m_buf = allocator.alloc(u8, common.MAX_MANIFEST_SIZE) catch null;
        if (m_buf) |mb| {
            defer allocator.free(mb);
            if (client.getManifest(cid, mb)) |mlen| {
                var lines = std.mem.splitScalar(u8, mb[0..mlen], '\n');
                while (lines.next()) |raw_line| {
                    const t = common.trimWhitespace(raw_line);
                    const pfx = "# diosix-net-upstream-cid:";
                    if (std.mem.startsWith(u8, t, pfx)) {
                        const val = common.trimWhitespace(t[pfx.len..]);
                        const up = std.fmt.parseInt(usize, val, 10) catch 0;
                        if (up >= common.CID_FIRST_CHILD) return true;
                    }
                }
            } else |_| {}
        }
    }
    if (parse_ipv4_fn(ip_addr)) |ip_be| {
        if (common.readBinaryFile("/proc/net/route", PROC_ROUTE_READ_MAX)) |r| {
            defer common.unmapBinaryFile(r);
            if (net_http.peer.hasGatewayRouteOnDev(r, ip_be, "diosix0")) {
                return true;
            }
        } else |_| {}
    }
    return false;
}

test "ssh/quote: POSIX shell escaping and known_hosts lookup" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const q1 = try quotePosixShellArg(t.allocator, "hello; rm -rf /");
    defer t.allocator.free(q1);
    try t.expectEqualStrings("'hello; rm -rf /'", q1);

    const q2 = try quotePosixShellArg(t.allocator, "a'b");
    defer t.allocator.free(q2);
    try t.expectEqualStrings("'a'\\''b'", q2);

    const kh = "10.0.3.2 ssh-ed25519 AAAATEST\n" ++
        "worker,[10.0.3.3]:2222 ssh-ed25519 AAAATEST\n" ++
        "[10.0.3.4]:2200 ssh-ed25519 AAAATEST\n";
    try t.expect(hasKnownHostEntryInText(kh, "10.0.3.2"));
    try t.expect(hasKnownHostEntryInText(kh, "10.0.3.3"));
    try t.expect(hasKnownHostEntryInText(kh, "10.0.3.4"));
    try t.expect(!hasKnownHostEntryInText(kh, "10.0.3.20"));

    const reg =
        \\[[guest]]
        \\cid = 2
        \\name = "vault-1"
        \\confidential = true
        \\net_mode = "none"
        \\[[guest]]
        \\cid = 3
        \\name = "airgap"
        \\confidential = false
        \\net_mode = "none"
        \\[[guest]]
        \\cid = 4
        \\name = "web"
        \\confidential = false
        \\net_mode = "local"
        \\[[guest]]
        \\cid = 5
        \\name = "steward-1"
        \\steward = true
        \\net_mode = "local"
        \\[[guest]]
        \\cid = 6
        \\name = "standby-1"
        \\standby_root = true
        \\net_mode = "local"
    ;
    try t.expectEqual(
        SshDenyReason.confidential,
        checkRegistrySshDeny(reg, "vault-1", 2),
    );
    try t.expectEqual(
        SshDenyReason.net_isolated,
        checkRegistrySshDeny(reg, "airgap", 3),
    );
    try t.expectEqual(
        SshDenyReason.none,
        checkRegistrySshDeny(reg, "web", 4),
    );
    try t.expectEqual(
        SshDenyReason.confidential,
        checkRegistrySshDeny(reg, "steward-1", 5),
    );
    try t.expectEqual(
        SshDenyReason.confidential,
        checkRegistrySshDeny(reg, "standby-1", 6),
    );
}
