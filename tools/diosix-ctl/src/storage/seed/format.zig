// Validated Cloud-Init & Network Interfaces Formatters (DSX-049).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passkey = @import("../../passkey.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const DEFAULT_SEED_IP = "10.0.3.2";
pub const DEFAULT_SEED_GATEWAY = sysconfig.DEFAULT_GATEWAY_IP;

pub const SeedOptions = struct {
    hostname: []const u8 = "diosix-guest",
    ip: []const u8 = DEFAULT_SEED_IP,
    gateway: []const u8 = DEFAULT_SEED_GATEWAY,
    pubkey_line: []const u8 = "",
};

/// Formats `<subnet_prefix><host_octet>` (e.g. `10.0.3.2`), falling back to
/// the default Diosix subnet if `prefix` is malformed.
pub fn deriveSubnetHostIp(
    prefix: []const u8,
    host_octet: u8,
    out_buf: *[32]u8,
) []const u8 {
    if (std.fmt.bufPrint(out_buf, "{s}{d}", .{ prefix, host_octet })) |cand| {
        if (ssh.parseIpv4(cand) != null) return cand;
    } else |_| {}
    return if (host_octet == 1) DEFAULT_SEED_GATEWAY else DEFAULT_SEED_IP;
}

/// Derives `<a.b.c>.1` from a valid IPv4 string `ip`.
pub fn deriveGatewayFromIp(ip: []const u8, out_buf: *[32]u8) ?[]const u8 {
    if (ssh.parseIpv4(ip) == null) return null;
    const dot = std.mem.lastIndexOfScalar(u8, ip, '.') orelse return null;
    return std.fmt.bufPrint(out_buf, "{s}.1", .{ip[0..dot]}) catch null;
}

/// Validates RFC 1123 hostname without control characters or YAML injection.
pub fn isValidSeedHostname(name: []const u8) bool {
    if (name.len == 0 or name.len > 63) return false;
    if (name[0] == '-' or name[name.len - 1] == '-') return false;
    for (name) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '.';
        if (!ok) return false;
    }
    return true;
}

/// Validates all `SeedOptions` fields before interpolating into cloud-init
/// YAML or `/etc/network/interfaces` (DSX-049).
pub fn validateSeedOptions(opts: SeedOptions) !void {
    if (!isValidSeedHostname(opts.hostname)) return error.InvalidSeedHostname;
    if (ssh.parseIpv4(opts.ip) == null) return error.InvalidSeedIp;
    if (ssh.parseIpv4(opts.gateway) == null) return error.InvalidSeedGateway;
    if (opts.pubkey_line.len > 0) {
        if (std.mem.indexOfAny(u8, opts.pubkey_line, "\r\n") != null) {
            return error.InvalidSeedPubkey;
        }
        if (passkey.parsePasskeyLine(opts.pubkey_line) == null) {
            return error.InvalidSeedPubkey;
        }
    }
}

pub fn formatCloudInitMetaData(
    allocator: std.mem.Allocator,
    opts: SeedOptions,
) ![]u8 {
    try validateSeedOptions(opts);
    return std.fmt.allocPrint(
        allocator,
        "instance-id: diosix-{s}\nlocal-hostname: {s}\n",
        .{ opts.hostname, opts.hostname },
    );
}

pub fn formatCloudInitUserData(
    allocator: std.mem.Allocator,
    opts: SeedOptions,
) ![]u8 {
    try validateSeedOptions(opts);
    if (opts.pubkey_line.len > 0) {
        return std.fmt.allocPrint(
            allocator,
            \\#cloud-config
            \\hostname: {s}
            \\disable_root: false
            \\ssh_pwauth: false
            \\users:
            \\  - name: root
            \\    ssh_authorized_keys:
            \\      - "{s}"
            \\
        ,
            .{ opts.hostname, opts.pubkey_line },
        );
    }
    return std.fmt.allocPrint(
        allocator,
        "#cloud-config\nhostname: {s}\ndisable_root: false\n",
        .{opts.hostname},
    );
}

pub fn formatCloudInitNetworkConfig(
    allocator: std.mem.Allocator,
    opts: SeedOptions,
) ![]u8 {
    try validateSeedOptions(opts);
    return std.fmt.allocPrint(
        allocator,
        \\version: 2
        \\ethernets:
        \\  eth0:
        \\    match:
        \\      name: "eth*"
        \\    addresses:
        \\      - {s}/24
        \\    gateway4: {s}
        \\
    ,
        .{ opts.ip, opts.gateway },
    );
}

pub fn formatInterfacesFile(
    allocator: std.mem.Allocator,
    opts: SeedOptions,
) ![]u8 {
    try validateSeedOptions(opts);
    return std.fmt.allocPrint(
        allocator,
        \\auto lo
        \\iface lo inet loopback
        \\
        \\auto eth0
        \\iface eth0 inet static
        \\    address {s}
        \\    netmask 255.255.255.0
        \\    gateway {s}
        \\
    ,
        .{ opts.ip, opts.gateway },
    );
}

pub const SEED_DIRS = [_][]const u8{
    "etc",                        "etc/network",   "keys",
    "root",                       "root/.ssh",     "var",
    "var/lib",                    "var/lib/cloud", "var/lib/cloud/seed",
    "var/lib/cloud/seed/nocloud",
};
pub const SEED_PRIVATE_DIRS = [_][]const u8{ "keys", "root", "root/.ssh" };
pub const SEED_BASE_FILES = [_][]const u8{
    "etc/hostname",
    "etc/network/interfaces",
    "var/lib/cloud/seed/nocloud/meta-data",
    "var/lib/cloud/seed/nocloud/user-data",
    "var/lib/cloud/seed/nocloud/network-config",
};
pub const SEED_PUBKEY_FILES = [_][]const u8{
    "root/.ssh/authorized_keys",
    "keys/authorized_passkeys",
};

/// Builds a `debugfs -w -f` script that creates dirs, enforces `0700` on
/// private dirs, runs `rm` before `write` for overwrites, and sets `0600`.
pub fn buildDebugfsScriptAlloc(
    allocator: std.mem.Allocator,
    stage_dir: []const u8,
    has_pubkey: bool,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (SEED_DIRS) |d| {
        const l = try allocator.print("mkdir {s}\n", .{d});
        defer allocator.free(l);
        try out.appendSlice(allocator, l);
    }
    for (SEED_PRIVATE_DIRS) |d| {
        const l = try allocator.print("sif {s} mode 040700\n", .{d});
        defer allocator.free(l);
        try out.appendSlice(allocator, l);
    }
    for (SEED_BASE_FILES) |f| {
        const l = try allocator.print(
            "rm {s}\nwrite {s}/{s} {s}\n",
            .{ f, stage_dir, f, f },
        );
        defer allocator.free(l);
        try out.appendSlice(allocator, l);
    }
    try out.appendSlice(
        allocator,
        "sif var/lib/cloud/seed/nocloud/user-data mode 0100600\n",
    );
    if (has_pubkey) {
        for (SEED_PUBKEY_FILES) |f| {
            const l = try allocator.print(
                "rm {s}\nwrite {s}/{s} {s}\nsif {s} mode 0100600\n",
                .{ f, stage_dir, f, f, f },
            );
            defer allocator.free(l);
            try out.appendSlice(allocator, l);
        }
    }
    return out.toOwnedSlice(allocator);
}

test "storage/seed/format: DSX-049 rejects YAML/newline injection" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    var ip_buf: [32]u8 = undefined;
    try t.expectEqualStrings(
        "10.0.9.2",
        deriveSubnetHostIp("10.0.9.", 2, &ip_buf),
    );
    try t.expectEqualStrings(
        "10.0.9.1",
        deriveSubnetHostIp("10.0.9.", 1, &ip_buf),
    );
    try t.expectEqualStrings(
        "10.0.3.1",
        deriveSubnetHostIp("bad", 1, &ip_buf),
    );
    try t.expectEqualStrings(
        "10.0.42.1",
        deriveGatewayFromIp("10.0.42.99", &ip_buf).?,
    );
    try t.expect(deriveGatewayFromIp("not-an-ip", &ip_buf) == null);

    try t.expectError(
        error.InvalidSeedHostname,
        formatCloudInitUserData(alloc, .{
            .hostname = "vm\nruncmd:\n  - id",
            .ip = "10.0.3.5",
        }),
    );
    try t.expectError(
        error.InvalidSeedIp,
        formatCloudInitNetworkConfig(alloc, .{
            .hostname = "ubuntu-vm",
            .ip = "10.0.3.5\n    routes:",
        }),
    );
    try t.expectError(
        error.InvalidSeedPubkey,
        formatCloudInitUserData(alloc, .{
            .hostname = "ubuntu-vm",
            .ip = "10.0.3.5",
            .pubkey_line = "ssh-ed25519 AAAA\nruncmd: [id]",
        }),
    );
}
