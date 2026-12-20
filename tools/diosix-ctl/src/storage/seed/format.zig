// Validated Cloud-Init & Network Interfaces Formatters (DSX-049).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passkey = @import("../../passkey.zig");
const ssh = @import("../../ssh.zig");

pub const SeedOptions = struct {
    hostname: []const u8 = "diosix-guest",
    ip: []const u8 = "192.168.10.2",
    gateway: []const u8 = "192.168.10.1",
    pubkey_line: []const u8 = "",
};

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

test "storage/seed/format: DSX-049 rejects YAML/newline injection" {
    const t = std.testing;
    const alloc = t.allocator;
    try t.expectError(
        error.InvalidSeedHostname,
        formatCloudInitUserData(alloc, .{
            .hostname = "vm\nruncmd:\n  - id",
            .ip = "192.168.10.5",
        }),
    );
    try t.expectError(
        error.InvalidSeedIp,
        formatCloudInitNetworkConfig(alloc, .{
            .hostname = "ubuntu-vm",
            .ip = "192.168.10.5\n    routes:",
        }),
    );
    try t.expectError(
        error.InvalidSeedPubkey,
        formatCloudInitUserData(alloc, .{
            .hostname = "ubuntu-vm",
            .ip = "192.168.10.5",
            .pubkey_line = "ssh-ed25519 AAAA\nruncmd: [id]",
        }),
    );
}
