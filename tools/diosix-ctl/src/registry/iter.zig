// Guest Registry Entry Types and Streaming TOML Iterator.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const manifest = @import("../manifest.zig");

pub const GuestRegistryKey = enum {
    cid,
    name,
    image,
    vcpus,
    ram,
    disk,
    cdrom,
    ip,
    trust,
    status,
    confidential,
    steward,
    standby_root,
    leaf,
    net_mode,
    upstream_cid,
};

pub const GuestSecurityFlags = struct {
    confidential: bool = false,
    steward: bool = false,
    standby_root: bool = false,
    leaf: bool = false,
    net_mode: []const u8 = "",
    upstream_cid: usize = 0,
};

pub const GuestRegistryEntry = struct {
    cid: usize = 0,
    name: []const u8 = "",
    image: []const u8 = "",
    vcpus: usize = 1,
    ram: []const u8 = "256 MB",
    disk: []const u8 = "",
    cdrom: []const u8 = "",
    ip: []const u8 = "",
    trust: []const u8 = "untrusted",
    status: []const u8 = "running",
    confidential: bool = false,
    steward: bool = false,
    standby_root: bool = false,
    leaf: bool = false,
    net_mode: []const u8 = "",
    upstream_cid: usize = 0,
};

pub const GuestRegistryIter = struct {
    lexer: manifest.ManifestLexer,
    done: bool = false,

    pub fn init(content: []const u8) GuestRegistryIter {
        return .{ .lexer = manifest.ManifestLexer.init(content) };
    }

    pub fn next(self: *GuestRegistryIter) ?GuestRegistryEntry {
        if (self.done) return null;
        var entry = GuestRegistryEntry{};
        while (true) {
            const tok = self.lexer.next();
            if (tok.tag == .eof) {
                self.done = true;
                if (entry.cid > 0 or entry.name.len > 0) return entry;
                return null;
            }
            if (tok.tag == .bracket_open) {
                if (entry.cid > 0 or entry.name.len > 0) return entry;
                entry = GuestRegistryEntry{};
                continue;
            }
            if (tok.tag == .ident or tok.tag == .string) {
                const key = tok.val;
                if (self.lexer.next().tag != .equals) continue;
                const val = self.lexer.next().val;
                if (std.meta.stringToEnum(GuestRegistryKey, key)) |gk| {
                    switch (gk) {
                        .cid => {
                            entry.cid =
                                std.fmt.parseInt(usize, val, 10) catch 0;
                        },
                        .name => entry.name = val,
                        .image => entry.image = val,
                        .vcpus => {
                            entry.vcpus =
                                std.fmt.parseInt(usize, val, 10) catch 1;
                        },
                        .ram => entry.ram = val,
                        .disk => entry.disk = val,
                        .cdrom => entry.cdrom = val,
                        .ip => entry.ip = val,
                        .trust => entry.trust = val,
                        .status => entry.status = val,
                        .confidential => {
                            entry.confidential = std.mem.eql(u8, val, "true");
                        },
                        .steward => {
                            entry.steward = std.mem.eql(u8, val, "true");
                        },
                        .standby_root => {
                            entry.standby_root = std.mem.eql(u8, val, "true");
                        },
                        .leaf => entry.leaf = std.mem.eql(u8, val, "true"),
                        .net_mode => entry.net_mode = val,
                        .upstream_cid => {
                            entry.upstream_cid =
                                std.fmt.parseInt(usize, val, 10) catch 0;
                        },
                    }
                }
            }
        }
    }
};

test "registry/iter: streams GuestRegistryEntry records" {
    std.testing.refAllDecls(@This());
    const sample =
        \\[[guest]]
        \\cid = 2
        \\name = "alpha"
        \\ip = "10.0.3.2"
        \\upstream_cid = 3
    ;
    var iter = GuestRegistryIter.init(sample);
    const e1 = iter.next().?;
    try std.testing.expectEqual(@as(usize, 2), e1.cid);
    try std.testing.expectEqualStrings("alpha", e1.name);
    try std.testing.expectEqual(@as(usize, 3), e1.upstream_cid);
    try std.testing.expect(iter.next() == null);
}
