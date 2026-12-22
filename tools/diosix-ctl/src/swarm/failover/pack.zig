// Standby Root State Packing & Allowlisted Restoration (DSX-007).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const skills = @import("../../agent/skills.zig");

pub const BUNDLE_MAGIC = "DSXFO01";
const MAX_SINGLE_ITEM_BYTES: usize = 256 * 1024;

pub const ReplicatedFileSpec = struct {
    rel_path: []const u8,
    mode: usize,
};

pub const REPLICATED_SPECS = [_]ReplicatedFileSpec{
    .{ .rel_path = "keys/authorized_passkeys", .mode = 0o600 },
    .{ .rel_path = "keys/id_management", .mode = 0o600 },
    .{ .rel_path = "keys/id_management.pub", .mode = 0o644 },
    .{ .rel_path = "keys/passkey_mldsa87", .mode = 0o600 },
    .{ .rel_path = "keys/.passkey_seal.key", .mode = 0o600 },
    .{ .rel_path = "keys/swarm_mldsa87", .mode = 0o600 },
    .{ .rel_path = "keys/swarm_mldsa87.pub", .mode = 0o644 },
    .{ .rel_path = "keys/swarm_mlkem1024", .mode = 0o600 },
    .{ .rel_path = "keys/swarm_mlkem1024.pub", .mode = 0o644 },
    .{ .rel_path = "keys/tripwire.secret", .mode = 0o600 },
    .{ .rel_path = "keys/tripwire-webhook.secret", .mode = 0o600 },
    .{ .rel_path = "keys/llm.secret", .mode = 0o600 },
    .{ .rel_path = "charter/active.toml", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/charter.toml", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/swarm.toml", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/INSTRUCTIONS.md", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/RULES.md", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/prompts/root.md", .mode = 0o644 },
    .{ .rel_path = "diosix.toml", .mode = 0o644 },
};

pub fn findAllowedSpec(rel_path: []const u8) ?ReplicatedFileSpec {
    for (REPLICATED_SPECS) |sp| {
        if (std.mem.eql(u8, sp.rel_path, rel_path)) return sp;
    }
    return null;
}

/// Reads allowlisted state files and allocates the exact plaintext buffer once
/// so secret key material is never copied across growing reallocations.
pub fn packStateDirAlloc(
    allocator: std.mem.Allocator,
    state_dir: []const u8,
) ![]u8 {
    const LoadedItem = struct {
        rel_path: []const u8 = "",
        data: []u8 = &.{},
    };
    var items: [REPLICATED_SPECS.len]LoadedItem = @splat(.{});
    var count: usize = 0;
    defer for (items[0..count]) |it| {
        std.crypto.secureZero(u8, it.data);
        allocator.free(it.data);
    };

    var total_len: usize = BUNDLE_MAGIC.len + 4;
    for (REPLICATED_SPECS) |sp| {
        const full = try allocator.print(
            "{s}/{s}",
            .{ state_dir, sp.rel_path },
        );
        defer allocator.free(full);
        const data = skills.readRegularFileNoFollow(
            allocator,
            linux.AT.FDCWD,
            full,
            MAX_SINGLE_ITEM_BYTES,
        ) catch continue;
        items[count] = .{ .rel_path = sp.rel_path, .data = data };
        count += 1;
        total_len += 6 + sp.rel_path.len + data.len;
    }

    const out = try allocator.alloc(u8, total_len);
    errdefer {
        std.crypto.secureZero(u8, out);
        allocator.free(out);
    }
    var pos: usize = 0;
    @memcpy(out[pos..][0..BUNDLE_MAGIC.len], BUNDLE_MAGIC);
    pos += BUNDLE_MAGIC.len;
    std.mem.writeInt(u32, out[pos..][0..4], @intCast(count), .little);
    pos += 4;
    for (items[0..count]) |it| {
        std.mem.writeInt(
            u16,
            out[pos..][0..2],
            @intCast(it.rel_path.len),
            .little,
        );
        std.mem.writeInt(
            u32,
            out[pos + 2 ..][0..4],
            @intCast(it.data.len),
            .little,
        );
        pos += 6;
        @memcpy(out[pos..][0..it.rel_path.len], it.rel_path);
        pos += it.rel_path.len;
        @memcpy(out[pos..][0..it.data.len], it.data);
        pos += it.data.len;
    }
    return out;
}

pub fn restorePackedState(
    allocator: std.mem.Allocator,
    plain: []const u8,
    target_state_dir: []const u8,
) !usize {
    if (plain.len < BUNDLE_MAGIC.len + 4 or
        !std.mem.eql(u8, plain[0..BUNDLE_MAGIC.len], BUNDLE_MAGIC))
    {
        return error.InvalidFailoverBundle;
    }
    const count = std.mem.readInt(
        u32,
        plain[BUNDLE_MAGIC.len..][0..4],
        .little,
    );
    var pos: usize = BUNDLE_MAGIC.len + 4;
    var restored: usize = 0;

    for (0..count) |_| {
        if (pos + 6 > plain.len) return error.InvalidFailoverBundle;
        const rlen: usize = std.mem.readInt(u16, plain[pos..][0..2], .little);
        const dlen: usize = std.mem.readInt(
            u32,
            plain[pos + 2 ..][0..4],
            .little,
        );
        pos += 6;
        const p_end = std.math.add(usize, pos, rlen) catch
            return error.InvalidFailoverBundle;
        const d_end = std.math.add(usize, p_end, dlen) catch
            return error.InvalidFailoverBundle;
        if (d_end > plain.len) return error.InvalidFailoverBundle;
        const rel = plain[pos..p_end];
        const data = plain[p_end..d_end];
        pos = d_end;

        const sp = findAllowedSpec(rel) orelse continue;
        const dst = try allocator.print(
            "{s}/{s}",
            .{ target_state_dir, sp.rel_path },
        );
        defer allocator.free(dst);
        if (sp.mode == 0o600) {
            common.ensurePrivateParentDir(dst);
            try common.writePrivateFile(dst, data);
        } else {
            common.ensureParentDir(dst);
            try common.writeFileWithMode(dst, data, sp.mode);
        }
        restored += 1;
    }
    return restored;
}

test "swarm/failover/pack: finds allowlisted specs and rejects unknown paths" {
    std.testing.refAllDecls(@This());
    try std.testing.expect(findAllowedSpec("keys/llm.secret") != null);
    try std.testing.expect(findAllowedSpec("../etc/shadow") == null);
}
