// Standby Root State Packing & Allowlisted Restoration (DSX-007, GAP-119).
//
// Replicates essential Root secrets/configs plus all verified `charter/bundle/`
// files (`prompts/*`, `skills/*`, `startup/*`, etc.) strictly bounded by
// `isSafeBundleRelPath` and mission bundle file-count/size caps.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const skills = @import("../../agent/skills.zig");
const common = @import("../../common.zig");
pub const bundle = @import("bundle.zig");

pub const BUNDLE_MAGIC = "DSXFO01";
const BUNDLE_PREFIX = bundle.BUNDLE_PREFIX;
const MAX_SINGLE_ITEM_BYTES = bundle.MAX_SINGLE_ITEM_BYTES;
const MAX_BUNDLE_FILES = bundle.MAX_BUNDLE_FILES;
const MAX_BUNDLE_TOTAL_BYTES = bundle.MAX_BUNDLE_TOTAL_BYTES;
const PackedItem = bundle.PackedItem;

pub const isAllowedBundleSubPath = bundle.isAllowedBundleSubPath;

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
    .{ .rel_path = "diosix.toml", .mode = 0o644 },
};

pub fn findAllowedSpec(rel_path: []const u8) ?ReplicatedFileSpec {
    for (REPLICATED_SPECS) |sp| {
        if (std.mem.eql(u8, sp.rel_path, rel_path)) return sp;
    }
    if (std.mem.startsWith(u8, rel_path, BUNDLE_PREFIX)) {
        const sub = rel_path[BUNDLE_PREFIX.len..];
        if (isAllowedBundleSubPath(sub)) {
            return .{ .rel_path = rel_path, .mode = 0o644 };
        }
    }
    return null;
}

fn freePackedItems(
    allocator: std.mem.Allocator,
    items: *std.ArrayList(PackedItem),
) void {
    for (items.items) |it| {
        allocator.free(it.rel_path);
        std.crypto.secureZero(u8, it.data);
        allocator.free(it.data);
    }
    items.deinit(allocator);
}

/// Reads allowlisted state files plus verified `charter/bundle/` files and
/// allocates the exact plaintext buffer once so secrets are never reallocated.
pub fn packStateDirAlloc(
    allocator: std.mem.Allocator,
    state_dir: []const u8,
) ![]u8 {
    var items: std.ArrayList(PackedItem) = .empty;
    defer freePackedItems(allocator, &items);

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
        errdefer {
            std.crypto.secureZero(u8, data);
            allocator.free(data);
        }
        const rel = try allocator.dupe(u8, sp.rel_path);
        errdefer allocator.free(rel);
        try items.append(allocator, .{ .rel_path = rel, .data = data });
    }
    try bundle.collectCharterBundleItems(allocator, state_dir, &items);

    var total_len: usize = BUNDLE_MAGIC.len + 4;
    for (items.items) |it| {
        total_len = std.math.add(
            usize,
            total_len,
            6 + it.rel_path.len + it.data.len,
        ) catch return error.BundleTooLarge;
    }

    const out = try allocator.alloc(u8, total_len);
    errdefer {
        std.crypto.secureZero(u8, out);
        allocator.free(out);
    }
    var pos: usize = 0;
    @memcpy(out[pos..][0..BUNDLE_MAGIC.len], BUNDLE_MAGIC);
    pos += BUNDLE_MAGIC.len;
    std.mem.writeInt(u32, out[pos..][0..4], @intCast(items.items.len), .little);
    pos += 4;
    for (items.items) |it| {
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
    var bundle_files: usize = 0;
    var bundle_bytes: usize = 0;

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
        if (dlen > MAX_SINGLE_ITEM_BYTES) return error.BundleTooLarge;
        if (std.mem.startsWith(u8, rel, BUNDLE_PREFIX)) {
            const sub = rel[BUNDLE_PREFIX.len..];
            if (!std.mem.eql(u8, sub, "charter.toml")) {
                if (bundle_files >= MAX_BUNDLE_FILES) {
                    return error.TooManyBundleFiles;
                }
                bundle_files += 1;
            }
            bundle_bytes = std.math.add(usize, bundle_bytes, dlen) catch
                return error.BundleTooLarge;
            if (bundle_bytes > MAX_BUNDLE_TOTAL_BYTES) {
                return error.BundleTooLarge;
            }
        }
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

test "swarm/failover/pack: validates bundle paths and rejects traversal" {
    _ = bundle;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(findAllowedSpec("keys/llm.secret") != null);
    try t.expect(
        findAllowedSpec("charter/bundle/prompts/stewards/ops.md") != null,
    );
    try t.expect(
        findAllowedSpec("charter/bundle/prompts/units/web.md") != null,
    );
    try t.expect(
        findAllowedSpec("charter/bundle/skills/db-ops/SKILL.md") != null,
    );
    try t.expect(
        findAllowedSpec("charter/bundle/skills/db-ops/references/a.md") !=
            null,
    );
    try t.expect(findAllowedSpec("charter/bundle/startup/root.sh") != null);
    try t.expect(
        findAllowedSpec("charter/bundle/startup/stewards/ops.sh") != null,
    );
    try t.expect(
        findAllowedSpec("charter/bundle/startup/units/web.sh") != null,
    );
    try t.expect(findAllowedSpec("charter/bundle/charter.sig") == null);
    try t.expect(findAllowedSpec("charter/bundle/ROGUE.txt") == null);
    try t.expect(findAllowedSpec("charter/bundle/../escape.txt") == null);
    try t.expect(findAllowedSpec("../etc/shadow") == null);
}
