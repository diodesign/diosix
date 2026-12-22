// Failover Trust Anchor & Monotonic Epoch Persistence Helpers (DSX-007).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const keys = @import("../envelope/keys.zig");
const sysconfig = @import("../../sysconfig.zig");

/// Pinned Root ML-DSA-87 pubkey lives in immutable pre-mount `/etc/diosix/`,
/// NEVER co-located inside writable `DIOSIX_DATA` (`/var/lib/diosix/`).
pub const DEFAULT_FAILOVER_SIGNER_PUB_PATH =
    "/etc/diosix/failover-root.pub";
pub const DEFAULT_FAILOVER_EPOCH_PATH = "/etc/diosix/failover-epoch";
const MANIFEST_ROOT_PUB_HDR = "# diosix-failover-root-pub:";

pub fn isPathUnderDir(path: []const u8, dir: []const u8) bool {
    const d = std.mem.trimEnd(u8, dir, "/");
    if (d.len == 0 or path.len < d.len) return false;
    if (!std.mem.startsWith(u8, path, d)) return false;
    return path.len == d.len or path[d.len] == '/';
}

pub fn isCoLocatedPath(a: []const u8, b: []const u8) bool {
    const da = std.fs.path.dirname(a) orelse return false;
    const db = std.fs.path.dirname(b) orelse return false;
    return std.mem.eql(u8, da, db);
}

fn extractManifestRootPub(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    out_pk: *[api.MISSION_PUBKEY_LEN]u8,
) bool {
    if (client.dev_fd == null) return false;
    const mbuf = allocator.alloc(u8, common.MAX_MANIFEST_SIZE) catch
        return false;
    defer allocator.free(mbuf);
    const mlen = client.getManifest(common.CID_SELF, mbuf) catch return false;
    var it = std.mem.splitScalar(u8, mbuf[0..mlen], '\n');
    while (it.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (!std.mem.startsWith(u8, line, MANIFEST_ROOT_PUB_HDR)) continue;
        const hex = common.trimWhitespace(line[MANIFEST_ROOT_PUB_HDR.len..]);
        if (keys.decodeFixedHex(hex, out_pk)) return true;
    }
    return false;
}

pub fn loadPinnedFailoverRootPub(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    bundle_path: []const u8,
    root_pub_path: []const u8,
    target_state_dir: []const u8,
    out_pk: *[api.MISSION_PUBKEY_LEN]u8,
) !void {
    if (extractManifestRootPub(allocator, client, out_pk)) return;
    if (isPathUnderDir(root_pub_path, sysconfig.VAR_LIB_DIOSIX_DIR) or
        isPathUnderDir(root_pub_path, target_state_dir) or
        isCoLocatedPath(root_pub_path, bundle_path))
    {
        return error.UntrustedRootPubPath;
    }
    const praw = try common.readBinaryFile(root_pub_path, 16 * 1024);
    defer common.unmapBinaryFile(praw);
    if (!keys.decodeFixedHex(common.trimWhitespace(praw), out_pk)) {
        return error.InvalidFailoverBundle;
    }
}

pub fn readPersistedEpoch(path: []const u8) u64 {
    const raw = common.readBinaryFile(path, 64) catch return 0;
    defer common.unmapBinaryFile(raw);
    return std.fmt.parseInt(u64, common.trimWhitespace(raw), 10) catch 0;
}

pub fn writePersistedEpoch(path: []const u8, epoch: u64) void {
    var buf: [32]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "{d}\n", .{epoch}) catch return;
    common.ensureParentDir(path);
    common.writePrivateFile(path, s) catch {};
}

test "swarm/failover/anchor: detects DIOSIX_DATA and co-located paths" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(
        isPathUnderDir("/var/lib/diosix/failover/root.pub", "/var/lib/diosix"),
    );
    try t.expect(
        !isPathUnderDir("/etc/diosix/failover-root.pub", "/var/lib/diosix"),
    );
    try t.expect(isCoLocatedPath("/a/b/bundle.pqc", "/a/b/root.pub"));
    try t.expect(!isCoLocatedPath("/a/b/bundle.pqc", "/etc/diosix/root.pub"));
}
