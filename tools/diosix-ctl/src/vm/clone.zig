// Snapshot-Initialized VM Cloning (--init-from).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const manifest = @import("../manifest.zig");
const snapshot = @import("../snapshot.zig");
const snap_mem = @import("../snapshot/memory.zig");
const snap_restore = @import("../snapshot/restore.zig");

fn stampCloneIdentityManifest(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    child_cid: usize,
) !void {
    var rnd: [16]u8 = @splat(0);
    try common.generateEntropyBytes(&rnd);
    const clone_hex = try allocator.print("{x}", .{rnd});
    defer allocator.free(clone_hex);

    manifest.upsertManifestHeaders(allocator, client, child_cid, &.{
        .{ .prefix = "# diosix-clone-id:", .value = clone_hex },
    }) catch |err| {
        if (err != error.PermissionDenied) return err;
    };
}

/// Loads saved RAM pages from `snap_id` into `child_cid` and re-applies
/// Invariant I1 net and package attenuation against the current parent.
pub fn applyInitFromSnapshot(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    child_cid: usize,
    snap_id: []const u8,
    final_ip: []const u8,
) !usize {
    const sys_cfg = common.loadRuntimeSystemConfig();
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const snap_z = snapshot.findMatchingSnapshotPathZ(
        sys_cfg.snapshotsDir(),
        null,
        snap_id,
        &z_buf,
    ) orelse return error.SnapshotNotFound;

    const snap_raw = try common.readBinaryFile(
        snap_z,
        common.MAX_MANIFEST_SIZE,
    );
    defer common.unmapBinaryFile(snap_raw);
    const meta = snap_mem.parseSnapMetadata(snap_raw);

    var mem_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const mem_path = std.fmt.bufPrint(&mem_buf, "{s}.mem", .{snap_z}) catch
        return error.PathTooLong;
    const pages = try snap_mem.restoreChildRamPages(
        client,
        child_cid,
        mem_path,
        meta.base_gpa,
    );
    try snap_restore.reattenuateChildCapabilities(
        allocator,
        client,
        child_cid,
        final_ip,
    );
    try stampCloneIdentityManifest(allocator, client, child_cid);
    return pages;
}

test "vm/clone: submodule declarations compile cleanly" {
    std.testing.refAllDecls(@This());
}
