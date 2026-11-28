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

/// Loads saved RAM pages and architectural state from `snap_id` into
/// `child_cid`, re-applies Invariant I1 net and package attenuation against
/// the current parent, and activates the cloned guest.
pub fn applyInitFromSnapshot(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    child_cid: usize,
    snap_id: []const u8,
    final_ip: []const u8,
    target_ram_bytes: usize,
    fallback_entry_gpa: u64,
    fallback_dtb_gpa: u64,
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
    const target_ram_mb = target_ram_bytes / (1024 * 1024);
    if (meta.ram_mb > target_ram_mb) return error.InvalidRamSize;

    try client.snapshotOp(child_cid, .pause, null);
    var mem_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const mem_path = std.fmt.bufPrint(&mem_buf, "{s}.mem", .{snap_z}) catch
        return error.PathTooLong;
    const pages = try snap_mem.restoreChildRamPages(
        client,
        child_cid,
        mem_path,
        meta.base_gpa,
        target_ram_mb,
    );
    try snap_restore.reattenuateChildCapabilities(
        allocator,
        client,
        child_cid,
        final_ip,
    );
    try stampCloneIdentityManifest(allocator, client, child_cid);

    var arch_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const arch_path =
        std.fmt.bufPrint(&arch_buf, "{s}.arch", .{snap_z}) catch
            return error.PathTooLong;
    if (common.readBinaryFile(arch_path, common.MAX_MANIFEST_SIZE)) |raw| {
        defer common.unmapBinaryFile(raw);
        if (raw.len != @sizeOf(api.SnapshotArchState)) {
            return error.InvalidSnapshot;
        }
        const arch_st = try allocator.create(api.SnapshotArchState);
        defer allocator.destroy(arch_st);
        @memcpy(std.mem.asBytes(arch_st), raw);
        try client.snapshotOp(
            child_cid,
            .restore_arch,
            std.mem.asBytes(arch_st),
        );
    } else |err| switch (err) {
        error.FileNotFound => {
            _ = try client.startGuest(
                child_cid,
                fallback_entry_gpa,
                fallback_dtb_gpa,
            );
        },
        else => return err,
    }
    return pages;
}

test "vm/clone: submodule declarations compile cleanly" {
    std.testing.refAllDecls(@This());
}
