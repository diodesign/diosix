// Forensic Snapshot Capture and Bounded Retention for Andon Cord Incidents.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const skills = @import("../../agent/skills.zig");
const common = @import("../../common.zig");
const snap_mem = @import("../../snapshot/memory.zig");

const MAX_FORENSIC_SNAPSHOTS: usize = 8;

const ForensicSnapEntry = struct {
    name: []u8,
    mtime_sec: i64,
};

fn unlinkForensicTriplet(dir: []const u8, snap_name: []const u8) void {
    const sfxs = [_][]const u8{ "", ".mem", ".arch" };
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    for (sfxs) |sfx| {
        const p = std.fmt.bufPrint(&pbuf, "{s}/{s}{s}", .{
            dir, snap_name, sfx,
        }) catch continue;
        var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
        const pz = common.toPathZ(p, &zbuf) orelse continue;
        _ = linux.unlink(pz.ptr);
    }
}

pub fn pruneOldForensicSnapshots(
    allocator: std.mem.Allocator,
    snaps_dir: []const u8,
    keep_max: usize,
) void {
    const dfd = skills.openDirNoFollow(linux.AT.FDCWD, snaps_dir) catch
        return;
    defer _ = linux.close(dfd);

    var found: std.ArrayList(ForensicSnapEntry) = .empty;
    defer {
        for (found.items) |it| allocator.free(it.name);
        found.deinit(allocator);
    }

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.getdents64(dfd, &dbuf, dbuf.len));
        if (rc <= 0) break;
        const total: usize = @intCast(rc);
        var off: usize = 0;
        while (off < total) {
            const de: *const common.LinuxDirent64 = @ptrCast(@alignCast(
                dbuf[off..].ptr,
            ));
            if (de.d_reclen == 0 or off + de.d_reclen > total) break;
            const dname = skills.direntName(dbuf[off .. off + de.d_reclen]);
            off += de.d_reclen;
            if (!std.mem.endsWith(u8, dname, ".snap") or
                std.mem.indexOf(u8, dname, "_forensic-c") == null)
            {
                continue;
            }
            var nbuf: [common.MAX_PATH_LEN]u8 = undefined;
            const nz = common.toPathZ(dname, &nbuf) orelse continue;
            var st: linux.Statx = undefined;
            var mt: i64 = 0;
            const sx: isize = @bitCast(linux.statx(
                dfd,
                nz.ptr,
                linux.AT.SYMLINK_NOFOLLOW,
                .{ .MTIME = true },
                &st,
            ));
            if (sx >= 0 and st.mask.MTIME) mt = st.mtime.sec;
            const dup = allocator.dupe(u8, dname) catch break;
            found.append(allocator, .{ .name = dup, .mtime_sec = mt }) catch {
                allocator.free(dup);
                break;
            };
        }
    }
    while (found.items.len > keep_max) {
        var old_i: usize = 0;
        for (found.items, 0..) |it, i| {
            if (it.mtime_sec < found.items[old_i].mtime_sec) old_i = i;
        }
        unlinkForensicTriplet(snaps_dir, found.items[old_i].name);
        allocator.free(found.items[old_i].name);
        _ = found.orderedRemove(old_i);
    }
}

pub fn captureForensicSnapshotAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    snaps_dir: []const u8,
    vm_name: []const u8,
    child_cid: usize,
) ![]u8 {
    if (builtin.is_test or client.dev_fd == null or
        child_cid < common.CID_FIRST_CHILD)
    {
        return allocator.dupe(u8, "");
    }
    const safe_name = if (common.isSafeIdentifier(vm_name))
        vm_name
    else
        "child";
    common.ensurePrivateDir(snaps_dir);
    const lock_path = try allocator.print("{s}/.forensic.lock", .{snaps_dir});
    defer allocator.free(lock_path);
    var fk = try common.FileLock.acquireExclusive(lock_path);
    defer fk.release();
    pruneOldForensicSnapshots(
        allocator,
        snaps_dir,
        MAX_FORENSIC_SNAPSHOTS - 1,
    );
    const snap_id = try allocator.print("forensic-c{d}", .{child_cid});
    defer allocator.free(snap_id);
    const snap_path = try allocator.print(
        "{s}/{s}_{s}.snap",
        .{ snaps_dir, safe_name, snap_id },
    );
    errdefer allocator.free(snap_path);
    const mem_path = try allocator.print("{s}.mem", .{snap_path});
    defer allocator.free(mem_path);
    const arch_path = try allocator.print("{s}.arch", .{snap_path});
    defer allocator.free(arch_path);
    if (arch_path.len >= common.MAX_PATH_LEN) {
        allocator.free(snap_path);
        return allocator.dupe(u8, "");
    }

    var cid_buf: [16]u8 = undefined;
    const cid_str = std.fmt.bufPrint(&cid_buf, "{d}", .{child_cid}) catch
        "child";
    var meta = snap_mem.queryTargetVmMeta(client, cid_str);
    const arch_st = try allocator.create(api.SnapshotArchState);
    defer allocator.destroy(arch_st);
    arch_st.* = .{};
    const arch_bytes = std.mem.asBytes(arch_st);
    client.snapshotOp(child_cid, .save_arch, arch_bytes) catch {
        allocator.free(snap_path);
        return allocator.dupe(u8, "guest_terminated");
    };
    common.writePrivateFile(arch_path, arch_bytes) catch |e| {
        common.printApiError("Warning: Write forensic arch state", e);
    };
    meta.saved_pages = snap_mem.dumpChildRamPages(
        client,
        child_cid,
        meta.ram_mb,
        meta.base_gpa,
        mem_path,
    ) catch 0;

    const hdr = try allocator.print(
        "[snapshot]\nversion = \"1.0\"\ntarget = \"{s}\"\ncid = {d}\n" ++
            "snap_id = \"{s}\"\nvcpus = {d}\nram_mb = {d}\n" ++
            "base_gpa = 0x{x}\npcpu_quota_pct = {d}\nsaved_pages = {d}\n" ++
            "status = \"saved\"\n",
        .{
            safe_name,
            child_cid,
            snap_id,
            meta.vcpus,
            meta.ram_mb,
            meta.base_gpa,
            meta.pcpu_quota_pct,
            meta.saved_pages,
        },
    );
    defer allocator.free(hdr);
    common.writePrivateFile(snap_path, hdr) catch |e| {
        common.printApiError("Warning: Write forensic snapshot header", e);
    };
    return snap_path;
}

test "tripwire/andon/forensics: retention pruning cleans oldest triplet" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const d = "/tmp/diosix-tw-snap-prune";
    _ = linux.mkdir(d, 0o700);
    defer _ = linux.rmdir(d);
    try common.writePrivateFile(d ++ "/a_forensic-c2.snap", "s1");
    try common.writePrivateFile(d ++ "/a_forensic-c2.snap.arch", "a1");
    try common.writePrivateFile(d ++ "/b_forensic-c3.snap", "s2");
    try common.writePrivateFile(d ++ "/c_forensic-c4.snap", "s3");
    pruneOldForensicSnapshots(t.allocator, d, 0);
    try t.expect(!common.fileExistsPath(d ++ "/a_forensic-c2.snap.arch"));
    try t.expect(!common.fileExistsPath(d ++ "/b_forensic-c3.snap"));
    try t.expect(!common.fileExistsPath(d ++ "/c_forensic-c4.snap"));
}
