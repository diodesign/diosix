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
const snap_auth = @import("../../snapshot/auth.zig");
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
    meta.cid = child_cid;
    meta.target = safe_name;
    meta.snap_id = snap_id;
    const arch_st = try allocator.create(api.SnapshotArchState);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(arch_st));
        allocator.destroy(arch_st);
    }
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

    writeSignedForensicManifest(allocator, snap_path, &meta, null) catch |e| {
        common.printApiError("Warning: Sign forensic snapshot", e);
    };
    return snap_path;
}

const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

/// Formats and writes a signed forensic `.snap` manifest with `[auth]`
/// SHA-384 digests and ML-DSA-87 signature (`GAP-083`).
pub fn writeSignedForensicManifest(
    allocator: std.mem.Allocator,
    snap_path: []const u8,
    meta: *const snap_mem.SavedVmMeta,
    seed_override: ?*const [MLDSA87.seed_length]u8,
) !void {
    const auth_sec = try snap_auth.formatHostSignedAuthSectionAlloc(
        allocator,
        snap_path,
        meta,
        seed_override,
    );
    defer allocator.free(auth_sec);

    const hdr = try allocator.print(
        "[snapshot]\nversion = \"1.0\"\ntarget = \"{s}\"\ncid = {d}\n" ++
            "snap_id = \"{s}\"\nvcpus = {d}\nram_mb = {d}\n" ++
            "base_gpa = 0x{x}\npcpu_quota_pct = {d}\nsaved_pages = {d}\n" ++
            "status = \"saved\"\n\n[auth]\n{s}",
        .{
            meta.target,
            meta.cid,
            meta.snap_id,
            meta.vcpus,
            meta.ram_mb,
            meta.base_gpa,
            meta.pcpu_quota_pct,
            meta.saved_pages,
            auth_sec,
        },
    );
    defer allocator.free(hdr);
    try common.writePrivateFile(snap_path, hdr);
}

test "tripwire/andon/forensics: retention pruning & signed [auth] manifest" {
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

    // GAP-083: forensic snapshot writes [auth] ML-DSA-87 + SHA-384 section.
    const sp = d ++ "/w_forensic-c2.snap";
    const mp = sp ++ ".mem";
    const ap = sp ++ ".arch";
    defer {
        _ = linux.unlink(sp);
        _ = linux.unlink(mp);
        _ = linux.unlink(ap);
    }
    try common.writePrivateFile(mp, "DSXMEM01");
    try common.writePrivateFile(ap, "ARCHSTATE");
    const seed: [MLDSA87.seed_length]u8 = @splat(0x71);
    const kp = try t.allocator.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        t.allocator.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed);
    const pk_bytes = kp.public_key.toBytes();
    const meta = snap_mem.SavedVmMeta{
        .target = "w",
        .snap_id = "forensic-c2",
        .cid = 2,
        .vcpus = 1,
        .ram_mb = 128,
        .base_gpa = snap_mem.GUEST_BASE_GPA,
        .pcpu_quota_pct = 25,
        .saved_pages = 0,
    };
    try writeSignedForensicManifest(t.allocator, sp, &meta, &seed);
    const raw = try common.readBinaryFile(sp, 16384);
    defer common.unmapBinaryFile(raw);
    try t.expect(std.mem.indexOf(u8, raw, "[auth]\n") != null);
    const parsed_meta = snap_mem.parseSnapMetadata(raw);
    var verified = try snap_auth.verifyAndLoadSnapshotAtPath(
        t.allocator,
        sp,
        raw,
        &parsed_meta,
        &pk_bytes,
    );
    defer verified.deinit();
    try t.expectEqualStrings("DSXMEM01", verified.mem_data.?);
    try t.expectEqualStrings("ARCHSTATE", verified.arch_data.?);
}
