// Symlink-Safe Snapshot File I/O, Streaming SHA-384, and Free Disk Guards.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const net = @import("../net.zig");
const disk = @import("../storage/disk.zig");

const Sha384 = std.crypto.hash.sha2.Sha384;

pub const SNAP_EXT = ".snap";
pub const GUEST_BASE_GPA: usize = 0xe000_0000;
pub const SHA384_HEX_LEN: usize = Sha384.digest_length * 2;
pub const MIN_FREE_DISK_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_FORENSIC_DUMP_BYTES: usize = 256 * 1024 * 1024;

pub const SavedVmMeta = struct {
    target: []const u8 = "",
    snap_id: []const u8 = "",
    cid: usize = 0,
    vcpus: usize = 1,
    ram_mb: usize = 256,
    base_gpa: usize = GUEST_BASE_GPA,
    pcpu_quota_pct: u32 = 25,
    saved_pages: usize = 0,
};

/// Returns true only for Andon-cord forensic dumps
/// (`<vm>_forensic-c<N>.snap.mem`).
pub fn isForensicMemPath(mem_path: []const u8) bool {
    const base = if (std.mem.lastIndexOfScalar(u8, mem_path, '/')) |s|
        mem_path[s + 1 ..]
    else
        mem_path;
    const sfx = ".snap.mem";
    if (!std.mem.endsWith(u8, base, sfx)) return false;
    const stem = base[0 .. base.len - sfx.len];
    const tag = "_forensic-c";
    const pos = std.mem.lastIndexOf(u8, stem, tag) orelse return false;
    const digits = stem[pos + tag.len ..];
    if (pos == 0 or digits.len == 0) return false;
    for (digits) |c| {
        if (!std.ascii.isDigit(c)) return false;
    }
    return true;
}

/// Parses snapshot metadata including `target` and `snap_id`.
pub fn parseSnapMetadata(content: []const u8) SavedVmMeta {
    const SnapKey = enum {
        target,
        snap_id,
        cid,
        vcpus,
        ram_mb,
        base_gpa,
        pcpu_quota_pct,
        saved_pages,
    };
    var meta = SavedVmMeta{};
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |raw| {
        const line = common.trimAscii(raw);
        if (line.len == 0 or line[0] == '#' or line[0] == '[') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = common.trimAscii(line[0..eq]);
        const val = common.unquoteToml(line[eq + 1 ..]);
        if (std.meta.stringToEnum(SnapKey, key)) |k| switch (k) {
            .target => meta.target = val,
            .snap_id => meta.snap_id = val,
            .cid => meta.cid = std.fmt.parseInt(usize, val, 10) catch 0,
            .vcpus => meta.vcpus = std.fmt.parseInt(usize, val, 10) catch 1,
            .ram_mb => meta.ram_mb = std.fmt.parseInt(usize, val, 10) catch 256,
            .base_gpa => {
                meta.base_gpa =
                    std.fmt.parseInt(usize, val, 0) catch GUEST_BASE_GPA;
            },
            .pcpu_quota_pct => {
                meta.pcpu_quota_pct =
                    std.fmt.parseInt(u32, val, 10) catch 25;
            },
            .saved_pages => {
                meta.saved_pages = std.fmt.parseInt(usize, val, 10) catch 0;
            },
        };
    }
    return meta;
}

pub fn resolveSnapshotPath(snap_id: []const u8, out_buf: []u8) ?[]const u8 {
    const sys_cfg = common.loadRuntimeSystemConfig();
    const snaps_dir = sys_cfg.snapshotsDir();
    if (!disk.isSafeNameUnderDir(snap_id, snaps_dir)) return null;
    if (std.mem.startsWith(u8, snap_id, "/")) return snap_id;
    const ext = if (std.mem.endsWith(u8, snap_id, SNAP_EXT)) "" else SNAP_EXT;
    return std.fmt.bufPrint(
        out_buf,
        "{s}/{s}{s}",
        .{ snaps_dir, snap_id, ext },
    ) catch null;
}

/// True if `dname` ends with `_<snap_id>.snap`.
pub fn hasSnapSuffix(dname: []const u8, snap_id: []const u8) bool {
    if (!std.mem.endsWith(u8, dname, SNAP_EXT)) return false;
    const stem = dname[0 .. dname.len - SNAP_EXT.len];
    if (!std.mem.endsWith(u8, stem, snap_id)) return false;
    return stem.len > snap_id.len and stem[stem.len - snap_id.len - 1] == '_';
}

/// Extracts `<vm>` from `<vm>_<snap_id>.snap` by splitting on the last `_`
/// so VM names with underscores (`web_prod_snap-1.snap`) stay intact.
pub fn extractTargetVmFromSnapFilename(dname: []const u8) []const u8 {
    if (!std.mem.endsWith(u8, dname, SNAP_EXT)) return "guest";
    const stem = dname[0 .. dname.len - SNAP_EXT.len];
    if (std.mem.lastIndexOfScalar(u8, stem, '_')) |und| {
        if (und > 0) return stem[0..und];
    }
    return "guest";
}

/// Resolves an existing snapshot file path given `(vm_target, snap_id)`.
pub fn findMatchingSnapshotPathZ(
    snaps_dir: []const u8,
    vm_target: ?[]const u8,
    snap_id: []const u8,
    out_z_buf: *[common.MAX_PATH_LEN]u8,
) ?[:0]const u8 {
    if (!common.isSafeIdentifier(snap_id)) return null;
    if (vm_target) |vm| {
        if (!common.isSafeIdentifier(vm)) return null;
        const cand = std.mem.printSentinel(
            out_z_buf,
            "{s}/{s}_{s}.snap",
            .{ snaps_dir, vm, snap_id },
            0,
        ) catch return null;
        return if (common.fileExistsPath(cand.ptr)) cand else null;
    }

    var path_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (resolveSnapshotPath(snap_id, &path_buf)) |exact| {
        if (common.toPathZ(exact, out_z_buf)) |z| {
            if (common.fileExistsPath(z.ptr)) return z;
        }
    }

    var reader = common.DirReader.open(snaps_dir) orelse return null;
    defer reader.close();
    while (reader.nextName()) |dname| {
        if (hasSnapSuffix(dname, snap_id)) {
            return disk.joinPathZ(out_z_buf, snaps_dir, dname);
        }
    }
    return null;
}

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

const LinuxStatFs = extern struct {
    f_type: isize,
    f_bsize: isize,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_fsid: [2]i32,
    f_namelen: isize,
    f_frsize: isize,
    f_flags: isize,
    f_spare: [4]isize,
};

/// Queries available non-superuser free bytes on the filesystem of `fd`.
pub fn availableBytesForFd(fd: i32) ?u64 {
    var st: LinuxStatFs = std.mem.zeroes(LinuxStatFs);
    const rc_u: usize = if (@hasField(linux.SYS, "fstatfs"))
        linux.syscall2(.fstatfs, @intCast(fd), @intFromPtr(&st))
    else if (@hasField(linux.SYS, "fstatfs64"))
        linux.syscall3(
            .fstatfs64,
            @intCast(fd),
            @sizeOf(LinuxStatFs),
            @intFromPtr(&st),
        )
    else
        return null;
    const rc: isize = @bitCast(rc_u);
    if (rc < 0) return null;
    const bsz_i = if (st.f_frsize > 0) st.f_frsize else st.f_bsize;
    if (bsz_i <= 0) return null;
    return std.math.mul(u64, st.f_bavail, @intCast(bsz_i)) catch
        std.math.maxInt(u64);
}

/// Returns true iff `avail_bytes` preserves `MIN_FREE_DISK_RESERVE_BYTES`
/// after writing `pending_bytes`.
pub fn hasEnoughDiskHeadroom(avail_bytes: u64, pending_bytes: u64) bool {
    const needed = std.math.add(
        u64,
        pending_bytes,
        MIN_FREE_DISK_RESERVE_BYTES,
    ) catch return false;
    return avail_bytes >= needed;
}

/// Ensures `path` does not exist (refusing symlinks/files without following).
pub fn ensureAbsentNoFollow(path: []const u8) !void {
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &zbuf) orelse return error.PathTooLong;
    var st: linux.Statx = undefined;
    const rc = linux.statx(
        linux.AT.FDCWD,
        pz.ptr,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .TYPE = true },
        &st,
    );
    const rc_s: isize = @bitCast(rc);
    if (rc_s < 0 and linux.errno(rc) == .NOENT) return;
    return error.SnapshotTampered;
}

/// Opens a regular file via `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verifies
/// `S_ISREG` and `st.size <= max_size`, and reads its full contents into an
/// anonymous private mapping (release with `common.zeroAndUnmapBinaryFile`).
pub fn readRegularFileNoFollowMapped(
    path: []const u8,
    max_size: usize,
) ![]u8 {
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &zbuf) orelse return error.PathTooLong;
    const fd_res = linux.open(
        pz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        },
        0,
    );
    const fd_s: isize = @bitCast(fd_res);
    if (fd_s < 0) {
        return switch (linux.errno(fd_res)) {
            .NOENT => error.FileNotFound,
            .LOOP => error.SymlinkBlocked,
            else => error.SnapshotReadFailed,
        };
    }
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const st_rc: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .SIZE = true },
        &st,
    ));
    if (st_rc < 0 or !st.mask.TYPE or !st.mask.SIZE) {
        return error.SnapshotReadFailed;
    }
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) {
        return error.SnapshotReadFailed;
    }
    const fsize = std.math.cast(usize, st.size) orelse
        return error.FileTooLarge;
    if (fsize > max_size) return error.FileTooLarge;
    if (fsize == 0) {
        var extra: [1]u8 = undefined;
        const n_s: isize = @bitCast(linux.read(fd, &extra, 1));
        if (n_s > 0) return error.SnapshotReadFailed;
        return @constCast(&[_]u8{});
    }

    const alloc_sz = std.mem.alignForward(
        usize,
        fsize,
        common.DEV_MEM_PAGE_SIZE,
    );
    const mres = linux.mmap(
        null,
        alloc_sz,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    );
    if (linux.errno(mres) != .SUCCESS) return error.OutOfMemory;
    const buf: [*]u8 = @ptrFromInt(mres);
    var total: usize = 0;
    var ok = false;
    defer if (!ok) {
        if (total > 0) std.crypto.secureZero(u8, buf[0..total]);
        _ = linux.munmap(buf, alloc_sz);
    };

    while (total < fsize) {
        const n_s: isize = @bitCast(
            linux.read(fd, buf + total, fsize - total),
        );
        if (n_s == E_INTR) continue;
        if (n_s < 0) return error.SnapshotReadFailed;
        if (n_s == 0) break;
        total += @intCast(n_s);
    }
    if (total != fsize) return error.SnapshotReadFailed;
    var extra: [1]u8 = undefined;
    while (true) {
        const ex_s: isize = @bitCast(linux.read(fd, &extra, 1));
        if (ex_s == E_INTR) continue;
        if (ex_s < 0) return error.SnapshotReadFailed;
        if (ex_s > 0) return error.SnapshotReadFailed;
        break;
    }
    ok = true;
    return buf[0..total];
}

/// Computes lowercase SHA-384 hex digest of a regular file via streaming
/// `read(2)` with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + `statx(S_ISREG)`.
pub fn sha384FileHex(
    path: []const u8,
    out_hex: *[SHA384_HEX_LEN]u8,
) !void {
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &zbuf) orelse return error.PathTooLong;
    const fd_res = linux.open(
        pz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        },
        0,
    );
    const fd_s: isize = @bitCast(fd_res);
    if (fd_s < 0) {
        if (linux.errno(fd_res) == .NOENT) return error.FileNotFound;
        return error.SnapshotReadFailed;
    }
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const st_rc: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true },
        &st,
    ));
    if (st_rc < 0 or !st.mask.TYPE or
        !linux.S.ISREG(@as(linux.mode_t, st.mode)))
    {
        return error.SnapshotReadFailed;
    }

    var h = Sha384.init(.{});
    var buf: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    while (true) {
        const n_s: isize = @bitCast(linux.read(fd, &buf, buf.len));
        if (n_s == E_INTR) continue;
        if (n_s < 0) return error.SnapshotReadFailed;
        if (n_s == 0) break;
        h.update(buf[0..@intCast(n_s)]);
    }
    var digest: [Sha384.digest_length]u8 = undefined;
    h.final(&digest);
    _ = common.bytesToHex(&digest, out_hex);
}

/// Validates restored upstream routing: if a child was routed through a router
/// VM (`upstream_cid >= 2`) that is no longer a running router, fails closed to
/// `.none` rather than silently bypassing the middlebox to parent (`0`).
pub fn validateRestoreRoute(
    eff_net: net.NetMode,
    upstream_cid: usize,
    upstream_is_running_router: bool,
) net.NetPolicyState {
    if (eff_net == .none) return .{ .mode = .none, .upstream_cid = 0 };
    if (upstream_cid >= common.CID_FIRST_CHILD) {
        if (upstream_is_running_router) {
            return .{ .mode = eff_net, .upstream_cid = upstream_cid };
        }
        return .{ .mode = .none, .upstream_cid = 0 };
    }
    return .{ .mode = eff_net, .upstream_cid = 0 };
}

/// Returns true iff `upstream_cid` is currently recorded as a running `router`
/// VM in `reg_path` (and responds to `getInfo` when `/dev/diosix` is open).
pub fn isRunningRouterVmAtPath(
    client: *api.DiosixClient,
    upstream_cid: usize,
    reg_path: []const u8,
) bool {
    if (upstream_cid < common.CID_FIRST_CHILD) return false;
    const raw = common.readBinaryFile(reg_path, common.MAX_MANIFEST_SIZE) catch
        return false;
    defer common.unmapBinaryFile(raw);
    var found = false;
    var iter = common.GuestRegistryIter.init(raw);
    while (iter.next()) |e| {
        if (e.cid == upstream_cid and
            std.mem.eql(u8, e.status, "running") and
            std.mem.eql(u8, e.net_mode, "router"))
        {
            found = true;
            break;
        }
    }
    if (!found) return false;
    if (!builtin.is_test and client.dev_fd != null) {
        _ = client.getInfo(upstream_cid) catch return false;
    }
    return true;
}

test "snapshot/io: O_NOFOLLOW regular read and disk headroom checks" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(hasEnoughDiskHeadroom(128 * 1024 * 1024, 16 * 1024 * 1024));
    try t.expect(!hasEnoughDiskHeadroom(64 * 1024 * 1024, 4096));
    const max_u = std.math.maxInt(u64);
    try t.expect(!hasEnoughDiskHeadroom(max_u, max_u));

    const reg_p = "/tmp/diosix-snap-io-reg.bin";
    const sym_p = "/tmp/diosix-snap-io-sym.bin";
    _ = linux.unlink(reg_p);
    _ = linux.unlink(sym_p);
    defer {
        _ = linux.unlink(reg_p);
        _ = linux.unlink(sym_p);
    }
    try common.writePrivateFile(reg_p, "SNAP-PAYLOAD");
    _ = linux.symlink(reg_p, sym_p);

    const loaded = try readRegularFileNoFollowMapped(reg_p, 1024);
    defer common.zeroAndUnmapBinaryFile(loaded);
    try t.expectEqualStrings("SNAP-PAYLOAD", loaded);

    try t.expectError(
        error.SymlinkBlocked,
        readRegularFileNoFollowMapped(sym_p, 1024),
    );
    try t.expectError(error.SnapshotTampered, ensureAbsentNoFollow(sym_p));
    try ensureAbsentNoFollow("/tmp/diosix-snap-io-absent.bin");
}
