// Bounded LRU Disk Quota Enforcer for APK Cache & Seed Directories (DSX-019).
//
// Prevents rogue child VMs from exhausting host disk via cache fills by
// enforcing hard ceilings on total bytes and total cached file count.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");

pub const DEFAULT_MAX_CACHE_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_CACHE_FILES: usize = 512;
pub const PKG_CACHE_LOCK_PATH = "/run/diosix/pkg-cache.lock";
const MAX_WALK_DEPTH: usize = 5;

var cache_mu: net_http.Mutex = .{};

pub const CacheGuard = struct {
    flock: ?common.FileLock = null,

    pub fn acquire() CacheGuard {
        cache_mu.lock();
        common.ensurePrivateParentDir(PKG_CACHE_LOCK_PATH);
        const lk = common.FileLock.acquireExclusive(PKG_CACHE_LOCK_PATH) catch
            null;
        return .{ .flock = lk };
    }

    pub fn release(self: *CacheGuard) void {
        if (self.flock) |*lk| lk.release();
        self.flock = null;
        cache_mu.unlock();
    }
};

const CachedFile = struct {
    path: []u8,
    size: u64,
    mtime_sec: i64,
    evictable: bool,
};

const CacheScan = struct {
    total_bytes: u64 = 0,
    total_files: usize = 0,
    files: std.ArrayList(CachedFile) = .empty,

    fn deinit(self: *CacheScan, allocator: std.mem.Allocator) void {
        for (self.files.items) |f| allocator.free(f.path);
        self.files.deinit(allocator);
    }
};

fn scanDirRecursive(
    allocator: std.mem.Allocator,
    dir_path: []const u8,
    depth: usize,
    scan: *CacheScan,
) void {
    if (depth >= MAX_WALK_DEPTH) return;
    var reader = common.DirReader.open(dir_path) orelse return;
    defer reader.close();

    while (reader.nextName()) |name| {
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
        const is_part = std.mem.indexOf(u8, name, ".part.") != null;
        const full = allocator.print("{s}/{s}", .{ dir_path, name }) catch
            continue;
        var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
        const pz = common.toPathZ(full, &pbuf) orelse {
            allocator.free(full);
            continue;
        };
        var st: linux.Statx = undefined;
        const sx: isize = @bitCast(linux.statx(
            linux.AT.FDCWD,
            pz.ptr,
            linux.AT.SYMLINK_NOFOLLOW,
            .{ .TYPE = true, .SIZE = true, .MTIME = true },
            &st,
        ));
        if (sx < 0 or !st.mask.TYPE) {
            allocator.free(full);
            continue;
        }
        const mode: linux.mode_t = st.mode;
        if (linux.S.ISDIR(mode)) {
            scanDirRecursive(allocator, full, depth + 1, scan);
            allocator.free(full);
            continue;
        }
        if (linux.S.ISREG(mode)) {
            const sz: u64 = if (st.mask.SIZE) st.size else 0;
            const mt: i64 = if (st.mask.MTIME) st.mtime.sec else 0;
            scan.total_bytes +|= sz;
            scan.total_files +|= 1;
            const evictable = !is_part and std.mem.endsWith(u8, name, ".apk");
            scan.files.append(allocator, .{
                .path = full,
                .size = sz,
                .mtime_sec = mt,
                .evictable = evictable,
            }) catch allocator.free(full);
            continue;
        }
        allocator.free(full);
    }
}

fn olderFirst(_: void, a: CachedFile, b: CachedFile) bool {
    if (a.mtime_sec != b.mtime_sec) return a.mtime_sec < b.mtime_sec;
    return std.mem.lessThan(u8, a.path, b.path);
}

/// Enforces hard total byte and file-count caps under `cache_dir`, evicting
/// oldest `.apk` entries (LRU by mtime) before committing `incoming_bytes`.
pub fn enforceCacheQuota(
    allocator: std.mem.Allocator,
    cache_dir: []const u8,
    incoming_bytes: u64,
    max_total_bytes: u64,
    max_files: usize,
) !void {
    if (max_files == 0 or incoming_bytes > max_total_bytes) {
        return error.CacheQuotaExceeded;
    }
    var scan = CacheScan{};
    defer scan.deinit(allocator);
    scanDirRecursive(allocator, cache_dir, 0, &scan);

    if (scan.total_bytes +| incoming_bytes <= max_total_bytes and
        scan.total_files +| 1 <= max_files)
    {
        return;
    }

    std.mem.sort(CachedFile, scan.files.items, {}, olderFirst);
    for (scan.files.items) |f| {
        if (!f.evictable) continue;
        var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
        const pz = common.toPathZ(f.path, &pbuf) orelse continue;
        const ur: isize = @bitCast(linux.unlink(pz.ptr));
        if (ur == 0) {
            scan.total_bytes -|= f.size;
            scan.total_files -|= 1;
            if (scan.total_bytes +| incoming_bytes <= max_total_bytes and
                scan.total_files +| 1 <= max_files)
            {
                return;
            }
        }
    }
    return error.CacheQuotaExceeded;
}

/// Caller must hold `CacheGuard` (used by `repo.zig` across cap + rename).
pub fn enforceApkStorageCapsUnlocked(
    allocator: std.mem.Allocator,
    incoming_bytes: u64,
) !void {
    try enforceCacheQuota(
        allocator,
        sysconfig.DEFAULT_PKG_CACHE_DIR,
        incoming_bytes,
        DEFAULT_MAX_CACHE_BYTES,
        DEFAULT_MAX_CACHE_FILES,
    );
    var seed_scan = CacheScan{};
    defer seed_scan.deinit(allocator);
    scanDirRecursive(allocator, sysconfig.DEFAULT_APK_SEED_DIR, 0, &seed_scan);
    if (seed_scan.total_bytes +| incoming_bytes > DEFAULT_MAX_CACHE_BYTES * 2 or
        seed_scan.total_files > DEFAULT_MAX_CACHE_FILES * 2)
    {
        return error.CacheQuotaExceeded;
    }
}

/// Serialized hard byte & file cap enforcer across `/var/cache/diosix/pkg`
/// and `/var/lib/diosix/apk` (`GAP-085`).
pub fn enforceApkStorageCaps(
    allocator: std.mem.Allocator,
    incoming_bytes: u64,
) !void {
    var guard = CacheGuard.acquire();
    defer guard.release();
    try enforceApkStorageCapsUnlocked(allocator, incoming_bytes);
}

test "pkg/cache: DSX-019 LRU eviction enforces byte and file count caps" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const td = ".zig-cache/test-dsx019-cache";
    const sub = td ++ "/v3.24/main/riscv64";
    common.ensureDirRecursive(sub);
    defer @import("../charter/bundle/reader.zig").unlinkTree(td);

    const f_a: [64]u8 = @splat('a');
    const f_b: [64]u8 = @splat('b');
    const f_i: [32]u8 = @splat('i');
    try common.writeFile(sub ++ "/a-1.0-r0.apk", &f_a);
    try common.writeFile(sub ++ "/b-1.0-r0.apk", &f_b);
    try common.writeFile(sub ++ "/APKINDEX.tar.gz", &f_i);
    try common.writeFile(sub ++ "/c.apk.part.01", &f_i);

    // GAP-085: `.part.` files count toward quota and are non-evictable.
    var part_scan = CacheScan{};
    defer part_scan.deinit(alloc);
    scanDirRecursive(alloc, td, 0, &part_scan);
    try t.expectEqual(@as(usize, 4), part_scan.total_files);
    try t.expectEqual(@as(u64, 192), part_scan.total_bytes);
    _ = linux.unlink(sub ++ "/c.apk.part.01");

    // Oversized single artifact rejected immediately.
    try t.expectError(
        error.CacheQuotaExceeded,
        enforceCacheQuota(alloc, td, 200, 128, 10),
    );

    // Enforcing max_files = 3 evicts one .apk to make room for incoming file.
    try enforceCacheQuota(alloc, td, 32, 256, 3);
    var scan1 = CacheScan{};
    defer scan1.deinit(alloc);
    scanDirRecursive(alloc, td, 0, &scan1);
    try t.expect(scan1.total_files <= 2);

    // Enforcing tight byte cap evicts remaining .apk; non-evictable APKINDEX
    // still triggers CacheQuotaExceeded if incoming exceeds remaining space.
    try enforceCacheQuota(alloc, td, 64, 100, 10);
    try t.expectError(
        error.CacheQuotaExceeded,
        enforceCacheQuota(alloc, td, 80, 100, 10),
    );
}
