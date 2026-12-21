// Diosix Guest VM Physical RAM Checkpoint & Restore Engine.
//
// Reads and restores non-zero 4 KiB physical RAM pages of a child VM via
// `/dev/diosix` `MAP_CHILD_MEM` (`client.mapChildMemory`), storing compact
// sparse page records (`[u64 offset, u32 length, data]`) in `<snap>.mem`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const loader = @import("../loader.zig");
const snap_auth = @import("auth.zig");

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const SNAP_MEM_MAGIC = "DSXMEM01";
pub const SNAP_RECORD_HDR_LEN: usize = 12;
pub const PAGE_BYTES: usize = 4096;
pub const CHUNK_BYTES: usize = 2 * 1024 * 1024;
pub const GUEST_BASE_GPA: usize = 0xe000_0000;
pub const MAX_SNAPSHOT_RAM_BYTES: usize = 4 * @as(usize, 1024) * 1024 * 1024;

pub const SavedVmMeta = struct {
    cid: usize = 0,
    vcpus: usize = 1,
    ram_mb: usize = 256,
    base_gpa: usize = GUEST_BASE_GPA,
    pcpu_quota_pct: u32 = 25,
    saved_pages: usize = 0,
};

pub fn isPageAllZero(page: []const u8) bool {
    for (page) |b| {
        if (b != 0) return false;
    }
    return true;
}

/// Resolves a target VM name or numeric CID to a child CID (`>= 2`) and
/// queries the hypervisor for its live configuration.
pub fn queryTargetVmMeta(
    client: *api.DiosixClient,
    target_str: []const u8,
) SavedVmMeta {
    var meta = SavedVmMeta{};
    meta.cid = common.parseCid(target_str) catch 0;

    if (common.readBinaryFile(
        common.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |reg| {
        defer common.unmapBinaryFile(reg);
        var iter = common.GuestRegistryIter.init(reg);
        while (iter.next()) |entry| {
            if (common.matchTarget(
                target_str,
                meta.cid,
                entry.cid,
                entry.name,
            )) {
                meta.cid = entry.cid;
                meta.vcpus = entry.vcpus;
                const mb = common.parseMemorySizeMb(entry.ram);
                if (mb > 0) meta.ram_mb = mb;
                break;
            }
        }
    } else |_| {}

    if (meta.cid >= common.CID_FIRST_CHILD and client.dev_fd != null) {
        if (client.getInfo(meta.cid)) |info| {
            if (info.vcpus > 0) meta.vcpus = info.vcpus;
            if (info.self_ram_pages > 0) {
                meta.ram_mb = (info.self_ram_pages * 4) / 1024;
            }
            if (info.pcpu_quota_pct > 0) {
                meta.pcpu_quota_pct = info.pcpu_quota_pct;
            }
        } else |_| {}
    }
    return meta;
}

fn writeAllMem(fd: i32, data: []const u8) !void {
    var written: usize = 0;
    while (written < data.len) {
        const rc = linux.write(fd, data.ptr + written, data.len - written);
        const signed_rc: isize = @bitCast(rc);
        if (signed_rc == E_INTR) continue;
        if (signed_rc <= 0) return error.SnapshotWriteFailed;
        written += @intCast(signed_rc);
    }
}

fn fsyncRetry(fd: i32) !void {
    while (true) {
        const rc: isize = @bitCast(linux.fsync(fd));
        if (rc == E_INTR) continue;
        if (rc < 0) return error.SnapshotWriteFailed;
        return;
    }
}

/// Validates a `.mem` checkpoint buffer's header, `base_gpa` alignment and
/// overflow bounds, and sparse record offsets without wraparound (DSX-048).
pub fn validateSnapshotMemBytes(
    data: []const u8,
    base_gpa: usize,
    ram_mb: usize,
) !struct { eff_base: usize, total_bytes: usize } {
    if (data.len < SNAP_MEM_MAGIC.len or
        !std.mem.eql(u8, data[0..SNAP_MEM_MAGIC.len], SNAP_MEM_MAGIC))
    {
        return error.InvalidSnapshot;
    }
    const eff_ram_mb = if (ram_mb > 0) ram_mb else 256;
    const total_bytes = std.math.mul(usize, eff_ram_mb, 1024 * 1024) catch
        return error.InvalidRamSize;
    if (total_bytes > MAX_SNAPSHOT_RAM_BYTES) return error.InvalidRamSize;
    const eff_base = if (base_gpa > 0) base_gpa else GUEST_BASE_GPA;
    if ((eff_base & (PAGE_BYTES - 1)) != 0) return error.InvalidSnapshot;
    _ = std.math.add(usize, eff_base, total_bytes) catch
        return error.InvalidSnapshot;

    var check_pos: usize = SNAP_MEM_MAGIC.len;
    while (check_pos + SNAP_RECORD_HDR_LEN <= data.len) {
        const gpa_off = std.math.cast(
            usize,
            std.mem.readInt(u64, data[check_pos..][0..8], .little),
        ) orelse return error.InvalidSnapshot;
        const page_len: usize = @intCast(
            std.mem.readInt(u32, data[check_pos + 8 ..][0..4], .little),
        );
        check_pos += SNAP_RECORD_HDR_LEN;
        const next_pos = std.math.add(usize, check_pos, page_len) catch
            return error.InvalidSnapshot;
        if (page_len != PAGE_BYTES or next_pos > data.len or
            (gpa_off & (PAGE_BYTES - 1)) != 0 or
            gpa_off >= total_bytes or
            total_bytes - gpa_off < PAGE_BYTES)
        {
            return error.InvalidSnapshot;
        }
        check_pos = next_pos;
    }
    if (check_pos != data.len) return error.InvalidSnapshot;
    return .{ .eff_base = eff_base, .total_bytes = total_bytes };
}

/// Dumps non-zero 4 KiB pages of child `cid` atomically into `mem_path`
/// (`0o600`, `O_CREAT | O_EXCL | O_NOFOLLOW` temp file + `fsync` + `rename`),
/// enforcing `fstatfs` disk-space headroom and forensic caps (DSX-048).
pub fn dumpChildRamPages(
    client: *api.DiosixClient,
    cid: usize,
    ram_mb: usize,
    base_gpa: usize,
    mem_path: []const u8,
) !usize {
    if (builtin.is_test or client.dev_fd == null or
        cid < common.CID_FIRST_CHILD)
    {
        return 0;
    }

    const total_bytes = std.math.mul(usize, ram_mb, 1024 * 1024) catch
        return error.InvalidRamSize;
    if (total_bytes > MAX_SNAPSHOT_RAM_BYTES) return error.InvalidRamSize;
    const eff_base = if (base_gpa > 0) base_gpa else GUEST_BASE_GPA;
    if ((eff_base & (PAGE_BYTES - 1)) != 0) return error.InvalidSnapshot;
    _ = std.math.add(usize, eff_base, total_bytes) catch
        return error.InvalidSnapshot;

    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const z_path = common.toPathZ(mem_path, &z_buf) orelse
        return error.PathTooLong;
    var rnd: [8]u8 = undefined;
    common.generateEntropyBytes(&rnd) catch return error.SnapshotWriteFailed;
    var rnd_hex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rnd_hex);
    var tmp_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const tmp_z = std.mem.printSentinel(
        &tmp_z_buf,
        "{s}.tmp.{s}",
        .{ mem_path, &rnd_hex },
        0,
    ) catch return error.PathTooLong;

    const fd_res = linux.open(
        tmp_z.ptr,
        .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        common.PRIVATE_FILE_MODE,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return error.SnapshotWriteFailed;
    const fd: i32 = @intCast(fd_signed);
    var committed = false;
    defer {
        _ = linux.close(fd);
        if (!committed) _ = linux.unlink(tmp_z.ptr);
    }

    if (snap_auth.availableBytesForFd(fd)) |avail| {
        if (!snap_auth.hasEnoughDiskHeadroom(avail, PAGE_BYTES)) {
            return error.NoSpaceLeft;
        }
    }
    const is_forensic = std.mem.indexOf(u8, mem_path, "forensic") != null;
    const max_dump_bytes: usize = if (is_forensic)
        snap_auth.MAX_FORENSIC_DUMP_BYTES
    else
        MAX_SNAPSHOT_RAM_BYTES;

    try writeAllMem(fd, SNAP_MEM_MAGIC);

    const parent_gpa = loader.DEFAULT_PARENT_MAP_GPA;
    var saved_pages: usize = 0;
    var bytes_written: usize = SNAP_MEM_MAGIC.len;
    var chunk_off: usize = 0;

    while (chunk_off < total_bytes) : (chunk_off += CHUNK_BYTES) {
        if (snap_auth.availableBytesForFd(fd)) |avail| {
            if (!snap_auth.hasEnoughDiskHeadroom(avail, CHUNK_BYTES)) {
                return error.NoSpaceLeft;
            }
        }
        const chunk_sz: usize = @min(CHUNK_BYTES, total_bytes - chunk_off);
        const mapped = try client.mapChildMemory(
            cid,
            eff_base + chunk_off,
            parent_gpa,
            chunk_sz,
            loader.MAP_CHILD_RO_NOALLOC_FLAGS,
        );
        defer client.unmapChildMemory(mapped, parent_gpa) catch {};

        var page_off: usize = 0;
        while (page_off + PAGE_BYTES <= chunk_sz) : (page_off += PAGE_BYTES) {
            const page = mapped[page_off .. page_off + PAGE_BYTES];
            if (!isPageAllZero(page)) {
                const next_w = std.math.add(
                    usize,
                    bytes_written,
                    SNAP_RECORD_HDR_LEN + PAGE_BYTES,
                ) catch return error.NoSpaceLeft;
                if (next_w > max_dump_bytes) return error.NoSpaceLeft;
                var rec_hdr: [SNAP_RECORD_HDR_LEN]u8 = undefined;
                std.mem.writeInt(
                    u64,
                    rec_hdr[0..8],
                    @intCast(chunk_off + page_off),
                    .little,
                );
                std.mem.writeInt(
                    u32,
                    rec_hdr[8..12],
                    @intCast(PAGE_BYTES),
                    .little,
                );
                try writeAllMem(fd, &rec_hdr);
                try writeAllMem(fd, page);
                bytes_written = next_w;
                saved_pages += 1;
            }
        }
    }
    try fsyncRetry(fd);
    const ren_s: isize = @bitCast(linux.rename(tmp_z.ptr, z_path.ptr));
    if (ren_s < 0) return error.SnapshotWriteFailed;
    committed = true;
    return saved_pages;
}

/// Restores saved physical RAM pages from `mem_path` into child `cid`,
/// zero-scrubbing dirty pages outside the sparse snapshot first.
pub fn restoreChildRamPages(
    client: *api.DiosixClient,
    cid: usize,
    mem_path: []const u8,
    base_gpa: usize,
    ram_mb: usize,
) !usize {
    if (builtin.is_test or client.dev_fd == null or
        cid < common.CID_FIRST_CHILD)
    {
        return 0;
    }

    const data = try common.readBinaryFile(mem_path, MAX_SNAPSHOT_RAM_BYTES);
    defer common.unmapBinaryFile(data);

    const validated = try validateSnapshotMemBytes(data, base_gpa, ram_mb);
    const eff_base = validated.eff_base;
    const total_bytes = validated.total_bytes;
    const parent_gpa = loader.DEFAULT_PARENT_MAP_GPA;

    const DirtyRun = struct { off: usize, len: usize };
    var chunk_off: usize = 0;
    while (chunk_off < total_bytes) : (chunk_off += CHUNK_BYTES) {
        const chunk_sz: usize = @min(CHUNK_BYTES, total_bytes - chunk_off);
        var runs: [CHUNK_BYTES / PAGE_BYTES]DirtyRun = undefined;
        var run_n: usize = 0;
        {
            const ro = try client.mapChildMemory(
                cid,
                eff_base + chunk_off,
                parent_gpa,
                chunk_sz,
                loader.MAP_CHILD_RO_NOALLOC_FLAGS,
            );
            defer client.unmapChildMemory(ro, parent_gpa) catch {};
            var po: usize = 0;
            while (po + PAGE_BYTES <= chunk_sz) : (po += PAGE_BYTES) {
                if (isPageAllZero(ro[po .. po + PAGE_BYTES])) continue;
                const a_off = chunk_off + po;
                if (run_n > 0 and
                    runs[run_n - 1].off + runs[run_n - 1].len == a_off)
                {
                    runs[run_n - 1].len += PAGE_BYTES;
                } else {
                    runs[run_n] = .{ .off = a_off, .len = PAGE_BYTES };
                    run_n += 1;
                }
            }
        }
        for (runs[0..run_n]) |r| {
            const rw = try client.mapChildMemory(
                cid,
                eff_base + r.off,
                parent_gpa,
                r.len,
                loader.MAP_CHILD_RW_FLAGS,
            );
            defer client.unmapChildMemory(rw, parent_gpa) catch {};
            @memset(rw[0..r.len], 0);
        }
    }

    var restored_pages: usize = 0;
    var pos: usize = SNAP_MEM_MAGIC.len;
    while (pos + SNAP_RECORD_HDR_LEN <= data.len) {
        const run_off: usize = @intCast(
            std.mem.readInt(u64, data[pos..][0..8], .little),
        );
        var run_pages: usize = 1;
        var look = pos + SNAP_RECORD_HDR_LEN + PAGE_BYTES;
        while (look + SNAP_RECORD_HDR_LEN <= data.len and
            run_pages * PAGE_BYTES < CHUNK_BYTES)
        {
            const next_off: usize = @intCast(
                std.mem.readInt(u64, data[look..][0..8], .little),
            );
            if (next_off != run_off + run_pages * PAGE_BYTES) break;
            run_pages += 1;
            look += SNAP_RECORD_HDR_LEN + PAGE_BYTES;
        }
        const run_len = run_pages * PAGE_BYTES;
        const rw = try client.mapChildMemory(
            cid,
            eff_base + run_off,
            parent_gpa,
            run_len,
            loader.MAP_CHILD_RW_FLAGS,
        );
        defer client.unmapChildMemory(rw, parent_gpa) catch {};
        var k: usize = 0;
        while (k < run_pages) : (k += 1) {
            pos += SNAP_RECORD_HDR_LEN;
            @memcpy(
                rw[k * PAGE_BYTES .. (k + 1) * PAGE_BYTES],
                data[pos .. pos + PAGE_BYTES],
            );
            restored_pages += 1;
            pos += PAGE_BYTES;
        }
    }
    return restored_pages;
}

/// Parses `cid`, `vcpus`, `ram_mb`, `base_gpa`, and `pcpu_quota_pct`.
pub fn parseSnapMetadata(content: []const u8) SavedVmMeta {
    const SnapKey = enum {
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

test "snapshot/memory: DSX-048 rejects wrapping gpa_off & misaligned base" {
    _ = snap_auth;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    var page: [PAGE_BYTES]u8 = @splat(0);
    try testing.expect(isPageAllZero(&page));
    page[123] = 1;
    try testing.expect(!isPageAllZero(&page));

    // Craft `.mem` with gpa_off = 0xffff_ffff_ffff_f000 (wraps + PAGE_BYTES).
    var bad_mem: [SNAP_MEM_MAGIC.len + SNAP_RECORD_HDR_LEN + PAGE_BYTES]u8 =
        @splat(0);
    @memcpy(bad_mem[0..SNAP_MEM_MAGIC.len], SNAP_MEM_MAGIC);
    std.mem.writeInt(
        u64,
        bad_mem[SNAP_MEM_MAGIC.len..][0..8],
        0xffff_ffff_ffff_f000,
        .little,
    );
    std.mem.writeInt(
        u32,
        bad_mem[SNAP_MEM_MAGIC.len + 8 ..][0..4],
        @intCast(PAGE_BYTES),
        .little,
    );
    try testing.expectError(
        error.InvalidSnapshot,
        validateSnapshotMemBytes(&bad_mem, GUEST_BASE_GPA, 256),
    );
    // Unaligned and wrapping base_gpa MUST fail.
    try testing.expectError(
        error.InvalidSnapshot,
        validateSnapshotMemBytes(SNAP_MEM_MAGIC, GUEST_BASE_GPA + 1, 256),
    );
    try testing.expectError(
        error.InvalidSnapshot,
        validateSnapshotMemBytes(
            SNAP_MEM_MAGIC,
            std.math.maxInt(usize) - (PAGE_BYTES - 1),
            256,
        ),
    );
    _ = try validateSnapshotMemBytes(SNAP_MEM_MAGIC, GUEST_BASE_GPA, 256);

    const sample =
        \\[snapshot]
        \\cid = 3
        \\vcpus = 4
        \\ram_mb = 512
        \\pcpu_quota_pct = 40
        \\saved_pages = 18
    ;
    const meta = parseSnapMetadata(sample);
    try testing.expectEqual(@as(usize, 3), meta.cid);
    try testing.expectEqual(@as(usize, 4), meta.vcpus);
    try testing.expectEqual(@as(usize, 512), meta.ram_mb);
    try testing.expectEqual(@as(u32, 40), meta.pcpu_quota_pct);
    try testing.expectEqual(@as(usize, 18), meta.saved_pages);
}
