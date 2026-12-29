// Freestanding FAT32, ext2/ext4, GPT, and MBR Boot Artifact Locator for
// `guest-shim`. Uses structured filesystem traversal only — never scans raw
// or unallocated disk sectors for executable magic headers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const loader = @import("loader.zig");
const storage = @import("storage.zig");
pub const ext = @import("fs/ext.zig");

const FAT_ATTR_LFN: u8 = 0x0f;
const FAT_ATTR_DIR: u8 = 0x10;
const FAT_ATTR_VOL: u8 = 0x08;
const FAT_CLUS_MASK: u32 = 0x0fff_ffff;
const FAT_EOC: u32 = 0x0fff_fff8;
const MAX_PATH_DEPTH: usize = 8;
const MAX_FAT_CLUSTERS: usize = 65_536;

inline fn r16(buf: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, buf[off..][0..2], .little);
}

inline fn r32(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off..][0..4], .little);
}

fn mulAdd(base: usize, count: usize, stride: usize) ?usize {
    const prod = std.math.mul(usize, count, stride) catch return null;
    return std.math.add(usize, base, prod) catch return null;
}

pub const ChunkAssembler = struct {
    vol: []const u8,
    scratch: ?[]u8,
    total_size: usize,
    first_off: usize = 0,
    next_off: usize = 0,
    copied: usize = 0,
    contig: bool = true,

    pub fn push(self: *ChunkAssembler, off: usize, max_chunk: usize) bool {
        const take: usize = @min(max_chunk, self.total_size - self.copied);
        const end = std.math.add(usize, off, take) catch return false;
        if (end > self.vol.len) return false;
        if (self.copied == 0) {
            self.first_off = off;
        } else if (off != self.next_off and self.contig) {
            const dst = self.scratch orelse return false;
            if (self.total_size > dst.len) return false;
            const src = self.vol[self.first_off..][0..self.copied];
            @memmove(dst[0..self.copied], src);
            self.contig = false;
        }
        if (!self.contig) {
            const dst = self.scratch orelse return false;
            @memmove(dst[self.copied..][0..take], self.vol[off..][0..take]);
        }
        self.next_off = end;
        self.copied += take;
        return true;
    }

    pub fn finish(self: ChunkAssembler) ?[]const u8 {
        if (self.copied != self.total_size) return null;
        return if (self.contig)
            self.vol[self.first_off..][0..self.total_size]
        else
            self.scratch.?[0..self.total_size];
    }
};

const FatDirEntry = struct { cluster: u32, size: usize };

pub const Fat32Vol = struct {
    vol: []const u8,
    bps: usize,
    spc: usize,
    clus_bytes: usize,
    fat_off: usize,
    fat_bytes: usize,
    data_sec: usize,
    root_clus: u32,

    pub fn parse(vol: []const u8) ?Fat32Vol {
        if (vol.len < storage.SECTOR_SIZE) return null;
        const bps: usize = r16(vol, 11);
        const spc: usize = vol[13];
        const rsvd: usize = r16(vol, 14);
        const nfats: usize = vol[16];
        const fsz: usize = r32(vol, 36);
        const root: u32 = r32(vol, 44) & FAT_CLUS_MASK;
        if (bps < 512 or (bps % 512) != 0 or spc == 0 or nfats == 0 or
            fsz == 0 or rsvd == 0 or root < 2) return null;
        const fo = std.math.mul(usize, rsvd, bps) catch return null;
        const fb = std.math.mul(usize, fsz, bps) catch return null;
        if ((std.math.add(usize, fo, fb) catch return null) > vol.len) {
            return null;
        }
        return .{
            .vol = vol,
            .bps = bps,
            .spc = spc,
            .clus_bytes = std.math.mul(usize, bps, spc) catch return null,
            .fat_off = fo,
            .fat_bytes = fb,
            .data_sec = mulAdd(rsvd, nfats, fsz) orelse return null,
            .root_clus = root,
        };
    }

    pub fn clusterOff(self: Fat32Vol, cluster: u32) ?usize {
        const cl: usize = cluster & FAT_CLUS_MASK;
        if (cl < 2) return null;
        const sec = mulAdd(self.data_sec, cl - 2, self.spc) orelse return null;
        const off = std.math.mul(usize, sec, self.bps) catch return null;
        return if (off < self.vol.len) off else null;
    }

    pub fn nextCluster(self: Fat32Vol, cluster: u32) ?u32 {
        const ent = std.math.mul(usize, cluster & FAT_CLUS_MASK, 4) catch
            return null;
        if (ent + 4 > self.fat_bytes) return null;
        const val = r32(self.vol, self.fat_off + ent) & FAT_CLUS_MASK;
        return if (val >= 2 and val < FAT_EOC) val else null;
    }

    const Self = @This();
    fn findDir(self: Self, clus: u32, nm: []const u8, dir: bool) ?FatDirEntry {
        var cur = clus;
        var lfn: [260]u8 = @splat(0);
        var lfn_ok = false;
        for (0..64) |_| {
            const c_off = self.clusterOff(cur) orelse return null;
            const limit: usize = @min(self.clus_bytes, self.vol.len - c_off);
            var pos: usize = 0;
            while (pos + 32 <= limit) : (pos += 32) {
                const e = self.vol[c_off + pos ..][0..32];
                if (e[0] == 0x00) return null;
                const attr = e[11];
                const skip_vol = (attr & FAT_ATTR_VOL) != 0 and
                    attr != FAT_ATTR_LFN;
                if (e[0] == 0xe5 or skip_vol) {
                    lfn_ok = false;
                    continue;
                }
                if (attr == FAT_ATTR_LFN) {
                    if ((e[0] & 0x40) != 0) {
                        @memset(&lfn, 0);
                        lfn_ok = true;
                    }
                    if (lfn_ok) appendLfnPart(e, &lfn, e[0] & 0x1f);
                    continue;
                }
                const l_end = std.mem.indexOfScalar(u8, &lfn, 0) orelse lfn.len;
                const hit = (lfn_ok and
                    std.ascii.eqlIgnoreCase(lfn[0..l_end], nm)) or
                    matchFat83Name(e[0..11], nm);
                lfn_ok = false;
                if (!hit or ((attr & FAT_ATTR_DIR) != 0) != dir) continue;
                const hi: u32 = @as(u32, r16(e, 20)) << 16;
                const ec = (hi | r16(e, 26)) & FAT_CLUS_MASK;
                return if (ec >= 2)
                    .{ .cluster = ec, .size = r32(e, 28) }
                else
                    null;
            }
            cur = self.nextCluster(cur) orelse break;
        }
        return null;
    }

    fn stepDir(self: Fat32Vol, cur: u32, comp: []const u8) ?u32 {
        return (self.findDir(cur, comp, true) orelse return null).cluster;
    }

    fn readFinal(
        self: Self,
        d: u32,
        n: []const u8,
        min_size: usize,
        scr: ?[]u8,
    ) ?[]const u8 {
        const e = self.findDir(d, n, false) orelse return null;
        if (e.size < min_size or e.size > self.vol.len) return null;
        var a: ChunkAssembler = .{
            .vol = self.vol,
            .scratch = scr,
            .total_size = e.size,
        };
        var cur = e.cluster;
        for (0..MAX_FAT_CLUSTERS) |_| {
            if (a.copied >= e.size) break;
            const off = self.clusterOff(cur) orelse return null;
            if (!a.push(off, self.clus_bytes)) return null;
            if (a.copied < e.size) {
                cur = self.nextCluster(cur) orelse return null;
            }
        }
        return a.finish();
    }
};

fn matchFat83Name(raw: *const [11]u8, target: []const u8) bool {
    var buf: [12]u8 = undefined;
    const base = std.mem.trimEnd(u8, raw[0..8], " ");
    const ext_part = std.mem.trimEnd(u8, raw[8..11], " ");
    @memcpy(buf[0..base.len], base);
    var nlen = base.len;
    if (ext_part.len > 0) {
        buf[nlen] = '.';
        @memcpy(buf[nlen + 1 ..][0..ext_part.len], ext_part);
        nlen += 1 + ext_part.len;
    }
    return std.ascii.eqlIgnoreCase(buf[0..nlen], target);
}

fn appendLfnPart(entry: []const u8, lfn: *[260]u8, seq: u8) void {
    if (seq == 0 or seq > 20) return;
    const base_i: usize = @as(usize, seq - 1) * 13;
    const offs = [_]usize{ 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
    for (offs, 0..) |o, k| {
        if (base_i + k >= lfn.len) break;
        const ch = r16(entry, o);
        lfn[base_i + k] = if (ch == 0 or ch == 0xffff)
            0
        else if (ch < 128) @truncate(ch) else '_';
    }
}

const BootArtifact = enum { kernel, initrd };

fn scanCandidates(
    comptime kind: BootArtifact,
    vol_obj: anytype,
    root: anytype,
    scratch: ?[]u8,
) ?[]const u8 {
    const candidates = switch (kind) {
        .kernel => loader.ISO_BOOT_CANDIDATES,
        .initrd => loader.ISO_INITRD_CANDIDATES,
    };
    const min_size: usize = switch (kind) {
        .kernel => loader.RISCV_IMAGE_HEADER_SIZE,
        .initrd => 1,
    };
    inline for (candidates) |cand| {
        var cur = root;
        var rem: []const u8 = cand;
        const hit: ?[]const u8 = for (0..MAX_PATH_DEPTH) |_| {
            if (std.mem.indexOfScalar(u8, rem, '/')) |sl| {
                cur = vol_obj.stepDir(cur, rem[0..sl]) orelse break null;
                rem = rem[sl + 1 ..];
            } else break vol_obj.readFinal(cur, rem, min_size, scratch);
        } else null;
        if (hit) |s| {
            switch (kind) {
                .kernel => {
                    if (loader.detectKernelFormat(s) != .unknown or
                        loader.gzip.isGzipArchive(s)) return s;
                },
                .initrd => if (s.len > 0) return s,
            }
        }
    }
    return null;
}

fn findArtifactInVolumeSlice(
    comptime kind: BootArtifact,
    vol: []const u8,
    scratch: ?[]u8,
) ?[]const u8 {
    return switch (storage.detectStorageFormat(vol)) {
        .fat32 => blk: {
            const fv = Fat32Vol.parse(vol) orelse break :blk null;
            break :blk scanCandidates(kind, fv, fv.root_clus, scratch);
        },
        .ext4 => blk: {
            const ev = ext.ExtVol.parse(vol) orelse break :blk null;
            const root = ev.readInode(2) orelse break :blk null;
            break :blk scanCandidates(kind, ev, root, scratch);
        },
        else => null,
    };
}

fn tryPart(
    comptime kind: BootArtifact,
    disk: []const u8,
    lba: u64,
    cnt: u64,
    scr: ?[]u8,
) ?[]const u8 {
    const sb = std.math.mul(u64, lba, storage.SECTOR_SIZE) catch return null;
    const s = std.math.cast(usize, sb) orelse return null;
    if (s >= disk.len) return null;
    const lb = std.math.mul(u64, cnt, storage.SECTOR_SIZE) catch return null;
    const len = std.math.cast(usize, lb) orelse disk.len;
    const ce: usize = @min(s +| len, disk.len);
    return if (ce > s)
        findArtifactInVolumeSlice(kind, disk[s..ce], scr)
    else
        null;
}

fn readBootArtifactFromDisk(
    comptime kind: BootArtifact,
    disk: []const u8,
    scratch: ?[]u8,
) ?[]const u8 {
    switch (storage.detectStorageFormat(disk)) {
        .fat32, .ext4 => return findArtifactInVolumeSlice(kind, disk, scratch),
        .gpt => {
            var p: [storage.GPT_MAX_PARTITIONS]storage.GptPartition = undefined;
            const n = storage.parseGptPartitions(disk, &p) catch return null;
            for (p[0..n]) |e| {
                const cnt = (e.last_lba - e.first_lba) +| 1;
                if (tryPart(kind, disk, e.first_lba, cnt, scratch)) |hit| {
                    return hit;
                }
            }
            return null;
        },
        .mbr => {
            var p: [storage.MBR_MAX_PARTITIONS]storage.MbrPartition = undefined;
            const n = storage.parseMbrPartitions(disk, &p) catch return null;
            for (p[0..n]) |e| {
                if (e.os_type == storage.MBR_TYPE_EMPTY or e.sector_count == 0)
                    continue;
                if (tryPart(
                    kind,
                    disk,
                    e.first_lba,
                    e.sector_count,
                    scratch,
                )) |hit| return hit;
            }
            return null;
        },
        else => return null,
    }
}

/// Locates a bootable kernel via structured partition and filesystem metadata.
pub fn findBootKernelInDisk(disk: []const u8) ?[]const u8 {
    return readBootKernelFromDisk(disk, null);
}

/// Locates and optionally reassembles a bootable kernel from structured
/// GPT/MBR partitions and FAT32/ext4 trees. Never raw-scans unallocated blocks.
pub fn readBootKernelFromDisk(disk: []const u8, scratch: ?[]u8) ?[]const u8 {
    return readBootArtifactFromDisk(.kernel, disk, scratch);
}

/// Locates an initrd via structured partition and filesystem metadata.
pub fn findBootInitrdInDisk(disk: []const u8) ?[]const u8 {
    return readBootInitrdFromDisk(disk, null);
}

/// Locates and optionally reassembles an initrd from structured GPT/MBR
/// partitions and FAT32/ext4 trees.
pub fn readBootInitrdFromDisk(disk: []const u8, scratch: ?[]u8) ?[]const u8 {
    return readBootArtifactFromDisk(.initrd, disk, scratch);
}

fn testW16(b: []u8, o: usize, v: u16) void {
    std.mem.writeInt(u16, b[o..][0..2], v, .little);
}

fn testW32(b: []u8, o: usize, v: u32) void {
    std.mem.writeInt(u32, b[o..][0..4], v, .little);
}

test "fs locates and reassembles initrd from FAT32 and ext4 disk images" {
    _ = ext;
    std.testing.refAllDecls(@This());
    const t = std.testing;

    // 1. Fragmented FAT32 initrd.img across clusters 3 -> 5.
    var fat: [16 * 512]u8 = @splat(0);
    testW16(&fat, 11, 512);
    fat[13] = 1;
    testW16(&fat, 14, 1);
    fat[16] = 1;
    testW32(&fat, 36, 1);
    testW32(&fat, 44, 2);
    @memcpy(fat[82..90], "FAT32   ");
    testW16(&fat, 510, 0xaa55);
    testW32(&fat, 512 + 3 * 4, 5);
    testW32(&fat, 512 + 5 * 4, 0x0fff_ffff);
    const rdir: usize = 2 * 512;
    @memcpy(fat[rdir..][0..11], "INITRD  IMG");
    testW16(&fat, rdir + 26, 3);
    testW32(&fat, rdir + 28, 524);
    @memcpy(fat[3 * 512 ..][0..12], "INITRD_PART1");
    @memcpy(fat[5 * 512 ..][0..12], "INITRD_PART2");
    try t.expect(findBootInitrdInDisk(&fat) == null);
    var scr: [1024]u8 = @splat(0);
    const frd = readBootInitrdFromDisk(&fat, &scr) orelse
        return error.TestUnexpectedResult;
    try t.expectEqual(@as(usize, 524), frd.len);
    try t.expectEqualStrings("INITRD_PART1", frd[0..12]);
    try t.expectEqualStrings("INITRD_PART2", frd[512..524]);

    // 2. Ext4 initrd at /boot/initrd.img.
    var ext_img: [8 * 4096]u8 = @splat(0);
    const sb = storage.EXT4_SUPERBLOCK_OFFSET;
    testW32(&ext_img, sb, 16);
    testW32(&ext_img, sb + 24, 2);
    testW32(&ext_img, sb + 40, 16);
    testW16(&ext_img, storage.EXT4_MAGIC_OFFSET, storage.EXT4_SUPER_MAGIC);
    testW32(&ext_img, 4096 + 8, 2);
    const itbl: usize = 2 * 4096;
    const ino2 = itbl + 128;
    testW16(&ext_img, ino2, 0x41ed);
    testW32(&ext_img, ino2 + 4, 4096);
    testW16(&ext_img, ino2 + 26, 2);
    testW32(&ext_img, ino2 + 40, 3);
    const root_dir = 3 * 4096;
    testW32(&ext_img, root_dir, 3);
    testW16(&ext_img, root_dir + 4, 16);
    ext_img[root_dir + 6] = 4;
    @memcpy(ext_img[root_dir + 8 ..][0..4], "boot");
    const ino3 = itbl + 256;
    testW16(&ext_img, ino3, 0x41ed);
    testW32(&ext_img, ino3 + 4, 4096);
    testW16(&ext_img, ino3 + 26, 2);
    testW32(&ext_img, ino3 + 40, 4);
    const boot_dir = 4 * 4096;
    testW32(&ext_img, boot_dir, 4);
    testW16(&ext_img, boot_dir + 4, 20);
    ext_img[boot_dir + 6] = 10;
    @memcpy(ext_img[boot_dir + 8 ..][0..10], "initrd.img");
    const ino4 = itbl + 384;
    testW16(&ext_img, ino4, 0x81a4);
    testW32(&ext_img, ino4 + 4, 16);
    testW16(&ext_img, ino4 + 26, 1);
    testW32(&ext_img, ino4 + 40, 5);
    @memcpy(ext_img[5 * 4096 ..][0..16], "EXT4_INITRD_DATA");
    const erd = findBootInitrdInDisk(&ext_img) orelse
        return error.TestUnexpectedResult;
    try t.expectEqualStrings("EXT4_INITRD_DATA", erd);
}
