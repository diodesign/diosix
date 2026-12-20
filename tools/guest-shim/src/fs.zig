// Freestanding FAT32, ext2/ext4, GPT, and MBR Boot Kernel Locator for
// `guest-shim`. Uses structured filesystem traversal only — never scans raw
// or unallocated disk sectors for executable magic headers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const loader = @import("loader.zig");
const storage = @import("storage.zig");

const FAT_ATTR_LFN: u8 = 0x0f;
const FAT_ATTR_DIR: u8 = 0x10;
const FAT_ATTR_VOL: u8 = 0x08;
const FAT_CLUS_MASK: u32 = 0x0fff_ffff;
const FAT_EOC: u32 = 0x0fff_fff8;
const EXT_SB: usize = storage.EXT4_SUPERBLOCK_OFFSET;
const EXT_INCOMPAT_64: u32 = 0x80;
const EXT_EXTENTS_FL: u32 = 0x0008_0000;
const EXT_MAGIC_EX: u16 = 0xf30a;
const EXT_MASK: u16 = 0xf000;
const EXT_DIR: u16 = 0x4000;
const EXT_REG: u16 = 0x8000;
const MAX_PATH_DEPTH: usize = 8;

inline fn r16(buf: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, buf[off..][0..2], .little);
}

inline fn r32(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off..][0..4], .little);
}

fn mulAdd(base: usize, count: usize, stride: usize) ?usize {
    const prod = std.math.mul(usize, count, stride) catch return null;
    return std.math.add(usize, base, prod) catch null;
}

const ChunkAssembler = struct {
    vol: []const u8,
    scratch: ?[]u8,
    total_size: usize,
    first_off: usize = 0,
    next_off: usize = 0,
    copied: usize = 0,
    contig: bool = true,

    fn push(self: *ChunkAssembler, off: usize, max_chunk: usize) bool {
        const take: usize = @min(max_chunk, self.total_size - self.copied);
        const end = std.math.add(usize, off, take) catch return false;
        if (end > self.vol.len) return false;
        if (self.copied == 0) {
            self.first_off = off;
        } else if (off != self.next_off and self.contig) {
            const dst = self.scratch orelse return false;
            if (self.total_size > dst.len) return false;
            const src = self.vol[self.first_off..][0..self.copied];
            @memcpy(dst[0..self.copied], src);
            self.contig = false;
        }
        if (!self.contig) {
            const dst = self.scratch orelse return false;
            @memcpy(dst[self.copied..][0..take], self.vol[off..][0..take]);
        }
        self.next_off = end;
        self.copied += take;
        return true;
    }

    fn finish(self: ChunkAssembler) ?[]const u8 {
        if (self.copied != self.total_size) return null;
        return if (self.contig)
            self.vol[self.first_off..][0..self.total_size]
        else
            self.scratch.?[0..self.total_size];
    }
};

const FatDirEntry = struct { cluster: u32, size: usize };

const Fat32Vol = struct {
    vol: []const u8,
    bps: usize,
    spc: usize,
    clus_bytes: usize,
    fat_off: usize,
    fat_bytes: usize,
    data_sec: usize,
    root_clus: u32,

    fn parse(vol: []const u8) ?Fat32Vol {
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

    fn clusterOff(self: Fat32Vol, cluster: u32) ?usize {
        const cl: usize = cluster & FAT_CLUS_MASK;
        if (cl < 2) return null;
        const sec = mulAdd(self.data_sec, cl - 2, self.spc) orelse return null;
        const off = std.math.mul(usize, sec, self.bps) catch return null;
        return if (off < self.vol.len) off else null;
    }

    fn nextCluster(self: Fat32Vol, cluster: u32) ?u32 {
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

    fn readFinal(self: Self, d: u32, n: []const u8, scr: ?[]u8) ?[]const u8 {
        const e = self.findDir(d, n, false) orelse return null;
        if (e.size < loader.RISCV_IMAGE_HEADER_SIZE) return null;
        var a: ChunkAssembler = .{
            .vol = self.vol,
            .scratch = scr,
            .total_size = e.size,
        };
        var cur = e.cluster;
        for (0..8192) |_| {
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
    const ext = std.mem.trimEnd(u8, raw[8..11], " ");
    @memcpy(buf[0..base.len], base);
    var nlen = base.len;
    if (ext.len > 0) {
        buf[nlen] = '.';
        @memcpy(buf[nlen + 1 ..][0..ext.len], ext);
        nlen += 1 + ext.len;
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

const ExtInode = struct {
    mode: u16,
    size: usize,
    flags: u32,
    raw_block: [60]u8,
};

const ExtVol = struct {
    vol: []const u8,
    bs: usize,
    inodes_cnt: u32,
    ipg: u32,
    inode_sz: usize,
    desc_sz: usize,
    bgdt_off: usize,

    fn parse(vol: []const u8) ?ExtVol {
        if (vol.len < EXT_SB + 256 or
            r16(vol, storage.EXT4_MAGIC_OFFSET) != storage.EXT4_SUPER_MAGIC)
            return null;
        const icnt = r32(vol, EXT_SB);
        const log_bs = r32(vol, EXT_SB + 24);
        const ipg = r32(vol, EXT_SB + 40);
        if (log_bs > 6 or ipg == 0 or icnt < 2) return null;
        const bs: usize = @as(usize, 1024) << @intCast(log_bs);
        const isz: usize = if (r32(vol, EXT_SB + 76) == 0)
            128
        else
            r16(vol, EXT_SB + 88);
        if (isz < 128 or isz > bs) return null;
        const inc = r32(vol, EXT_SB + 96);
        const rdsz: usize = r16(vol, EXT_SB + 254);
        const dsz: usize = if ((inc & EXT_INCOMPAT_64) != 0 and rdsz >= 64)
            rdsz
        else
            32;
        const boff = std.math.mul(usize, if (bs == 1024) 2 else 1, bs) catch
            return null;
        if (boff >= vol.len) return null;
        return .{
            .vol = vol,
            .bs = bs,
            .inodes_cnt = icnt,
            .ipg = ipg,
            .inode_sz = isz,
            .desc_sz = dsz,
            .bgdt_off = boff,
        };
    }

    fn blkOff(self: ExtVol, pblk: u64) ?usize {
        const b = std.math.mul(u64, pblk, self.bs) catch return null;
        return std.math.cast(usize, b);
    }

    fn readInode(self: ExtVol, ino: u32) ?ExtInode {
        if (ino == 0 or ino > self.inodes_cnt) return null;
        const grp = (ino - 1) / self.ipg;
        const d_off = mulAdd(self.bgdt_off, grp, self.desc_sz) orelse
            return null;
        if (d_off + self.desc_sz > self.vol.len) return null;
        var itbl: u64 = r32(self.vol, d_off + 8);
        if (self.desc_sz >= 64) {
            itbl |= @as(u64, r32(self.vol, d_off + 40)) << 32;
        }
        const t_off = self.blkOff(itbl) orelse return null;
        const i_off = mulAdd(t_off, (ino - 1) % self.ipg, self.inode_sz) orelse
            return null;
        if (i_off + 128 > self.vol.len or
            r32(self.vol, i_off + 20) != 0 or
            r16(self.vol, i_off + 26) == 0)
        {
            return null;
        }
        const mode = r16(self.vol, i_off);
        const hi: u64 = if ((mode & EXT_MASK) == EXT_REG)
            r32(self.vol, i_off + 108)
        else
            0;
        const raw_sz = @as(u64, r32(self.vol, i_off + 4)) | (hi << 32);
        return .{
            .mode = mode,
            .size = std.math.cast(usize, raw_sz) orelse return null,
            .flags = r32(self.vol, i_off + 32),
            .raw_block = self.vol[i_off + 40 ..][0..60].*,
        };
    }

    fn resolveBlock(self: ExtVol, ino: ExtInode, lblk: u32) ?u64 {
        if ((ino.flags & EXT_EXTENTS_FL) != 0) {
            return self.walkExtent(&ino.raw_block, lblk, 0);
        }
        if (lblk < 12) {
            const p = r32(&ino.raw_block, @as(usize, lblk) * 4);
            return if (p != 0) p else null;
        }
        const rel = @as(usize, lblk) - 12;
        const ind = r32(&ino.raw_block, 48);
        if (rel >= self.bs / 4 or ind == 0) return null;
        const ent = mulAdd(self.blkOff(ind) orelse return null, rel, 4) orelse
            return null;
        if (ent + 4 > self.vol.len) return null;
        const p = r32(self.vol, ent);
        return if (p != 0) p else null;
    }

    fn walkExtent(self: ExtVol, node: []const u8, lblk: u32, lvl: u16) ?u64 {
        if (lvl > 4 or node.len < 12 or r16(node, 0) != EXT_MAGIC_EX) {
            return null;
        }
        const entries = r16(node, 2);
        const depth = r16(node, 6);
        const need = mulAdd(12, entries, 12) orelse return null;
        if (depth > 4 or need > node.len) return null;
        if (depth == 0) {
            for (0..entries) |i| {
                const e = node[12 + i * 12 ..][0..12];
                const eb = r32(e, 0);
                const rl = r16(e, 4);
                if (rl > 0 and rl <= 0x8000 and lblk >= eb and lblk - eb < rl) {
                    const st = (@as(u64, r16(e, 6)) << 32) | r32(e, 8);
                    return st + (lblk - eb);
                }
            }
            return null;
        }
        var leaf: ?u64 = null;
        for (0..entries) |i| {
            const e = node[12 + i * 12 ..][0..12];
            if (r32(e, 0) <= lblk) {
                leaf = (@as(u64, r16(e, 8)) << 32) | r32(e, 4);
            } else break;
        }
        const off = self.blkOff(leaf orelse return null) orelse return null;
        if (off + self.bs > self.vol.len) return null;
        return self.walkExtent(self.vol[off .. off + self.bs], lblk, lvl + 1);
    }

    fn findInDir(self: ExtVol, dir: ExtInode, comp: []const u8) ?u32 {
        if ((dir.mode & EXT_MASK) != EXT_DIR) return null;
        const nb = (dir.size + self.bs - 1) / self.bs;
        const lim: usize = @min(nb, 256);
        for (0..lim) |bi| {
            const pb = self.resolveBlock(dir, @intCast(bi)) orelse continue;
            const boff = self.blkOff(pb) orelse return null;
            if (boff + self.bs > self.vol.len) return null;
            const blk = self.vol[boff .. boff + self.bs];
            var pos: usize = 0;
            while (pos + 8 <= blk.len) {
                const ino = r32(blk, pos);
                const rlen = r16(blk, pos + 4);
                const nlen = blk[pos + 6];
                if (rlen < 8 or pos + rlen > blk.len) break;
                if (ino != 0 and 8 + @as(usize, nlen) <= rlen and
                    std.mem.eql(u8, blk[pos + 8 ..][0..nlen], comp)) return ino;
                pos += rlen;
            }
        }
        return null;
    }

    fn stepDir(self: ExtVol, cur: ExtInode, comp: []const u8) ?ExtInode {
        return self.readInode(self.findInDir(cur, comp) orelse return null);
    }

    const Self = @This();
    fn readFinal(self: Self, d: ExtInode, n: []const u8, s: ?[]u8) ?[]const u8 {
        const id = self.findInDir(d, n) orelse return null;
        const fi = self.readInode(id) orelse return null;
        if ((fi.mode & EXT_MASK) != EXT_REG) return null;
        if (fi.size < loader.RISCV_IMAGE_HEADER_SIZE) return null;
        const nb = (fi.size + self.bs - 1) / self.bs;
        if (nb == 0 or nb > 16384) return null;
        var a: ChunkAssembler = .{
            .vol = self.vol,
            .scratch = s,
            .total_size = fi.size,
        };
        for (0..nb) |bi| {
            const pb = self.resolveBlock(fi, @intCast(bi)) orelse return null;
            const off = self.blkOff(pb) orelse return null;
            if (!a.push(off, self.bs)) return null;
        }
        return a.finish();
    }
};

fn scanCandidates(vol_obj: anytype, root: anytype, scratch: ?[]u8) ?[]const u8 {
    inline for (loader.ISO_BOOT_CANDIDATES) |cand| {
        var cur = root;
        var rem: []const u8 = cand;
        const hit: ?[]const u8 = for (0..MAX_PATH_DEPTH) |_| {
            if (std.mem.indexOfScalar(u8, rem, '/')) |sl| {
                cur = vol_obj.stepDir(cur, rem[0..sl]) orelse break null;
                rem = rem[sl + 1 ..];
            } else break vol_obj.readFinal(cur, rem, scratch);
        } else null;
        if (hit) |s| {
            if (loader.detectKernelFormat(s) != .unknown or
                loader.gzip.isGzipArchive(s)) return s;
        }
    }
    return null;
}

fn findKernelInVolumeSlice(vol: []const u8, scratch: ?[]u8) ?[]const u8 {
    return switch (storage.detectStorageFormat(vol)) {
        .fat32 => blk: {
            const fv = Fat32Vol.parse(vol) orelse break :blk null;
            break :blk scanCandidates(fv, fv.root_clus, scratch);
        },
        .ext4 => blk: {
            const ev = ExtVol.parse(vol) orelse break :blk null;
            const root = ev.readInode(2) orelse break :blk null;
            break :blk scanCandidates(ev, root, scratch);
        },
        else => null,
    };
}

fn tryPart(disk: []const u8, lba: u64, cnt: u64, scr: ?[]u8) ?[]const u8 {
    const sb = std.math.mul(u64, lba, storage.SECTOR_SIZE) catch return null;
    const s = std.math.cast(usize, sb) orelse return null;
    if (s >= disk.len) return null;
    const lb = std.math.mul(u64, cnt, storage.SECTOR_SIZE) catch return null;
    const len = std.math.cast(usize, lb) orelse disk.len;
    const ce: usize = @min(s +| len, disk.len);
    return if (ce > s) findKernelInVolumeSlice(disk[s..ce], scr) else null;
}

/// Locates a bootable kernel via structured partition and filesystem metadata.
pub fn findBootKernelInDisk(disk: []const u8) ?[]const u8 {
    return readBootKernelFromDisk(disk, null);
}

/// Locates and optionally reassembles a bootable kernel from structured
/// GPT/MBR partitions and FAT32/ext4 trees. Never raw-scans unallocated blocks.
pub fn readBootKernelFromDisk(disk: []const u8, scratch: ?[]u8) ?[]const u8 {
    switch (storage.detectStorageFormat(disk)) {
        .fat32, .ext4 => return findKernelInVolumeSlice(disk, scratch),
        .gpt => {
            var p: [storage.GPT_MAX_PARTITIONS]storage.GptPartition = undefined;
            const n = storage.parseGptPartitions(disk, &p) catch return null;
            for (p[0..n]) |e| {
                const cnt = (e.last_lba - e.first_lba) +| 1;
                if (tryPart(disk, e.first_lba, cnt, scratch)) |k| return k;
            }
            return null;
        },
        .mbr => {
            var p: [storage.MBR_MAX_PARTITIONS]storage.MbrPartition = undefined;
            const n = storage.parseMbrPartitions(disk, &p) catch return null;
            for (p[0..n]) |e| {
                if (e.os_type == storage.MBR_TYPE_EMPTY or e.sector_count == 0)
                    continue;
                if (tryPart(disk, e.first_lba, e.sector_count, scratch)) |k|
                    return k;
            }
            return null;
        },
        else => return null,
    }
}

test {
    std.testing.refAllDecls(@This());
}
