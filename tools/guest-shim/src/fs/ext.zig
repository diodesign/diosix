// Freestanding ext2/ext3/ext4 volume reader for `guest-shim`.
// Supports extents as well as direct, single-, double-, and triple-indirect
// block pointers with strict bounds and overflow checks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const storage = @import("../storage.zig");
const fs = @import("../fs.zig");

const EXT_SB: usize = storage.EXT4_SUPERBLOCK_OFFSET;
const EXT_INCOMPAT_64: u32 = 0x80;
const EXT_EXTENTS_FL: u32 = 0x0008_0000;
const EXT_MAGIC_EX: u16 = 0xf30a;
const EXT_MASK: u16 = 0xf000;
const EXT_DIR: u16 = 0x4000;
const EXT_REG: u16 = 0x8000;
const EXT_DIRECT_BLOCKS: u64 = 12;
const EXT_IND_OFF: usize = 48;
const EXT_DIND_OFF: usize = 52;
const EXT_TIND_OFF: usize = 56;
const MAX_EXT_FILE_BLOCKS: usize = 131_072;

inline fn r16(buf: []const u8, off: usize) u16 {
    return @as(u16, buf[off]) | (@as(u16, buf[off + 1]) << 8);
}

inline fn r32(buf: []const u8, off: usize) u32 {
    return @as(u32, buf[off]) |
        (@as(u32, buf[off + 1]) << 8) |
        (@as(u32, buf[off + 2]) << 16) |
        (@as(u32, buf[off + 3]) << 24);
}

fn mulAdd(base: usize, count: usize, stride: usize) ?usize {
    const prod = std.math.mul(usize, count, stride) catch return null;
    return std.math.add(usize, base, prod) catch return null;
}

pub const ExtInode = struct {
    mode: u16,
    size: usize,
    flags: u32,
    raw_block: [60]u8,
};

pub const ExtVol = struct {
    vol: []const u8,
    bs: usize,
    inodes_cnt: u32,
    ipg: u32,
    inode_sz: usize,
    desc_sz: usize,
    bgdt_off: usize,

    pub fn parse(vol: []const u8) ?ExtVol {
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

    pub fn blkOff(self: ExtVol, pblk: u64) ?usize {
        const b = std.math.mul(u64, pblk, self.bs) catch return null;
        return std.math.cast(usize, b);
    }

    pub fn readInode(self: ExtVol, ino: u32) ?ExtInode {
        if (ino == 0 or ino > self.inodes_cnt) return null;
        const grp = (ino - 1) / self.ipg;
        const d_off = mulAdd(self.bgdt_off, grp, self.desc_sz) orelse
            return null;
        const d_end = std.math.add(usize, d_off, self.desc_sz) catch
            return null;
        if (d_end > self.vol.len) return null;
        var itbl: u64 = r32(self.vol, d_off + 8);
        if (self.desc_sz >= 64) {
            itbl |= @as(u64, r32(self.vol, d_off + 40)) << 32;
        }
        const t_off = self.blkOff(itbl) orelse return null;
        const i_off = mulAdd(t_off, (ino - 1) % self.ipg, self.inode_sz) orelse
            return null;
        const i_end = std.math.add(usize, i_off, 128) catch return null;
        if (i_end > self.vol.len or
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

    fn readIndirectEntry(self: ExtVol, tbl_blk: u64, idx: u64) ?u64 {
        if (tbl_blk == 0) return null;
        const ptrs_per_blk: u64 = @intCast(self.bs / 4);
        if (idx >= ptrs_per_blk) return null;
        const base = self.blkOff(tbl_blk) orelse return null;
        const idx_u = std.math.cast(usize, idx) orelse return null;
        const ent = mulAdd(base, idx_u, 4) orelse return null;
        const ent_end = std.math.add(usize, ent, 4) catch return null;
        if (ent_end > self.vol.len) return null;
        const p = r32(self.vol, ent);
        return if (p != 0) p else null;
    }

    pub fn resolveBlock(self: ExtVol, ino: ExtInode, lblk: u32) ?u64 {
        if ((ino.flags & EXT_EXTENTS_FL) != 0) {
            return self.walkExtent(&ino.raw_block, lblk, 0);
        }
        const lb: u64 = lblk;
        if (lb < EXT_DIRECT_BLOCKS) {
            const p = r32(&ino.raw_block, @as(usize, lblk) * 4);
            return if (p != 0) p else null;
        }
        const n: u64 = @intCast(self.bs / 4);
        if (n == 0) return null;
        var rel: u64 = lb - EXT_DIRECT_BLOCKS;
        if (rel < n) {
            return self.readIndirectEntry(
                r32(&ino.raw_block, EXT_IND_OFF),
                rel,
            );
        }
        rel -= n;
        const n2 = std.math.mul(u64, n, n) catch return null;
        if (rel < n2) {
            const l1 = self.readIndirectEntry(
                r32(&ino.raw_block, EXT_DIND_OFF),
                rel / n,
            ) orelse return null;
            return self.readIndirectEntry(l1, rel % n);
        }
        rel -= n2;
        const n3 = std.math.mul(u64, n2, n) catch return null;
        if (rel < n3) {
            const l1 = self.readIndirectEntry(
                r32(&ino.raw_block, EXT_TIND_OFF),
                rel / n2,
            ) orelse return null;
            const rem = rel % n2;
            const l2 = self.readIndirectEntry(l1, rem / n) orelse return null;
            return self.readIndirectEntry(l2, rem % n);
        }
        return null;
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
        const end = std.math.add(usize, off, self.bs) catch return null;
        if (end > self.vol.len) return null;
        return self.walkExtent(self.vol[off..end], lblk, lvl + 1);
    }

    fn findInDir(self: ExtVol, dir: ExtInode, comp: []const u8) ?u32 {
        if ((dir.mode & EXT_MASK) != EXT_DIR) return null;
        const nb = std.math.divCeil(usize, dir.size, self.bs) catch return null;
        const lim: usize = @min(nb, 256);
        for (0..lim) |bi| {
            const pb = self.resolveBlock(dir, @intCast(bi)) orelse continue;
            const boff = self.blkOff(pb) orelse return null;
            const bend = std.math.add(usize, boff, self.bs) catch return null;
            if (bend > self.vol.len) return null;
            const blk = self.vol[boff..bend];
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

    pub fn stepDir(self: ExtVol, cur: ExtInode, comp: []const u8) ?ExtInode {
        return self.readInode(self.findInDir(cur, comp) orelse return null);
    }

    pub fn readFinal(
        self: ExtVol,
        d: ExtInode,
        n: []const u8,
        min_size: usize,
        s: ?[]u8,
    ) ?[]const u8 {
        const id = self.findInDir(d, n) orelse return null;
        const fi = self.readInode(id) orelse return null;
        if ((fi.mode & EXT_MASK) != EXT_REG) return null;
        if (fi.size < min_size or fi.size > self.vol.len) return null;
        const nb = std.math.divCeil(usize, fi.size, self.bs) catch return null;
        if (nb == 0 or nb > MAX_EXT_FILE_BLOCKS) return null;
        var a: fs.ChunkAssembler = .{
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

fn testW16(b: []u8, o: usize, v: u16) void {
    std.mem.writeInt(u16, b[o..][0..2], v, .little);
}

fn testW32(b: []u8, o: usize, v: u32) void {
    std.mem.writeInt(u32, b[o..][0..4], v, .little);
}

test "ext2/ext3 resolveBlock supports single, double, and triple indirect" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    // 1 KiB block size => 256 u32 block pointers per indirect block.
    var img: [16 * 1024]u8 = @splat(0);
    const sb = storage.EXT4_SUPERBLOCK_OFFSET;
    testW32(&img, sb, 16); // s_inodes_count
    testW32(&img, sb + 24, 0); // s_log_block_size = 0 => 1024B blocks
    testW32(&img, sb + 40, 16); // s_inodes_per_group
    testW16(&img, storage.EXT4_MAGIC_OFFSET, storage.EXT4_SUPER_MAGIC);
    testW32(&img, 2 * 1024 + 8, 3); // BGDT inode table at block 3

    const ev = ExtVol.parse(&img) orelse return error.TestUnexpectedResult;
    try t.expectEqual(@as(usize, 1024), ev.bs);

    var ino: ExtInode = .{
        .mode = EXT_REG | 0o644,
        .size = 0,
        .flags = 0,
        .raw_block = @splat(0),
    };
    // Direct block 0 -> phys 4, block 11 -> phys 5.
    testW32(&ino.raw_block, 0, 4);
    testW32(&ino.raw_block, 11 * 4, 5);
    // Single-indirect table at block 6: entry 0 -> phys 7, entry 255 -> phys 8.
    testW32(&ino.raw_block, EXT_IND_OFF, 6);
    testW32(&img, 6 * 1024 + 0 * 4, 7);
    testW32(&img, 6 * 1024 + 255 * 4, 8);
    // Double-indirect root at block 9: entry 2 -> L1 block 10;
    // L1 block 10 entry 5 -> phys 11.
    testW32(&ino.raw_block, EXT_DIND_OFF, 9);
    testW32(&img, 9 * 1024 + 2 * 4, 10);
    testW32(&img, 10 * 1024 + 5 * 4, 11);
    // Triple-indirect root at block 12: entry 1 -> L1 block 13;
    // L1 block 13 entry 3 -> L2 block 14; L2 block 14 entry 7 -> phys 15.
    testW32(&ino.raw_block, EXT_TIND_OFF, 12);
    testW32(&img, 12 * 1024 + 1 * 4, 13);
    testW32(&img, 13 * 1024 + 3 * 4, 14);
    testW32(&img, 14 * 1024 + 7 * 4, 15);

    try t.expectEqual(@as(?u64, 4), ev.resolveBlock(ino, 0));
    try t.expectEqual(@as(?u64, 5), ev.resolveBlock(ino, 11));
    try t.expectEqual(@as(?u64, 7), ev.resolveBlock(ino, 12));
    try t.expectEqual(@as(?u64, 8), ev.resolveBlock(ino, 12 + 255));
    // Double-indirect: 12 + 256 + (2 * 256 + 5) = 785.
    try t.expectEqual(@as(?u64, 11), ev.resolveBlock(ino, 12 + 256 + 517));
    // Unpopulated double-indirect slot returns null.
    try t.expectEqual(@as(?u64, null), ev.resolveBlock(ino, 12 + 256));
    // Triple-indirect: 12 + 256 + 65536 + (1 * 65536 + 3 * 256 + 7).
    const tind_lblk: u32 = 12 + 256 + 65536 + 65536 + 3 * 256 + 7;
    try t.expectEqual(@as(?u64, 15), ev.resolveBlock(ino, tind_lblk));
    // Out-of-bounds indirect block pointer returns null safely.
    testW32(&ino.raw_block, EXT_DIND_OFF, 999);
    try t.expectEqual(@as(?u64, null), ev.resolveBlock(ino, 12 + 256 + 517));
    // Max u32 logical block beyond triple-indirect capacity returns null.
    try t.expectEqual(
        @as(?u64, null),
        ev.resolveBlock(ino, std.math.maxInt(u32)),
    );
}
