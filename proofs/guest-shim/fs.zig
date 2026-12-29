// Formal verification proofs for guest-shim partition and filesystem parsers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const shim = @import("shim");
const storage = shim.storage;
const fs = shim.fs;
const ext = shim.ext;

pub const panic = ziguard.panic;

fn writeU16Le(buf: []u8, off: usize, val: u16) void {
    buf[off] = @truncate(val);
    buf[off + 1] = @truncate(val >> 8);
}

fn writeU32Le(buf: []u8, off: usize, val: u32) void {
    buf[off] = @truncate(val);
    buf[off + 1] = @truncate(val >> 8);
    buf[off + 2] = @truncate(val >> 16);
    buf[off + 3] = @truncate(val >> 24);
}

fn writeU64Le(buf: []u8, off: usize, val: u64) void {
    inline for (0..8) |i| {
        buf[off + i] = @truncate(val >> @as(u6, @intCast(i * 8)));
    }
}

pub export fn proof_mbr_partition_bounds() void {
    var mbr_buf: [storage.SECTOR_SIZE]u8 = @splat(0);
    inline for (0..storage.MBR_MAX_PARTITIONS) |i| {
        const off = storage.MBR_PARTITION_TABLE_OFFSET +
            i * storage.MBR_PARTITION_ENTRY_SIZE;
        mbr_buf[off] = ziguard.any(u8);
        mbr_buf[off + storage.MBR_ENTRY_OS_TYPE_OFFSET] = ziguard.any(u8);
        writeU32Le(
            &mbr_buf,
            off + storage.MBR_ENTRY_FIRST_LBA_OFFSET,
            ziguard.any(u32),
        );
        writeU32Le(
            &mbr_buf,
            off + storage.MBR_ENTRY_SECTORS_OFFSET,
            ziguard.any(u32),
        );
    }
    writeU16Le(&mbr_buf, storage.MBR_SIGNATURE_OFFSET, ziguard.any(u16));
    const mbr_len = ziguard.anyRange(usize, 0, storage.SECTOR_SIZE);
    var mbr_out: [storage.MBR_MAX_PARTITIONS]storage.MbrPartition = undefined;
    const mbr_res = storage.parseMbrPartitions(mbr_buf[0..mbr_len], &mbr_out);

    var mbr_ok = false;
    var mbr_nonempty = false;
    if (mbr_res) |n| {
        mbr_ok = true;
        ziguard.assert(
            n <= storage.MBR_MAX_PARTITIONS,
            "INV-SHIM-006: MBR partition count bounded by MBR_MAX_PARTITIONS",
        );
        for (mbr_out[0..n]) |p| {
            mbr_nonempty = true;
            ziguard.assert(
                p.os_type != storage.MBR_TYPE_EMPTY and p.sector_count != 0,
                "INV-SHIM-006: accepted MBR entry is non-empty",
            );
        }
    } else |_| {}

    ziguard.cover(mbr_ok and mbr_nonempty);
    ziguard.cover(mbr_ok and !mbr_nonempty);
    ziguard.cover(!mbr_ok);
}

pub export fn proof_gpt_partition_bounds() void {
    const ARR_OFF = storage.GPT_HEADER_OFFSET + storage.SECTOR_SIZE;
    const GPT_TOTAL = ARR_OFF + storage.GPT_MIN_ENTRY_SIZE;
    var gpt_buf: [GPT_TOTAL]u8 = @splat(0);
    const hdr = gpt_buf[storage.GPT_HEADER_OFFSET..];
    hdr[0..storage.GPT_SIGNATURE.len].* = storage.GPT_SIGNATURE.*;

    // Cover canonical LBA 2, OOB LBA, and u64 multiply-overflow LBA.
    const lba_pick = ziguard.anyRange(u8, 0, 2);
    const part_lba: u64 = switch (lba_pick) {
        0 => 2,
        1 => 100,
        else => 0xffff_ffff_ffff_ffff,
    };
    writeU64Le(hdr, storage.GPT_PART_ENTRY_LBA_OFFSET, part_lba);
    writeU32Le(
        hdr,
        storage.GPT_NUM_PART_ENTRIES_OFFSET,
        ziguard.anyRange(u32, 0, 1),
    );
    const esz_pick = ziguard.anyRange(u8, 0, 2);
    const esz: u32 = switch (esz_pick) {
        0 => storage.GPT_MIN_ENTRY_SIZE,
        1 => 64,
        else => 129,
    };
    writeU32Le(hdr, storage.GPT_SIZE_OF_PART_ENTRY_OFFSET, esz);

    gpt_buf[ARR_OFF] = ziguard.any(u8);
    writeU64Le(
        &gpt_buf,
        ARR_OFF + storage.GPT_ENTRY_FIRST_LBA_OFFSET,
        ziguard.any(u64),
    );
    writeU64Le(
        &gpt_buf,
        ARR_OFF + storage.GPT_ENTRY_LAST_LBA_OFFSET,
        ziguard.any(u64),
    );

    const len_pick = ziguard.anyRange(u8, 0, 2);
    const gpt_len: usize = switch (len_pick) {
        0 => GPT_TOTAL,
        1 => storage.GPT_HEADER_OFFSET + storage.GPT_HEADER_MIN_SIZE,
        else => storage.GPT_HEADER_OFFSET,
    };
    var gpt_out: [1]storage.GptPartition = undefined;
    const gpt_res = storage.parseGptPartitions(gpt_buf[0..gpt_len], &gpt_out);

    var gpt_ok = false;
    var gpt_nonempty = false;
    if (gpt_res) |n| {
        gpt_ok = true;
        ziguard.assert(
            n <= gpt_out.len,
            "INV-SHIM-006: GPT partition count bounded by output slice",
        );
        for (gpt_out[0..n]) |p| {
            gpt_nonempty = true;
            ziguard.assert(
                p.first_lba > storage.GPT_HEADER_LBA and
                    p.last_lba >= p.first_lba,
                "INV-SHIM-006: GPT entry has valid non-inverted LBA range",
            );
        }
    } else |_| {}

    ziguard.cover(gpt_ok and gpt_nonempty);
    ziguard.cover(gpt_ok and !gpt_nonempty);
    ziguard.cover(!gpt_ok);
}

pub export fn proof_fat32_bpb_and_cluster_bounds() void {
    var vol: [3 * storage.SECTOR_SIZE]u8 = @splat(0);
    // Symbolize every BPB field read by Fat32Vol.parse plus FAT entry bytes.
    writeU16Le(&vol, 11, ziguard.any(u16));
    vol[13] = ziguard.any(u8);
    writeU16Le(&vol, 14, ziguard.any(u16));
    vol[16] = ziguard.any(u8);
    writeU32Le(&vol, 36, ziguard.any(u32));
    writeU32Le(&vol, 44, ziguard.any(u32));
    writeU32Le(&vol, 520, ziguard.any(u32));
    const vol_len = ziguard.anyRange(usize, 0, vol.len);

    const fv_opt = fs.Fat32Vol.parse(vol[0..vol_len]);
    var parsed_ok = false;
    var clus_off_ok = false;
    var next_clus_ok = false;

    if (fv_opt) |fv| {
        parsed_ok = true;
        ziguard.assert(
            fv.bps >= 512 and (fv.bps % 512) == 0,
            "INV-SHIM-006: FAT32 bytes-per-sector is a valid 512B multiple",
        );
        ziguard.assert(
            fv.spc > 0 and fv.root_clus >= 2,
            "INV-SHIM-006: FAT32 sectors-per-cluster and root cluster valid",
        );
        ziguard.assert(
            fv.fat_off + fv.fat_bytes <= vol_len,
            "INV-SHIM-006: FAT32 table lies strictly inside volume slice",
        );

        const sym_clus = ziguard.any(u32);
        if (fv.clusterOff(sym_clus)) |off| {
            clus_off_ok = true;
            ziguard.assert(
                off < vol_len,
                "INV-SHIM-006: FAT32 clusterOff lies strictly inside volume",
            );
        }
        if (fv.nextCluster(sym_clus)) |nxt| {
            next_clus_ok = true;
            ziguard.assert(
                nxt >= 2 and nxt < 0x0fff_fff8,
                "INV-SHIM-006: FAT32 nextCluster returns valid data cluster",
            );
        }
    }

    ziguard.cover(parsed_ok);
    ziguard.cover(!parsed_ok);
    ziguard.cover(clus_off_ok);
    ziguard.cover(next_clus_ok);
}

pub export fn proof_ext_superblock_and_extent_bounds() void {
    const VOL_LEN: usize = 2048 + 64;
    var vol: [VOL_LEN]u8 = @splat(0);
    const sb = storage.EXT4_SUPERBLOCK_OFFSET;
    writeU32Le(&vol, sb, ziguard.any(u32));
    writeU32Le(&vol, sb + 24, ziguard.any(u32));
    writeU32Le(&vol, sb + 40, ziguard.any(u32));
    writeU16Le(&vol, storage.EXT4_MAGIC_OFFSET, ziguard.any(u16));
    writeU32Le(&vol, sb + 76, ziguard.any(u32));
    writeU16Le(&vol, sb + 88, ziguard.any(u16));
    writeU32Le(&vol, sb + 96, ziguard.any(u32));
    writeU16Le(&vol, sb + 254, ziguard.any(u16));

    const vlen = ziguard.anyRange(usize, 0, VOL_LEN);
    const ev_opt = ext.ExtVol.parse(vol[0..vlen]);

    var parsed_ok = false;
    var extent_hit = false;
    var direct_hit = false;
    if (ev_opt) |ev| {
        parsed_ok = true;
        ziguard.assert(
            ev.bs >= 1024 and ev.bs <= 65536 and (ev.bs & (ev.bs - 1)) == 0,
            "INV-SHIM-006: ext block size is power-of-two in [1024, 65536]",
        );
        ziguard.assert(
            ev.ipg > 0 and ev.inodes_cnt >= 2,
            "INV-SHIM-006: ext superblock prevents div-by-zero on ipg",
        );
        ziguard.assert(
            ev.inode_sz >= 128 and ev.inode_sz <= ev.bs,
            "INV-SHIM-006: ext inode size within [128, bs]",
        );
        ziguard.assert(
            ev.bgdt_off < vlen,
            "INV-SHIM-006: ext BGDT offset lies inside volume",
        );

        var ino: ext.ExtInode = .{
            .mode = 0x81a4,
            .size = 4096,
            .flags = if (ziguard.any(bool)) 0x0008_0000 else 0,
            .raw_block = @splat(0),
        };
        if ((ino.flags & 0x0008_0000) != 0) {
            writeU16Le(&ino.raw_block, 0, ziguard.any(u16));
            writeU16Le(&ino.raw_block, 2, ziguard.anyRange(u16, 0, 2));
            writeU16Le(&ino.raw_block, 6, 0);
            writeU32Le(&ino.raw_block, 12, ziguard.any(u32));
            writeU16Le(&ino.raw_block, 16, ziguard.any(u16));
            writeU16Le(&ino.raw_block, 18, ziguard.any(u16));
            writeU32Le(&ino.raw_block, 20, ziguard.any(u32));
            if (ev.resolveBlock(ino, ziguard.any(u32)) != null) {
                extent_hit = true;
            }
        } else {
            writeU32Le(&ino.raw_block, 0, ziguard.any(u32));
            if (ev.resolveBlock(ino, ziguard.anyRange(u32, 0, 11)) != null) {
                direct_hit = true;
            }
        }
    }

    ziguard.cover(parsed_ok);
    ziguard.cover(!parsed_ok);
    ziguard.cover(extent_hit);
    ziguard.cover(direct_hit);
}

pub export fn proof_ext_inode_and_indirect_bounds() void {
    const VOL_LEN: usize = 3 * 1024 + 256;
    var vol: [VOL_LEN]u8 = @splat(0);
    const sb = storage.EXT4_SUPERBLOCK_OFFSET;
    writeU32Le(&vol, sb, 16);
    writeU32Le(&vol, sb + 24, 0);
    writeU32Le(&vol, sb + 40, 16);
    writeU16Le(&vol, storage.EXT4_MAGIC_OFFSET, storage.EXT4_SUPER_MAGIC);
    // Group 0 inode table block pointer: valid (block 3), zero, OOB, overflow.
    const itbl_pick = ziguard.anyRange(u8, 0, 3);
    const itbl_blk: u32 = switch (itbl_pick) {
        0 => 3,
        1 => 0,
        2 => 999,
        else => 0xffff_ffff,
    };
    writeU32Le(&vol, 2 * 1024 + 8, itbl_blk);
    // Populate inode #2 at block 3 + 128 bytes with symbolic dtime/links/size.
    const ino2_off: usize = 3 * 1024 + 128;
    writeU16Le(&vol, ino2_off, 0x81a4);
    writeU32Le(&vol, ino2_off + 4, ziguard.any(u32));
    writeU32Le(&vol, ino2_off + 20, ziguard.anyRange(u32, 0, 1));
    writeU16Le(&vol, ino2_off + 26, ziguard.anyRange(u16, 0, 2));

    const ev = ext.ExtVol.parse(&vol) orelse unreachable;
    const ino_pick = ziguard.anyRange(u8, 0, 3);
    const ino_num: u32 = switch (ino_pick) {
        0 => 0,
        1 => 2,
        2 => 17,
        else => 0xffff_ffff,
    };
    const got = ev.readInode(ino_num);

    if (got) |_| {
        ziguard.assert(
            ino_num >= 1 and ino_num <= ev.inodes_cnt,
            "INV-SHIM-006: readInode accepts only in-range non-zero inodes",
        );
    }

    // Also test single-indirect and out-of-range logical block resolution.
    var ind_ino: ext.ExtInode = .{
        .mode = 0x81a4,
        .size = 4096,
        .flags = 0,
        .raw_block = @splat(0),
    };
    const ind_blk: u32 = if (ziguard.any(bool)) 3 else 0xffff_ffff;
    writeU32Le(&ind_ino.raw_block, 48, ind_blk);
    const lblk: u32 = if (ziguard.any(bool)) 12 else 0xffff_ffff;
    _ = ev.resolveBlock(ind_ino, lblk);

    ziguard.cover(got != null);
    ziguard.cover(got == null and ino_num == 0);
    ziguard.cover(got == null and ino_num > ev.inodes_cnt);
}

pub export fn proof_chunk_assembler_bounds() void {
    var vol: [16]u8 = @splat(0);
    var scr: [16]u8 = @splat(0);
    const vlen = ziguard.anyRange(usize, 0, vol.len);
    const slen = ziguard.anyRange(usize, 0, scr.len);
    const use_scr = ziguard.any(bool);
    const total = ziguard.anyRange(usize, 1, 16);

    var a = fs.ChunkAssembler{
        .vol = vol[0..vlen],
        .scratch = if (use_scr) scr[0..slen] else null,
        .total_size = total,
    };

    const ok1 = a.push(ziguard.any(usize), ziguard.any(usize));
    if (ok1 and a.copied < total) {
        _ = a.push(ziguard.any(usize), ziguard.any(usize));
    }

    const fin = a.finish();
    if (fin) |out| {
        ziguard.assert(
            out.len == total and a.copied == total,
            "INV-SHIM-006: finished ChunkAssembler matches total_size exactly",
        );
    }

    ziguard.cover(fin != null and a.contig);
    ziguard.cover(fin != null and !a.contig);
    ziguard.cover(fin == null);
}
