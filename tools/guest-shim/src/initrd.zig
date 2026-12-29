// Freestanding verified initrd staging for ISO9660 and disk-image boot paths.
// Enforces mandatory fail-closed `/chosen/diosix,initrd-sha384` verification
// before copying the initrd and patching `/chosen/linux,initrd-{start,end}`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const bl = @import("loader.zig");
const fdt = bl.fdt;

pub const PMD_ALIGN_MASK: usize = 0x001f_ffff;
pub const PMD_SIZE: usize = PMD_ALIGN_MASK + 1;

pub const InitrdStagePlan = struct {
    start_gpa: u64,
    end_gpa: u64,
    copy_off: ?usize,
};

/// Aligns initrd past the guest kernel's 2 MiB PMD hugepage reservation so
/// Linux `setup_bootmem` never treats the initrd start as overlapping `_end`.
/// Returns `null` if adding the 2 MiB + alignment padding overflows `usize`.
pub fn computeStageOffset(kernel_end_off: usize) ?usize {
    const pmd_pad: usize = PMD_SIZE + PMD_ALIGN_MASK;
    const sum = std.math.add(usize, kernel_end_off, pmd_pad) catch return null;
    return sum & ~PMD_ALIGN_MASK;
}

/// Pure, overflow-checked initrd staging placement and GPA span calculator.
/// Stages into `dest` at the PMD-aligned offset when it fits without overflow,
/// otherwise keeps the verified in-place `src_gpa` span. Returns `null` if
/// the resulting `[start_gpa, end_gpa)` range would overflow `u64`.
pub fn planInitrdStage(
    src_gpa: u64,
    dst_base_gpa: u64,
    kernel_end_off: usize,
    initrd_len: usize,
    dest_len: usize,
) ?InitrdStagePlan {
    var start_gpa = src_gpa;
    var copy_off: ?usize = null;
    if (computeStageOffset(kernel_end_off)) |aligned_off| {
        if (aligned_off <= dest_len and
            initrd_len <= dest_len - aligned_off)
        {
            if (std.math.add(u64, dst_base_gpa, aligned_off)) |staged_gpa| {
                start_gpa = staged_gpa;
                copy_off = aligned_off;
            } else |_| {}
        }
    }
    const end_gpa = std.math.add(u64, start_gpa, initrd_len) catch return null;
    return .{
        .start_gpa = start_gpa,
        .end_gpa = end_gpa,
        .copy_off = copy_off,
    };
}

pub fn boundedDtbSlice(dtb_addr: usize, mem_range: ?fdt.MemoryRange) ?[]u8 {
    const mem = mem_range orelse return null;
    const hdr: *const [fdt.FDT_HEADER_SIZE]u8 = @ptrFromInt(dtb_addr);
    const hdr_total = fdt.readValidTotalSize(hdr) orelse return null;
    const dtb_span = fdt.computeBoundedDtbSpan(
        dtb_addr,
        hdr_total,
        fdt.DTB_SLACK_BYTES,
        mem,
    ) orelse return null;
    const dtb_ptr: [*]u8 = @ptrFromInt(dtb_addr);
    return dtb_ptr[0..dtb_span];
}

/// Fail-closed SHA-384 initrd verification, PMD-aligned staging, and bounded
/// `/chosen` DTB patching shared by ISO9660 and disk-image boot paths.
pub fn stageVerifiedInitrd(
    initrd_bytes: []const u8,
    policy: fdt.BootIntegrityPolicy,
    dest_slice: []u8,
    kernel_end_off: usize,
    dtb_mem: ?[]u8,
    dtb_addr: usize,
) fdt.VerifyError!bool {
    try fdt.verifyInitrdIntegrity(initrd_bytes, policy);
    const plan = planInitrdStage(
        @intFromPtr(initrd_bytes.ptr),
        @intFromPtr(dest_slice.ptr),
        kernel_end_off,
        initrd_bytes.len,
        dest_slice.len,
    ) orelse return false;
    if (plan.copy_off) |aligned_off| {
        const dst = dest_slice[aligned_off..][0..initrd_bytes.len];
        if (@intFromPtr(dst.ptr) != @intFromPtr(initrd_bytes.ptr)) {
            @memcpy(dst, initrd_bytes);
        }
    }
    const dtb_buf = dtb_mem orelse return false;
    return fdt.patchChosenInitrdBounded(
        dtb_buf,
        dtb_addr,
        plan.start_gpa,
        plan.end_gpa,
    );
}

/// Locates and stages an initrd from an ISO9660 volume with mandatory
/// fail-closed `/chosen/diosix,initrd-sha384` verification.
pub fn stageIsoInitrd(
    ram_base: usize,
    relocate_fn: *const fn (usize, []const u8) []const u8,
    payload_slice: []const u8,
    vol: bl.IsoVolumeInfo,
    policy: fdt.BootIntegrityPolicy,
    dest_slice: []u8,
    kernel_end_off: usize,
    dtb_mem: ?[]u8,
    dtb_addr: usize,
) fdt.VerifyError!bool {
    inline for (bl.ISO_INITRD_CANDIDATES) |ipath_lit| {
        const ipath = relocate_fn(ram_base, ipath_lit);
        if (bl.findIso9660Path(payload_slice, vol, ipath)) |ext| {
            const f_off = std.math.mul(
                usize,
                ext.extent_lba,
                bl.ISO_SECTOR_SIZE,
            ) catch 0;
            const f_end = if (f_off > 0 or ext.extent_lba == 0)
                (std.math.add(usize, f_off, ext.data_length) catch 0)
            else
                0;
            if (f_end > f_off and f_end <= payload_slice.len) {
                return stageVerifiedInitrd(
                    payload_slice[f_off..f_end],
                    policy,
                    dest_slice,
                    kernel_end_off,
                    dtb_mem,
                    dtb_addr,
                );
            }
        } else |_| {}
    }
    return false;
}

/// Locates and stages an initrd from a FAT32/ext4 disk image with mandatory
/// fail-closed `/chosen/diosix,initrd-sha384` verification.
pub fn stageDiskInitrd(
    payload_slice: []const u8,
    policy: fdt.BootIntegrityPolicy,
    dest_slice: []u8,
    kernel_end_off: usize,
    dtb_mem: ?[]u8,
    dtb_addr: usize,
) fdt.VerifyError!bool {
    const scratch: ?[]u8 = if (computeStageOffset(kernel_end_off)) |off|
        if (off < dest_slice.len) dest_slice[off..] else null
    else
        null;
    const initrd_bytes = bl.fs.readBootInitrdFromDisk(
        payload_slice,
        scratch,
    ) orelse return false;
    return stageVerifiedInitrd(
        initrd_bytes,
        policy,
        dest_slice,
        kernel_end_off,
        dtb_mem,
        dtb_addr,
    );
}

fn testPut32Be(buf: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, buf[off..][0..4], v, .big);
}

fn testPut16Le(buf: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, buf[off..][0..2], v, .little);
}

fn testPut32Le(buf: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, buf[off..][0..4], v, .little);
}

fn buildTestDtb(
    buf: *[640]u8,
    initrd_sha384: ?[fdt.SHA384_DIGEST_LEN]u8,
) void {
    @memset(buf, 0);
    const strs = "reg\x00diosix,initrd-sha384\x00";
    testPut32Be(buf, 48, fdt.FDT_BEGIN_NODE);
    testPut32Be(buf, 56, fdt.FDT_BEGIN_NODE);
    @memcpy(buf[60..75], "memory@80000000");
    testPut32Be(buf, 76, fdt.FDT_PROP);
    testPut32Be(buf, 80, 16);
    testPut32Be(buf, 84, 0);
    std.mem.writeInt(u64, buf[88..96], 0x8000_0000, .big);
    std.mem.writeInt(u64, buf[96..104], 0x0400_0000, .big);
    testPut32Be(buf, 104, fdt.FDT_END_NODE);
    testPut32Be(buf, 108, fdt.FDT_BEGIN_NODE);
    @memcpy(buf[112..118], "chosen");
    var o: usize = 120;
    if (initrd_sha384) |dig| {
        testPut32Be(buf, o, fdt.FDT_PROP);
        testPut32Be(buf, o + 4, fdt.SHA384_DIGEST_LEN);
        testPut32Be(buf, o + 8, 4);
        @memcpy(buf[o + 12 ..][0..fdt.SHA384_DIGEST_LEN], &dig);
        o += 12 + fdt.SHA384_DIGEST_LEN;
    }
    testPut32Be(buf, o, fdt.FDT_END_NODE);
    testPut32Be(buf, o + 4, fdt.FDT_END_NODE);
    testPut32Be(buf, o + 8, fdt.FDT_END);
    const s_off: usize = o + 12;
    @memcpy(buf[s_off..][0..strs.len], strs);
    const tot: u32 = @intCast(s_off + strs.len);
    testPut32Be(buf, fdt.HDR_MAGIC, fdt.FDT_MAGIC);
    testPut32Be(buf, fdt.HDR_TOTALSIZE, tot);
    testPut32Be(buf, fdt.HDR_OFF_DT_STRUCT, 48);
    testPut32Be(buf, fdt.HDR_OFF_DT_STRINGS, @intCast(s_off));
    testPut32Be(buf, fdt.HDR_OFF_MEM_RSVMAP, 40);
    testPut32Be(buf, fdt.HDR_SIZE_DT_STRUCT, @intCast(s_off - 48));
    testPut32Be(buf, fdt.HDR_SIZE_DT_STRINGS, strs.len);
}

test "stageDiskInitrd enforces fail-closed SHA-384 and patches DTB" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    // Minimal FAT32 volume with `initrd.img`.
    var fat: [8 * 512]u8 = @splat(0);
    testPut16Le(&fat, 11, 512);
    fat[13] = 1;
    testPut16Le(&fat, 14, 1);
    fat[16] = 1;
    testPut32Le(&fat, 36, 1);
    testPut32Le(&fat, 44, 2);
    @memcpy(fat[82..90], "FAT32   ");
    testPut16Le(&fat, 510, 0xaa55);
    testPut32Le(&fat, 512 + 3 * 4, 0x0fff_ffff);
    const payload = "DISK_BOOT_INITRD_PAYLOAD_V1";
    const rdir: usize = 2 * 512;
    @memcpy(fat[rdir..][0..11], "INITRD  IMG");
    testPut16Le(&fat, rdir + 26, 3);
    testPut32Le(&fat, rdir + 28, payload.len);
    @memcpy(fat[3 * 512 ..][0..payload.len], payload);

    var rd_dig: [fdt.SHA384_DIGEST_LEN]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(payload, &rd_dig, .{});

    var dtb: [640]u8 = undefined;
    var dest: [64]u8 = @splat(0);
    const dtb_addr: usize = 0x83f0_0000;

    // 1. Missing `/chosen/diosix,initrd-sha384` must fail closed.
    buildTestDtb(&dtb, null);
    const no_pol = fdt.parseBootIntegrityPolicy(&dtb);
    try t.expectError(
        error.MissingInitrdDigest,
        stageDiskInitrd(&fat, no_pol, &dest, 0, &dtb, dtb_addr),
    );

    // 2. Mismatched SHA-384 must fail closed.
    var bad_dig = rd_dig;
    bad_dig[0] ^= 0xff;
    buildTestDtb(&dtb, bad_dig);
    const bad_pol = fdt.parseBootIntegrityPolicy(&dtb);
    try t.expectError(
        error.InitrdDigestMismatch,
        stageDiskInitrd(&fat, bad_pol, &dest, 0, &dtb, dtb_addr),
    );

    // 3. Matching SHA-384 patches `/chosen/linux,initrd-{start,end}`.
    buildTestDtb(&dtb, rd_dig);
    const ok_pol = fdt.parseBootIntegrityPolicy(&dtb);
    const sz_a = std.mem.readInt(u32, dtb[fdt.HDR_TOTALSIZE..][0..4], .big);
    try t.expect(try stageDiskInitrd(&fat, ok_pol, &dest, 0, &dtb, dtb_addr));
    const sz_b = std.mem.readInt(u32, dtb[fdt.HDR_TOTALSIZE..][0..4], .big);
    try t.expect(sz_b > sz_a);
    try t.expect(std.mem.indexOf(u8, &dtb, "linux,initrd-start") != null);
    try t.expect(std.mem.indexOf(u8, &dtb, "linux,initrd-end") != null);

    // 4. Disk without an initrd returns false without error.
    @memset(fat[rdir .. rdir + 32], 0);
    try t.expect(!try stageDiskInitrd(&fat, no_pol, &dest, 0, &dtb, dtb_addr));
}
