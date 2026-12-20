// Verified-Boot SHA-384 Flag Parsing & Guest-Shim Payload Digest Resolution.
//
// Computes or validates `/chosen/diosix,kernel-sha384` and
// `/chosen/diosix,initrd-sha384` digests for `guest-shim` boots (ISO9660 boot
// media, direct PE32+/ELF/Image/gzipped kernels, `--initrd`, and explicit
// `--kernel-sha384` / `--initrd-sha384` overrides) (DSX-035).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const catalog = @import("../../catalog.zig");
const common = @import("../../common.zig");
const fdt_guest = @import("../fdt_guest.zig");

pub const SHA384_DIGEST_LEN = fdt_guest.SHA384_DIGEST_LEN;

const ISO_SECTOR_SIZE: usize = 2048;
const ISO_PVD_SECTOR: usize = 16;
const ISO_MAX_VD_SCAN_SECTORS: usize = 16;
const ISO_STD_ID = "CD001";
const ISO_VD_TYPE_PRIMARY: u8 = 1;
const ISO_VD_TYPE_TERMINATOR: u8 = 255;
const ISO_ROOT_DIR_RECORD_OFFSET: usize = 156;
const ISO_DIR_RECORD_MIN_LEN: usize = 34;
const ISO_DIR_EXTENT_LBA_OFFSET: usize = 2;
const ISO_DIR_DATA_LEN_OFFSET: usize = 10;
const ISO_DIR_FLAGS_OFFSET: usize = 25;
const ISO_DIR_NAME_LEN_OFFSET: usize = 32;
const ISO_DIR_NAME_OFFSET: usize = 33;
const ISO_DIR_FLAG_DIRECTORY: u8 = 0x02;
const ISO_MAX_PATH_DEPTH: usize = 8;

const RISCV_IMAGE_HEADER_SIZE: usize = 64;
const RISCV_IMAGE_MAGIC_POS: usize = 48;
const RISCV_IMAGE_MAGIC2_POS: usize = 56;
const RISCV_IMAGE_MAGIC_LEGACY: u32 = std.mem.readInt(u32, "RSCV", .little);
const RISCV_IMAGE_MAGIC2: u32 = std.mem.readInt(u32, "RSC\x05", .little);
const MZ_SIGNATURE: u16 = 0x5a4d;
const DOS_HEADER_MIN_SIZE: usize = 64;
const PE_LFA_NEW_OFFSET: usize = 0x3c;
const PE_SIGNATURE: u32 = 0x0000_4550;
const COFF_HEADER_SIZE: usize = 20;
const PE32_PLUS_MAGIC: u16 = 0x020b;

// Mirrors `tools/guest-shim/src/loader.zig:ISO_BOOT_CANDIDATES` verbatim.
const ISO_BOOT_CANDIDATES = [_][]const u8{
    "kernel.elf",
    "vmlinux.elf",
    "Image",
    "boot/vmlinux.elf",
    "boot/vmlinuz",
    "boot/vmlinuz-lts",
    "boot/vmlinuz-virt",
    "boot/Image",
    "casper/vmlinuz",
    "live/vmlinuz",
    "install/vmlinuz",
    "boot/kernel/kernel",
    "boot/loader.efi",
    "efi/boot/bootriscv64.efi",
    "bootriscv64.efi",
    "loader.efi",
};

// Mirrors `tools/guest-shim/src/loader.zig:ISO_INITRD_CANDIDATES` verbatim.
const ISO_INITRD_CANDIDATES = [_][]const u8{
    "initrd.img",
    "initramfs.img",
    "initrd.gz",
    "initrd",
    "boot/initrd.img",
    "boot/initramfs.img",
    "boot/initrd.gz",
    "boot/initramfs-lts",
    "boot/initramfs-virt",
    "boot/initrd",
    "casper/initrd",
    "live/initrd.img",
    "install/initrd.gz",
};

pub const ShimVerifiedDigests = struct {
    kernel_sha384: ?[SHA384_DIGEST_LEN]u8 = null,
    initrd_sha384: ?[SHA384_DIGEST_LEN]u8 = null,
};

pub const VerifiedBootFlags = struct {
    kernel_sha384: ?[SHA384_DIGEST_LEN]u8 = null,
    initrd_sha384: ?[SHA384_DIGEST_LEN]u8 = null,
    filtered_args: std.ArrayList([*:0]const u8) = .empty,

    pub fn deinit(self: *VerifiedBootFlags, alloc: std.mem.Allocator) void {
        self.filtered_args.deinit(alloc);
    }
};

const VerifiedBootOption = enum {
    @"--kernel-sha384",
    @"--initrd-sha384",
};

fn hexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

/// Decodes a 96-character hexadecimal SHA-384 digest into 48 raw bytes.
pub fn decodeSha384Hex(hex: []const u8) ![SHA384_DIGEST_LEN]u8 {
    if (!catalog.isValidSha384Hex(hex)) return error.InvalidSha384Digest;
    var out: [SHA384_DIGEST_LEN]u8 = undefined;
    for (0..SHA384_DIGEST_LEN) |i| {
        const hi = hexNibble(hex[i * 2]) orelse
            return error.InvalidSha384Digest;
        const lo = hexNibble(hex[i * 2 + 1]) orelse
            return error.InvalidSha384Digest;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

/// Extracts `--kernel-sha384` and `--initrd-sha384` options from `dsx run`
/// arguments, returning decoded 48-byte digests and the remaining CLI args.
pub fn extractVerifiedBootFlags(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
) !VerifiedBootFlags {
    var out = VerifiedBootFlags{};
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.meta.stringToEnum(VerifiedBootOption, span)) |opt| {
            if (i + 1 >= args.len) return error.MissingFlagValue;
            i += 1;
            const dig = try decodeSha384Hex(std.mem.span(args[i]));
            switch (opt) {
                .@"--kernel-sha384" => out.kernel_sha384 = dig,
                .@"--initrd-sha384" => out.initrd_sha384 = dig,
            }
        } else {
            try out.filtered_args.append(allocator, args[i]);
        }
    }
    return out;
}

pub fn reportFlagError(err: anyerror) void {
    switch (err) {
        error.MissingFlagValue => common.printStr(
            "Error: '--kernel-sha384'/'--initrd-sha384' requires 96-hex.\n",
        ),
        error.InvalidSha384Digest => common.printStr(
            "Error: Invalid SHA-384 digest (expected 96 hex characters).\n",
        ),
        else => common.printStr("Error: Out of memory parsing boot flags.\n"),
    }
}

fn sha384Bytes(data: []const u8) [SHA384_DIGEST_LEN]u8 {
    var out: [SHA384_DIGEST_LEN]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(data, &out, .{});
    return out;
}

fn readU16Le(buf: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, buf[off..][0..2], .little);
}

fn readU32Le(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off..][0..4], .little);
}

fn isDirectShimPayload(data: []const u8) bool {
    if (data.len >= 2 and data[0] == 0x1f and data[1] == 0x8b) return true;
    if (data.len >= 52 and std.mem.eql(u8, data[0..4], "\x7fELF")) return true;
    if (data.len >= RISCV_IMAGE_HEADER_SIZE) {
        const m1 = readU32Le(data, RISCV_IMAGE_MAGIC_POS);
        const m2 = readU32Le(data, RISCV_IMAGE_MAGIC2_POS);
        if (m2 == RISCV_IMAGE_MAGIC2 or m1 == RISCV_IMAGE_MAGIC_LEGACY) {
            return true;
        }
    }
    if (data.len >= DOS_HEADER_MIN_SIZE and
        readU16Le(data, 0) == MZ_SIGNATURE)
    {
        const pe_off: usize = readU32Le(data, PE_LFA_NEW_OFFSET);
        const pe_end = std.math.add(
            usize,
            pe_off,
            4 + COFF_HEADER_SIZE + 2,
        ) catch return false;
        if (pe_end <= data.len and
            readU32Le(data, pe_off) == PE_SIGNATURE and
            readU16Le(data, pe_off + 4 + COFF_HEADER_SIZE) == PE32_PLUS_MAGIC)
        {
            return true;
        }
    }
    return false;
}

const IsoExtent = struct { lba: u32, len: u32 };

fn parseIso9660Root(iso: []const u8) ?IsoExtent {
    if (iso.len < (ISO_PVD_SECTOR + 1) * ISO_SECTOR_SIZE) return null;
    var sec: usize = ISO_PVD_SECTOR;
    while (sec < ISO_PVD_SECTOR + ISO_MAX_VD_SCAN_SECTORS) : (sec += 1) {
        const off = sec * ISO_SECTOR_SIZE;
        if (off + ISO_SECTOR_SIZE > iso.len) break;
        const vd = iso[off .. off + ISO_SECTOR_SIZE];
        if (!std.mem.eql(u8, vd[1..][0..ISO_STD_ID.len], ISO_STD_ID)) {
            if (sec == ISO_PVD_SECTOR) return null;
            break;
        }
        if (vd[0] == ISO_VD_TYPE_PRIMARY) {
            const rr =
                vd[ISO_ROOT_DIR_RECORD_OFFSET..][0..ISO_DIR_RECORD_MIN_LEN];
            const lba = readU32Le(rr, ISO_DIR_EXTENT_LBA_OFFSET);
            const len = readU32Le(rr, ISO_DIR_DATA_LEN_OFFSET);
            if (lba > 0 and len > 0) return .{ .lba = lba, .len = len };
            return null;
        }
        if (vd[0] == ISO_VD_TYPE_TERMINATOR) break;
    }
    return null;
}

fn matchIsoIdent(raw: []const u8, target: []const u8) bool {
    var clean_len = raw.len;
    if (std.mem.indexOfScalar(u8, raw, ';')) |semi| clean_len = semi;
    while (clean_len > 0 and raw[clean_len - 1] == '.') clean_len -= 1;
    const clean = raw[0..clean_len];
    if (clean.len != target.len) return false;
    for (clean, target) |a, b| {
        if (std.ascii.toLower(a) == std.ascii.toLower(b)) continue;
        if ((a == '-' or a == '_') and (b == '-' or b == '_')) continue;
        return false;
    }
    return true;
}

fn extractRockRidgeName(rec: []const u8, name_len: u8) ?[]const u8 {
    const pad: usize = if ((name_len & 1) == 0) 1 else 0;
    var pos: usize = ISO_DIR_NAME_OFFSET + @as(usize, name_len) + pad;
    while (pos + 4 <= rec.len) {
        const elen: usize = rec[pos + 2];
        if (elen < 4 or pos + elen > rec.len) break;
        if (rec[pos] == 'N' and rec[pos + 1] == 'M' and
            elen > 5 and rec[pos + 4] == 0)
        {
            return rec[pos + 5 .. pos + elen];
        }
        pos += elen;
    }
    return null;
}

fn findIsoEntryInDir(
    iso: []const u8,
    dir: IsoExtent,
    name: []const u8,
    want_dir: bool,
) ?IsoExtent {
    const start = std.math.mul(usize, dir.lba, ISO_SECTOR_SIZE) catch
        return null;
    const end = std.math.add(usize, start, dir.len) catch return null;
    if (end > iso.len) return null;
    var pos = start;
    while (pos < end) {
        const rlen = iso[pos];
        if (rlen == 0) {
            const next = ((pos / ISO_SECTOR_SIZE) + 1) * ISO_SECTOR_SIZE;
            if (next <= pos or next >= end) break;
            pos = next;
            continue;
        }
        if (rlen < ISO_DIR_RECORD_MIN_LEN or rlen > end - pos) break;
        const rec = iso[pos .. pos + rlen];
        const nlen = rec[ISO_DIR_NAME_LEN_OFFSET];
        if (ISO_DIR_NAME_OFFSET + @as(usize, nlen) <= rlen and nlen > 0) {
            const ident = rec[ISO_DIR_NAME_OFFSET..][0..nlen];
            if (!(nlen == 1 and (ident[0] == 0 or ident[0] == 1))) {
                const is_dir = (rec[ISO_DIR_FLAGS_OFFSET] &
                    ISO_DIR_FLAG_DIRECTORY) != 0;
                const rr_hit = if (extractRockRidgeName(rec, nlen)) |rr|
                    std.ascii.eqlIgnoreCase(rr, name)
                else
                    false;
                if (is_dir == want_dir and
                    (rr_hit or matchIsoIdent(ident, name)))
                {
                    return .{
                        .lba = readU32Le(rec, ISO_DIR_EXTENT_LBA_OFFSET),
                        .len = readU32Le(rec, ISO_DIR_DATA_LEN_OFFSET),
                    };
                }
            }
        }
        pos += rlen;
    }
    return null;
}

fn findIsoSlice(
    iso: []const u8,
    root: IsoExtent,
    path: []const u8,
) ?[]const u8 {
    var cur = root;
    var rem = std.mem.trimStart(u8, path, "/");
    if (rem.len == 0) return null;
    var depth: usize = 0;
    while (depth < ISO_MAX_PATH_DEPTH) : (depth += 1) {
        if (std.mem.indexOfScalar(u8, rem, '/')) |sl| {
            const comp = rem[0..sl];
            rem = std.mem.trimStart(u8, rem[sl + 1 ..], "/");
            if (comp.len == 0 or rem.len == 0) return null;
            cur = findIsoEntryInDir(iso, cur, comp, true) orelse return null;
        } else {
            const ext = findIsoEntryInDir(iso, cur, rem, false) orelse
                return null;
            const off = std.math.mul(usize, ext.lba, ISO_SECTOR_SIZE) catch
                return null;
            const end = std.math.add(usize, off, ext.len) catch return null;
            return if (end > off and end <= iso.len) iso[off..end] else null;
        }
    }
    return null;
}

/// Resolves `/chosen/diosix,kernel-sha384` and `diosix,initrd-sha384` digests
/// for `guest-shim` launches (honoring explicit CLI overrides first, then
/// auto-hashing ISO9660 boot/initrd extents, direct shim kernels, and initrd).
pub fn resolveShimVerifiedDigests(
    is_shim_boot: bool,
    shim_payload: []const u8,
    initrd_data: []const u8,
    explicit_kernel: ?[SHA384_DIGEST_LEN]u8,
    explicit_initrd: ?[SHA384_DIGEST_LEN]u8,
) ShimVerifiedDigests {
    var res: ShimVerifiedDigests = .{
        .kernel_sha384 = explicit_kernel,
        .initrd_sha384 = explicit_initrd,
    };
    if (!is_shim_boot) return res;

    if (shim_payload.len > 0 and
        (res.kernel_sha384 == null or res.initrd_sha384 == null))
    {
        if (parseIso9660Root(shim_payload)) |root| {
            if (res.kernel_sha384 == null) {
                for (ISO_BOOT_CANDIDATES) |cand| {
                    if (findIsoSlice(shim_payload, root, cand)) |img| {
                        res.kernel_sha384 = sha384Bytes(img);
                        break;
                    }
                }
            }
            if (res.initrd_sha384 == null) {
                for (ISO_INITRD_CANDIDATES) |cand| {
                    if (findIsoSlice(shim_payload, root, cand)) |ird| {
                        res.initrd_sha384 = sha384Bytes(ird);
                        break;
                    }
                }
            }
        } else if (res.kernel_sha384 == null and
            isDirectShimPayload(shim_payload))
        {
            res.kernel_sha384 = sha384Bytes(shim_payload);
        }
    }
    if (res.initrd_sha384 == null and initrd_data.len > 0) {
        res.initrd_sha384 = sha384Bytes(initrd_data);
    }
    return res;
}

fn writeIsoDirRec(
    buf: []u8,
    off: usize,
    lba: u32,
    len: u32,
    flags: u8,
    name: []const u8,
) usize {
    const pad: usize = if ((name.len & 1) == 0) 1 else 0;
    const rlen: usize = ISO_DIR_NAME_OFFSET + name.len + pad;
    buf[off] = @intCast(rlen);
    std.mem.writeInt(u32, buf[off + 2 ..][0..4], lba, .little);
    std.mem.writeInt(u32, buf[off + 10 ..][0..4], len, .little);
    buf[off + ISO_DIR_FLAGS_OFFSET] = flags;
    buf[off + ISO_DIR_NAME_LEN_OFFSET] = @intCast(name.len);
    @memcpy(buf[off + ISO_DIR_NAME_OFFSET ..][0..name.len], name);
    return off + rlen;
}

fn putBe32(buf: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, buf[off..][0..4], v, .big);
}

test "vm/run/verify: DSX-035 ISO9660/direct SHA-384, DTB wire & CLI flags" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    // 1. CLI flag extraction + hex validation.
    const k_img = "\x1f\x8bDIOSIX-TEST-GZIP-KERNEL";
    const i_img = "DIOSIX-TEST-INITRD-CPIO";
    var kh: [catalog.SHA384_HEX_LEN:0]u8 = undefined;
    var ih: [catalog.SHA384_HEX_LEN:0]u8 = undefined;
    _ = catalog.computeSha384Hex(k_img, kh[0..catalog.SHA384_HEX_LEN]);
    kh[catalog.SHA384_HEX_LEN] = 0;
    _ = catalog.computeSha384Hex(i_img, ih[0..catalog.SHA384_HEX_LEN]);
    ih[catalog.SHA384_HEX_LEN] = 0;

    const cli = [_][*:0]const u8{
        "guest-shim",      "--kernel-sha384", &kh,
        "--initrd-sha384", &ih,               "--ram",
        "256M",
    };
    var vf = try extractVerifiedBootFlags(alloc, &cli);
    defer vf.deinit(alloc);
    try t.expectEqual(@as(usize, 3), vf.filtered_args.items.len);
    try t.expectEqualSlices(u8, &sha384Bytes(k_img), &vf.kernel_sha384.?);
    try t.expectEqualSlices(u8, &sha384Bytes(i_img), &vf.initrd_sha384.?);
    try t.expectError(
        error.InvalidSha384Digest,
        extractVerifiedBootFlags(alloc, &.{ "--kernel-sha384", "not-hex" }),
    );
    try t.expectError(
        error.MissingFlagValue,
        extractVerifiedBootFlags(alloc, &.{"--kernel-sha384"}),
    );

    // 2. Direct shim payload + attached initrd auto-hashing.
    const direct = resolveShimVerifiedDigests(true, k_img, i_img, null, null);
    try t.expectEqualSlices(u8, &sha384Bytes(k_img), &direct.kernel_sha384.?);
    try t.expectEqualSlices(u8, &sha384Bytes(i_img), &direct.initrd_sha384.?);

    // 3. Synthetic ISO9660 with boot/vmlinuz-lts & boot/initramfs-lts.
    const iso = try alloc.alloc(u8, 22 * ISO_SECTOR_SIZE);
    defer alloc.free(iso);
    @memset(iso, 0);
    const pvd = iso[ISO_PVD_SECTOR * ISO_SECTOR_SIZE ..];
    pvd[0] = ISO_VD_TYPE_PRIMARY;
    @memcpy(pvd[1..6], ISO_STD_ID);
    const rr = pvd[ISO_ROOT_DIR_RECORD_OFFSET..];
    std.mem.writeInt(u32, rr[2..6], 18, .little);
    std.mem.writeInt(u32, rr[10..14], ISO_SECTOR_SIZE, .little);
    const r_off = 18 * ISO_SECTOR_SIZE;
    _ = writeIsoDirRec(iso, r_off, 19, ISO_SECTOR_SIZE, 0x02, "BOOT");
    const b_off = 19 * ISO_SECTOR_SIZE;
    const p1 = writeIsoDirRec(iso, b_off, 20, k_img.len, 0, "VMLINUZ_LTS;1");
    _ = writeIsoDirRec(iso, p1, 21, i_img.len, 0, "INITRAMFS_LTS;1");
    @memcpy(iso[20 * ISO_SECTOR_SIZE ..][0..k_img.len], k_img);
    @memcpy(iso[21 * ISO_SECTOR_SIZE ..][0..i_img.len], i_img);

    const iso_d = resolveShimVerifiedDigests(true, iso, &.{}, null, null);
    try t.expectEqualSlices(u8, &sha384Bytes(k_img), &iso_d.kernel_sha384.?);
    try t.expectEqualSlices(u8, &sha384Bytes(i_img), &iso_d.initrd_sha384.?);

    // 4. Cross-check DTB wire output matches guest-shim /chosen props.
    var dtb: [128]u8 = @splat(0);
    const beg: u32 = @backingInt(fdt_guest.FdtToken.begin_node);
    const end_n: u32 = @backingInt(fdt_guest.FdtToken.end_node);
    @memcpy(dtb[76..82], "chosen");
    const words = [_][2]u32{
        .{ 0, fdt_guest.FDT_MAGIC_BE },               .{ 4, 96 },
        .{ 8, 64 },                                   .{ 12, 96 },
        .{ 16, 48 },                                  .{ 20, 17 },
        .{ 24, 16 },                                  .{ 36, 32 },
        .{ 64, beg },                                 .{ 72, beg },
        .{ 84, end_n },                               .{ 88, end_n },
        .{ 92, @backingInt(fdt_guest.FdtToken.end) },
    };
    for (words) |w| putBe32(&dtb, w[0], w[1]);

    const out_dtb = fdt_guest.injectChosenProperties(alloc, &dtb, .{
        .is_shim_boot = true,
        .kernel_sha384 = iso_d.kernel_sha384,
        .initrd_sha384 = iso_d.initrd_sha384,
    }).?;
    defer alloc.free(out_dtb);
    const kp = fdt_guest.PROP_KERNEL_SHA384;
    const ip = fdt_guest.PROP_INITRD_SHA384;
    try t.expect(std.mem.indexOf(u8, out_dtb, kp) != null);
    try t.expect(std.mem.indexOf(u8, out_dtb, ip) != null);
    try t.expect(std.mem.indexOf(u8, out_dtb, &iso_d.kernel_sha384.?) != null);
    try t.expect(std.mem.indexOf(u8, out_dtb, &iso_d.initrd_sha384.?) != null);
}
