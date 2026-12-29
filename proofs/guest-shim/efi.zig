// Formal verification proofs for guest-shim PE32+ EFI stub loader.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const efi = @import("shim").efi;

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

pub export fn proof_pe_dos_header_bounds() void {
    // Fully symbolic 64-byte DOS header + arbitrary e_lfanew u32 offset.
    var buf = ziguard.any([efi.DOS_HEADER_MIN_SIZE]u8);
    const pe_len = ziguard.anyRange(usize, 0, buf.len);
    var dest: [0]u8 = .{};
    const res = efi.loadPe32PlusEfi(buf[0..pe_len], &dest);

    var err_inv = false;
    var err_mach = false;
    const loaded_ok = if (res) |_| true else |err| blk: {
        err_inv = err == error.InvalidPeHeader;
        err_mach = err == error.UnsupportedPeMachine;
        break :blk false;
    };
    ziguard.assert(
        !loaded_ok,
        "INV-SHIM-004: 64-byte DOS-only buffer never loads a PE32+ image",
    );

    ziguard.cover(err_inv);
    ziguard.cover(err_mach);
}

pub export fn proof_pe_sections_and_entry_bounds() void {
    const PE_OFF: usize = efi.DOS_HEADER_MIN_SIZE;
    const COFF_OFF: usize = PE_OFF + efi.PE_SIGNATURE_SIZE;
    const OPT_OFF: usize = COFF_OFF + efi.COFF_HEADER_SIZE;
    const SEC_OFF: usize = OPT_OFF + efi.PE32_PLUS_MIN_OPT_HDR_SIZE;
    const TOTAL: usize = SEC_OFF + 2 * efi.PE_SECTION_HEADER_SIZE;

    var buf: [TOTAL]u8 = @splat(0);
    writeU16Le(&buf, 0, efi.MZ_SIGNATURE);
    writeU32Le(&buf, efi.PE_LFA_NEW_OFFSET, PE_OFF);
    writeU32Le(&buf, PE_OFF, efi.PE_SIGNATURE);
    writeU16Le(&buf, COFF_OFF, ziguard.any(u16));

    const num_sections = ziguard.anyRange(u16, 0, 2);
    writeU16Le(&buf, COFF_OFF + efi.COFF_NUM_SECTIONS_OFFSET, num_sections);
    writeU16Le(
        &buf,
        COFF_OFF + efi.COFF_SIZE_OF_OPT_HDR_OFFSET,
        efi.PE32_PLUS_MIN_OPT_HDR_SIZE,
    );
    writeU16Le(&buf, OPT_OFF, ziguard.any(u16));

    const entry_rva = ziguard.any(u32);
    const image_base = ziguard.any(u64);
    const size_of_image = ziguard.any(u32);
    const size_of_headers = ziguard.any(u32);
    writeU32Le(&buf, OPT_OFF + efi.OPT_ENTRY_RVA_OFFSET, entry_rva);
    writeU64Le(&buf, OPT_OFF + efi.OPT_IMAGE_BASE_OFFSET, image_base);
    writeU32Le(&buf, OPT_OFF + efi.OPT_SIZE_OF_IMAGE_OFFSET, size_of_image);
    writeU32Le(&buf, OPT_OFF + efi.OPT_SIZE_OF_HEADERS_OFFSET, size_of_headers);

    // Symbolize every section field read for both section headers.
    inline for (0..2) |idx| {
        const sh = SEC_OFF + idx * efi.PE_SECTION_HEADER_SIZE;
        writeU32Le(&buf, sh + efi.SEC_VIRT_SIZE_OFFSET, ziguard.any(u32));
        writeU32Le(&buf, sh + efi.SEC_VIRT_ADDR_OFFSET, ziguard.any(u32));
        writeU32Le(&buf, sh + efi.SEC_RAW_SIZE_OFFSET, ziguard.any(u32));
        writeU32Le(&buf, sh + efi.SEC_RAW_PTR_OFFSET, ziguard.any(u32));
    }

    var dest_buf: [4]u8 = undefined;
    const dest_len = ziguard.anyRange(usize, 0, dest_buf.len);
    const res = efi.loadPe32PlusEfi(&buf, dest_buf[0..dest_len]);

    var ok = false;
    var err_inv = false;
    var err_mach = false;
    var err_seg = false;
    var err_dst = false;
    if (res) |loaded| {
        ok = true;
        ziguard.assert(
            loaded.format == .pe32_plus_efi,
            "INV-SHIM-004: loaded PE32+ image reports pe32_plus_efi format",
        );
        ziguard.assert(
            loaded.loaded_end_offset == size_of_image and
                loaded.loaded_end_offset > 0 and
                loaded.loaded_end_offset <= dest_len,
            "INV-SHIM-004: loaded image stays within destination buffer",
        );
        ziguard.assert(
            loaded.entry_offset == entry_rva and
                loaded.entry_offset < loaded.loaded_end_offset,
            "INV-SHIM-004: PE32+ entry_rva lies strictly inside loaded image",
        );
        ziguard.assert(
            loaded.preferred_base_gpa == image_base,
            "INV-SHIM-004: preferred_base_gpa matches PE optional header",
        );
    } else |err| {
        err_inv = err == error.InvalidPeHeader;
        err_mach = err == error.UnsupportedPeMachine;
        err_seg = err == error.SegmentOutOfBounds;
        err_dst = err == error.DestinationOutOfBounds;
    }

    ziguard.cover(ok);
    ziguard.cover(err_inv);
    ziguard.cover(err_mach);
    ziguard.cover(err_seg);
    ziguard.cover(err_dst);
}
