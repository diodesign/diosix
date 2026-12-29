// Formal verification proofs for guest-shim kernel detection and ELF loading.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const shim = @import("shim").loader;

pub const panic = ziguard.panic;

fn fillSymbolicBytes(comptime N: usize, out: *[N]u8) void {
    comptime var off: usize = 0;
    inline while (off < N) {
        const chunk = @min(64, N - off);
        out[off .. off + chunk].* = ziguard.any([chunk]u8);
        off += chunk;
    }
}

fn readU32Le(buf: []const u8, off: usize) u32 {
    return @as(u32, buf[off]) |
        (@as(u32, buf[off + 1]) << 8) |
        (@as(u32, buf[off + 2]) << 16) |
        (@as(u32, buf[off + 3]) << 24);
}

fn readU64Le(buf: []const u8, off: usize) u64 {
    return @as(u64, readU32Le(buf, off)) |
        (@as(u64, readU32Le(buf, off + 4)) << 32);
}

fn writeU16Le(buf: []u8, off: usize, val: u16) void {
    buf[off] = @truncate(val);
    buf[off + 1] = @truncate(val >> 8);
}

fn writeU64Le(buf: []u8, off: usize, val: u64) void {
    inline for (0..8) |i| {
        buf[off + i] = @truncate(val >> @as(u6, @intCast(i * 8)));
    }
}

fn hasExecLoadElf64(elf: []const u8, ph_num: usize, entry: u64) bool {
    var i: usize = 0;
    while (i < ph_num) : (i += 1) {
        const off = shim.ELF64_EHDR_SIZE + i * shim.ELF64_PHDR_SIZE;
        if (readU32Le(elf, off) != shim.PT_LOAD) continue;
        const flags = readU32Le(elf, off + shim.ELF64_P_FLAGS_OFFSET);
        const vaddr = readU64Le(elf, off + shim.ELF64_P_VADDR_OFFSET);
        const memsz = readU64Le(elf, off + shim.ELF64_P_MEMSZ_OFFSET);
        if ((flags & shim.PF_X) != 0 and
            entry >= vaddr and entry < vaddr + memsz)
        {
            return true;
        }
    }
    return false;
}

pub export fn proof_detect_kernel_format_total() void {
    var buf: [128]u8 = undefined;
    fillSymbolicBytes(buf.len, &buf);
    const len = ziguard.anyRange(usize, 0, buf.len);
    const data = buf[0..len];

    const fmt = shim.detectKernelFormat(data);
    switch (fmt) {
        .elf64 => ziguard.assert(
            len >= shim.ELF64_EHDR_SIZE and
                data[shim.ELF_EI_CLASS] == shim.ELF_CLASS_64,
            "INV-SHIM-001: elf64 requires ELF64 header and class",
        ),
        .elf32 => ziguard.assert(
            len >= shim.ELF64_EHDR_SIZE and
                data[shim.ELF_EI_CLASS] == shim.ELF_CLASS_32,
            "INV-SHIM-001: elf32 requires header and class 32",
        ),
        .riscv_image => ziguard.assert(
            len >= shim.RISCV_IMAGE_HEADER_SIZE,
            "INV-SHIM-001: riscv_image requires 64-byte header",
        ),
        .pe32_plus_efi => ziguard.assert(
            len >= shim.DOS_HEADER_MIN_SIZE,
            "INV-SHIM-001: pe32_plus_efi requires DOS header",
        ),
        .unknown => {},
    }

    ziguard.cover(fmt == .elf64);
    ziguard.cover(fmt == .elf32);
    ziguard.cover(fmt == .riscv_image);
    ziguard.cover(fmt == .pe32_plus_efi);
    ziguard.cover(fmt == .unknown);
}

pub export fn proof_load_elf_header_validation() void {
    var hdr = ziguard.any([shim.ELF64_EHDR_SIZE]u8);
    const elf_len = ziguard.anyRange(usize, 0, hdr.len);
    const ph_num = ziguard.anyRange(u16, 0, 1);
    writeU16Le(&hdr, shim.ELF64_E_PHNUM_OFFSET, ph_num);
    writeU16Le(&hdr, shim.ELF32_E_PHNUM_OFFSET, ph_num);

    var dest: [0]u8 = .{};
    const res = shim.loadElfKernel(hdr[0..elf_len], &dest);
    var err_inv = false;
    var err_cls = false;
    var err_end = false;
    var err_oob = false;
    const loaded_ok = if (res) |_| true else |err| blk: {
        err_inv = err == error.InvalidElfHeader;
        err_cls = err == error.UnsupportedElfClass;
        err_end = err == error.UnsupportedElfEndian;
        err_oob = err == error.SegmentOutOfBounds;
        break :blk false;
    };
    ziguard.assert(
        !loaded_ok,
        "INV-SHIM-001: empty destination buffer never accepts an ELF load",
    );

    ziguard.cover(err_inv);
    ziguard.cover(err_cls);
    ziguard.cover(err_end);
    ziguard.cover(err_oob);
}

pub export fn proof_load_elf64_segments_bounds_and_wx() void {
    const ELF_TOTAL = shim.ELF64_EHDR_SIZE + 2 * shim.ELF64_PHDR_SIZE;
    var elf_buf: [ELF_TOTAL]u8 = @splat(0);
    elf_buf[0..4].* = shim.ELF_MAGIC.*;
    elf_buf[shim.ELF_EI_CLASS] = shim.ELF_CLASS_64;
    elf_buf[shim.ELF_EI_DATA] = shim.ELF_DATA_LSB;

    const entry = ziguard.any(u64);
    const ph_num = ziguard.anyRange(u16, 0, 2);
    writeU64Le(&elf_buf, shim.ELF64_E_ENTRY_OFFSET, entry);
    writeU64Le(&elf_buf, shim.ELF64_E_PHOFF_OFFSET, shim.ELF64_EHDR_SIZE);
    writeU16Le(&elf_buf, shim.ELF64_E_PHENTSIZE_OFFSET, shim.ELF64_PHDR_SIZE);
    writeU16Le(&elf_buf, shim.ELF64_E_PHNUM_OFFSET, ph_num);

    // Make both 56-byte program headers completely symbolic.
    const p0_off = shim.ELF64_EHDR_SIZE;
    const p1_off = p0_off + shim.ELF64_PHDR_SIZE;
    elf_buf[p0_off..p1_off].* = ziguard.any([shim.ELF64_PHDR_SIZE]u8);
    elf_buf[p1_off..ELF_TOTAL].* = ziguard.any([shim.ELF64_PHDR_SIZE]u8);

    var dest_buf: [16]u8 = undefined;
    const dest_len = ziguard.anyRange(usize, 0, dest_buf.len);
    const res = shim.loadElfKernel(&elf_buf, dest_buf[0..dest_len]);

    var ok = false;
    var err_non_exec = false;
    var err_dest_oob = false;
    var err_seg_oob = false;
    if (res) |loaded| {
        ok = true;
        ziguard.assert(
            loaded.format == .elf64,
            "INV-SHIM-001: ELF64 header loads as elf64",
        );
        ziguard.assert(
            loaded.entry_offset < loaded.loaded_end_offset,
            "INV-SHIM-001: entry_offset < loaded_end_offset",
        );
        ziguard.assert(
            loaded.loaded_end_offset <= dest_len,
            "INV-SHIM-001: loaded_end_offset <= dest_buf.len",
        );
        const entry_vaddr = loaded.preferred_base_gpa + loaded.entry_offset;
        ziguard.assert(
            entry_vaddr == entry,
            "INV-SHIM-001: entry offset matches preferred base and entry",
        );
        ziguard.assert(
            hasExecLoadElf64(&elf_buf, ph_num, entry_vaddr),
            "INV-SHIM-001: entry lies inside a PF_X PT_LOAD segment",
        );
    } else |err| {
        err_non_exec = err == error.NonExecutableEntry;
        err_dest_oob = err == error.DestinationOutOfBounds;
        err_seg_oob = err == error.SegmentOutOfBounds;
    }

    ziguard.cover(ok);
    ziguard.cover(err_non_exec);
    ziguard.cover(err_dest_oob);
    ziguard.cover(err_seg_oob);
}
