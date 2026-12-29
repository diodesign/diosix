// Pure ELF program-header table, entry-point, and PT_LOAD bounds validators.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../physmem.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const elf_spec = @import("interface").elf;

pub const MAX_PHNUM: usize = 128;

pub const ValidationError = error{
    InvalidElfHeader,
    InvalidProgramHeader,
    SegmentOutOfBounds,
};

pub const ProgramHeader = struct {
    p_type: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
};

pub const ValidatedSegment = struct {
    gpa: usize,
    aligned_gpa: usize,
    aligned_sz: usize,
    aligned_end: usize,
    seg_end: usize,
};

/// Validates ELF program header table entry count, entry size, and byte bounds.
pub fn validatePhdrTable(
    ph_off: u64,
    ph_size: u16,
    ph_num: u16,
    min_phdr_sz: u16,
    src_len: usize,
) ValidationError!void {
    if (ph_num > MAX_PHNUM) return ValidationError.InvalidProgramHeader;
    if (ph_num > 0 and
        (ph_size < min_phdr_sz or ph_size > elf_spec.ELF64_EHDR_SIZE))
    {
        return ValidationError.InvalidProgramHeader;
    }
    const total_ph = std.math.mul(u64, ph_num, ph_size) catch
        return ValidationError.InvalidProgramHeader;
    const ph_end = std.math.add(u64, ph_off, total_ph) catch
        return ValidationError.InvalidProgramHeader;
    if (ph_end > src_len) return ValidationError.InvalidProgramHeader;
}

/// Resolves an ELF entry point into guest physical address space without
/// unsigned underflow or overflow.
pub fn resolveEntryPoint(
    base_gpa: usize,
    entry_point: u64,
    min_vaddr: u64,
    min_paddr: u64,
) ValidationError!usize {
    const entry_offset = if (entry_point < min_vaddr) blk: {
        if (entry_point < min_paddr) return ValidationError.InvalidElfHeader;
        break :blk entry_point - min_paddr;
    } else (entry_point - min_vaddr);
    const ep_u = std.math.cast(usize, entry_offset) orelse
        return ValidationError.InvalidElfHeader;
    return std.math.add(usize, base_gpa, ep_u) catch
        return ValidationError.InvalidElfHeader;
}

/// Validates a single PT_LOAD program header's file bounds, page alignment,
/// overflow safety, and guest physical address range containment.
pub fn validateLoadSegment(
    ph: ProgramHeader,
    min_vaddr: u64,
    src_len: usize,
    base_gpa: usize,
    range_sz: usize,
    max_gpa_bound: usize,
) ValidationError!ValidatedSegment {
    if (ph.p_filesz > 0 and (ph.p_offset > src_len or
        ph.p_filesz > src_len - ph.p_offset))
    {
        return ValidationError.SegmentOutOfBounds;
    }
    if (ph.p_memsz < ph.p_filesz or ph.p_vaddr < min_vaddr) {
        return ValidationError.InvalidProgramHeader;
    }
    const gpa_off = std.math.cast(usize, ph.p_vaddr - min_vaddr) orelse
        return ValidationError.SegmentOutOfBounds;
    const gpa = std.math.add(usize, base_gpa, gpa_off) catch
        return ValidationError.SegmentOutOfBounds;
    const mem_sz = std.math.cast(usize, ph.p_memsz) orelse
        return ValidationError.SegmentOutOfBounds;
    const page_off = gpa % physmem.PageSize;
    const aligned_gpa = gpa - page_off;
    const total_sz = std.math.add(usize, mem_sz, page_off) catch
        return ValidationError.SegmentOutOfBounds;
    if (total_sz > std.math.maxInt(usize) - physmem.PageSize) {
        return ValidationError.SegmentOutOfBounds;
    }
    const aligned_sz = std.mem.alignForward(usize, total_sz, physmem.PageSize);
    const aligned_end = std.math.add(usize, aligned_gpa, aligned_sz) catch
        return ValidationError.SegmentOutOfBounds;
    if (range_sz == 0 or aligned_gpa < base_gpa or
        aligned_end > max_gpa_bound or aligned_end > sv39x4.MAX_GPA)
    {
        return ValidationError.SegmentOutOfBounds;
    }
    const seg_end = std.math.add(usize, gpa, mem_sz) catch
        return ValidationError.SegmentOutOfBounds;
    return .{
        .gpa = gpa,
        .aligned_gpa = aligned_gpa,
        .aligned_sz = aligned_sz,
        .aligned_end = aligned_end,
        .seg_end = seg_end,
    };
}

test "ELF phdr table, entry point, and segment validators" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try validatePhdrTable(64, 56, 2, 56, 256);
    try t.expectError(
        ValidationError.InvalidProgramHeader,
        validatePhdrTable(64, 4, 1, 56, 256),
    );
    const ep = try resolveEntryPoint(0x8000_0000, 0x8000_1000, 0x8000_0000, 0);
    try t.expectEqual(@as(usize, 0x8000_1000), ep);
    const seg = try validateLoadSegment(
        .{
            .p_type = elf_spec.PT_LOAD,
            .p_offset = 64,
            .p_vaddr = 0x8000_0100,
            .p_paddr = 0x8000_0100,
            .p_filesz = 128,
            .p_memsz = 4096,
        },
        0x8000_0000,
        512,
        0x8000_0000,
        0x10_0000,
        0x8010_0000,
    );
    try t.expectEqual(@as(usize, 0x8000_0000), seg.aligned_gpa);
    try t.expectEqual(@as(usize, 0x2000), seg.aligned_sz);
}
