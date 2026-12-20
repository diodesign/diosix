// ELF class layout descriptors and binary reader helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const vm = @import("../vm.zig");
const physmem = @import("../physmem.zig");
const elf_spec = @import("interface").elf;

pub const ElfSource = union(enum) {
    slice: []const u8,
    guest_space: struct {
        space: *const vm.GuestSpace,
        base_gpa: usize,
        size: usize,
    },

    pub fn len(self: ElfSource) usize {
        return switch (self) {
            .slice => |s| s.len,
            .guest_space => |gs| gs.size,
        };
    }

    pub fn readBytes(self: ElfSource, dst: []u8, offset: usize) !void {
        const end = std.math.add(usize, offset, dst.len) catch
            return error.SegmentOutOfBounds;
        if (end > self.len()) return error.SegmentOutOfBounds;
        switch (self) {
            .slice => |s| @memcpy(dst, s[offset..end]),
            .guest_space => |gs| {
                const src_gpa = std.math.add(usize, gs.base_gpa, offset) catch
                    return error.SegmentOutOfBounds;
                gs.space.copyFromGuest(dst, src_gpa) catch
                    return error.TranslationFailed;
            },
        }
    }

    pub fn copyToGuest(
        self: ElfSource,
        dst_space: *vm.GuestSpace,
        dst_gpa: usize,
        src_offset: usize,
        count: usize,
    ) !void {
        if (count == 0) return;
        const src_end = std.math.add(usize, src_offset, count) catch
            return error.SegmentOutOfBounds;
        if (src_end > self.len()) return error.SegmentOutOfBounds;
        switch (self) {
            .slice => |s| dst_space.copyToGuest(
                dst_gpa,
                s[src_offset..src_end],
            ) catch return error.TranslationFailed,
            .guest_space => |gs| {
                var copied: usize = 0;
                while (copied < count) {
                    const cur_dst = std.math.add(usize, dst_gpa, copied) catch
                        return error.SegmentOutOfBounds;
                    const off = src_offset + copied;
                    const cur_src = std.math.add(usize, gs.base_gpa, off) catch
                        return error.SegmentOutOfBounds;
                    const src_span = gs.space.translateGpaSpan(
                        cur_src,
                        false,
                    ) catch return error.TranslationFailed;
                    const dst_span = dst_space.translateGpaSpan(
                        cur_dst,
                        true,
                    ) catch return error.TranslationFailed;
                    const rem: usize = @min(
                        src_span.max_chunk,
                        dst_span.max_chunk,
                    );
                    const chunk: usize = @min(count - copied, rem);
                    if (physmem.isHypervisorMemory(src_span.hpa, chunk) or
                        physmem.isHypervisorMemory(dst_span.hpa, chunk) or
                        (physmem.phys_mem_state.region_count > 0 and
                            (!physmem.isRam(src_span.hpa, chunk) or
                                !physmem.isRam(dst_span.hpa, chunk))))
                    {
                        return error.TranslationFailed;
                    }
                    const d_ptr: [*]u8 = @ptrFromInt(dst_span.hpa);
                    const s_ptr: [*]const u8 = @ptrFromInt(src_span.hpa);
                    @memcpy(d_ptr[0..chunk], s_ptr[0..chunk]);
                    copied += chunk;
                }
            },
        }
    }
};

pub const ElfLayout = struct {
    is_32: bool,
    ehdr_sz: usize,
    phdr_sz: u16,
    entry: usize,
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    ph_off: usize,
    ph_vaddr: usize,
    ph_paddr: usize,
    ph_filesz: usize,
    ph_memsz: usize,

    pub fn forClass(class: u8) ?ElfLayout {
        if (class != elf_spec.CLASS_32 and class != elf_spec.CLASS_64) {
            return null;
        }
        const c32 = class == elf_spec.CLASS_32;
        const E32 = elf_spec.EHDR32;
        const P32 = elf_spec.PHDR32;
        const E64 = elf_spec.EHDR;
        const P64 = elf_spec.PHDR;
        return .{
            .is_32 = c32,
            .ehdr_sz = if (c32)
                elf_spec.ELF32_EHDR_SIZE
            else
                elf_spec.ELF64_EHDR_SIZE,
            .phdr_sz = if (c32)
                @intCast(elf_spec.ELF32_PHDR_SIZE)
            else
                @intCast(elf_spec.ELF64_PHDR_SIZE),
            .entry = if (c32) E32.ENTRY else E64.ENTRY,
            .phoff = if (c32) E32.PHOFF else E64.PHOFF,
            .phentsize = if (c32) E32.PHENTSIZE else E64.PHENTSIZE,
            .phnum = if (c32) E32.PHNUM else E64.PHNUM,
            .ph_off = if (c32) P32.OFFSET else P64.OFFSET,
            .ph_vaddr = if (c32) P32.VADDR else P64.VADDR,
            .ph_paddr = if (c32) P32.PADDR else P64.PADDR,
            .ph_filesz = if (c32) P32.FILESZ else P64.FILESZ,
            .ph_memsz = if (c32) P32.MEMSZ else P64.MEMSZ,
        };
    }
};

pub fn readWord(buf: []const u8, off: usize, is_32: bool) u64 {
    return if (is_32) readInt(u32, buf, off) else readInt(u64, buf, off);
}

pub fn readInt(comptime T: type, buf: []const u8, off: usize) T {
    const end = std.math.add(usize, off, @sizeOf(T)) catch return 0;
    if (end > buf.len) return 0;
    return std.mem.readInt(T, buf[off..][0..@sizeOf(T)], .little);
}

pub fn readU16(buf: []const u8, off: usize) u16 {
    return readInt(u16, buf, off);
}

pub fn readU32(buf: []const u8, off: usize) u32 {
    return readInt(u32, buf, off);
}

test "ELF layout class resolution" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;

    try testing.expect(ElfLayout.forClass(0) == null);
    const l32 = ElfLayout.forClass(elf_spec.CLASS_32).?;
    try testing.expect(l32.is_32);
    try testing.expectEqual(elf_spec.ELF32_EHDR_SIZE, l32.ehdr_sz);

    const l64 = ElfLayout.forClass(elf_spec.CLASS_64).?;
    try testing.expect(!l64.is_32);
    try testing.expectEqual(elf_spec.ELF64_EHDR_SIZE, l64.ehdr_sz);
    try testing.expectEqual(@as(u16, 32), l32.phdr_sz);
    try testing.expectEqual(@as(u16, 56), l64.phdr_sz);
}

test "DSX-027: ELF loader rejects short e_phentsize, OOB gap, and bad entry" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const loader = @import("../loader.zig");
    const guest = @import("../guest.zig");
    const E = elf_spec.EHDR;
    const P = elf_spec.PHDR;

    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const g = try guest.createGuest(
        alloc,
        false,
        false,
        null,
        0xe000_0000,
        0,
        0x10_0000,
        .riscv64,
    );
    defer g.deinit();
    g.quotas.max_ram_pages = 64;

    var b: [256]u8 = @splat(0);
    @memcpy(b[0..4], elf_spec.MAGIC);
    b[elf_spec.EI_CLASS] = elf_spec.CLASS_64;
    b[elf_spec.EI_DATA] = elf_spec.DATA_LSB;
    std.mem.writeInt(
        u16,
        b[E.MACHINE..][0..2],
        elf_spec.MACHINE_RISCV,
        .little,
    );
    const ehdr_sz64: u64 = elf_spec.ELF64_EHDR_SIZE;
    std.mem.writeInt(u64, b[E.ENTRY..][0..8], 0xe000_0000, .little);
    std.mem.writeInt(u64, b[E.PHOFF..][0..8], ehdr_sz64, .little);
    std.mem.writeInt(u16, b[E.PHNUM..][0..2], 1, .little);

    // 1. Truncated e_phentsize = 4 must fail with InvalidProgramHeader.
    std.mem.writeInt(u16, b[E.PHENTSIZE..][0..2], 4, .little);
    try testing.expectError(
        loader.LoaderError.InvalidProgramHeader,
        loader.Loader.load(g, &b),
    );

    // 2. Wide p_vaddr gap escaping range_size / into DIOSIX_CHILD_MEM_BASE
    // must fail with SegmentOutOfBounds.
    std.mem.writeInt(
        u16,
        b[E.PHENTSIZE..][0..2],
        @intCast(elf_spec.ELF64_PHDR_SIZE),
        .little,
    );
    std.mem.writeInt(u16, b[E.PHNUM..][0..2], 2, .little);
    const ph0 = b[64..120];
    std.mem.writeInt(u32, ph0[P.TYPE..][0..4], elf_spec.PT_LOAD, .little);
    std.mem.writeInt(u64, ph0[P.VADDR..][0..8], 0x1000_0000, .little);
    std.mem.writeInt(u64, ph0[P.PADDR..][0..8], 0x1000_0000, .little);
    std.mem.writeInt(u64, ph0[P.FILESZ..][0..8], 64, .little);
    std.mem.writeInt(u64, ph0[P.MEMSZ..][0..8], 4096, .little);
    const ph1 = b[120..176];
    std.mem.writeInt(u32, ph1[P.TYPE..][0..4], elf_spec.PT_LOAD, .little);
    // Gap of 0x1_2000_0000 pushes segment straight into DIOSIX_CHILD_MEM_BASE!
    std.mem.writeInt(u64, ph1[P.VADDR..][0..8], 0x1_3000_0000, .little);
    std.mem.writeInt(u64, ph1[P.PADDR..][0..8], 0x1_3000_0000, .little);
    std.mem.writeInt(u64, ph1[P.FILESZ..][0..8], 0, .little);
    std.mem.writeInt(u64, ph1[P.MEMSZ..][0..8], 4096, .little);
    std.mem.writeInt(u64, b[E.ENTRY..][0..8], 0x1000_0000, .little);
    try testing.expectError(
        loader.LoaderError.SegmentOutOfBounds,
        loader.Loader.load(g, &b),
    );
    // Pre-validation must leave zero pages mapped on rejection.
    try testing.expectEqual(@as(usize, 0), g.quotas.used_ram_pages);

    // 3. Entry point outside any PT_LOAD segment must fail InvalidElfHeader.
    std.mem.writeInt(u16, b[E.PHNUM..][0..2], 1, .little);
    std.mem.writeInt(u64, b[E.ENTRY..][0..8], 0x1000_8000, .little);
    try testing.expectError(
        loader.LoaderError.InvalidElfHeader,
        loader.Loader.load(g, &b),
    );
}
