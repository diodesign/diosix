// Safe host-to-guest and guest-to-host physical memory transfer routines.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../physmem.zig");
const window = @import("../physmem/window.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const vm = @import("../vm.zig");

pub const GpaSpan = struct {
    hpa: usize,
    max_chunk: usize,
};

/// Translates `gpa` while `self.lock` is held and returns its HPA alongside
/// the contiguous remaining bytes in that leaf or static aperture.
pub fn translateGpaSpanLocked(
    self: *const vm.GuestSpace,
    gpa: usize,
    require_write: bool,
) !GpaSpan {
    if (self.mode == .h_paging) {
        const pt = self.paging orelse return error.TranslationFailed;
        const leaf = pt.walkLeaf(gpa) catch return error.TranslationFailed;
        const pte = leaf.pte;
        const need_rw = sv39x4.PTEFlags.valid | sv39x4.PTEFlags.read;
        if ((pte & need_rw) != need_rw) return error.TranslationFailed;
        if (require_write) {
            if ((pte & sv39x4.PTEFlags.write) == 0 or
                (pte & sv39x4.PTEFlags.cow) != 0)
            {
                return error.AccessDenied;
            }
        }
        const hpa = sv39x4.pteToHpa(pte);
        if (hpa == 0) return error.TranslationFailed;
        const page_off = gpa & leaf.page_mask;
        const span_hpa = std.math.add(usize, hpa, page_off) catch
            return error.TranslationFailed;
        return .{
            .hpa = span_hpa,
            .max_chunk = (leaf.page_mask + 1) - page_off,
        };
    }
    if (self.base_hpa > 0 and
        self.range_size > 0 and
        gpa >= self.base_gpa and
        (gpa - self.base_gpa) < self.range_size)
    {
        const off = gpa - self.base_gpa;
        const hpa = std.math.add(usize, self.base_hpa, off) catch
            return error.TranslationFailed;
        return .{ .hpa = hpa, .max_chunk = self.range_size - off };
    }
    return error.TranslationFailed;
}

/// Acquires `self.lock` and translates `gpa` into a contiguous HPA span.
pub fn translateGpaSpan(
    self: *const vm.GuestSpace,
    gpa: usize,
    require_write: bool,
) !GpaSpan {
    const s = @constCast(self).lock.lock();
    defer @constCast(self).lock.unlock(s);
    return translateGpaSpanLocked(self, gpa, require_write);
}

fn nextSafeSpanLocked(
    self: *const vm.GuestSpace,
    gpa: usize,
    rem_len: usize,
    require_write: bool,
) !GpaSpan {
    const span = try translateGpaSpanLocked(self, gpa, require_write);
    const chunk: usize = @min(rem_len, span.max_chunk);
    if (physmem.isHypervisorMemory(span.hpa, chunk) or
        (physmem.phys_mem_state.region_count > 0 and
            !physmem.isRam(span.hpa, chunk)))
    {
        return error.AccessDenied;
    }
    return .{ .hpa = span.hpa, .max_chunk = chunk };
}

fn validateGuestSpanLocked(
    self: *const vm.GuestSpace,
    base_gpa: usize,
    total_len: usize,
    require_write: bool,
) !void {
    var off: usize = 0;
    while (off < total_len) {
        const span = try nextSafeSpanLocked(
            self,
            base_gpa + off,
            total_len - off,
            require_write,
        );
        off += span.max_chunk;
    }
}

/// Safely copies data from a host buffer to writable guest physical memory.
/// Pre-validates the entire GPA range under `self.lock` to avoid partial
/// writes or read-only Stage-2 aperture overwrites.
pub fn copyToGuest(
    self: *const vm.GuestSpace,
    dst_gpa: usize,
    src: []const u8,
) !void {
    if (src.len == 0) return;
    _ = std.math.add(usize, dst_gpa, src.len) catch
        return error.TranslationFailed;

    const s = @constCast(self).lock.lock();
    defer @constCast(self).lock.unlock(s);

    // Pass 1: Pre-validate all target pages/megapages as writable RAM.
    try validateGuestSpanLocked(self, dst_gpa, src.len, true);

    // Pass 2: Transfer data per contiguous span while holding `self.lock`.
    var transferred: usize = 0;
    while (transferred < src.len) {
        const span = try nextSafeSpanLocked(
            self,
            dst_gpa + transferred,
            src.len - transferred,
            true,
        );
        const dst_slice =
            window.PhysMem.default.byteSlice(span.hpa, span.max_chunk);
        const src_slice = src[transferred .. transferred + span.max_chunk];
        for (dst_slice, src_slice) |*d, b| d.* = b;
        transferred += span.max_chunk;
    }
}

/// Safely copies data from guest physical memory space into a host buffer.
/// Pre-validates the entire GPA range under `self.lock`.
pub fn copyFromGuest(
    self: *const vm.GuestSpace,
    dst: []u8,
    src_gpa: usize,
) !void {
    if (dst.len == 0) return;
    _ = std.math.add(usize, src_gpa, dst.len) catch
        return error.TranslationFailed;

    const s = @constCast(self).lock.lock();
    defer @constCast(self).lock.unlock(s);

    // Pass 1: Pre-validate all source pages/megapages.
    try validateGuestSpanLocked(self, src_gpa, dst.len, false);

    // Pass 2: Transfer data per contiguous span while holding `self.lock`.
    var transferred: usize = 0;
    while (transferred < dst.len) {
        const span = try nextSafeSpanLocked(
            self,
            src_gpa + transferred,
            dst.len - transferred,
            false,
        );
        const dst_slice = dst[transferred .. transferred + span.max_chunk];
        const src_slice =
            window.PhysMem.default.byteSliceConst(span.hpa, span.max_chunk);
        for (dst_slice, src_slice) |*d, b| d.* = b;
        transferred += span.max_chunk;
    }
}

/// Reads a typed struct from guest physical address space.
pub fn readGuestStruct(
    self: *const vm.GuestSpace,
    comptime T: type,
    gpa: usize,
) !T {
    var val: T = undefined;
    try copyFromGuest(self, std.mem.asBytes(&val), gpa);
    return val;
}

/// Writes a typed struct to guest physical address space.
pub fn writeGuestStruct(
    self: *const vm.GuestSpace,
    comptime T: type,
    gpa: usize,
    val: T,
) !void {
    try copyToGuest(self, gpa, std.mem.asBytes(&val));
}

test "GuestSpace safe copy and struct transfer across page boundaries" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;

    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();

    const base_gpa: usize = 0x80000000;
    const base_hpa = physmem.getRamBase() + 8 * physmem.PageSize;
    const size: usize = 2 * physmem.PageSize;

    var space = try vm.GuestSpace.init(
        testing.allocator,
        true,
        base_gpa,
        base_hpa,
        size,
    );
    defer space.deinit();
    try space.map(base_gpa, base_hpa, size, sv39x4.PTEFlags.leaf_rwx_user);

    const TestStruct = extern struct {
        a: u64,
        b: u64,
        c: u32,
    };

    const straddle_gpa = base_gpa + physmem.PageSize - 8;
    const original = TestStruct{
        .a = 0x1122334455667788,
        .b = 0x8877665544332211,
        .c = 0xdeadbeef,
    };

    try space.writeGuestStruct(TestStruct, straddle_gpa, original);
    const read_back = try space.readGuestStruct(TestStruct, straddle_gpa);
    try testing.expectEqual(original.a, read_back.a);
    try testing.expectEqual(original.b, read_back.b);
    try testing.expectEqual(original.c, read_back.c);

    const out_of_bounds_gpa = base_gpa + size - 4;
    try testing.expectError(
        error.TranslationFailed,
        space.writeGuestStruct(TestStruct, out_of_bounds_gpa, original),
    );
    try testing.expectError(
        error.TranslationFailed,
        space.writeGuestStruct(
            TestStruct,
            std.math.maxInt(usize) - 4,
            original,
        ),
    );

    const hv_hpa = physmem.getHvRegion().base;
    if (hv_hpa > 0) {
        var poisoned_space = try vm.GuestSpace.init(
            testing.allocator,
            false,
            0x1000,
            hv_hpa,
            physmem.PageSize,
        );
        defer poisoned_space.deinit();

        var dummy_buf: [16]u8 = @splat(0xaa);
        try testing.expectError(
            error.TranslationFailed,
            poisoned_space.copyToGuest(0x1000, &dummy_buf),
        );
        try testing.expectError(
            error.TranslationFailed,
            poisoned_space.copyFromGuest(&dummy_buf, 0x1000),
        );
    }

    // DSX-025: Guests with root_base_hpa > 0 must still walk Stage-2 PTEs so
    // read-only, CoW, and unmapped pages inside [root_base_gpa, +range_size)
    // cannot be bypassed by arithmetic short-circuiting.
    var static_space = try vm.GuestSpace.initPaging(
        testing.allocator,
        true,
        base_gpa,
        base_hpa,
        3 * physmem.PageSize,
    );
    defer static_space.deinit();
    try static_space.map(
        base_gpa,
        base_hpa,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_ro_user,
    );
    try static_space.map(
        base_gpa + physmem.PageSize,
        base_hpa + physmem.PageSize,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user | sv39x4.PTEFlags.cow,
    );
    var probe_buf: [8]u8 = @splat(0x33);
    try testing.expectError(
        error.AccessDenied,
        static_space.copyToGuest(base_gpa, &probe_buf),
    );
    try static_space.copyFromGuest(&probe_buf, base_gpa);
    try testing.expectError(
        error.AccessDenied,
        static_space.copyToGuest(base_gpa + physmem.PageSize, &probe_buf),
    );
    // Page 2 is unmapped inside [root_base_gpa, +range_size): must fault.
    try testing.expectError(
        error.TranslationFailed,
        static_space.copyToGuest(base_gpa + 2 * physmem.PageSize, &probe_buf),
    );
    try testing.expectError(
        error.TranslationFailed,
        static_space.copyFromGuest(&probe_buf, base_gpa + 2 * physmem.PageSize),
    );

    // Verify `copyToGuest` refuses read-only Stage-2 mappings while allowing
    // `copyFromGuest`.
    var ro_space = try vm.GuestSpace.initPaging(
        testing.allocator,
        false,
        base_gpa,
        0,
        0,
    );
    defer ro_space.deinit();
    const ro_hpa = try physmem.allocPage();
    defer physmem.decrementPageRef(ro_hpa);
    try ro_space.map(
        0x90000000,
        ro_hpa,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_ro_user,
    );
    var msg: [8]u8 = @splat(0x55);
    try testing.expectError(
        error.AccessDenied,
        ro_space.copyToGuest(0x90000000, &msg),
    );
    try ro_space.copyFromGuest(&msg, 0x90000000);
}

test "translateGpaSpan and copyToGuest across 2 MiB megapage" {
    const testing = std.testing;
    var phys_test = try physmem.initForTest(testing.allocator, 1088);
    defer phys_test.deinit();

    const aligned_hpa = try physmem.allocContiguousPages(
        sv39x4.MEGAPAGE_PAGES,
    );
    defer for (0..sv39x4.MEGAPAGE_PAGES) |idx| {
        physmem.decrementPageRef(aligned_hpa + (idx * physmem.PageSize));
    };

    var space = try vm.GuestSpace.initPaging(
        testing.allocator,
        false,
        0x8000_0000,
        0,
        0,
    );
    defer space.deinit();

    const slot_gpa: usize = 0xa000_0000;
    try space.map(
        slot_gpa,
        aligned_hpa,
        sv39x4.MEGAPAGE_SIZE,
        sv39x4.PTEFlags.leaf_rwx_user,
    );

    const probe_off: usize = 0x1234;
    const span = try space.translateGpaSpan(slot_gpa + probe_off, true);
    try testing.expectEqual(aligned_hpa + probe_off, span.hpa);
    try testing.expectEqual(
        sv39x4.MEGAPAGE_SIZE - probe_off,
        span.max_chunk,
    );

    var src: [8192]u8 = undefined;
    for (&src, 0..) |*byte, idx| byte.* = @truncate(idx ^ 0x5a);
    var dst: [8192]u8 = @splat(0);
    const xfer_gpa = slot_gpa + 0x000f_f000;
    try space.copyToGuest(xfer_gpa, &src);
    try space.copyFromGuest(&dst, xfer_gpa);
    try testing.expectEqualSlices(u8, &src, &dst);
}
