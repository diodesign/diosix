// Software MMU Load, Store, Fetch, and Atomic Memory Operations
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("interface").riscv;
const bus_mod = @import("../devices/bus.zig");
const vcpu_mod = @import("../vcpu.zig");
const softtlb_mod = @import("../softtlb.zig");
const SoftTlb = softtlb_mod.SoftTlb;
const AccessResult = softtlb_mod.AccessResult;

const PAGE_SIZE = softtlb_mod.PAGE_SIZE;
const PAGE_OFFSET_MASK = softtlb_mod.PAGE_OFFSET_MASK;

pub const ALIGN16_MASK: usize = @alignOf(u16) - 1;
pub const ALIGN32_MASK: usize = @alignOf(u32) - 1;
pub const BITS_PER_BYTE: u5 = 8;

const TRAP_INST_MISALIGNED: u32 =
    @backingInt(riscv.Cause.instruction_alignment);
const TRAP_INST_ACCESS_FAULT: u32 =
    @backingInt(riscv.Cause.instruction_access);
const TRAP_LOAD_MISALIGNED: u32 = @backingInt(riscv.Cause.load_alignment);
const TRAP_LOAD_ACCESS_FAULT: u32 = @backingInt(riscv.Cause.load_access);
const TRAP_STORE_MISALIGNED: u32 = @backingInt(riscv.Cause.store_alignment);
const TRAP_STORE_ACCESS_FAULT: u32 = @backingInt(riscv.Cause.store_access);
const TRAP_INST_PAGE_FAULT: u32 =
    @backingInt(riscv.Cause.instruction_page_fault);
const TRAP_LOAD_PAGE_FAULT: u32 = @backingInt(riscv.Cause.load_page_fault);
const TRAP_STORE_PAGE_FAULT: u32 = @backingInt(riscv.Cause.store_page_fault);

inline fn isBareMode(self: *const SoftTlb, is_exec: bool) bool {
    const satp_mode = (self.satp >> softtlb_mod.SV32_SATP_MODE_SHIFT) & 1;
    return satp_mode == 0 or
        self.effectivePrivilege(is_exec) == riscv.PRIV_MACHINE;
}

inline fn instFault(self: *const SoftTlb) u32 {
    return if (isBareMode(self, true))
        TRAP_INST_ACCESS_FAULT
    else
        TRAP_INST_PAGE_FAULT;
}

inline fn loadFault(self: *const SoftTlb) u32 {
    return if (isBareMode(self, false))
        TRAP_LOAD_ACCESS_FAULT
    else
        TRAP_LOAD_PAGE_FAULT;
}

inline fn storeFault(self: *const SoftTlb) u32 {
    return if (isBareMode(self, false))
        TRAP_STORE_ACCESS_FAULT
    else
        TRAP_STORE_PAGE_FAULT;
}

pub const AmoOp = enum {
    swap,
    add,
    xor,
    and_op,
    or_op,
    min,
    max,
    minu,
    maxu,
};

pub const LrResult = struct {
    trap: ?u32 = null,
    val: u32 = 0,
    paddr: usize = 0,
};

pub const ScResult = struct {
    trap: ?u32 = null,
    success: bool = false,
};

/// Return true if an access of `size` bytes at `vaddr` straddles a 4 KiB
/// virtual page boundary. When true, the access spans two virtual pages that
/// may map to non-contiguous physical frames or have different permissions,
/// so each page must be translated independently.
inline fn crossesPageBoundary(vaddr: u32, size: u32) bool {
    return (vaddr & PAGE_OFFSET_MASK) > (PAGE_SIZE - size);
}

inline fn readMmioIfPresent(addr: usize, size: u32, bus: *bus_mod.Bus) ?u32 {
    const p32 = std.math.cast(u32, addr) orelse return null;
    if (!bus.isMmio(p32)) return null;
    return bus.read(p32, size);
}

inline fn writeMmioIfPresent(
    addr: usize,
    val: u32,
    size: u32,
    bus: *bus_mod.Bus,
) bool {
    const p32 = std.math.cast(u32, addr) orelse return false;
    if (!bus.isMmio(p32)) return false;
    bus.write(p32, val, size);
    return true;
}

pub fn readU8(self: *SoftTlb, vaddr: u32, bus: *bus_mod.Bus) AccessResult {
    const paddr = self.translateFast(vaddr, false, false) orelse
        (self.translateFull(vaddr, false, false, bus) orelse {
            return .{ .trap = loadFault(self) };
        });
    if (readMmioIfPresent(paddr, 1, bus)) |v| {
        return .{ .val = @truncate(v) };
    }
    const ptr = @as(*align(1) const u8, @ptrFromInt(paddr));
    return .{ .val = @atomicLoad(u8, ptr, .acquire) };
}

pub fn readU16(self: *SoftTlb, vaddr: u32, bus: *bus_mod.Bus) AccessResult {
    if (crossesPageBoundary(vaddr, @sizeOf(u16))) {
        const b0 = readU8(self, vaddr, bus);
        if (b0.trap) |cause| return .{ .trap = cause };
        const b1 = readU8(self, vaddr +% 1, bus);
        if (b1.trap) |cause| return .{ .trap = cause };
        return .{
            .val = @as(u32, b0.val) | (@as(u32, b1.val) << BITS_PER_BYTE),
        };
    }
    const paddr = self.translateFast(vaddr, false, false) orelse
        (self.translateFull(vaddr, false, false, bus) orelse {
            return .{ .trap = loadFault(self) };
        });
    if (readMmioIfPresent(paddr, 2, bus)) |v| {
        return .{ .val = @truncate(v) };
    }
    if ((paddr & ALIGN16_MASK) == 0) {
        const ptr = @as(*align(2) const u16, @ptrFromInt(paddr));
        return .{ .val = @atomicLoad(u16, ptr, .acquire) };
    }
    const ptr_lo = @as(*align(1) const u8, @ptrFromInt(paddr));
    const ptr_hi = @as(*align(1) const u8, @ptrFromInt(paddr +% 1));
    const lo = @atomicLoad(u8, ptr_lo, .acquire);
    const hi = @atomicLoad(u8, ptr_hi, .acquire);
    return .{ .val = @as(u32, lo) | (@as(u32, hi) << BITS_PER_BYTE) };
}

pub fn fetchU32(self: *SoftTlb, vaddr: u32, bus: *bus_mod.Bus) AccessResult {
    // DSX-082: RV32C IALIGN=16 forbids odd instruction addresses and prevents
    // 1-byte out-of-bounds host RAM reads at the end of a page/RAM window.
    if ((vaddr & ALIGN16_MASK) != 0) {
        return .{ .trap = TRAP_INST_MISALIGNED };
    }
    if (crossesPageBoundary(vaddr, @sizeOf(u32))) {
        const paddr1 = self.translateFast(vaddr, false, true) orelse
            (self.translateFull(vaddr, false, true, bus) orelse {
                return .{ .trap = instFault(self) };
            });
        const p1_ptr: *align(2) const u16 = @ptrFromInt(paddr1);
        const lo: u32 = if (readMmioIfPresent(paddr1, 2, bus)) |v|
            @truncate(v)
        else
            @atomicLoad(u16, p1_ptr, .acquire);
        // 16-bit compressed instruction (bits [1:0] != 0b11): do not fetch
        // the next parcel across the page boundary (handles 0xffff_fffe).
        if ((lo & riscv.Instr.INSN_32BIT_MASK) != riscv.Instr.INSN_32BIT_MASK) {
            return .{ .val = lo };
        }
        const paddr2 = self.translateFast(vaddr +% 2, false, true) orelse
            (self.translateFull(vaddr +% 2, false, true, bus) orelse {
                return .{ .trap = instFault(self) };
            });
        const p2_ptr: *align(2) const u16 = @ptrFromInt(paddr2);
        const hi: u32 = if (readMmioIfPresent(paddr2, 2, bus)) |v|
            @truncate(v)
        else
            @atomicLoad(u16, p2_ptr, .acquire);
        return .{ .val = lo | (hi << 16) };
    }
    const paddr = self.translateFast(vaddr, false, true) orelse
        (self.translateFull(vaddr, false, true, bus) orelse {
            return .{ .trap = instFault(self) };
        });
    if (readMmioIfPresent(paddr, 4, bus)) |v| {
        return .{ .val = v };
    }
    if ((paddr & ALIGN32_MASK) == 0) {
        const ptr = @as(*align(4) const u32, @ptrFromInt(paddr));
        return .{ .val = @atomicLoad(u32, ptr, .acquire) };
    }
    const ptr = @as(*align(1) const volatile u32, @ptrFromInt(paddr));
    return .{ .val = ptr.* };
}

pub fn readU32(self: *SoftTlb, vaddr: u32, bus: *bus_mod.Bus) AccessResult {
    if (crossesPageBoundary(vaddr, @sizeOf(u32))) {
        var val: u32 = 0;
        var i: u32 = 0;
        while (i < 4) : (i += 1) {
            const res = readU8(self, vaddr +% i, bus);
            if (res.trap) |cause| return .{ .trap = cause };
            const shift: u5 = @truncate(i * BITS_PER_BYTE);
            val |= (@as(u32, res.val) << shift);
        }
        return .{ .val = val };
    }
    const paddr = self.translateFast(vaddr, false, false) orelse
        (self.translateFull(vaddr, false, false, bus) orelse {
            return .{ .trap = loadFault(self) };
        });
    if (readMmioIfPresent(paddr, 4, bus)) |v| {
        return .{ .val = v };
    }
    if ((paddr & ALIGN32_MASK) == 0) {
        const ptr = @as(*align(4) const u32, @ptrFromInt(paddr));
        return .{ .val = @atomicLoad(u32, ptr, .acquire) };
    }
    var val: u32 = 0;
    var i: usize = 0;
    while (i < 4) : (i += 1) {
        const byte_ptr = @as(*align(1) const u8, @ptrFromInt(paddr +% i));
        const b = @atomicLoad(u8, byte_ptr, .acquire);
        const shift: u5 = @truncate(i * BITS_PER_BYTE);
        val |= (@as(u32, b) << shift);
    }
    return .{ .val = val };
}

inline fn translateWriteAddr(
    self: *SoftTlb,
    vaddr: u32,
    bus: *bus_mod.Bus,
) ?usize {
    return self.translateFast(vaddr, true, false) orelse
        self.translateFull(vaddr, true, false, bus);
}

inline fn writeTranslatedByte(
    self: *SoftTlb,
    paddr: usize,
    val: u8,
    bus: *bus_mod.Bus,
) void {
    if (writeMmioIfPresent(paddr, val, 1, bus)) return;
    const ptr = @as(*align(1) u8, @ptrFromInt(paddr));
    @atomicStore(u8, ptr, val, .release);
    self.getReservationTable().invalidate(paddr);
}

pub fn writeU8(self: *SoftTlb, vaddr: u32, val: u8, bus: *bus_mod.Bus) ?u32 {
    const paddr = translateWriteAddr(self, vaddr, bus) orelse
        return storeFault(self);
    writeTranslatedByte(self, paddr, val, bus);
    return null;
}

pub fn writeU16(self: *SoftTlb, vaddr: u32, val: u16, bus: *bus_mod.Bus) ?u32 {
    if (crossesPageBoundary(vaddr, @sizeOf(u16))) {
        const paddr0 = translateWriteAddr(self, vaddr, bus) orelse
            return storeFault(self);
        const paddr1 = translateWriteAddr(self, vaddr +% 1, bus) orelse
            return storeFault(self);
        writeTranslatedByte(self, paddr0, @truncate(val), bus);
        writeTranslatedByte(self, paddr1, @truncate(val >> BITS_PER_BYTE), bus);
        return null;
    }
    const paddr = translateWriteAddr(self, vaddr, bus) orelse
        return storeFault(self);
    if (writeMmioIfPresent(paddr, val, 2, bus)) return null;
    if ((paddr & ALIGN16_MASK) == 0) {
        const ptr = @as(*align(2) u16, @ptrFromInt(paddr));
        @atomicStore(u16, ptr, val, .release);
        self.getReservationTable().invalidate(paddr);
        return null;
    }
    const ptr_lo = @as(*align(1) u8, @ptrFromInt(paddr));
    const ptr_hi = @as(*align(1) u8, @ptrFromInt(paddr +% 1));
    @atomicStore(u8, ptr_lo, @truncate(val), .release);
    @atomicStore(u8, ptr_hi, @truncate(val >> BITS_PER_BYTE), .release);
    self.getReservationTable().invalidate(paddr);
    return null;
}

pub fn writeU32(self: *SoftTlb, vaddr: u32, val: u32, bus: *bus_mod.Bus) ?u32 {
    if (crossesPageBoundary(vaddr, @sizeOf(u32))) {
        var paddrs: [4]usize = undefined;
        var i: u32 = 0;
        while (i < 4) : (i += 1) {
            paddrs[i] = translateWriteAddr(self, vaddr +% i, bus) orelse
                return storeFault(self);
        }
        i = 0;
        while (i < 4) : (i += 1) {
            const shift: u5 = @truncate(i * BITS_PER_BYTE);
            writeTranslatedByte(self, paddrs[i], @truncate(val >> shift), bus);
        }
        return null;
    }
    const paddr = translateWriteAddr(self, vaddr, bus) orelse
        return storeFault(self);
    if (writeMmioIfPresent(paddr, val, 4, bus)) return null;
    if ((paddr & ALIGN32_MASK) == 0) {
        const ptr = @as(*align(4) u32, @ptrFromInt(paddr));
        @atomicStore(u32, ptr, val, .release);
        self.getReservationTable().invalidate(paddr);
        return null;
    }
    var i: usize = 0;
    while (i < 4) : (i += 1) {
        const byte_ptr = @as(*align(1) u8, @ptrFromInt(paddr +% i));
        const shift: u5 = @truncate(i * BITS_PER_BYTE);
        @atomicStore(u8, byte_ptr, @truncate(val >> shift), .release);
    }
    self.getReservationTable().invalidate(paddr);
    return null;
}

pub fn amoU32(
    self: *SoftTlb,
    vaddr: u32,
    val: u32,
    op: AmoOp,
    bus: *bus_mod.Bus,
) AccessResult {
    if ((vaddr & ALIGN32_MASK) != 0) {
        return .{ .trap = TRAP_STORE_MISALIGNED };
    }
    const paddr = self.translateFast(vaddr, true, false) orelse
        (self.translateFull(vaddr, true, false, bus) orelse {
            return .{ .trap = storeFault(self) };
        });
    if (std.math.cast(u32, paddr)) |p32| {
        if (bus.isMmio(p32)) {
            const old = @as(u32, @truncate(bus.read(p32, 4)));
            const old_i32: i32 = @bitCast(old);
            const val_i32: i32 = @bitCast(val);
            const new_val: u32 = switch (op) {
                .swap => val,
                .add => old +% val,
                .xor => old ^ val,
                .and_op => old & val,
                .or_op => old | val,
                .min => @bitCast(@min(old_i32, val_i32)),
                .max => @bitCast(@max(old_i32, val_i32)),
                .minu => @min(old, val),
                .maxu => @max(old, val),
            };
            bus.write(p32, new_val, 4);
            return .{ .val = old };
        }
    }
    const ptr = @as(*align(4) u32, @ptrFromInt(paddr));
    const iptr = @as(*align(4) i32, @ptrCast(ptr));
    const val_i32: i32 = @bitCast(val);
    const old_val: u32 = switch (op) {
        .swap => @atomicRmw(u32, ptr, .Xchg, val, .seq_cst),
        .add => @atomicRmw(u32, ptr, .Add, val, .seq_cst),
        .xor => @atomicRmw(u32, ptr, .Xor, val, .seq_cst),
        .and_op => @atomicRmw(u32, ptr, .And, val, .seq_cst),
        .or_op => @atomicRmw(u32, ptr, .Or, val, .seq_cst),
        .min => @bitCast(@atomicRmw(i32, iptr, .Min, val_i32, .seq_cst)),
        .max => @bitCast(@atomicRmw(i32, iptr, .Max, val_i32, .seq_cst)),
        .minu => @atomicRmw(u32, ptr, .Min, val, .seq_cst),
        .maxu => @atomicRmw(u32, ptr, .Max, val, .seq_cst),
    };
    self.getReservationTable().invalidate(paddr);
    return .{ .val = old_val };
}

pub fn lrU32(
    self: *SoftTlb,
    vaddr: u32,
    hart_id: usize,
    bus: *bus_mod.Bus,
) LrResult {
    if ((vaddr & ALIGN32_MASK) != 0) {
        return .{ .trap = TRAP_LOAD_MISALIGNED };
    }
    const paddr = self.translateFast(vaddr, false, false) orelse
        (self.translateFull(vaddr, false, false, bus) orelse {
            return .{ .trap = loadFault(self) };
        });
    if (readMmioIfPresent(paddr, 4, bus)) |v| {
        return .{ .val = v, .paddr = paddr };
    }
    self.getReservationTable().setReservation(hart_id, paddr);
    const ptr = @as(*align(4) const u32, @ptrFromInt(paddr));
    const val = @atomicLoad(u32, ptr, .seq_cst);
    return .{ .val = val, .paddr = paddr };
}

pub fn scU32(
    self: *SoftTlb,
    vaddr: u32,
    val: u32,
    hart_id: usize,
    bus: *bus_mod.Bus,
) ScResult {
    if ((vaddr & ALIGN32_MASK) != 0) {
        return .{ .trap = TRAP_STORE_MISALIGNED };
    }
    const paddr = self.translateFast(vaddr, true, false) orelse
        (self.translateFull(vaddr, true, false, bus) orelse {
            return .{ .trap = storeFault(self) };
        });
    if (!self.getReservationTable().checkAndClearReservation(hart_id, paddr)) {
        return .{ .success = false };
    }
    if (writeMmioIfPresent(paddr, val, 4, bus)) {
        self.getReservationTable().invalidate(paddr);
        return .{ .success = true };
    }
    const ptr = @as(*align(4) u32, @ptrFromInt(paddr));
    @atomicStore(u32, ptr, val, .seq_cst);
    self.getReservationTable().invalidate(paddr);
    return .{ .success = true };
}

test "SoftTlb boundary access at 0xffffffff does not panic" {
    const testing = std.testing;
    testing.refAllDecls(@This());

    var uart = @import("../devices/vuart.zig").VirtualUart{};
    var timer = @import("../devices/vtimer.zig").VirtualTimer{};
    var pic = @import("../devices/vpic.zig").VirtualPlic{};
    var bus = bus_mod.Bus{
        .uart = &uart,
        .timer = &timer,
        .pic = &pic,
    };

    var tlb = SoftTlb.init(0x80000000, 0x80000000, 0x10000000);

    // 1. readU16 at 0xffffffff (unaligned across 32-bit boundary).
    const r16 = tlb.readU16(0xffffffff, &bus);
    try testing.expect(r16.trap != null);

    // 2. readU32 at 0xfffffffd (spans 0xfffffffd..0x00000000).
    const r32 = tlb.readU32(0xfffffffd, &bus);
    try testing.expect(r32.trap != null);

    // 3. writeU16 at 0xffffffff.
    const w16 = tlb.writeU16(0xffffffff, 0x1234, &bus);
    try testing.expect(w16 != null);

    // 4. writeU32 at 0xfffffffe.
    const w32 = tlb.writeU32(0xfffffffe, 0x12345678, &bus);
    try testing.expect(w32 != null);

    // 5. DSX-082: odd PC at end of RAM traps with instruction_alignment
    // without touching host memory past RAM end.
    var one_page: [4096]u8 align(4096) = @splat(0);
    var tlb_page = SoftTlb.init(0x8000_0000, @intFromPtr(&one_page), 4096);
    const odd_fetch = tlb_page.fetchU32(0x8000_0fff, &bus);
    try testing.expectEqual(@as(?u32, TRAP_INST_MISALIGNED), odd_fetch.trap);
    const odd_mid = tlb_page.fetchU32(0x8000_0ffd, &bus);
    try testing.expectEqual(@as(?u32, TRAP_INST_MISALIGNED), odd_mid.trap);

    // 6. DSX-033: 16-bit compressed instruction at 0x8000_0ffe succeeds
    // without faulting on unmapped next page 0x8000_1000.
    std.mem.writeInt(u16, one_page[0xffe..0x1000], 0x0001, .little); // c.nop.
    const rvc_end = tlb_page.fetchU32(0x8000_0ffe, &bus);
    try testing.expectEqual(@as(?u32, null), rvc_end.trap);
    try testing.expectEqual(@as(u32, 0x0001), rvc_end.val);

    // 7. MMIO sc.w without reservation fails without writing and clears any
    //    existing RAM reservation held by the hart.
    const lr_ram = tlb_page.lrU32(0x8000_0000, 0, &bus);
    try testing.expect(lr_ram.trap == null);
    const sc_mmio = tlb_page.scU32(bus_mod.MMIO_PLIC_BASE + 4, 7, 0, &bus);
    try testing.expect(sc_mmio.trap == null);
    try testing.expect(!sc_mmio.success);
    try testing.expectEqual(@as(u32, 0), pic.read(4));
    const sc_ram_after = tlb_page.scU32(0x8000_0000, 0xdead_beef, 0, &bus);
    try testing.expect(sc_ram_after.trap == null);
    try testing.expect(!sc_ram_after.success);
}
