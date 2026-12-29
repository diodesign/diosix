// Debug output for the hypervisor.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const Writer = std.Io.Writer;
const atomic = @import("atomic.zig");
const hal = @import("hal.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const drivers = @import("drivers.zig");

// Fallback UART address for early Debug hypervisor serial output.
pub const DEFAULT_UART_BASE: usize = 0x10000000;

// Direct-streaming lock for Debug hypervisor serial output.
pub var console_lock = atomic.NamedSpinLock.init("Debug console");

// Reentrant lock tracking for active owner.
pub var console_lock_owner: usize = 0;
pub var console_lock_recursion: usize = 0;
var console_lock_saved_mstatus: usize = 0;

// Top-level crash bypass flag so panic messages print immediately.
pub var panic_mode: bool = false;

pub const UART = struct {
    // 16550 UART Register Offsets.
    pub const THR = 0; // Transmitter Holding Register (write).
    pub const LSR = 5; // Line Status Register.

    // LSR Bitmasks.
    pub const LSR_THRE = 0x20; // Transmitter Holding Register Empty.
};

const UART_MAX_TX_SPINS: usize = 100_000;
const SIFIVE_UART_TXDATA: usize = 0x00;
const SIFIVE_UART_FULL_MASK: u32 = 0x8000_0000;
pub const MAX_UART_REG_OFFSET: usize = UART.LSR;
pub const MAX_UART_REG_SHIFT: u3 = 4;
pub const UART_MMIO_PAGE_SIZE: usize = 0x1000;

/// Computes a checked, aligned byte offset for a 16550 UART register within a
/// single 4 KiB MMIO page, returning `null` on invalid index, shift, or width.
pub fn uartRegOffset(off: usize, shift: u3, width: u8) ?usize {
    if (off > MAX_UART_REG_OFFSET) return null;
    if (shift > MAX_UART_REG_SHIFT) return null;
    if (width != 1 and width != 4) return null;
    const byte_off = off << shift;
    if (width == 4 and (byte_off & 3) != 0) return null;
    if (byte_off + width > UART_MMIO_PAGE_SIZE) return null;
    return byte_off;
}

fn mmioReadU8Reg(base: usize, off: usize, shift: u3, width: u8) u8 {
    const byte_off = uartRegOffset(off, shift, width) orelse return 0;
    const addr = base + byte_off;
    if (width == 4) {
        return @truncate(@as(*const volatile u32, @ptrFromInt(addr)).*);
    }
    return @as(*const volatile u8, @ptrFromInt(addr)).*;
}

fn mmioWriteU8Reg(
    base: usize,
    off: usize,
    shift: u3,
    width: u8,
    val: u8,
) void {
    const byte_off = uartRegOffset(off, shift, width) orelse return;
    const addr = base + byte_off;
    if (width == 4) {
        @as(*volatile u32, @ptrFromInt(addr)).* = val;
    } else {
        @as(*volatile u8, @ptrFromInt(addr)).* = val;
    }
}

fn uartTxReady(base: usize, shift: u3, width: u8) bool {
    const lsr = mmioReadU8Reg(base, UART.LSR, shift, width);
    return (lsr & UART.LSR_THRE) != 0;
}

pub fn uartPutchar(base: usize, c: u8) void {
    if (riscv.uart_is_sifive) {
        const tx = @as(*volatile u32, @ptrFromInt(base + SIFIVE_UART_TXDATA));
        var spins: usize = 0;
        while ((tx.* & SIFIVE_UART_FULL_MASK) != 0 and
            spins < UART_MAX_TX_SPINS) : (spins += 1)
        {}
        tx.* = c;
        return;
    }
    const shift = riscv.uart_reg_shift;
    const width = riscv.uart_reg_io_width;
    var spins: usize = 0;
    while (spins < UART_MAX_TX_SPINS) : (spins += 1) {
        if (uartTxReady(base, shift, width)) break;
    }
    mmioWriteU8Reg(base, UART.THR, shift, width, c);
}

pub fn hw_putchar(c: u8) void {
    if (comptime builtin.mode != .debug or hal.backend != .native) return;
    if (drivers.console) |drv| {
        drv.putchar(c);
    } else {
        const uart = riscv.uart_base orelse DEFAULT_UART_BASE;
        uartPutchar(uart, c);
    }
}

pub fn acquireConsoleForHart(hart_id: usize) void {
    const self_id = hart_id +| 1; // 1-indexed so 0 represents unowned.

    if (@atomicLoad(usize, &console_lock_owner, .seq_cst) == self_id) {
        console_lock_recursion +|= 1;
    } else {
        const prev_ms = console_lock.lock();
        @atomicStore(usize, &console_lock_owner, self_id, .seq_cst);
        console_lock_saved_mstatus = prev_ms;
        console_lock_recursion = 1;
    }
}

pub fn releaseConsoleForHart(hart_id: usize) void {
    const self_id = hart_id +| 1;

    if (@atomicLoad(usize, &console_lock_owner, .seq_cst) == self_id) {
        if (console_lock_recursion > 0) {
            console_lock_recursion -= 1;
        }
        if (console_lock_recursion == 0) {
            const saved_ms = console_lock_saved_mstatus;
            @atomicStore(usize, &console_lock_owner, 0, .seq_cst);
            console_lock.unlock(saved_ms);
        }
    }
}

pub fn acquireConsole() void {
    acquireConsoleForHart(riscv.readMhartid());
}

pub fn releaseConsole() void {
    releaseConsoleForHart(riscv.readMhartid());
}

// Releases our spinlocks immediately when a crash is caught.
pub fn releaseLocksForCrash() void {
    @atomicStore(bool, &panic_mode, true, .release);
    console_lock_recursion = 0;
    @atomicStore(usize, &console_lock_owner, 0, .release);
    console_lock.spinlock.lock_value.store(0, .release);
}

const basic_writer_vtable = Writer.VTable{
    .drain = basicDrain,
    .flush = Writer.noopFlush,
};

var basic_writer = Writer{
    .vtable = &basic_writer_vtable,
    .buffer = &.{},
};

pub fn emitSlicesWith(
    data: []const []const u8,
    splat: usize,
    sink: *const fn (u8) void,
) usize {
    var total: usize = 0;
    for (data) |buf| {
        for (buf) |c| sink(c);
        total +|= buf.len;
    }
    if (data.len > 0 and splat > 0) {
        const last = data[data.len - 1];
        for (0..splat - 1) |_| {
            for (last) |c| sink(c);
            total +|= last.len;
        }
    }
    return total;
}

pub fn emitSlices(data: []const []const u8, splat: usize) usize {
    return emitSlicesWith(data, splat, hw_putchar);
}

fn basicDrain(
    _: *Writer,
    data: []const []const u8,
    splat: usize,
) Writer.Error!usize {
    if (@atomicLoad(bool, &panic_mode, .acquire)) {
        return emitSlices(data, splat);
    }

    acquireConsole();
    defer releaseConsole();
    return emitSlices(data, splat);
}

/// Streams a formatted string directly to the host UART in Debug builds.
pub fn printf(comptime format: []const u8, args: anytype) void {
    if (comptime builtin.mode != .debug or hal.backend != .native) return;
    if (@atomicLoad(bool, &panic_mode, .acquire)) {
        basic_writer.print(format, args) catch {};
        return;
    }
    acquireConsole();
    defer releaseConsole();
    basic_writer.print(format, args) catch {};
}

test "debug UART register TX and Debug-mode gating" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;

    const saved_sh = riscv.uart_reg_shift;
    const saved_w = riscv.uart_reg_io_width;
    const saved_sf = riscv.uart_is_sifive;
    defer {
        riscv.uart_reg_shift = saved_sh;
        riscv.uart_reg_io_width = saved_w;
        riscv.uart_is_sifive = saved_sf;
    }

    var dw_regs: [8]u32 align(64) = @splat(0);
    dw_regs[UART.LSR] = UART.LSR_THRE;
    riscv.uart_is_sifive = false;
    riscv.uart_reg_shift = 2;
    riscv.uart_reg_io_width = 4;
    uartPutchar(@intFromPtr(&dw_regs), 'Z');
    try testing.expectEqual(@as(u32, 'Z'), dw_regs[0]);

    var sf_regs: [4]u32 align(64) = @splat(0);
    riscv.uart_is_sifive = true;
    uartPutchar(@intFromPtr(&sf_regs), 'Q');
    try testing.expectEqual(@as(u32, 'Q'), sf_regs[0]);
}
