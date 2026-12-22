// IRQ-safe spinlock for Diosix emulation and virtual device models.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("interface").riscv;

const MSTATUS_MIE: usize = riscv.MSTATUS.MIE;

comptime {
    std.debug.assert(MSTATUS_MIE == 0x8);
}

inline fn disableInterrupts() usize {
    if (comptime builtin.is_test or
        !builtin.target.cpu.arch.isRISCV() or
        builtin.os.tag != .freestanding)
    {
        return 0;
    }
    return asm volatile ("csrrci %[ret], mstatus, 0x8"
        : [ret] "=r" (-> usize),
    );
}

inline fn restoreInterrupts(prev: usize) void {
    if (comptime builtin.is_test or
        !builtin.target.cpu.arch.isRISCV() or
        builtin.os.tag != .freestanding)
    {
        return;
    }
    if ((prev & MSTATUS_MIE) != 0) {
        asm volatile ("csrsi mstatus, 0x8");
    }
}

/// Mutual-exclusion spinlock that saves and disables M-mode interrupts while
/// held (no-op IRQ guard on host unit tests).
pub const SpinLock = struct {
    locked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    pub fn lock(self: *SpinLock) usize {
        const prev = disableInterrupts();
        while (self.locked.swap(true, .acquire)) {
            std.atomic.spinLoopHint();
        }
        return prev;
    }

    pub fn tryLock(self: *SpinLock) ?usize {
        const prev = disableInterrupts();
        if (!self.locked.swap(true, .acquire)) {
            return prev;
        }
        restoreInterrupts(prev);
        return null;
    }

    pub fn unlock(self: *SpinLock, prev: usize) void {
        self.locked.store(false, .release);
        restoreInterrupts(prev);
    }
};

test "SpinLock acquire, tryLock contention, and unlock" {
    const testing = std.testing;
    testing.refAllDecls(@This());

    var sl = SpinLock{};
    const prev = sl.lock();
    try testing.expect(sl.locked.load(.acquire));
    try testing.expectEqual(@as(?usize, null), sl.tryLock());
    sl.unlock(prev);
    try testing.expect(!sl.locked.load(.acquire));

    const try_prev = sl.tryLock();
    try testing.expect(try_prev != null);
    sl.unlock(try_prev.?);
    try testing.expect(!sl.locked.load(.acquire));
}
