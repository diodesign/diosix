// Formal verification proofs for M-mode debug console locking, crash bypass,
// UART register offset bounds, and slice emission (`mmode-debug-console`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const debug = hv.debug;

pub const diosix_proof_harness = true;
pub const panic = ziguard.panic;

var sink_buf: [16]u8 = @splat(0);
var sink_count: usize = 0;

fn recordSinkByte(c: u8) void {
    if (sink_count < sink_buf.len) {
        sink_buf[sink_count] = c;
    }
    sink_count += 1;
}

fn resetConsoleState() void {
    debug.panic_mode = false;
    debug.console_lock_owner = 0;
    debug.console_lock_recursion = 0;
    debug.console_lock.spinlock.lock_value.store(0, .release);
}

pub export fn proof_debug_console_lock_and_crash_release() void {
    hal.proof.initHavoc();
    hal.proof.state.havoc_unwritten_csrs = false;
    resetConsoleState();

    // 1. Re-entrant acquireConsole / releaseConsole balances recursion and
    // acquires the underlying IRQ-safe spinlock exactly once.
    const depth = ziguard.anyRange(usize, 1, 4);
    for (0..depth) |step| {
        debug.acquireConsole();
        ziguard.assert(
            debug.console_lock_owner == 1 and
                debug.console_lock_recursion == step + 1 and
                debug.console_lock.spinlock.lock_value.load(.acquire) == 1 and
                hal.proof.state.irq_depth == 1,
            "INV-DBG-001: re-entrant acquireConsole tracks depth with 1 lock",
        );
    }
    for (0..depth) |step| {
        debug.releaseConsole();
        const rem = depth - 1 - step;
        if (rem > 0) {
            ziguard.assert(
                debug.console_lock_owner == 1 and
                    debug.console_lock_recursion == rem and
                    hal.proof.state.irq_depth == 1,
                "INV-DBG-001: nested releaseConsole holds lock until depth 0",
            );
        }
    }
    ziguard.assert(
        debug.console_lock_owner == 0 and debug.console_lock_recursion == 0 and
            debug.console_lock.spinlock.lock_value.load(.acquire) == 0,
        "INV-DBG-001: balanced releaseConsole clears owner and unlocks",
    );
    hal.proof.assertQuiescent();

    // 2. Arbitrary symbolic hart_id (including maxInt(usize)) never overflows
    // or collides with unowned sentinel 0; non-owner release is a no-op.
    const hart_a = ziguard.any(usize);
    const hart_b = ziguard.any(usize);
    debug.acquireConsoleForHart(hart_a);
    const owner_a = debug.console_lock_owner;
    ziguard.assert(
        owner_a >= 1 and owner_a == (hart_a +| 1) and
            debug.console_lock_recursion == 1,
        "INV-DBG-002: acquireConsoleForHart maps any hart_id to owner >= 1",
    );
    const distinct_owner = (hart_b +| 1) != owner_a;
    if (distinct_owner) {
        debug.releaseConsoleForHart(hart_b);
        ziguard.assert(
            debug.console_lock_owner == owner_a and
                debug.console_lock_recursion == 1 and
                debug.console_lock.spinlock.lock_value.load(.acquire) == 1,
            "INV-DBG-002: non-owner releaseConsoleForHart is a no-op",
        );
    }
    debug.releaseConsoleForHart(hart_a);
    ziguard.assert(
        debug.console_lock_owner == 0 and debug.console_lock_recursion == 0,
        "INV-DBG-002: owner releaseConsoleForHart releases console cleanly",
    );
    hal.proof.assertQuiescent();

    // 3. releaseLocksForCrash forcibly unlocks console and enters panic_mode.
    debug.acquireConsole();
    debug.releaseLocksForCrash();
    ziguard.assert(
        debug.panic_mode and debug.console_lock_owner == 0 and
            debug.console_lock_recursion == 0 and
            debug.console_lock.spinlock.lock_value.load(.acquire) == 0,
        "INV-DBG-003: releaseLocksForCrash clears lock state & sets panic_mode",
    );

    ziguard.cover(depth == 1);
    ziguard.cover(depth == 4);
    ziguard.cover(hart_a == std.math.maxInt(usize));
    ziguard.cover(distinct_owner);
    ziguard.cover(debug.panic_mode);
}

pub export fn proof_debug_uart_offset_and_emit_slices() void {
    // 1. uartRegOffset bounds, alignment, and 4 KiB page containment.
    const off = ziguard.any(usize);
    const shift = ziguard.any(u3);
    const width = ziguard.any(u8);
    const res = debug.uartRegOffset(off, shift, width);

    const basic_ok = off <= debug.MAX_UART_REG_OFFSET and
        shift <= debug.MAX_UART_REG_SHIFT and (width == 1 or width == 4);
    const aligned_ok = basic_ok and
        (width != 4 or ((off << shift) & 3) == 0);
    if (res) |byte_off| {
        ziguard.assert(
            aligned_ok and byte_off == (off << shift) and
                byte_off + width <= debug.UART_MMIO_PAGE_SIZE,
            "INV-DBG-004: uartRegOffset returns aligned in-page byte offset",
        );
    } else {
        ziguard.assert(
            !aligned_ok or ((off << shift) + width > debug.UART_MMIO_PAGE_SIZE),
            "INV-DBG-004: uartRegOffset rejects invalid index, shift, or width",
        );
    }

    // 2. emitSlicesWith / emitSlices exact byte conservation (mode-agnostic).
    sink_buf = @splat(0);
    sink_count = 0;

    var b0 = [2]u8{ ziguard.any(u8), ziguard.any(u8) };
    var b1 = [2]u8{ ziguard.any(u8), ziguard.any(u8) };
    const l0 = ziguard.anyRange(usize, 0, 2);
    const l1 = ziguard.anyRange(usize, 0, 2);
    const slice_cnt = ziguard.anyRange(usize, 0, 2);
    const splat = ziguard.anyRange(usize, 0, 3);

    const all_slices = [2][]const u8{ b0[0..l0], b1[0..l1] };
    const slices = all_slices[0..slice_cnt];

    const total_with = debug.emitSlicesWith(slices, splat, recordSinkByte);
    const total_direct = debug.emitSlices(slices, splat);

    var expected: usize = 0;
    for (slices) |s| expected += s.len;
    if (slice_cnt > 0 and splat > 0) {
        expected += (splat - 1) * slices[slice_cnt - 1].len;
    }

    ziguard.assert(
        total_with == expected and sink_count == expected and
            total_direct == expected,
        "INV-DBG-005: emitSlices conserves exact byte count across slices",
    );
    if (slice_cnt >= 1 and l0 >= 1) {
        ziguard.assert(
            sink_buf[0] == b0[0],
            "INV-DBG-005: emitSlices preserves leading byte ordering",
        );
    }
    if (slice_cnt == 2 and l1 >= 1 and splat >= 2) {
        ziguard.assert(
            sink_buf[l0 + l1] == b1[0],
            "INV-DBG-005: emitSlices repeats trailing slice on splat >= 2",
        );
    }

    ziguard.cover(res != null and width == 1);
    ziguard.cover(res != null and width == 4 and off == debug.UART.LSR);
    ziguard.cover(res == null and width == 4 and basic_ok);
    ziguard.cover(res == null and !basic_ok);
    ziguard.cover(slice_cnt == 0);
    ziguard.cover(slice_cnt == 2 and splat == 0);
    ziguard.cover(slice_cnt == 2 and l1 > 0 and splat >= 2);
}
