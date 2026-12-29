// Formal verification proofs for hypervisor main-loop status telemetry
// (`mmode-main-loop`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const status = hv.status;
const riscv = hv.riscv;

pub const diosix_proof_harness = true;
pub const panic = ziguard.panic;

pub export fn proof_status_interval_deadline_and_mem() void {
    // 1. computeIntervalTicks totality, zero-disable, exact product, and
    // 64-bit overflow saturation over full u64 `freq_hz`.
    const iv_idx = ziguard.anyRange(u8, 0, 3);
    const big_iv: u64 = (std.math.maxInt(u64) / 2) + 1;
    const iv_sec: u64 = switch (iv_idx) {
        0 => 0,
        1 => 1,
        2 => 300,
        else => big_iv,
    };
    const freq_hz = ziguard.any(u64);
    const ticks = status.computeIntervalTicks(iv_sec, freq_hz);

    if (iv_sec == 0 or freq_hz == 0) {
        ziguard.assert(
            ticks == 0,
            "INV-STS-001: zero interval or frequency disables status timer",
        );
    } else if (iv_idx == 1) {
        ziguard.assert(
            ticks == freq_hz,
            "INV-STS-001: unit interval yields exact timer_freq_hz ticks",
        );
    } else if (iv_idx == 2) {
        const limit: u64 = std.math.maxInt(u64) / 300;
        if (freq_hz <= limit) {
            ziguard.assert(
                ticks == freq_hz * 300 and ticks >= freq_hz,
                "INV-STS-001: 300s interval yields exact product without wrap",
            );
        } else {
            ziguard.assert(
                ticks == std.math.maxInt(u64),
                "INV-STS-001: overflowing 300s product saturates at maxInt",
            );
        }
    } else {
        if (freq_hz == 1) {
            ziguard.assert(
                ticks == big_iv,
                "INV-STS-001: unit frequency preserves huge interval exactly",
            );
        } else {
            ziguard.assert(
                ticks == std.math.maxInt(u64),
                "INV-STS-001: computeIntervalTicks saturates at maxInt(u64)",
            );
        }
    }

    // 2. clampDeadline monotonicity, idempotence, and TIMER_INFINITY identity.
    const target = ziguard.any(u64);
    const deadline = ziguard.any(u64);
    const clamped = status.clampDeadline(target, deadline);
    ziguard.assert(
        clamped <= target and clamped <= deadline and
            (clamped == target or clamped == deadline),
        "INV-STS-002: clampDeadline returns exact min(target, deadline)",
    );
    ziguard.assert(
        status.clampDeadline(clamped, deadline) == clamped,
        "INV-STS-002: clampDeadline is idempotent",
    );
    ziguard.assert(
        status.clampDeadline(target, riscv.TIMER_INFINITY) == target,
        "INV-STS-002: TIMER_INFINITY deadline leaves target unchanged",
    );

    // 3. formatMem unit selection and monotonicity over full usize range.
    const mib: usize = 1024 * 1024;
    const b_a = ziguard.any(usize);
    const b_b = ziguard.any(usize);
    const fmt_a = status.formatMem(b_a);
    const fmt_b = status.formatMem(b_b);

    if (b_a >= mib) {
        ziguard.assert(
            fmt_a.val == b_a / mib and fmt_a.val >= 1 and
                fmt_a.unit.len == 2 and fmt_a.unit[0] == 'M' and
                fmt_a.unit[1] == 'B',
            "INV-STS-003: bytes >= 1 MiB formats in whole MB >= 1",
        );
    } else {
        ziguard.assert(
            fmt_a.val == b_a / 1024 and fmt_a.val < 1024 and
                fmt_a.unit.len == 2 and fmt_a.unit[0] == 'K' and
                fmt_a.unit[1] == 'B',
            "INV-STS-003: bytes < 1 MiB formats in whole KB < 1024",
        );
    }
    if ((b_a >= mib) == (b_b >= mib) and b_a <= b_b) {
        ziguard.assert(
            fmt_a.val <= fmt_b.val,
            "INV-STS-003: formatMem is monotonic within each unit band",
        );
    }

    // 4. totalVcpus saturating sum over full usize range.
    const snap = status.Snapshot{
        .vms_running = 0,
        .vcpus_running = ziguard.any(usize),
        .vcpus_waiting = ziguard.any(usize),
        .vcpus_sleeping = ziguard.any(usize),
        .vm_mem_used_bytes = 0,
        .vm_mem_avail_bytes = 0,
        .hv_mem_used_bytes = 0,
        .hv_mem_avail_bytes = 0,
    };
    const tot = status.totalVcpus(snap);
    ziguard.assert(
        tot >= snap.vcpus_running and tot >= snap.vcpus_waiting and
            tot >= snap.vcpus_sleeping,
        "INV-STS-004: saturating totalVcpus dominates each vCPU counter",
    );
    const s1 = std.math.add(
        usize,
        snap.vcpus_running,
        snap.vcpus_waiting,
    ) catch null;
    const s2 = if (s1) |v|
        std.math.add(usize, v, snap.vcpus_sleeping) catch null
    else
        null;
    if (s2) |exact| {
        ziguard.assert(
            tot == exact,
            "INV-STS-004: totalVcpus equals exact sum when no overflow occurs",
        );
    } else {
        ziguard.assert(
            tot == std.math.maxInt(usize),
            "INV-STS-004: totalVcpus saturates at maxInt(usize) on overflow",
        );
    }

    ziguard.cover(ticks == 0);
    ziguard.cover(iv_idx == 2 and ticks > 0 and ticks < std.math.maxInt(u64));
    ziguard.cover(ticks == std.math.maxInt(u64));
    ziguard.cover(clamped == deadline and deadline < target);
    ziguard.cover(b_a >= mib);
    ziguard.cover(b_a < mib);
    ziguard.cover(s2 == null);
    ziguard.cover(s2 != null and tot > 0);
}

pub export fn proof_status_format_line_bounds() void {
    const mib: usize = 1024 * 1024;
    const use_mb = ziguard.any(bool);
    const has_run = ziguard.any(bool);
    const has_sleep = ziguard.any(bool);
    const snap = status.Snapshot{
        .vms_running = 1,
        .vcpus_running = if (has_run) 1 else 0,
        .vcpus_waiting = 0,
        .vcpus_sleeping = if (has_sleep) 3 else 0,
        .vm_mem_used_bytes = if (use_mb) 2 * mib else 512 * 1024,
        .vm_mem_avail_bytes = if (use_mb) 4 * mib else 256 * 1024,
        .hv_mem_used_bytes = 64 * 1024,
        .hv_mem_avail_bytes = 32 * 1024,
    };

    const cap = ziguard.anyRange(usize, 0, 160);
    var buf: [160]u8 = @splat(0);
    var ok = false;
    var no_space = false;
    if (status.formatStatusLine(buf[0..cap], snap)) |line| {
        ok = true;
        ziguard.assert(
            line.len <= cap and line.len >= 90,
            "INV-STS-005: formatStatusLine output fits within caller buffer",
        );
        ziguard.assert(
            line[0] == 'S' and line[1] == 't' and
                line[line.len - 1] == '\n',
            "INV-STS-005: formatStatusLine starts with Status and ends in LF",
        );
    } else |err| {
        no_space = true;
        ziguard.assert(
            err == error.NoSpaceLeft and cap < 140,
            "INV-STS-005: undersized buffer fails closed with NoSpaceLeft",
        );
    }

    ziguard.cover(ok and use_mb);
    ziguard.cover(ok and !use_mb);
    ziguard.cover(no_space and cap == 0);
    ziguard.cover(no_space and cap > 0);
}
