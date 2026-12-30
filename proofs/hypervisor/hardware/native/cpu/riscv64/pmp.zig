// Formal verification proofs for RISC-V PMP encoder, H-mode shield & HAL apply.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const pmp = hv.pmp;
const encode = hv.pmp_encode;
const shield = hv.pmp_shield;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PROOF_HV_SIZE: usize = 0x22_0000;
const PROOF_UART_SIZE: usize = 0x1000;
const PROOF_CLINT_SIZE: usize = 0x1_0000;

inline fn inRange(addr: usize, base: usize, size: usize) bool {
    return addr >= base and addr < (base + size);
}

fn anyAligned56() usize {
    return @as(usize, ziguard.any(u54)) << encode.PMP_ADDR_SHIFT;
}

fn anyNonZeroAligned56() usize {
    return (@as(usize, ziguard.any(u54)) + 1) << encode.PMP_ADDR_SHIFT;
}

pub export fn proof_pmp_validate_and_encode_bounds() void {
    // 1. validateRegion totality: alignment, overflow, and reserved W && !R.
    const v_base = ziguard.any(usize);
    const v_size = ziguard.any(usize);
    const v_flags = ziguard.any(u8);
    const v_res = encode.validateRegion(v_base, v_size, v_flags);

    const is_reserved_wr =
        (v_flags & encode.PMPAccess.write) != 0 and
        (v_flags & encode.PMPAccess.read) == 0;
    const is_full_space = (v_base == 0 and v_size == std.math.maxInt(usize));

    if (v_res) |_| {
        ziguard.assert(
            encode.isValidFlags(v_flags),
            "INV-PMP-001: validateRegion rejects reserved W && !R flags",
        );
        if (!is_full_space) {
            ziguard.assert(
                v_size > 0 and
                    (v_base & encode.PMP_ALIGN_MASK) == 0 and
                    (v_size & encode.PMP_ALIGN_MASK) == 0,
                "INV-PMP-001: validateRegion enforces 4-byte PMP alignment",
            );
            const sum = std.math.add(usize, v_base, v_size) catch null;
            ziguard.assert(
                sum != null and sum.? <= encode.MAX_PMP_TOR_TOP,
                "INV-PMP-001: validateRegion enforces 54-bit RV64 TOR top",
            );
        }
    } else |err| {
        if (is_reserved_wr) {
            ziguard.assert(
                err == encode.PMPError.InvalidFlags,
                "INV-PMP-001: reserved W && !R returns InvalidFlags",
            );
        }
    }

    // 2. Encoding up to MAX_REGIONS (7) fits in <= 16 entries with deny-all.
    const n = ziguard.anyRange(usize, 0, encode.MAX_REGIONS);
    const append_deny_all = ziguard.any(bool);
    var regs: [encode.MAX_REGIONS]encode.Region = undefined;
    inline for (0..encode.MAX_REGIONS) |i| {
        regs[i] = .{
            .base = ziguard.any(usize),
            .size = ziguard.any(usize),
            .flags = ziguard.any(u8),
        };
    }

    const enc = encode.encode(regs[0..n], append_deny_all);
    ziguard.assert(
        encode.satisfiesEncodedInvariant(&enc, append_deny_all),
        "INV-PMP-001: encoded PMP satisfies bounds, no-lock, and deny-all",
    );
    ziguard.assert(
        enc.count <= encode.NUM_PMP_ENTRIES,
        "INV-PMP-001: encoded PMP count never exceeds 16 hardware entries",
    );

    ziguard.cover(is_reserved_wr);
    ziguard.cover(is_full_space and !is_reserved_wr);
    ziguard.cover(n == encode.MAX_REGIONS and append_deny_all);
    ziguard.cover(n == 0 and append_deny_all);
}

pub export fn proof_pmp_hmode_shield_end_to_end() void {
    const hv_base = anyAligned56();
    const uart_base = anyAligned56();
    const clint_base = anyAligned56();
    const addr: usize = ziguard.any(u56);

    // ASSUME(precondition): RV64 56-bit physical HV span fits below TOR top.
    ziguard.assume(hv_base <= encode.MAX_PMP_TOR_TOP - PROOF_HV_SIZE);
    // ASSUME(precondition): RV64 56-bit physical UART span fits below TOR top.
    ziguard.assume(uart_base <= encode.MAX_PMP_TOR_TOP - PROOF_UART_SIZE);
    // ASSUME(precondition): RV64 56-bit physical CLINT span fits below TOR top.
    ziguard.assume(clint_base <= encode.MAX_PMP_TOR_TOP - PROOF_CLINT_SIZE);

    var s_regs: [encode.MAX_REGIONS]encode.Region = undefined;
    const priv = [_]shield.Span{.{ .base = hv_base, .size = PROOF_HV_SIZE }};
    const s_cnt = shield.buildHModeShield(
        &priv,
        .{ .base = uart_base, .size = PROOF_UART_SIZE },
        .{ .base = clint_base, .size = PROOF_CLINT_SIZE },
        &s_regs,
    );
    ziguard.assert(
        s_cnt == 4,
        "INV-PMP-001: H-mode shield emits HV, UART, CLINT, and RWX catch-all",
    );

    const s_enc = encode.encode(s_regs[0..s_cnt], false);
    ziguard.assert(
        encode.satisfiesEncodedInvariant(&s_enc, false),
        "INV-PMP-001: H-mode shield encoding satisfies PMP invariant",
    );

    const in_hv = inRange(addr, hv_base, PROOF_HV_SIZE);
    const in_uart = inRange(addr, uart_base, PROOF_UART_SIZE);
    const in_clint = inRange(addr, clint_base, PROOF_CLINT_SIZE);
    const s_perm = encode.evalAccess(&s_enc, addr);
    if (in_hv or in_uart or in_clint) {
        ziguard.assert(
            s_perm == encode.PMPAccess.none,
            "INV-PMP-001: H-mode shield denies HV, UART, and CLINT accesses",
        );
    } else {
        ziguard.assert(
            s_perm == encode.PMPAccess.rwx,
            "INV-PMP-001: H-mode shield allows non-denied physical addresses",
        );
    }

    ziguard.cover(in_hv);
    ziguard.cover(!in_hv and in_uart);
    ziguard.cover(!in_hv and !in_uart and in_clint);
    ziguard.cover(!in_hv and !in_uart and !in_clint);
}

pub export fn proof_pmp_hmode_shield_optional_spans() void {
    const hv_base = anyAligned56();
    const uart_base = anyAligned56();
    const clint_base = anyAligned56();
    const opt_uart = ziguard.any(bool);
    const opt_clint = ziguard.any(bool);

    // ASSUME(precondition): Valid RV64 HV span fits below 56-bit TOR top.
    ziguard.assume(hv_base <= encode.MAX_PMP_TOR_TOP - PROOF_HV_SIZE);
    // ASSUME(precondition): Valid RV64 UART span fits below 56-bit TOR top.
    ziguard.assume(uart_base <= encode.MAX_PMP_TOR_TOP - PROOF_UART_SIZE);
    // ASSUME(precondition): Valid RV64 CLINT span fits below 56-bit TOR top.
    ziguard.assume(clint_base <= encode.MAX_PMP_TOR_TOP - PROOF_CLINT_SIZE);

    var opt_regs: [encode.MAX_REGIONS]encode.Region = undefined;
    const priv = [_]shield.Span{.{ .base = hv_base, .size = PROOF_HV_SIZE }};
    const opt_cnt = shield.buildHModeShield(
        &priv,
        if (opt_uart) .{ .base = uart_base, .size = PROOF_UART_SIZE } else null,
        if (opt_clint) .{
            .base = clint_base,
            .size = PROOF_CLINT_SIZE,
        } else null,
        &opt_regs,
    );
    const expected_cnt: usize = @as(usize, 2) +
        @as(usize, @intFromBool(opt_uart)) +
        @as(usize, @intFromBool(opt_clint));
    ziguard.assert(
        opt_cnt == expected_cnt and opt_cnt <= encode.MAX_REGIONS,
        "INV-PMP-001: optional H-mode shield count matches active deny spans",
    );
    ziguard.assert(
        opt_regs[opt_cnt - 1].base == 0 and
            opt_regs[opt_cnt - 1].size == std.math.maxInt(usize) and
            opt_regs[opt_cnt - 1].flags == encode.PMPAccess.rwx,
        "INV-PMP-001: optional H-mode shield always ends with RWX catch-all",
    );

    // Unencodable deny span (unaligned, overflowing, or > 54-bit TOR top)
    // must fail closed: omit RWX catch-all and deny every 56-bit address.
    const bad_base = ziguard.any(usize);
    const bad_size = ziguard.any(usize);
    const probe_addr: usize = ziguard.any(u56);
    const bad_span_invalid = bad_size > 0 and
        !encode.isEncodableTorSpan(bad_base, bad_size);
    if (bad_span_invalid) {
        var fc_regs: [encode.MAX_REGIONS]encode.Region = undefined;
        const fc_cnt = shield.buildHModeShield(
            &priv,
            null,
            .{ .base = bad_base, .size = bad_size },
            &fc_regs,
        );
        const fc_enc = encode.encode(fc_regs[0..fc_cnt], false);
        ziguard.assert(
            encode.satisfiesEncodedInvariant(&fc_enc, false) and
                encode.evalAccess(&fc_enc, probe_addr) == encode.PMPAccess.none,
            "INV-PMP-001: unencodable deny span fails closed for all addrs",
        );
    }

    // Exceeding MAX_REGIONS - 1 deny spans must also fail closed everywhere.
    var many_priv: [encode.MAX_REGIONS]shield.Span = undefined;
    inline for (0..encode.MAX_REGIONS) |i| {
        many_priv[i] = .{
            .base = 0x1000_0000 + i * 0x1000,
            .size = 0x1000,
        };
    }
    var ov_regs: [encode.MAX_REGIONS]encode.Region = undefined;
    const ov_cnt = shield.buildHModeShield(&many_priv, null, null, &ov_regs);
    const ov_enc = encode.encode(ov_regs[0..ov_cnt], false);
    ziguard.assert(
        ov_cnt == encode.MAX_REGIONS - 1 and
            encode.satisfiesEncodedInvariant(&ov_enc, false) and
            encode.evalAccess(&ov_enc, probe_addr) == encode.PMPAccess.none,
        "INV-PMP-001: capacity overflow in shield fails closed for all addrs",
    );

    ziguard.cover(!opt_uart and !opt_clint);
    ziguard.cover(opt_uart and opt_clint);
    ziguard.cover(bad_span_invalid and (bad_base & encode.PMP_ALIGN_MASK) != 0);
    ziguard.cover(bad_span_invalid and
        (bad_base & encode.PMP_ALIGN_MASK) == 0 and
        (bad_size & encode.PMP_ALIGN_MASK) == 0);
}

pub export fn proof_pmp_deny_before_allow_symbolic_sizes() void {
    const b0 = anyAligned56();
    const s0 = anyNonZeroAligned56();
    const b1 = anyAligned56();
    const s1 = anyNonZeroAligned56();
    const addr: usize = ziguard.any(u56);

    // ASSUME(precondition): First deny span fits within 56-bit RV64 TOR space.
    ziguard.assume(s0 <= encode.MAX_PMP_TOR_TOP - b0);
    // ASSUME(precondition): Second deny span fits within 56-bit RV64 TOR space.
    ziguard.assume(s1 <= encode.MAX_PMP_TOR_TOP - b1);

    const regs = [_]encode.Region{
        .{ .base = b0, .size = s0, .flags = encode.PMPAccess.none },
        .{ .base = b1, .size = s1, .flags = encode.PMPAccess.none },
        .{
            .base = 0,
            .size = std.math.maxInt(usize),
            .flags = encode.PMPAccess.rwx,
        },
    };
    const enc = encode.encode(&regs, false);
    ziguard.assert(
        encode.satisfiesEncodedInvariant(&enc, false),
        "INV-PMP-001: arbitrary-size deny-before-RWX encoding is valid",
    );
    const in0 = inRange(addr, b0, s0);
    const in1 = inRange(addr, b1, s1);
    const perm = encode.evalAccess(&enc, addr);
    if (in0 or in1) {
        ziguard.assert(
            perm == encode.PMPAccess.none,
            "INV-PMP-001: arbitrary-size deny entries override trailing RWX",
        );
    } else {
        ziguard.assert(
            perm == encode.PMPAccess.rwx,
            "INV-PMP-001: addresses outside deny spans match trailing RWX",
        );
    }

    ziguard.cover(in0);
    ziguard.cover(!in0 and in1);
    ziguard.cover(!in0 and !in1);
}

pub export fn proof_pmp_fallback_deny_all() void {
    const hv_base = anyAligned56();
    const hv_size = anyNonZeroAligned56();
    const guest_base = anyAligned56();
    const guest_size = anyNonZeroAligned56();
    const addr: usize = ziguard.any(u56);

    // ASSUME(precondition): Hypervisor span fits within 56-bit RV64 TOR space.
    ziguard.assume(hv_size <= encode.MAX_PMP_TOR_TOP - hv_base);
    // ASSUME(precondition): Guest RAM span fits within 56-bit RV64 TOR space.
    ziguard.assume(guest_size <= encode.MAX_PMP_TOR_TOP - guest_base);

    const fb_regs = [_]encode.Region{
        .{ .base = hv_base, .size = hv_size, .flags = encode.PMPAccess.none },
        .{
            .base = guest_base,
            .size = guest_size,
            .flags = encode.PMPAccess.rwx,
        },
    };
    const fb_enc = encode.encode(&fb_regs, true);
    ziguard.assert(
        encode.satisfiesEncodedInvariant(&fb_enc, true),
        "INV-PMP-001: fallback PMP encoding satisfies invariant with deny-all",
    );
    const in_hv = inRange(addr, hv_base, hv_size);
    const in_guest = inRange(addr, guest_base, guest_size);
    const fb_perm = encode.evalAccess(&fb_enc, addr);
    if (in_hv) {
        ziguard.assert(
            fb_perm == encode.PMPAccess.none,
            "INV-PMP-001: fallback PMP denies HV even if guest overlaps HV",
        );
    } else if (in_guest) {
        ziguard.assert(
            fb_perm == encode.PMPAccess.rwx,
            "INV-PMP-001: fallback PMP allows disjoint guest RAM region",
        );
    } else {
        ziguard.assert(
            fb_perm == encode.PMPAccess.none,
            "INV-PMP-001: fallback PMP denies addresses outside guest RAM",
        );
    }

    ziguard.cover(in_hv);
    ziguard.cover(!in_hv and in_guest);
    ziguard.cover(!in_hv and !in_guest);
}

pub export fn proof_pmp_hal_apply() void {
    hal.proof.initHavoc();

    const n = ziguard.anyRange(usize, 0, 3);
    const append_deny_all = ziguard.any(bool);
    const flush_sfence = ziguard.any(bool);
    var regs: [3]encode.Region = undefined;
    inline for (0..3) |i| {
        const b = ziguard.any(usize) & ~encode.PMP_ALIGN_MASK;
        const s = ziguard.any(usize) & ~encode.PMP_ALIGN_MASK;
        regs[i] = .{ .base = b, .size = s, .flags = ziguard.any(u8) };
    }

    const expected = encode.encode(regs[0..n], append_deny_all);
    pmp.applyRegions(regs[0..n], append_deny_all, flush_sfence);

    ziguard.assert(
        hal.proof.state.pmp_clear_count == 1,
        "INV-PMP-001: applyRegions clears hardware PMP once before writing",
    );
    ziguard.assert(
        hal.proof.state.pmp_write_addr_count == expected.count and
            hal.proof.state.pmp_write_cfg_count == expected.count,
        "INV-PMP-001: applyRegions writes exact encoded PMP entry count",
    );
    inline for (0..encode.NUM_PMP_ENTRIES) |i| {
        ziguard.assert(
            hal.proof.state.pmp_addr[i] == expected.addrs[i] and
                hal.proof.state.pmp_cfg[i] == expected.cfgs[i],
            "INV-PMP-001: HAL shadow PMP state equals pure encoder output",
        );
    }
    const want_sfence: u32 = if (flush_sfence) 1 else 0;
    ziguard.assert(
        hal.proof.state.sfence_vma_count == want_sfence,
        "INV-PMP-001: applyRegions issues sfence.vma iff flush_sfence is set",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(flush_sfence and append_deny_all and expected.count > 1);
    ziguard.cover(!flush_sfence and !append_deny_all);
}
