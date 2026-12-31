// Formal verification proofs for RISC-V guest DTB builder memory span
// validation, bootargs/peripheral scrubbing, CPU selection, ISA extension
// filtering, and RNG-seed injection (`core/guest/dtb.zig`, INV-DTB-005..009).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const dtb = hv.guest_dtb;
const guest = hv.guest;
const physmem = hv.physmem;
const sv39x4 = hv.sv39x4;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

fn specTrim(s: []const u8) []const u8 {
    var a: usize = 0;
    while (a < s.len and
        (s[a] == ' ' or s[a] == '\t' or s[a] == '\r' or s[a] == '\n' or
            s[a] == 0)) : (a += 1)
    {}
    var b: usize = s.len;
    while (b > a and
        (s[b - 1] == ' ' or s[b - 1] == '\t' or s[b - 1] == '\r' or
            s[b - 1] == '\n' or s[b - 1] == 0)) : (b -= 1)
    {}
    return s[a..b];
}

fn specEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (0..a.len) |i| {
        if (a[i] != b[i]) return false;
    }
    return true;
}

fn specContains(hay: []const u8, needle: []const u8) bool {
    if (hay.len < needle.len) return false;
    for (0..hay.len - needle.len + 1) |i| {
        if (specEql(hay[i .. i + needle.len], needle)) return true;
    }
    return false;
}

pub export fn proof_dtb_builder_memory_bootargs_and_paths() void {
    // 1. Memory span validation: non-zero, 4 KiB page-aligned, overflow-free,
    //    and strictly within Sv39x4 MAX_GPA.
    const base_gpa = ziguard.any(usize);
    const ram_size = ziguard.any(usize);
    const mask = physmem.PageSize - 1;
    const sum = std.math.add(usize, base_gpa, ram_size) catch null;
    const exp_ok = ram_size > 0 and (base_gpa & mask) == 0 and
        (ram_size & mask) == 0 and sum != null and sum.? <= sv39x4.MAX_GPA;

    const span_ok = if (dtb.validateGuestMemorySpan(base_gpa, ram_size)) |_|
        true
    else |e| blk: {
        ziguard.assert(
            e == error.InvalidAddress,
            "INV-DTB-005: invalid guest memory span fails with InvalidAddress",
        );
        break :blk false;
    };
    ziguard.assert(
        span_ok == exp_ok,
        "INV-DTB-005: validateGuestMemorySpan matches exact alignment/GPA spec",
    );

    // 2. Bootargs security invariants & architecture CPU/clocksource policy.
    const bootargs_safe = comptime blk: {
        @setEvalBranchQuota(20_000);
        break :blk std.mem.indexOf(
            u8,
            dtb.BASE_RISCV_BOOTARGS,
            "mitigations=off",
        ) == null and std.mem.indexOf(
            u8,
            dtb.BASE_RISCV_BOOTARGS,
            "earlycon",
        ) == null and std.mem.indexOf(
            u8,
            dtb.BASE_RISCV_BOOTARGS,
            "console=hvc0",
        ) != null and std.mem.indexOf(
            u8,
            dtb.BASE_RISCV_BOOTARGS,
            "ipv6.disable=1",
        ) != null;
    };
    ziguard.assert(
        bootargs_safe,
        "INV-DTB-006: base bootargs enforce hvc0/no-v6 & ban mitigations=off",
    );

    const arch = ziguard.any(guest.TargetArch);
    const req_cpus = ziguard.any(usize);
    const eff_cpus = dtb.resolveGuestCpuCount(arch, req_cpus);
    const suffix = dtb.resolveArchBootargsSuffix(arch);
    if (arch == .riscv64) {
        ziguard.assert(
            eff_cpus == req_cpus and suffix.len == 0,
            "INV-DTB-006: RV64 preserves requested CPU count and empty suffix",
        );
    } else {
        ziguard.assert(
            eff_cpus == 1 and suffix.len > 0,
            "INV-DTB-006: non-RV64 forces single CPU and clocksource suffix",
        );
    }

    // 3. Timebase frequency fallback preserves non-zero host frequency.
    const tb_in = ziguard.any(u32);
    const tb_out = dtb.resolveTimebaseFreq(tb_in);
    ziguard.assert(
        tb_out > 0 and
            ((tb_in == 0 and tb_out == sbi.HOST_TIMER_FREQ_HZ) or
                (tb_in != 0 and tb_out == tb_in)),
        "INV-DTB-006: timebase preserves host frequency and defaults on 0",
    );

    // 4. Unconstrained symbolic path classifiers (including slash boundaries).
    var p_buf: [10]u8 = undefined;
    for (0..10) |i| p_buf[i] = ziguard.any(u8);
    const p_len = ziguard.anyRange(usize, 0, 10);
    const path = p_buf[0..p_len];

    const mem_ok = dtb.isMemoryNodePath(path);
    const exp_mem = p_len >= 8 and specEql(path[0..8], "/memory@");
    ziguard.assert(
        mem_ok == exp_mem,
        "INV-DTB-006: isMemoryNodePath matches exact /memory@ prefix",
    );

    const aia_ok = dtb.isAiaNodePath(path);
    const exp_aia = specContains(path, "aplic") or specContains(path, "imsic");
    ziguard.assert(
        aia_ok == exp_aia,
        "INV-DTB-006: isAiaNodePath matches aplic or imsic substring exactly",
    );

    var slash_cnt: usize = 0;
    for (path) |b| {
        if (b == '/') slash_cnt += 1;
    }
    ziguard.assert(
        dtb.isDirectCpuNodePath(path) == (slash_cnt == 2),
        "INV-DTB-006: isDirectCpuNodePath holds iff slash count == 2",
    );

    var pfx_buf: [8]u8 = undefined;
    for (0..8) |i| pfx_buf[i] = ziguard.any(u8);
    const pfx_len = ziguard.anyRange(usize, 0, 8);
    const pfx = pfx_buf[0..pfx_len];
    const child_ok = dtb.isDisabledCpuChildPath(path, pfx);
    const exp_child = p_len > pfx_len and path[pfx_len] == '/' and
        specEql(path[0..pfx_len], pfx);
    ziguard.assert(
        child_ok == exp_child,
        "INV-DTB-006: disabled CPU child requires prefix + strict '/' boundary",
    );

    ziguard.cover(span_ok);
    ziguard.cover(!span_ok and ram_size == 0);
    ziguard.cover(!span_ok and sum == null);
    ziguard.cover(mem_ok);
    ziguard.cover(aia_ok);
    ziguard.cover(child_ok);
    ziguard.cover(p_len > pfx_len and specEql(path[0..pfx_len], pfx) and
        path[pfx_len] != '/' and !child_ok);
}

pub export fn proof_dtb_builder_cpu_status_and_reg() void {
    // 1. Unconstrained symbolic status slice (arbitrary whitespace/NUL/suffix).
    var st_buf: [10]u8 = undefined;
    for (0..10) |i| st_buf[i] = ziguard.any(u8);
    const st_len = ziguard.anyRange(usize, 0, 10);
    const has_st = ziguard.any(bool);
    const st_txt: ?[]const u8 = if (has_st) st_buf[0..st_len] else null;

    const st_tr = if (st_txt) |s| specTrim(s) else "";
    const exp_st_ok = !has_st or specEql(st_tr, "okay") or specEql(st_tr, "ok");
    const exp_st_dis = has_st and specEql(st_tr, "disabled");

    const st_ok = dtb.isStatusEnabled(st_txt);
    const st_dis = dtb.isStatusDisabled(st_txt);
    ziguard.assert(
        st_ok == exp_st_ok and st_dis == exp_st_dis and !(st_ok and st_dis),
        "INV-DTB-007: status predicates handle symbolic NUL/whitespace exact",
    );

    // 2. Fully symbolic 9-byte reg property decoding (4B BE, 8B BE, fallback).
    const reg_len = ziguard.anyRange(usize, 0, 9);
    var reg_buf: [9]u8 = undefined;
    for (0..9) |i| reg_buf[i] = ziguard.any(u8);
    const fb = ziguard.any(usize);
    const has_reg = ziguard.any(bool);
    const decoded = dtb.parseCpuRegBytes(
        if (has_reg) reg_buf[0..reg_len] else null,
        fb,
    );
    if (!has_reg or (reg_len != 4 and reg_len != 8)) {
        ziguard.assert(
            decoded == fb,
            "INV-DTB-007: absent or malformed reg property uses fallback",
        );
    } else if (reg_len == 4) {
        ziguard.assert(
            decoded == std.mem.readInt(u32, reg_buf[0..4], .big),
            "INV-DTB-007: 4-byte reg decodes exact big-endian u32",
        );
    } else {
        ziguard.assert(
            decoded == std.mem.readInt(u64, reg_buf[0..8], .big),
            "INV-DTB-007: 8-byte reg decodes exact big-endian u64",
        );
    }

    ziguard.cover(has_st and st_ok);
    ziguard.cover(has_st and st_dis);
    ziguard.cover(has_st and !st_ok and !st_dis);
    ziguard.cover(has_reg and reg_len == 4);
    ziguard.cover(has_reg and reg_len == 8);
}

pub export fn proof_dtb_builder_cpu_mmu_and_enable() void {
    // Unconstrained symbolic mmu-type (incl. whitespace/NUL/suffixes) +
    // symbolic status + CPU count cap in shouldEnableCpuNode.
    var st_buf: [6]u8 = undefined;
    for (0..6) |i| st_buf[i] = ziguard.any(u8);
    const st_len = ziguard.anyRange(usize, 0, 6);
    const has_st = ziguard.any(bool);
    const st_txt: ?[]const u8 = if (has_st) st_buf[0..st_len] else null;

    var mmu_buf: [12]u8 = undefined;
    for (0..12) |i| mmu_buf[i] = ziguard.any(u8);
    const mmu_len = ziguard.anyRange(usize, 0, 12);
    const has_mmu = ziguard.any(bool);
    const mmu_txt: ?[]const u8 = if (has_mmu) mmu_buf[0..mmu_len] else null;

    const enabled_idx = ziguard.anyRange(usize, 0, 4);
    const cpu_limit = ziguard.anyRange(usize, 0, 4);

    const exp_mmu_ok = if (mmu_txt) |m|
        !specEql(specTrim(m), "riscv,none")
    else
        true;
    const mmu_ok = dtb.isUsableMmuType(mmu_txt);
    ziguard.assert(
        mmu_ok == exp_mmu_ok,
        "INV-DTB-007: mmu-type rejects riscv,none across symbolic padding",
    );
    const st_ok = dtb.isStatusEnabled(st_txt);
    const en = dtb.shouldEnableCpuNode(st_txt, mmu_txt, enabled_idx, cpu_limit);
    ziguard.assert(
        en == (st_ok and mmu_ok and enabled_idx < cpu_limit),
        "INV-DTB-007: shouldEnableCpuNode enforces status, MMU, and CPU cap",
    );

    ziguard.cover(en);
    ziguard.cover(!en and !mmu_ok);
    ziguard.cover(!en and st_ok and mmu_ok);
}

pub export fn proof_dtb_filter_isa_extensions_list() void {
    const sv = ziguard.any(bool);
    const sd = ziguard.any(bool);
    const sf = ziguard.any(bool);

    // 1. Unconstrained 4-byte multi-token stream (arbitrary NUL positions &
    //    undersized buffer rejection).
    var raw_ext: [4]u8 = undefined;
    for (0..4) |i| raw_ext[i] = ziguard.any(u8);
    const rlen = ziguard.anyRange(usize, 0, 4);
    const ocap = ziguard.anyRange(usize, 0, 5);
    var out_ext: [5]u8 = @splat(0);

    const fres = dtb.filterIsaExtensionsList(
        raw_ext[0..rlen],
        out_ext[0..ocap],
        sv,
        sd,
        sf,
    );
    if (ocap < rlen + 1) {
        ziguard.assert(
            fres == null,
            "INV-DTB-008: undersized ISA extension buffer fails closed",
        );
    } else {
        const res = fres.?;
        ziguard.assert(
            res.len <= rlen + 1 and res.len <= ocap,
            "INV-DTB-008: filtered extension list stays within bounds",
        );
        if (res.len > 0) {
            ziguard.assert(
                out_ext[res.len - 1] == 0 and out_ext[0] != 0,
                "INV-DTB-008: output starts non-NUL and ends NUL-terminated",
            );
        }
        var p: usize = 0;
        while (p < res.len) {
            var e = p;
            while (e < res.len and out_ext[e] != 0) : (e += 1) {}
            const tok = out_ext[p..e];
            ziguard.assert(
                e < res.len and tok.len > 0,
                "INV-DTB-008: emitted extension tokens are non-empty NUL-term",
            );
            if (tok.len == 1) {
                const lc = std.ascii.toLower(tok[0]);
                ziguard.assert(
                    !(sv and lc == 'v') and
                        !(sd and lc == 'd') and
                        !(sf and lc == 'f'),
                    "INV-DTB-008: stripped single-letter V/D/F ext is dropped",
                );
            }
            if (sv and tok.len >= 2) {
                const is_zv = std.ascii.toLower(tok[0]) == 'z' and
                    std.ascii.toLower(tok[1]) == 'v';
                ziguard.assert(
                    !is_zv,
                    "INV-DTB-008: strip_v drops all zv* vector extensions",
                );
            }
            p = e + 1;
        }
    }

    ziguard.cover(fres == null);
    ziguard.cover(fres != null and fres.?.changed);
    ziguard.cover(fres != null and !fres.?.changed and fres.?.len > 0);
}

fn checkIsaTok(
    comptime raw: []const u8,
    sv: bool,
    sd: bool,
    sf: bool,
    expect_drop: bool,
) void {
    var out: [raw.len + 1]u8 = @splat(0);
    const res = dtb.filterIsaExtensionsList(raw, out[0..], sv, sd, sf).?;
    const slice = out[0..res.len];
    if (expect_drop) {
        ziguard.assert(
            res.changed and slice.len == 4 and
                slice[0] == 'i' and slice[1] == 0 and
                slice[2] == 'a' and slice[3] == 0,
            "INV-DTB-008: drops V/D/F multi-letter token & keeps 'i','a'",
        );
    } else {
        const chk = ziguard.anyRange(usize, 0, raw.len - 1);
        ziguard.assert(
            !res.changed and slice.len == raw.len and slice[chk] == raw[chk],
            "INV-DTB-008: preserves valid non-V/D/F tokens byte-for-byte",
        );
    }
}

pub export fn proof_dtb_filter_isa_multi_letter_tokens() void {
    const sv = ziguard.any(bool);
    const sd = ziguard.any(bool);
    const sf = ziguard.any(bool);
    const tok_idx = ziguard.anyRange(u8, 0, 8);
    var expect_drop = false;

    switch (tok_idx) {
        0 => {
            expect_drop = sv or sd;
            checkIsaTok("i\x00a\x00zve64d\x00", sv, sd, sf, expect_drop);
        },
        1 => {
            expect_drop = sf;
            checkIsaTok("i\x00a\x00zfhmin\x00", sv, sd, sf, expect_drop);
        },
        2 => {
            expect_drop = sv or sf;
            checkIsaTok("i\x00a\x00zvfhmin\x00", sv, sd, sf, expect_drop);
        },
        3 => {
            expect_drop = sv or sf;
            checkIsaTok("i\x00a\x00zve32f\x00", sv, sd, sf, expect_drop);
        },
        4 => {
            expect_drop = sv;
            checkIsaTok("i\x00a\x00zvl512b\x00", sv, sd, sf, expect_drop);
        },
        5 => {
            expect_drop = sf;
            checkIsaTok("i\x00a\x00zfbfmin\x00", sv, sd, sf, expect_drop);
        },
        6 => {
            expect_drop = sd;
            checkIsaTok("i\x00a\x00zcd\x00", sv, sd, sf, expect_drop);
        },
        7 => {
            expect_drop = sf;
            checkIsaTok("i\x00a\x00zcf\x00", sv, sd, sf, expect_drop);
        },
        else => {
            expect_drop = false;
            checkIsaTok("i\x00a\x00zicntr\x00", sv, sd, sf, false);
        },
    }

    ziguard.cover(expect_drop);
    ziguard.cover(!expect_drop and tok_idx == 8);
    ziguard.cover(tok_idx == 0 and !sv and sd);
    ziguard.cover(tok_idx == 2 and !sv and sf);
}

const MockRngState = struct {
    hw_available: bool,
    fail_set: bool,
    chk_idx: usize,
    expected_byte: u8,
    wrote_seed: bool = false,
    deleted_seed: bool = false,
    observed_byte: u8 = 0,
};

const MockRngOps = struct {
    pub const Ctx = *MockRngState;
    pub const Err = error{OutOfMemory};
    pub fn fillSeed(s: Ctx, buf: *[64]u8) bool {
        if (!s.hw_available) return false;
        buf[s.chk_idx] = s.expected_byte;
        return true;
    }
    pub fn setRngSeed(s: Ctx, buf: *const [64]u8) Err!void {
        if (s.fail_set) return error.OutOfMemory;
        s.wrote_seed = true;
        s.observed_byte = buf[s.chk_idx];
    }
    pub fn deleteRngSeed(s: Ctx) void {
        s.deleted_seed = true;
    }
};

pub export fn proof_dtb_rng_seed_injection() void {
    const chk_idx = ziguard.anyRange(usize, 0, 63);
    const sym_seed_byte = ziguard.any(u8);
    var rng_st = MockRngState{
        .hw_available = ziguard.any(bool),
        .fail_set = ziguard.any(bool),
        .chk_idx = chk_idx,
        .expected_byte = sym_seed_byte,
    };
    var seed_buf: [64]u8 = undefined;
    seed_buf[chk_idx] = ziguard.any(u8);

    const rng_res = dtb.applyRngSeedWith(MockRngOps, &rng_st, &seed_buf);

    // Zeroization MUST hold on every exit path (success, OOM, absent HW RNG).
    ziguard.assert(
        seed_buf[chk_idx] == 0,
        "INV-DTB-009: applyRngSeedWith securely zeroes seed_buf on every exit",
    );

    if (!rng_st.hw_available) {
        ziguard.assert(
            (if (rng_res) |v| !v else |_| false) and
                rng_st.deleted_seed and !rng_st.wrote_seed,
            "INV-DTB-009: absent HW entropy deletes stale rng-seed fail-closed",
        );
    } else if (rng_st.fail_set) {
        ziguard.assert(
            (if (rng_res) |_| false else |e| e == error.OutOfMemory) and
                !rng_st.wrote_seed and !rng_st.deleted_seed,
            "INV-DTB-009: OOM on rng-seed write propagates error cleanly",
        );
    } else {
        ziguard.assert(
            (if (rng_res) |v| v else |_| false) and
                rng_st.wrote_seed and !rng_st.deleted_seed and
                rng_st.observed_byte == sym_seed_byte,
            "INV-DTB-009: available HW entropy writes exact symbolic rng-seed",
        );
    }

    ziguard.cover(rng_st.wrote_seed and sym_seed_byte != 0);
    ziguard.cover(rng_st.deleted_seed);
    ziguard.cover(rng_st.hw_available and rng_st.fail_set and
        sym_seed_byte != 0);
}
