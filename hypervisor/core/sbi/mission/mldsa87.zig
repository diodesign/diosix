// Streaming row-at-a-time ML-DSA-87 verifier (FIPS 204) for M-mode.
// Avoids materializing the 56 KiB A matrix or large stack frames so
// verification runs safely within M-mode core stacks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sha3 = std.crypto.hash.sha3;
const interface = @import("interface").sbi;

pub const N: usize = 256;
pub const K: usize = 8;
pub const L: usize = 7;
pub const Q: u32 = 8380417;
pub const D: u5 = 13;
pub const OMEGA: usize = 75;
pub const TAU: u16 = 60;
pub const GAMMA1: u32 = 1 << 19;
pub const BETA: u32 = 120;
pub const GAMMA2: u32 = 261888;
pub const ALPHA: u32 = 2 * GAMMA2;

const Q_INV: u32 = 4236238847;
const R_OVER_256: u32 = 41978;
const ZETA: u32 = 1753;

pub const Z_POLY_BYTES: usize = (20 * N) / 8; // 640
const T1_POLY_BYTES: usize = (10 * N) / 8; // 320
const W1_POLY_BYTES: usize = (4 * N) / 8; // 128
const Z_OFFSET: usize = 64;
const HINT_OFFSET: usize = Z_OFFSET + L * Z_POLY_BYTES; // 4544
const PK_LEN: usize = interface.MISSION_PUBKEY_LEN; // 2592
const SIG_LEN: usize = interface.MISSION_SIG_LEN; // 4627

pub const Poly = [N]u32;

const VerifyWorkspace = struct {
    z_hat: [L]Poly = undefined,
    c_hat: Poly = undefined,
    poly_a: Poly = undefined,
    acc: Poly = undefined,
    t1_i: Poly = undefined,
    hint_row: [N]u8 = undefined,
    tr: [64]u8 = undefined,
    mu: [64]u8 = undefined,
    w1_row: [W1_POLY_BYTES]u8 = undefined,
    c_prime: [64]u8 = undefined,
};

fn signMask(comptime T: type, x: T) @Int(.unsigned, @typeInfo(T).int.bits) {
    const bits = @typeInfo(T).int.bits;
    const SignedT = @Int(.signed, bits);
    const x_s: SignedT = if (@typeInfo(T).int.signedness == .signed)
        x
    else
        @bitCast(x);
    return @bitCast(x_s >> (bits - 1));
}

pub fn montReduceLe2Q(x: u64) u32 {
    const m = (x *% Q_INV) & 0xffffffff;
    return @truncate((x +% m * @as(u64, Q)) >> 32);
}

pub fn le2Q(x: u32) u32 {
    const x1 = x >> 23;
    const x2 = x & 0x7fffff;
    return x2 +% (x1 << 13) -% x1;
}

pub fn le2qModQ(x: u32) u32 {
    const r = x -% Q;
    return r +% (signMask(u32, r) & Q);
}

fn modularPow(a: u32, s: u32, p: u32) u32 {
    var ret: u32 = 1;
    var base: u32 = a;
    var exp = s;
    while (exp > 0) {
        if ((exp & 1) == 1) {
            ret = @intCast((@as(u64, ret) * @as(u64, base)) % p);
        }
        base = @intCast((@as(u64, base) * @as(u64, base)) % p);
        exp >>= 1;
    }
    return ret;
}

fn toMont(x: u32) u32 {
    const r2_mod_q = comptime blk: {
        var r: u64 = 1;
        for (0..32) |_| r = (r * 2) % Q;
        break :blk @as(u32, @intCast((r * r) % Q));
    };
    return montReduceLe2Q(@as(u64, x) * @as(u64, r2_mod_q));
}

const zetas: [N]u32 = blk: {
    @setEvalBranchQuota(100000);
    var ret: [N]u32 = undefined;
    for (0..N) |i| {
        const brv: u8 = @bitReverse(@as(u8, @intCast(i)));
        ret[i] = toMont(modularPow(ZETA, brv, Q));
    }
    break :blk ret;
};

const inv_zetas: [N]u32 = blk: {
    @setEvalBranchQuota(100000);
    var ret: [N]u32 = undefined;
    const inv_zeta = modularPow(ZETA, Q - 2, Q);
    for (0..N) |i| {
        const brv: u8 = @bitReverse(@as(u8, @intCast(255 - i)));
        const exp: u32 = 256 - @as(u32, brv);
        ret[i] = toMont(modularPow(inv_zeta, exp, Q));
    }
    break :blk ret;
};

fn nttInPlace(p: *Poly) void {
    var k: usize = 0;
    var l: usize = N / 2;
    while (l > 0) : (l >>= 1) {
        var off: usize = 0;
        while (off < N - l) : (off += 2 * l) {
            k += 1;
            const zeta: u64 = zetas[k];
            for (off..off + l) |j| {
                const t = montReduceLe2Q(zeta * @as(u64, p[j + l]));
                p[j + l] = p[j] +% (2 * Q -% t);
                p[j] +%= t;
            }
        }
    }
}

fn invNTTInPlace(p: *Poly) void {
    var k: usize = 0;
    var l: usize = 1;
    while (l < N) : (l <<= 1) {
        var off: usize = 0;
        while (off < N - l) : (off += 2 * l) {
            const zeta: u64 = inv_zetas[k];
            k += 1;
            for (off..off + l) |j| {
                const t = p[j];
                p[j] = t +% p[j + l];
                p[j + l] = montReduceLe2Q(
                    zeta * @as(u64, t +% 256 * Q -% p[j + l]),
                );
            }
        }
    }
    for (0..N) |j| {
        p[j] = montReduceLe2Q(@as(u64, R_OVER_256) * @as(u64, p[j]));
    }
}

pub fn validateHintsCap(
    comptime omega: usize,
    comptime k: usize,
    hint_bytes: *const [omega + k]u8,
) bool {
    var prev_sop: u8 = 0;
    for (0..k) |row| {
        const sop = hint_bytes[omega + row];
        if (sop < prev_sop or sop > omega) return false;
        var idx: usize = prev_sop;
        while (idx < sop) : (idx += 1) {
            if (idx > prev_sop and hint_bytes[idx] <= hint_bytes[idx - 1]) {
                return false;
            }
        }
        prev_sop = sop;
    }
    var pad: usize = prev_sop;
    while (pad < omega) : (pad += 1) {
        if (hint_bytes[pad] != 0) return false;
    }
    return true;
}

pub fn validateHints(hint_bytes: *const [OMEGA + K]u8) bool {
    return validateHintsCap(OMEGA, K, hint_bytes);
}

pub fn centeredToPositive(val: u32) u32 {
    var r = GAMMA1 -% val;
    r +%= signMask(u32, r) & Q;
    return r;
}

pub fn unpackZPairChecked(buf: *const [5]u8, out: *[2]u32) bool {
    const bound: u32 = GAMMA1 - BETA;
    const half_q: i32 = @intCast((Q - 1) / 2);
    const raw0 = @as(u32, buf[0]) |
        (@as(u32, buf[1]) << 8) |
        ((@as(u32, buf[2]) & 0xf) << 16);
    const raw1 = (@as(u32, buf[2]) >> 4) |
        (@as(u32, buf[3]) << 4) |
        (@as(u32, buf[4]) << 12);
    const c0 = centeredToPositive(raw0);
    const c1 = centeredToPositive(raw1);
    out[0] = c0;
    out[1] = c1;
    var exceeds: u32 = 0;
    for ([2]u32{ c0, c1 }) |c| {
        const x = half_q - @as(i32, @intCast(c));
        const abs_x = x ^ (x >> 31);
        const norm = half_q - abs_x;
        exceeds |= @intFromBool(@as(u32, @intCast(norm)) >= bound);
    }
    return exceeds == 0;
}

pub fn unpackZPolyCap(
    comptime pairs: usize,
    out: *[pairs * 2]u32,
    buf: *const [pairs * 5]u8,
) bool {
    var ok = true;
    var j: usize = 0;
    var i: usize = 0;
    while (i < pairs * 5) : ({
        i += 5;
        j += 2;
    }) {
        const pair_ok = unpackZPairChecked(buf[i..][0..5], out[j..][0..2]);
        ok = ok and pair_ok;
    }
    return ok;
}

pub fn unpackZPolyChecked(out: *Poly, buf: *const [Z_POLY_BYTES]u8) bool {
    return unpackZPolyCap(N / 2, out, buf);
}

fn unpackT1ShiftedInto(out: *Poly, buf: *const [T1_POLY_BYTES]u8) void {
    var j: usize = 0;
    var i: usize = 0;
    while (i < T1_POLY_BYTES) : (i += 5) {
        const c0 = (@as(u32, buf[i]) | (@as(u32, buf[i + 1]) << 8)) & 0x3ff;
        const c1 = ((@as(u32, buf[i + 1]) >> 2) |
            (@as(u32, buf[i + 2]) << 6)) & 0x3ff;
        const c2 = ((@as(u32, buf[i + 2]) >> 4) |
            (@as(u32, buf[i + 3]) << 4)) & 0x3ff;
        const c3 = ((@as(u32, buf[i + 3]) >> 6) |
            (@as(u32, buf[i + 4]) << 2)) & 0x3ff;
        out[j] = c0 << D;
        out[j + 1] = c1 << D;
        out[j + 2] = c2 << D;
        out[j + 3] = c3 << D;
        j += 4;
    }
}

fn sampleInBallInto(out: *Poly, c_tilde: *const [64]u8) void {
    @memset(out, 0);
    var h = sha3.Shake256.init(.{});
    h.update(c_tilde);
    var buf: [sha3.Shake256.block_length]u8 = undefined;
    h.squeeze(&buf);

    var signs: u64 = 0;
    for (0..8) |j| signs |= @as(u64, buf[j]) << @intCast(j * 8);
    var off: usize = 8;

    var i: u16 = N - TAU;
    while (i < N) : (i += 1) {
        var b: u16 = undefined;
        while (true) {
            if (off >= buf.len) {
                h.squeeze(&buf);
                off = 0;
            }
            b = buf[off];
            off += 1;
            if (b <= i) break;
        }
        out[i] = out[b];
        const sbit: u1 = @truncate(signs);
        const mask: u32 = -%@as(u32, sbit);
        out[b] = 1 ^ (mask & (1 | (Q - 1)));
        signs >>= 1;
    }
}

fn sampleUniformAInto(
    out: *Poly,
    rho: *const [32]u8,
    row: usize,
    col: usize,
) void {
    var h = sha3.Shake128.init(.{});
    h.update(rho);
    const sep = [2]u8{ @intCast(col), @intCast(row) };
    h.update(&sep);

    var buf: [sha3.Shake128.block_length]u8 = undefined;
    var idx: usize = 0;
    while (idx < N) {
        h.squeeze(&buf);
        var j: usize = 0;
        while (j < buf.len and idx < N) : (j += 3) {
            const t = (@as(u32, buf[j]) |
                (@as(u32, buf[j + 1]) << 8) |
                (@as(u32, buf[j + 2]) << 16)) & 0x7fffff;
            if (t < Q) {
                out[idx] = t;
                idx += 1;
            }
        }
    }
}

pub fn useHint87(rp: u32, hint: u8) u32 {
    var a1 = (rp + 127) >> 7;
    a1 = (a1 * 1025 + (1 << 21)) >> 22;
    a1 &= 15;
    var a0_plus_q = rp -% a1 * ALPHA;
    a0_plus_q +%= signMask(u32, a0_plus_q -% (Q - 1) / 2) & Q;
    if (hint == 0) return a1;
    if (a0_plus_q > Q) return (a1 + 1) & 15;
    return (a1 -% 1) & 15;
}

fn packW1Row(
    w: *const Poly,
    hints: *const [N]u8,
    out: *[W1_POLY_BYTES]u8,
) void {
    var j: usize = 0;
    for (0..W1_POLY_BYTES) |i| {
        const w0 = useHint87(w[j], hints[j]);
        const w1 = useHint87(w[j + 1], hints[j + 1]);
        out[i] = @truncate(w0 | (w1 << 4));
        j += 2;
    }
}

/// Verifies an ML-DSA-87 signature with empty context string using constant
/// heap workspace (`~12 KiB`) and small stack frames (`< 2 KiB`).
pub fn verifyMlDsa87Streaming(
    allocator: std.mem.Allocator,
    msg: []const u8,
    pk_bytes: *const [PK_LEN]u8,
    sig_bytes: *const [SIG_LEN]u8,
) bool {
    const hint_bytes: *const [OMEGA + K]u8 =
        sig_bytes[HINT_OFFSET..][0 .. OMEGA + K];
    if (!validateHints(hint_bytes)) return false;

    const ws = allocator.create(VerifyWorkspace) catch return false;
    defer allocator.destroy(ws);

    for (0..L) |j| {
        const z_slice: *const [Z_POLY_BYTES]u8 =
            sig_bytes[Z_OFFSET + j * Z_POLY_BYTES ..][0..Z_POLY_BYTES];
        if (!unpackZPolyChecked(&ws.z_hat[j], z_slice)) return false;
        nttInPlace(&ws.z_hat[j]);
    }

    {
        var h_tr = sha3.Shake256.init(.{});
        h_tr.update(pk_bytes);
        h_tr.squeeze(&ws.tr);

        var h_mu = sha3.Shake256.init(.{});
        h_mu.update(&ws.tr);
        h_mu.update(&[_]u8{ 0, 0 });
        h_mu.update(msg);
        h_mu.squeeze(&ws.mu);
    }

    sampleInBallInto(&ws.c_hat, sig_bytes[0..64]);
    nttInPlace(&ws.c_hat);

    var h_cp = sha3.Shake256.init(.{});
    h_cp.update(&ws.mu);

    const rho: *const [32]u8 = pk_bytes[0..32];
    for (0..K) |i| {
        @memset(&ws.acc, 0);
        for (0..L) |j| {
            sampleUniformAInto(&ws.poly_a, rho, i, j);
            for (0..N) |n_idx| {
                ws.acc[n_idx] +%= montReduceLe2Q(
                    @as(u64, ws.poly_a[n_idx]) * @as(u64, ws.z_hat[j][n_idx]),
                );
            }
        }

        const t1_slice: *const [T1_POLY_BYTES]u8 =
            pk_bytes[32 + i * T1_POLY_BYTES ..][0..T1_POLY_BYTES];
        unpackT1ShiftedInto(&ws.t1_i, t1_slice);
        nttInPlace(&ws.t1_i);
        for (0..N) |n_idx| {
            const c_t1 = montReduceLe2Q(
                @as(u64, ws.t1_i[n_idx]) * @as(u64, ws.c_hat[n_idx]),
            );
            ws.acc[n_idx] = le2Q(ws.acc[n_idx] +% (2 * Q -% c_t1));
        }
        invNTTInPlace(&ws.acc);
        for (0..N) |n_idx| ws.acc[n_idx] = le2qModQ(ws.acc[n_idx]);

        @memset(&ws.hint_row, 0);
        const start: usize = if (i == 0) 0 else hint_bytes[OMEGA + i - 1];
        const end: usize = hint_bytes[OMEGA + i];
        for (hint_bytes[start..end]) |pos| ws.hint_row[pos] = 1;

        packW1Row(&ws.acc, &ws.hint_row, &ws.w1_row);
        h_cp.update(&ws.w1_row);
    }

    h_cp.squeeze(&ws.c_prime);
    return std.crypto.timing_safe.eql([64]u8, ws.c_prime, sig_bytes[0..64].*);
}

test "mission/mldsa87: streaming verifier matches stdlib MLDSA87 vectors" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

    const kp = try t.allocator.create(MLDSA87.KeyPair);
    defer t.allocator.destroy(kp);
    kp.* = try MLDSA87.KeyPair.generateDeterministic(@splat(0x5a));
    const pk_bytes = kp.public_key.toBytes();

    const msg = "diosix-streaming-mldsa87-test-payload";
    const sig_det = try kp.sign(msg, null);
    var sig_bytes = sig_det.toBytes();
    try t.expect(
        verifyMlDsa87Streaming(t.allocator, msg, &pk_bytes, &sig_bytes),
    );

    const sig_hedged = try kp.sign(msg, @splat(0x33));
    const hedged_bytes = sig_hedged.toBytes();
    try t.expect(
        verifyMlDsa87Streaming(t.allocator, msg, &pk_bytes, &hedged_bytes),
    );

    // Reject single-bit tampering across msg, pk, c_tilde, z, and hints.
    try t.expect(
        !verifyMlDsa87Streaming(
            t.allocator,
            "diosix-streaming-mldsa87-test-payloaf",
            &pk_bytes,
            &sig_bytes,
        ),
    );
    var bad_pk = pk_bytes;
    bad_pk[100] ^= 0x01;
    try t.expect(
        !verifyMlDsa87Streaming(t.allocator, msg, &bad_pk, &sig_bytes),
    );

    var bad_sig = sig_bytes;
    bad_sig[0] ^= 0x01;
    try t.expect(
        !verifyMlDsa87Streaming(t.allocator, msg, &pk_bytes, &bad_sig),
    );

    bad_sig = sig_bytes;
    bad_sig[Z_OFFSET + 10] ^= 0x80;
    try t.expect(
        !verifyMlDsa87Streaming(t.allocator, msg, &pk_bytes, &bad_sig),
    );

    bad_sig = sig_bytes;
    bad_sig[HINT_OFFSET + OMEGA - 1] = 0x42;
    try t.expect(
        !verifyMlDsa87Streaming(t.allocator, msg, &pk_bytes, &bad_sig),
    );

    bad_sig = sig_bytes;
    bad_sig[HINT_OFFSET + OMEGA + K - 1] = OMEGA + 1;
    try t.expect(
        !verifyMlDsa87Streaming(t.allocator, msg, &pk_bytes, &bad_sig),
    );
}
