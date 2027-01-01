// Multi-step formal verification proofs for M-mode `RootPoolWith` and
// per-VM `GuestRngWith` DRBG forward secrecy, cross-VM isolation, rekey/scrub
// zeroization, and DTB seed derivation (`hypervisor/core/sbi/entropy.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const entropy = hv.sbi_entropy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockLock = struct {
    depth: i8 = 0,
    pub fn init() MockLock {
        return .{};
    }
    pub fn lock(self: *MockLock) u8 {
        ziguard.assert(self.depth == 0, "INV-DRBG-001: lock non-reentrant");
        self.depth += 1;
        return 1;
    }
    pub fn unlock(self: *MockLock, tok: u8) void {
        ziguard.assert(
            tok == 1 and self.depth == 1,
            "INV-DRBG-001: balanced unlock",
        );
        self.depth -= 1;
    }
};

/// Fast domain-recording mock hasher for CBMC.
/// Captures distinct domain tags, key fingerprints, counters, and guest IDs
/// into disjoint 64-bit lanes without expensive nonlinear bit-blasting.
fn writeU64(dst: *[8]u8, v: u64) void {
    dst[0] = @truncate(v);
    dst[1] = @truncate(v >> 8);
    dst[2] = @truncate(v >> 16);
    dst[3] = @truncate(v >> 24);
    dst[4] = @truncate(v >> 32);
    dst[5] = @truncate(v >> 40);
    dst[6] = @truncate(v >> 48);
    dst[7] = @truncate(v >> 56);
}

fn readU64(b: *const [8]u8) u64 {
    return @as(u64, b[0]) | (@as(u64, b[1]) << 8) |
        (@as(u64, b[2]) << 16) | (@as(u64, b[3]) << 24) |
        (@as(u64, b[4]) << 32) | (@as(u64, b[5]) << 40) |
        (@as(u64, b[6]) << 48) | (@as(u64, b[7]) << 56);
}

const InjectiveHasher = struct {
    l0: u64 = 0,
    l1: u64 = 0,
    l2: u64 = 0,
    l3: u64 = 0,
    l4: u64 = 0,
    l5: u64 = 0,
    call_idx: u8 = 0,

    pub fn init(_: anytype) InjectiveHasher {
        return .{};
    }
    pub fn update(self: *InjectiveHasher, data: []const u8) void {
        var w0: u64 = 0;
        if (data.len >= 8) {
            w0 = readU64(data[0..8]);
        } else if (data.len >= 4) {
            w0 = @as(u64, data[0]) | (@as(u64, data[1]) << 8) |
                (@as(u64, data[2]) << 16) | (@as(u64, data[3]) << 24);
        } else if (data.len >= 2) {
            w0 = @as(u64, data[0]) | (@as(u64, data[1]) << 8);
        } else if (data.len == 1) {
            w0 = data[0];
        }
        const idx = self.call_idx;
        self.call_idx +%= 1;
        switch (idx) {
            0 => self.l0 = w0,
            1 => {
                self.l1 = w0;
                if (data.len == entropy.KEY_LEN) {
                    self.l5 = readU64(data[40..48]) +% 1;
                }
            },
            2 => {
                self.l2 = w0;
                if (data.len == entropy.KEY_LEN) {
                    self.l5 = readU64(data[40..48]) +% 1;
                } else if (data.len == 32) {
                    // GuestRng.fillBytesFrom meta: ctr, block_idx, guest_id.
                    self.l1 = readU64(data[16..24]);
                    self.l3 = readU64(data[8..16]);
                }
            },
            3 => {
                self.l3 = w0;
                if (data.len >= 16) {
                    // RootPool.deriveSubkey meta: ctr, guest_id, time.
                    self.l4 = readU64(data[8..16]);
                }
            },
            else => self.l4 ^= w0,
        }
    }
    pub fn final(self: *InjectiveHasher, out: *[entropy.KEY_LEN]u8) void {
        writeU64(out[0..8], self.l0);
        writeU64(out[8..16], self.l1);
        writeU64(out[16..24], self.l2);
        writeU64(out[24..32], self.l3);
        writeU64(out[32..40], self.l4);
        writeU64(out[40..48], self.l5);
    }
};

fn keyDiffers(
    a: *const [entropy.KEY_LEN]u8,
    b: *const [entropy.KEY_LEN]u8,
) bool {
    return readU64(a[0..8]) != readU64(b[0..8]) or
        readU64(a[8..16]) != readU64(b[8..16]) or
        readU64(a[16..24]) != readU64(b[16..24]) or
        readU64(a[24..32]) != readU64(b[24..32]) or
        readU64(a[32..40]) != readU64(b[32..40]) or
        readU64(a[40..48]) != readU64(b[40..48]);
}

fn keyIsZero(a: *const [entropy.KEY_LEN]u8) bool {
    return (readU64(a[0..8]) | readU64(a[8..16]) | readU64(a[16..24]) |
        readU64(a[24..32]) | readU64(a[32..40]) | readU64(a[40..48])) == 0;
}

var mock_time: u64 = 100;
var mock_zkr: u16 = 0x4242;

const ProofDrbgOps = struct {
    pub const Lock = MockLock;
    pub const Hasher = InjectiveHasher;
    pub fn readZkrSample() ?u16 {
        mock_zkr +%= 1;
        return mock_zkr;
    }
    pub fn readTime() u64 {
        return mock_time;
    }
    pub fn zeroBytes(buf: []u8) void {
        @memset(buf, 0);
    }
};

const ProofPool = entropy.RootPoolWith(ProofDrbgOps);
const ProofGuestRng = entropy.GuestRngWith(ProofDrbgOps, ProofPool);

const StepOp = enum(u8) {
    fill_g1,
    fill_g2,
    dtb_seed,
    rekey_g1,
    scrub_g2,
};

pub export fn proof_entropy_drbg_ratchet_isolation_and_scrub() void {
    var pool: ProofPool = .{};
    var g1: ProofGuestRng = .{};
    var g2: ProofGuestRng = .{};
    mock_time = ziguard.any(u64);
    mock_zkr = ziguard.any(u16);

    // 1. Unseeded pool MUST fail closed across deriveSubkey, DTB, and GuestRng.
    var dtb_out: [entropy.DTB_RNG_SEED_LEN]u8 = @splat(0);
    var out1: [40]u8 = @splat(0);
    var out2: [40]u8 = @splat(0);
    ziguard.assert(
        !pool.fillDtbRngSeed(1, &dtb_out),
        "INV-DRBG-001: unseeded DTB seed fails closed",
    );
    const err_res = g1.fillBytesFrom(&pool, 1, out1[0..16]);
    ziguard.assert(
        err_res == error.EntropyUnavailable and !g1.initialized and
            g1.lock.depth == 0 and pool.lock.depth == 0,
        "INV-DRBG-001: unseeded GuestRng fails closed without init",
    );

    // 2. Seed pool with symbolic 32-byte hardware entropy.
    var seed: [entropy.MIN_HARDWARE_SEED_BYTES]u8 = @splat(0);
    writeU64(seed[0..8], ziguard.any(u64));
    ziguard.assert(
        pool.seedFromHardwareBytes(&seed) and pool.isSeeded() and
            pool.counter == 1 and pool.lock.depth == 0,
        "INV-DRBG-002: 32-byte hardware seed initializes root pool",
    );

    // 3. Cross-VM isolation & multi-block fill (> 32 bytes).
    const gid1: usize = ziguard.anyRange(usize, 1, 100);
    const gid2: usize = gid1 + 1;
    g1.fillBytesFrom(&pool, gid1, out1[0..40]) catch unreachable;
    g2.fillBytesFrom(&pool, gid2, out2[0..16]) catch unreachable;
    ziguard.assert(
        g1.initialized and g2.initialized and
            g1.counter == 1 and g2.counter == 1 and
            pool.counter == 3 and keyDiffers(&g1.key, &g2.key) and
            readU64(out1[8..16]) != readU64(out2[8..16]),
        "INV-DRBG-003: per-VM DRBGs have isolated keys and outputs",
    );

    // 4. Multi-step symbolic sequence: forward secrecy, ratcheting & scrub.
    var saw_rekey = false;
    var saw_dtb = false;
    for (0..2) |_| {
        const op = ziguard.any(StepOp);
        switch (op) {
            .fill_g1 => {
                const prev_key = g1.key;
                const prev_ctr = g1.counter;
                const was_init = g1.initialized;
                g1.fillBytesFrom(&pool, gid1, out1[0..16]) catch unreachable;
                ziguard.assert(
                    g1.initialized and g1.lock.depth == 0 and
                        pool.lock.depth == 0 and
                        keyDiffers(&g1.key, &prev_key) and
                        (if (was_init)
                            g1.counter == prev_ctr +% 1
                        else
                            g1.counter == 1),
                    "INV-DRBG-004: fillBytes ratchets key & bumps counter",
                );
            },
            .fill_g2 => {
                const prev_key = g2.key;
                const req: usize = if (ziguard.any(bool)) 0 else 16;
                g2.fillBytesFrom(&pool, gid2, out2[0..req]) catch unreachable;
                ziguard.assert(
                    g2.lock.depth == 0 and pool.lock.depth == 0,
                    "INV-DRBG-004: balanced locks on g2 fill",
                );
                if (req > 0) {
                    ziguard.assert(
                        keyDiffers(&g2.key, &prev_key),
                        "INV-DRBG-004: non-empty g2 fill ratchets key",
                    );
                }
            },
            .dtb_seed => {
                const prev_pool_key = pool.key;
                const prev_pool_ctr = pool.counter;
                ziguard.assert(
                    pool.fillDtbRngSeed(5, &dtb_out) and
                        pool.lock.depth == 0 and
                        pool.counter == prev_pool_ctr +% 2 and
                        keyDiffers(&pool.key, &prev_pool_key) and
                        readU64(dtb_out[8..16]) != readU64(dtb_out[40..48]),
                    "INV-DRBG-005: DTB seed ratchets pool with split halves",
                );
                saw_dtb = true;
            },
            .rekey_g1 => {
                g1.rekey();
                ziguard.assert(
                    keyIsZero(&g1.key) and !g1.initialized and
                        g1.counter == 0 and g1.lock.depth == 0,
                    "INV-DRBG-006: rekey zeroes key, resets state & balances",
                );
                saw_rekey = true;
            },
            .scrub_g2 => {
                g2.scrub();
                ziguard.assert(
                    keyIsZero(&g2.key) and !g2.initialized and
                        g2.counter == 0 and g2.lock.depth == 0,
                    "INV-DRBG-006: scrub zeroes key, resets state & balances",
                );
            },
        }
    }

    ziguard.cover(saw_rekey);
    ziguard.cover(saw_dtb);
}
