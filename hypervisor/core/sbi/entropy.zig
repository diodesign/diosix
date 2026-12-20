// M-mode cryptographic entropy pool, per-VM SHA-384 DRBG, and GET_ENTROPY SBI.
//
// Harvests genuine hardware entropy from RISC-V Zkr `seed` CSR (0x015) and/or
// host boot FDT `/chosen/rng-seed` (scrubbed after ingestion) to seed a
// CNSA 2.0 SHA-384 ratcheting DRBG. Never synthesizes ES16 hardware entropy
// from `rdtime` or predictable counters when no hardware entropy exists.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const dt = @import("../dt.zig");
const guest = @import("../guest.zig");
const pcore = @import("../pcore.zig");
const vcore = @import("../vcore.zig");
const sbi_core = @import("../sbi.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const interface = @import("interface").sbi;

const Sha384 = std.crypto.hash.sha2.Sha384;

pub const KEY_LEN: usize = Sha384.digest_length; // 48 bytes (384 bits).
pub const MIN_HARDWARE_SEED_BYTES: usize = 32;
pub const DTB_RNG_SEED_LEN: usize = 64;
pub const MAX_ENTROPY_BYTES: usize = interface.MAX_ENTROPY_BYTES;

pub const SEED_OPST_SHIFT: u5 = 30;
pub const SEED_OPST_MASK: u64 = 0x3;
pub const SEED_OPST_BIST: u64 = 0x0;
pub const SEED_OPST_WAIT: u64 = 0x1;
pub const SEED_OPST_ES16: u64 = 0x2;
pub const SEED_OPST_DEAD: u64 = 0x3;

pub const SEED_CSR_ES16: usize = 0x8000_0000;
pub const SEED_CSR_DEAD: usize = 0xc000_0000;
pub const SEED_ENTROPY_MASK: usize = 0xffff;

const ZKR_INIT_SAMPLES: usize = 32; // 32 * 2 bytes = 64 bytes (512 bits).
const MAX_ZKR_WAIT_SPINS: usize = 64;

const DOMAIN_INIT = "DIOSIX-DRBG-INIT-v1\x00";
const DOMAIN_DERIVE = "DIOSIX-DRBG-DERIVE-v1\x00";
const DOMAIN_OUT = "DIOSIX-DRBG-OUT-v1\x00";
const DOMAIN_RATCHET = "DIOSIX-DRBG-KEY-v1\x00";

/// Optional host-test hook returning raw Zkr `seed` CSR values (or null if
/// the simulated CPU lacks hardware Zkr).
pub var test_zkr_hook: ?*const fn () ?u64 = null;

const RootPool = struct {
    lock: atomic.SpinLock = atomic.SpinLock.init(),
    seeded: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    has_hw_zkr: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    key: [KEY_LEN]u8 = @splat(0),
    counter: u64 = 0,

    fn mixSeedLocked(
        self: *RootPool,
        label: []const u8,
        seed_bytes: []const u8,
    ) void {
        var h = Sha384.init(.{});
        h.update(DOMAIN_INIT);
        h.update(label);
        h.update(&self.key);
        h.update(seed_bytes);
        var ctr_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &ctr_buf, self.counter, .little);
        h.update(&ctr_buf);
        h.final(&self.key);
        self.counter +%= 1;
    }

    fn deriveSubkey(
        self: *RootPool,
        tag: []const u8,
        guest_id: usize,
    ) ![KEY_LEN]u8 {
        if (!self.seeded.load(.acquire)) return error.EntropyUnavailable;
        const zkr_sample = if (self.has_hw_zkr.load(.acquire))
            readHardwareZkrSample()
        else
            null;

        const prev = self.lock.lock();
        defer self.lock.unlock(prev);
        if (!self.seeded.load(.acquire)) return error.EntropyUnavailable;

        var out_key: [KEY_LEN]u8 = undefined;
        var h = Sha384.init(.{});
        h.update(DOMAIN_DERIVE);
        h.update(tag);
        h.update(&self.key);

        var meta: [24]u8 = undefined;
        std.mem.writeInt(u64, meta[0..8], self.counter, .little);
        std.mem.writeInt(u64, meta[8..16], @as(u64, guest_id), .little);
        std.mem.writeInt(u64, meta[16..24], riscv.readTime(), .little);
        h.update(&meta);
        if (zkr_sample) |s| {
            var sbuf: [2]u8 = undefined;
            std.mem.writeInt(u16, &sbuf, s, .little);
            h.update(&sbuf);
        }
        h.final(&out_key);

        // Ratchet root key immediately for forward secrecy.
        var r = Sha384.init(.{});
        r.update(DOMAIN_RATCHET);
        r.update(&self.key);
        r.update(meta[0..8]);
        r.final(&self.key);
        self.counter +%= 1;
        return out_key;
    }
};

var root_pool: RootPool = .{};

/// Per-VM isolated SHA-384 ratcheting DRBG embedded in `Guest`.
pub const GuestRng = struct {
    lock: atomic.SpinLock = atomic.SpinLock.init(),
    initialized: bool = false,
    key: [KEY_LEN]u8 = @splat(0),
    counter: u64 = 0,

    pub fn rekey(self: *GuestRng) void {
        const prev = self.lock.lock();
        defer self.lock.unlock(prev);
        std.crypto.secureZero(u8, &self.key);
        self.initialized = false;
        self.counter = 0;
    }

    pub fn scrub(self: *GuestRng) void {
        self.rekey();
    }

    pub fn fillBytes(
        self: *GuestRng,
        guest_id: usize,
        out: []u8,
    ) !void {
        if (out.len == 0) return;
        if (!isSeeded()) return error.EntropyUnavailable;

        const zkr_sample = if (root_pool.has_hw_zkr.load(.acquire))
            readHardwareZkrSample()
        else
            null;

        const prev = self.lock.lock();
        defer self.lock.unlock(prev);

        if (!self.initialized) {
            self.key = try root_pool.deriveSubkey("vm", guest_id);
            self.counter = 0;
            self.initialized = true;
        }

        var written: usize = 0;
        var block_idx: u64 = 0;
        var digest: [KEY_LEN]u8 = undefined;
        defer std.crypto.secureZero(u8, &digest);

        while (written < out.len) {
            var h = Sha384.init(.{});
            h.update(DOMAIN_OUT);
            h.update(&self.key);

            var meta: [32]u8 = undefined;
            std.mem.writeInt(u64, meta[0..8], self.counter, .little);
            std.mem.writeInt(u64, meta[8..16], block_idx, .little);
            std.mem.writeInt(u64, meta[16..24], @as(u64, guest_id), .little);
            std.mem.writeInt(u64, meta[24..32], riscv.readTime(), .little);
            h.update(&meta);
            if (zkr_sample) |s| {
                var sbuf: [2]u8 = undefined;
                std.mem.writeInt(u16, &sbuf, s, .little);
                h.update(&sbuf);
            }
            h.final(&digest);

            const chunk: usize = @min(out.len - written, 32);
            @memcpy(out[written .. written + chunk], digest[0..chunk]);
            written += chunk;
            block_idx +%= 1;
        }

        // Ratchet per-VM state for backtracking resistance.
        var r = Sha384.init(.{});
        r.update(DOMAIN_RATCHET);
        r.update(&self.key);
        var ctr_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &ctr_buf, self.counter, .little);
        r.update(&ctr_buf);
        if (zkr_sample) |s| {
            var sbuf: [2]u8 = undefined;
            std.mem.writeInt(u16, &sbuf, s, .little);
            r.update(&sbuf);
        }
        r.final(&self.key);
        self.counter +%= 1;
    }
};

fn readHardwareZkrRaw() ?u64 {
    if (comptime builtin.is_test) {
        if (test_zkr_hook) |hook| return hook();
        return null;
    }
    const pcpu = pcore.this();
    pcpu.probing_active = true;
    pcpu.probe_failed = false;
    const raw = asm volatile ("csrrw %[ret], 0x015, zero"
        : [ret] "=r" (-> usize),
    );
    pcpu.probing_active = false;
    if (pcpu.probe_failed) return null;
    return @as(u64, raw);
}

fn readHardwareZkrSample() ?u16 {
    var spins: usize = 0;
    while (spins < MAX_ZKR_WAIT_SPINS) : (spins += 1) {
        const raw = readHardwareZkrRaw() orelse return null;
        const opst = (raw >> SEED_OPST_SHIFT) & SEED_OPST_MASK;
        switch (opst) {
            SEED_OPST_ES16 => return @truncate(raw & SEED_ENTROPY_MASK),
            SEED_OPST_BIST, SEED_OPST_WAIT => std.atomic.spinLoopHint(),
            else => return null, // DEAD.
        }
    }
    return null;
}

pub fn isSeeded() bool {
    return root_pool.seeded.load(.acquire);
}

pub fn hasHardwareZkr() bool {
    return root_pool.has_hw_zkr.load(.acquire);
}

/// Resets global root entropy state for deterministic host unit tests.
pub fn resetForTest() void {
    if (!builtin.is_test) return;
    const prev = root_pool.lock.lock();
    defer root_pool.lock.unlock(prev);
    std.crypto.secureZero(u8, &root_pool.key);
    root_pool.counter = 0;
    root_pool.seeded.store(false, .release);
    root_pool.has_hw_zkr.store(false, .release);
    test_zkr_hook = null;
}

/// Seeds the root pool from an explicit hardware entropy buffer (>= 32 bytes).
pub fn seedFromHardwareBytes(seed_bytes: []const u8) bool {
    if (seed_bytes.len < MIN_HARDWARE_SEED_BYTES) return false;
    const prev = root_pool.lock.lock();
    defer root_pool.lock.unlock(prev);
    root_pool.mixSeedLocked("hw", seed_bytes);
    root_pool.seeded.store(true, .release);
    return true;
}

/// Harvests host hardware Zkr `seed` CSR entropy and/or host FDT
/// `/chosen/rng-seed` at boot. Scrubs and deletes host `/chosen/rng-seed`
/// from `device_tree` after ingestion so raw host seed never leaks to guests.
pub fn initFromHostBoot(device_tree: *dt.DeviceTree) void {
    var zkr_buf: [ZKR_INIT_SAMPLES * 2]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &zkr_buf);

    var zkr_ok = true;
    for (0..ZKR_INIT_SAMPLES) |i| {
        if (readHardwareZkrSample()) |s| {
            std.mem.writeInt(u16, zkr_buf[i * 2 ..][0..2], s, .little);
        } else {
            zkr_ok = false;
            break;
        }
    }
    if (zkr_ok) {
        const prev = root_pool.lock.lock();
        root_pool.mixSeedLocked("zkr", &zkr_buf);
        root_pool.has_hw_zkr.store(true, .release);
        root_pool.seeded.store(true, .release);
        root_pool.lock.unlock(prev);
    }

    if (device_tree.getProperty("/chosen", "rng-seed")) |prop| {
        if (prop.data) |seed_data| {
            if (seed_data.len >= MIN_HARDWARE_SEED_BYTES) {
                const prev = root_pool.lock.lock();
                root_pool.mixSeedLocked("fdt", seed_data);
                root_pool.seeded.store(true, .release);
                root_pool.lock.unlock(prev);
            }
            std.crypto.secureZero(u8, seed_data);
        }
        _ = device_tree.deleteProperty("/chosen", "rng-seed");
    } else |_| {}
}

/// Produces 64 fresh cryptographically conditioned bytes for a guest DTB
/// `/chosen/rng-seed` property. Returns false if no real hardware seed exists.
pub fn fillDtbRngSeed(guest_id: usize, out: *[DTB_RNG_SEED_LEN]u8) bool {
    var k0 = root_pool.deriveSubkey("dtb0", guest_id) catch return false;
    defer std.crypto.secureZero(u8, &k0);
    var k1 = root_pool.deriveSubkey("dtb1", guest_id) catch return false;
    defer std.crypto.secureZero(u8, &k1);
    @memcpy(out[0..32], k0[0..32]);
    @memcpy(out[32..64], k1[0..32]);
    return true;
}

/// Emulates a validated guest Zkr `seed` CSR (0x015) access.
/// Returns `ES16 | bits16` when hardware-seeded, or `DEAD` (0xc000_0000)
/// when no genuine hardware entropy source is provisioned.
pub fn readSeedCsrForGuest(g: *guest.Guest) usize {
    var sample: [2]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &sample);
    g.rng.fillBytes(g.id, &sample) catch return SEED_CSR_DEAD;
    const val: usize = std.mem.readInt(u16, &sample, .little);
    return SEED_CSR_ES16 | (val & SEED_ENTROPY_MASK);
}

/// Handles `DIOSIX.GET_ENTROPY` (FID 37): writes `len` fresh cryptographic
/// bytes (`1 ..= MAX_ENTROPY_BYTES`) from the calling VM's isolated DRBG to
/// `dst_gpa`. Fails closed with `SBI_ERR_FAILED` when unseeded.
pub fn handleGetEntropy(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    g: *guest.Guest,
    dst_gpa: usize,
    len: usize,
) void {
    if (len == 0 or len > MAX_ENTROPY_BYTES) {
        sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    _ = std.math.add(usize, dst_gpa, len) catch {
        sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };

    var buf: [MAX_ENTROPY_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    g.rng.fillBytes(g.id, buf[0..len]) catch {
        sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };
    g.space.copyToGuest(dst_gpa, buf[0..len]) catch {
        sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    sbi_core.setResult(vc, ctx, sbi_core.SBI_SUCCESS, len);
}

test "DSX-031 & DSX-011: unseeded fails closed, Zkr/FDT seeding & per-VM DRBG" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const physmem = @import("../physmem.zig");
    const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");

    riscv.initMockHardware();
    resetForTest();
    defer resetForTest();

    var phys = try physmem.initForTest(alloc, 128);
    defer phys.deinit();

    const g1 = try guest.createGuest(
        alloc,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g1.deinit();
    const g2 = try guest.createGuest(
        alloc,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g2.deinit();

    // 1. Unseeded: Zkr seed returns DEAD, DTB seed returns false, SBI fails.
    try t.expect(!isSeeded());
    try t.expectEqual(SEED_CSR_DEAD, readSeedCsrForGuest(g1));
    var dtb_seed: [DTB_RNG_SEED_LEN]u8 = @splat(0);
    try t.expect(!fillDtbRngSeed(g1.id, &dtb_seed));

    const pg = try physmem.allocPage();
    try g1.space.map(
        0x8000_0000,
        pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(pg);
    var vc1 = vcore.VirtualCore.init(0, g1, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    handleGetEntropy(&vc1, &ctx, g1, 0x8000_0000, 64);
    const err_failed: usize = @bitCast(sbi_core.SBI_ERR_FAILED);
    try t.expectEqual(err_failed, ctx[sbi_core.A0_REG]);

    // 2. Host FDT /chosen/rng-seed < 32 bytes is rejected (still unseeded).
    const tree_short = try dt.DeviceTree.init(alloc);
    defer tree_short.deinit();
    try tree_short.editProperty(
        "/chosen",
        "rng-seed",
        try dt.DeviceTreeProperty.fromBytes(alloc, "too-short-seed"),
    );
    initFromHostBoot(tree_short);
    try t.expect(!isSeeded());
    try t.expectError(
        error.NotFound,
        tree_short.getProperty("/chosen", "rng-seed"),
    );

    // 3. Host Zkr ES16 with WAIT retries seeds root pool and sets hw_zkr.
    const MockZkr = struct {
        var step: u16 = 0;
        fn read() ?u64 {
            step +%= 1;
            if ((step % 3) == 1) return (SEED_OPST_WAIT << SEED_OPST_SHIFT);
            const ent: u64 = (@as(u64, step) *% 0x9e37) & SEED_ENTROPY_MASK;
            return (SEED_OPST_ES16 << SEED_OPST_SHIFT) | ent;
        }
    };
    MockZkr.step = 0;
    test_zkr_hook = MockZkr.read;
    const tree_ok = try dt.DeviceTree.init(alloc);
    defer tree_ok.deinit();
    initFromHostBoot(tree_ok);
    try t.expect(isSeeded());
    try t.expect(hasHardwareZkr());

    // 4. Per-VM DRBG produces ES16 non-repeating outputs and distinct streams.
    const s1 = readSeedCsrForGuest(g1);
    const s2 = readSeedCsrForGuest(g1);
    try t.expectEqual(SEED_CSR_ES16, s1 & ~SEED_ENTROPY_MASK);
    try t.expectEqual(SEED_CSR_ES16, s2 & ~SEED_ENTROPY_MASK);

    var out1: [64]u8 = undefined;
    var out2: [64]u8 = undefined;
    handleGetEntropy(&vc1, &ctx, g1, 0x8000_0000, 64);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 64), ctx[sbi_core.A1_REG]);
    try g1.space.copyFromGuest(&out1, 0x8000_0000);
    try g2.rng.fillBytes(g2.id, &out2);
    try t.expect(!std.mem.eql(u8, &out1, &out2));

    // 5. Invalid lengths rejected.
    const err_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);
    handleGetEntropy(&vc1, &ctx, g1, 0x8000_0000, 0);
    try t.expectEqual(err_param, ctx[sbi_core.A0_REG]);
    handleGetEntropy(&vc1, &ctx, g1, 0x8000_0000, MAX_ENTROPY_BYTES + 1);
    try t.expectEqual(err_param, ctx[sbi_core.A0_REG]);

    // 6. DTB seed fills 64 distinct bytes per invocation.
    var d1: [DTB_RNG_SEED_LEN]u8 = undefined;
    var d2: [DTB_RNG_SEED_LEN]u8 = undefined;
    try t.expect(fillDtbRngSeed(1, &d1));
    try t.expect(fillDtbRngSeed(1, &d2));
    try t.expect(!std.mem.eql(u8, &d1, &d2));
}
