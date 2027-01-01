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
pub const drbg = @import("entropy/drbg.zig");

const Sha384 = std.crypto.hash.sha2.Sha384;

pub const KEY_LEN: usize = drbg.KEY_LEN;
pub const MIN_HARDWARE_SEED_BYTES: usize = drbg.MIN_HARDWARE_SEED_BYTES;
pub const DTB_RNG_SEED_LEN: usize = drbg.DTB_RNG_SEED_LEN;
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

pub const ZKR_INIT_SAMPLES: usize = 32; // 32 * 2 bytes = 64 bytes (512 bits).
pub const MAX_ZKR_WAIT_SPINS: usize = 64;

pub const DOMAIN_INIT = drbg.DOMAIN_INIT;
pub const DOMAIN_DERIVE = drbg.DOMAIN_DERIVE;
pub const DOMAIN_OUT = drbg.DOMAIN_OUT;
pub const DOMAIN_RATCHET = drbg.DOMAIN_RATCHET;
pub const RootPoolWith = drbg.RootPoolWith;
pub const GuestRngWith = drbg.GuestRngWith;

/// Optional host-test hook returning raw Zkr `seed` CSR values (or null if
/// the simulated CPU lacks hardware Zkr).
pub var test_zkr_hook: ?*const fn () ?u64 = null;

/// Reads a single 16-bit hardware entropy sample from the Zkr `seed` CSR,
/// retrying BIST/WAIT up to `max_spins` and failing closed on DEAD or fault.
pub fn readHardwareZkrSampleWith(
    comptime Ops: type,
    comptime max_spins: usize,
) ?u16 {
    var spins: usize = 0;
    while (spins < max_spins) : (spins += 1) {
        const raw = Ops.readZkrRaw() orelse return null;
        const opst = (raw >> SEED_OPST_SHIFT) & SEED_OPST_MASK;
        switch (opst) {
            SEED_OPST_ES16 => return @truncate(raw & SEED_ENTROPY_MASK),
            SEED_OPST_BIST, SEED_OPST_WAIT => Ops.spinHint(),
            else => return null, // DEAD.
        }
    }
    return null;
}

/// Emulates a validated guest Zkr `seed` CSR (0x015) access parameterized over
/// runtime ops.
pub fn readSeedCsrWith(comptime Ops: type, g: Ops.GuestPtr) usize {
    var sample: [2]u8 = @splat(0);
    defer Ops.zeroBytes(&sample);
    Ops.fillGuestEntropy(g, &sample) catch return SEED_CSR_DEAD;
    const val: usize = std.mem.readInt(u16, &sample, .little);
    return SEED_CSR_ES16 | (val & SEED_ENTROPY_MASK);
}

/// Handles `DIOSIX.GET_ENTROPY` (FID 37) parameterized over runtime ops.
pub fn handleGetEntropyWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    dst_gpa: usize,
    len: usize,
) void {
    if (len == 0 or len > MAX_ENTROPY_BYTES) {
        Ops.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (dst_gpa == 0) {
        Ops.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }
    _ = std.math.add(usize, dst_gpa, len) catch {
        Ops.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };

    var buf: [MAX_ENTROPY_BYTES]u8 = undefined;
    defer Ops.zeroBytes(&buf);
    Ops.fillGuestEntropy(g, buf[0..len]) catch {
        Ops.setResult(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };
    Ops.copyToGuest(g, dst_gpa, buf[0..len]) catch {
        Ops.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    Ops.setResult(vc, ctx, sbi_core.SBI_SUCCESS, len);
}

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

const NativeZkrOps = struct {
    pub const readZkrRaw = readHardwareZkrRaw;
    pub fn spinHint() void {
        std.atomic.spinLoopHint();
    }
};

fn readHardwareZkrSample() ?u16 {
    return readHardwareZkrSampleWith(NativeZkrOps, MAX_ZKR_WAIT_SPINS);
}

const NativeEntropyOps = struct {
    pub const Lock = atomic.SpinLock;
    pub const Hasher = Sha384;
    pub const readZkrSample = readHardwareZkrSample;
    pub const readTime = riscv.readTime;
    pub fn zeroBytes(buf: []u8) void {
        std.crypto.secureZero(u8, buf);
    }
};

const NativeDtOps = struct {
    pub const TreePtr = *dt.DeviceTree;
    pub fn getRngSeedSlice(tree: TreePtr) ?[]u8 {
        const prop = tree.getProperty("/chosen", "rng-seed") catch return null;
        return prop.data;
    }
    pub fn hasRngSeedProp(tree: TreePtr) bool {
        _ = tree.getProperty("/chosen", "rng-seed") catch return false;
        return true;
    }
    pub fn deleteRngSeedProp(tree: TreePtr) void {
        _ = tree.deleteProperty("/chosen", "rng-seed");
    }
};

const RootPool = RootPoolWith(NativeEntropyOps);
var root_pool: RootPool = .{};

/// Per-VM isolated SHA-384 ratcheting DRBG embedded in `Guest`.
pub const GuestRng = struct {
    inner: GuestRngWith(NativeEntropyOps, RootPool) = .{},

    pub fn rekey(self: *GuestRng) void {
        self.inner.rekey();
    }

    pub fn scrub(self: *GuestRng) void {
        self.inner.scrub();
    }

    pub fn fillBytes(self: *GuestRng, guest_id: usize, out: []u8) !void {
        return self.inner.fillBytesFrom(&root_pool, guest_id, out);
    }
};

const NativeSbiEntropyOps = struct {
    pub const VCorePtr = *vcore.VirtualCore;
    pub const CtxPtr = *riscv.ThreadContext;
    pub const GuestPtr = *guest.Guest;

    pub const setResult = sbi_core.setResult;
    pub fn fillGuestEntropy(g: GuestPtr, out: []u8) anyerror!void {
        return g.rng.fillBytes(g.id, out);
    }
    pub fn copyToGuest(
        g: GuestPtr,
        dst_gpa: usize,
        src: []const u8,
    ) anyerror!void {
        return g.space.copyToGuest(dst_gpa, src);
    }
    pub fn zeroBytes(buf: []u8) void {
        std.crypto.secureZero(u8, buf);
    }
};

pub fn isSeeded() bool {
    return root_pool.isSeeded();
}

pub fn hasHardwareZkr() bool {
    return root_pool.hasHardwareZkr();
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
    return root_pool.seedFromHardwareBytes(seed_bytes);
}

/// Harvests host hardware Zkr `seed` CSR entropy and/or host FDT
/// `/chosen/rng-seed` at boot. Scrubs and deletes host `/chosen/rng-seed`
/// from `device_tree` after ingestion so raw host seed never leaks to guests.
pub fn initFromHostBoot(device_tree: *dt.DeviceTree) void {
    root_pool.initFromHostBootWith(
        ZKR_INIT_SAMPLES,
        NativeDtOps,
        device_tree,
    );
}

/// Produces 64 fresh cryptographically conditioned bytes for a guest DTB
/// `/chosen/rng-seed` property. Returns false if no real hardware seed exists.
pub fn fillDtbRngSeed(guest_id: usize, out: *[DTB_RNG_SEED_LEN]u8) bool {
    return root_pool.fillDtbRngSeed(guest_id, out);
}

/// Emulates a validated guest Zkr `seed` CSR (0x015) access.
/// Returns `ES16 | bits16` when hardware-seeded, or `DEAD` (0xc000_0000)
/// when no genuine hardware entropy source is provisioned.
pub fn readSeedCsrForGuest(g: *guest.Guest) usize {
    return readSeedCsrWith(NativeSbiEntropyOps, g);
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
    handleGetEntropyWith(NativeSbiEntropyOps, vc, ctx, g, dst_gpa, len);
}

test "sbi/entropy tests" {
    _ = @import("entropy/tests.zig");
    std.testing.refAllDecls(@This());
}
