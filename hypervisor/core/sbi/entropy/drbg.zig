// Parameterized M-mode root entropy pool and per-VM ratcheting DRBG.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const KEY_LEN: usize = std.crypto.hash.sha2.Sha384.digest_length;
pub const MIN_HARDWARE_SEED_BYTES: usize = 32;
pub const DTB_RNG_SEED_LEN: usize = 64;

pub const DOMAIN_INIT = "DIOSIX-DRBG-INIT-v1\x00";
pub const DOMAIN_DERIVE = "DIOSIX-DRBG-DERIVE-v1\x00";
pub const DOMAIN_OUT = "DIOSIX-DRBG-OUT-v1\x00";
pub const DOMAIN_RATCHET = "DIOSIX-DRBG-KEY-v1\x00";

inline fn putLe16(dst: *[2]u8, v: u16) void {
    dst[0] = @truncate(v);
    dst[1] = @truncate(v >> 8);
}

inline fn putLe64(dst: *[8]u8, v: u64) void {
    inline for (0..8) |i| dst[i] = @truncate(v >> @intCast(i * 8));
}

/// Parameterized root entropy pool enabling formal CBMC verification of
/// domain separation, lock discipline, forward-secrecy ratcheting, and
/// fail-closed unseeded behavior.
pub fn RootPoolWith(comptime Ops: type) type {
    return struct {
        const Self = @This();

        lock: Ops.Lock = Ops.Lock.init(),
        seeded: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        has_hw_zkr: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        key: [KEY_LEN]u8 = @splat(0),
        counter: u64 = 0,

        pub fn isSeeded(self: *const Self) bool {
            return self.seeded.load(.acquire);
        }

        pub fn hasHardwareZkr(self: *const Self) bool {
            return self.has_hw_zkr.load(.acquire);
        }

        pub fn mixSeedLocked(
            self: *Self,
            label: []const u8,
            seed_bytes: []const u8,
        ) void {
            var h = Ops.Hasher.init(.{});
            h.update(DOMAIN_INIT);
            h.update(label);
            h.update(&self.key);
            h.update(seed_bytes);
            var ctr_buf: [8]u8 = undefined;
            defer Ops.zeroBytes(&ctr_buf);
            putLe64(&ctr_buf, self.counter);
            h.update(&ctr_buf);
            h.final(&self.key);
            self.counter +%= 1;
        }

        pub fn seedFromHardwareBytes(
            self: *Self,
            seed_bytes: []const u8,
        ) bool {
            if (seed_bytes.len < MIN_HARDWARE_SEED_BYTES) return false;
            const prev = self.lock.lock();
            defer self.lock.unlock(prev);
            self.mixSeedLocked("hw", seed_bytes);
            self.seeded.store(true, .release);
            return true;
        }

        pub fn deriveSubkey(
            self: *Self,
            tag: []const u8,
            guest_id: usize,
        ) ![KEY_LEN]u8 {
            if (!self.seeded.load(.acquire)) return error.EntropyUnavailable;
            const zkr_sample = if (self.has_hw_zkr.load(.acquire))
                Ops.readZkrSample()
            else
                null;

            const prev = self.lock.lock();
            defer self.lock.unlock(prev);
            if (!self.seeded.load(.acquire)) return error.EntropyUnavailable;

            var out_key: [KEY_LEN]u8 = undefined;
            var h = Ops.Hasher.init(.{});
            h.update(DOMAIN_DERIVE);
            h.update(tag);
            h.update(&self.key);

            var meta: [24]u8 = undefined;
            defer Ops.zeroBytes(&meta);
            putLe64(meta[0..8], self.counter);
            putLe64(meta[8..16], @as(u64, guest_id));
            putLe64(meta[16..24], Ops.readTime());
            h.update(&meta);
            if (zkr_sample) |s| {
                var sbuf: [2]u8 = undefined;
                defer Ops.zeroBytes(&sbuf);
                putLe16(&sbuf, s);
                h.update(&sbuf);
            }
            h.final(&out_key);

            // Ratchet root key immediately for forward secrecy.
            var r = Ops.Hasher.init(.{});
            r.update(DOMAIN_RATCHET);
            r.update(&self.key);
            r.update(meta[0..8]);
            r.final(&self.key);
            self.counter +%= 1;
            return out_key;
        }

        pub fn initFromHostBootWith(
            self: *Self,
            comptime zkr_samples: usize,
            comptime DtOps: type,
            device_tree: DtOps.TreePtr,
        ) void {
            var zkr_buf: [zkr_samples * 2]u8 = @splat(0);
            defer Ops.zeroBytes(&zkr_buf);

            var zkr_ok = true;
            for (0..zkr_samples) |i| {
                if (Ops.readZkrSample()) |s| {
                    putLe16(zkr_buf[i * 2 ..][0..2], s);
                } else {
                    zkr_ok = false;
                    break;
                }
            }
            if (zkr_ok) {
                const prev = self.lock.lock();
                self.mixSeedLocked("zkr", &zkr_buf);
                self.has_hw_zkr.store(true, .release);
                self.seeded.store(true, .release);
                self.lock.unlock(prev);
            }

            if (DtOps.getRngSeedSlice(device_tree)) |seed_data| {
                if (seed_data.len >= MIN_HARDWARE_SEED_BYTES) {
                    const prev = self.lock.lock();
                    self.mixSeedLocked("fdt", seed_data);
                    self.seeded.store(true, .release);
                    self.lock.unlock(prev);
                }
                Ops.zeroBytes(seed_data);
                DtOps.deleteRngSeedProp(device_tree);
            } else if (DtOps.hasRngSeedProp(device_tree)) {
                DtOps.deleteRngSeedProp(device_tree);
            }
        }

        pub fn fillDtbRngSeed(
            self: *Self,
            guest_id: usize,
            out: *[DTB_RNG_SEED_LEN]u8,
        ) bool {
            var k0 = self.deriveSubkey("dtb0", guest_id) catch return false;
            defer Ops.zeroBytes(&k0);
            var k1 = self.deriveSubkey("dtb1", guest_id) catch return false;
            defer Ops.zeroBytes(&k1);
            @memmove(out[0..32], k0[0..32]);
            @memmove(out[32..64], k1[0..32]);
            return true;
        }
    };
}

/// Parameterized per-VM isolated ratcheting DRBG.
pub fn GuestRngWith(comptime Ops: type, comptime Pool: type) type {
    return struct {
        const Self = @This();

        lock: Ops.Lock = Ops.Lock.init(),
        initialized: bool = false,
        key: [KEY_LEN]u8 = @splat(0),
        counter: u64 = 0,

        pub fn rekey(self: *Self) void {
            const prev = self.lock.lock();
            defer self.lock.unlock(prev);
            Ops.zeroBytes(&self.key);
            self.initialized = false;
            self.counter = 0;
        }

        pub fn scrub(self: *Self) void {
            self.rekey();
        }

        pub fn fillBytesFrom(
            self: *Self,
            pool: *Pool,
            guest_id: usize,
            out: []u8,
        ) !void {
            if (out.len == 0) return;
            if (!pool.isSeeded()) return error.EntropyUnavailable;

            const zkr_sample = if (pool.hasHardwareZkr())
                Ops.readZkrSample()
            else
                null;

            const prev = self.lock.lock();
            defer self.lock.unlock(prev);

            if (!self.initialized) {
                self.key = try pool.deriveSubkey("vm", guest_id);
                self.counter = 0;
                self.initialized = true;
            }

            var written: usize = 0;
            var block_idx: u64 = 0;
            var digest: [KEY_LEN]u8 = undefined;
            defer Ops.zeroBytes(&digest);

            while (written < out.len) {
                var h = Ops.Hasher.init(.{});
                h.update(DOMAIN_OUT);
                h.update(&self.key);

                var meta: [32]u8 = undefined;
                defer Ops.zeroBytes(&meta);
                putLe64(meta[0..8], self.counter);
                putLe64(meta[8..16], block_idx);
                putLe64(meta[16..24], @as(u64, guest_id));
                putLe64(meta[24..32], Ops.readTime());
                h.update(&meta);
                if (zkr_sample) |s| {
                    var sbuf: [2]u8 = undefined;
                    defer Ops.zeroBytes(&sbuf);
                    putLe16(&sbuf, s);
                    h.update(&sbuf);
                }
                h.final(&digest);

                const chunk: usize = @min(out.len - written, 32);
                @memmove(out[written .. written + chunk], digest[0..chunk]);
                written += chunk;
                block_idx +%= 1;
            }

            // Ratchet per-VM state for backtracking resistance.
            var r = Ops.Hasher.init(.{});
            r.update(DOMAIN_RATCHET);
            r.update(&self.key);
            var ctr_buf: [8]u8 = undefined;
            defer Ops.zeroBytes(&ctr_buf);
            putLe64(&ctr_buf, self.counter);
            r.update(&ctr_buf);
            if (zkr_sample) |s| {
                var sbuf: [2]u8 = undefined;
                defer Ops.zeroBytes(&sbuf);
                putLe16(&sbuf, s);
                r.update(&sbuf);
            }
            r.final(&self.key);
            self.counter +%= 1;
        }
    };
}
