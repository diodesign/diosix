// Formal verification proofs for Zkr sampling, boot entropy harvesting,
// emulated `seed` CSR, and `DIOSIX.GET_ENTROPY`
// (`hypervisor/core/sbi/entropy.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const sbi = hv.sbi;
const entropy = hv.sbi_entropy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const ZkrMock = struct {
    var seq: [4]u64 = @splat(0);
    var present: [4]bool = @splat(false);
    var idx: usize = 0;
    var spins: u8 = 0;

    pub fn readZkrRaw() ?u64 {
        if (idx >= seq.len) return null;
        const i = idx;
        idx += 1;
        return if (present[i]) seq[i] else null;
    }
    pub fn spinHint() void {
        spins += 1;
    }
};

const MockLock = struct {
    depth: i8 = 0,
    pub fn init() MockLock {
        return .{};
    }
    pub fn lock(self: *MockLock) u8 {
        ziguard.assert(self.depth == 0, "INV-ENT-001: non-reentrant lock");
        self.depth += 1;
        return 1;
    }
    pub fn unlock(self: *MockLock, tok: u8) void {
        ziguard.assert(
            tok == 1 and self.depth == 1,
            "INV-ENT-001: balanced unlock",
        );
        self.depth -= 1;
    }
};

const FastHasher = struct {
    acc: [entropy.KEY_LEN]u8 = @splat(0),
    pos: usize = 0,
    pub fn init(_: anytype) FastHasher {
        return .{};
    }
    pub fn update(self: *FastHasher, data: []const u8) void {
        var i: usize = 0;
        while (i + 8 <= data.len) : (i += 8) {
            const k = (self.pos / 8) % (entropy.KEY_LEN / 8);
            self.acc[k * 8] ^= data[i] ^ data[i + 7];
            self.pos += 8;
        }
        while (i < data.len) : (i += 1) {
            const idx = self.pos % entropy.KEY_LEN;
            self.acc[idx] = (self.acc[idx] ^ data[i]) +% 1;
            self.pos += 1;
        }
    }
    pub fn final(self: *FastHasher, out: *[entropy.KEY_LEN]u8) void {
        out.* = self.acc;
    }
};

var boot_zkr_ok: bool = false;
var boot_zkr_calls: u8 = 0;

const BootPoolOps = struct {
    pub const Lock = MockLock;
    pub const Hasher = FastHasher;
    pub fn readZkrSample() ?u16 {
        boot_zkr_calls += 1;
        if (!boot_zkr_ok) return null;
        return 0x1234 +% @as(u16, boot_zkr_calls);
    }
    pub fn readTime() u64 {
        return 42;
    }
    pub fn zeroBytes(buf: []u8) void {
        @memset(buf, 0);
    }
};

const MockDt = struct {
    has_prop: bool = false,
    has_data: bool = false,
    seed_len: usize = 0,
    seed_buf: [40]u8 = @splat(0xaa),
    deleted: bool = false,
};

const MockDtOps = struct {
    pub const TreePtr = *MockDt;
    pub fn getRngSeedSlice(tree: *MockDt) ?[]u8 {
        if (!tree.has_prop or !tree.has_data) return null;
        return tree.seed_buf[0..tree.seed_len];
    }
    pub fn hasRngSeedProp(tree: *MockDt) bool {
        return tree.has_prop;
    }
    pub fn deleteRngSeedProp(tree: *MockDt) void {
        tree.deleted = true;
    }
};

const SbiState = struct {
    fail_fill: bool = false,
    fail_copy: bool = false,
    sample_b0: u8 = 0,
    sample_b1: u8 = 0,
    fill_calls: u8 = 0,
    fill_len: usize = 0,
    copy_calls: u8 = 0,
    copy_gpa: usize = 0,
    copy_len: usize = 0,
    copy_first: u8 = 0,
    zero_calls: u8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var sbi_st: SbiState = .{};

const MockSbiEntropyOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn setResult(_: u8, _: u8, err: isize, val: usize) void {
        sbi_st.replied = true;
        sbi_st.reply_err = err;
        sbi_st.reply_val = val;
    }
    pub fn fillGuestEntropy(g: u8, out: []u8) anyerror!void {
        ziguard.assert(g == 1, "INV-ENT-002: fill on caller");
        sbi_st.fill_calls += 1;
        sbi_st.fill_len = out.len;
        if (sbi_st.fail_fill) return error.EntropyUnavailable;
        if (out.len > 0) out[0] = sbi_st.sample_b0;
        if (out.len > 1) out[1] = sbi_st.sample_b1;
    }
    pub fn copyToGuest(g: u8, gpa: usize, src: []const u8) anyerror!void {
        ziguard.assert(g == 1, "INV-ENT-002: copy on caller");
        sbi_st.copy_calls += 1;
        sbi_st.copy_gpa = gpa;
        sbi_st.copy_len = src.len;
        if (src.len > 0) sbi_st.copy_first = src[0];
        if (st_copy_fail: {
            break :st_copy_fail sbi_st.fail_copy;
        }) return error.Fault;
    }
    pub fn zeroBytes(buf: []u8) void {
        @memset(buf, 0);
        sbi_st.zero_calls += 1;
    }
};

pub export fn proof_entropy_zkr_boot_csr_and_sbi() void {
    // Part A: `readHardwareZkrSampleWith` BIST/WAIT/ES16/DEAD/exhaustion.
    for (0..4) |i| {
        ZkrMock.present[i] = ziguard.any(bool);
        const opst: u64 = ziguard.anyRange(u64, 0, 3);
        const bits: u64 = ziguard.any(u16);
        ZkrMock.seq[i] = (opst << entropy.SEED_OPST_SHIFT) | bits;
    }
    ZkrMock.idx = 0;
    ZkrMock.spins = 0;
    const sample = entropy.readHardwareZkrSampleWith(ZkrMock, 4);

    var exp_sample: ?u16 = null;
    for (0..4) |i| {
        if (!ZkrMock.present[i]) break;
        const opst = (ZkrMock.seq[i] >> entropy.SEED_OPST_SHIFT) &
            entropy.SEED_OPST_MASK;
        if (opst == entropy.SEED_OPST_ES16) {
            exp_sample = @truncate(ZkrMock.seq[i] & entropy.SEED_ENTROPY_MASK);
            break;
        } else if (opst == entropy.SEED_OPST_DEAD) {
            break;
        }
    }
    ziguard.assert(
        sample == exp_sample,
        "INV-ENT-001: Zkr sampler matches BIST/WAIT/ES16/DEAD spec",
    );

    // Part B: `seedFromHardwareBytes` minimum 32-byte threshold & boot scrub.
    var pool = entropy.RootPoolWith(BootPoolOps){};
    var hw_buf: [36]u8 = @splat(0x55);
    const hw_len = ziguard.anyRange(usize, 0, 36);
    const ok_hw = pool.seedFromHardwareBytes(hw_buf[0..hw_len]);
    ziguard.assert(
        ok_hw == (hw_len >= entropy.MIN_HARDWARE_SEED_BYTES) and
            pool.isSeeded() == ok_hw and pool.lock.depth == 0,
        "INV-ENT-002: hardware seed requires >= 32 bytes",
    );

    var bpool = entropy.RootPoolWith(BootPoolOps){};
    boot_zkr_ok = ziguard.any(bool);
    boot_zkr_calls = 0;
    const fdt_len: usize = switch (ziguard.anyRange(u8, 0, 2)) {
        0 => 0,
        1 => 16,
        else => 32,
    };
    var mdt = MockDt{
        .has_prop = ziguard.any(bool),
        .has_data = ziguard.any(bool),
        .seed_len = fdt_len,
    };
    bpool.initFromHostBootWith(2, MockDtOps, &mdt);
    const fdt_valid = mdt.has_prop and mdt.has_data and
        fdt_len >= entropy.MIN_HARDWARE_SEED_BYTES;
    ziguard.assert(
        bpool.hasHardwareZkr() == boot_zkr_ok and
            bpool.isSeeded() == (boot_zkr_ok or fdt_valid) and
            bpool.lock.depth == 0,
        "INV-ENT-002: boot seeding requires real Zkr or >=32B FDT seed",
    );
    if (mdt.has_prop) {
        ziguard.assert(
            mdt.deleted,
            "INV-ENT-002: /chosen/rng-seed always deleted after boot harvest",
        );
        if (mdt.has_data and fdt_len > 0) {
            ziguard.assert(
                mdt.seed_buf[0] == 0 and mdt.seed_buf[fdt_len - 1] == 0,
                "INV-ENT-002: raw host FDT seed bytes always zeroized",
            );
        }
    }

    // Part C: `readSeedCsrWith` ES16 vs DEAD fail-closed encoding.
    const csr_fail = ziguard.any(bool);
    const b0 = ziguard.any(u8);
    const b1 = ziguard.any(u8);
    sbi_st = .{ .fail_fill = csr_fail, .sample_b0 = b0, .sample_b1 = b1 };
    const csr_val = entropy.readSeedCsrWith(MockSbiEntropyOps, 1);
    ziguard.assert(
        sbi_st.zero_calls == 1,
        "INV-ENT-003: readSeedCsrWith always zeroizes sample buffer",
    );
    if (csr_fail) {
        ziguard.assert(
            csr_val == entropy.SEED_CSR_DEAD,
            "INV-ENT-003: unseeded guest Zkr CSR returns DEAD",
        );
    } else {
        const exp_u16: usize = @as(usize, b0) | (@as(usize, b1) << 8);
        ziguard.assert(
            csr_val == (entropy.SEED_CSR_ES16 | exp_u16),
            "INV-ENT-003: seeded guest Zkr CSR returns ES16 | bits16",
        );
    }

    // Part D: `handleGetEntropyWith` bounds, null/overflow GPA & fail-closed.
    const dst_gpa = ziguard.any(usize);
    const req_len: usize = switch (ziguard.anyRange(u8, 0, 3)) {
        0 => 0,
        1 => 16,
        2 => entropy.MAX_ENTROPY_BYTES,
        else => entropy.MAX_ENTROPY_BYTES + 1,
    };
    const f_fill = ziguard.any(bool);
    const f_copy = ziguard.any(bool);
    sbi_st = .{
        .fail_fill = f_fill,
        .fail_copy = f_copy,
        .sample_b0 = b0,
        .sample_b1 = b1,
    };
    entropy.handleGetEntropyWith(MockSbiEntropyOps, 1, 1, 1, dst_gpa, req_len);
    const bad_len = req_len == 0 or req_len > entropy.MAX_ENTROPY_BYTES;
    const bad_gpa = dst_gpa == 0 or
        (std.math.add(usize, dst_gpa, req_len) == error.Overflow);

    ziguard.assert(
        sbi_st.replied and (sbi_st.fill_calls == 0 or sbi_st.zero_calls == 1),
        "INV-ENT-004: GET_ENTROPY replies and zeroizes stack buffer",
    );
    if (bad_len) {
        ziguard.assert(
            sbi_st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                sbi_st.fill_calls == 0 and sbi_st.copy_calls == 0,
            "INV-ENT-004: bad len rejected before DRBG consumption",
        );
    } else if (bad_gpa) {
        ziguard.assert(
            sbi_st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                sbi_st.fill_calls == 0 and sbi_st.copy_calls == 0,
            "INV-ENT-004: null/overflow GPA rejected before DRBG consumption",
        );
    } else if (f_fill) {
        ziguard.assert(
            sbi_st.reply_err == sbi.SBI_ERR_FAILED and
                sbi_st.fill_calls == 1 and sbi_st.copy_calls == 0,
            "INV-ENT-004: unseeded DRBG returns FAILED without copy",
        );
    } else if (f_copy) {
        ziguard.assert(
            sbi_st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                sbi_st.copy_calls == 1,
            "INV-ENT-004: copy fault returns INVALID_ADDRESS",
        );
    } else {
        ziguard.assert(
            sbi_st.reply_err == sbi.SBI_SUCCESS and
                sbi_st.reply_val == req_len and sbi_st.copy_calls == 1 and
                sbi_st.copy_gpa == dst_gpa and sbi_st.copy_len == req_len and
                sbi_st.copy_first == b0,
            "INV-ENT-004: valid GET_ENTROPY forwards exact bytes and length",
        );
    }

    ziguard.cover(sample != null and ZkrMock.spins > 0);
    ziguard.cover(mdt.has_prop and mdt.has_data and fdt_len == 16);
    ziguard.cover(!bad_len and bad_gpa);
    ziguard.cover(!bad_len and !bad_gpa and !f_fill and !f_copy);
}
