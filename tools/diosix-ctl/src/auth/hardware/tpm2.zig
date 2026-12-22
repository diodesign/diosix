// TPM 2.0 Command Marshaling, Looping GetRandom, and Sealed Data Support.
//
// Communicates directly with `/dev/tpmrm0` / `/dev/tpm0` using TPM 2.0
// marshaled packets for `TPM2_GetRandom`, `TPM2_CreatePrimary` (ECC P-256
// SRK under `TPM_RH_OWNER`), `TPM2_Create` (keyedhash sealed object),
// `TPM2_Load`, `TPM2_Unseal`, and `TPM2_FlushContext` (DSX-116).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const tpm2_seal = @import("tpm2_seal.zig");

pub const isTpmSealedBlob = tpm2_seal.isTpmSealedBlob;
pub const sealSeedToTpm2File = tpm2_seal.sealSeedToTpm2File;
pub const unsealSeedFromTpm2Blob = tpm2_seal.unsealSeedFromTpm2Blob;

pub const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub const TPM_ST_SESSIONS: u16 = 0x8002;
pub const TPM_RH_OWNER: u32 = 0x4000_0001;
pub const TPM_RS_PW: u32 = 0x4000_0009;
pub const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
pub const TPM_CC_CREATE: u32 = 0x0000_0153;
pub const TPM_CC_LOAD: u32 = 0x0000_0157;
pub const TPM_CC_UNSEAL: u32 = 0x0000_015e;
pub const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub const TPM_CC_GET_RANDOM: u32 = 0x0000_017b;
pub const TPM_RC_SUCCESS: u32 = 0x0000_0000;

pub const TPM_ALG_KEYEDHASH: u16 = 0x0008;
pub const TPM_ALG_SHA256: u16 = 0x000b;
pub const TPM_ALG_NULL: u16 = 0x0010;
pub const TPM_ALG_ECC: u16 = 0x0023;
pub const TPM_ALG_AES: u16 = 0x0006;
pub const TPM_ALG_CFB: u16 = 0x0043;
pub const TPM_ECC_NIST_P256: u16 = 0x0003;

pub const TPM_CMD_GET_RANDOM_LEN: usize = 12;
pub const TPM_RESP_MIN_LEN: usize = 12;
pub const TPM_RESP_BUF_LEN: usize = 4096;
pub const MAX_GET_RANDOM_CALLS: usize = 8;
pub const SEED_BYTES: usize = 32;
const MAX_SEALED_PART_BYTES: usize = 1024;

// ECC P-256 SRK attributes: fixedTPM | fixedParent | sensitiveDataOrigin |
// userWithAuth | noDA | restricted | decrypt.
const SRK_ATTRS: u32 = 0x0003_0472;
// Sealed keyedhash attributes: fixedTPM | fixedParent | userWithAuth.
const SEALED_ATTRS: u32 = 0x0000_0052;

const BufWriter = struct {
    buf: []u8,
    pos: usize = 0,

    fn writeU8(self: *BufWriter, v: u8) !void {
        if (self.pos + 1 > self.buf.len) return error.BufferTooSmall;
        self.buf[self.pos] = v;
        self.pos += 1;
    }

    fn writeU16(self: *BufWriter, v: u16) !void {
        if (self.pos + 2 > self.buf.len) return error.BufferTooSmall;
        std.mem.writeInt(u16, self.buf[self.pos..][0..2], v, .big);
        self.pos += 2;
    }

    fn writeU32(self: *BufWriter, v: u32) !void {
        if (self.pos + 4 > self.buf.len) return error.BufferTooSmall;
        std.mem.writeInt(u32, self.buf[self.pos..][0..4], v, .big);
        self.pos += 4;
    }

    fn writeSlice(self: *BufWriter, s: []const u8) !void {
        if (self.pos + s.len > self.buf.len) return error.BufferTooSmall;
        @memcpy(self.buf[self.pos .. self.pos + s.len], s);
        self.pos += s.len;
    }

    fn write2B(self: *BufWriter, s: []const u8) !void {
        if (s.len > std.math.maxInt(u16)) return error.BufferTooSmall;
        try self.writeU16(@intCast(s.len));
        try self.writeSlice(s);
    }

    fn writeEmptyPwSession(self: *BufWriter) !void {
        // authorizationSize = 9: handle(4) + nonce(2) + attrs(1) + hmac(2)
        try self.writeU32(9);
        try self.writeU32(TPM_RS_PW);
        try self.writeU16(0);
        try self.writeU8(0);
        try self.writeU16(0);
    }

    fn finalizeHeader(self: *BufWriter, tag: u16, cc: u32) []const u8 {
        std.mem.writeInt(u16, self.buf[0..2], tag, .big);
        std.mem.writeInt(u32, self.buf[2..6], @intCast(self.pos), .big);
        std.mem.writeInt(u32, self.buf[6..10], cc, .big);
        return self.buf[0..self.pos];
    }
};

fn read2B(data: []const u8, off: *usize) ?[]const u8 {
    if (off.* + 2 > data.len) return null;
    const sz = std.mem.readInt(u16, data[off.*..][0..2], .big);
    off.* += 2;
    if (off.* + sz > data.len) return null;
    const out = data[off.* .. off.* + sz];
    off.* += sz;
    return out;
}

pub fn buildTpm2GetRandomCmd(bytes_requested: u16) [TPM_CMD_GET_RANDOM_LEN]u8 {
    var cmd: [TPM_CMD_GET_RANDOM_LEN]u8 = undefined;
    std.mem.writeInt(u16, cmd[0..2], TPM_ST_NO_SESSIONS, .big);
    std.mem.writeInt(u32, cmd[2..6], TPM_CMD_GET_RANDOM_LEN, .big);
    std.mem.writeInt(u32, cmd[6..10], TPM_CC_GET_RANDOM, .big);
    std.mem.writeInt(u16, cmd[10..12], bytes_requested, .big);
    return cmd;
}

pub fn parseTpm2GetRandomResp(resp: []const u8) ?[]const u8 {
    if (resp.len < TPM_RESP_MIN_LEN) return null;
    const tag = std.mem.readInt(u16, resp[0..2], .big);
    const total_sz = std.mem.readInt(u32, resp[2..6], .big);
    const rc = std.mem.readInt(u32, resp[6..10], .big);
    if (tag != TPM_ST_NO_SESSIONS or rc != TPM_RC_SUCCESS) return null;
    if (total_sz < TPM_RESP_MIN_LEN or total_sz > resp.len) return null;
    const digest_len = std.mem.readInt(u16, resp[10..12], .big);
    if (12 + @as(usize, digest_len) > total_sz) return null;
    return resp[12 .. 12 + digest_len];
}

pub fn isUsableTpmRandom(rnd: []const u8) bool {
    if (rnd.len == 0) return false;
    return !std.mem.allEqual(u8, rnd, rnd[0]);
}

/// Loops `fetch_chunk` up to `MAX_GET_RANDOM_CALLS` times until all bytes of
/// `out` are filled. Fails closed on 0-byte, oversized, or constant-byte reads.
pub fn collectTpm2RandomBytes(
    out: []u8,
    ctx: anytype,
    comptime fetch_chunk: fn (@TypeOf(ctx), u16, []u8) ?usize,
) bool {
    var got: usize = 0;
    var calls: usize = 0;
    while (got < out.len and calls < MAX_GET_RANDOM_CALLS) : (calls += 1) {
        const rem = out.len - got;
        const req: u16 = @intCast(@min(rem, 32));
        const n = fetch_chunk(ctx, req, out[got..]) orelse return false;
        if (n == 0 or n > rem) return false;
        got += n;
    }
    if (got != out.len) return false;
    return isUsableTpmRandom(out);
}

pub fn transactTpmFd(fd: i32, cmd: []const u8, resp_buf: []u8) ?[]const u8 {
    var written: usize = 0;
    while (written < cmd.len) {
        const w_rc = linux.write(fd, cmd.ptr + written, cmd.len - written);
        const w_s: isize = @bitCast(w_rc);
        if (w_s < 0) {
            if (linux.errno(w_rc) == .INTR) continue;
            return null;
        }
        if (w_s == 0) return null;
        written += @intCast(w_s);
    }
    var r_s: isize = -1;
    while (true) {
        const r_rc = linux.read(fd, resp_buf.ptr, resp_buf.len);
        r_s = @bitCast(r_rc);
        if (r_s < 0 and linux.errno(r_rc) == .INTR) continue;
        break;
    }
    if (r_s < 10) return null;
    const r_len: usize = @intCast(r_s);
    const total_sz = std.mem.readInt(u32, resp_buf[2..6], .big);
    if (total_sz < 10 or total_sz > r_len) return null;
    return resp_buf[0..total_sz];
}

fn fetchRandomFromFd(fd: i32, req: u16, dst: []u8) ?usize {
    const cmd = buildTpm2GetRandomCmd(req);
    var resp_buf: [128]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &resp_buf);
    const resp = transactTpmFd(fd, &cmd, &resp_buf) orelse return null;
    const rnd = parseTpm2GetRandomResp(resp) orelse return null;
    if (rnd.len == 0 or rnd.len > dst.len) return null;
    @memcpy(dst[0..rnd.len], rnd);
    return rnd.len;
}

pub fn openTpmDevice(require_rm: bool) ?i32 {
    if (builtin.is_test) return null;
    const devs = if (require_rm)
        &[_][*:0]const u8{sysconfig.DEV_TPMRM0_PATH}
    else
        &[_][*:0]const u8{ sysconfig.DEV_TPMRM0_PATH, sysconfig.DEV_TPM0_PATH };
    for (devs) |dev| {
        const fd_res = linux.open(
            dev,
            .{ .ACCMODE = .RDWR, .CLOEXEC = true },
            0,
        );
        const fd_s: isize = @bitCast(fd_res);
        if (fd_s >= 0) return @intCast(fd_s);
    }
    return null;
}

pub fn readTpm2HardwareSeed(out_seed: *[SEED_BYTES]u8) bool {
    const fd = openTpmDevice(false) orelse return false;
    defer _ = linux.close(fd);
    var tpm_rnd: [SEED_BYTES]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &tpm_rnd);
    if (!collectTpm2RandomBytes(&tpm_rnd, fd, fetchRandomFromFd)) {
        return false;
    }
    var os_rnd: [SEED_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &os_rnd);
    common.generateEntropyBytes(&os_rnd) catch return false;
    for (out_seed, tpm_rnd, os_rnd) |*dst, t, o| dst.* = t ^ o;
    return true;
}

pub fn buildCreatePrimarySrkCmd(out_buf: []u8) ![]const u8 {
    var w = BufWriter{ .buf = out_buf, .pos = 10 };
    try w.writeU32(TPM_RH_OWNER);
    try w.writeEmptyPwSession();
    // inSensitive (TPM2B_SENSITIVE_CREATE): size=4 (userAuth=0, data=0)
    try w.writeU16(4);
    try w.writeU16(0);
    try w.writeU16(0);
    // inPublic (TPM2B_PUBLIC): ECC P-256 restricted decrypt SRK template
    var pub_buf: [64]u8 = undefined;
    var pw = BufWriter{ .buf = &pub_buf };
    try pw.writeU16(TPM_ALG_ECC);
    try pw.writeU16(TPM_ALG_SHA256);
    try pw.writeU32(SRK_ATTRS);
    try pw.writeU16(0); // authPolicy
    try pw.writeU16(TPM_ALG_AES);
    try pw.writeU16(128);
    try pw.writeU16(TPM_ALG_CFB);
    try pw.writeU16(TPM_ALG_NULL); // scheme
    try pw.writeU16(TPM_ECC_NIST_P256);
    try pw.writeU16(TPM_ALG_NULL); // kdf
    try pw.writeU16(0); // unique.x
    try pw.writeU16(0); // unique.y
    try w.write2B(pub_buf[0..pw.pos]);
    try w.writeU16(0); // outsideInfo
    try w.writeU32(0); // creationPCR count
    return w.finalizeHeader(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY);
}

pub fn parseHandleResp(resp: []const u8) ?u32 {
    if (resp.len < 14) return null;
    const tag = std.mem.readInt(u16, resp[0..2], .big);
    const total = std.mem.readInt(u32, resp[2..6], .big);
    const rc = std.mem.readInt(u32, resp[6..10], .big);
    if (tag != TPM_ST_SESSIONS or rc != TPM_RC_SUCCESS) return null;
    if (total < 14 or total > resp.len) return null;
    return std.mem.readInt(u32, resp[10..14], .big);
}

pub fn buildCreateSealedCmd(
    parent_handle: u32,
    secret: []const u8,
    out_buf: []u8,
) ![]const u8 {
    if (secret.len > std.math.maxInt(u16) - 4) return error.BufferTooSmall;
    var w = BufWriter{ .buf = out_buf, .pos = 10 };
    try w.writeU32(parent_handle);
    try w.writeEmptyPwSession();
    // inSensitive: userAuth(0) + data(secret)
    try w.writeU16(@intCast(4 + secret.len));
    try w.writeU16(0);
    try w.write2B(secret);
    // inPublic: TPM_ALG_KEYEDHASH sealed object (14 bytes)
    var pub_buf: [24]u8 = undefined;
    var pw = BufWriter{ .buf = &pub_buf };
    try pw.writeU16(TPM_ALG_KEYEDHASH);
    try pw.writeU16(TPM_ALG_SHA256);
    try pw.writeU32(SEALED_ATTRS);
    try pw.writeU16(0); // authPolicy
    try pw.writeU16(TPM_ALG_NULL); // keyedHash scheme
    try pw.writeU16(0); // unique
    try w.write2B(pub_buf[0..pw.pos]);
    try w.writeU16(0); // outsideInfo
    try w.writeU32(0); // creationPCR count
    return w.finalizeHeader(TPM_ST_SESSIONS, TPM_CC_CREATE);
}

pub const SealedParts = struct {
    priv: []const u8,
    pub_blob: []const u8,
};

pub fn parseCreateSealedResp(resp: []const u8) ?SealedParts {
    if (resp.len < 18) return null;
    const tag = std.mem.readInt(u16, resp[0..2], .big);
    const total = std.mem.readInt(u32, resp[2..6], .big);
    const rc = std.mem.readInt(u32, resp[6..10], .big);
    if (tag != TPM_ST_SESSIONS or rc != TPM_RC_SUCCESS) return null;
    if (total < 18 or total > resp.len) return null;
    const param_sz = std.mem.readInt(u32, resp[10..14], .big);
    if (param_sz > total - 14) return null;
    const params = resp[14 .. 14 + @as(usize, param_sz)];
    var off: usize = 0;
    const priv = read2B(params, &off) orelse return null;
    const pub_blob = read2B(params, &off) orelse return null;
    if (priv.len == 0 or pub_blob.len == 0) return null;
    if (priv.len > MAX_SEALED_PART_BYTES or
        pub_blob.len > MAX_SEALED_PART_BYTES) return null;
    return .{ .priv = priv, .pub_blob = pub_blob };
}

pub fn buildLoadCmd(
    parent_handle: u32,
    priv: []const u8,
    pub_blob: []const u8,
    out_buf: []u8,
) ![]const u8 {
    var w = BufWriter{ .buf = out_buf, .pos = 10 };
    try w.writeU32(parent_handle);
    try w.writeEmptyPwSession();
    try w.write2B(priv);
    try w.write2B(pub_blob);
    return w.finalizeHeader(TPM_ST_SESSIONS, TPM_CC_LOAD);
}

pub fn buildUnsealCmd(item_handle: u32, out_buf: []u8) ![]const u8 {
    var w = BufWriter{ .buf = out_buf, .pos = 10 };
    try w.writeU32(item_handle);
    try w.writeEmptyPwSession();
    return w.finalizeHeader(TPM_ST_SESSIONS, TPM_CC_UNSEAL);
}

pub fn parseUnsealResp(resp: []const u8) ?[]const u8 {
    if (resp.len < 16) return null;
    const tag = std.mem.readInt(u16, resp[0..2], .big);
    const total = std.mem.readInt(u32, resp[2..6], .big);
    const rc = std.mem.readInt(u32, resp[6..10], .big);
    if (tag != TPM_ST_SESSIONS or rc != TPM_RC_SUCCESS) return null;
    if (total < 16 or total > resp.len) return null;
    const param_sz = std.mem.readInt(u32, resp[10..14], .big);
    if (param_sz > total - 14) return null;
    var off: usize = 0;
    return read2B(resp[14 .. 14 + @as(usize, param_sz)], &off);
}

pub fn buildFlushContextCmd(handle: u32) [14]u8 {
    var cmd: [14]u8 = undefined;
    std.mem.writeInt(u16, cmd[0..2], TPM_ST_NO_SESSIONS, .big);
    std.mem.writeInt(u32, cmd[2..6], 14, .big);
    std.mem.writeInt(u32, cmd[6..10], TPM_CC_FLUSH_CONTEXT, .big);
    std.mem.writeInt(u32, cmd[10..14], handle, .big);
    return cmd;
}

pub fn flushHandle(fd: i32, handle: u32) void {
    const cmd = buildFlushContextCmd(handle);
    var resp: [32]u8 = undefined;
    _ = transactTpmFd(fd, &cmd, &resp);
}

test "auth/hardware/tpm2: DSX-116 GetRandom loop & TPM2 packet parsers" {
    _ = tpm2_seal;
    const t = std.testing;
    const MockRng = struct {
        chunks: []const []const u8,
        idx: usize = 0,
        fn fetch(self: *@This(), req: u16, dst: []u8) ?usize {
            _ = req;
            if (self.idx >= self.chunks.len) return null;
            const c = self.chunks[self.idx];
            self.idx += 1;
            if (c.len > dst.len) return c.len;
            @memcpy(dst[0..c.len], c);
            return c.len;
        }
    };
    const c1 = [_]u8{
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    };
    const c2 = [_]u8{
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    };
    var rng_ok = MockRng{ .chunks = &.{ &c1, &c2 } };
    var out: [32]u8 = @splat(0);
    try t.expect(collectTpm2RandomBytes(&out, &rng_ok, MockRng.fetch));
    try t.expectEqual(@as(u8, 1), out[0]);
    try t.expectEqual(@as(u8, 32), out[31]);

    var rng_short = MockRng{ .chunks = &.{&c1} };
    try t.expect(!collectTpm2RandomBytes(&out, &rng_short, MockRng.fetch));
    var rng_zero = MockRng{ .chunks = &.{&.{}} };
    try t.expect(!collectTpm2RandomBytes(&out, &rng_zero, MockRng.fetch));

    var buf: [512]u8 = undefined;
    const srk = try buildCreatePrimarySrkCmd(&buf);
    try t.expectEqual(
        TPM_CC_CREATE_PRIMARY,
        std.mem.readInt(u32, srk[6..10], .big),
    );
    const seed: [32]u8 = @splat(0x7a);
    const cr = try buildCreateSealedCmd(0x8000_0001, &seed, &buf);
    try t.expectEqual(TPM_CC_CREATE, std.mem.readInt(u32, cr[6..10], .big));

    var cr_resp: [32]u8 = @splat(0);
    std.mem.writeInt(u16, cr_resp[0..2], TPM_ST_SESSIONS, .big);
    std.mem.writeInt(u32, cr_resp[2..6], 26, .big);
    std.mem.writeInt(u32, cr_resp[6..10], TPM_RC_SUCCESS, .big);
    std.mem.writeInt(u32, cr_resp[10..14], 12, .big);
    std.mem.writeInt(u16, cr_resp[14..16], 4, .big);
    @memcpy(cr_resp[16..20], "PRIV");
    std.mem.writeInt(u16, cr_resp[20..22], 4, .big);
    @memcpy(cr_resp[22..26], "PUBL");
    const sp = parseCreateSealedResp(cr_resp[0..26]).?;
    try t.expectEqualStrings("PRIV", sp.priv);
    try t.expectEqualStrings("PUBL", sp.pub_blob);

    // GAP-053: reject oversized secret & 32-bit-wrapping param_sz.
    const big_secret = try t.allocator.alloc(u8, 65532);
    defer t.allocator.free(big_secret);
    @memset(big_secret, 0xaa);
    try t.expectError(
        error.BufferTooSmall,
        buildCreateSealedCmd(0x8000_0001, big_secret, &buf),
    );
    std.mem.writeInt(u32, cr_resp[10..14], 0xffff_fff2, .big);
    try t.expect(parseCreateSealedResp(cr_resp[0..26]) == null);
    try t.expect(parseUnsealResp(cr_resp[0..26]) == null);
}
