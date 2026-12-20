// TPM 2.0 Sealed ML-DSA-87 Seed Codec & `/dev/tpmrm0` Seal/Unseal (DSX-116).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const tpm2 = @import("tpm2.zig");

pub const SEALED_BLOB_PREFIX = "DSXTPM1:";
const MAX_SEALED_PART_BYTES: usize = 1024;

fn lowerNibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => null,
    };
}

fn decodeLowerHexAlloc(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len == 0 or (hex.len & 1) != 0) return error.InvalidSealedBlob;
    const out = try allocator.alloc(u8, hex.len / 2);
    errdefer allocator.free(out);
    var i: usize = 0;
    while (i < hex.len) : (i += 2) {
        const hi = lowerNibble(hex[i]) orelse return error.InvalidSealedBlob;
        const lo = lowerNibble(hex[i + 1]) orelse
            return error.InvalidSealedBlob;
        out[i / 2] = (hi << 4) | lo;
    }
    return out;
}

pub fn isTpmSealedBlob(content: []const u8) bool {
    return std.mem.startsWith(
        u8,
        common.trimWhitespace(content),
        SEALED_BLOB_PREFIX,
    );
}

pub fn encodeTpmSealedBlobAlloc(
    allocator: std.mem.Allocator,
    priv: []const u8,
    pub_blob: []const u8,
) ![]u8 {
    const priv_hex = try allocator.alloc(u8, priv.len * 2);
    defer allocator.free(priv_hex);
    const pub_hex = try allocator.alloc(u8, pub_blob.len * 2);
    defer allocator.free(pub_hex);
    _ = common.bytesToHex(priv, priv_hex);
    _ = common.bytesToHex(pub_blob, pub_hex);
    return allocator.print(
        "{s}{s}:{s}\n",
        .{ SEALED_BLOB_PREFIX, priv_hex, pub_hex },
    );
}

pub const DecodedTpmBlob = struct {
    priv: []u8,
    pub_blob: []u8,

    pub fn deinit(self: DecodedTpmBlob, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.priv);
        allocator.free(self.priv);
        allocator.free(self.pub_blob);
    }
};

pub fn decodeTpmSealedBlob(
    allocator: std.mem.Allocator,
    content: []const u8,
) !DecodedTpmBlob {
    const trimmed = common.trimWhitespace(content);
    if (!std.mem.startsWith(u8, trimmed, SEALED_BLOB_PREFIX)) {
        return error.InvalidSealedBlob;
    }
    const rest = trimmed[SEALED_BLOB_PREFIX.len..];
    const sep = std.mem.indexOfScalar(u8, rest, ':') orelse
        return error.InvalidSealedBlob;
    if (std.mem.indexOfScalar(u8, rest[sep + 1 ..], ':') != null) {
        return error.InvalidSealedBlob;
    }
    const priv = try decodeLowerHexAlloc(allocator, rest[0..sep]);
    errdefer allocator.free(priv);
    const pub_blob = try decodeLowerHexAlloc(allocator, rest[sep + 1 ..]);
    errdefer allocator.free(pub_blob);
    if (priv.len > MAX_SEALED_PART_BYTES or
        pub_blob.len > MAX_SEALED_PART_BYTES)
    {
        return error.InvalidSealedBlob;
    }
    return .{ .priv = priv, .pub_blob = pub_blob };
}

/// Seals a 32-byte ML-DSA-87 seed inside `/dev/tpmrm0` under the Owner SRK
/// and writes `DSXTPM1:` (`0o600`, `O_NOFOLLOW`). Fails closed if unavailable.
pub fn sealSeedToTpm2File(
    allocator: std.mem.Allocator,
    key_out_path: []const u8,
    seed: *const [tpm2.SEED_BYTES]u8,
) !void {
    const fd = tpm2.openTpmDevice(true) orelse
        return error.TpmSealingUnavailable;
    defer _ = linux.close(fd);
    const buf = try allocator.alloc(u8, tpm2.TPM_RESP_BUF_LEN);
    defer {
        std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    const resp_buf = try allocator.alloc(u8, tpm2.TPM_RESP_BUF_LEN);
    defer {
        std.crypto.secureZero(u8, resp_buf);
        allocator.free(resp_buf);
    }
    const srk_cmd = try tpm2.buildCreatePrimarySrkCmd(buf);
    const srk_resp = tpm2.transactTpmFd(fd, srk_cmd, resp_buf) orelse
        return error.TpmSealingUnavailable;
    const srk_handle = tpm2.parseHandleResp(srk_resp) orelse
        return error.TpmSealingUnavailable;
    defer tpm2.flushHandle(fd, srk_handle);

    const create_cmd = try tpm2.buildCreateSealedCmd(srk_handle, seed, buf);
    const create_resp = tpm2.transactTpmFd(fd, create_cmd, resp_buf) orelse
        return error.TpmSealingUnavailable;
    const parts = tpm2.parseCreateSealedResp(create_resp) orelse
        return error.TpmSealingUnavailable;

    const blob = try encodeTpmSealedBlobAlloc(
        allocator,
        parts.priv,
        parts.pub_blob,
    );
    defer {
        std.crypto.secureZero(u8, blob);
        allocator.free(blob);
    }
    common.ensurePrivateParentDir(key_out_path);
    try common.writePrivateFile(key_out_path, blob);
}

/// Unseals a `DSXTPM1:` blob via `/dev/tpmrm0` into `out_seed`.
pub fn unsealSeedFromTpm2Blob(
    allocator: std.mem.Allocator,
    content: []const u8,
    out_seed: *[tpm2.SEED_BYTES]u8,
) !void {
    const dec = try decodeTpmSealedBlob(allocator, content);
    defer dec.deinit(allocator);
    const fd = tpm2.openTpmDevice(true) orelse
        return error.TpmSealingUnavailable;
    defer _ = linux.close(fd);
    const buf = try allocator.alloc(u8, tpm2.TPM_RESP_BUF_LEN);
    defer {
        std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    const resp_buf = try allocator.alloc(u8, tpm2.TPM_RESP_BUF_LEN);
    defer {
        std.crypto.secureZero(u8, resp_buf);
        allocator.free(resp_buf);
    }
    const srk_cmd = try tpm2.buildCreatePrimarySrkCmd(buf);
    const srk_resp = tpm2.transactTpmFd(fd, srk_cmd, resp_buf) orelse
        return error.TpmSealingUnavailable;
    const srk_handle = tpm2.parseHandleResp(srk_resp) orelse
        return error.TpmSealingUnavailable;
    defer tpm2.flushHandle(fd, srk_handle);

    const load_cmd = try tpm2.buildLoadCmd(
        srk_handle,
        dec.priv,
        dec.pub_blob,
        buf,
    );
    const load_resp = tpm2.transactTpmFd(fd, load_cmd, resp_buf) orelse
        return error.TpmSealingUnavailable;
    const item_handle = tpm2.parseHandleResp(load_resp) orelse
        return error.TpmSealingUnavailable;
    defer tpm2.flushHandle(fd, item_handle);

    const unseal_cmd = try tpm2.buildUnsealCmd(item_handle, buf);
    const unseal_resp = tpm2.transactTpmFd(fd, unseal_cmd, resp_buf) orelse
        return error.TpmSealingUnavailable;
    const secret = tpm2.parseUnsealResp(unseal_resp) orelse
        return error.TpmSealingUnavailable;
    if (secret.len != tpm2.SEED_BYTES) return error.InvalidSealedBlob;
    @memcpy(out_seed, secret);
}

test "auth/hardware/tpm2_seal: DSX-116 DSXTPM1 codec & fail-closed seal" {
    const t = std.testing;
    const enc = try encodeTpmSealedBlobAlloc(t.allocator, "PRIV", "PUBL");
    defer t.allocator.free(enc);
    try t.expect(isTpmSealedBlob(enc));
    const dec = try decodeTpmSealedBlob(t.allocator, enc);
    defer dec.deinit(t.allocator);
    try t.expectEqualStrings("PRIV", dec.priv);
    try t.expectEqualStrings("PUBL", dec.pub_blob);
    try t.expectError(
        error.InvalidSealedBlob,
        decodeTpmSealedBlob(t.allocator, "DSXTPM1:ABCD:ef01\n"),
    );
    const seed: [tpm2.SEED_BYTES]u8 = @splat(0x7a);
    try t.expectError(
        error.TpmSealingUnavailable,
        sealSeedToTpm2File(t.allocator, ".zig-cache/no-tpm", &seed),
    );
}
