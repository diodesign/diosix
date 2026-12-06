// Per-VM CSPRNG Spawn Nonces for Active Honeytoken Attribution.
//
// Prevents cross-lifecycle framing when child CIDs are stopped and reused.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const NONCE_BYTES: usize = 16;
pub const NONCE_HEX_LEN: usize = NONCE_BYTES * 2;

fn formatChildNoncePath(
    dir: []const u8,
    child_cid: usize,
    buf: *[common.MAX_PATH_LEN]u8,
) ?[]const u8 {
    return std.fmt.bufPrint(buf, "{s}/c{d}.nonce", .{ dir, child_cid }) catch
        null;
}

pub fn writeFreshChildNonceAtDir(
    nonce_dir: []const u8,
    child_cid: usize,
    out: *[NONCE_BYTES]u8,
) !void {
    if (child_cid < common.CID_FIRST_CHILD or child_cid > 0xffff) {
        return error.InvalidChildCid;
    }
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const np = formatChildNoncePath(nonce_dir, child_cid, &pbuf) orelse
        return error.PathTooLong;
    common.ensurePrivateDir(nonce_dir);
    errdefer std.crypto.secureZero(u8, out);
    try common.generateEntropyBytes(out);

    var hex_buf: [NONCE_HEX_LEN + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &hex_buf);
    _ = common.bytesToHex(out, hex_buf[0..NONCE_HEX_LEN]);
    hex_buf[NONCE_HEX_LEN] = '\n';
    try common.writePrivateFile(np, &hex_buf);
}

pub fn loadChildNonceAtDir(
    nonce_dir: []const u8,
    child_cid: usize,
    out: *[NONCE_BYTES]u8,
) bool {
    if (child_cid < common.CID_FIRST_CHILD or child_cid > 0xffff) {
        return false;
    }
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const np = formatChildNoncePath(nonce_dir, child_cid, &pbuf) orelse
        return false;
    const raw = common.readBinaryFile(np, 128) catch return false;
    defer common.zeroAndUnmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len != NONCE_HEX_LEN) return false;
    _ = std.fmt.hexToBytes(out, trimmed) catch {
        std.crypto.secureZero(u8, out);
        return false;
    };
    return true;
}

pub fn purgeChildCanaryNonceAtDir(
    nonce_dir: []const u8,
    child_cid: usize,
) void {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const np = formatChildNoncePath(nonce_dir, child_cid, &pbuf) orelse
        return;
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(np, &zbuf) orelse return;
    _ = linux.unlink(pz.ptr);
}

pub fn purgeChildCanaryNonce(child_cid: usize) void {
    purgeChildCanaryNonceAtDir(sysconfig.TRIPWIRE_CANARY_NONCE_DIR, child_cid);
}

test "tripwire/canary/nonce: fresh write, load, and purge" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const dir = "/tmp/diosix-nonce-unit";
    purgeChildCanaryNonceAtDir(dir, 2);
    defer {
        purgeChildCanaryNonceAtDir(dir, 2);
        _ = linux.rmdir(dir);
    }
    var n1: [NONCE_BYTES]u8 = undefined;
    var n2: [NONCE_BYTES]u8 = undefined;
    try writeFreshChildNonceAtDir(dir, 2, &n1);
    try t.expect(loadChildNonceAtDir(dir, 2, &n2));
    try t.expectEqualSlices(u8, &n1, &n2);
    purgeChildCanaryNonceAtDir(dir, 2);
    try t.expect(!loadChildNonceAtDir(dir, 2, &n2));
}
