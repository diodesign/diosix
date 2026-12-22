// Active Child Canary & Decoy SSH Encoded DLP Scanner (GAP-084).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const skills = @import("../../agent/skills.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const canary = @import("../canary.zig");
const secrets = @import("secrets.zig");

fn checkSingleChildDecoySsh(
    sec: *const [canary.SECRET_BYTES]u8,
    nonce_dir: []const u8,
    cid: usize,
    slices: []const []const u8,
) bool {
    var tok = canary.mintActiveChildCanaryTokenAtDir(
        sec,
        nonce_dir,
        cid,
    ) orelse return false;
    defer std.crypto.secureZero(u8, &tok);
    var b64_buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64_buf);
    const marker = canary.deriveDecoySshMarkerB64(&tok, &b64_buf);
    const Ctx = struct { m: []const u8 };
    var ctx = Ctx{ .m = marker };
    return secrets.scanSlicesWithStreaming(slices, &ctx, struct {
        fn cb(c: *Ctx, chunk: []const u8) bool {
            return secrets.matchesSecretVariants(chunk, c.m);
        }
    }.cb);
}

fn checkSingleChildEncodedCanary(
    sec: *const [canary.SECRET_BYTES]u8,
    nonce_dir: []const u8,
    cid: usize,
    slices: []const []const u8,
) bool {
    var tok = canary.mintActiveChildCanaryTokenAtDir(
        sec,
        nonce_dir,
        cid,
    ) orelse return false;
    defer std.crypto.secureZero(u8, &tok);
    const Ctx = struct { tok: []const u8 };
    var ctx = Ctx{ .tok = &tok };
    return secrets.scanSlicesWithStreaming(slices, &ctx, struct {
        fn cb(c: *Ctx, chunk: []const u8) bool {
            return secrets.matchesSecretVariants(chunk, c.tok);
        }
    }.cb);
}

fn scanNonceDirCids(
    nonce_dir: []const u8,
    ctx: anytype,
    comptime onCid: fn (@TypeOf(ctx), usize) bool,
) ?usize {
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const dz = common.toPathZ(nonce_dir, &zbuf) orelse return null;
    const fd_s: isize = @bitCast(linux.openat(
        linux.AT.FDCWD,
        dz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        0,
    ));
    if (fd_s < 0) return null;
    const dfd: i32 = @intCast(fd_s);
    defer _ = linux.close(dfd);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.getdents64(dfd, &dbuf, dbuf.len));
        if (rc <= 0) break;
        const total: usize = @intCast(rc);
        var off: usize = 0;
        while (off < total) {
            const de: *const common.LinuxDirent64 = @ptrCast(@alignCast(
                dbuf[off..].ptr,
            ));
            if (de.d_reclen == 0 or off + de.d_reclen > total) break;
            const dname = skills.direntName(dbuf[off .. off + de.d_reclen]);
            off += de.d_reclen;
            if (!std.mem.startsWith(u8, dname, "c") or
                !std.mem.endsWith(u8, dname, ".nonce"))
            {
                continue;
            }
            const mid = dname[1 .. dname.len - ".nonce".len];
            const cid = std.fmt.parseInt(usize, mid, 10) catch continue;
            if (cid < common.CID_FIRST_CHILD) continue;
            if (onCid(ctx, cid)) return cid;
        }
    }
    return null;
}

/// Scans `slices` for base64/base64url (all 3 alignments) or hex-encoded
/// active child canary tokens in `nonce_dir`, returning the verified CID.
pub fn scanSlicesForEncodedActiveCanaryAtDir(
    sec: *const [canary.SECRET_BYTES]u8,
    nonce_dir: []const u8,
    slices: []const []const u8,
) ?usize {
    const Ctx = struct {
        sec: *const [canary.SECRET_BYTES]u8,
        ndir: []const u8,
        slices: []const []const u8,
    };
    const ctx = Ctx{ .sec = sec, .ndir = nonce_dir, .slices = slices };
    return scanNonceDirCids(nonce_dir, ctx, struct {
        fn check(c: Ctx, cid: usize) bool {
            return checkSingleChildEncodedCanary(c.sec, c.ndir, cid, c.slices);
        }
    }.check);
}

/// Scans `slices` (raw + streaming JSON strings) against ALL active child
/// decoy SSH markers in `nonce_dir` (raw, 3-alignment base64/base64url, hex).
pub fn scanSlicesForAnyChildDecoySshAtDir(
    secret_path: []const u8,
    nonce_dir: []const u8,
    caller_cid: usize,
    slices: []const []const u8,
) bool {
    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    if (!canary.loadSecretIntoAtPath(secret_path, &sec)) return false;

    if (caller_cid >= common.CID_FIRST_CHILD and
        checkSingleChildDecoySsh(&sec, nonce_dir, caller_cid, slices))
    {
        return true;
    }
    const Ctx = struct {
        sec: *const [canary.SECRET_BYTES]u8,
        ndir: []const u8,
        skip: usize,
        slices: []const []const u8,
    };
    const ctx = Ctx{
        .sec = &sec,
        .ndir = nonce_dir,
        .skip = caller_cid,
        .slices = slices,
    };
    return scanNonceDirCids(nonce_dir, ctx, struct {
        fn check(c: Ctx, cid: usize) bool {
            if (cid == c.skip) return false;
            return checkSingleChildDecoySsh(c.sec, c.ndir, cid, c.slices);
        }
    }.check) != null;
}

pub fn scanSlicesForAnyChildDecoySsh(
    caller_cid: usize,
    slices: []const []const u8,
) bool {
    return scanSlicesForAnyChildDecoySshAtDir(
        sysconfig.TRIPWIRE_SECRET_PATH,
        sysconfig.TRIPWIRE_CANARY_NONCE_DIR,
        caller_cid,
        slices,
    );
}

test "tripwire/http_trap/child_dlp: base64 alignments & hex child canaries" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const ndir = "/tmp/dsx-child-dlp-nonces";
    const sp = "/tmp/dsx-child-dlp.secret";
    canary.purgeChildCanaryNonceAtDir(ndir, 4);
    _ = linux.unlink(sp);
    defer {
        canary.purgeChildCanaryNonceAtDir(ndir, 4);
        _ = linux.rmdir(ndir);
        _ = linux.unlink(sp);
    }
    const sec: [canary.SECRET_BYTES]u8 = @splat(0x33);
    var shex: [canary.SECRET_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&sec, &shex);
    try common.writePrivateFile(sp, &shex);
    var nonce: [canary.NONCE_BYTES]u8 = undefined;
    try canary.writeFreshChildNonceAtDir(ndir, 4, &nonce);
    const tok = try canary.mintChildCanaryTokenWithNonce(&sec, 4, &nonce);
    var m_buf: [64]u8 = undefined;
    const marker = canary.deriveDecoySshMarkerB64(&tok, &m_buf);

    for ([_][]const u8{ "", "a", "ab" }) |pfx| {
        const jt = try std.mem.concat(t.allocator, u8, &.{ pfx, &tok });
        defer t.allocator.free(jt);
        var eb: [128]u8 = undefined;
        const b64 = std.base64.standard_no_pad.Encoder.encode(&eb, jt);
        try t.expectEqual(
            @as(?usize, 4),
            scanSlicesForEncodedActiveCanaryAtDir(&sec, ndir, &.{b64}),
        );
        const jm = try std.mem.concat(t.allocator, u8, &.{ pfx, marker });
        defer t.allocator.free(jm);
        const mb64 = std.base64.url_safe_no_pad.Encoder.encode(&eb, jm);
        try t.expect(
            scanSlicesForAnyChildDecoySshAtDir(sp, ndir, 2, &.{mb64}),
        );
    }
    var hbuf: [canary.CANARY_TOKEN_LEN * 2]u8 = undefined;
    const thex = common.bytesToHex(&tok, &hbuf);
    try t.expectEqual(
        @as(?usize, 4),
        scanSlicesForEncodedActiveCanaryAtDir(&sec, ndir, &.{thex}),
    );
}
