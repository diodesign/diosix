// Monotonic FIDO2 Signature Counter Persistence (DSX-037).
//
// Stores the highest verified big-endian u32 signature counter per enrolled
// FIDO2 passkey fingerprint in a `0o600` flock-protected table to detect
// cloned authenticators and replayed assertions.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const passkey = @import("../passkey.zig");

pub const DEFAULT_FIDO2_COUNTERS_PATH =
    "/var/lib/diosix/keys/fido2_counters.tab";
const MAX_COUNTERS_FILE_BYTES: usize = 32 * 1024;
const MAX_COUNTER_ENTRIES: usize = 256;

pub fn countersPathAlloc(
    allocator: std.mem.Allocator,
    keys_dir: []const u8,
) ![]u8 {
    return allocator.print("{s}/fido2_counters.tab", .{keys_dir});
}

const CounterRow = struct {
    fp: [passkey.FINGERPRINT_HEX_LEN]u8,
    counter: u32,
};

fn isCanonicalLowerFp(s: []const u8) bool {
    if (s.len != passkey.FINGERPRINT_HEX_LEN) return false;
    for (s) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!ok) return false;
    }
    return true;
}

/// Atomically verifies `counter` is strictly greater than the persisted last
/// counter for `fingerprint_hex` (and non-zero), then persists the new value.
/// Returns `true` if accepted and updated, `false` on rollback/replay/error.
pub fn checkAndAdvanceCounterAtPath(
    allocator: std.mem.Allocator,
    store_path: []const u8,
    fingerprint_hex: *const [passkey.FINGERPRINT_HEX_LEN]u8,
    counter: u32,
) bool {
    if (counter == 0) return false;
    if (!isCanonicalLowerFp(fingerprint_hex)) return false;

    const lock_path = allocator.print("{s}.lock", .{store_path}) catch
        return false;
    defer allocator.free(lock_path);
    common.ensurePrivateParentDir(store_path);
    var lk = common.FileLock.acquireExclusive(lock_path) catch return false;
    defer lk.release();

    var rows: [MAX_COUNTER_ENTRIES]CounterRow = undefined;
    var count: usize = 0;

    if (common.readBinaryFile(store_path, MAX_COUNTERS_FILE_BYTES)) |raw| {
        defer common.unmapBinaryFile(raw);
        var it = std.mem.splitScalar(u8, raw, '\n');
        while (it.next()) |raw_line| {
            const line = common.trimWhitespace(raw_line);
            if (line.len == 0 or line[0] == '#') continue;
            // GAP-053: fail closed on any corrupt row instead of skipping.
            const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return false;
            const fp = line[0..sp];
            const val_s = common.trimWhitespace(line[sp + 1 ..]);
            if (!isCanonicalLowerFp(fp)) return false;
            const val = std.fmt.parseInt(u32, val_s, 10) catch return false;
            if (count >= MAX_COUNTER_ENTRIES) return false;
            rows[count] = .{
                .fp = fp[0..passkey.FINGERPRINT_HEX_LEN].*,
                .counter = val,
            };
            count += 1;
        }
    } else |err| {
        if (err != error.FileNotFound) return false;
    }

    var found = false;
    for (rows[0..count]) |*row| {
        if (std.mem.eql(u8, &row.fp, fingerprint_hex)) {
            if (counter <= row.counter) return false;
            row.counter = counter;
            found = true;
            break;
        }
    }
    if (!found) {
        if (count >= MAX_COUNTER_ENTRIES) return false;
        rows[count] = .{ .fp = fingerprint_hex.*, .counter = counter };
        count += 1;
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    for (rows[0..count]) |row| {
        out.print(allocator, "{s} {d}\n", .{ &row.fp, row.counter }) catch
            return false;
    }
    common.writePrivateFile(store_path, out.items) catch return false;
    return true;
}

/// Removes `fingerprint_hex` from `store_path` on passkey revocation so
/// revoked FIDO2 keys never permanently exhaust `MAX_COUNTER_ENTRIES`.
pub fn purgeCounterAtPath(
    allocator: std.mem.Allocator,
    store_path: []const u8,
    fingerprint_hex: *const [passkey.FINGERPRINT_HEX_LEN]u8,
) !void {
    if (!isCanonicalLowerFp(fingerprint_hex)) return;
    const lock_path = try allocator.print("{s}.lock", .{store_path});
    defer allocator.free(lock_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    const raw = common.readBinaryFile(
        store_path,
        MAX_COUNTERS_FILE_BYTES,
    ) catch |err| {
        if (err == error.FileNotFound) return;
        return err;
    };
    defer common.unmapBinaryFile(raw);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0 or line[0] == '#') continue;
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse
            return error.CorruptCounterTable;
        const fp = line[0..sp];
        const val_s = common.trimWhitespace(line[sp + 1 ..]);
        if (!isCanonicalLowerFp(fp)) return error.CorruptCounterTable;
        _ = std.fmt.parseInt(u32, val_s, 10) catch
            return error.CorruptCounterTable;
        if (std.mem.eql(u8, fp, fingerprint_hex)) continue;
        try out.appendSlice(allocator, line);
        try out.append(allocator, '\n');
    }
    try common.writePrivateFile(store_path, out.items);
}

test "passkey/counters: DSX-037 enforces strictly monotonic FIDO2 counters" {
    const t = std.testing;
    const alloc = t.allocator;
    const path = ".zig-cache/test-fido2-counters.tab";
    const lock_p = path ++ ".lock";
    var z1: [common.MAX_PATH_LEN]u8 = undefined;
    var z2: [common.MAX_PATH_LEN]u8 = undefined;
    _ = std.os.linux.unlink(common.toPathZ(path, &z1).?.ptr);
    _ = std.os.linux.unlink(common.toPathZ(lock_p, &z2).?.ptr);
    defer {
        _ = std.os.linux.unlink(common.toPathZ(path, &z1).?.ptr);
        _ = std.os.linux.unlink(common.toPathZ(lock_p, &z2).?.ptr);
    }

    const fp = "0123456789abcdef".*;
    try t.expect(!checkAndAdvanceCounterAtPath(alloc, path, &fp, 0));
    try t.expect(checkAndAdvanceCounterAtPath(alloc, path, &fp, 7));
    // Replayed and rolled-back counters MUST be rejected.
    try t.expect(!checkAndAdvanceCounterAtPath(alloc, path, &fp, 7));
    try t.expect(!checkAndAdvanceCounterAtPath(alloc, path, &fp, 6));
    // Strictly increasing counter succeeds.
    try t.expect(checkAndAdvanceCounterAtPath(alloc, path, &fp, 8));
    // GAP-053: purge removes revoked fingerprint; corrupt rows fail closed.
    try purgeCounterAtPath(alloc, path, &fp);
    try t.expect(checkAndAdvanceCounterAtPath(alloc, path, &fp, 1));
    try common.writePrivateFile(path, "corrupt-row-without-counter\n");
    try t.expect(!checkAndAdvanceCounterAtPath(alloc, path, &fp, 2));
    try common.writePrivateFile(path, "");

    // DSX-037 end-to-end: FIDO2 sk-ssh-ed25519 requires UP|UV (0x05) and
    // strictly monotonic counter progression.
    const verify = @import("verify.zig");
    const Ed25519 = std.crypto.sign.Ed25519;
    const ed_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x41));
    var sk_b64: [passkey.SK_ED25519_WIRE_B64_LEN]u8 = undefined;
    const sk_b64_s = passkey.encodeOpenSshSkEd25519BlobBase64(
        ed_kp.public_key.toBytes(),
        &sk_b64,
    );
    const sk_line = try alloc.print(
        "sk-ssh-ed25519@openssh.com {s} fido2-op\n",
        .{sk_b64_s},
    );
    defer alloc.free(sk_line);
    var entries: [1]passkey.PasskeyEntry = undefined;
    try t.expectEqual(
        @as(usize, 1),
        passkey.parseAuthorizedPasskeys(sk_line, &entries),
    );

    const chal = "diosix-auth-sign-v1:diosix-challenge:fido2";
    const c7 = [4]u8{ 0, 0, 0, 7 };
    const c8 = [4]u8{ 0, 0, 0, 8 };
    // UP-only (0x01 without UV=0x04) rejected.
    var sk_bytes: [69]u8 = undefined;
    var sk_hex: [138]u8 = undefined;
    const m_up = verify.buildSkSignedData("ssh:", 0x01, &c7, chal);
    @memcpy(sk_bytes[0..64], &(try ed_kp.sign(&m_up, null)).toBytes());
    sk_bytes[64] = 0x01;
    @memcpy(sk_bytes[65..69], &c7);
    _ = passkey.bytesToHex(&sk_bytes, &sk_hex);
    try t.expect(
        verify.verifyChallengeSignatureWithPolicyAndCounters(
            entries[0..1],
            chal,
            &sk_hex,
            .any_enrolled,
            path,
        ) == null,
    );
    // UP|UV (0x05) with counter=7 accepted once, replayed rejected, 8 accepted.
    const m_uv7 = verify.buildSkSignedData("ssh:", 0x05, &c7, chal);
    @memcpy(sk_bytes[0..64], &(try ed_kp.sign(&m_uv7, null)).toBytes());
    sk_bytes[64] = 0x05;
    @memcpy(sk_bytes[65..69], &c7);
    _ = passkey.bytesToHex(&sk_bytes, &sk_hex);
    try t.expectEqual(
        @as(?usize, 0),
        verify.verifyChallengeSignatureWithPolicyAndCounters(
            entries[0..1],
            chal,
            &sk_hex,
            .any_enrolled,
            path,
        ),
    );
    try t.expect(
        verify.verifyChallengeSignatureWithPolicyAndCounters(
            entries[0..1],
            chal,
            &sk_hex,
            .any_enrolled,
            path,
        ) == null,
    );
    const m_uv8 = verify.buildSkSignedData("ssh:", 0x05, &c8, chal);
    @memcpy(sk_bytes[0..64], &(try ed_kp.sign(&m_uv8, null)).toBytes());
    sk_bytes[64] = 0x05;
    @memcpy(sk_bytes[65..69], &c8);
    _ = passkey.bytesToHex(&sk_bytes, &sk_hex);
    try t.expectEqual(
        @as(?usize, 0),
        verify.verifyChallengeSignatureWithPolicyAndCounters(
            entries[0..1],
            chal,
            &sk_hex,
            .any_enrolled,
            path,
        ),
    );
}
