// CNSA 2.0 Post-Quantum ML-DSA-87 Passkey Enrollment & Challenge Signing.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sysconfig = @import("../sysconfig.zig");
const common = @import("../common.zig");
const passkey = @import("../passkey.zig");
const hardware = @import("hardware.zig");

const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

pub const DEFAULT_PQC_KEY_FILENAME = "passkey_mldsa87";
pub const AUTH_SIGN_DOMAIN = "diosix-auth-sign-v1:";
pub const MAX_SEED_FILE_BYTES: usize = 4096;
pub const CHALLENGE_TTL_SEC: i64 = 120;
pub const CHALLENGE_LOCK_PATH = "/run/diosix/auth-challenge.lock";
pub const MAX_CHALLENGE_STATE_BYTES: usize = 512;
pub const MAX_AUTHORIZED_PASSKEYS_BYTES: usize = 256 * 1024;

const AuthVerifyOption = enum {
    @"--challenge",
    @"-c",
    @"--policy",
    @"--allow-classical",
    @"--json",
    @"-j",
};

const PolicyChoice = enum {
    pqc,
    cnsa,
    any,
};

const SignOption = enum {
    @"--key",
    @"-k",
    @"--json",
    @"-j",
};

fn buildSeedFromEntropy(out_seed: *[MLDSA87.seed_length]u8) !void {
    try common.generateEntropyBytes(out_seed);
    var tpm_rnd: [MLDSA87.seed_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &tpm_rnd);
    if (hardware.readTpm2HardwareSeed(&tpm_rnd)) {
        for (out_seed, tpm_rnd) |*dst, src| dst.* ^= src;
    }
}

pub fn generatePqcKeyAndLine(
    allocator: std.mem.Allocator,
    key_out_path: []const u8,
    comment: []const u8,
) ![]u8 {
    var seed: [MLDSA87.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try buildSeedFromEntropy(&seed);
    return generatePqcKeyLineFromSeed(allocator, key_out_path, &seed, comment);
}

pub fn generatePqcKeyLineFromSeed(
    allocator: std.mem.Allocator,
    key_out_path: []const u8,
    seed: *const [MLDSA87.seed_length]u8,
    comment: []const u8,
) ![]u8 {
    const kp = try allocator.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        allocator.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed.*);

    var seed_hex: [MLDSA87.seed_length * 2 + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed_hex);
    _ = common.bytesToHex(seed, seed_hex[0 .. MLDSA87.seed_length * 2]);
    seed_hex[MLDSA87.seed_length * 2] = '\n';

    common.ensurePrivateParentDir(key_out_path);
    try common.writePrivateFile(key_out_path, &seed_hex);

    const pk_bytes = try allocator.create([MLDSA87.PublicKey.encoded_length]u8);
    defer allocator.destroy(pk_bytes);
    pk_bytes.* = kp.public_key.toBytes();

    const b64_buf = try allocator.alloc(u8, passkey.MLDSA87_WIRE_B64_LEN);
    defer allocator.free(b64_buf);
    const out_b64: *[passkey.MLDSA87_WIRE_B64_LEN]u8 = @ptrCast(b64_buf.ptr);
    const b64_str = passkey.encodeOpenSshMlDsa87BlobBase64(pk_bytes, out_b64);
    const safe_cmt = if (comment.len > 0) comment else "pqc@diosix";
    return std.fmt.allocPrint(
        allocator,
        "{s} {s} {s}",
        .{ passkey.MLDSA87_KEY_TYPE, b64_str, safe_cmt },
    );
}

pub fn buildAuthSignMessageAlloc(
    allocator: std.mem.Allocator,
    challenge: []const u8,
) ![]u8 {
    return std.fmt.allocPrint(
        allocator,
        "{s}{s}",
        .{ AUTH_SIGN_DOMAIN, challenge },
    );
}

pub fn signChallengeWithSeed(
    allocator: std.mem.Allocator,
    seed: *const [MLDSA87.seed_length]u8,
    challenge: []const u8,
) ![]u8 {
    const kp = try allocator.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        allocator.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed.*);
    const msg = try buildAuthSignMessageAlloc(allocator, challenge);
    defer {
        std.crypto.secureZero(u8, msg);
        allocator.free(msg);
    }
    const sig = try kp.sign(msg, null);
    const sig_bytes = sig.toBytes();
    const out_hex = try allocator.alloc(u8, passkey.MLDSA87_SIG_HEX_LEN);
    _ = common.bytesToHex(&sig_bytes, out_hex);
    return out_hex;
}

pub fn storeChallengeState(
    allocator: std.mem.Allocator,
    challenge: []const u8,
) !void {
    var lk = try common.FileLock.acquireExclusive(CHALLENGE_LOCK_PATH);
    defer lk.release();
    const now = common.nowUnixSec();
    const line = try allocator.print("{d}:{s}", .{ now, challenge });
    defer allocator.free(line);
    common.ensureParentDir(passkey.CHALLENGE_STATE_PATH);
    try common.writePrivateFile(passkey.CHALLENGE_STATE_PATH, line);
}

pub fn consumeChallengeStateAlloc(allocator: std.mem.Allocator) ![]u8 {
    var lk = try common.FileLock.acquireExclusive(CHALLENGE_LOCK_PATH);
    defer lk.release();
    const raw = try common.readBinaryFile(
        passkey.CHALLENGE_STATE_PATH,
        MAX_CHALLENGE_STATE_BYTES,
    );
    defer common.unmapBinaryFile(raw);
    _ = std.os.linux.unlink(passkey.CHALLENGE_STATE_PATH);
    const trimmed = common.trimWhitespace(raw);
    const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse
        return error.InvalidChallengeState;
    const issued = std.fmt.parseInt(i64, trimmed[0..colon], 10) catch
        return error.InvalidChallengeState;
    const chal = trimmed[colon + 1 ..];
    if (chal.len == 0) return error.InvalidChallengeState;
    const now = common.nowUnixSec();
    if (now < issued or now - issued > CHALLENGE_TTL_SEC) {
        return error.ChallengeExpired;
    }
    return allocator.dupe(u8, chal);
}

pub fn cmdAuthSign(
    args: []const [*:0]const u8,
    initial_json: bool,
) !void {
    const alloc = std.heap.page_allocator;
    const sys_cfg = common.loadRuntimeSystemConfig();
    const def_key = try std.fmt.allocPrint(
        alloc,
        "{s}/{s}",
        .{ sys_cfg.keysDir(), DEFAULT_PQC_KEY_FILENAME },
    );
    defer alloc.free(def_key);

    var key_path: []const u8 = def_key;
    var challenge: ?[]const u8 = null;
    var json_mode = initial_json;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(SignOption, s)) |opt| {
            switch (opt) {
                .@"--key", .@"-k" => if (i + 1 < args.len) {
                    i += 1;
                    key_path = std.mem.span(args[i]);
                },
                .@"--json", .@"-j" => json_mode = true,
            }
        } else if (!std.mem.startsWith(u8, s, "-") and challenge == null) {
            challenge = s;
        }
    }
    const chal = challenge orelse {
        common.printStr(
            "Usage: dsx auth sign <challenge> [--key <seed-path>] [--json]\n",
        );
        return common.failExit();
    };
    if (!std.mem.startsWith(u8, chal, "diosix-challenge:")) {
        common.printStr(
            "Error: Challenge must begin with 'diosix-challenge:'.\n",
        );
        return common.failExit();
    }
    const raw = common.readBinaryFile(key_path, MAX_SEED_FILE_BYTES) catch |e| {
        common.printApiError("Read ML-DSA-87 passkey seed", e);
        return common.failExit();
    };
    defer common.zeroAndUnmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);
    var seed: [MLDSA87.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    if (trimmed.len != MLDSA87.seed_length * 2) {
        common.printStr("Error: Invalid ML-DSA-87 private seed format.\n");
        return common.failExit();
    }
    const dec = passkey.hexToBytes(trimmed, &seed) orelse {
        common.printStr("Error: Invalid hex seed in private key file.\n");
        return common.failExit();
    };
    if (dec.len != MLDSA87.seed_length) return common.failExit();

    const sig_hex = try signChallengeWithSeed(alloc, &seed, chal);
    defer alloc.free(sig_hex);
    if (json_mode) {
        common.printFmt(
            "{{\"algorithm\":\"ml-dsa-87\",\"signature_hex\":\"{s}\"}}\n",
            .{sig_hex},
        );
    } else {
        common.printFmt("{s}\n", .{sig_hex});
    }
}

fn removeBlobFromKeyFile(
    allocator: std.mem.Allocator,
    path: []const u8,
    blob: []const u8,
) !void {
    const lock_path = try allocator.print("{s}.lock", .{path});
    defer allocator.free(lock_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    const content = common.readBinaryFile(
        path,
        MAX_AUTHORIZED_PASSKEYS_BYTES,
    ) catch |e| {
        if (e == error.FileNotFound) return;
        return e;
    };
    defer common.unmapBinaryFile(content);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var line_it = std.mem.splitScalar(u8, content, '\n');
    while (line_it.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0) continue;
        if (std.mem.indexOf(u8, line, blob) != null) continue;
        try out.appendSlice(allocator, line);
        try out.append(allocator, '\n');
    }
    try common.writePrivateFile(path, out.items);
}

pub fn cmdAuthRevoke(
    allocator: std.mem.Allocator,
    exe_name: []const u8,
    args: []const [*:0]const u8,
    entries: []const passkey.PasskeyEntry,
    auth_pk_path: []const u8,
    json_mode: bool,
) void {
    if (args.len < 2) {
        common.printFmt(
            "Usage: {s} auth revoke <id|fingerprint|label> [--json]\n",
            .{exe_name},
        );
        return common.failExit();
    }
    const target = std.mem.span(args[1]);
    const target_id = std.fmt.parseInt(usize, target, 10) catch 0;
    var match_idx: ?usize = null;
    var match_count: usize = 0;
    for (entries, 0..) |entry, idx| {
        const fp_match = target.len >= 4 and
            std.mem.startsWith(u8, &entry.fingerprint_hex, target);
        const cmt_match = entry.comment.len > 0 and
            std.mem.eql(u8, entry.comment, target);
        if ((target_id > 0 and target_id == idx + 1) or
            fp_match or cmt_match)
        {
            match_idx = idx;
            match_count += 1;
        }
    }
    if (match_count > 1) {
        common.printFmt(
            "Error: Selector '{s}' matches {d} passkeys; " ++
                "use full fingerprint or ID.\n",
            .{ target, match_count },
        );
        return common.failExit();
    }
    const rev_idx = match_idx orelse {
        common.printFmt(
            "Error: Enrolled passkey '{s}' not found.\n",
            .{target},
        );
        return common.failExit();
    };
    const revoked = entries[rev_idx];
    removeBlobFromKeyFile(
        allocator,
        auth_pk_path,
        revoked.base64_blob,
    ) catch |err| {
        common.printApiError("Update authorized_passkeys", err);
        return common.failExit();
    };
    removeBlobFromKeyFile(
        allocator,
        passkey.ROOT_AUTHORIZED_KEYS_PATH,
        revoked.base64_blob,
    ) catch |err| {
        common.printApiError("Update root authorized_keys", err);
        return common.failExit();
    };
    if (json_mode) {
        common.printFmt(
            "{{\"status\":\"revoked\",\"fingerprint\":\"{s}\"}}\n",
            .{&revoked.fingerprint_hex},
        );
    } else {
        common.printFmt(
            "✓ Revoked passkey ({s}, fingerprint {s})\n",
            .{ revoked.kind.label(), &revoked.fingerprint_hex },
        );
    }
}

pub fn cmdAuthVerify(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    entries: []const passkey.PasskeyEntry,
    initial_json: bool,
) !void {
    if (args.len < 2) {
        common.printStr(
            "Usage: dsx auth verify <signature-hex> " ++
                "[--challenge <str>] [--policy pqc|cnsa|any] [--json]\n",
        );
        return common.failExit();
    }
    var json_mode = initial_json;
    const sig_hex = std.mem.span(args[1]);
    var challenge_override: ?[]const u8 = null;
    var policy: passkey.VerifyPolicy = .pqc_only;
    var idx: usize = 2;
    while (idx < args.len) : (idx += 1) {
        const span = std.mem.span(args[idx]);
        if (std.meta.stringToEnum(AuthVerifyOption, span)) |opt| {
            switch (opt) {
                .@"--challenge", .@"-c" => if (idx + 1 < args.len) {
                    idx += 1;
                    challenge_override = std.mem.span(args[idx]);
                },
                .@"--policy" => if (idx + 1 < args.len) {
                    idx += 1;
                    const pv = std.mem.span(args[idx]);
                    if (std.meta.stringToEnum(PolicyChoice, pv)) |pc| {
                        policy = switch (pc) {
                            .pqc => .pqc_only,
                            .cnsa => .cnsa_transition,
                            .any => .any_enrolled,
                        };
                    }
                },
                .@"--allow-classical" => policy = .any_enrolled,
                .@"--json", .@"-j" => json_mode = true,
            }
        }
    }

    const stored = consumeChallengeStateAlloc(allocator) catch {
        common.printStr(
            "Error: No active unexpired challenge found. Run " ++
                "'dsx auth challenge' first.\n",
        );
        return common.failExit();
    };
    defer allocator.free(stored);
    if (challenge_override) |co| {
        if (!std.mem.eql(u8, co, stored)) {
            common.printStr("Error: Challenge does not match active state.\n");
            return common.failExit();
        }
    }
    const dom_msg = try buildAuthSignMessageAlloc(allocator, stored);
    defer allocator.free(dom_msg);

    const match_res = passkey.verifyChallengeSignatureWithPolicy(
        entries,
        dom_msg,
        sig_hex,
        policy,
    ) orelse if (policy != .pqc_only and
        sig_hex.len != passkey.MLDSA87_SIG_HEX_LEN)
        passkey.verifyChallengeSignatureWithPolicy(
            entries,
            stored,
            sig_hex,
            policy,
        )
    else
        null;

    if (match_res) |match_idx| {
        const matched = entries[match_idx];
        if (json_mode) {
            common.printFmt(
                "{{\"verified\":true,\"fingerprint\":\"{s}\"," ++
                    "\"kind\":\"{s}\"}}\n",
                .{ &matched.fingerprint_hex, matched.kind.label() },
            );
        } else {
            common.printFmt(
                "✓ Passkey signature verified ({s}, fingerprint {s})\n",
                .{ matched.kind.label(), &matched.fingerprint_hex },
            );
        }
    } else {
        common.printStr(if (json_mode)
            "{\"verified\":false}\n"
        else
            "Error: Passkey signature verification failed.\n");
        common.failExit();
    }
}

test "auth/pqc: ML-DSA-87 enroll keygen, challenge sign & verify" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const key_out = ".zig-cache/test-pqc-passkey.seed";
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(key_out, &zbuf).?;
    _ = std.os.linux.unlink(pz.ptr);
    defer _ = std.os.linux.unlink(pz.ptr);

    const seed: [MLDSA87.seed_length]u8 = @splat(0x5b);
    const line = try generatePqcKeyLineFromSeed(
        alloc,
        key_out,
        &seed,
        "cnsa2-op@diosix",
    );
    defer alloc.free(line);

    var entries: [2]passkey.PasskeyEntry = undefined;
    const cnt = passkey.parseAuthorizedPasskeys(line, &entries);
    try t.expectEqual(@as(usize, 1), cnt);
    try t.expectEqual(passkey.PasskeyKind.pqc_mldsa87, entries[0].kind);
    try t.expect(entries[0].isCnsaCompliant());

    const chal = "diosix-challenge:deadbeef";
    const sig_hex = try signChallengeWithSeed(alloc, &seed, chal);
    defer alloc.free(sig_hex);
    const dom_msg = try buildAuthSignMessageAlloc(alloc, chal);
    defer alloc.free(dom_msg);
    try t.expectEqual(
        @as(?usize, 0),
        passkey.verifyChallengeSignature(entries[0..cnt], dom_msg, sig_hex),
    );
    try t.expect(
        passkey.verifyChallengeSignature(
            entries[0..cnt],
            chal,
            sig_hex,
        ) == null,
    );
    const bad = passkey.verifyChallengeSignature(
        entries[0..cnt],
        "tampered",
        sig_hex,
    );
    try t.expect(bad == null);
}
