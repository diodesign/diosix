// CNSA 2.0 Post-Quantum ML-DSA-87 Passkey Enrollment & Challenge Signing.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const passkey = @import("../passkey.zig");
const hardware = @import("hardware.zig");
const revoke = @import("pqc/revoke.zig");
const seal = @import("pqc/seal.zig");

const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

pub const DEFAULT_PQC_KEY_FILENAME = "passkey_mldsa87";
pub const SEAL_KEY_FILENAME = seal.SEAL_KEY_FILENAME;
pub const AUTH_SIGN_DOMAIN = "diosix-auth-sign-v1:";
pub const CHALLENGE_TTL_SEC: i64 = 120;
pub const CHALLENGE_LOCK_PATH = "/run/diosix/auth-challenge.lock";
pub const MAX_CHALLENGE_STATE_BYTES: usize = 512;
pub const MAX_AUTHORIZED_PASSKEYS_BYTES = revoke.MAX_AUTHORIZED_PASSKEYS_BYTES;
pub const appendKeyLineLocked = revoke.appendKeyLineLocked;
pub const removeBlobFromKeyFile = revoke.removeBlobFromKeyFile;
pub const cmdAuthRevoke = revoke.cmdAuthRevoke;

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
    @"--passphrase",
    @"--passphrase-stdin",
    @"--stdin",
    @"--json",
    @"-j",
};

/// Reads a single passphrase line from stdin into `buf`, stripping trailing
/// CR/LF. Caller MUST `secureZero` `buf` after use.
pub fn readPassphraseFromStdin(buf: []u8) ![]const u8 {
    var n: usize = 0;
    while (n < buf.len) {
        const rc = std.os.linux.read(
            std.os.linux.STDIN_FILENO,
            buf[n..].ptr,
            1,
        );
        const s: isize = @bitCast(rc);
        if (s < 0) {
            if (std.os.linux.errno(rc) == .INTR) continue;
            return error.ReadFailed;
        }
        if (s == 0 or buf[n] == '\n') break;
        n += 1;
    }
    while (n > 0 and buf[n - 1] == '\r') n -= 1;
    if (n == 0) return error.EmptyPassphrase;
    return buf[0..n];
}

fn buildSeedFromEntropy(out_seed: *[MLDSA87.seed_length]u8) !void {
    try common.generateEntropyBytes(out_seed);
    var tpm_rnd: [MLDSA87.seed_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &tpm_rnd);
    if (hardware.readTpm2HardwareSeed(&tpm_rnd)) {
        for (out_seed, tpm_rnd) |*dst, src| dst.* ^= src;
    }
}

pub fn generatePqcKeyAndLineWithPassphrase(
    allocator: std.mem.Allocator,
    key_out_path: []const u8,
    comment: []const u8,
    passphrase_opt: ?[]const u8,
) ![]u8 {
    var seed: [MLDSA87.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try buildSeedFromEntropy(&seed);
    return generatePqcKeyLineFromSeedWithPassphrase(
        allocator,
        key_out_path,
        &seed,
        comment,
        passphrase_opt,
    );
}

pub fn generatePqcKeyLineFromSeedWithPassphrase(
    allocator: std.mem.Allocator,
    key_out_path: []const u8,
    seed: *const [MLDSA87.seed_length]u8,
    comment: []const u8,
    passphrase_opt: ?[]const u8,
) ![]u8 {
    const kp = try allocator.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        allocator.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed.*);

    // DSX-037: seal/encrypt seed at rest (never store raw plaintext hex).
    try seal.sealSeedToFile(allocator, key_out_path, seed, passphrase_opt);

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

/// Signs `challenge` with FIPS 204 hedged ML-DSA-87 (32 bytes CSPRNG noise)
/// using mandatory `AUTH_SIGN_DOMAIN` domain separation (DSX-037).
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
    var noise: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &noise);
    try common.generateEntropyBytes(&noise);
    const sig = try kp.sign(msg, noise);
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
    // DSX-037: use monotonic clock so wall-clock jumps cannot extend TTL.
    const now = common.nowMonotonicSec();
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
    const now = common.nowMonotonicSec();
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
    var read_stdin_pass = false;
    var challenge: ?[]const u8 = null;
    var json_mode = initial_json;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(SignOption, s)) |opt| {
            switch (opt) {
                .@"--key", .@"-k" => {
                    if (i + 1 >= args.len) {
                        common.printStr("Error: '--key' requires a path.\n");
                        return common.failExit();
                    }
                    i += 1;
                    key_path = std.mem.span(args[i]);
                },
                .@"--passphrase" => {
                    common.printStr(
                        "Error: '--passphrase' on argv is forbidden " ++
                            "(exposes secrets in /proc/cmdline). Use " ++
                            "'--stdin' or DIOSIX_PASSKEY_PASSPHRASE.\n",
                    );
                    return common.failExit();
                },
                .@"--passphrase-stdin", .@"--stdin" => read_stdin_pass = true,
                .@"--json", .@"-j" => json_mode = true,
            }
        } else if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return common.failExit();
        } else if (challenge == null) {
            challenge = s;
        }
    }
    const chal = challenge orelse {
        common.printStr(
            "Usage: dsx auth sign <challenge> [--key <path>] " ++
                "[--stdin] [--json]\n",
        );
        return common.failExit();
    };
    if (!std.mem.startsWith(u8, chal, "diosix-challenge:")) {
        common.printStr(
            "Error: Challenge must begin with 'diosix-challenge:'.\n",
        );
        return common.failExit();
    }

    var stdin_pass_buf: [256]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &stdin_pass_buf);
    const passphrase_arg: ?[]const u8 = if (read_stdin_pass)
        readPassphraseFromStdin(&stdin_pass_buf) catch {
            common.printStr("Error: Failed to read passphrase from stdin.\n");
            return common.failExit();
        }
    else
        null;

    var seed: [MLDSA87.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    seal.loadSeedFromFile(alloc, key_path, passphrase_arg, &seed) catch |e| {
        common.printApiError("Unseal ML-DSA-87 passkey seed", e);
        return common.failExit();
    };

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

/// Verifies a passkey signature strictly over `AUTH_SIGN_DOMAIN ++ stored`
/// (DSX-037: no un-domained bare-challenge fallback for any policy).
pub fn verifyDomainSeparatedChallenge(
    allocator: std.mem.Allocator,
    entries: []const passkey.PasskeyEntry,
    stored_challenge: []const u8,
    sig_hex: []const u8,
    policy: passkey.VerifyPolicy,
) !?usize {
    const dom_msg = try buildAuthSignMessageAlloc(allocator, stored_challenge);
    defer allocator.free(dom_msg);
    return passkey.verifyChallengeSignatureWithPolicy(
        entries,
        dom_msg,
        sig_hex,
        policy,
    );
}

pub fn cmdAuthVerify(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    entries: []const passkey.PasskeyEntry,
    initial_json: bool,
) !void {
    var json_mode = initial_json;
    var sig_hex_opt: ?[]const u8 = null;
    var challenge_override: ?[]const u8 = null;
    var policy: passkey.VerifyPolicy = .pqc_only;
    var idx: usize = 1;
    while (idx < args.len) : (idx += 1) {
        const span = std.mem.span(args[idx]);
        if (std.meta.stringToEnum(AuthVerifyOption, span)) |opt| {
            switch (opt) {
                .@"--challenge", .@"-c" => {
                    if (idx + 1 >= args.len) {
                        common.printStr(
                            "Error: '--challenge' requires a value.\n",
                        );
                        return common.failExit();
                    }
                    idx += 1;
                    challenge_override = std.mem.span(args[idx]);
                },
                .@"--policy" => {
                    if (idx + 1 >= args.len) {
                        common.printStr(
                            "Error: '--policy' requires pqc|cnsa|any.\n",
                        );
                        return common.failExit();
                    }
                    idx += 1;
                    const pv = std.mem.span(args[idx]);
                    const pc = std.meta.stringToEnum(PolicyChoice, pv) orelse {
                        common.printFmt(
                            "Error: Invalid '--policy' '{s}' " ++
                                "(expected pqc|cnsa|any).\n",
                            .{pv},
                        );
                        return common.failExit();
                    };
                    policy = switch (pc) {
                        .pqc => .pqc_only,
                        .cnsa => .cnsa_transition,
                        .any => .any_enrolled,
                    };
                },
                .@"--allow-classical" => policy = .any_enrolled,
                .@"--json", .@"-j" => json_mode = true,
            }
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return common.failExit();
        } else if (sig_hex_opt == null) {
            sig_hex_opt = span;
        }
    }
    const sig_hex = sig_hex_opt orelse {
        common.printStr(
            "Usage: dsx auth verify <signature-hex> " ++
                "[--challenge <str>] [--policy pqc|cnsa|any] [--json]\n",
        );
        return common.failExit();
    };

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

    const match_res = try verifyDomainSeparatedChallenge(
        allocator,
        entries,
        stored,
        sig_hex,
        policy,
    );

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

test "auth/pqc: DSX-037 sealed seed, hedged sig & mandatory domain sep" {
    _ = revoke;
    _ = seal;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const dir = ".zig-cache/test-pqc-passkey";
    const key_out = dir ++ "/passkey_mldsa87";
    const seal_k = dir ++ "/" ++ SEAL_KEY_FILENAME;
    const lock_k = seal_k ++ ".lock";
    common.ensurePrivateDir(dir);
    var zb: [3][common.MAX_PATH_LEN]u8 = undefined;
    defer {
        _ = std.os.linux.unlink(common.toPathZ(key_out, &zb[0]).?.ptr);
        _ = std.os.linux.unlink(common.toPathZ(seal_k, &zb[1]).?.ptr);
        _ = std.os.linux.unlink(common.toPathZ(lock_k, &zb[2]).?.ptr);
    }

    const seed: [MLDSA87.seed_length]u8 = @splat(0x5b);
    const line = try generatePqcKeyLineFromSeedWithPassphrase(
        alloc,
        key_out,
        &seed,
        "cnsa2-op@diosix",
        null,
    );
    defer alloc.free(line);

    var entries: [2]passkey.PasskeyEntry = undefined;
    const cnt = passkey.parseAuthorizedPasskeys(line, &entries);
    try t.expectEqual(@as(usize, 1), cnt);
    try t.expectEqual(passkey.PasskeyKind.pqc_mldsa87, entries[0].kind);

    const chal = "diosix-challenge:deadbeef";
    const sig1 = try signChallengeWithSeed(alloc, &seed, chal);
    defer alloc.free(sig1);
    const sig2 = try signChallengeWithSeed(alloc, &seed, chal);
    defer alloc.free(sig2);
    try t.expect(!std.mem.eql(u8, sig1, sig2));
    try t.expectEqual(
        @as(?usize, 0),
        try verifyDomainSeparatedChallenge(
            alloc,
            entries[0..cnt],
            chal,
            sig1,
            .pqc_only,
        ),
    );
    const Ed = std.crypto.sign.Ed25519;
    const kp = try Ed.KeyPair.generateDeterministic(@splat(0x31));
    var b64: [passkey.ED25519_WIRE_B64_LEN]u8 = undefined;
    const ed_line = try alloc.print("ssh-ed25519 {s} e\n", .{
        passkey.encodeOpenSshEd25519BlobBase64(kp.public_key.toBytes(), &b64),
    });
    defer alloc.free(ed_line);
    const ed_n = passkey.parseAuthorizedPasskeys(ed_line, &entries);
    var bare_hex: [passkey.ED25519_SIG_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&(try kp.sign(chal, null)).toBytes(), &bare_hex);
    try t.expect((try verifyDomainSeparatedChallenge(
        alloc,
        entries[0..ed_n],
        chal,
        &bare_hex,
        .any_enrolled,
    )) == null);
}
