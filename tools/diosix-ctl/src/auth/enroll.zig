// Diosix Zero-Password Passkey Enrollment CLI Handler (dsx auth enroll).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passkey = @import("../passkey.zig");
const common = @import("../common.zig");
const hardware = @import("hardware.zig");
const pqc = @import("pqc.zig");

const printStr = common.printStr;
const sanitizeJsonStr = common.sanitizeJsonStr;
const trimWhitespace = common.trimWhitespace;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;
const generateEntropyBytes = common.generateEntropyBytes;

const MAX_PUBKEY_FILE_BYTES: usize = 8192;

pub const AuthEnrollOption = enum {
    @"--key",
    @"-k",
    @"--file",
    @"-f",
    @"--label",
    @"-l",
    @"--comment",
    @"--key-out",
    @"--passphrase",
    @"--passphrase-stdin",
    @"--stdin",
    @"--allow-classical",
    @"--pqc",
    @"--tpm",
    @"--fido2",
    @"--qr",
    @"--json",
    @"-j",
};

/// Validates whether a passkey kind is permitted for enrollment (DSX-037):
/// - Unverifiable `ecdsa-sha2-nistp256` (`.ssh_ecdsa`) is always rejected.
/// - CNSA keys (`pqc_mldsa87`, `ssh_ecdsa_p384`) are always allowed.
/// - FIDO2 hardware keys require `--fido2` or `--allow-classical`.
/// - Classical `ssh_ed25519` requires `--allow-classical`.
pub fn isEnrollmentKindAllowed(
    kind: passkey.PasskeyKind,
    allow_classical: bool,
    fido2_mode: bool,
) bool {
    return switch (kind) {
        .pqc_mldsa87, .ssh_ecdsa_p384 => true,
        .fido2_ed25519, .fido2_ecdsa => fido2_mode or allow_classical,
        .ssh_ed25519 => allow_classical,
        .ssh_ecdsa => false,
    };
}

pub fn cmdAuthEnroll(
    args: []const [*:0]const u8,
    seat_profile: []const u8,
    initial_json: bool,
) !void {
    const sys_cfg = common.loadRuntimeSystemConfig();
    var key_arg: ?[]const u8 = null;
    var file_arg: ?[]const u8 = null;
    var label_arg: []const u8 = "operator@diosix";
    var comment_arg: ?[]const u8 = null;
    var key_out_arg: ?[]const u8 = null;
    var read_stdin_pass = false;
    var allow_classical = false;
    var pqc_mode = false;
    var tpm_mode = false;
    var fido2_mode = false;
    var qr_mode = false;
    var json_mode = initial_json;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.meta.stringToEnum(AuthEnrollOption, span)) |opt| {
            switch (opt) {
                .@"--key", .@"-k" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--key' requires a public key.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    key_arg = std.mem.span(args[i]);
                },
                .@"--file", .@"-f" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--file' requires a file path.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    file_arg = std.mem.span(args[i]);
                },
                .@"--label", .@"-l" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--label' requires a label.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    label_arg = std.mem.span(args[i]);
                },
                .@"--comment" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--comment' requires a value.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    comment_arg = std.mem.span(args[i]);
                },
                .@"--key-out" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--key-out' requires a path.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    key_out_arg = std.mem.span(args[i]);
                },
                .@"--passphrase" => {
                    printStr(
                        "Error: '--passphrase' on argv is forbidden " ++
                            "(exposes secrets in /proc/cmdline). Use " ++
                            "'--stdin' or DIOSIX_PASSKEY_PASSPHRASE.\n",
                    );
                    return common.failExit();
                },
                .@"--passphrase-stdin", .@"--stdin" => read_stdin_pass = true,
                .@"--allow-classical" => allow_classical = true,
                .@"--pqc" => pqc_mode = true,
                .@"--tpm" => tpm_mode = true,
                .@"--fido2" => fido2_mode = true,
                .@"--qr" => qr_mode = true,
                .@"--json", .@"-j" => json_mode = true,
            }
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return common.failExit();
        }
    }

    const allocator = std.heap.page_allocator;

    if (qr_mode) {
        var nonce_bytes: [passkey.CHALLENGE_BYTES]u8 = undefined;
        try generateEntropyBytes(&nonce_bytes);
        defer std.crypto.secureZero(u8, &nonce_bytes);
        var nonce_hex_buf: [passkey.CHALLENGE_HEX_LEN]u8 = undefined;
        const nonce_hex = passkey.bytesToHex(&nonce_bytes, &nonce_hex_buf);
        const qr_chal = try allocator.print(
            "diosix-challenge:{s}",
            .{nonce_hex},
        );
        defer allocator.free(qr_chal);
        try pqc.storeChallengeState(allocator, qr_chal);
        const uri = try passkey.formatEnrollmentQrUri(
            allocator,
            nonce_hex,
            seat_profile,
        );
        defer allocator.free(uri);

        if (json_mode) {
            const uri_esc = try common.escapeJsonAlloc(allocator, uri);
            defer allocator.free(uri_esc);
            const seat_esc = try common.escapeJsonAlloc(
                allocator,
                seat_profile,
            );
            defer allocator.free(seat_esc);
            common.printFmt(
                "{{\"status\":\"qr_ready\",\"uri\":\"{s}\"," ++
                    "\"seat\":\"{s}\",\"challenge\":\"{s}\"}}\n",
                .{ uri_esc, seat_esc, qr_chal },
            );
        } else {
            common.printFmt("WebAuthn passkey QR URI : {s}\n", .{uri});
        }
        return;
    }

    const auth_pk_path = try allocator.print(
        "{s}/authorized_passkeys",
        .{sys_cfg.keysDir()},
    );
    defer allocator.free(auth_pk_path);

    // GAP-053: enforce MAX_PASSKEYS capacity BEFORE creating/overwriting keys.
    if (readBinaryFile(auth_pk_path, pqc.MAX_AUTHORIZED_PASSKEYS_BYTES)) |raw| {
        defer unmapBinaryFile(raw);
        const existing = try allocator.alloc(
            passkey.PasskeyEntry,
            passkey.MAX_PASSKEYS,
        );
        defer allocator.free(existing);
        if (passkey.parseAuthorizedPasskeys(raw, existing) >=
            passkey.MAX_PASSKEYS)
        {
            common.printFmt(
                "Error: Passkey limit ({d}) reached; revoke an existing " ++
                    "key before enrolling another.\n",
                .{passkey.MAX_PASSKEYS},
            );
            return common.failExit();
        }
    } else |err| if (err != error.FileNotFound) {
        common.printApiError("Read authorized_passkeys", err);
        return common.failExit();
    }

    // GAP-053: validate comment/label BEFORE overwriting live private keys.
    const eff_comment = comment_arg orelse label_arg;
    if (!passkey.isValidComment(eff_comment) or
        !passkey.isValidComment(label_arg))
    {
        printStr("Error: Invalid characters in '--comment' or '--label'.\n");
        return common.failExit();
    }

    var stdin_pass_buf: [256]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &stdin_pass_buf);
    const passphrase_arg: ?[]const u8 = if (read_stdin_pass)
        pqc.readPassphraseFromStdin(&stdin_pass_buf) catch {
            printStr("Error: Failed to read passphrase from stdin.\n");
            return common.failExit();
        }
    else
        null;

    var synth_line: ?[]u8 = null;
    defer if (synth_line) |l| allocator.free(l);
    var file_mapped: ?[]u8 = null;
    defer if (file_mapped) |m| unmapBinaryFile(m);

    var line_to_enroll: ?[]const u8 = key_arg;
    if (line_to_enroll == null and file_arg != null) {
        if (readBinaryFile(file_arg.?, MAX_PUBKEY_FILE_BYTES)) |fbytes| {
            file_mapped = fbytes;
            line_to_enroll = trimWhitespace(fbytes);
        } else |_| {
            printStr("Error: Could not read public key file.\n");
            common.failExit();
            return;
        }
    } else if (line_to_enroll == null and pqc_mode) {
        const def_pqc = try std.fmt.allocPrint(
            allocator,
            "{s}/{s}",
            .{ sys_cfg.keysDir(), pqc.DEFAULT_PQC_KEY_FILENAME },
        );
        defer allocator.free(def_pqc);
        const key_dest = key_out_arg orelse def_pqc;
        synth_line = pqc.generatePqcKeyAndLineWithPassphrase(
            allocator,
            key_dest,
            eff_comment,
            passphrase_arg,
        ) catch |err| {
            common.printApiError("Generate ML-DSA-87 passkey", err);
            common.failExit();
            return;
        };
        line_to_enroll = synth_line;
    } else if (line_to_enroll == null and (tpm_mode or fido2_mode)) {
        synth_line = hardware.enrollHardwarePasskeyAt(
            allocator,
            sys_cfg.keysDir(),
            key_out_arg,
            tpm_mode,
            label_arg,
        ) catch |err| {
            common.printApiError("Enroll hardware passkey", err);
            common.failExit();
            return;
        };
        line_to_enroll = synth_line;
    }

    if (line_to_enroll == null) {
        printStr(
            "Error: Specify '--pqc', '--key <pubkey>', '--file <path>', " ++
                "'--tpm', '--fido2', or '--qr'.\n",
        );
        common.failExit();
        return;
    }

    const validated = passkey.parsePasskeyLine(line_to_enroll.?) orelse {
        printStr(
            "Error: Invalid OpenSSH or FIDO2 passkey public key format.\n",
        );
        common.failExit();
        return;
    };

    if (!isEnrollmentKindAllowed(validated.kind, allow_classical, fido2_mode)) {
        if (validated.kind == .ssh_ecdsa) {
            printStr(
                "Error: Classical ecdsa-sha2-nistp256 keys are unsupported; " ++
                    "use ML-DSA-87 (--pqc) or ECDSA P-384.\n",
            );
        } else {
            printStr(
                "Error: Non-CNSA key rejected; pass '--allow-classical' to " ++
                    "enroll classical/FIDO2 keys.\n",
            );
        }
        common.failExit();
        return;
    }

    // DSX-037: flock-lock both key files to prevent enroll/revoke race.
    try pqc.appendKeyLineLocked(allocator, auth_pk_path, line_to_enroll.?);
    try pqc.appendKeyLineLocked(
        allocator,
        passkey.ROOT_AUTHORIZED_KEYS_PATH,
        line_to_enroll.?,
    );

    if (json_mode) {
        const comment_buf = try allocator.alloc(u8, validated.comment.len);
        defer allocator.free(comment_buf);
        common.printFmt(
            "{{\"status\":\"enrolled\",\"kind\":\"{s}\"," ++
                "\"fingerprint\":\"{s}\",\"comment\":\"{s}\"}}\n",
            .{
                validated.kind.label(),
                &validated.fingerprint_hex,
                sanitizeJsonStr(comment_buf, validated.comment),
            },
        );
    } else {
        common.printFmt(
            "✓ Enrolled passkey ({s}, fingerprint {s})\n",
            .{ validated.kind.label(), &validated.fingerprint_hex },
        );
    }
}

test "auth/enroll: DSX-037 classical gating and unverifiable ssh_ecdsa reject" {
    std.testing.refAllDecls(@This());
    _ = hardware;
    const t = std.testing;
    try t.expectEqual(
        AuthEnrollOption.@"--tpm",
        std.meta.stringToEnum(AuthEnrollOption, "--tpm").?,
    );
    try t.expect(isEnrollmentKindAllowed(.pqc_mldsa87, false, false));
    try t.expect(isEnrollmentKindAllowed(.ssh_ecdsa_p384, false, false));
    try t.expect(!isEnrollmentKindAllowed(.ssh_ed25519, false, false));
    try t.expect(isEnrollmentKindAllowed(.ssh_ed25519, true, false));
    try t.expect(!isEnrollmentKindAllowed(.fido2_ed25519, false, false));
    try t.expect(isEnrollmentKindAllowed(.fido2_ed25519, false, true));
    try t.expect(!isEnrollmentKindAllowed(.ssh_ecdsa, true, true));
}
