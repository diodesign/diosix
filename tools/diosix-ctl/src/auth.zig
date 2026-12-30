// Diosix Zero-Password Passkey Authentication CLI (dsx auth).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("api.zig");
const passkey = @import("passkey.zig");
const common = @import("common.zig");
const sysconfig = @import("sysconfig.zig");
const enroll = @import("auth/enroll.zig");
const pqc = @import("auth/pqc.zig");
pub const hardware = @import("auth/hardware.zig");

pub const AuthEnrollOption = enroll.AuthEnrollOption;
pub const cmdAuthEnroll = enroll.cmdAuthEnroll;

const printStr = common.printStr;
const printFmt = common.printFmt;
const sanitizeJsonStr = common.sanitizeJsonStr;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;
const fileExistsPath = common.fileExistsPath;
const detectSeatProfile = common.detectSeatProfile;
const detectBootMode = common.detectBootMode;
const generateEntropyBytes = common.generateEntropyBytes;

const AuthSubcommand = enum {
    status,
    list,
    ls,
    challenge,
    enroll,
    revoke,
    remove,
    rm,
    sign,
    verify,
};

const MAX_AUTHORIZED_PASSKEYS_BYTES = pqc.MAX_AUTHORIZED_PASSKEYS_BYTES;

/// Renders the enrolled passkeys as the `dsx auth list --json` document.
/// The caller frees the result with `allocator`.
fn passkeyListJson(
    allocator: std.mem.Allocator,
    entries: []const passkey.PasskeyEntry,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "{\"passkeys\":[");
    for (entries, 0..) |entry, idx| {
        const sep: []const u8 = if (idx > 0) "," else "";
        // Sanitizing only removes characters, so the comment length bounds it.
        const comment = try allocator.alloc(u8, entry.comment.len);
        defer allocator.free(comment);
        try out.print(
            allocator,
            "{s}{{\"index\":{d},\"kind\":\"{s}\"," ++
                "\"key_type\":\"{s}\",\"fingerprint\":\"{s}\"," ++
                "\"comment\":\"{s}\"}}",
            .{
                sep,
                idx + 1,
                entry.kind.label(),
                entry.key_type,
                &entry.fingerprint_hex,
                sanitizeJsonStr(comment, entry.comment),
            },
        );
    }
    try out.appendSlice(allocator, "]}\n");
    return out.toOwnedSlice(allocator);
}

pub fn cmdAuth(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    const exe_name = common.getExeName();
    const sys_cfg = common.loadRuntimeSystemConfig();
    const allocator = std.heap.page_allocator;
    _ = client;
    if (args.len == 0) {
        printFmt(
            \\Usage:
            \\  {s} auth status [--json]            Display passkey posture
            \\  {s} auth list [--json]              List enrolled passkeys
            \\  {s} auth enroll [options] [--json]  Enroll PQC/FIDO2/TPM/QR key
            \\      [--pqc [--key-out P] [--comment C]]
            \\      [--key <pubkey>|--file <path>|--tpm|--fido2|--qr]
            \\  {s} auth revoke <id|fp|label>       Revoke enrolled passkey
            \\  {s} auth challenge [--json]         Generate 256-bit nonce
            \\  {s} auth sign <chal> [--key K] [-j] Sign with ML-DSA-87 seed
            \\  {s} auth verify <sig-hex> [options] Verify ML-DSA-87/ECDSA/Ed
            \\      [--challenge <str>] [--json]
            \\
        , .{
            exe_name, exe_name, exe_name, exe_name,
            exe_name, exe_name, exe_name,
        });
        return;
    }

    const subcmd = std.mem.span(args[0]);
    var json_mode = false;
    for (args[1..]) |arg| {
        if (common.isJsonFlag(std.mem.span(arg))) {
            json_mode = true;
        }
    }

    _ = linux.mkdir(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    common.ensurePrivateDir(sys_cfg.keysDir());
    _ = linux.mkdir(sysconfig.RUN_DIOSIX_DIR, 0o755);
    _ = linux.mkdir(sysconfig.ROOT_SSH_DIR, 0o700);

    const auth_pk_path = try allocator.print(
        "{s}/authorized_passkeys",
        .{sys_cfg.keysDir()},
    );
    defer allocator.free(auth_pk_path);

    var pk_mapped: ?[]u8 = null;
    defer if (pk_mapped) |m| unmapBinaryFile(m);
    const entries = try allocator.alloc(
        passkey.PasskeyEntry,
        passkey.MAX_PASSKEYS,
    );
    defer allocator.free(entries);
    var entry_count: usize = 0;
    if (readBinaryFile(auth_pk_path, MAX_AUTHORIZED_PASSKEYS_BYTES)) |content| {
        pk_mapped = content;
        entry_count = passkey.parseAuthorizedPasskeys(content, entries);
    } else |err| {
        if (err != error.FileNotFound) {
            common.printApiError("Read authorized_passkeys", err);
            common.failExit();
            return;
        }
    }

    const seat_profile = detectSeatProfile();
    const boot_mode = detectBootMode();
    const fido2_dev: ?[]const u8 = if (fileExistsPath(
        sysconfig.DEV_HIDRAW0_PATH,
    ))
        "/dev/hidraw0"
    else if (fileExistsPath(sysconfig.DEV_HIDRAW1_PATH))
        "/dev/hidraw1"
    else
        null;
    const tpm2_dev: ?[]const u8 = if (fileExistsPath(
        sysconfig.DEV_TPMRM0_PATH,
    ))
        "/dev/tpmrm0"
    else if (fileExistsPath(sysconfig.DEV_TPM0_PATH))
        "/dev/tpm0 (no resource manager)"
    else
        null;
    const has_fido2 = fido2_dev != null;
    const has_tpm2 = tpm2_dev != null;

    const cmd = std.meta.stringToEnum(AuthSubcommand, subcmd) orelse {
        printFmt(
            "Error: Unknown auth subcommand '{s}'. Use '{s} auth' for usage.\n",
            .{ subcmd, exe_name },
        );
        common.failExit();
        return;
    };

    switch (cmd) {
        .status, .list, .ls, .challenge => {
            for (args[1..]) |arg| {
                const span = std.mem.span(arg);
                if (!common.isJsonFlag(span) and
                    std.mem.startsWith(u8, span, "-"))
                {
                    printFmt("Error: Unknown option '{s}'.\n", .{span});
                    return common.failExit();
                }
            }
        },
        else => {},
    }

    switch (cmd) {
        .status => {
            if (json_mode) {
                printFmt(
                    "{{\"password_login\":\"disabled\"," ++
                        "\"boot_mode\":\"{s}\",\"seat_profile\":\"{s}\"," ++
                        "\"fido2_token\":{s},\"tpm2_available\":{s}," ++
                        "\"enrolled_passkeys\":{d}}}\n",
                    .{
                        boot_mode,
                        seat_profile,
                        if (has_fido2) "true" else "false",
                        if (has_tpm2) "true" else "false",
                        entry_count,
                    },
                );
            } else {
                var fido_buf: [64]u8 = undefined;
                const fido_str = if (fido2_dev) |d|
                    std.fmt.bufPrint(&fido_buf, "detected ({s})", .{d}) catch
                        "detected"
                else
                    "not connected";
                var tpm_buf: [64]u8 = undefined;
                const tpm_str = if (tpm2_dev) |d|
                    std.fmt.bufPrint(&tpm_buf, "available ({s})", .{d}) catch
                        "available"
                else
                    "not detected";
                printFmt(
                    \\Password login   : disabled (passkey-only)
                    \\Boot mode        : {s}
                    \\Seat profile     : {s}
                    \\FIDO2 USB token  : {s}
                    \\Platform TPM 2.0 : {s}
                    \\Enrolled keys    : {d} passkey(s)
                    \\
                , .{
                    boot_mode, seat_profile, fido_str, tpm_str, entry_count,
                });
            }
        },
        .list, .ls => {
            if (json_mode) {
                const json = try passkeyListJson(
                    allocator,
                    entries[0..entry_count],
                );
                defer allocator.free(json);
                printStr(json);
                return;
            }

            printStr(
                "ID   Kind            Key type                           " ++
                    "Fingerprint       Comment\n",
            );
            printStr(
                "-------------------------------------------------------" ++
                    "----------------------------------------\n",
            );
            if (entry_count == 0) {
                printStr(
                    "(No passkeys enrolled in " ++
                        "/var/lib/diosix/keys/authorized_passkeys)\n",
                );
                return;
            }
            for (entries[0..entry_count], 0..) |entry, idx| {
                const cmt = if (entry.comment.len > 0) entry.comment else "-";
                printFmt(
                    "{d:<4} {s:<15} {s:<34} {s:<17} {s}\n",
                    .{
                        idx + 1,
                        entry.kind.label(),
                        entry.key_type,
                        &entry.fingerprint_hex,
                        cmt,
                    },
                );
            }
        },
        .challenge => {
            var nonce_bytes: [passkey.CHALLENGE_BYTES]u8 = undefined;
            try generateEntropyBytes(&nonce_bytes);
            defer std.crypto.secureZero(u8, &nonce_bytes);
            var nonce_hex_buf: [passkey.CHALLENGE_HEX_LEN]u8 = undefined;
            const nonce_hex = passkey.bytesToHex(&nonce_bytes, &nonce_hex_buf);

            const chal_str = try allocator.print(
                "diosix-challenge:{s}",
                .{nonce_hex},
            );
            defer allocator.free(chal_str);
            try pqc.storeChallengeState(allocator, chal_str);

            if (json_mode) {
                printFmt(
                    "{{\"challenge\":\"{s}\",\"nonce\":\"{s}\"}}\n",
                    .{ chal_str, nonce_hex },
                );
            } else {
                printFmt("Challenge : {s}\n", .{chal_str});
            }
        },
        .enroll => try cmdAuthEnroll(args, seat_profile, json_mode),
        .revoke, .remove, .rm => pqc.cmdAuthRevoke(
            allocator,
            exe_name,
            args,
            entries[0..entry_count],
            auth_pk_path,
            json_mode,
        ),
        .sign => try pqc.cmdAuthSign(args, json_mode),
        .verify => try pqc.cmdAuthVerify(
            allocator,
            args,
            entries[0..entry_count],
            json_mode,
        ),
    }
}

test "auth_cmd: subcommand and option enums parse cleanly" {
    std.testing.refAllDecls(@This());
    _ = enroll;
    _ = pqc;
    try std.testing.expectEqual(
        AuthSubcommand.enroll,
        std.meta.stringToEnum(AuthSubcommand, "enroll").?,
    );
    try std.testing.expectEqual(
        AuthEnrollOption.@"--tpm",
        std.meta.stringToEnum(AuthEnrollOption, "--tpm").?,
    );
}

test "auth_cmd: passkeyListJson sanitizes and never truncates" {
    const allocator = std.testing.allocator;
    const long_comment: [300]u8 = @splat('c');
    const comment = long_comment ++ "\"\\";
    const entry = passkey.PasskeyEntry{
        .kind = .ssh_ed25519,
        .key_type = "ssh-ed25519",
        .base64_blob = "",
        .comment = comment,
        .ed25519_pubkey = null,
        .fingerprint_hex = "0123456789abcdef".*,
    };
    const entries = [_]passkey.PasskeyEntry{ entry, entry };
    const json = try passkeyListJson(allocator, &entries);
    defer allocator.free(json);
    const expected = try allocator.print(
        "{{\"passkeys\":[" ++
            "{{\"index\":1,\"kind\":\"ssh-ed25519\"," ++
            "\"key_type\":\"ssh-ed25519\"," ++
            "\"fingerprint\":\"0123456789abcdef\"," ++
            "\"comment\":\"{s}\"}}," ++
            "{{\"index\":2,\"kind\":\"ssh-ed25519\"," ++
            "\"key_type\":\"ssh-ed25519\"," ++
            "\"fingerprint\":\"0123456789abcdef\"," ++
            "\"comment\":\"{s}\"}}]}}\n",
        .{ &long_comment, &long_comment },
    );
    defer allocator.free(expected);
    try std.testing.expectEqualStrings(expected, json);
}
