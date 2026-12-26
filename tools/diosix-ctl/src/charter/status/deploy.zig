// Diosix Constitutional Charter Deploy Handler (Signed & Unsigned).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const charter = @import("../../charter.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const amend = @import("../amend.zig");
const crypto = @import("../crypto.zig");
const ops = @import("../ops.zig");

const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const printStr = common.printStr;
const printFmt = common.printFmt;
const printApiError = common.printApiError;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;

/// Evaluates constitutional amendment, Principal key pinning, and
/// anti-ransomware invariants for a signed `deploy --file` (GAP-118).
pub fn evaluateSignedFileDeployWithTrust(
    client: *api.DiosixClient,
    parsed: *const charter.ParsedCharter,
    pinned_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
    trust_first_seal: bool,
) amend.AmendmentCheckResult {
    return ops.evaluateProposalWithTrustPolicy(
        client,
        parsed,
        pinned_pk_opt,
        trust_first_seal,
    );
}

pub fn evaluateSignedFileDeploy(
    client: *api.DiosixClient,
    parsed: *const charter.ParsedCharter,
    trust_first_seal: bool,
) amend.AmendmentCheckResult {
    return ops.evaluateDeployAgainstState(client, parsed, trust_first_seal);
}

/// Enforces `/etc/diosix/principal.pub` pinning and `--trust-first-seal`
/// for unsigned `deploy --file` requests (GAP-118).
pub fn evaluateUnsignedFileDeployTrust(
    pinned_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
    trust_first_seal: bool,
) !void {
    if (pinned_pk_opt != null) {
        return error.PinnedPrincipalRequiresSignedCharter;
    }
    if (!trust_first_seal) {
        return error.UnpinnedPrincipalDenied;
    }
}

fn rollbackActiveCharter(prev_active: ?[]u8) void {
    if (prev_active) |pa| {
        ops.saveActiveCharterFile(pa);
    } else {
        var az: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(sysconfig.ACTIVE_CHARTER_STATE_PATH, &az)) |z| {
            _ = linux.unlink(z.ptr);
        }
    }
}

fn deploySignedFile(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    content: []const u8,
    parsed: *const charter.ParsedCharter,
    json_mode: bool,
    trust_first_seal: bool,
) !void {
    const chk = evaluateSignedFileDeploy(client, parsed, trust_first_seal);
    if (!chk.allowed) {
        printFmt(
            "Error: Constitutional amendment rejected: {s}\n",
            .{chk.reason},
        );
        return error.ConstitutionalViolation;
    }

    const prev_active = readBinaryFile(
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        MAX_MANIFEST_SIZE,
    ) catch null;
    defer if (prev_active) |pa| unmapBinaryFile(pa);

    ops.saveActiveCharterFileChecked(content) catch |err| {
        printApiError("Persist active Constitutional Charter", err);
        return err;
    };

    const sealed_m = allocator.create(api.MissionArgs) catch |err| {
        rollbackActiveCharter(prev_active);
        printStr("Error: Out of memory sealing Mission Charter.\n");
        return err;
    };
    defer allocator.destroy(sealed_m);

    ops.sealSignedMissionWithQuorum(client, parsed, sealed_m) catch |err| {
        rollbackActiveCharter(prev_active);
        printApiError("Seal signed Mission Charter in M-mode", err);
        return err;
    };

    if (json_mode) {
        const safe_id = common.escapeJsonAlloc(
            allocator,
            parsed.id(),
        ) catch |err| {
            printApiError("Format Charter deploy JSON", err);
            return err;
        };
        defer allocator.free(safe_id);
        printFmt(
            "{{\"status\":\"sealed\",\"mode\":\"mission\"," ++
                "\"id\":\"{s}\",\"version\":{d},\"sha384\":\"{s}\"," ++
                "\"stake_quorum_pct\":{d}}}\n",
            .{
                safe_id,
                sealed_m.version,
                &parsed.sha384_hex,
                sealed_m.stake_quorum_pct,
            },
        );
    } else {
        printFmt(
            "✓ Signed Mission '{s}' v{d} sealed in M-mode " ++
                "(SHA-384: {s}, stake quorum: {d}%).\n",
            .{
                parsed.id(),
                sealed_m.version,
                &parsed.sha384_hex,
                sealed_m.stake_quorum_pct,
            },
        );
    }
}

fn deployFileImpl(
    client: *api.DiosixClient,
    file_path: []const u8,
    json_mode: bool,
    trust_first_seal: bool,
) !void {
    const content = readBinaryFile(file_path, MAX_MANIFEST_SIZE) catch |err| {
        printApiError("Read Constitutional Charter", err);
        return err;
    };
    defer unmapBinaryFile(content);
    const allocator = std.heap.page_allocator;
    const parsed = allocator.create(charter.ParsedCharter) catch |err| {
        printStr("Error: Out of memory parsing Constitutional Charter.\n");
        return err;
    };
    defer allocator.destroy(parsed);
    charter.parseCharterTomlInto(content, parsed) catch |err| {
        printStr("Error: Invalid Constitutional Charter TOML config.\n");
        return err;
    };
    if (parsed.hasPrincipalPubkey()) {
        return deploySignedFile(
            allocator,
            client,
            content,
            parsed,
            json_mode,
            trust_first_seal,
        );
    }

    if (common.trimWhitespace(parsed.principalPubkeyRaw()).len > 0) {
        printStr("Error: Invalid Principal public key in Charter TOML.\n");
        return error.InvalidPrincipalPubkey;
    }
    const pinned_pk = ops.loadPinnedPrincipalKey();
    const pinned_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pinned_pk) |*pk| pk else null;
    evaluateUnsignedFileDeployTrust(pinned_ptr, trust_first_seal) catch |err| {
        if (err == error.PinnedPrincipalRequiresSignedCharter) {
            printStr(
                "Error: Pinned Principal key (/etc/diosix/principal.pub) " ++
                    "requires a signed Mission Charter.\n",
            );
        } else {
            printStr(
                "Error: Unpinned unsigned deploy denied " ++
                    "(provision /etc/diosix/principal.pub or pass " ++
                    "--trust-first-seal).\n",
            );
        }
        return err;
    };
    if (client.getMission(null)) |hm| {
        if (hm.is_sealed != 0) {
            printStr("Error: Refuse unsigned deploy over sealed Mission.\n");
            return error.AlreadySealed;
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            printApiError("Query M-mode Mission state", err);
            return err;
        }
    }
    if (client.getCharter()) |hc| {
        if (hc.is_sealed != 0) {
            printStr(
                "Error: Constitutional Charter already sealed in M-mode.\n",
            );
            return error.AlreadySealed;
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            printApiError("Query M-mode Charter state", err);
            return err;
        }
    }

    const prev_active = readBinaryFile(
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        MAX_MANIFEST_SIZE,
    ) catch null;
    defer if (prev_active) |pa| unmapBinaryFile(pa);
    ops.saveActiveCharterFileChecked(content) catch |err| {
        printApiError("Persist active Constitutional Charter", err);
        return err;
    };
    const c_args = parsed.toSbiArgs(true);
    client.sealCharter(&c_args) catch |err| {
        rollbackActiveCharter(prev_active);
        printApiError("Seal Constitutional Charter in M-mode", err);
        return err;
    };
    if (json_mode) {
        const safe_id = common.escapeJsonAlloc(
            allocator,
            parsed.id(),
        ) catch |err| {
            printApiError("Format Charter deploy JSON", err);
            return err;
        };
        defer allocator.free(safe_id);
        printFmt(
            "{{\"status\":\"sealed\",\"id\":\"{s}\",\"sha384\":\"{s}\"," ++
                "\"quorum_required\":{d},\"quorum_total\":{d}}}\n",
            .{
                safe_id,                &parsed.sha384_hex,
                parsed.quorum_required, parsed.quorum_total,
            },
        );
    } else {
        printFmt(
            "✓ Constitutional Charter '{s}' sealed in M-mode " ++
                "(SHA-384: {s}, quorum: {d}-of-{d}).\n",
            .{
                parsed.id(),            &parsed.sha384_hex,
                parsed.quorum_required, parsed.quorum_total,
            },
        );
    }
}

pub fn cmdCharterDeployWithTrust(
    client: *api.DiosixClient,
    file_path: []const u8,
    bundle_dir: ?[]const u8,
    json_mode: bool,
    trust_first_seal: bool,
) void {
    if (bundle_dir) |bdir| {
        charter.bundle.deployBundleDirWithTrust(
            std.heap.page_allocator,
            client,
            bdir,
            json_mode,
            trust_first_seal,
        );
        return;
    }
    deployFileImpl(client, file_path, json_mode, trust_first_seal) catch {
        ops.failExit();
    };
}

test "charter/status/deploy: GAP-118 pinning, trust-first-seal & ransomware" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const seed: [crypto.PRIV_SEED_BYTES]u8 = @splat(0x63);
    var seed_hex: [crypto.PRIV_SEED_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&seed, &seed_hex);

    const ransom_toml =
        \\[charter]
        \\id = "deploy-test"
        \\version = 1
        \\[spec]
        \\wipe_volumes = true
        \\[invariants]
        \\forbid_unratified_encryption = true
    ;
    const signed = try crypto.signCharterContent(
        t.allocator,
        ransom_toml,
        &seed_hex,
        null,
    );
    defer t.allocator.free(signed);

    const parsed = try t.allocator.create(charter.ParsedCharter);
    defer t.allocator.destroy(parsed);
    try charter.parseCharterTomlInto(signed, parsed);

    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try t.expect(
        !evaluateSignedFileDeployWithTrust(&client, parsed, null, false)
            .allowed,
    );
    try t.expect(
        !evaluateSignedFileDeployWithTrust(&client, parsed, null, true)
            .allowed,
    );

    const clean_toml =
        \\[charter]
        \\id = "deploy-clean"
        \\version = 1
    ;
    const clean_s = try crypto.signCharterContent(
        t.allocator,
        clean_toml,
        &seed_hex,
        null,
    );
    defer t.allocator.free(clean_s);
    const clean_p = try t.allocator.create(charter.ParsedCharter);
    defer t.allocator.destroy(clean_p);
    try charter.parseCharterTomlInto(clean_s, clean_p);

    // GAP-118: fail closed without principal.pub unless --trust-first-seal.
    try t.expect(
        !evaluateSignedFileDeployWithTrust(&client, clean_p, null, false)
            .allowed,
    );
    try t.expect(
        evaluateSignedFileDeployWithTrust(&client, clean_p, null, true).allowed,
    );
    const right_pk = clean_p.decodePrincipalPubkey().?;
    try t.expect(
        evaluateSignedFileDeployWithTrust(&client, clean_p, &right_pk, false)
            .allowed,
    );
    var wrong_pk: [api.MISSION_PUBKEY_LEN]u8 = @splat(0xaa);
    try t.expect(
        !evaluateSignedFileDeployWithTrust(&client, clean_p, &wrong_pk, true)
            .allowed,
    );

    // Unsigned --file must fail closed when principal.pub is pinned (even with
    // --trust-first-seal) and require --trust-first-seal on unpinned hosts.
    try t.expectError(
        error.PinnedPrincipalRequiresSignedCharter,
        evaluateUnsignedFileDeployTrust(&right_pk, false),
    );
    try t.expectError(
        error.PinnedPrincipalRequiresSignedCharter,
        evaluateUnsignedFileDeployTrust(&right_pk, true),
    );
    try t.expectError(
        error.UnpinnedPrincipalDenied,
        evaluateUnsignedFileDeployTrust(null, false),
    );
    try evaluateUnsignedFileDeployTrust(null, true);
}
