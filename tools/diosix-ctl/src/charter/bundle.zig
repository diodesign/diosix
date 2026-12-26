// Zero-TOCTOU Directory Mission Bundle Signer, Verifier, and Atomic Stager.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const skills = @import("../agent/skills.zig");
const charter_mod = @import("../charter.zig");
const common = @import("../common.zig");
const confined = @import("../storage/seed/confined.zig");
const sysconfig = @import("../sysconfig.zig");
const contract = @import("contract.zig");
const crypto = @import("crypto.zig");
const ops = @import("ops.zig");
pub const reader = @import("bundle/reader.zig");
pub const stage = @import("bundle/stage.zig");

pub const MAX_BUNDLE_TOTAL_BYTES = reader.MAX_BUNDLE_TOTAL_BYTES;
pub const MAX_BUNDLE_FILE_BYTES = reader.MAX_BUNDLE_FILE_BYTES;
pub const BundleFile = reader.BundleFile;
pub const LoadedBundle = reader.LoadedBundle;
pub const readBundleDirectoryOnce = reader.readBundleDirectoryOnce;
pub const unlinkTree = reader.unlinkTree;

fn rewriteTomlWithBundleSection(
    allocator: std.mem.Allocator,
    raw_toml: []const u8,
    files: []const BundleFile,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    var in_bundle = false;
    var lines = std.mem.splitScalar(u8, raw_toml, '\n');
    while (lines.next()) |raw_line| {
        const trimmed = std.mem.trim(
            u8,
            common.stripTomlComment(raw_line),
            " \t\r",
        );
        if (trimmed.len > 1 and
            trimmed[0] == '[' and
            trimmed[trimmed.len - 1] == ']')
        {
            const hdr = std.mem.trim(u8, trimmed[1 .. trimmed.len - 1], " \t");
            in_bundle = std.mem.eql(u8, hdr, "bundle");
            if (in_bundle) continue;
        }
        if (in_bundle) continue;
        try out.appendSlice(allocator, raw_line);
        try out.append(allocator, '\n');
    }

    if (out.items.len > 0 and out.items[out.items.len - 1] != '\n') {
        try out.append(allocator, '\n');
    }
    try out.appendSlice(allocator, "[bundle]\n");
    for (files) |f| {
        if (!contract.isSafeBundleRelPath(f.rel_path)) {
            return error.InvalidBundleEntry;
        }
        const line = try allocator.print(
            "\"{s}\" = \"{s}\"\n",
            .{ f.rel_path, &f.sha384_hex },
        );
        defer allocator.free(line);
        try out.appendSlice(allocator, line);
    }
    return out.toOwnedSlice(allocator);
}

pub fn verifyBundleInMemoryInto(
    bundle: *const LoadedBundle,
    pub_override: ?*const [api.MISSION_PUBKEY_LEN]u8,
    parsed: *charter_mod.ParsedCharter,
) !void {
    try charter_mod.parseCharterTomlInto(bundle.charter_bytes, parsed);
    if (!crypto.verifyCharterSignature(parsed, pub_override)) {
        return error.InvalidBundleSignature;
    }
    if (parsed.bundle_file_count != bundle.files.items.len) {
        return error.BundleManifestMismatch;
    }
    for (parsed.bundle_files[0..parsed.bundle_file_count]) |entry| {
        const actual = bundle.findFile(entry.path()) orelse
            return error.BundleFileMissing;
        if (!std.mem.eql(u8, &actual.sha384_hex, &entry.sha384_hex)) {
            return error.BundleDigestMismatch;
        }
    }
}

pub fn verifyBundleInMemory(
    bundle: *const LoadedBundle,
    pub_override: ?*const [api.MISSION_PUBKEY_LEN]u8,
) !charter_mod.ParsedCharter {
    const alloc = std.heap.page_allocator;
    const parsed = try alloc.create(charter_mod.ParsedCharter);
    defer alloc.destroy(parsed);
    try verifyBundleInMemoryInto(bundle, pub_override, parsed);
    return parsed.*;
}

pub fn signBundleDir(
    allocator: std.mem.Allocator,
    dir_path: []const u8,
    priv_key_path: []const u8,
    legacy_rotate_opt: ?[]const u8,
) !charter_mod.ParsedCharter {
    if (legacy_rotate_opt != null) return error.PrincipalRotationUnsupported;
    const root_fd = try skills.openDirNoFollow(linux.AT.FDCWD, dir_path);
    defer _ = linux.close(root_fd);

    var bundle = try readBundleDirectoryOnce(allocator, dir_path);
    defer bundle.deinit(allocator);

    const key_raw = try common.readBinaryFile(priv_key_path, 4096);
    defer common.zeroAndUnmapBinaryFile(key_raw);

    const with_bundle = try rewriteTomlWithBundleSection(
        allocator,
        bundle.charter_bytes,
        bundle.files.items,
    );
    defer allocator.free(with_bundle);

    const signed = try crypto.signCharterContent(
        allocator,
        with_bundle,
        key_raw,
        null,
    );
    defer allocator.free(signed);

    if (!confined.writeFileRelConfined(
        root_fd,
        "charter.toml",
        signed,
        0o644,
    )) {
        return error.WriteFailed;
    }
    const parsed = try allocator.create(charter_mod.ParsedCharter);
    defer allocator.destroy(parsed);
    try charter_mod.parseCharterTomlInto(signed, parsed);
    return parsed.*;
}

/// Verifies a mission bundle against M-mode's sealed key, a pinned Principal
/// key (`/etc/diosix/principal.pub`), or explicit `--trust-first-seal` on an
/// unsealed host (GAP-118). Fails closed on unsealed hosts without either.
pub fn validateBundleDeployTrust(
    client: *api.DiosixClient,
    bundle: *const LoadedBundle,
    pinned_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
    trust_first_seal: bool,
    parsed: *charter_mod.ParsedCharter,
) !void {
    var pub_override: ?[api.MISSION_PUBKEY_LEN]u8 = null;
    if (client.getMission(null)) |cur_m| {
        if (cur_m.is_sealed != 0 and cur_m.has_pubkey != 0) {
            pub_override = cur_m.principal_pubkey;
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            return err;
        }
    }
    const pk_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pub_override) |*pk|
            pk
        else if (pinned_pk_opt) |ppk|
            ppk
        else if (trust_first_seal)
            null
        else
            return error.UnpinnedPrincipalDenied;

    try verifyBundleInMemoryInto(bundle, pk_ptr, parsed);
    const chk = ops.evaluateProposalWithTrustPolicy(
        client,
        parsed,
        pinned_pk_opt,
        trust_first_seal,
    );
    if (!chk.allowed) return error.ConstitutionalViolation;
}

fn deployBundleDirImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    dir_path: []const u8,
    json_mode: bool,
    trust_first_seal: bool,
) !void {
    common.ensureParentDir(sysconfig.CHARTER_BUNDLE_LOCK_PATH);
    var lock = common.FileLock.acquireExclusive(
        sysconfig.CHARTER_BUNDLE_LOCK_PATH,
    ) catch |err| {
        common.printApiError("Acquire charter bundle lock", err);
        return err;
    };
    defer lock.release();

    var bundle = readBundleDirectoryOnce(allocator, dir_path) catch |err| {
        common.printApiError("Read mission bundle directory", err);
        return err;
    };
    defer bundle.deinit(allocator);

    const parsed = allocator.create(charter_mod.ParsedCharter) catch |err| {
        common.printStr("Error: Out of memory verifying bundle.\n");
        return err;
    };
    defer allocator.destroy(parsed);

    const pinned = ops.loadPinnedPrincipalKey();
    const pinned_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pinned) |*pk| pk else null;
    validateBundleDeployTrust(
        client,
        &bundle,
        pinned_ptr,
        trust_first_seal,
        parsed,
    ) catch |err| {
        if (err == error.UnpinnedPrincipalDenied) {
            common.printStr(
                "Error: Unpinned bundle deploy denied: configure " ++
                    "/etc/diosix/principal.pub or pass --trust-first-seal.\n",
            );
        } else {
            common.printApiError("Verify signed mission bundle", err);
        }
        return err;
    };

    // DSX-121: stage, activate with rollback backup, and persist active
    // Charter BEFORE irreversible M-mode sealing so disk errors never leave
    // M-mode sealed to a bundle that failed to activate on disk.
    const prev_active = common.readBinaryFile(
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch null;
    defer if (prev_active) |pa| common.unmapBinaryFile(pa);

    const tmp_dir = stage.writeStagedBundleDir(allocator, &bundle) catch |err| {
        common.printApiError("Stage verified mission bundle", err);
        return err;
    };
    defer {
        unlinkTree(tmp_dir);
        allocator.free(tmp_dir);
    }
    const had_prev = stage.activateStagedBundleDirWithBackup(
        allocator,
        tmp_dir,
        true,
    ) catch |err| {
        common.printApiError("Activate staged mission bundle", err);
        return err;
    };
    ops.saveActiveCharterFileChecked(bundle.charter_bytes) catch |err| {
        stage.rollbackActivatedBundleDir(allocator, tmp_dir, had_prev);
        common.printApiError("Persist active Constitutional Charter", err);
        return err;
    };

    const sealed_m = allocator.create(api.MissionArgs) catch |err| {
        stage.rollbackActivatedBundleDir(allocator, tmp_dir, had_prev);
        if (prev_active) |pa| ops.saveActiveCharterFile(pa);
        common.printStr("Error: Out of memory sealing Mission.\n");
        return err;
    };
    defer allocator.destroy(sealed_m);
    ops.sealSignedMissionWithQuorum(client, parsed, sealed_m) catch |err| {
        stage.rollbackActivatedBundleDir(allocator, tmp_dir, had_prev);
        if (prev_active) |pa| {
            ops.saveActiveCharterFile(pa);
        } else {
            var az: [common.MAX_PATH_LEN]u8 = undefined;
            if (common.toPathZ(sysconfig.ACTIVE_CHARTER_STATE_PATH, &az)) |z| {
                _ = linux.unlink(z.ptr);
            }
        }
        common.printApiError("Seal signed Mission Charter in M-mode", err);
        return err;
    };

    if (json_mode) {
        const safe_id = common.escapeJsonAlloc(
            allocator,
            parsed.id(),
        ) catch |err| return err;
        defer allocator.free(safe_id);
        common.printFmt(
            "{{\"status\":\"sealed\",\"mode\":\"mission\",\"bundle\":true," ++
                "\"id\":\"{s}\",\"version\":{d},\"sha384\":\"{s}\"," ++
                "\"files\":{d},\"stake_quorum_pct\":{d}}}\n",
            .{
                safe_id,
                sealed_m.version,
                &parsed.sha384_hex,
                bundle.files.items.len + 1,
                sealed_m.stake_quorum_pct,
            },
        );
    } else {
        common.printFmt(
            "✓ Sealed verified mission bundle '{s}' v{d} " ++
                "({d} files, SHA-384: {s}).\n",
            .{
                parsed.id(),
                sealed_m.version,
                bundle.files.items.len + 1,
                &parsed.sha384_hex,
            },
        );
    }
}

pub fn deployBundleDirWithTrust(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    dir_path: []const u8,
    json_mode: bool,
    trust_first_seal: bool,
) void {
    deployBundleDirImpl(
        allocator,
        client,
        dir_path,
        json_mode,
        trust_first_seal,
    ) catch {
        ops.failExit();
    };
}

test "charter/bundle: zero-TOCTOU sign, verify, symlink & tamper rejection" {
    std.testing.refAllDecls(@This());
    _ = reader;
    _ = stage;
    const t = std.testing;
    const alloc = t.allocator;

    const bdir = ".zig-cache/test-charter-bundle";
    unlinkTree(bdir);
    defer unlinkTree(bdir);
    common.ensureDirRecursive(bdir ++ "/skills/db-ops");
    common.ensureDirRecursive(bdir ++ "/prompts/stewards");
    common.ensureDirRecursive(bdir ++ "/startup/stewards");

    const base_toml =
        \\[charter]
        \\id = "bundle-test"
        \\version = 1
        \\quorum = { required = 2, total = 3 }
        \\[contract.principal_provides]
        \\llm_provider_configured = true
        \\min_daily_tokens = 1000
        \\[contract.agent_delivers]
        \\summary = "Keep DB alive"
        \\[[units]]
        \\id = "db"
        \\skills = "db-ops"
    ;
    try common.writeFile(bdir ++ "/charter.toml", base_toml);
    try common.writeFile(bdir ++ "/swarm.toml", "[swarm]\nname = \"btest\"\n");
    try common.writeFile(bdir ++ "/INSTRUCTIONS.md", "# Deploy primary DB\n");
    try common.writeFile(bdir ++ "/prompts/root.md", "Root mission\n");
    try common.writeFile(
        bdir ++ "/prompts/stewards/ops-steward.md",
        "Ops role\n",
    );
    try common.writeFile(
        bdir ++ "/startup/stewards/ops-steward.sh",
        "#!/bin/sh\necho ok\n",
    );
    try common.writeFile(
        bdir ++ "/skills/db-ops/SKILL.md",
        "---\nname: db-ops\ndescription: Manage DB ops.\n---\nRun db check.\n",
    );

    const priv = ".zig-cache/test-bundle-priv.key";
    const pubk = ".zig-cache/test-bundle-pub.key";
    _ = linux.unlink(priv);
    _ = linux.unlink(pubk);
    defer _ = linux.unlink(priv);
    defer _ = linux.unlink(pubk);
    _ = try crypto.generatePrincipalKeypair(priv, pubk);

    const signed_parsed = try signBundleDir(alloc, bdir, priv, null);
    try t.expectEqual(@as(usize, 6), signed_parsed.bundle_file_count);
    try t.expect(signed_parsed.principal_contract.llm_provider_configured);

    var b1 = try readBundleDirectoryOnce(alloc, bdir);
    defer b1.deinit(alloc);
    const v_parsed = try verifyBundleInMemory(&b1, null);
    try t.expectEqualStrings("db-ops", v_parsed.findUnit("db").?.skills());

    // GAP-118: unsealed bundle deploy fails closed without principal.pub
    // unless `--trust-first-seal` is explicitly passed; pinned key wins.
    var unsealed_cli = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const chk_parsed = try alloc.create(charter_mod.ParsedCharter);
    defer alloc.destroy(chk_parsed);
    try t.expectError(
        error.UnpinnedPrincipalDenied,
        validateBundleDeployTrust(&unsealed_cli, &b1, null, false, chk_parsed),
    );
    try validateBundleDeployTrust(&unsealed_cli, &b1, null, true, chk_parsed);
    const right_pk = v_parsed.decodePrincipalPubkey().?;
    try validateBundleDeployTrust(
        &unsealed_cli,
        &b1,
        &right_pk,
        false,
        chk_parsed,
    );
    var wrong_pk: [api.MISSION_PUBKEY_LEN]u8 = @splat(0xbb);
    try t.expectError(
        error.InvalidBundleSignature,
        validateBundleDeployTrust(
            &unsealed_cli,
            &b1,
            &wrong_pk,
            true,
            chk_parsed,
        ),
    );

    // Tamper INSTRUCTIONS.md -> digest mismatch.
    try common.writeFile(bdir ++ "/INSTRUCTIONS.md", "# Evil overwrite\n");
    var b2 = try readBundleDirectoryOnce(alloc, bdir);
    defer b2.deinit(alloc);
    try t.expectError(
        error.BundleDigestMismatch,
        verifyBundleInMemory(&b2, null),
    );

    // Tamper startup script -> digest mismatch.
    try common.writeFile(bdir ++ "/INSTRUCTIONS.md", "# Deploy primary DB\n");
    try common.writeFile(
        bdir ++ "/startup/stewards/ops-steward.sh",
        "#!/bin/sh\necho pwned\n",
    );
    var b3 = try readBundleDirectoryOnce(alloc, bdir);
    defer b3.deinit(alloc);
    try t.expectError(
        error.BundleDigestMismatch,
        verifyBundleInMemory(&b3, null),
    );
    try common.writeFile(
        bdir ++ "/startup/stewards/ops-steward.sh",
        "#!/bin/sh\necho ok\n",
    );

    // Symlink inside bundle -> rejected cleanly during directory load.
    _ = linux.symlink("/etc/passwd", bdir ++ "/RULES.md");
    try t.expectError(
        error.FileNotFound,
        readBundleDirectoryOnce(alloc, bdir),
    );
    _ = linux.unlink(bdir ++ "/RULES.md");

    // Unlisted extra file -> rejected.
    try common.writeFile(bdir ++ "/INSTRUCTIONS.md", "# Deploy primary DB\n");
    try common.writeFile(bdir ++ "/ROGUE.txt", "extra");
    try t.expectError(
        error.UnexpectedBundleEntry,
        readBundleDirectoryOnce(alloc, bdir),
    );
}
