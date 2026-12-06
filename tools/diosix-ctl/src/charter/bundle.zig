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
const net_http = @import("../net/http.zig");
const confined = @import("../storage/seed/confined.zig");
const sysconfig = @import("../sysconfig.zig");
const contract = @import("contract.zig");
const crypto = @import("crypto.zig");
const ops = @import("ops.zig");
pub const reader = @import("bundle/reader.zig");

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
        const trimmed = std.mem.trim(u8, raw_line, " \t\r");
        if (trimmed.len > 1 and
            trimmed[0] == '[' and
            trimmed[trimmed.len - 1] == ']')
        {
            in_bundle = std.mem.eql(u8, trimmed, "[bundle]");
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
    rotate_path: ?[]const u8,
) !charter_mod.ParsedCharter {
    const root_fd = try skills.openDirNoFollow(linux.AT.FDCWD, dir_path);
    defer _ = linux.close(root_fd);

    var bundle = try readBundleDirectoryOnce(allocator, dir_path);
    defer bundle.deinit(allocator);

    const key_raw = try common.readBinaryFile(priv_key_path, 4096);
    defer common.zeroAndUnmapBinaryFile(key_raw);
    const old_raw = if (rotate_path) |rp|
        try common.readBinaryFile(rp, 4096)
    else
        null;
    defer if (old_raw) |oraw| common.zeroAndUnmapBinaryFile(oraw);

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
        old_raw,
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

fn writeStagedBundleDir(
    allocator: std.mem.Allocator,
    bundle: *const LoadedBundle,
) ![]u8 {
    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var rhex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rhex);

    const tmp_dir = try std.fmt.allocPrint(
        allocator,
        "{s}.{s}",
        .{ sysconfig.MISSION_BUNDLE_TMP_DIR, &rhex },
    );
    errdefer {
        unlinkTree(tmp_dir);
        allocator.free(tmp_dir);
    }

    net_http.ensureDirRecursive(tmp_dir);
    const tmp_fd = confined.openRootDirFd(tmp_dir) orelse
        return error.StageFailed;
    defer _ = linux.close(tmp_fd);

    if (!confined.writeFileRelConfined(
        tmp_fd,
        "charter.toml",
        bundle.charter_bytes,
        0o644,
    )) return error.StageFailed;

    for (bundle.files.items) |f| {
        if (!confined.writeFileRelConfined(
            tmp_fd,
            f.rel_path,
            f.bytes,
            0o644,
        )) {
            return error.StageFailed;
        }
    }
    _ = linux.fsync(tmp_fd);
    return tmp_dir;
}

fn activateStagedBundleDir(
    allocator: std.mem.Allocator,
    tmp_dir: []const u8,
) !void {
    var cur_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    var tmp_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    var old_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const cur_z = common.toPathZ(
        sysconfig.MISSION_BUNDLE_DIR,
        &cur_z_buf,
    ) orelse return error.StageFailed;
    const tmp_z = common.toPathZ(tmp_dir, &tmp_z_buf) orelse
        return error.StageFailed;

    if (!common.fileExistsPath(cur_z.ptr)) {
        const r_s: isize = @bitCast(linux.rename(tmp_z.ptr, cur_z.ptr));
        if (r_s < 0) return error.StageFailed;
        return;
    }

    const ex_rc = linux.renameat2(
        linux.AT.FDCWD,
        tmp_z.ptr,
        linux.AT.FDCWD,
        cur_z.ptr,
        .{ .EXCHANGE = true },
    );
    const ex_s: isize = @bitCast(ex_rc);
    if (ex_s >= 0) {
        unlinkTree(tmp_dir);
        return;
    }

    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var rhex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rhex);
    const old_dir = try std.fmt.allocPrint(
        allocator,
        "{s}.{s}",
        .{ sysconfig.MISSION_BUNDLE_OLD_DIR, &rhex },
    );
    defer allocator.free(old_dir);
    const old_z = common.toPathZ(old_dir, &old_z_buf) orelse
        return error.StageFailed;

    unlinkTree(old_dir);
    if (@as(isize, @bitCast(linux.rename(cur_z.ptr, old_z.ptr))) < 0) {
        return error.StageFailed;
    }
    if (@as(isize, @bitCast(linux.rename(tmp_z.ptr, cur_z.ptr))) < 0) {
        _ = linux.rename(old_z.ptr, cur_z.ptr);
        return error.StageFailed;
    }
    unlinkTree(old_dir);
}

pub fn stageVerifiedBundle(bundle: *const LoadedBundle) !void {
    const allocator = std.heap.page_allocator;
    const tmp_dir = try writeStagedBundleDir(allocator, bundle);
    defer {
        unlinkTree(tmp_dir);
        allocator.free(tmp_dir);
    }
    try activateStagedBundleDir(allocator, tmp_dir);
}

pub fn deployBundleDir(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    dir_path: []const u8,
    json_mode: bool,
) void {
    common.ensureParentDir(sysconfig.CHARTER_BUNDLE_LOCK_PATH);
    var lock = common.FileLock.acquireExclusive(
        sysconfig.CHARTER_BUNDLE_LOCK_PATH,
    ) catch |err| {
        common.printApiError("Acquire charter bundle lock", err);
        ops.failExit();
        return;
    };
    defer lock.release();

    var bundle = readBundleDirectoryOnce(allocator, dir_path) catch |err| {
        common.printApiError("Read mission bundle directory", err);
        ops.failExit();
        return;
    };
    defer bundle.deinit(allocator);

    var pub_override: ?[api.MISSION_PUBKEY_LEN]u8 = null;
    if (client.getMission(null)) |cur_m| {
        if (cur_m.is_sealed != 0 and cur_m.has_pubkey != 0) {
            pub_override = cur_m.principal_pubkey;
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            common.printApiError("Query M-mode Mission state", err);
            ops.failExit();
            return;
        }
    }
    const pk_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pub_override) |*pk| pk else null;

    const parsed = allocator.create(charter_mod.ParsedCharter) catch {
        common.printStr("Error: Out of memory verifying bundle.\n");
        ops.failExit();
        return;
    };
    defer allocator.destroy(parsed);
    verifyBundleInMemoryInto(&bundle, pk_ptr, parsed) catch |err| {
        common.printApiError("Verify signed mission bundle", err);
        ops.failExit();
        return;
    };

    const chk = ops.evaluateProposalAgainstState(client, parsed);
    if (!chk.allowed) {
        common.printFmt(
            "Error: Constitutional amendment rejected: {s}\n",
            .{chk.reason},
        );
        ops.failExit();
        return;
    }

    const tmp_dir = writeStagedBundleDir(allocator, &bundle) catch |err| {
        common.printApiError("Stage verified mission bundle", err);
        ops.failExit();
        return;
    };
    defer {
        unlinkTree(tmp_dir);
        allocator.free(tmp_dir);
    }

    const sealed_m = allocator.create(api.MissionArgs) catch {
        common.printStr("Error: Out of memory sealing Mission.\n");
        ops.failExit();
        return;
    };
    defer allocator.destroy(sealed_m);
    ops.sealSignedMissionWithQuorum(client, parsed, sealed_m) catch |err| {
        common.printApiError("Seal signed Mission Charter in M-mode", err);
        ops.failExit();
        return;
    };

    activateStagedBundleDir(allocator, tmp_dir) catch |err| {
        common.printApiError("Activate staged mission bundle", err);
        ops.failExit();
        return;
    };
    ops.saveActiveCharterFile(bundle.charter_bytes);

    if (json_mode) {
        const safe_id = common.escapeJsonAlloc(allocator, parsed.id()) catch
            return;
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

test "charter/bundle: zero-TOCTOU sign, verify, symlink & tamper rejection" {
    std.testing.refAllDecls(@This());
    _ = reader;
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
