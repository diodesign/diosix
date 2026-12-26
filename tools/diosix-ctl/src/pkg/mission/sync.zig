// Cryptographically Verified Parent-to-Child Mission Bundle Sync Client.
//
// Verifies `/v1/mission/charter.toml` against the M-mode sealed Charter hash
// and Principal ML-DSA-87 public key, checks every downloaded file's SHA-384
// against `[bundle]` before writing, propagates verified depth-2 unit bundles
// and skill references to Stewards, and prunes revoked skills (DSX-055/091).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const skills = @import("../../agent/skills.zig");
const catalog = @import("../../catalog.zig");
const charter = @import("../../charter.zig");
const common = @import("../../common.zig");
const image = @import("../../image.zig");
const net_http = @import("../../net/http.zig");
const confined = @import("../../storage/seed/confined.zig");
const sysconfig = @import("../../sysconfig.zig");
const io = @import("io.zig");
const profile = @import("profile.zig");

pub const MAX_MISSION_GET_BYTES: usize = 256 * 1024;
pub const pruneRevokedSkills = io.pruneRevokedSkills;

pub const ManifestRespJson = struct {
    charter_id: []const u8 = "",
    version: u32 = 0,
    unit: []const u8 = "",
    role: []const u8 = "",
    allowed_skills: []const u8 = "",
    has_instructions: bool = false,
    prompt_path: []const u8 = "",
    has_rules: bool = false,
    has_startup: bool = false,
    startup_path: []const u8 = "",
    skills: []const []const u8 = &.{},
};

pub const SyncAnchor = struct {
    hash: ?[charter.SHA384_DIGEST_LEN]u8 = null,
    pk: ?[api.MISSION_PUBKEY_LEN]u8 = null,
};

fn querySyncAnchor(client: *api.DiosixClient) !SyncAnchor {
    var out = SyncAnchor{};
    if (client.dev_fd != null) {
        if (client.getCharter()) |hv_c| {
            if (hv_c.is_sealed != 0) out.hash = hv_c.charter_hash;
        } else |e| {
            // Non-Steward leaf VMs receive PermissionDenied on getCharter()
            // and fall through to M-mode getMission(null) (read-only).
            if (e != error.NotSupported and e != error.PermissionDenied) {
                return e;
            }
        }
        if (client.getMission(null)) |hv_m| {
            if (hv_m.is_sealed != 0) {
                if (out.hash == null) out.hash = hv_m.charter_hash;
                if (hv_m.has_pubkey != 0) out.pk = hv_m.principal_pubkey;
            }
        } else |e| {
            if (e != error.NotSupported) return e;
        }
        if (out.hash == null and out.pk == null) return error.UnsealedCharter;
        return out;
    }
    // Non-root UID 1000 fallback: pin strictly against the sealed local
    // ACTIVE_CHARTER_STATE_PATH (never trust unpinned self-signed keys).
    if (common.readBinaryFile(
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |raw| {
        defer common.unmapBinaryFile(raw);
        const a = std.heap.page_allocator;
        if (a.create(charter.ParsedCharter)) |pc| {
            defer a.destroy(pc);
            if (charter.parseCharterTomlInto(raw, pc)) |_| {
                out.hash = pc.sha384_bytes;
                if (pc.decodePrincipalPubkey()) |pk| out.pk = pk;
                return out;
            } else |_| {}
        } else |_| {}
    } else |_| {}
    return error.UnsealedCharter;
}

/// Verifies synced `charter.toml` bytes against M-mode/pinned `anchor`.
pub fn verifySyncedCharterInto(
    charter_bytes: []const u8,
    anchor: *const SyncAnchor,
    out_parsed: *charter.ParsedCharter,
) !void {
    try charter.parseCharterTomlInto(charter_bytes, out_parsed);
    if (anchor.hash == null and anchor.pk == null) {
        return error.UnsealedCharter;
    }
    if (anchor.hash) |exp_h| {
        if (!std.crypto.timing_safe.eql(
            [charter.SHA384_DIGEST_LEN]u8,
            out_parsed.sha384_bytes,
            exp_h,
        )) {
            return error.CharterHashMismatch;
        }
    }
    const pk_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (anchor.pk) |*pk| pk else null;
    if (!charter.verifyCharterSignature(out_parsed, pk_ptr)) {
        return error.InvalidCharterSignature;
    }
}

/// Verifies `content` matches the signed `[bundle]` SHA-384 digest for `rel`.
pub fn verifyBundleFileDigest(
    parsed: *const charter.ParsedCharter,
    rel: []const u8,
    content: []const u8,
) !void {
    if (!charter.contract.isSafeBundleRelPath(rel)) return error.InvalidPath;
    for (parsed.bundle_files[0..parsed.bundle_file_count]) |entry| {
        if (!std.mem.eql(u8, entry.path(), rel)) continue;
        var got: [charter.SHA384_HEX_LEN]u8 = undefined;
        _ = common.sha384Hex(content, &got);
        if (!std.crypto.timing_safe.eql(
            [charter.SHA384_HEX_LEN]u8,
            got,
            entry.sha384_hex,
        )) {
            return error.BundleDigestMismatch;
        }
        return;
    }
    return error.UnsignedBundleFile;
}

/// Writes `content` under `bundle_fd` ONLY if its SHA-384 matches `[bundle]`.
pub fn verifyAndWriteBundleFile(
    parsed: *const charter.ParsedCharter,
    bundle_fd: i32,
    signed_rel: []const u8,
    dest_rel: []const u8,
    content: []const u8,
) !void {
    try verifyBundleFileDigest(parsed, signed_rel, content);
    if (!confined.writeFileRelConfined(bundle_fd, dest_rel, content, 0o644)) {
        return error.WriteFailed;
    }
}

fn fetchVerifiedAndWrite(
    allocator: std.mem.Allocator,
    parent_ip: u32,
    url: []const u8,
    max_bytes: usize,
    parsed: *const charter.ParsedCharter,
    bfd: i32,
    signed_rel: []const u8,
    dest_rel: []const u8,
) void {
    const r = net_http.httpClientRequest(
        allocator,
        parent_ip,
        sysconfig.DEFAULT_PKG_PORT,
        "GET",
        url,
        null,
        "",
        max_bytes,
    ) catch return;
    defer r.deinit(allocator);
    if (r.status != 200) return;
    verifyAndWriteBundleFile(
        parsed,
        bfd,
        signed_rel,
        dest_rel,
        r.body,
    ) catch {};
}

fn syncSkillRefs(
    allocator: std.mem.Allocator,
    parent_ip: u32,
    parsed: *const charter.ParsedCharter,
    bfd: i32,
    sk_name: []const u8,
) void {
    const pfx = allocator.print("skills/{s}/", .{sk_name}) catch return;
    defer allocator.free(pfx);
    for (parsed.bundle_files[0..parsed.bundle_file_count]) |entry| {
        const rel = entry.path();
        if (!std.mem.startsWith(u8, rel, pfx)) continue;
        const sub = rel[pfx.len..];
        if (std.mem.eql(u8, sub, "SKILL.md") or !skills.isSafeSubpath(sub)) {
            continue;
        }
        const url = allocator.print("/v1/mission/{s}", .{rel}) catch continue;
        defer allocator.free(url);
        fetchVerifiedAndWrite(
            allocator,
            parent_ip,
            url,
            skills.MAX_SKILL_REF_BYTES,
            parsed,
            bfd,
            rel,
            rel,
        );
    }
}

/// Verifies Steward role via M-mode (`getCharter` succeeds for child VMs ONLY
/// when `is_steward` is set in M-mode) rather than trusting parent JSON.
pub fn isSelfVerifiedSteward(
    client: *api.DiosixClient,
    claimed_role: []const u8,
) bool {
    if (!std.mem.eql(u8, claimed_role, "steward")) return false;
    if (client.dev_fd == null) return false;
    _ = client.getCharter() catch return false;
    return true;
}

/// Resolves a mandatory pinned SHA-384 digest for `images/diosix-node.elf`
/// from the verified Charter `[bundle]` or `OFFICIAL_CATALOG` (`GAP-085`).
pub fn resolvePinnedNodeImageSha384(
    ch_parsed: *const charter.ParsedCharter,
) ?[]const u8 {
    for (ch_parsed.bundle_files[0..ch_parsed.bundle_file_count]) |*e| {
        if (std.mem.eql(u8, e.path(), "images/diosix-node.elf")) {
            const hex = e.hex();
            if (catalog.isValidSha384Hex(hex)) return hex;
        }
    }
    for (catalog.OFFICIAL_CATALOG) |entry| {
        if (std.mem.eql(u8, entry.id, "diosix-node") and
            catalog.isValidSha384Hex(entry.sha384))
        {
            return entry.sha384;
        }
    }
    return null;
}

/// Fetches and cryptographically verifies scoped mission files from parent.
pub fn syncFromParentMission(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) void {
    if (!net_http.isHasParent(client)) return;
    const anchor = querySyncAnchor(client) catch return;
    const parent_ip = net_http.resolveParentIpv4(client);

    const ch_resp = net_http.httpClientRequest(
        allocator,
        parent_ip,
        sysconfig.DEFAULT_PKG_PORT,
        "GET",
        "/v1/mission/charter.toml",
        null,
        "",
        common.MAX_MANIFEST_SIZE,
    ) catch return;
    defer ch_resp.deinit(allocator);
    if (ch_resp.status != 200) return;

    const ch_parsed = allocator.create(charter.ParsedCharter) catch return;
    defer allocator.destroy(ch_parsed);
    verifySyncedCharterInto(ch_resp.body, &anchor, ch_parsed) catch return;

    const resp = net_http.httpClientRequest(
        allocator,
        parent_ip,
        sysconfig.DEFAULT_PKG_PORT,
        "GET",
        "/v1/mission/manifest.json",
        null,
        "",
        64 * 1024,
    ) catch return;
    defer resp.deinit(allocator);
    if (resp.status >= 400) return;

    const parsed = std.json.parseFromSlice(
        ManifestRespJson,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    ) catch return;
    defer parsed.deinit();

    net_http.ensureDirRecursive(sysconfig.MISSION_BUNDLE_DIR);
    const bfd = confined.openRootDirFd(sysconfig.MISSION_BUNDLE_DIR) orelse
        return;
    defer _ = linux.close(bfd);
    _ = confined.writeFileRelConfined(bfd, "charter.toml", ch_resp.body, 0o644);
    if (linux.geteuid() == 0) {
        net_http.ensureParentDir(sysconfig.ACTIVE_CHARTER_STATE_PATH);
        common.writeFileWithMode(
            sysconfig.ACTIVE_CHARTER_STATE_PATH,
            ch_resp.body,
            0o644,
        ) catch {};
    }

    if (parsed.value.has_instructions and parsed.value.prompt_path.len > 0) {
        fetchVerifiedAndWrite(
            allocator,
            parent_ip,
            "/v1/mission/instructions.md",
            MAX_MISSION_GET_BYTES,
            ch_parsed,
            bfd,
            parsed.value.prompt_path,
            "INSTRUCTIONS.md",
        );
    }
    if (parsed.value.has_rules) {
        fetchVerifiedAndWrite(
            allocator,
            parent_ip,
            "/v1/mission/rules.md",
            MAX_MISSION_GET_BYTES,
            ch_parsed,
            bfd,
            "RULES.md",
            "RULES.md",
        );
    }
    if (parsed.value.has_startup and parsed.value.startup_path.len > 0) {
        fetchVerifiedAndWrite(
            allocator,
            parent_ip,
            "/v1/mission/startup.sh",
            MAX_MISSION_GET_BYTES,
            ch_parsed,
            bfd,
            parsed.value.startup_path,
            parsed.value.startup_path,
        );
    }

    pruneRevokedSkills(bfd, parsed.value.skills);
    for (parsed.value.skills) |sk_name| {
        if (!skills.isValidSkillName(sk_name) or
            skills.isReservedPlatformSkill(sk_name)) continue;
        const url = allocator.print(
            "/v1/mission/skills/{s}/SKILL.md",
            .{sk_name},
        ) catch continue;
        defer allocator.free(url);
        const sr = net_http.httpClientRequest(
            allocator,
            parent_ip,
            sysconfig.DEFAULT_PKG_PORT,
            "GET",
            url,
            null,
            "",
            skills.MAX_SKILL_BODY_BYTES,
        ) catch continue;
        defer sr.deinit(allocator);
        if (sr.status != 200) continue;
        var parsed_sk = skills.parseSkillMd(
            allocator,
            sk_name,
            sr.body,
            .mission,
        ) catch continue;
        parsed_sk.deinit(allocator);
        const rel = allocator.print("skills/{s}/SKILL.md", .{sk_name}) catch
            continue;
        defer allocator.free(rel);
        verifyAndWriteBundleFile(ch_parsed, bfd, rel, rel, sr.body) catch
            continue;
        syncSkillRefs(allocator, parent_ip, ch_parsed, bfd, sk_name);
    }

    // DSX-055 / GAP-085: verify Steward role with M-mode (not parent JSON) and
    // require a pinned SHA-384 digest before staging diosix-node.elf.
    if (isSelfVerifiedSteward(client, parsed.value.role)) {
        for (ch_parsed.bundle_files[0..ch_parsed.bundle_file_count]) |entry| {
            const rel = entry.path();
            if (!profile.isStewardPropagableRel(rel)) continue;
            const url = allocator.print(
                "/v1/mission/bundle/{s}",
                .{rel},
            ) catch continue;
            defer allocator.free(url);
            fetchVerifiedAndWrite(
                allocator,
                parent_ip,
                url,
                MAX_MISSION_GET_BYTES,
                ch_parsed,
                bfd,
                rel,
                rel,
            );
        }
        if (linux.geteuid() == 0 and
            !common.fileExistsPath(sysconfig.DEFAULT_GUEST_IMAGE_PATH))
        {
            if (resolvePinnedNodeImageSha384(ch_parsed)) |img_hex| {
                image.fetchAndStageStewardNodeImage(
                    parent_ip,
                    sysconfig.DEFAULT_IMAGES_DIR,
                    img_hex,
                ) catch {};
            }
        }
    }
}

test "pkg/mission/sync: DSX-055 digest verification and revoked skill pruning" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a = t.allocator;
    const pc = try a.create(charter.ParsedCharter);
    defer a.destroy(pc);
    pc.* = .{};
    const good_rules = "# Principal Rules\nNever leak secrets.\n";
    var good_hex: [charter.SHA384_HEX_LEN]u8 = undefined;
    _ = common.sha384Hex(good_rules, &good_hex);
    pc.bundle_file_count = 1;
    common.setFixedBuf(
        &pc.bundle_files[0].path_buf,
        &pc.bundle_files[0].path_len,
        "RULES.md",
    );
    pc.bundle_files[0].sha384_hex = good_hex;

    const unlink = @import("../../charter/bundle/unlink.zig");
    const dir = ".zig-cache/test-dsx055-sync";
    common.ensureDirRecursive(dir);
    defer unlink.unlinkTree(dir);
    const bfd = confined.openRootDirFd(dir).?;
    defer _ = linux.close(bfd);

    // Tampered RULES.md must fail digest check and never be written.
    try t.expectError(
        error.BundleDigestMismatch,
        verifyAndWriteBundleFile(pc, bfd, "RULES.md", "RULES.md", "TAMPERED"),
    );
    try t.expectError(
        error.UnsignedBundleFile,
        verifyAndWriteBundleFile(pc, bfd, "EVIL.md", "EVIL.md", "x"),
    );
    try verifyAndWriteBundleFile(pc, bfd, "RULES.md", "RULES.md", good_rules);

    // Revoked skill directory is pruned while allowed skill is preserved.
    try t.expect(confined.writeFileRelConfined(
        bfd,
        "skills/old-skill/SKILL.md",
        "old",
        0o644,
    ));
    try t.expect(confined.writeFileRelConfined(
        bfd,
        "skills/keep-skill/SKILL.md",
        "keep",
        0o644,
    ));
    pruneRevokedSkills(bfd, &.{"keep-skill"});
    try t.expect(common.fileExistsPath(dir ++ "/skills/keep-skill/SKILL.md"));
    try t.expect(!common.fileExistsPath(dir ++ "/skills/old-skill/SKILL.md"));

    // GAP-085: M-mode Steward verification & pinned SHA-384 fail closed.
    var no_hv = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try t.expect(!isSelfVerifiedSteward(&no_hv, "steward"));
    try t.expect(!isSelfVerifiedSteward(&no_hv, "unit"));
    try t.expect(resolvePinnedNodeImageSha384(pc) == null);
    pc.bundle_file_count = 2;
    common.setFixedBuf(
        &pc.bundle_files[1].path_buf,
        &pc.bundle_files[1].path_len,
        "images/diosix-node.elf",
    );
    pc.bundle_files[1].sha384_hex = good_hex;
    try t.expectEqualStrings(&good_hex, resolvePinnedNodeImageSha384(pc).?);
}
