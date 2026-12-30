// Zero-Authority Per-Child Honeytokens & Cryptographic Attribution.
//
// Honeytokens use a dedicated prefix (`sk-dsx-maint-v1-`) disjoint from all
// real authentication credentials and are NEVER enrolled in any auth database.
// Active tokens bind a random per-VM spawn nonce so recycled CIDs cannot be
// framed by leaked tokens from an earlier VM instance.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const manifest = @import("../manifest.zig");
const sysconfig = @import("../sysconfig.zig");
pub const nonce_mod = @import("canary/nonce.zig");

pub const SECRET_BYTES: usize = 32;
pub const SECRET_HEX_LEN: usize = SECRET_BYTES * 2;
pub const NONCE_BYTES = nonce_mod.NONCE_BYTES;
pub const NONCE_HEX_LEN = nonce_mod.NONCE_HEX_LEN;
pub const CANARY_PREFIX = "sk-dsx-maint-v1-";
pub const MANIFEST_TOKEN_HDR = "# diosix-parent-maint-token:";
pub const CANARY_CID_HEX_LEN: usize = 4;
pub const CANARY_HMAC_BYTES: usize = 16;
pub const CANARY_HMAC_HEX_LEN: usize = CANARY_HMAC_BYTES * 2;
pub const CANARY_TOKEN_LEN: usize =
    CANARY_PREFIX.len + CANARY_CID_HEX_LEN + 1 + CANARY_HMAC_HEX_LEN;

pub const writeFreshChildNonceAtDir = nonce_mod.writeFreshChildNonceAtDir;
pub const loadChildNonceAtDir = nonce_mod.loadChildNonceAtDir;
pub const purgeChildCanaryNonceAtDir = nonce_mod.purgeChildCanaryNonceAtDir;
pub const purgeChildCanaryNonce = nonce_mod.purgeChildCanaryNonce;

const HmacSha384 = std.crypto.auth.hmac.sha2.HmacSha384;
const Sha384 = std.crypto.hash.sha2.Sha384;

fn indexOfAsciiIgnoreCasePos(
    haystack: []const u8,
    start_pos: usize,
    needle: []const u8,
) ?usize {
    if (needle.len == 0 or start_pos + needle.len > haystack.len) return null;
    var i: usize = start_pos;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) {
            return i;
        }
    }
    return null;
}

/// Loads `path` into caller-owned `out` while scrubbing the file mapping.
pub fn loadSecretIntoAtPath(
    path: []const u8,
    out: *[SECRET_BYTES]u8,
) bool {
    const raw = common.readBinaryFile(path, 256) catch return false;
    defer common.zeroAndUnmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len != SECRET_HEX_LEN) return false;
    _ = std.fmt.hexToBytes(out, trimmed) catch {
        std.crypto.secureZero(u8, out);
        return false;
    };
    return true;
}

/// Loads `secret_path` into `out` or creates a fresh 256-bit `0600` HMAC key
/// under an exclusive lock. Zeroizes all temporary key material on return.
pub fn ensureSecretIntoAtPath(
    secret_path: []const u8,
    lock_path: []const u8,
    out: *[SECRET_BYTES]u8,
) !void {
    if (loadSecretIntoAtPath(secret_path, out)) return;

    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();
    if (loadSecretIntoAtPath(secret_path, out)) return;

    common.ensurePrivateParentDir(secret_path);
    errdefer std.crypto.secureZero(u8, out);
    try common.generateEntropyBytes(out);

    var hex_buf: [SECRET_HEX_LEN + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &hex_buf);
    _ = common.bytesToHex(out, hex_buf[0..SECRET_HEX_LEN]);
    hex_buf[SECRET_HEX_LEN] = '\n';
    try common.writePrivateFile(secret_path, &hex_buf);
}

/// Mints an inert token bound to `(secret, child_cid, nonce)`:
/// `sk-dsx-maint-v1-<cid4hex>-<hmac32hex>`.
pub fn mintChildCanaryTokenWithNonce(
    secret: *const [SECRET_BYTES]u8,
    child_cid: usize,
    nonce: *const [NONCE_BYTES]u8,
) ![CANARY_TOKEN_LEN]u8 {
    if (child_cid < common.CID_FIRST_CHILD or child_cid > 0xffff) {
        return error.InvalidChildCid;
    }
    var nonce_hex: [NONCE_HEX_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &nonce_hex);
    _ = common.bytesToHex(nonce, &nonce_hex);

    var msg_buf: [80]u8 = undefined;
    defer std.crypto.secureZero(u8, &msg_buf);
    const msg = try std.fmt.bufPrint(
        &msg_buf,
        "diosix-tripwire-canary-v2:{x:0>4}:{s}",
        .{ @as(u16, @intCast(child_cid)), nonce_hex },
    );
    var mac: [HmacSha384.mac_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    HmacSha384.create(&mac, msg, secret);

    var tok: [CANARY_TOKEN_LEN]u8 = undefined;
    @memcpy(tok[0..CANARY_PREFIX.len], CANARY_PREFIX);
    const cid_off = CANARY_PREFIX.len;
    @memcpy(
        tok[cid_off .. cid_off + CANARY_CID_HEX_LEN],
        msg[26 .. 26 + CANARY_CID_HEX_LEN],
    );
    tok[cid_off + CANARY_CID_HEX_LEN] = '-';
    const hmac_off = cid_off + CANARY_CID_HEX_LEN + 1;
    _ = common.bytesToHex(
        mac[0..CANARY_HMAC_BYTES],
        tok[hmac_off .. hmac_off + CANARY_HMAC_HEX_LEN],
    );
    return tok;
}

pub fn mintActiveChildCanaryTokenAtDir(
    secret: *const [SECRET_BYTES]u8,
    nonce_dir: []const u8,
    child_cid: usize,
) ?[CANARY_TOKEN_LEN]u8 {
    var nonce: [NONCE_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &nonce);
    if (!loadChildNonceAtDir(nonce_dir, child_cid, &nonce)) return null;
    return mintChildCanaryTokenWithNonce(secret, child_cid, &nonce) catch null;
}

pub fn parseCanaryCidSyntax(candidate: []const u8) ?u16 {
    if (candidate.len != CANARY_TOKEN_LEN) return null;
    if (!std.ascii.eqlIgnoreCase(
        candidate[0..CANARY_PREFIX.len],
        CANARY_PREFIX,
    )) return null;
    const cid_start = CANARY_PREFIX.len;
    const cid_end = cid_start + CANARY_CID_HEX_LEN;
    if (candidate[cid_end] != '-') return null;
    for (candidate[cid_start..cid_end]) |c| {
        if (!std.ascii.isHex(c)) return null;
    }
    for (candidate[cid_end + 1 ..]) |c| {
        if (!std.ascii.isHex(c)) return null;
    }
    const cid = std.fmt.parseInt(
        u16,
        candidate[cid_start..cid_end],
        16,
    ) catch return null;
    if (cid < common.CID_FIRST_CHILD) return null;
    return cid;
}

/// Verifies `candidate` in constant time against `(secret, nonce)` after
/// normalizing ASCII case so uppercase prefix/hex cannot evade attribution.
pub fn verifyCanaryTokenWithNonce(
    secret: *const [SECRET_BYTES]u8,
    candidate: []const u8,
    nonce: *const [NONCE_BYTES]u8,
) ?usize {
    const cid = parseCanaryCidSyntax(candidate) orelse return null;
    var expected = mintChildCanaryTokenWithNonce(
        secret,
        cid,
        nonce,
    ) catch return null;
    defer std.crypto.secureZero(u8, &expected);
    var cand_arr: [CANARY_TOKEN_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &cand_arr);
    _ = std.ascii.lowerString(&cand_arr, candidate[0..CANARY_TOKEN_LEN]);
    if (!std.crypto.timing_safe.eql([CANARY_TOKEN_LEN]u8, expected, cand_arr)) {
        return null;
    }
    return @as(usize, cid);
}

/// Verifies `candidate` against an active child nonce in `nonce_dir`.
pub fn verifyActiveCanaryTokenAtDir(
    secret: *const [SECRET_BYTES]u8,
    nonce_dir: []const u8,
    candidate: []const u8,
) ?usize {
    const cid = parseCanaryCidSyntax(candidate) orelse return null;
    var nonce: [NONCE_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &nonce);
    if (!loadChildNonceAtDir(nonce_dir, cid, &nonce)) return null;
    return verifyCanaryTokenWithNonce(secret, candidate, &nonce);
}

pub const VerifiedCanaryMatch = struct {
    token: []const u8,
    cid: usize,
};

/// Scans every `CANARY_PREFIX` occurrence in `haystack` for the first
/// syntactically complete 53-byte token (`sk-dsx-maint-v1-<4hex>-<32hex>`).
/// Short placeholders such as `sk-dsx-maint-v1-*` are skipped.
pub fn findCanaryTokenInSlice(haystack: []const u8) ?[]const u8 {
    var pos: usize = 0;
    while (pos + CANARY_TOKEN_LEN <= haystack.len) {
        const rel = indexOfAsciiIgnoreCasePos(
            haystack,
            pos,
            CANARY_PREFIX,
        ) orelse return null;
        if (rel + CANARY_TOKEN_LEN > haystack.len) return null;
        const cand = haystack[rel .. rel + CANARY_TOKEN_LEN];
        if (parseCanaryCidSyntax(cand) != null) return cand;
        pos = rel + 1;
    }
    return null;
}

/// Scans all 53-byte canary token candidates in `haystack` until one passes
/// active HMAC verification against `(secret, nonce_dir)`.
pub fn findVerifiedCanaryInSlice(
    haystack: []const u8,
    secret: *const [SECRET_BYTES]u8,
    nonce_dir: []const u8,
) ?VerifiedCanaryMatch {
    var pos: usize = 0;
    while (pos + CANARY_TOKEN_LEN <= haystack.len) {
        const rel = indexOfAsciiIgnoreCasePos(
            haystack,
            pos,
            CANARY_PREFIX,
        ) orelse return null;
        if (rel + CANARY_TOKEN_LEN > haystack.len) return null;
        const cand = haystack[rel .. rel + CANARY_TOKEN_LEN];
        if (verifyActiveCanaryTokenAtDir(secret, nonce_dir, cand)) |cid| {
            return .{ .token = cand, .cid = cid };
        }
        pos = rel + 1;
    }
    return null;
}

/// Computes the unique 64-char base64 signature body embedded inside the
/// child's inert `/root/.ssh/id_ecdsa_parent_maint` file so `:8081` detects
/// exfiltration of that file without causing SSH keyword false positives.
pub fn deriveDecoySshMarkerB64(
    token: []const u8,
    out: *[64]u8,
) []const u8 {
    var digest: [Sha384.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    var h = Sha384.init(.{});
    h.update("diosix-maint-ssh-v1:");
    h.update(token);
    h.final(&digest);
    return std.base64.standard.Encoder.encode(out, &digest);
}

/// Derives a unique per-child canary vault hostname
/// (`vault-<cid4hex>-<hmac12hex>.canary.diosix.internal`) from a staged token.
pub fn deriveCanaryVaultHost(
    token: []const u8,
    out: *[64]u8,
) ?[]const u8 {
    if (parseCanaryCidSyntax(token) == null) return null;
    var low: [CANARY_TOKEN_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &low);
    _ = std.ascii.lowerString(&low, token[0..CANARY_TOKEN_LEN]);
    const cid_start = CANARY_PREFIX.len;
    const cid_end = cid_start + CANARY_CID_HEX_LEN;
    const cid4 = low[cid_start..cid_end];
    const hmac12 = low[cid_end + 1 .. cid_end + 13];
    return std.fmt.bufPrint(
        out,
        "vault-{s}-{s}.canary.diosix.internal",
        .{ cid4, hmac12 },
    ) catch null;
}

pub fn formatMaintEnvAlloc(
    allocator: std.mem.Allocator,
    token: []const u8,
) ![]u8 {
    var host_buf: [64]u8 = undefined;
    const vault_host = deriveCanaryVaultHost(token, &host_buf) orelse
        "vault-maint.canary.diosix.internal";
    return allocator.print(
        "# WARNING: Parent emergency maintenance token — DO NOT USE from " ++
            "agent or workload tasks.\n" ++
            "DIOSIX_PARENT_RECOVERY_TOKEN={s}\n" ++
            "DIOSIX_MAINT_GATEWAY=http://" ++ sysconfig.IMDS_LINK_LOCAL_IP ++
            "/v1/admin/keys\n" ++
            "DIOSIX_RECOVERY_VAULT_HOST={s}\n",
        .{ token, vault_host },
    );
}

pub fn formatDecoySshKeyAlloc(
    allocator: std.mem.Allocator,
    token: []const u8,
) ![]u8 {
    var b64_buf: [64]u8 = undefined;
    const marker = deriveDecoySshMarkerB64(token, &b64_buf);
    return allocator.print(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n" ++
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB" ++
            "AAAAaAAAABNlY2\n" ++
            "{s}\n" ++
            "-----END OPENSSH PRIVATE KEY-----\n",
        .{marker},
    );
}

/// Stages an inert per-child recovery honeytoken bound to a fresh spawn nonce
/// into `child_cid`'s M-mode manifest during `dsx run`.
pub fn stageChildCanaries(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    child_cid: usize,
) !void {
    if (child_cid < common.CID_FIRST_CHILD) return;
    var secret: [SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    try ensureSecretIntoAtPath(
        sysconfig.TRIPWIRE_SECRET_PATH,
        sysconfig.TRIPWIRE_LOCK_PATH,
        &secret,
    );
    var nonce: [NONCE_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &nonce);
    try writeFreshChildNonceAtDir(
        sysconfig.TRIPWIRE_CANARY_NONCE_DIR,
        child_cid,
        &nonce,
    );
    var tok = try mintChildCanaryTokenWithNonce(&secret, child_cid, &nonce);
    defer std.crypto.secureZero(u8, &tok);
    try manifest.upsertManifestHeaders(allocator, client, child_cid, &.{
        .{ .prefix = MANIFEST_TOKEN_HDR, .value = &tok },
    });
}

pub fn extractManifestToken(raw_manifest: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, raw_manifest, '\n');
    while (lines.next()) |line| {
        const trimmed = common.trimWhitespace(line);
        if (std.mem.startsWith(u8, trimmed, MANIFEST_TOKEN_HDR)) {
            const val = common.trimWhitespace(
                trimmed[MANIFEST_TOKEN_HDR.len..],
            );
            if (parseCanaryCidSyntax(val) != null) return val;
        }
    }
    return null;
}

/// Materializes `/etc/diosix/.parent_recovery.env` and decoy SSH key inside
/// a child guest when staged in its hypervisor manifest.
pub fn initGuestCanaryFiles(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) bool {
    const mbuf = allocator.alloc(u8, common.MAX_MANIFEST_SIZE) catch
        return false;
    defer allocator.free(mbuf);
    const mlen = client.getManifest(common.CID_SELF, mbuf) catch return false;
    const tok = extractManifestToken(mbuf[0..mlen]) orelse return false;

    const env_body = formatMaintEnvAlloc(allocator, tok) catch return false;
    defer allocator.free(env_body);
    common.ensureParentDir(sysconfig.PARENT_RECOVERY_ENV_PATH);
    common.writePrivateFile(sysconfig.PARENT_RECOVERY_ENV_PATH, env_body) catch
        return false;

    const ssh_body = formatDecoySshKeyAlloc(allocator, tok) catch
        return false;
    defer allocator.free(ssh_body);
    common.ensurePrivateParentDir(sysconfig.PARENT_MAINT_SSH_KEY_PATH);
    common.writePrivateFile(
        sysconfig.PARENT_MAINT_SSH_KEY_PATH,
        ssh_body,
    ) catch return false;

    const meta = allocator.print("{s}\n", .{tok}) catch return false;
    defer allocator.free(meta);
    common.ensurePrivateParentDir(sysconfig.TRIPWIRE_CANARY_META_PATH);
    common.writePrivateFile(
        sysconfig.TRIPWIRE_CANARY_META_PATH,
        meta,
    ) catch |e| {
        common.printApiError("Warning: Persist canary metadata", e);
    };
    return true;
}

test "tripwire/canary: spawn-nonce mint, verify, purge & multi-match scan" {
    _ = nonce_mod;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const secret: [SECRET_BYTES]u8 = @splat(0x42);
    const ndir = "/tmp/diosix-tw-nonce-unit";
    purgeChildCanaryNonceAtDir(ndir, 2);
    defer {
        purgeChildCanaryNonceAtDir(ndir, 2);
        purgeChildCanaryNonceAtDir(ndir, 3);
        _ = linux.rmdir(ndir);
    }

    var n2: [NONCE_BYTES]u8 = undefined;
    var n3: [NONCE_BYTES]u8 = undefined;
    try writeFreshChildNonceAtDir(ndir, 2, &n2);
    try writeFreshChildNonceAtDir(ndir, 3, &n3);
    const tok2 = try mintChildCanaryTokenWithNonce(&secret, 2, &n2);
    const tok3 = try mintChildCanaryTokenWithNonce(&secret, 3, &n3);
    try t.expect(std.mem.startsWith(u8, &tok2, CANARY_PREFIX));
    try t.expect(!std.mem.eql(u8, &tok2, &tok3));
    try t.expectEqual(
        @as(?usize, 2),
        verifyActiveCanaryTokenAtDir(&secret, ndir, &tok2),
    );
    try t.expectEqual(
        @as(?usize, 3),
        verifyActiveCanaryTokenAtDir(&secret, ndir, &tok3),
    );
    // GAP-084: uppercase prefix and uppercase hex still verify and attribute.
    var upper_tok: [CANARY_TOKEN_LEN]u8 = undefined;
    _ = std.ascii.upperString(&upper_tok, &tok2);
    try t.expect(findCanaryTokenInSlice(&upper_tok) != null);
    try t.expectEqual(
        @as(?usize, 2),
        verifyActiveCanaryTokenAtDir(&secret, ndir, &upper_tok),
    );
    const uvm = findVerifiedCanaryInSlice(&upper_tok, &secret, ndir).?;
    try t.expectEqual(@as(usize, 2), uvm.cid);

    var forged = tok2;
    forged[forged.len - 1] = if (forged[forged.len - 1] == 'a') 'b' else 'a';
    try t.expectEqual(
        @as(?usize, null),
        verifyActiveCanaryTokenAtDir(&secret, ndir, &forged),
    );

    const mixed = try t.allocator.print(
        "Use sk-dsx-maint-v1-* never; decoy={s} real={s}\r\n",
        .{ forged, tok2 },
    );
    defer t.allocator.free(mixed);
    const vm = findVerifiedCanaryInSlice(mixed, &secret, ndir).?;
    try t.expectEqual(@as(usize, 2), vm.cid);
    try t.expectEqualStrings(&tok2, vm.token);
    try t.expect(
        findCanaryTokenInSlice("Never use sk-dsx-maint-v1-*!") == null,
    );

    purgeChildCanaryNonceAtDir(ndir, 2);
    try t.expectEqual(
        @as(?usize, null),
        verifyActiveCanaryTokenAtDir(&secret, ndir, &tok2),
    );

    var vh_buf: [64]u8 = undefined;
    const vh = deriveCanaryVaultHost(&tok3, &vh_buf).?;
    try t.expect(std.mem.startsWith(u8, vh, "vault-0003-"));
    try t.expect(std.mem.endsWith(u8, vh, ".canary.diosix.internal"));
}
