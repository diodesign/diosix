// Snapshot Cryptographic Authentication (SHA-384 + ML-DSA-87) & Open-Once
// Verification (DSX-048).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const keys = @import("../swarm/envelope/keys.zig");
const protocol = @import("../swarm/protocol.zig");
const snap_io = @import("io.zig");
const snap_mem = @import("memory.zig");
const sysconfig = @import("../sysconfig.zig");

const Sha384 = std.crypto.hash.sha2.Sha384;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

pub const SHA384_HEX_LEN: usize = snap_io.SHA384_HEX_LEN;
pub const SIG_HEX_LEN: usize = MLDSA87.Signature.encoded_length * 2;
pub const SIGN_DOMAIN = "diosix-snapshot-mldsa87-v1:";
pub const MIN_FREE_DISK_RESERVE_BYTES = snap_io.MIN_FREE_DISK_RESERVE_BYTES;
pub const MAX_FORENSIC_DUMP_BYTES = snap_io.MAX_FORENSIC_DUMP_BYTES;

pub const availableBytesForFd = snap_io.availableBytesForFd;
pub const hasEnoughDiskHeadroom = snap_io.hasEnoughDiskHeadroom;
pub const sha384FileHex = snap_io.sha384FileHex;
pub const readRegularFileNoFollowMapped = snap_io.readRegularFileNoFollowMapped;

pub const VerifiedSnapshotPayloads = struct {
    mem_data: ?[]u8 = null,
    arch_data: ?[]u8 = null,

    pub fn deinit(self: *VerifiedSnapshotPayloads) void {
        if (self.mem_data) |m| common.zeroAndUnmapBinaryFile(m);
        if (self.arch_data) |a| common.zeroAndUnmapBinaryFile(a);
        self.mem_data = null;
        self.arch_data = null;
    }
};

fn buildAuthPreimageAlloc(
    allocator: std.mem.Allocator,
    meta: *const snap_mem.SavedVmMeta,
    mem_sha384: []const u8,
    arch_sha384: []const u8,
) ![]u8 {
    return allocator.print(
        "{s}{d}:{s}:{d}:{s}:{d}:{d}:{d}:0x{x}:{d}:{d}:{s}:{s}",
        .{
            SIGN_DOMAIN,
            meta.target.len,
            meta.target,
            meta.snap_id.len,
            meta.snap_id,
            meta.cid,
            meta.vcpus,
            meta.ram_mb,
            meta.base_gpa,
            meta.pcpu_quota_pct,
            meta.saved_pages,
            mem_sha384,
            arch_sha384,
        },
    );
}

fn lowerNibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => null,
    };
}

fn isCanonicalLowerHex(s: []const u8, expected_len: usize) bool {
    if (s.len != expected_len) return false;
    for (s) |c| {
        if (lowerNibble(c) == null) return false;
    }
    return true;
}

fn decodeFixedLowerHex(comptime N: usize, hex: []const u8) ?[N]u8 {
    if (hex.len != N * 2) return null;
    var out: [N]u8 = undefined;
    var i: usize = 0;
    while (i < N) : (i += 1) {
        const hi = lowerNibble(hex[i * 2]) orelse return null;
        const lo = lowerNibble(hex[i * 2 + 1]) orelse return null;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

/// Formats authenticated digest and ML-DSA-87 signature fields for `.snap`.
pub fn formatSignedAuthFieldsAlloc(
    allocator: std.mem.Allocator,
    meta: *const snap_mem.SavedVmMeta,
    mem_sha384: []const u8,
    arch_sha384: []const u8,
    seed: *const [MLDSA87.seed_length]u8,
) ![]u8 {
    const preimage = try buildAuthPreimageAlloc(
        allocator,
        meta,
        mem_sha384,
        arch_sha384,
    );
    defer allocator.free(preimage);

    const kp = try allocator.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        allocator.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed.*);
    var noise: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &noise);
    try common.generateEntropyBytes(&noise);
    const sig = try kp.sign(preimage, noise);
    const sig_bytes = sig.toBytes();
    const sig_hex = try allocator.alloc(u8, SIG_HEX_LEN);
    defer allocator.free(sig_hex);
    _ = common.bytesToHex(&sig_bytes, sig_hex);

    return allocator.print(
        "mem_sha384 = \"{s}\"\narch_sha384 = \"{s}\"\n" ++
            "signature = \"{s}\"\n",
        .{ mem_sha384, arch_sha384, sig_hex },
    );
}

/// Computes SHA-384 digests of `<snap_path>.mem` and `<snap_path>.arch` and
/// signs the snapshot metadata using the host ML-DSA-87 node identity.
pub fn formatHostSignedAuthSectionAlloc(
    allocator: std.mem.Allocator,
    snap_path: []const u8,
    meta: *const snap_mem.SavedVmMeta,
    seed_override: ?*const [MLDSA87.seed_length]u8,
) ![]u8 {
    const mem_path = try allocator.print("{s}.mem", .{snap_path});
    defer allocator.free(mem_path);
    const arch_path = try allocator.print("{s}.arch", .{snap_path});
    defer allocator.free(arch_path);

    var mem_hex_buf: [SHA384_HEX_LEN]u8 = undefined;
    const mem_sha: []const u8 = if (sha384FileHex(mem_path, &mem_hex_buf)) |_|
        &mem_hex_buf
    else |err| blk: {
        if (err == error.FileNotFound) break :blk "none";
        return err;
    };

    var arch_hex_buf: [SHA384_HEX_LEN]u8 = undefined;
    const arch_sha: []const u8 = if (sha384FileHex(
        arch_path,
        &arch_hex_buf,
    )) |_|
        &arch_hex_buf
    else |err| blk: {
        if (err == error.FileNotFound) break :blk "none";
        return err;
    };

    if (seed_override) |s| {
        return formatSignedAuthFieldsAlloc(
            allocator,
            meta,
            mem_sha,
            arch_sha,
            s,
        );
    }
    _ = try protocol.ensureNodeIdentity();
    var seed: [MLDSA87.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try keys.loadSeedHexFile(sysconfig.NODE_PRIVKEY_PATH, &seed);
    return formatSignedAuthFieldsAlloc(
        allocator,
        meta,
        mem_sha,
        arch_sha,
        &seed,
    );
}

const AuthFields = struct {
    mem_sha384: []const u8 = "",
    arch_sha384: []const u8 = "",
    signature: []const u8 = "",
};

fn parseAuthFields(content: []const u8) AuthFields {
    var out = AuthFields{};
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |raw| {
        const line = common.trimAscii(raw);
        if (line.len == 0 or line[0] == '#' or line[0] == '[') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = common.trimAscii(line[0..eq]);
        const val = common.unquoteToml(line[eq + 1 ..]);
        if (std.mem.eql(u8, key, "mem_sha384")) {
            out.mem_sha384 = val;
        } else if (std.mem.eql(u8, key, "arch_sha384")) {
            out.arch_sha384 = val;
        } else if (std.mem.eql(u8, key, "signature")) {
            out.signature = val;
        }
    }
    return out;
}

fn loadAndVerifyPayloadNoFollow(
    path: []const u8,
    expected_sha384: []const u8,
    max_size: usize,
) !?[]u8 {
    if (std.mem.eql(u8, expected_sha384, "none")) {
        try snap_io.ensureAbsentNoFollow(path);
        return null;
    }
    const bytes = readRegularFileNoFollowMapped(path, max_size) catch
        return error.SnapshotTampered;
    errdefer common.zeroAndUnmapBinaryFile(bytes);

    var actual: [SHA384_HEX_LEN]u8 = undefined;
    _ = common.sha384Hex(bytes, &actual);
    if (expected_sha384.len != SHA384_HEX_LEN or
        !std.crypto.timing_safe.eql(
            [SHA384_HEX_LEN]u8,
            actual,
            expected_sha384[0..SHA384_HEX_LEN].*,
        ))
    {
        return error.SnapshotTampered;
    }
    return bytes;
}

/// Fail-closed verification of `.snap` ML-DSA-87 signature and single-read
/// `O_NOFOLLOW` + `S_ISREG` SHA-384 verification of `.mem` and `.arch`,
/// returning the verified buffers directly to eliminate TOCTOU (DSX-048).
pub fn verifyAndLoadSnapshotAtPath(
    allocator: std.mem.Allocator,
    snap_path: []const u8,
    snap_content: []const u8,
    meta: *const snap_mem.SavedVmMeta,
    expected_pubkey_override: ?*const [api.MISSION_PUBKEY_LEN]u8,
) !VerifiedSnapshotPayloads {
    const fields = parseAuthFields(snap_content);
    if (!isCanonicalLowerHex(fields.signature, SIG_HEX_LEN)) {
        return error.SnapshotAuthenticationFailed;
    }
    const mem_ok_fmt = std.mem.eql(u8, fields.mem_sha384, "none") or
        isCanonicalLowerHex(fields.mem_sha384, SHA384_HEX_LEN);
    const arch_ok_fmt = std.mem.eql(u8, fields.arch_sha384, "none") or
        isCanonicalLowerHex(fields.arch_sha384, SHA384_HEX_LEN);
    if (!mem_ok_fmt or !arch_ok_fmt) {
        return error.SnapshotAuthenticationFailed;
    }

    const Scratch = struct {
        pk_bytes: [api.MISSION_PUBKEY_LEN]u8,
        sig_bytes: [MLDSA87.Signature.encoded_length]u8,
        pk: MLDSA87.PublicKey,
        sig: MLDSA87.Signature,
    };
    const sc = try allocator.create(Scratch);
    defer allocator.destroy(sc);

    if (expected_pubkey_override) |pkp| {
        sc.pk_bytes = pkp.*;
    } else {
        const id = protocol.ensureNodeIdentity() catch
            return error.SnapshotAuthenticationFailed;
        sc.pk_bytes = id.pubkey;
    }
    sc.sig_bytes = decodeFixedLowerHex(
        MLDSA87.Signature.encoded_length,
        fields.signature,
    ) orelse return error.SnapshotAuthenticationFailed;
    sc.pk = MLDSA87.PublicKey.fromBytes(sc.pk_bytes) catch
        return error.SnapshotAuthenticationFailed;
    sc.sig = MLDSA87.Signature.fromBytes(sc.sig_bytes) catch
        return error.SnapshotAuthenticationFailed;

    const preimage = try buildAuthPreimageAlloc(
        allocator,
        meta,
        fields.mem_sha384,
        fields.arch_sha384,
    );
    defer allocator.free(preimage);
    sc.sig.verify(preimage, sc.pk) catch
        return error.SnapshotAuthenticationFailed;

    var out = VerifiedSnapshotPayloads{};
    errdefer out.deinit();

    const mem_path = try allocator.print("{s}.mem", .{snap_path});
    defer allocator.free(mem_path);
    out.mem_data = try loadAndVerifyPayloadNoFollow(
        mem_path,
        fields.mem_sha384,
        snap_mem.MAX_SNAPSHOT_RAM_BYTES,
    );

    const arch_path = try allocator.print("{s}.arch", .{snap_path});
    defer allocator.free(arch_path);
    out.arch_data = try loadAndVerifyPayloadNoFollow(
        arch_path,
        fields.arch_sha384,
        common.MAX_MANIFEST_SIZE,
    );
    return out;
}

test "snapshot/auth: DSX-048 open-once ML-DSA-87 + SHA-384 verification" {
    _ = snap_io;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const dir = ".zig-cache/test-dsx048-snap";
    const snap_p = dir ++ "/vm_s1.snap";
    const mem_p = snap_p ++ ".mem";
    const arch_p = snap_p ++ ".arch";
    common.ensurePrivateDir(dir);
    var zb: [3][common.MAX_PATH_LEN]u8 = undefined;
    defer {
        _ = linux.unlink(common.toPathZ(snap_p, &zb[0]).?.ptr);
        _ = linux.unlink(common.toPathZ(mem_p, &zb[1]).?.ptr);
        _ = linux.unlink(common.toPathZ(arch_p, &zb[2]).?.ptr);
    }

    try common.writePrivateFile(mem_p, "DSXMEM01");
    try common.writePrivateFile(arch_p, "ARCHDATA");

    const seed: [MLDSA87.seed_length]u8 = @splat(0x6c);
    const kp = try alloc.create(MLDSA87.KeyPair);
    defer alloc.destroy(kp);
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed);
    const pk_bytes = kp.public_key.toBytes();

    const meta = snap_mem.SavedVmMeta{
        .target = "web_prod",
        .snap_id = "s1",
        .cid = 3,
        .vcpus = 2,
        .ram_mb = 256,
        .base_gpa = snap_mem.GUEST_BASE_GPA,
        .pcpu_quota_pct = 50,
        .saved_pages = 0,
    };
    const auth_sec = try formatHostSignedAuthSectionAlloc(
        alloc,
        snap_p,
        &meta,
        &seed,
    );
    defer alloc.free(auth_sec);
    const full_snap = try alloc.print(
        "[snapshot]\ntarget = \"web_prod\"\nsnap_id = \"s1\"\n" ++
            "cid = 3\nvcpus = 2\nram_mb = 256\n{s}",
        .{auth_sec},
    );
    defer alloc.free(full_snap);
    try common.writePrivateFile(snap_p, full_snap);

    var loaded = try verifyAndLoadSnapshotAtPath(
        alloc,
        snap_p,
        full_snap,
        &meta,
        &pk_bytes,
    );
    defer loaded.deinit();
    try t.expectEqualStrings("DSXMEM01", loaded.mem_data.?);
    try t.expectEqualStrings("ARCHDATA", loaded.arch_data.?);

    // Tampering `target` or `snap_id` MUST fail ML-DSA-87 verification.
    var bad_target = meta;
    bad_target.target = "other_vm";
    try t.expectError(
        error.SnapshotAuthenticationFailed,
        verifyAndLoadSnapshotAtPath(
            alloc,
            snap_p,
            full_snap,
            &bad_target,
            &pk_bytes,
        ),
    );
    var bad_id = meta;
    bad_id.snap_id = "s2";
    try t.expectError(
        error.SnapshotAuthenticationFailed,
        verifyAndLoadSnapshotAtPath(
            alloc,
            snap_p,
            full_snap,
            &bad_id,
            &pk_bytes,
        ),
    );

    // Unsigned manifest MUST fail closed.
    try t.expectError(
        error.SnapshotAuthenticationFailed,
        verifyAndLoadSnapshotAtPath(
            alloc,
            snap_p,
            "[snapshot]\ncid=3\n",
            &meta,
            &pk_bytes,
        ),
    );
    // Missing `.arch` when signed `arch_sha384 != "none"` MUST fail closed.
    _ = linux.unlink(common.toPathZ(arch_p, &zb[2]).?.ptr);
    try t.expectError(
        error.SnapshotTampered,
        verifyAndLoadSnapshotAtPath(alloc, snap_p, full_snap, &meta, &pk_bytes),
    );
    try common.writePrivateFile(arch_p, "ARCHDATA");
    // Tampering `.mem` MUST fail closed.
    try common.writePrivateFile(mem_p, "DSXMEM99");
    try t.expectError(
        error.SnapshotTampered,
        verifyAndLoadSnapshotAtPath(alloc, snap_p, full_snap, &meta, &pk_bytes),
    );
}
