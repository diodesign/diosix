// Snapshot Cryptographic Authentication (SHA-384 + ML-DSA-87) & Disk Guards.
//
// Computes streaming SHA-384 digests of `.mem` and `.arch` checkpoint files,
// signs `.snap` manifests with the host ML-DSA-87 node key, verifies digests
// and signatures fail-closed prior to restore, and enforces `fstatfs` free
// disk space reserves to bound forensic/snapshot RAM dumps (DSX-048).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const keys = @import("../swarm/envelope/keys.zig");
const protocol = @import("../swarm/protocol.zig");
const snap_mem = @import("memory.zig");
const sysconfig = @import("../sysconfig.zig");

const Sha384 = std.crypto.hash.sha2.Sha384;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

pub const SHA384_HEX_LEN: usize = Sha384.digest_length * 2;
pub const SIG_HEX_LEN: usize = MLDSA87.Signature.encoded_length * 2;
pub const SIGN_DOMAIN = "diosix-snapshot-mldsa87-v1:";
pub const MIN_FREE_DISK_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_FORENSIC_DUMP_BYTES: usize = 256 * 1024 * 1024;

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

const LinuxStatFs = extern struct {
    f_type: isize,
    f_bsize: isize,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_fsid: [2]i32,
    f_namelen: isize,
    f_frsize: isize,
    f_flags: isize,
    f_spare: [4]isize,
};

/// Queries available non-superuser free bytes on the filesystem of `fd`.
pub fn availableBytesForFd(fd: i32) ?u64 {
    var st: LinuxStatFs = std.mem.zeroes(LinuxStatFs);
    const rc_u: usize = if (@hasField(linux.SYS, "fstatfs"))
        linux.syscall2(.fstatfs, @intCast(fd), @intFromPtr(&st))
    else if (@hasField(linux.SYS, "fstatfs64"))
        linux.syscall3(
            .fstatfs64,
            @intCast(fd),
            @sizeOf(LinuxStatFs),
            @intFromPtr(&st),
        )
    else
        return null;
    const rc: isize = @bitCast(rc_u);
    if (rc < 0) return null;
    const bsz_i = if (st.f_frsize > 0) st.f_frsize else st.f_bsize;
    if (bsz_i <= 0) return null;
    return std.math.mul(u64, st.f_bavail, @intCast(bsz_i)) catch
        std.math.maxInt(u64);
}

/// Returns true iff `avail_bytes` preserves `MIN_FREE_DISK_RESERVE_BYTES`
/// after writing `pending_bytes`.
pub fn hasEnoughDiskHeadroom(avail_bytes: u64, pending_bytes: u64) bool {
    const needed = std.math.add(
        u64,
        pending_bytes,
        MIN_FREE_DISK_RESERVE_BYTES,
    ) catch return false;
    return avail_bytes >= needed;
}

/// Computes lowercase SHA-384 hex digest of `path` using streaming `read(2)`
/// with `O_NOFOLLOW | O_CLOEXEC` and `EINTR` retry.
pub fn sha384FileHex(
    path: []const u8,
    out_hex: *[SHA384_HEX_LEN]u8,
) !void {
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &zbuf) orelse return error.PathTooLong;
    const fd_res = linux.open(
        pz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const fd_s: isize = @bitCast(fd_res);
    if (fd_s < 0) {
        if (fd_s == -@as(isize, @backingInt(linux.E.NOENT))) {
            return error.FileNotFound;
        }
        return error.SnapshotReadFailed;
    }
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var h = Sha384.init(.{});
    var buf: [16384]u8 = undefined;
    while (true) {
        const n_s: isize = @bitCast(linux.read(fd, &buf, buf.len));
        if (n_s == E_INTR) continue;
        if (n_s < 0) return error.SnapshotReadFailed;
        if (n_s == 0) break;
        h.update(buf[0..@intCast(n_s)]);
    }
    var digest: [Sha384.digest_length]u8 = undefined;
    h.final(&digest);
    _ = common.bytesToHex(&digest, out_hex);
}

fn buildAuthPreimageAlloc(
    allocator: std.mem.Allocator,
    meta: *const snap_mem.SavedVmMeta,
    mem_sha384: []const u8,
    arch_sha384: []const u8,
) ![]u8 {
    return allocator.print(
        "{s}{d}:{d}:{d}:0x{x}:{d}:{d}:{s}:{s}",
        .{
            SIGN_DOMAIN,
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

/// Fail-closed verification of `.snap` ML-DSA-87 signature and `.mem`/`.arch`
/// SHA-384 digests against the local host's ML-DSA-87 public key (DSX-048).
pub fn verifySnapshotAtPath(
    allocator: std.mem.Allocator,
    snap_path: []const u8,
    snap_content: []const u8,
    meta: *const snap_mem.SavedVmMeta,
    expected_pubkey_override: ?*const [api.MISSION_PUBKEY_LEN]u8,
) !void {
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

    // Verify actual `.mem` and `.arch` file digests match signed hashes.
    const mem_path = try allocator.print("{s}.mem", .{snap_path});
    defer allocator.free(mem_path);
    var actual_mem: [SHA384_HEX_LEN]u8 = undefined;
    if (sha384FileHex(mem_path, &actual_mem)) |_| {
        if (!std.mem.eql(u8, &actual_mem, fields.mem_sha384)) {
            return error.SnapshotTampered;
        }
    } else |err| {
        if (err != error.FileNotFound or
            !std.mem.eql(u8, fields.mem_sha384, "none"))
        {
            return error.SnapshotTampered;
        }
    }

    const arch_path = try allocator.print("{s}.arch", .{snap_path});
    defer allocator.free(arch_path);
    var actual_arch: [SHA384_HEX_LEN]u8 = undefined;
    if (sha384FileHex(arch_path, &actual_arch)) |_| {
        if (!std.mem.eql(u8, &actual_arch, fields.arch_sha384)) {
            return error.SnapshotTampered;
        }
    } else |err| {
        if (err != error.FileNotFound or
            !std.mem.eql(u8, fields.arch_sha384, "none"))
        {
            return error.SnapshotTampered;
        }
    }
}

test "snapshot/auth: DSX-048 ML-DSA-87 + SHA-384 verification & disk guard" {
    const t = std.testing;
    const alloc = t.allocator;
    try t.expect(hasEnoughDiskHeadroom(128 * 1024 * 1024, 16 * 1024 * 1024));
    try t.expect(!hasEnoughDiskHeadroom(64 * 1024 * 1024, 4096));
    const max_u = std.math.maxInt(u64);
    try t.expect(!hasEnoughDiskHeadroom(max_u, max_u));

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
        "[snapshot]\ncid = 3\nvcpus = 2\nram_mb = 256\n{s}",
        .{auth_sec},
    );
    defer alloc.free(full_snap);
    try common.writePrivateFile(snap_p, full_snap);

    try verifySnapshotAtPath(alloc, snap_p, full_snap, &meta, &pk_bytes);
    // Unsigned manifest MUST fail closed.
    try t.expectError(
        error.SnapshotAuthenticationFailed,
        verifySnapshotAtPath(
            alloc,
            snap_p,
            "[snapshot]\ncid = 3\n",
            &meta,
            &pk_bytes,
        ),
    );
    // Tampering `.mem` MUST fail closed.
    try common.writePrivateFile(mem_p, "DSXMEM99");
    try t.expectError(
        error.SnapshotTampered,
        verifySnapshotAtPath(alloc, snap_p, full_snap, &meta, &pk_bytes),
    );
}
