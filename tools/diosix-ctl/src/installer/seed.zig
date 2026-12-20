// Host Installer Secret & Key Migration with O_NOFOLLOW (DSX-049, DSX-117).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const cfg_mod = @import("../agent/config.zig");
const skills = @import("../agent/skills.zig");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");

pub fn copyFileIfPresentWithMode(
    src_path: []const u8,
    dst_path: []const u8,
    mode: usize,
) void {
    const alloc = std.heap.page_allocator;
    const data = skills.readRegularFileNoFollow(
        alloc,
        linux.AT.FDCWD,
        src_path,
        common.MAX_ELF_FILE_SIZE * 2,
    ) catch return;
    defer {
        if (mode == common.PRIVATE_FILE_MODE and data.len > 0) {
            std.crypto.secureZero(u8, data);
        }
        alloc.free(data);
    }
    if (mode == common.PRIVATE_FILE_MODE) {
        common.writePrivateFile(dst_path, data) catch {};
    } else {
        common.writeFileWithMode(dst_path, data, mode) catch {};
    }
}

pub fn copyFileIfPresent(src_path: []const u8, dst_path: []const u8) void {
    copyFileIfPresentWithMode(src_path, dst_path, common.DEFAULT_FILE_MODE);
}

fn seedExplicitLlmKey(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    src_path: []const u8,
) !void {
    const raw = try skills.readRegularFileNoFollow(
        allocator,
        linux.AT.FDCWD,
        src_path,
        16 * 1024,
    );
    defer {
        std.crypto.secureZero(u8, raw);
        allocator.free(raw);
    }
    var creds = cfg_mod.parseCredentialsText(raw);
    defer creds.deinit();
    const prov = creds.provider orelse if (creds.apiKey().len > 0)
        cfg_mod.AgentProvider.openrouter
    else
        return;
    if (prov == .parent or prov == .auto) return error.InvalidConfigValue;
    const dst = try allocator.print("{s}/keys/llm.secret", .{root_dir});
    defer allocator.free(dst);
    try cfg_mod.writeSecretCredentialsToPath(
        allocator,
        dst,
        prov,
        creds.apiKey(),
        if (creds.endpoint().len > 0) creds.endpoint() else null,
        if (creds.model().len > 0) creds.model() else null,
        creds.default_thinking,
    );
}

pub fn seedKeyFilesFromDir(
    allocator: std.mem.Allocator,
    src_keys_dir: []const u8,
    root_dir: []const u8,
    llm_key_file: []const u8,
) !void {
    const KeySeed = struct {
        name: []const u8,
        mode: usize,
    };
    // DSX-117: migrate ML-DSA-87 passkey seed & seal key with SSH/LLM keys.
    const key_files = [_]KeySeed{
        .{ .name = "authorized_passkeys", .mode = common.PRIVATE_FILE_MODE },
        .{ .name = "passkey_mldsa87", .mode = common.PRIVATE_FILE_MODE },
        .{ .name = ".passkey_seal.key", .mode = common.PRIVATE_FILE_MODE },
        .{ .name = "passkey_mldsa87.pub", .mode = common.DEFAULT_FILE_MODE },
        .{ .name = "id_management", .mode = common.PRIVATE_FILE_MODE },
        .{ .name = "id_management.pub", .mode = common.DEFAULT_FILE_MODE },
        .{
            .name = "dropbear_ecdsa_host_key",
            .mode = common.PRIVATE_FILE_MODE,
        },
        .{ .name = "llm.secret", .mode = common.PRIVATE_FILE_MODE },
    };
    for (key_files) |kf| {
        const src = try allocator.print(
            "{s}/{s}",
            .{ src_keys_dir, kf.name },
        );
        defer allocator.free(src);
        const dst = try allocator.print(
            "{s}/keys/{s}",
            .{ root_dir, kf.name },
        );
        defer allocator.free(dst);
        if (!std.mem.eql(u8, src, dst)) {
            copyFileIfPresentWithMode(src, dst, kf.mode);
        }
    }
    if (llm_key_file.len > 0) {
        try seedExplicitLlmKey(allocator, root_dir, llm_key_file);
    }
}

pub fn seedKeyFiles(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    llm_key_file: []const u8,
) !void {
    return seedKeyFilesFromDir(
        allocator,
        sysconfig.DEFAULT_KEYS_DIR,
        root_dir,
        llm_key_file,
    );
}

test "installer/seed: DSX-117 migrates passkey_mldsa87 with O_NOFOLLOW" {
    const testing = std.testing;
    const src_dir = ".zig-cache/test-inst-src";
    const dst_root = ".zig-cache/test-inst-dst";
    const dst_keys = dst_root ++ "/keys";
    common.ensurePrivateDir(src_dir);
    common.ensurePrivateDir(dst_root);
    common.ensurePrivateDir(dst_keys);
    const src_pk = src_dir ++ "/passkey_mldsa87";
    const dst_pk = dst_keys ++ "/passkey_mldsa87";
    const src_sk = src_dir ++ "/.passkey_seal.key";
    const dst_sk = dst_keys ++ "/.passkey_seal.key";
    const sym_src = src_dir ++ "/llm.secret";
    const dst_llm = dst_keys ++ "/llm.secret";
    var zb: [6][common.MAX_PATH_LEN]u8 = undefined;
    defer {
        _ = linux.unlink(common.toPathZ(src_pk, &zb[0]).?.ptr);
        _ = linux.unlink(common.toPathZ(dst_pk, &zb[1]).?.ptr);
        _ = linux.unlink(common.toPathZ(src_sk, &zb[2]).?.ptr);
        _ = linux.unlink(common.toPathZ(dst_sk, &zb[3]).?.ptr);
        _ = linux.unlink(common.toPathZ(sym_src, &zb[4]).?.ptr);
        _ = linux.unlink(common.toPathZ(dst_llm, &zb[5]).?.ptr);
    }
    try common.writePrivateFile(src_pk, "DSXKEY1:hkdf:aa:bb:cc\n");
    try common.writePrivateFile(src_sk, "00112233\n");
    _ = linux.unlink(common.toPathZ(sym_src, &zb[4]).?.ptr);
    _ = linux.symlink("/etc/hostname", common.toPathZ(sym_src, &zb[4]).?.ptr);

    try seedKeyFilesFromDir(testing.allocator, src_dir, dst_root, "");
    const got = try common.readBinaryFile(dst_pk, 256);
    defer common.unmapBinaryFile(got);
    try testing.expectEqualStrings("DSXKEY1:hkdf:aa:bb:cc\n", got);
    const got_sk = try common.readBinaryFile(dst_sk, 256);
    defer common.unmapBinaryFile(got_sk);
    try testing.expectEqualStrings("00112233\n", got_sk);
    try testing.expectError(
        error.FileNotFound,
        common.readBinaryFile(dst_llm, 256),
    );
}
