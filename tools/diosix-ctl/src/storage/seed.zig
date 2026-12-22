// Guest Rootfs & NoCloud `cloud-init` Provisioning Seeder (`dsx disk seed`).
//
// Seeds a guest ext4 virtual disk strictly in userland via `debugfs -w` with
// `/etc/hostname`, `/etc/network/interfaces`, management public keys, and
// NoCloud `cloud-init` (`var/lib/cloud/seed/nocloud/...`) without host kernel
// loop-mounts.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../common.zig");
const passkey = @import("../passkey.zig");
const sysconfig = @import("../sysconfig.zig");
const disk = @import("disk.zig");
const confined = @import("seed/confined.zig");
const format = @import("seed/format.zig");

const STAGING_PATH_MAX: usize = 256;
const DEBUGFS_BINS = [_][*:0]const u8{
    "/usr/local/sbin/debugfs",
    "/sbin/debugfs",
    "/usr/sbin/debugfs",
};
const SEED_DIRS = format.SEED_DIRS;
const SEED_BASE_FILES = format.SEED_BASE_FILES;
const SEED_PUBKEY_FILES = format.SEED_PUBKEY_FILES;
const buildDebugfsScriptAlloc = format.buildDebugfsScriptAlloc;

const openRootDirFd = confined.openRootDirFd;
const mkdirRelConfined = confined.mkdirRelConfined;
const writeFileRelConfined = confined.writeFileRelConfined;

pub const SeedOptions = format.SeedOptions;
pub const isValidSeedHostname = format.isValidSeedHostname;
pub const validateSeedOptions = format.validateSeedOptions;
pub const deriveSubnetHostIp = format.deriveSubnetHostIp;
pub const deriveGatewayFromIp = format.deriveGatewayFromIp;
pub const formatCloudInitMetaData = format.formatCloudInitMetaData;
pub const formatCloudInitUserData = format.formatCloudInitUserData;
pub const formatCloudInitNetworkConfig = format.formatCloudInitNetworkConfig;
pub const formatInterfacesFile = format.formatInterfacesFile;

pub fn resolveManagementPubkey(
    allocator: std.mem.Allocator,
    custom_path: ?[]const u8,
) !?[]u8 {
    if (custom_path) |cp| {
        return try confined.readPubkeyNoFollowAlloc(allocator, cp);
    }

    const sys_cfg = common.loadRuntimeSystemConfig();
    const cfg_pk = try allocator.print(
        "{s}/id_management.pub",
        .{sys_cfg.keysDir()},
    );
    defer allocator.free(cfg_pk);

    const candidates = [_][]const u8{
        cfg_pk,
        sysconfig.ETC_MANAGEMENT_PUBKEY_PATH,
    };
    for (candidates) |cand| {
        if (confined.readPubkeyNoFollowAlloc(allocator, cand)) |pk| {
            return pk;
        } else |_| {}
    }
    return null;
}

/// Seeds a staging rootfs directory (`mnt_dir`) with `/etc/hostname`,
/// `/etc/network/interfaces`, NoCloud `cloud-init`, and optional public keys.
pub fn seedMountedRootfs(
    allocator: std.mem.Allocator,
    mnt_dir: []const u8,
    opts: SeedOptions,
) !void {
    try validateSeedOptions(opts);
    const root_fd = openRootDirFd(mnt_dir) orelse return error.SeedWriteFailed;
    defer _ = linux.close(root_fd);

    for (SEED_DIRS) |d| {
        const mode: u32 = if (std.mem.eql(u8, d, "keys") or
            std.mem.eql(u8, d, "root") or
            std.mem.eql(u8, d, "root/.ssh")) 0o700 else 0o755;
        if (!mkdirRelConfined(root_fd, d, mode)) return error.SeedWriteFailed;
    }

    const hn = try allocator.print("{s}\n", .{opts.hostname});
    defer allocator.free(hn);
    if (!writeFileRelConfined(root_fd, "etc/hostname", hn, 0o644)) {
        return error.SeedWriteFailed;
    }

    const ifaces = try formatInterfacesFile(allocator, opts);
    defer allocator.free(ifaces);
    if (!writeFileRelConfined(
        root_fd,
        "etc/network/interfaces",
        ifaces,
        0o644,
    )) return error.SeedWriteFailed;

    if (opts.pubkey_line.len > 0) {
        const ak = try allocator.print("{s}\n", .{opts.pubkey_line});
        defer allocator.free(ak);
        for (SEED_PUBKEY_FILES) |f| {
            if (!writeFileRelConfined(root_fd, f, ak, 0o600)) {
                return error.SeedWriteFailed;
            }
        }
    }

    const md = try formatCloudInitMetaData(allocator, opts);
    defer allocator.free(md);
    if (!writeFileRelConfined(
        root_fd,
        "var/lib/cloud/seed/nocloud/meta-data",
        md,
        0o644,
    )) return error.SeedWriteFailed;

    const ud = try formatCloudInitUserData(allocator, opts);
    defer allocator.free(ud);
    if (!writeFileRelConfined(
        root_fd,
        "var/lib/cloud/seed/nocloud/user-data",
        ud,
        0o600,
    )) return error.SeedWriteFailed;

    const nc = try formatCloudInitNetworkConfig(allocator, opts);
    defer allocator.free(nc);
    if (!writeFileRelConfined(
        root_fd,
        "var/lib/cloud/seed/nocloud/network-config",
        nc,
        0o644,
    )) return error.SeedWriteFailed;
}

fn findDebugfsBin() ?[*:0]const u8 {
    for (DEBUGFS_BINS) |bin| {
        if (common.fileExistsPath(bin)) return bin;
    }
    return null;
}

/// Removes all staged seed files and subdirectories inside `stage_dir` before
/// `rmdir(stage_dir)` so `/run/diosix/staging.seed.<hex>` never leaks keys.
pub fn cleanupStageTree(stage_dir: []const u8) void {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    for (SEED_BASE_FILES) |f| {
        if (disk.joinPathZ(&pbuf, stage_dir, f)) |pz| _ = linux.unlink(pz.ptr);
    }
    for (SEED_PUBKEY_FILES) |f| {
        if (disk.joinPathZ(&pbuf, stage_dir, f)) |pz| _ = linux.unlink(pz.ptr);
    }
    var i: usize = SEED_DIRS.len;
    while (i > 0) {
        i -= 1;
        if (disk.joinPathZ(&pbuf, stage_dir, SEED_DIRS[i])) |pz| {
            _ = linux.rmdir(pz.ptr);
        }
    }
}

/// Seeds `disk_path_z` strictly in userland via `debugfs -w` after verifying
/// the target via `O_NOFOLLOW` + `S_ISREG`. Fails closed if `debugfs` is
/// absent (never falls back to host kernel `mount -o loop`).
pub fn seedDiskImage(
    allocator: std.mem.Allocator,
    disk_path_z: [*:0]const u8,
    opts: SeedOptions,
) !void {
    try validateSeedOptions(opts);
    try confined.validateRegularFileNoFollow(disk_path_z);
    const debugfs_bin = findDebugfsBin() orelse return error.DebugfsNotFound;

    _ = linux.mkdir(sysconfig.RUN_DIOSIX_DIR, 0o755);
    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var rnd_hex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rnd_hex);

    var mnt_buf: [STAGING_PATH_MAX]u8 = undefined;
    const mnt_dir = std.mem.printSentinel(
        &mnt_buf,
        "{s}.seed.{s}",
        .{ sysconfig.DISK_STAGING_PREFIX, &rnd_hex },
        0,
    ) catch return error.PathTooLong;
    if (@as(isize, @bitCast(linux.mkdir(mnt_dir.ptr, 0o700))) < 0) {
        return error.SeedWriteFailed;
    }
    defer {
        cleanupStageTree(mnt_dir);
        _ = linux.rmdir(mnt_dir.ptr);
    }

    try seedMountedRootfs(allocator, mnt_dir, opts);
    const script_path = try allocator.printSentinel(
        "{s}/debugfs.{s}.cmd",
        .{ sysconfig.RUN_DIOSIX_DIR, &rnd_hex },
        0,
    );
    defer {
        _ = linux.unlink(script_path.ptr);
        allocator.free(script_path);
    }
    const full_cmds = try buildDebugfsScriptAlloc(
        allocator,
        mnt_dir,
        opts.pubkey_line.len > 0,
    );
    defer allocator.free(full_cmds);
    try common.writePrivateFile(script_path, full_cmds);
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        debugfs_bin, "-w", "-f", script_path.ptr, disk_path_z, null,
    };
    if (common.runSubprocess(argv) != 0) return error.DebugfsFailed;
}

pub fn cmdDiskSeed(exe_name: []const u8, args: []const [*:0]const u8) void {
    if (args.len < 2) {
        common.printFmt(
            "Usage: {s} disk seed <name> [--hostname <name>] " ++
                "[--ip <ip>] [--gateway <ip>] [--pubkey <file>]\n",
            .{exe_name},
        );
        return common.failExit();
    }
    const disk_name = std.mem.span(args[1]);
    const sys_cfg = common.loadRuntimeSystemConfig();
    var def_ip_buf: [32]u8 = undefined;
    var def_gw_buf: [32]u8 = undefined;
    var hostname: []const u8 = disk_name;
    var ip_str: []const u8 = deriveSubnetHostIp(
        sys_cfg.subnetPrefix(),
        2,
        &def_ip_buf,
    );
    var ip_explicit = false;
    var gw_opt: ?[]const u8 = null;
    var pubkey_file: ?[]const u8 = null;

    const SeedFlag = enum {
        @"--hostname",
        @"-h",
        @"--ip",
        @"--gateway",
        @"--pubkey",
        @"-k",
    };
    var idx: usize = 2;
    while (idx < args.len) : (idx += 1) {
        const span = std.mem.span(args[idx]);
        if (std.meta.stringToEnum(SeedFlag, span)) |fl| {
            if (idx + 1 >= args.len) {
                common.printFmt(
                    "Error: Option '{s}' needs a value.\n",
                    .{span},
                );
                return common.failExit();
            }
            idx += 1;
            const val = std.mem.span(args[idx]);
            switch (fl) {
                .@"--hostname", .@"-h" => hostname = val,
                .@"--ip" => {
                    ip_str = val;
                    ip_explicit = true;
                },
                .@"--gateway" => gw_opt = val,
                .@"--pubkey", .@"-k" => pubkey_file = val,
            }
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return common.failExit();
        } else {
            common.printFmt("Error: Unexpected argument '{s}'.\n", .{span});
            return common.failExit();
        }
    }
    const gw_str: []const u8 = gw_opt orelse blk: {
        if (ip_explicit) {
            if (deriveGatewayFromIp(ip_str, &def_gw_buf)) |derived| {
                break :blk derived;
            }
        }
        break :blk deriveSubnetHostIp(sys_cfg.subnetPrefix(), 1, &def_gw_buf);
    };
    var path_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const path = disk.resolveDiskPath(disk_name, &path_buf) orelse {
        common.printStr("Error: Invalid disk name or path.\n");
        return common.failExit();
    };
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const z_path = common.toPathZ(path, &z_buf) orelse {
        disk.reportPathTooLong();
        return common.failExit();
    };
    const allocator = std.heap.page_allocator;
    const pk_owned = resolveManagementPubkey(allocator, pubkey_file) catch {
        common.printFmt(
            "Error: Failed to read public key file '{s}'.\n",
            .{pubkey_file orelse ""},
        );
        return common.failExit();
    };
    defer if (pk_owned) |pk| allocator.free(pk);
    const opts = SeedOptions{
        .hostname = hostname,
        .ip = ip_str,
        .gateway = gw_str,
        .pubkey_line = pk_owned orelse "",
    };
    validateSeedOptions(opts) catch {
        common.printStr(
            "Error: Invalid seed hostname, IP, gateway, or public key.\n",
        );
        return common.failExit();
    };

    var lk = common.FileLock.acquireExclusive(sysconfig.GUESTS_LOCK_PATH) catch
        {
            common.printStr("Error: Failed to acquire guest registry lock.\n");
            return common.failExit();
        };
    defer lk.release();
    var att_buf: [disk.ATTACHED_LABEL_BYTES]u8 = undefined;
    const att_str = common.findAttachedGuest(path, &att_buf);
    if (!std.mem.eql(u8, att_str, "-")) {
        common.printFmt(
            "Error: Cannot seed virtual disk '{s}': currently " ++
                "attached to running VM '{s}'. Stop the VM first.\n",
            .{ disk_name, att_str },
        );
        return common.failExit();
    }

    seedDiskImage(allocator, z_path.ptr, opts) catch |err| {
        switch (err) {
            error.DebugfsNotFound => common.printStr(
                "Error: Userland 'debugfs' binary not found; refusing " ++
                    "host kernel loop mount.\n",
            ),
            error.SymlinkNotAllowed, error.NotRegularFile => common.printStr(
                "Error: Target disk must be a regular file (symlinks " ++
                    "refused).\n",
            ),
            error.FileNotFound => common.printFmt(
                "Error: Virtual disk '{s}' not found.\n",
                .{disk_name},
            ),
            else => common.printFmt(
                "Error: Failed to seed virtual disk '{s}'.\n",
                .{disk_name},
            ),
        }
        return common.failExit();
    };
    common.printFmt(
        "✓ Virtual disk '{s}' seeded (hostname: {s}, IP: {s}, " ++
            "gateway: {s}, NoCloud).\n",
        .{ disk_name, hostname, ip_str, gw_str },
    );
}

test "storage/seed: DSX-049 validates inputs, rejects symlinks & pubkey errs" {
    _ = confined;
    _ = format;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const Ed25519 = std.crypto.sign.Ed25519;
    const kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x27));
    var b64_buf: [passkey.ED25519_WIRE_B64_LEN]u8 = undefined;
    const b64 = passkey.encodeOpenSshEd25519BlobBase64(
        kp.public_key.toBytes(),
        &b64_buf,
    );
    const pk_line = try alloc.print("ssh-ed25519 {s} root@diosix", .{b64});
    defer alloc.free(pk_line);
    const opts = SeedOptions{
        .hostname = "ubuntu-vm",
        .ip = "10.0.3.5",
        .gateway = "10.0.3.1",
        .pubkey_line = pk_line,
    };

    try t.expectError(
        error.PubkeyReadFailed,
        resolveManagementPubkey(alloc, "/tmp/diosix-no-such-pubkey.pub"),
    );
    const md = try formatCloudInitMetaData(alloc, opts);
    defer alloc.free(md);
    try t.expect(std.mem.indexOf(u8, md, "local-hostname: ubuntu-vm") != null);
    const ud = try formatCloudInitUserData(alloc, opts);
    defer alloc.free(ud);
    try t.expect(std.mem.indexOf(u8, ud, "ssh_authorized_keys:") != null);
    const nc = try formatCloudInitNetworkConfig(alloc, opts);
    defer alloc.free(nc);
    try t.expect(std.mem.indexOf(u8, nc, "10.0.3.5/24") != null);
    try t.expect(std.mem.indexOf(u8, nc, "gateway4: 10.0.3.1") != null);

    const root_dir = "/tmp/diosix-seed-sym-test";
    const out_dir = "/tmp/diosix-seed-outside";
    const out_tgt = "/tmp/diosix-seed-outside/pwned";
    _ = linux.unlink(out_tgt);
    _ = linux.unlink("/tmp/diosix-seed-sym-test/etc");
    _ = linux.unlink("/tmp/diosix-seed-sym-test/leaf-link");
    _ = linux.rmdir(out_dir);
    _ = linux.rmdir(root_dir);
    _ = linux.mkdir(out_dir, 0o700);
    _ = linux.mkdir(root_dir, 0o700);
    defer {
        _ = linux.unlink(out_tgt);
        _ = linux.unlink("/tmp/diosix-seed-sym-test/etc");
        _ = linux.unlink("/tmp/diosix-seed-sym-test/leaf-link");
        _ = linux.rmdir(out_dir);
        _ = linux.rmdir(root_dir);
    }
    _ = linux.symlink(out_dir, "/tmp/diosix-seed-sym-test/etc");
    _ = linux.symlink(out_tgt, "/tmp/diosix-seed-sym-test/leaf-link");
    try t.expectError(
        error.SeedWriteFailed,
        seedMountedRootfs(alloc, root_dir, opts),
    );
    try t.expectError(error.FileNotFound, common.readBinaryFile(out_tgt, 64));
    try t.expectError(
        error.SymlinkNotAllowed,
        confined.validateRegularFileNoFollow(
            "/tmp/diosix-seed-sym-test/leaf-link",
        ),
    );

    const dbg = try buildDebugfsScriptAlloc(alloc, "/run/diosix/s.1", true);
    defer alloc.free(dbg);
    try t.expect(std.mem.indexOf(
        u8,
        dbg,
        "rm etc/hostname\nwrite /run/diosix/s.1/etc/hostname etc/hostname\n",
    ) != null);

    const stg = ".zig-cache/test-dsx049-stage";
    cleanupStageTree(stg);
    _ = linux.rmdir(stg);
    const mk_rc: isize = @bitCast(linux.mkdir(stg, 0o700));
    try t.expectEqual(@as(isize, 0), mk_rc);
    try seedMountedRootfs(alloc, stg, opts);
    cleanupStageTree(stg);
    const rm_rc: isize = @bitCast(linux.rmdir(stg));
    try t.expectEqual(@as(isize, 0), rm_rc);
}
