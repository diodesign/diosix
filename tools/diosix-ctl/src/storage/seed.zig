// Guest Rootfs & NoCloud `cloud-init` Provisioning Seeder (`dsx disk seed`).
//
// Seeds a mounted or loop-mountable guest virtual disk with SSH authorized
// keys, `/etc/hostname`, `/etc/network/interfaces`, and NoCloud `cloud-init`
// (`var/lib/cloud/seed/nocloud/{meta-data,user-data,network-config}`) so
// arbitrary Linux/BSD cloud and rootfs images boot ready for `dsx ssh`.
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

const MAX_PUBKEY_BYTES: usize = 4096;
const STAGING_PATH_MAX: usize = 256;
const DEBUGFS_BINS = [_][*:0]const u8{ "/sbin/debugfs", "/usr/sbin/debugfs" };
const SEED_DIRS = [_][]const u8{
    "etc",                        "etc/network",   "keys",
    "root",                       "root/.ssh",     "var",
    "var/lib",                    "var/lib/cloud", "var/lib/cloud/seed",
    "var/lib/cloud/seed/nocloud",
};
const SEED_PRIVATE_DIRS = [_][]const u8{ "keys", "root", "root/.ssh" };
const SEED_BASE_FILES = [_][]const u8{
    "etc/hostname",
    "etc/network/interfaces",
    "var/lib/cloud/seed/nocloud/meta-data",
    "var/lib/cloud/seed/nocloud/user-data",
    "var/lib/cloud/seed/nocloud/network-config",
};
const SEED_PUBKEY_FILES = [_][]const u8{
    "root/.ssh/authorized_keys",
    "keys/authorized_passkeys",
};

const openRootDirFd = confined.openRootDirFd;
const mkdirRelConfined = confined.mkdirRelConfined;
const writeFileRelConfined = confined.writeFileRelConfined;

pub const SeedOptions = format.SeedOptions;
pub const isValidSeedHostname = format.isValidSeedHostname;
pub const validateSeedOptions = format.validateSeedOptions;
pub const formatCloudInitMetaData = format.formatCloudInitMetaData;
pub const formatCloudInitUserData = format.formatCloudInitUserData;
pub const formatCloudInitNetworkConfig = format.formatCloudInitNetworkConfig;
pub const formatInterfacesFile = format.formatInterfacesFile;

pub fn resolveManagementPubkey(
    allocator: std.mem.Allocator,
    custom_path: ?[]const u8,
) ?[]u8 {
    if (custom_path) |cp| {
        if (common.readBinaryFile(cp, MAX_PUBKEY_BYTES)) |raw| {
            defer common.unmapBinaryFile(raw);
            const trimmed = common.trimWhitespace(raw);
            if (trimmed.len > 0) return allocator.dupe(u8, trimmed) catch null;
        } else |_| {}
        return null;
    }

    const sys_cfg = common.loadRuntimeSystemConfig();
    const cfg_pk = allocator.print(
        "{s}/id_management.pub",
        .{sys_cfg.keysDir()},
    ) catch return null;
    defer allocator.free(cfg_pk);

    const candidates = [_][]const u8{
        cfg_pk,
        sysconfig.ETC_MANAGEMENT_PUBKEY_PATH,
    };
    for (candidates) |cand| {
        if (common.readBinaryFile(cand, MAX_PUBKEY_BYTES)) |raw| {
            defer common.unmapBinaryFile(raw);
            const trimmed = common.trimWhitespace(raw);
            if (trimmed.len > 0) return allocator.dupe(u8, trimmed) catch null;
        } else |_| {}
    }
    return null;
}

/// Seeds a mounted guest rootfs directory (`mnt_dir`) with SSH authorized
/// keys, `/etc/hostname`, `/etc/network/interfaces`, and NoCloud `cloud-init`
/// configuration files.
pub fn seedMountedRootfs(
    allocator: std.mem.Allocator,
    mnt_dir: []const u8,
    opts: SeedOptions,
) void {
    validateSeedOptions(opts) catch return;
    const root_fd = openRootDirFd(mnt_dir) orelse return;
    defer _ = linux.close(root_fd);

    for (SEED_DIRS) |d| {
        const mode: u32 = if (std.mem.eql(u8, d, "keys") or
            std.mem.eql(u8, d, "root") or
            std.mem.eql(u8, d, "root/.ssh")) 0o700 else 0o755;
        mkdirRelConfined(root_fd, d, mode);
    }

    if (allocator.print("{s}\n", .{opts.hostname})) |hn| {
        defer allocator.free(hn);
        _ = writeFileRelConfined(root_fd, "etc/hostname", hn, 0o644);
    } else |_| {}
    if (formatInterfacesFile(allocator, opts)) |ifaces| {
        defer allocator.free(ifaces);
        _ = writeFileRelConfined(
            root_fd,
            "etc/network/interfaces",
            ifaces,
            0o644,
        );
    } else |_| {}
    if (opts.pubkey_line.len > 0) {
        if (allocator.print("{s}\n", .{opts.pubkey_line})) |ak| {
            defer allocator.free(ak);
            for (SEED_PUBKEY_FILES) |f| {
                _ = writeFileRelConfined(root_fd, f, ak, 0o600);
            }
        } else |_| {}
    }
    if (formatCloudInitMetaData(allocator, opts)) |md| {
        defer allocator.free(md);
        _ = writeFileRelConfined(
            root_fd,
            "var/lib/cloud/seed/nocloud/meta-data",
            md,
            0o644,
        );
    } else |_| {}
    if (formatCloudInitUserData(allocator, opts)) |ud| {
        defer allocator.free(ud);
        _ = writeFileRelConfined(
            root_fd,
            "var/lib/cloud/seed/nocloud/user-data",
            ud,
            0o600,
        );
    } else |_| {}
    if (formatCloudInitNetworkConfig(allocator, opts)) |nc| {
        defer allocator.free(nc);
        _ = writeFileRelConfined(
            root_fd,
            "var/lib/cloud/seed/nocloud/network-config",
            nc,
            0o644,
        );
    } else |_| {}
}

fn findDebugfsBin() ?[*:0]const u8 {
    for (DEBUGFS_BINS) |bin| {
        if (common.fileExistsPath(bin)) return bin;
    }
    return null;
}

/// Removes all staged seed files and subdirectories inside `stage_dir` before
/// `rmdir(stage_dir)` so `/run/diosix/staging.seed.<hex>` never leaks keys.
fn cleanupStageTree(stage_dir: []const u8) void {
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

/// Builds a `debugfs -w -f` script that creates dirs, enforces `0700` on
/// private dirs, runs `rm` before `write` for overwrites, and sets `0600`.
fn buildDebugfsScriptAlloc(
    allocator: std.mem.Allocator,
    stage_dir: []const u8,
    has_pubkey: bool,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (SEED_DIRS) |d| {
        const l = try allocator.print("mkdir {s}\n", .{d});
        defer allocator.free(l);
        try out.appendSlice(allocator, l);
    }
    for (SEED_PRIVATE_DIRS) |d| {
        const l = try allocator.print("sif {s} mode 040700\n", .{d});
        defer allocator.free(l);
        try out.appendSlice(allocator, l);
    }
    for (SEED_BASE_FILES) |f| {
        const l = try allocator.print(
            "rm {s}\nwrite {s}/{s} {s}\n",
            .{ f, stage_dir, f, f },
        );
        defer allocator.free(l);
        try out.appendSlice(allocator, l);
    }
    try out.appendSlice(
        allocator,
        "sif var/lib/cloud/seed/nocloud/user-data mode 0100600\n",
    );
    if (has_pubkey) {
        for (SEED_PUBKEY_FILES) |f| {
            const l = try allocator.print(
                "rm {s}\nwrite {s}/{s} {s}\nsif {s} mode 0100600\n",
                .{ f, stage_dir, f, f, f },
            );
            defer allocator.free(l);
            try out.appendSlice(allocator, l);
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Seeds `disk_path_z` safely using userland `debugfs -w` when available
/// (avoiding host kernel ext4 loop-mounts), or falls back to a random-named
/// `0o700` `loop,nosuid,nodev,noexec` mount with confined `O_NOFOLLOW` I/O.
pub fn seedDiskImage(
    allocator: std.mem.Allocator,
    disk_path_z: [*:0]const u8,
    opts: SeedOptions,
) bool {
    validateSeedOptions(opts) catch return false;
    _ = linux.mkdir(sysconfig.RUN_DIOSIX_DIR, 0o755);
    var rnd: [8]u8 = undefined;
    common.generateEntropyBytes(&rnd) catch return false;
    var rnd_hex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rnd_hex);

    var mnt_buf: [STAGING_PATH_MAX]u8 = undefined;
    const mnt_dir = std.mem.printSentinel(
        &mnt_buf,
        "{s}.seed.{s}",
        .{ sysconfig.DISK_STAGING_PREFIX, &rnd_hex },
        0,
    ) catch return false;
    if (@as(isize, @bitCast(linux.mkdir(mnt_dir.ptr, 0o700))) < 0) return false;
    defer _ = linux.rmdir(mnt_dir.ptr);

    if (findDebugfsBin()) |debugfs_bin| {
        defer cleanupStageTree(mnt_dir);
        seedMountedRootfs(allocator, mnt_dir, opts);
        const script_path = allocator.printSentinel(
            "{s}/debugfs.{s}.cmd",
            .{ sysconfig.RUN_DIOSIX_DIR, &rnd_hex },
            0,
        ) catch return false;
        defer {
            _ = linux.unlink(script_path.ptr);
            allocator.free(script_path);
        }
        const full_cmds = buildDebugfsScriptAlloc(
            allocator,
            mnt_dir,
            opts.pubkey_line.len > 0,
        ) catch return false;
        defer allocator.free(full_cmds);
        common.writePrivateFile(script_path, full_cmds) catch return false;
        const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
            debugfs_bin, "-w", "-f", script_path.ptr, disk_path_z, null,
        };
        return common.runSubprocess(argv) == 0;
    }

    const mount_argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        sysconfig.MOUNT_BIN,
        "-o",
        "loop,nosuid,nodev,noexec",
        disk_path_z,
        mnt_dir.ptr,
        null,
    };
    if (common.runSubprocess(mount_argv) != 0) return false;
    defer {
        const umount_argv: [*:null]const ?[*:0]const u8 =
            &[_:null]?[*:0]const u8{ sysconfig.UMOUNT_BIN, mnt_dir.ptr, null };
        _ = common.runSubprocess(umount_argv);
    }

    seedMountedRootfs(allocator, mnt_dir, opts);
    return true;
}

pub fn cmdDiskSeed(exe_name: []const u8, args: []const [*:0]const u8) void {
    if (args.len < 2) {
        common.printFmt(
            "Usage: {s} disk seed <name> [--hostname <name>] " ++
                "[--ip <ip>] [--pubkey <file>]\n",
            .{exe_name},
        );
        return;
    }
    const disk_name = std.mem.span(args[1]);
    var hostname: []const u8 = disk_name;
    var ip_str: []const u8 = "192.168.10.2";
    var pubkey_file: ?[]const u8 = null;

    const SeedFlag = enum { @"--hostname", @"-h", @"--ip", @"--pubkey", @"-k" };
    var idx: usize = 2;
    while (idx < args.len) : (idx += 1) {
        const span = std.mem.span(args[idx]);
        if (std.meta.stringToEnum(SeedFlag, span)) |fl| {
            if (idx + 1 >= args.len) {
                common.printFmt(
                    "Error: Option '{s}' needs a value.\n",
                    .{span},
                );
                return;
            }
            idx += 1;
            const val = std.mem.span(args[idx]);
            switch (fl) {
                .@"--hostname", .@"-h" => hostname = val,
                .@"--ip" => ip_str = val,
                .@"--pubkey", .@"-k" => pubkey_file = val,
            }
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return;
        }
    }
    var path_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const path = disk.resolveDiskPath(disk_name, &path_buf) orelse {
        common.printStr("Error: Invalid disk name or path.\n");
        return;
    };
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const z_path = common.toPathZ(path, &z_buf) orelse {
        disk.reportPathTooLong();
        return;
    };
    const allocator = std.heap.page_allocator;
    const pk_owned = resolveManagementPubkey(allocator, pubkey_file);
    defer if (pk_owned) |pk| allocator.free(pk);
    const opts = SeedOptions{
        .hostname = hostname,
        .ip = ip_str,
        .pubkey_line = pk_owned orelse "",
    };
    validateSeedOptions(opts) catch {
        common.printStr("Error: Invalid seed hostname, IP, or public key.\n");
        return;
    };
    if (seedDiskImage(allocator, z_path.ptr, opts)) {
        common.printFmt(
            "✓ Virtual disk '{s}' seeded (hostname: {s}, IP: {s}, " ++
                "NoCloud + SSH key provisioned).\n",
            .{ disk_name, hostname, ip_str },
        );
    } else {
        common.printFmt(
            "Error: Failed to mount or seed virtual disk '{s}'.\n",
            .{disk_name},
        );
    }
}

test "storage/seed: DSX-049 validates cloud-init inputs & rejects injection" {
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
        .ip = "192.168.10.5",
        .pubkey_line = pk_line,
    };

    try t.expectError(error.InvalidSeedHostname, formatCloudInitUserData(
        alloc,
        .{ .hostname = "vm\nruncmd:\n  - id", .ip = "192.168.10.5" },
    ));
    try t.expectError(error.InvalidSeedIp, formatCloudInitNetworkConfig(
        alloc,
        .{ .hostname = "ubuntu-vm", .ip = "192.168.10.5\n    routes:" },
    ));
    try t.expectError(error.InvalidSeedPubkey, formatCloudInitUserData(
        alloc,
        .{
            .hostname = "ubuntu-vm",
            .ip = "192.168.10.5",
            .pubkey_line = "ssh-ed25519 AAAA\nruncmd: [id]",
        },
    ));

    const md = try formatCloudInitMetaData(alloc, opts);
    defer alloc.free(md);
    try t.expect(std.mem.indexOf(u8, md, "local-hostname: ubuntu-vm") != null);
    const ud = try formatCloudInitUserData(alloc, opts);
    defer alloc.free(ud);
    try t.expect(std.mem.indexOf(u8, ud, "#cloud-config") != null);
    try t.expect(std.mem.indexOf(u8, ud, "ssh_authorized_keys:") != null);
    const nc = try formatCloudInitNetworkConfig(alloc, opts);
    defer alloc.free(nc);
    try t.expect(std.mem.indexOf(u8, nc, "192.168.10.5/24") != null);

    const root_dir = "/tmp/diosix-seed-sym-test";
    const out_dir = "/tmp/diosix-seed-outside";
    const out_tgt = "/tmp/diosix-seed-outside/pwned";
    const pk_out = "/tmp/diosix-seed-sym-test/keys/authorized_passkeys";
    _ = linux.unlink(out_tgt);
    _ = linux.unlink("/tmp/diosix-seed-sym-test/etc");
    _ = linux.unlink("/tmp/diosix-seed-sym-test/leaf-link");
    _ = linux.rmdir(out_dir);
    _ = linux.rmdir(root_dir);
    _ = linux.mkdir(out_dir, 0o700);
    _ = linux.mkdir(root_dir, 0o700);
    defer {
        _ = linux.unlink(out_tgt);
        _ = linux.unlink(pk_out);
        _ = linux.rmdir("/tmp/diosix-seed-sym-test/keys");
        _ = linux.unlink("/tmp/diosix-seed-sym-test/etc");
        _ = linux.unlink("/tmp/diosix-seed-sym-test/leaf-link");
        _ = linux.rmdir(out_dir);
        _ = linux.rmdir(root_dir);
    }
    _ = linux.unlink(pk_out);
    _ = linux.rmdir("/tmp/diosix-seed-sym-test/keys");
    _ = linux.symlink(out_dir, "/tmp/diosix-seed-sym-test/etc");
    _ = linux.symlink(out_tgt, "/tmp/diosix-seed-sym-test/leaf-link");
    seedMountedRootfs(alloc, root_dir, opts);
    const pk_saved = try common.readBinaryFile(pk_out, 256);
    defer common.unmapBinaryFile(pk_saved);
    try t.expect(std.mem.indexOf(u8, pk_saved, opts.pubkey_line) != null);
    try t.expectError(error.FileNotFound, common.readBinaryFile(out_tgt, 64));
    const rfd = openRootDirFd(root_dir).?;
    defer _ = linux.close(rfd);
    try t.expect(!writeFileRelConfined(rfd, "leaf-link", "evil", 0o600));
    try t.expectError(error.FileNotFound, common.readBinaryFile(out_tgt, 64));

    const dbg = try buildDebugfsScriptAlloc(alloc, "/run/diosix/s.1", true);
    defer alloc.free(dbg);
    try t.expect(std.mem.indexOf(
        u8,
        dbg,
        "rm etc/hostname\nwrite /run/diosix/s.1/etc/hostname etc/hostname\n",
    ) != null);
    try t.expect(std.mem.indexOf(
        u8,
        dbg,
        "rm root/.ssh/authorized_keys\n" ++
            "write /run/diosix/s.1/root/.ssh/authorized_keys " ++
            "root/.ssh/authorized_keys\n" ++
            "sif root/.ssh/authorized_keys mode 0100600\n",
    ) != null);
    try t.expect(std.mem.indexOf(u8, dbg, "sif root mode 040700") != null);

    const stg = ".zig-cache/test-dsx049-stage";
    cleanupStageTree(stg);
    _ = linux.rmdir(stg);
    const mk_rc: isize = @bitCast(linux.mkdir(stg, 0o700));
    try t.expectEqual(@as(isize, 0), mk_rc);
    seedMountedRootfs(alloc, stg, opts);
    cleanupStageTree(stg);
    const rm_rc: isize = @bitCast(linux.rmdir(stg));
    try t.expectEqual(@as(isize, 0), rm_rc);
}
