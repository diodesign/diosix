// Diosix Host Installer Disk Partitioning, Formatting, and Payload Seeding.
//
// Executes GPT partitioning (`sfdisk`), FAT32/ext4 filesystem creation
// (`mkfs.vfat`, `mkfs.ext4`), and persistent directory/image seeding for
// `dsx host install`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../common.zig");
const installer = @import("../installer.zig");
const inst_seed = @import("seed.zig");
const sysconfig = @import("../sysconfig.zig");

const copyFileIfPresent = inst_seed.copyFileIfPresent;
const seedKeyFiles = inst_seed.seedKeyFiles;
const attachLoopDevice = inst_seed.attachLoopDevice;
pub const partitionSeparator = inst_seed.partitionSeparator;
pub const seedKeyFilesFromDir = inst_seed.seedKeyFilesFromDir;

const MAX_MOUNTS_BYTES: usize = 64 * 1024;
const MIB_BYTES: u64 = 1024 * 1024;
const DEFAULT_DATA_PART_MB: usize = 512;
const MAX_INSTALL_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;

pub fn checkedInstallTotalBytes(boot_mb: usize, state_mb: usize) ?u64 {
    const ab = std.math.add(u64, @as(u64, boot_mb), @as(u64, state_mb)) catch
        return null;
    const total_mb = std.math.add(u64, ab, DEFAULT_DATA_PART_MB) catch
        return null;
    const bytes = std.math.mul(u64, total_mb, MIB_BYTES) catch return null;
    if (bytes > MAX_INSTALL_IMAGE_BYTES) return null;
    return bytes;
}

fn makeDirPath(path: []const u8, mode: usize) void {
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(path, &z_buf)) |z| {
        _ = linux.mkdir(z.ptr, @intCast(mode));
    }
}

/// Checks whether `disk_path` is mounted, and optionally at `mount_point`.
pub fn isDiskMounted(disk_path: []const u8) bool {
    return isDiskMountedAt(disk_path, null);
}

fn isDiskMountedAt(disk_path: []const u8, req_mnt: ?[]const u8) bool {
    const content = common.readBinaryFile(
        sysconfig.PROC_MOUNTS_PATH,
        MAX_MOUNTS_BYTES,
    ) catch return false;
    defer common.unmapBinaryFile(content);

    var line_it = std.mem.splitScalar(u8, content, '\n');
    while (line_it.next()) |line| {
        if (!std.mem.startsWith(u8, line, disk_path)) continue;
        const rest = line[disk_path.len..];
        if (!(rest.len == 0 or rest[0] == ' ' or rest[0] == '\t' or
            std.ascii.isDigit(rest[0]) or rest[0] == 'p')) continue;
        const target = req_mnt orelse return true;
        var tok = std.mem.tokenizeAny(u8, line, " \t");
        _ = tok.next();
        if (tok.next()) |mp| {
            if (std.mem.eql(u8, mp, target)) return true;
        }
    }
    return false;
}

/// Formats the GPT `sfdisk` script: partitions 1 and 2 (`DIOSIX_BOOT` and
/// `DIOSIX_STATE`) are reserved unmounted partitions, while partition 3
/// (`DIOSIX_DATA`) holds the single-volume persistent `/var/lib/diosix` root.
pub fn allocSfdiskScript(
    allocator: std.mem.Allocator,
    plan: installer.InstallPlan,
) ![]u8 {
    return allocator.print(
        "label: gpt\n" ++
            "size={d}M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, " ++
            "name=\"DIOSIX_BOOT\"\n" ++
            "size={d}M, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, " ++
            "name=\"DIOSIX_STATE\"\n" ++
            "type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, " ++
            "name=\"DIOSIX_DATA\"\n",
        .{ plan.boot_part_mb, plan.state_part_mb },
    );
}

fn runSubprocessWithStdinFile(
    argv: [*:null]const ?[*:0]const u8,
    stdin_path_z: [*:0]const u8,
) u32 {
    const pid_res = linux.fork();
    const pid_signed: isize = @bitCast(pid_res);
    if (pid_signed < 0) return common.SUBPROCESS_WAIT_ERR;
    if (pid_signed == 0) {
        const in_res = linux.open(stdin_path_z, .{ .ACCMODE = .RDONLY }, 0);
        const in_signed: isize = @bitCast(in_res);
        if (in_signed < 0) linux.exit(common.SUBPROCESS_EXEC_ERR);
        const in_fd: i32 = @intCast(in_signed);
        _ = linux.dup2(in_fd, linux.STDIN_FILENO);
        if (in_fd > 2) _ = linux.close(in_fd);
        const devnull_res = linux.open(
            sysconfig.DEV_NULL_PATH,
            .{ .ACCMODE = .RDWR },
            0,
        );
        const devnull_signed: isize = @bitCast(devnull_res);
        if (devnull_signed >= 0) {
            const dn_fd: i32 = @intCast(devnull_signed);
            _ = linux.dup2(dn_fd, linux.STDOUT_FILENO);
            _ = linux.dup2(dn_fd, linux.STDERR_FILENO);
            if (dn_fd > 2) _ = linux.close(dn_fd);
        }
        const envp: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin:" ++
                "/usr/local/sbin:/usr/local/bin",
            null,
        };
        _ = linux.execve(argv[0].?, argv, envp);
        linux.exit(common.SUBPROCESS_EXEC_ERR);
    }
    const pid: i32 = @intCast(pid_signed);
    var status: i32 = 0;
    while (true) {
        const wait_res = linux.waitpid(pid, &status, 0);
        const wait_signed: isize = @bitCast(wait_res);
        if (wait_signed >= 0) break;
        if (wait_signed == -@as(isize, @backingInt(linux.E.INTR))) continue;
        return common.SUBPROCESS_WAIT_ERR;
    }
    if ((status & common.WAIT_SIGNAL_MASK) == 0) {
        return @intCast(
            (status >> common.WAIT_EXIT_SHIFT) & common.WAIT_EXIT_MASK,
        );
    }
    return common.WAIT_SIGNAL_EXIT_BASE +
        @as(u32, @intCast(status & common.WAIT_SIGNAL_MASK));
}

fn seedTargetRoot(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    plan: installer.InstallPlan,
    rec_toml: []const u8,
) !void {
    const subdirs = [_][]const u8{
        "boot",
        "boot/slot_a",
        "boot/slot_b",
        "etc",
        "state",
        "charter",
        "images",
        "disks",
        "iso",
        "keys",
    };
    for (subdirs) |sub| {
        const dir_path = try allocator.print("{s}/{s}", .{ root_dir, sub });
        defer allocator.free(dir_path);
        const mode: usize = if (std.mem.eql(u8, sub, "keys")) 0o700 else 0o755;
        makeDirPath(dir_path, mode);
    }

    const receipt_dst = try allocator.print(
        "{s}/install.receipt",
        .{root_dir},
    );
    defer allocator.free(receipt_dst);
    if (rec_toml.len > 0) {
        try common.writeFile(receipt_dst, rec_toml);
    }

    const hostname_dst = try allocator.print(
        "{s}/state/hostname",
        .{root_dir},
    );
    defer allocator.free(hostname_dst);
    try common.writeFile(hostname_dst, plan.hostname);

    const ed_dst = try allocator.print("{s}/state/edition", .{root_dir});
    defer allocator.free(ed_dst);
    const ed_line = try allocator.print("{s}\n", .{plan.edition});
    defer allocator.free(ed_line);
    try common.writeFile(ed_dst, ed_line);

    if (std.mem.eql(u8, plan.edition, "personal")) {
        const pt_dst = try allocator.print(
            "{s}/etc/personal.toml",
            .{root_dir},
        );
        defer allocator.free(pt_dst);
        const img = if (plan.personal_image.len > 0 and
            common.isSafeTomlBasicStr(plan.personal_image))
            plan.personal_image
        else
            "diosix-node";
        const pt_txt = try allocator.print(
            "[desktop]\nname = \"desktop\"\ndefault_profile = \"desktop\"\n" ++
                "image = \"{s}\"\nram_mb = 1024\nvcpus = 2\n" ++
                "dma_trusted = {s}\nauto_start = {s}\n",
            .{
                img,
                if (plan.personal_dma_trusted) "true" else "false",
                if (plan.personal_auto_start) "true" else "false",
            },
        );
        defer allocator.free(pt_txt);
        try common.writeFile(pt_dst, pt_txt);
    }

    const base_elf_dst = try allocator.print(
        "{s}/images/diosix-node.elf",
        .{root_dir},
    );
    defer allocator.free(base_elf_dst);
    if (!std.mem.eql(u8, base_elf_dst, sysconfig.DEFAULT_GUEST_IMAGE_PATH)) {
        try copyFileIfPresent(sysconfig.DEFAULT_GUEST_IMAGE_PATH, base_elf_dst);
    }

    const slot_a_elf = try allocator.print(
        "{s}/boot/slot_a/diosix-node.elf",
        .{root_dir},
    );
    defer allocator.free(slot_a_elf);
    try copyFileIfPresent(sysconfig.DEFAULT_GUEST_IMAGE_PATH, slot_a_elf);
    try seedKeyFiles(allocator, root_dir, plan.llm_key_file);
}

fn randomStagingHex() ![16]u8 {
    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    return std.fmt.bytesToHex(rnd, .lower);
}

fn rescanAndWaitPartitions(target_z: [*:0]const u8, parts: [3][:0]u8) !void {
    const fd_res = linux.open(
        target_z,
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    );
    const fd_s: isize = @bitCast(fd_res);
    if (fd_s >= 0) {
        const fd: i32 = @intCast(fd_s);
        defer _ = linux.close(fd);
        _ = linux.ioctl(fd, 0x125f, 0); // BLKRRPART
    }
    var attempt: usize = 0;
    while (attempt < 20) : (attempt += 1) {
        if (common.fileExistsPath(parts[0].ptr) and
            common.fileExistsPath(parts[1].ptr) and
            common.fileExistsPath(parts[2].ptr)) return;
        var req = linux.timespec{ .sec = 0, .nsec = 100 * 1000 * 1000 };
        var rem: linux.timespec = undefined;
        _ = linux.nanosleep(&req, &rem);
    }
    return error.PartitionNodeMissing;
}

/// Applies `plan` to `plan.target_disk`, partitioning and formatting unmounted
/// block devices or image files and seeding the single-volume `DIOSIX_DATA`
/// root (`boot/slot_a`, `boot/slot_b`, `state`, `charter`, `keys`, `images`,
/// `disks`, `iso`, `install.receipt`), consistent with `diosix-stage-storage`.
/// `DIOSIX_BOOT` and `DIOSIX_STATE` are formatted as reserved empty partitions.
pub fn applyInstallPlan(
    allocator: std.mem.Allocator,
    plan: installer.InstallPlan,
    rec_toml: []const u8,
) !void {
    if (builtin.is_test) return;

    var target_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const target_z = common.toPathZ(plan.target_disk, &target_z_buf) orelse
        return error.PathTooLong;
    const is_regular_img = !std.mem.startsWith(
        u8,
        plan.target_disk,
        sysconfig.DEV_DIR_PREFIX,
    );

    if (is_regular_img and !common.fileExistsPath(target_z.ptr)) {
        makeDirPath(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
        const total_bytes = checkedInstallTotalBytes(
            plan.boot_part_mb,
            plan.state_part_mb,
        ) orelse return error.DiskSizeTooLarge;
        const fd_res = linux.open(
            target_z.ptr,
            .{
                .ACCMODE = .RDWR,
                .CREAT = true,
                .EXCL = true,
                .NOFOLLOW = true,
                .CLOEXEC = true,
            },
            common.DEFAULT_FILE_MODE,
        );
        const fd_signed: isize = @bitCast(fd_res);
        if (fd_signed < 0) return error.CannotOpenTarget;
        const fd: i32 = @intCast(fd_signed);
        defer _ = linux.close(fd);
        if (@as(isize, @bitCast(linux.ftruncate(fd, @intCast(total_bytes)))) <
            0) return error.WriteFailed;
    }

    if (!common.fileExistsPath(target_z.ptr)) return error.DeviceNotFound;

    if (isDiskMounted(plan.target_disk)) {
        if (!isDiskMountedAt(plan.target_disk, sysconfig.VAR_LIB_DIOSIX_DIR)) {
            return error.TargetDiskBusy;
        }
        try seedTargetRoot(
            allocator,
            sysconfig.VAR_LIB_DIOSIX_DIR,
            plan,
            rec_toml,
        );
        makeDirPath(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
        if (rec_toml.len > 0) {
            try common.writeFile(installer.INSTALL_RECEIPT_PATH, rec_toml);
        }
        return;
    }

    var loop_dev_owned: ?[:0]u8 = null;
    const losetup_bin = sysconfig.resolveBin(
        sysconfig.LOSETUP_BIN,
        sysconfig.LOSETUP_LOCAL_BIN,
    );
    defer if (loop_dev_owned) |ld| {
        _ = common.runSubprocess(&[_:null]?[*:0]const u8{
            losetup_bin.ptr, "-d", ld.ptr, null,
        });
        allocator.free(ld);
    };
    const eff_dev: [:0]const u8 = if (is_regular_img) blk: {
        if (!common.fileExistsPath(losetup_bin.ptr)) {
            return error.MissingPartitionTool;
        }
        const ld = try attachLoopDevice(allocator, losetup_bin, target_z.ptr);
        loop_dev_owned = ld;
        break :blk ld;
    } else target_z;

    const sfdisk_bin = sysconfig.resolveBin(
        sysconfig.SFDISK_BIN,
        sysconfig.SFDISK_LOCAL_BIN,
    );
    if (!common.fileExistsPath(sfdisk_bin.ptr)) {
        return error.MissingPartitionTool;
    }
    makeDirPath(sysconfig.RUN_DIOSIX_DIR, 0o755);
    const s_hex = try randomStagingHex();
    const script_path_z = try allocator.printSentinel(
        "{s}/sfdisk.{s}.in",
        .{ sysconfig.RUN_DIOSIX_DIR, &s_hex },
        0,
    );
    defer allocator.free(script_path_z);
    const script = try allocSfdiskScript(allocator, plan);
    defer allocator.free(script);
    try common.writePrivateFile(script_path_z, script);
    defer _ = linux.unlink(script_path_z.ptr);
    const sfdisk_argv = [_:null]?[*:0]const u8{
        sfdisk_bin.ptr, "--quiet", "--force", eff_dev.ptr, null,
    };
    if (runSubprocessWithStdinFile(&sfdisk_argv, script_path_z.ptr) != 0) {
        return error.PartitionFailed;
    }

    const p_sep = partitionSeparator(eff_dev);
    var parts: [3][:0]u8 = undefined;
    var p_cnt: usize = 0;
    defer for (parts[0..p_cnt]) |pz| allocator.free(pz);
    for (0..3) |idx| {
        parts[idx] = try allocator.printSentinel(
            "{s}{s}{d}",
            .{ eff_dev, p_sep, idx + 1 },
            0,
        );
        p_cnt += 1;
    }
    try rescanAndWaitPartitions(eff_dev.ptr, parts);

    const mkfs_vfat = sysconfig.resolveBin(
        sysconfig.MKFS_VFAT_BIN,
        sysconfig.MKFS_VFAT_LOCAL_BIN,
    );
    const mkfs_ext4 = sysconfig.resolveBin(
        sysconfig.MKFS_EXT4_BIN,
        sysconfig.MKFS_EXT4_LOCAL_BIN,
    );
    if (!common.fileExistsPath(mkfs_vfat.ptr) or
        !common.fileExistsPath(mkfs_ext4.ptr)) return error.MissingFormatTool;
    if (common.runSubprocess(&[_:null]?[*:0]const u8{
        mkfs_vfat.ptr, "-n", "DIOSIX_BOOT", parts[0].ptr, null,
    }) != 0) return error.FormatFailed;
    if (common.runSubprocess(&[_:null]?[*:0]const u8{
        mkfs_ext4.ptr, "-F", "-q", "-L", "DIOSIX_STATE", parts[1].ptr, null,
    }) != 0 or common.runSubprocess(&[_:null]?[*:0]const u8{
        mkfs_ext4.ptr, "-F", "-q", "-L", "DIOSIX_DATA", parts[2].ptr, null,
    }) != 0) return error.FormatFailed;

    const m_hex = try randomStagingHex();
    const mnt_z = try allocator.printSentinel(
        "{s}.inst.{s}",
        .{ sysconfig.DISK_STAGING_PREFIX, &m_hex },
        0,
    );
    defer allocator.free(mnt_z);
    if (@as(isize, @bitCast(linux.mkdir(mnt_z.ptr, 0o700))) < 0) {
        return error.StagingDirFailed;
    }
    defer _ = linux.rmdir(mnt_z.ptr);

    if (common.runSubprocess(&[_:null]?[*:0]const u8{
        sysconfig.MOUNT_BIN, parts[2].ptr, mnt_z.ptr, null,
    }) != 0) return error.MountFailed;
    defer _ = common.runSubprocess(&[_:null]?[*:0]const u8{
        sysconfig.UMOUNT_BIN, mnt_z.ptr, null,
    });
    try seedTargetRoot(allocator, mnt_z, plan, rec_toml);

    // GAP-055: write host install.receipt ONLY after target seeding succeeds.
    makeDirPath(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    if (rec_toml.len > 0) {
        try common.writeFile(installer.INSTALL_RECEIPT_PATH, rec_toml);
    }
}

test "installer/apply: DSX-049 sfdisk & checked total bytes" {
    _ = inst_seed;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const plan = installer.InstallPlan{
        .boot_part_mb = 256,
        .state_part_mb = 512,
    };
    const script = try allocSfdiskScript(testing.allocator, plan);
    defer testing.allocator.free(script);
    try testing.expect(std.mem.indexOf(u8, script, "label: gpt") != null);
    try testing.expect(std.mem.indexOf(u8, script, "size=256M") != null);
    try testing.expect(std.mem.indexOf(u8, script, "size=512M") != null);
    try testing.expect(std.mem.indexOf(u8, script, "DIOSIX_DATA") != null);
    try testing.expect(
        checkedInstallTotalBytes(std.math.maxInt(usize), 1) == null,
    );
    try testing.expectEqualStrings("p", partitionSeparator("/dev/loop0"));
    try testing.expectEqualStrings("p", partitionSeparator("/dev/nvme0n1"));
    try testing.expectEqualStrings("", partitionSeparator("/dev/vda"));
}
