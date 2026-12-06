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
const cfg_mod = @import("../agent/config.zig");
const skills = @import("../agent/skills.zig");
const common = @import("../common.zig");
const installer = @import("../installer.zig");
const sysconfig = @import("../sysconfig.zig");

const MAX_MOUNTS_BYTES: usize = 64 * 1024;
const MIB_BYTES: u64 = 1024 * 1024;
const DEFAULT_DATA_PART_MB: usize = 512;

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

/// Formats the GPT `sfdisk` script for the 3-partition Diosix host layout.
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
        if (in_signed >= 0) {
            const in_fd: i32 = @intCast(in_signed);
            _ = linux.dup2(in_fd, linux.STDIN_FILENO);
            if (in_fd > 2) _ = linux.close(in_fd);
        }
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

fn copyFileIfPresentWithMode(
    src_path: []const u8,
    dst_path: []const u8,
    mode: usize,
) void {
    const data = common.readBinaryFile(
        src_path,
        common.MAX_ELF_FILE_SIZE * 2,
    ) catch return;
    defer {
        if (mode == common.PRIVATE_FILE_MODE and data.len > 0) {
            std.crypto.secureZero(u8, data);
        }
        common.unmapBinaryFile(data);
    }
    common.writeFileWithMode(dst_path, data, mode) catch {};
}

fn copyFileIfPresent(src_path: []const u8, dst_path: []const u8) void {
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

fn seedKeyFiles(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    llm_key_file: []const u8,
) !void {
    const KeySeed = struct {
        name: []const u8,
        mode: usize,
    };
    const key_files = [_]KeySeed{
        .{ .name = "authorized_passkeys", .mode = common.PRIVATE_FILE_MODE },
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
            .{ sysconfig.DEFAULT_KEYS_DIR, kf.name },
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
        common.writeFile(receipt_dst, rec_toml) catch {};
    }

    const hostname_dst = try allocator.print(
        "{s}/state/hostname",
        .{root_dir},
    );
    defer allocator.free(hostname_dst);
    common.writeFile(hostname_dst, plan.hostname) catch {};

    const ed_dst = try allocator.print("{s}/state/edition", .{root_dir});
    defer allocator.free(ed_dst);
    const ed_line = try allocator.print("{s}\n", .{plan.edition});
    defer allocator.free(ed_line);
    common.writeFile(ed_dst, ed_line) catch {};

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
        common.writeFile(pt_dst, pt_txt) catch {};
    }

    const base_elf_dst = try allocator.print(
        "{s}/images/diosix-node.elf",
        .{root_dir},
    );
    defer allocator.free(base_elf_dst);
    if (!std.mem.eql(u8, base_elf_dst, sysconfig.DEFAULT_GUEST_IMAGE_PATH)) {
        copyFileIfPresent(sysconfig.DEFAULT_GUEST_IMAGE_PATH, base_elf_dst);
    }

    const slot_a_elf = try allocator.print(
        "{s}/boot/slot_a/diosix-node.elf",
        .{root_dir},
    );
    defer allocator.free(slot_a_elf);
    copyFileIfPresent(sysconfig.DEFAULT_GUEST_IMAGE_PATH, slot_a_elf);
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
/// block devices or image files and seeding the A/B boot slots, state
/// directory, and base guest image.
pub fn applyInstallPlan(
    allocator: std.mem.Allocator,
    plan: installer.InstallPlan,
    rec_toml: []const u8,
) !void {
    if (builtin.is_test) return;

    makeDirPath(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    if (rec_toml.len > 0) {
        try common.writeFile(installer.INSTALL_RECEIPT_PATH, rec_toml);
    }

    var target_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const target_z = common.toPathZ(plan.target_disk, &target_z_buf) orelse
        return error.PathTooLong;

    if (!std.mem.startsWith(u8, plan.target_disk, sysconfig.DEV_DIR_PREFIX) and
        !common.fileExistsPath(target_z.ptr))
    {
        const fd_res = linux.open(
            target_z.ptr,
            .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true },
            common.DEFAULT_FILE_MODE,
        );
        const fd_signed: isize = @bitCast(fd_res);
        if (fd_signed < 0) return error.CannotOpenTarget;
        const fd: i32 = @intCast(fd_signed);
        defer _ = linux.close(fd);
        const total_mb = plan.boot_part_mb +
            plan.state_part_mb +
            DEFAULT_DATA_PART_MB;
        const total_bytes: u64 = @as(u64, total_mb) * MIB_BYTES;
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
        return;
    }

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
        sfdisk_bin.ptr, "--quiet", "--force", target_z.ptr, null,
    };
    if (runSubprocessWithStdinFile(&sfdisk_argv, script_path_z.ptr) != 0) {
        return error.PartitionFailed;
    }

    const p_sep: []const u8 = if (std.mem.indexOf(
        u8,
        plan.target_disk,
        "nvme",
    ) != null or std.mem.indexOf(u8, plan.target_disk, "mmcblk") != null)
        "p"
    else
        "";
    var parts: [3][:0]u8 = undefined;
    var p_cnt: usize = 0;
    defer for (parts[0..p_cnt]) |pz| allocator.free(pz);
    for (0..3) |idx| {
        parts[idx] = try allocator.printSentinel(
            "{s}{s}{d}",
            .{ plan.target_disk, p_sep, idx + 1 },
            0,
        );
        p_cnt += 1;
    }
    try rescanAndWaitPartitions(target_z.ptr, parts);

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
}

test "installer/apply: allocSfdiskScript formats 3-partition GPT layout" {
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
}
