// Shared CLI Utilities, File I/O, Subprocess Execution, and Guest Registry.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("api.zig");
const registry = @import("registry.zig");
const sysconfig = @import("sysconfig.zig");
const flock = @import("common/flock.zig");
const io = @import("common/io.zig");
const output = @import("common/output.zig");

pub const FileLock = flock.FileLock;
pub const ensureDirRecursive = flock.ensureDirRecursive;
pub const ensureParentDir = flock.ensureParentDir;
pub const ensurePrivateDir = flock.ensurePrivateDir;
pub const ensurePrivateParentDir = flock.ensurePrivateParentDir;
pub const writeFileWithMode = flock.writeFileWithMode;
pub const writeFile = flock.writeFile;
pub const writePrivateFile = flock.writePrivateFile;
pub const GUEST_REGISTRY_PATH = registry.GUEST_REGISTRY_PATH;
pub const GuestRegistryKey = registry.GuestRegistryKey;
pub const GuestRegistryEntry = registry.GuestRegistryEntry;
pub const GuestRegistryIter = registry.GuestRegistryIter;
pub const matchTarget = registry.matchTarget;
pub const findAttachedGuest = registry.findAttachedGuest;
pub const removeGuestFromRegistry = registry.removeGuestFromRegistry;
pub const saveGuestRegistry = registry.saveGuestRegistry;
pub const updateGuestNetModeInRegistry = registry.updateGuestNetModeInRegistry;
pub const printGuestLine = registry.printGuestLine;

pub const printStr = output.printStr;
pub const printFmt = output.printFmt;
pub const JsonFlag = output.JsonFlag;
pub const isJsonFlag = output.isJsonFlag;
pub const setExeName = output.setExeName;
pub const getExeName = output.getExeName;
pub const printApiError = output.printApiError;
pub const sanitizeJsonStr = output.sanitizeJsonStr;
pub const writeJsonEscaped = output.writeJsonEscaped;
pub const escapeJsonAlloc = output.escapeJsonAlloc;
pub const trimAscii = output.trimAscii;
pub const trimWhitespace = output.trimWhitespace;
pub const nowUnixSec = output.nowUnixSec;
pub const nowMonotonicSec = output.nowMonotonicSec;
pub const nowMonotonicMs = output.nowMonotonicMs;
pub const isSafeTomlBasicStr = output.isSafeTomlBasicStr;
pub const stripTomlComment = output.stripTomlComment;
pub const unquoteToml = output.unquoteToml;
pub const copyStr = output.copyStr;
pub const setFixedBuf = output.setFixedBuf;
pub const bytesToHex = output.bytesToHex;
pub const sha256Hex = output.sha256Hex;
pub const sha384Hex = output.sha384Hex;
pub const extractJsonObject = output.extractJsonObject;
pub const sanitizeForTtyAlloc = output.sanitizeForTtyAlloc;
pub const toPathZ = output.toPathZ;
pub const failExit = output.failExit;

pub const CID_PARENT: usize = api.CID_PARENT;
pub const CID_SELF: usize = api.CID_SELF;
pub const CID_FIRST_CHILD: usize = api.CID_FIRST_CHILD;

pub const MAX_POSITIONAL_ARGS: usize = 8;
pub const MAX_IPC_BUF_LEN: usize = 4096;
pub const MAX_PATH_LEN: usize = output.MAX_PATH_LEN;
pub const MAX_ELF_FILE_SIZE: usize = 256 * 1024 * 1024;
pub const MAX_MEDIA_FILE_SIZE: usize = 2048 * 1024 * 1024;
pub const MAX_DTB_FILE_SIZE: usize = 2 * 1024 * 1024;
pub const MAX_MANIFEST_SIZE: usize = 1024 * 1024;

pub const PAGE_SIZE_KB: usize = 4;
pub const KB_PER_MB: usize = 1024;
pub const DEV_MEM_PAGE_SIZE: usize = 4096;
pub const DEFAULT_FILE_MODE: usize = flock.DEFAULT_FILE_MODE;
pub const PRIVATE_FILE_MODE: usize = flock.PRIVATE_FILE_MODE;
pub const CATALOG_CONFIG_PATH = sysconfig.DEFAULT_CATALOG_CONFIG_PATH;

const CMDLINE_READ_MAX: usize = 4096;
const SYSCONFIG_READ_MAX: usize = 65536;

pub const WAIT_SIGNAL_MASK: i32 = 0x7f;
pub const WAIT_EXIT_SHIFT: u5 = 8;
pub const WAIT_EXIT_MASK: i32 = 0xff;
pub const WAIT_SIGNAL_EXIT_BASE: u32 = 128;
pub const SUBPROCESS_EXEC_ERR: u8 = 127;
pub const SUBPROCESS_WAIT_ERR: u32 = 255;

pub const TargetAlias = enum {
    self,
    parent,
    root,
    current,
    @"0",
};

pub const LinuxDirent64 = io.LinuxDirent64;
pub const DirentIter = io.DirentIter;
pub const DirReader = io.DirReader;
pub const readBinaryFile = io.readBinaryFile;
pub const readBinaryFileNoFollow = io.readBinaryFileNoFollow;
pub const unmapBinaryFile = io.unmapBinaryFile;
pub const zeroAndUnmapBinaryFile = io.zeroAndUnmapBinaryFile;
pub const fileExistsPath = io.fileExistsPath;
pub const appendFileLine = io.appendFileLine;

pub fn parseCid(str: []const u8) !usize {
    if (std.meta.stringToEnum(TargetAlias, str)) |alias| {
        return switch (alias) {
            .self, .root, .current => CID_SELF,
            .parent, .@"0" => CID_PARENT,
        };
    }
    return std.fmt.parseInt(usize, str, 10);
}

/// Parses a dotted-quad IPv4 address into network-order `u32` bytes.
pub fn parseIpv4(s: []const u8) ?u32 {
    var parts: [4]u8 = undefined;
    var part_idx: usize = 0;
    var cur_val: u32 = 0;
    var has_digits = false;

    for (s) |c| {
        if (c >= '0' and c <= '9') {
            cur_val = cur_val * 10 + (c - '0');
            if (cur_val > 255) return null;
            has_digits = true;
        } else if (c == '.') {
            if (!has_digits or part_idx >= 3) return null;
            parts[part_idx] = @intCast(cur_val);
            part_idx += 1;
            cur_val = 0;
            has_digits = false;
        } else {
            return null;
        }
    }
    if (!has_digits or part_idx != 3) return null;
    parts[3] = @intCast(cur_val);
    return @as(u32, parts[0]) |
        (@as(u32, parts[1]) << 8) |
        (@as(u32, parts[2]) << 16) |
        (@as(u32, parts[3]) << 24);
}

pub fn isArch(str: []const u8) bool {
    return std.meta.stringToEnum(api.TargetArch, str) != null;
}

pub fn isSafeIdentifier(name: []const u8) bool {
    if (name.len == 0 or name.len > 128) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) {
        return false;
    }
    if (std.mem.indexOf(u8, name, "..") != null) return false;
    for (name) |c| {
        if (c == '/' or c == '\\' or c <= 0x20 or c >= 0x7f) return false;
    }
    return true;
}

/// Validates VM and domain identifiers used in config/manifest/network headers.
pub fn isValidVmIdentifier(name: []const u8) bool {
    if (name.len == 0 or name.len > 64 or name[0] == '-') return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) {
        return false;
    }
    if (std.mem.indexOf(u8, name, "..") != null) return false;
    for (name) |c| {
        const ok = std.ascii.isAlphanumeric(c) or
            c == '-' or c == '_' or c == '.';
        if (!ok) return false;
    }
    return true;
}

fn matchesPathPrefix(path: []const u8, prefix: []const u8) bool {
    if (prefix.len == 0 or !std.mem.startsWith(u8, path, prefix)) return false;
    if (prefix[prefix.len - 1] == '/') return path.len > prefix.len;
    return path.len > prefix.len and path[prefix.len] == '/';
}

pub fn isSafeStoragePathWithTmp(
    path: []const u8,
    allowed_prefix: []const u8,
    allow_tmp: bool,
) bool {
    if (path.len == 0 or path.len >= MAX_PATH_LEN) return false;
    for (path) |c| {
        if (c < 0x20 or c == 0x7f) return false;
    }
    if (std.mem.indexOf(u8, path, "..") != null) return false;
    if (std.mem.startsWith(u8, path, "/")) {
        if (matchesPathPrefix(path, allowed_prefix)) return true;
        return allow_tmp and matchesPathPrefix(path, sysconfig.TMP_DIR_PREFIX);
    }
    return isSafeIdentifier(path);
}

pub fn isSafeStoragePath(path: []const u8, allowed_prefix: []const u8) bool {
    return isSafeStoragePathWithTmp(path, allowed_prefix, builtin.is_test);
}

pub fn parseMemorySizeMbStrict(str: []const u8) ?usize {
    const trimmed = trimAscii(str);
    if (trimmed.len == 0) return null;
    var num_len: usize = 0;
    while (num_len < trimmed.len and std.ascii.isDigit(trimmed[num_len])) {
        num_len += 1;
    }
    if (num_len == 0) return null;
    const base_val = std.fmt.parseInt(
        usize,
        trimmed[0..num_len],
        10,
    ) catch return null;
    if (base_val == 0) return null;
    const unit = trimAscii(trimmed[num_len..]);
    if (unit.len == 0 or
        std.ascii.eqlIgnoreCase(unit, "m") or
        std.ascii.eqlIgnoreCase(unit, "mb") or
        std.ascii.eqlIgnoreCase(unit, "mib"))
    {
        return base_val;
    }
    if (std.ascii.eqlIgnoreCase(unit, "g") or
        std.ascii.eqlIgnoreCase(unit, "gb") or
        std.ascii.eqlIgnoreCase(unit, "gib"))
    {
        return std.math.mul(usize, base_val, 1024) catch return null;
    }
    if (std.ascii.eqlIgnoreCase(unit, "k") or
        std.ascii.eqlIgnoreCase(unit, "kb") or
        std.ascii.eqlIgnoreCase(unit, "kib"))
    {
        return @max(@as(usize, 1), base_val / 1024);
    }
    return null;
}

pub fn parseMemorySizeMb(str: []const u8) usize {
    return parseMemorySizeMbStrict(str) orelse 256;
}

pub fn runSubprocess(argv: [*:null]const ?[*:0]const u8) u32 {
    const pid_res = linux.fork();
    const pid_signed: isize = @bitCast(pid_res);
    if (pid_signed < 0) return SUBPROCESS_WAIT_ERR;
    if (pid_signed == 0) {
        const devnull_res = linux.open(
            sysconfig.DEV_NULL_PATH,
            .{ .ACCMODE = .RDWR },
            0,
        );
        const devnull_signed: isize = @bitCast(devnull_res);
        if (devnull_signed >= 0) {
            _ = linux.dup2(@intCast(devnull_signed), linux.STDOUT_FILENO);
            _ = linux.dup2(@intCast(devnull_signed), linux.STDERR_FILENO);
            _ = linux.close(@intCast(devnull_signed));
        }
        const envp: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
            "PATH=/usr/local/sbin:/usr/local/bin:" ++
                "/usr/sbin:/usr/bin:/sbin:/bin",
            null,
        };
        _ = linux.execve(argv[0].?, argv, envp);
        linux.exit(SUBPROCESS_EXEC_ERR);
    }
    const pid: i32 = @intCast(pid_signed);
    var status: i32 = 0;
    while (true) {
        const wait_res = linux.waitpid(pid, &status, 0);
        const wait_signed: isize = @bitCast(wait_res);
        if (wait_signed >= 0) break;
        if (wait_signed == -@as(isize, @backingInt(linux.E.INTR))) continue;
        return SUBPROCESS_WAIT_ERR;
    }
    if ((status & WAIT_SIGNAL_MASK) == 0) {
        return @intCast((status >> WAIT_EXIT_SHIFT) & WAIT_EXIT_MASK);
    }
    return WAIT_SIGNAL_EXIT_BASE +
        @as(u32, @intCast(status & WAIT_SIGNAL_MASK));
}

pub fn detectSeatProfile() []const u8 {
    if (fileExistsPath(sysconfig.DEV_DRI_CARD0_PATH)) {
        if (fileExistsPath(sysconfig.DEV_TOUCHSCREEN0_PATH) or
            fileExistsPath(sysconfig.TOUCH_SEAT_PATH))
        {
            return "touch-tablet";
        }
        return "desktop-kbd";
    }
    return "headless-serial";
}

pub fn detectBootMode() []const u8 {
    if (readBinaryFile(
        sysconfig.PROC_CMDLINE_PATH,
        CMDLINE_READ_MAX,
    )) |cmdline| {
        defer unmapBinaryFile(cmdline);
        if (std.mem.indexOf(u8, cmdline, "diosix.mode=dev") != null) {
            return "dev";
        }
        if (std.mem.indexOf(u8, cmdline, "diosix.mode=live") != null) {
            return "live";
        }
        if (std.mem.indexOf(u8, cmdline, "diosix.mode=install") != null) {
            return "install";
        }
        if (std.mem.indexOf(u8, cmdline, "diosix.mode=diskless") != null) {
            return "diskless";
        }
    } else |_| {}
    return "installed";
}

pub fn generateEntropyBytes(out: []u8) !void {
    var total: usize = 0;
    while (total < out.len) {
        const gr_rc = linux.getrandom(out.ptr + total, out.len - total, 0);
        const gr_signed: isize = @bitCast(gr_rc);
        if (gr_signed < 0) {
            if (linux.errno(gr_rc) == .INTR) continue;
            break;
        }
        if (gr_signed == 0) break;
        total += @intCast(gr_signed);
    }
    if (total == out.len) return;

    const fd_res = linux.open(
        sysconfig.DEV_URANDOM_PATH,
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed >= 0) {
        const fd: i32 = @intCast(fd_signed);
        defer _ = linux.close(fd);
        var read_total: usize = 0;
        while (read_total < out.len) {
            const rem = out.len - read_total;
            const rc = linux.read(fd, out.ptr + read_total, rem);
            const r_signed: isize = @bitCast(rc);
            if (r_signed < 0 and linux.errno(rc) == .INTR) continue;
            if (r_signed <= 0) break;
            read_total += @intCast(r_signed);
        }
        if (read_total == out.len) return;
    }
    return error.EntropyUnavailable;
}

pub fn loadRuntimeSystemConfig() sysconfig.SystemConfig {
    if (readBinaryFile(
        sysconfig.DEFAULT_SYSCONFIG_PATH,
        SYSCONFIG_READ_MAX,
    )) |bytes| {
        defer unmapBinaryFile(bytes);
        return sysconfig.parseSystemConfigToml(bytes);
    } else |_| {}
    return sysconfig.SystemConfig.initDefaults();
}

test "common: parseCid, parseMemorySizeMb, and isSafeStoragePath" {
    std.testing.refAllDecls(@This());
    _ = flock;
    _ = io;
    _ = registry;
    _ = output;

    try std.testing.expectEqual(CID_SELF, try parseCid("self"));
    try std.testing.expectEqual(CID_SELF, try parseCid("root"));
    try std.testing.expectEqual(CID_SELF, try parseCid("current"));
    try std.testing.expectEqual(CID_PARENT, try parseCid("parent"));
    try std.testing.expectEqual(CID_PARENT, try parseCid("0"));
    try std.testing.expectEqual(@as(usize, 5), try parseCid("5"));

    try std.testing.expect(parseIpv4("127.0.0.1") != null);
    try std.testing.expect(parseIpv4("10.0.3.2") != null);
    try std.testing.expect(parseIpv4("256.0.0.1") == null);
    try std.testing.expect(parseIpv4("10.0.3") == null);
    try std.testing.expect(parseIpv4("10.0.3.1.2") == null);
    try std.testing.expect(parseIpv4("") == null);

    try std.testing.expectEqual(@as(usize, 4096), parseMemorySizeMb("4G"));
    try std.testing.expectEqual(@as(usize, 512), parseMemorySizeMb("512M"));
    try std.testing.expectEqual(@as(usize, 2), parseMemorySizeMb("2048K"));
    try std.testing.expectEqual(@as(usize, 256), parseMemorySizeMb(""));
    try std.testing.expectEqual(
        @as(?usize, 4096),
        parseMemorySizeMbStrict("4G"),
    );
    try std.testing.expectEqual(
        @as(?usize, 512),
        parseMemorySizeMbStrict("512 MB"),
    );
    try std.testing.expect(parseMemorySizeMbStrict("") == null);
    try std.testing.expect(parseMemorySizeMbStrict("garbage") == null);
    try std.testing.expect(parseMemorySizeMbStrict("100T") == null);
    try std.testing.expect(parseMemorySizeMbStrict("0") == null);
    try std.testing.expect(parseMemorySizeMbStrict("0M") == null);
    try std.testing.expect(
        parseMemorySizeMbStrict("99999999999999999999G") == null,
    );

    const t = std.testing;
    const dir = "/var/lib/diosix/disks";
    try t.expect(isSafeStoragePath(dir ++ "/a.img", dir));
    try t.expect(!isSafeStoragePath(dir ++ "-evil/a.img", dir));
    try t.expect(!isSafeStoragePath("/tmp-evil/a.img", dir));
    try t.expect(!isSafeStoragePathWithTmp("/tmp/a.img", dir, false));
    try t.expect(isSafeStoragePathWithTmp("/tmp/a.img", dir, true));
    try t.expect(!isSafeStoragePath(dir ++ "/a\x00b", dir));
    try t.expect(!isSafeStoragePath(dir ++ "/a\x1fb", dir));
    try t.expect(!isSafeStoragePath(dir ++ "/a\x7fb", dir));
    try t.expectError(error.InvalidPath, readBinaryFile("/tmp/a\x00b", 64));
    try t.expectError(error.InvalidPath, readBinaryFile("/tmp/a\x1fb", 64));
    try t.expect(isValidVmIdentifier("worker-1.prod"));
    try t.expect(!isValidVmIdentifier("bad'$(id)"));
    try t.expect(!isValidVmIdentifier("-flag"));
}
