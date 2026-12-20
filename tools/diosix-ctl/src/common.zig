// Shared CLI Utilities, File I/O, Subprocess Execution, and Guest Registry.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("api.zig");
const registry = @import("registry.zig");
const sysconfig = @import("sysconfig.zig");
const flock = @import("common/flock.zig");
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

pub const LinuxDirent64 = extern struct {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
    d_name: [0]u8,
};

pub fn parseCid(str: []const u8) !usize {
    if (std.meta.stringToEnum(TargetAlias, str)) |alias| {
        return switch (alias) {
            .self, .current => CID_SELF,
            .parent, .root, .@"0" => CID_PARENT,
        };
    }
    return std.fmt.parseInt(usize, str, 10);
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

pub fn isSafeStoragePath(path: []const u8, allowed_prefix: []const u8) bool {
    if (path.len == 0 or path.len >= MAX_PATH_LEN) return false;
    for (path) |c| {
        if (c < 0x20 or c == 0x7f) return false;
    }
    if (std.mem.indexOf(u8, path, "..") != null) return false;
    if (std.mem.startsWith(u8, path, "/")) {
        return matchesPathPrefix(path, allowed_prefix) or
            matchesPathPrefix(path, sysconfig.TMP_DIR_PREFIX);
    }
    return isSafeIdentifier(path);
}

pub fn parseMemorySizeMb(str: []const u8) usize {
    if (str.len == 0) return 256;
    var num_len: usize = 0;
    while (num_len < str.len and std.ascii.isDigit(str[num_len])) {
        num_len += 1;
    }
    if (num_len == 0) return 256;
    const base_val = std.fmt.parseInt(usize, str[0..num_len], 10) catch 256;
    const unit = str[num_len..];

    if (std.mem.startsWith(u8, unit, "G") or
        std.mem.startsWith(u8, unit, "g"))
    {
        return std.math.mul(usize, base_val, 1024) catch 256;
    } else if (std.mem.startsWith(u8, unit, "K") or
        std.mem.startsWith(u8, unit, "k"))
    {
        return @max(1, base_val / 1024);
    }
    return base_val;
}

pub fn readBinaryFile(path: []const u8, max_size: usize) ![]u8 {
    if (max_size == 0) return @constCast(&[_]u8{});
    if (path.len == 0) return error.FileNotFound;
    var path_buf: [MAX_PATH_LEN]u8 = undefined;
    if (path.len >= path_buf.len) return error.PathTooLong;
    const zpath = output.toPathZ(path, &path_buf) orelse
        return error.InvalidPath;

    const fd_res = linux.open(
        zpath.ptr,
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) {
        return if (linux.errno(fd_res) == .NOENT)
            error.FileNotFound
        else
            error.CannotOpenFile;
    }
    const fd: i32 = @intCast(fd_signed);
    defer _ = linux.close(fd);

    const end_offset = linux.lseek(fd, 0, linux.SEEK.END);
    _ = linux.lseek(fd, 0, linux.SEEK.SET);
    const end_signed: isize = @bitCast(end_offset);
    var file_size: usize = max_size;
    if (end_signed > 0) {
        const actual_size: usize = @intCast(end_signed);
        if (actual_size > max_size) return error.FileTooLarge;
        file_size = actual_size;
    }
    const alloc_size = std.mem.alignForward(
        usize,
        file_size,
        DEV_MEM_PAGE_SIZE,
    );

    if (end_signed > 0) {
        const file_map_res = linux.mmap(
            null,
            alloc_size,
            .{ .READ = true, .WRITE = true },
            .{ .TYPE = .PRIVATE },
            fd,
            0,
        );
        if (linux.errno(file_map_res) == .SUCCESS) {
            const mapped: [*]u8 = @ptrFromInt(file_map_res);
            return mapped[0..file_size];
        }
    }

    const anon_res = linux.mmap(
        null,
        alloc_size,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    );
    if (linux.errno(anon_res) != .SUCCESS) return error.OutOfMemory;
    const buf: [*]u8 = @ptrFromInt(anon_res);
    var total_read: usize = 0;
    while (total_read < file_size) {
        const rem = file_size - total_read;
        const read_res = linux.read(fd, buf + total_read, rem);
        const r_signed: isize = @bitCast(read_res);
        if (r_signed < 0 and linux.errno(read_res) == .INTR) continue;
        if (r_signed <= 0) break;
        total_read += @intCast(r_signed);
    }
    if (total_read == 0) {
        _ = linux.munmap(buf, alloc_size);
        return @constCast(&[_]u8{});
    }
    const used_alloc = std.mem.alignForward(
        usize,
        total_read,
        DEV_MEM_PAGE_SIZE,
    );
    if (used_alloc < alloc_size) {
        _ = linux.munmap(buf + used_alloc, alloc_size - used_alloc);
    }
    return buf[0..total_read];
}

pub fn unmapBinaryFile(slice: []const u8) void {
    if (slice.len > 0) {
        const alloc_size = std.mem.alignForward(
            usize,
            slice.len,
            DEV_MEM_PAGE_SIZE,
        );
        _ = linux.munmap(@constCast(slice.ptr), alloc_size);
    }
}

pub fn zeroAndUnmapBinaryFile(slice: []u8) void {
    if (slice.len > 0) {
        std.crypto.secureZero(u8, slice);
        unmapBinaryFile(slice);
    }
}

pub fn fileExistsPath(path: [*:0]const u8) bool {
    const fd_res = linux.open(path, .{ .ACCMODE = .RDONLY }, 0);
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed >= 0) {
        _ = linux.close(@intCast(fd_signed));
        return true;
    }
    return false;
}

pub fn appendFileLine(path: [*:0]const u8, line: []const u8) !void {
    const flags: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .CLOEXEC = true,
    };
    const fd_res = linux.open(path, flags, PRIVATE_FILE_MODE);
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return error.CannotOpenFile;
    const fd: i32 = @intCast(fd_signed);
    defer _ = linux.close(fd);

    const need_nl = line.len == 0 or line[line.len - 1] != '\n';
    var owned: ?[]u8 = null;
    defer if (owned) |buf| std.heap.page_allocator.free(buf);
    const payload: []const u8 = if (need_nl) blk: {
        const b = try std.heap.page_allocator.alloc(u8, line.len + 1);
        owned = b;
        @memcpy(b[0..line.len], line);
        b[line.len] = '\n';
        break :blk b;
    } else line;

    var written: usize = 0;
    while (written < payload.len) {
        const rc = linux.write(
            fd,
            payload.ptr + written,
            payload.len - written,
        );
        const signed_rc: isize = @bitCast(rc);
        if (signed_rc < 0 and linux.errno(rc) == .INTR) continue;
        if (signed_rc <= 0) return error.WriteFailed;
        written += @intCast(signed_rc);
    }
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
    _ = registry;
    _ = output;

    try std.testing.expectEqual(CID_SELF, try parseCid("self"));
    try std.testing.expectEqual(CID_PARENT, try parseCid("parent"));
    try std.testing.expectEqual(@as(usize, 5), try parseCid("5"));

    try std.testing.expectEqual(@as(usize, 4096), parseMemorySizeMb("4G"));
    try std.testing.expectEqual(@as(usize, 512), parseMemorySizeMb("512M"));
    try std.testing.expectEqual(@as(usize, 2), parseMemorySizeMb("2048K"));
    try std.testing.expectEqual(@as(usize, 256), parseMemorySizeMb(""));

    const t = std.testing;
    const dir = "/var/lib/diosix/disks";
    try t.expect(isSafeStoragePath(dir ++ "/a.img", dir));
    try t.expect(!isSafeStoragePath(dir ++ "-evil/a.img", dir));
    try t.expect(!isSafeStoragePath("/tmp-evil/a.img", dir));
    try t.expect(!isSafeStoragePath(dir ++ "/a\x00b", dir));
    try t.expect(!isSafeStoragePath(dir ++ "/a\x1fb", dir));
    try t.expect(!isSafeStoragePath(dir ++ "/a\x7fb", dir));
    try t.expectError(error.InvalidPath, readBinaryFile("/tmp/a\x00b", 64));
    try t.expectError(error.InvalidPath, readBinaryFile("/tmp/a\x1fb", 64));
    try t.expect(isValidVmIdentifier("worker-1.prod"));
    try t.expect(!isValidVmIdentifier("bad'$(id)"));
    try t.expect(!isValidVmIdentifier("-flag"));
}
