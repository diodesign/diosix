// Symlink-Safe Confined File Read/Write & Charter Package Allowlist Gate.
//
// Enforces component-wise `O_DIRECTORY | O_NOFOLLOW` traversal on every read
// and write path, blocks ELF/binary staging, and validates `install_pkg`
// requests against explicit Charter/manifest allowlists (DSX-017 / DSX-096).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../../api.zig");
const charter = @import("../../../charter.zig");
const charter_ops = @import("../../../charter/ops.zig");
const common = @import("../../../common.zig");
const net_http = @import("../../../net/http.zig");
const pkg_policy = @import("../../../pkg/policy.zig");
const skills = @import("../../skills.zig");
const sysconfig = @import("../../../sysconfig.zig");
const capture = @import("../capture.zig");

pub const MAX_READ_FILE_BYTES: usize = 8192;

pub fn isSafeAgentReadPath(path: []const u8) bool {
    if (path.len < 2 or path.len >= 256 or path[0] != '/') return false;
    for (path) |c| if (c == 0) return false;
    for ([_][]const u8{ "//", "/./", "/../" }) |seq| {
        if (std.mem.indexOf(u8, path, seq) != null) return false;
    }
    if (std.mem.endsWith(u8, path, "/..") or
        std.mem.endsWith(u8, path, "/.")) return false;

    const denied = "/keys/|.secret|/secrets|authorized_passkeys|" ++
        "dev_authorized_keys|authorized_keys|id_management|" ++
        "/root/.ssh|/etc/shadow";
    var d_it = std.mem.splitScalar(u8, denied, '|');
    while (d_it.next()) |tok| {
        if (path.len < tok.len) continue;
        for (0..path.len - tok.len + 1) |i| {
            if (std.ascii.eqlIgnoreCase(path[i..][0..tok.len], tok)) {
                return false;
            }
        }
    }
    const allowed = sysconfig.AGENT_WORK_DIR ++ "/|" ++
        sysconfig.MISSION_BUNDLE_DIR ++ "/|" ++
        sysconfig.BUILTIN_SKILLS_DIR ++ "/|" ++
        sysconfig.AGENT_STATE_DIR ++ "/";
    var a_it = std.mem.splitScalar(u8, allowed, '|');
    while (a_it.next()) |p| {
        if (std.mem.startsWith(u8, path, p) and path.len > p.len) return true;
    }
    const lp = sysconfig.VAR_LOG_DIOSIX_PREFIX;
    if (std.mem.startsWith(u8, path, lp) and path.len > lp.len) {
        const c = path[lp.len];
        if (c == '-' or c == '.' or c == '/') return true;
    }
    return std.mem.eql(u8, path, sysconfig.CHARTER_AUDIT_LOG_PATH) or
        std.mem.eql(u8, path, sysconfig.WHISPER_SPOOL_PATH) or
        std.mem.eql(u8, path, sysconfig.DEFAULT_AGENT_CONFIG_PATH);
}

pub fn readConfinedUnderDirResult(
    allocator: std.mem.Allocator,
    base_fd: i32,
    rel_path: []const u8,
) capture.ActionResult {
    const slash = std.mem.lastIndexOfScalar(u8, rel_path, '/');
    const dir_part = if (slash) |s| rel_path[0..s] else "";
    const base = if (slash) |s| rel_path[s + 1 ..] else rel_path;
    if (base.len == 0) {
        return capture.makeResult(allocator, false, 1, "", "empty name");
    }

    const dfd = skills.openPathDirComponentsNoFollow(
        base_fd,
        dir_part,
    ) catch |e| {
        return capture.makeResult(
            allocator,
            false,
            2,
            "",
            if (e == error.SymlinkBlocked) "symlink blocked" else "open failed",
        );
    };
    defer _ = linux.close(dfd);

    const data = skills.readRegularFileNoFollow(
        allocator,
        dfd,
        base,
        MAX_READ_FILE_BYTES,
    ) catch |err| {
        return capture.makeResult(
            allocator,
            false,
            1,
            "",
            switch (err) {
                error.FileTooLarge => "exceeds 8KiB",
                error.SymlinkBlocked => "symlink blocked",
                else => "read error",
            },
        );
    };
    return .{ .ok = true, .exit_code = 0, .stdout = data };
}

pub fn readConfinedFileResult(
    allocator: std.mem.Allocator,
    path: []const u8,
) capture.ActionResult {
    if (!isSafeAgentReadPath(path)) {
        return capture.makeResult(
            allocator,
            false,
            1,
            "",
            "read_file path blocked",
        );
    }
    const root_fd = skills.openDirNoFollow(linux.AT.FDCWD, "/") catch
        return capture.makeResult(allocator, false, 2, "", "open failed");
    defer _ = linux.close(root_fd);
    return readConfinedUnderDirResult(allocator, root_fd, path[1..]);
}

pub fn isSafeAgentWritePath(path: []const u8) bool {
    if (path.len == 0 or path.len >= common.MAX_PATH_LEN) return false;
    for ([_][]const u8{ "..", "//", "/./" }) |bad| {
        if (std.mem.indexOf(u8, path, bad) != null) return false;
    }
    for ([_][]const u8{
        sysconfig.AGENT_SIM_PATH,
        sysconfig.AGENT_HARNESS_PATH,
        sysconfig.LEGACY_AGENT_HARNESS_PATH,
        sysconfig.AGENT_EVOLVE_TRACE_PATH,
        sysconfig.AGENT_MODELS_CACHE_PATH,
        sysconfig.LEGACY_AGENT_MODELS_CACHE_PATH,
        sysconfig.CONTRACT_STATE_PATH,
        sysconfig.AGENT_CHAT_HISTORY_PATH,
        sysconfig.AGENT_CHAT_SUMMARY_PATH,
    }) |protected| {
        if (std.mem.eql(u8, path, protected)) return false;
    }
    for ([_][]const u8{ ".elf", ".bin", ".so" }) |ext| {
        if (std.mem.endsWith(u8, path, ext)) return false;
    }
    const w_pfx = sysconfig.AGENT_WORK_DIR ++ "/";
    if (std.mem.startsWith(u8, path, w_pfx) and path.len > w_pfx.len) {
        return true;
    }
    if (std.mem.startsWith(u8, path, sysconfig.TMP_SLASH_PREFIX) and
        path.len > sysconfig.TMP_SLASH_PREFIX.len)
    {
        return true;
    }
    return false;
}

pub fn writeConfinedUnderDirNoFollow(
    base_fd: i32,
    rel_path: []const u8,
    content: []const u8,
) !void {
    const slash = std.mem.lastIndexOfScalar(u8, rel_path, '/');
    const dir_rel = if (slash) |s| rel_path[0..s] else "";
    const leaf = if (slash) |s| rel_path[s + 1 ..] else rel_path;
    if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or
        std.mem.eql(u8, leaf, "..")) return error.InvalidPath;

    var cur_fd = try skills.openDirNoFollow(base_fd, ".");
    defer _ = linux.close(cur_fd);
    if (dir_rel.len > 0) {
        var it = std.mem.splitScalar(u8, dir_rel, '/');
        while (it.next()) |seg| {
            if (seg.len == 0) continue;
            if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) {
                return error.InvalidPath;
            }
            var sb: [256]u8 = undefined;
            const sz = common.toPathZ(seg, &sb) orelse
                return error.PathTooLong;
            _ = linux.mkdirat(cur_fd, sz.ptr, 0o750);
            const next_fd = try skills.openDirNoFollow(cur_fd, seg);
            _ = linux.close(cur_fd);
            cur_fd = next_fd;
        }
    }

    var leaf_buf: [256]u8 = undefined;
    const leaf_z = common.toPathZ(leaf, &leaf_buf) orelse
        return error.PathTooLong;
    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(linux.statx(
        cur_fd,
        leaf_z.ptr,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .TYPE = true },
        &st,
    ));
    if (sx == 0 and
        (!st.mask.TYPE or !linux.S.ISREG(@as(linux.mode_t, st.mode))))
    {
        return error.SymlinkBlocked;
    }

    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var hex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &hex);
    var tmp_buf: [64]u8 = undefined;
    const tmp_z = std.fmt.bufPrintSentinel(
        &tmp_buf,
        ".agw-{s}.tmp",
        .{&hex},
        0,
    ) catch return error.PathTooLong;
    const wfl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.openat(cur_fd, tmp_z.ptr, wfl, 0o600));
    if (fd_s < 0) return error.WriteFailed;
    const wfd: i32 = @intCast(fd_s);
    errdefer _ = linux.unlinkat(cur_fd, tmp_z.ptr, 0);
    net_http.writeAllFd(wfd, content) catch {
        _ = linux.close(wfd);
        return error.WriteFailed;
    };
    _ = linux.close(wfd);
    const rn: isize = @bitCast(
        linux.renameat(cur_fd, tmp_z.ptr, cur_fd, leaf_z.ptr),
    );
    if (rn < 0) return error.WriteFailed;
}

pub fn runWriteFile(
    allocator: std.mem.Allocator,
    path: []const u8,
    content: []const u8,
) capture.ActionResult {
    if (!isSafeAgentWritePath(path)) {
        return capture.makeResult(allocator, false, 1, "", "unsafe path");
    }
    const w_pfx = sysconfig.AGENT_WORK_DIR ++ "/";
    const is_work = std.mem.startsWith(u8, path, w_pfx);
    const base_dir = if (is_work)
        sysconfig.AGENT_WORK_DIR
    else
        sysconfig.TMP_DIR_PREFIX;
    const rel = if (is_work)
        path[w_pfx.len..]
    else
        path[sysconfig.TMP_SLASH_PREFIX.len..];
    const bfd = skills.openAbsoluteDirNoFollow(base_dir) catch
        return capture.makeResult(allocator, false, 1, "", "base dir blocked");
    defer _ = linux.close(bfd);
    writeConfinedUnderDirNoFollow(bfd, rel, content) catch |e| {
        return capture.makeResult(
            allocator,
            false,
            1,
            "",
            if (e == error.SymlinkBlocked)
                "symlink blocked"
            else
                "write failed",
        );
    };
    return capture.makeResult(allocator, true, 0, path, "");
}

pub fn isInstallPkgAllowedByPolicy(
    pkg_name: []const u8,
    allow_csv: []const u8,
    deny_csv: []const u8,
) bool {
    if (!pkg_policy.isValidPkgName(pkg_name)) return false;
    var d_it = std.mem.splitScalar(u8, deny_csv, ',');
    while (d_it.next()) |raw| {
        const d = common.trimWhitespace(raw);
        if (d.len > 0 and std.mem.eql(u8, d, pkg_name)) return false;
    }
    var a_it = std.mem.splitScalar(u8, allow_csv, ',');
    while (a_it.next()) |raw| {
        const a = common.trimWhitespace(raw);
        if (a.len == 0 or std.mem.eql(u8, a, "*") or
            std.mem.eql(u8, a, "none")) continue;
        if (std.mem.eql(u8, a, pkg_name)) return true;
    }
    return false;
}

pub fn runInstallPkg(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    pkg_name: []const u8,
) capture.ActionResult {
    if (!pkg_policy.isValidPkgName(pkg_name)) {
        return capture.makeResult(allocator, false, 1, "", "invalid pkg");
    }
    var allowed = false;
    if (pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        common.CID_SELF,
    )) |mp_val| {
        var mp = mp_val;
        defer mp.deinit(allocator);
        if (!mp.allow_all and mp.allow.items.len > 0) {
            if (!pkg_policy.containsPkg(mp.deny.items, pkg_name) and
                pkg_policy.containsPkg(mp.allow.items, pkg_name))
            {
                allowed = true;
            }
        }
    } else |_| {}
    if (!allowed) {
        const active = allocator.create(charter.ParsedCharter) catch
            return capture.makeResult(allocator, false, 1, "", "oom");
        defer allocator.destroy(active);
        if (charter_ops.loadActiveCharterFileInto(active)) {
            for (active.units[0..active.unit_count]) |*u| {
                if (isInstallPkgAllowedByPolicy(pkg_name, u.packages(), "")) {
                    allowed = true;
                    break;
                }
            }
        }
    }
    if (!allowed) {
        return capture.makeResult(
            allocator,
            false,
            1,
            "",
            "pkg denied by charter allowlist",
        );
    }
    const pz = allocator.printSentinel("{s}", .{pkg_name}, 0) catch
        return capture.makeResult(allocator, false, 1, "", "oom");
    defer allocator.free(pz);
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        "/sbin/apk", "add", "--no-cache", pz.ptr, null,
    };
    return capture.spawnCapturedSubprocess(allocator, argv, true);
}

test "agent/autonomy/actions/fs: blocks symlinks & enforces pkg allowlist" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isSafeAgentReadPath("/var/lib/diosix/agent/chat_summary.md"));
    try t.expect(!isSafeAgentReadPath("/var/lib/diosix/keys/llm.secret"));
    try t.expect(isSafeAgentWritePath("/var/lib/diosix/agent/out.txt"));
    try t.expect(
        !isSafeAgentWritePath("/var/lib/diosix/agent/diosix-node.elf"),
    );
    try t.expect(!isSafeAgentWritePath("/tmp/evil.elf"));

    try t.expect(isInstallPkgAllowedByPolicy("jq", "jq,ca-certificates", ""));
    try t.expect(!isInstallPkgAllowedByPolicy("curl", "jq", ""));
    try t.expect(!isInstallPkgAllowedByPolicy("curl", "*", ""));
    try t.expect(!isInstallPkgAllowedByPolicy("jq", "jq", "jq"));

    const td = ".zig-cache/test-fs-confined";
    common.ensureDirRecursive(td);
    defer @import("../../../charter/bundle/reader.zig").unlinkTree(td);
    _ = linux.symlink("/etc", td ++ "/etc_link");
    _ = linux.symlink("/tmp", td ++ "/tmp_link");
    const bfd = try skills.openDirNoFollow(linux.AT.FDCWD, td);
    defer _ = linux.close(bfd);

    var sr = readConfinedUnderDirResult(t.allocator, bfd, "etc_link/passwd");
    defer sr.deinit(t.allocator);
    try t.expect(!sr.ok);
    try t.expectEqualStrings("symlink blocked", sr.stderr);

    try t.expectError(
        error.SymlinkBlocked,
        writeConfinedUnderDirNoFollow(bfd, "tmp_link/pwn.txt", "x"),
    );
    try writeConfinedUnderDirNoFollow(bfd, "ok/hello.txt", "safe\n");
    var ok_r = readConfinedUnderDirResult(t.allocator, bfd, "ok/hello.txt");
    defer ok_r.deinit(t.allocator);
    try t.expect(ok_r.ok);
    try t.expectEqualStrings("safe\n", ok_r.stdout);
}
