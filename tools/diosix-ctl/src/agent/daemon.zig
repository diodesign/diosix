// Native Agent Lifecycle Daemon (`start|stop|restart`) & UID 1000 Drop.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const cfg_mod = @import("config.zig");
const common = @import("../common.zig");
const loop = @import("loop.zig");
const net_http = @import("../net/http.zig");
const pkg_mission = @import("../pkg/mission.zig");
const swarm_proto = @import("../swarm/protocol.zig");
const sysconfig = @import("../sysconfig.zig");
const tripwire_fim = @import("../tripwire/fim.zig");
pub const fs = @import("daemon/fs.zig");

pub const chownAndChmodPathNoFollow = fs.chownAndChmodPathNoFollow;
const chownAndChmodBestEffort = fs.chownAndChmodBestEffort;
const chownDirContents = fs.chownDirContents;

pub const AGENT_UID: linux.uid_t = 1000;
pub const AGENT_GID: linux.gid_t = 1000;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const DOAS_AGENT_CONF =
    "permit nopass agent as root cmd /usr/sbin/dsx args list\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args list --json\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args info\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args info --json\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args agent status\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args agent status " ++
    "--json\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args agent quota\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args agent quota --json\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args board list\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args board list --json\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args charter status\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args charter status " ++
    "--json\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args charter audit\n" ++
    "permit nopass agent as root cmd /usr/sbin/dsx args manifest show --hv\n";

/// Reads the persisted daemon/step user mode from `/run/diosix/agent/mode`.
pub fn readRecordedMode() ?cfg_mod.AgentUserMode {
    const raw = common.readBinaryFile(sysconfig.AGENT_MODE_PATH, 64) catch
        return null;
    defer common.unmapBinaryFile(raw);
    return std.meta.stringToEnum(
        cfg_mod.AgentUserMode,
        common.trimWhitespace(raw),
    );
}

/// Resolves the effective user mode for `step`, `run`, or `start`.
pub fn resolveEffectiveMode(
    cfg: *const cfg_mod.AgentConfig,
    override_opt: ?cfg_mod.AgentUserMode,
    as_root: bool,
) cfg_mod.AgentUserMode {
    if (as_root) return .root;
    if (override_opt) |m| return if (m == .off) .@"non-sudoer" else m;
    if (!builtin.is_test and
        net_http.isPidFileRunning(sysconfig.AGENT_PID_PATH) != null)
    {
        if (readRecordedMode()) |m| {
            if (m != .off) return m;
        }
    }
    return if (cfg.user_mode == .off) .@"non-sudoer" else cfg.user_mode;
}

fn ensureLogFilePrepared() void {
    common.ensureParentDir(sysconfig.AGENT_LOG_PATH);
    var p_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(sysconfig.AGENT_LOG_PATH, &p_buf) orelse return;
    const fl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.open(pz.ptr, fl, 0o640));
    if (fd_s >= 0) _ = linux.close(@intCast(fd_s));
    chownAndChmodBestEffort(
        sysconfig.AGENT_LOG_PATH,
        AGENT_UID,
        AGENT_GID,
        0o640,
        false,
    );
}

fn syncDoasPolicy(mode: cfg_mod.AgentUserMode) void {
    var conf_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const conf_z = common.toPathZ(
        sysconfig.DOAS_AGENT_CONF_PATH,
        &conf_buf,
    ) orelse return;

    if (mode == .sudoer) {
        common.ensureParentDir(sysconfig.DOAS_AGENT_CONF_PATH);
        common.writePrivateFile(
            sysconfig.DOAS_AGENT_CONF_PATH,
            DOAS_AGENT_CONF,
        ) catch {};
        chownAndChmodBestEffort(
            sysconfig.DOAS_AGENT_CONF_PATH,
            0,
            0,
            0o600,
            false,
        );
        tripwire_fim.syncManagedFileInBaseline(
            std.heap.page_allocator,
            sysconfig.DOAS_AGENT_CONF_PATH,
        );
        chownAndChmodBestEffort(sysconfig.DOAS_BIN_PATH, 0, 0, 0o4755, false);
        return;
    }

    _ = linux.unlink(conf_z.ptr);
    tripwire_fim.syncManagedFileInBaseline(
        std.heap.page_allocator,
        sysconfig.DOAS_AGENT_CONF_PATH,
    );
    if (mode == .@"non-sudoer") {
        chownAndChmodBestEffort(sysconfig.DOAS_BIN_PATH, 0, 0, 0o0755, false);
    }
}

/// Ensures agent directories, log permissions, mode file, and `doas` policy.
pub fn prepareAgentEnvironment(mode: cfg_mod.AgentUserMode) void {
    if (builtin.is_test or linux.geteuid() != 0) return;

    common.ensureDirRecursive(sysconfig.AGENT_CACHE_DIR);
    common.ensureDirRecursive(sysconfig.AGENT_WORK_DIR);
    common.ensureDirRecursive(sysconfig.AGENT_OBS_DIR);
    common.ensureDirRecursive(sysconfig.AGENT_RUNTIME_DIR);
    common.ensureDirRecursive(sysconfig.AGENT_STATE_DIR);

    chownAndChmodBestEffort(sysconfig.AGENT_CACHE_DIR, 0, 0, 0o755, true);
    chownAndChmodBestEffort(sysconfig.AGENT_RUNTIME_DIR, 0, 0, 0o755, true);
    chownAndChmodBestEffort(
        sysconfig.AGENT_WORK_DIR,
        AGENT_UID,
        AGENT_GID,
        0o750,
        true,
    );
    // Remove legacy cache & harness inside UID-1000-writable dir (DSX-052/063).
    var leg_buf: [common.MAX_PATH_LEN]u8 = undefined;
    for ([_][]const u8{
        sysconfig.LEGACY_AGENT_MODELS_CACHE_PATH,
        sysconfig.LEGACY_AGENT_HARNESS_PATH,
    }) |leg_p| {
        if (common.toPathZ(leg_p, &leg_buf)) |lz| {
            _ = linux.unlink(lz.ptr);
        }
    }
    chownDirContents(sysconfig.AGENT_WORK_DIR, AGENT_UID, AGENT_GID, null);
    chownAndChmodBestEffort(
        sysconfig.AGENT_MODELS_CACHE_PATH,
        0,
        0,
        0o644,
        false,
    );
    chownAndChmodBestEffort(
        sysconfig.AGENT_HARNESS_PATH,
        0,
        AGENT_GID,
        0o640,
        false,
    );
    chownAndChmodBestEffort(
        sysconfig.AGENT_OBS_DIR,
        AGENT_UID,
        AGENT_GID,
        0o750,
        true,
    );
    chownDirContents(sysconfig.AGENT_OBS_DIR, AGENT_UID, AGENT_GID, null);
    chownAndChmodBestEffort(
        sysconfig.AGENT_STATE_DIR,
        AGENT_UID,
        AGENT_GID,
        0o750,
        true,
    );
    chownDirContents(sysconfig.AGENT_STATE_DIR, AGENT_UID, AGENT_GID, null);

    ensureLogFilePrepared();
    _ = swarm_proto.ensureNodeIdentity() catch {};
    chownAndChmodBestEffort(sysconfig.NODE_PUBKEY_PATH, 0, 0, 0o644, false);
    var tmp_cl = api.DiosixClient.init();
    defer tmp_cl.deinit();
    loop.consumeSelfWipeDirective(std.heap.page_allocator, &tmp_cl);
    chownDirContents(sysconfig.AGENT_STATE_DIR, AGENT_UID, AGENT_GID, null);
    if (net_http.isHasParent(&tmp_cl)) {
        pkg_mission.syncFromParentMission(std.heap.page_allocator, &tmp_cl);
    }
    const mode_line: []const u8 = switch (mode) {
        .off => "off\n",
        .root => "root\n",
        .sudoer => "sudoer\n",
        .@"non-sudoer" => "non-sudoer\n",
    };
    common.writeFileWithMode(sysconfig.AGENT_MODE_PATH, mode_line, 0o644) catch
        {};
    chownAndChmodBestEffort(sysconfig.AGENT_MODE_PATH, 0, 0, 0o644, false);
    syncDoasPolicy(mode);
}

/// Drops from root (`UID 0`) to `agent` (`UID 1000`, `GID 1000`) when running
/// in `.sudoer` or `.@"non-sudoer"` mode, closing `/dev/diosix` first.
pub fn dropToAgentUserIfNeeded(
    client: *api.DiosixClient,
    mode: cfg_mod.AgentUserMode,
) !void {
    if (builtin.is_test or mode == .root or linux.geteuid() != 0) return;

    prepareAgentEnvironment(mode);
    client.deinit();
    client.* = .{ .dev_fd = null, .open_err = null };

    if (mode == .@"non-sudoer") {
        const nnp_rc: isize = @bitCast(
            linux.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
        );
        if (nnp_rc < 0) return error.PrivilegeDropFailed;
    }

    const gids = [_]linux.gid_t{AGENT_GID};
    const sg_rc: isize = @bitCast(linux.setgroups(1, &gids));
    if (sg_rc < 0) return error.PrivilegeDropFailed;
    const gid_rc: isize = @bitCast(
        linux.setresgid(AGENT_GID, AGENT_GID, AGENT_GID),
    );
    if (gid_rc < 0) return error.PrivilegeDropFailed;
    const uid_rc: isize = @bitCast(
        linux.setresuid(AGENT_UID, AGENT_UID, AGENT_UID),
    );
    if (uid_rc < 0) return error.PrivilegeDropFailed;
    if (linux.geteuid() != AGENT_UID) return error.PrivilegeDropFailed;
}

fn procUidMatches(pid: i32, want_uid: linux.uid_t) bool {
    var p_buf: [64]u8 = undefined;
    const path = std.fmt.bufPrint(&p_buf, "/proc/{d}/status", .{pid}) catch
        return false;
    const raw = common.readBinaryFile(path, 4096) catch return false;
    defer common.unmapBinaryFile(raw);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_l| {
        if (!std.mem.startsWith(u8, raw_l, "Uid:")) continue;
        var tok = std.mem.tokenizeAny(u8, raw_l["Uid:".len..], " \t");
        const real_s = tok.next() orelse return false;
        const ruid = std.fmt.parseInt(linux.uid_t, real_s, 10) catch
            return false;
        return ruid == want_uid;
    }
    return false;
}

fn sleepShort(ms: usize) void {
    var ts = linux.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = linux.nanosleep(&ts, null);
}

/// Stops any running background agent daemon and cleans its PID file.
pub fn stopDaemon() bool {
    var stopped = false;
    if (net_http.isPidFileRunning(sysconfig.AGENT_PID_PATH)) |pid| {
        const rec_mode = readRecordedMode() orelse .@"non-sudoer";
        const can_kill = if (rec_mode == .root)
            true
        else
            procUidMatches(pid, AGENT_UID);
        if (can_kill) {
            const sig0: linux.SIG = @fromBackingInt(@intCast(0));
            _ = linux.kill(pid, linux.SIG.TERM);
            var try_i: usize = 0;
            while (try_i < 10) : (try_i += 1) {
                if (@as(isize, @bitCast(linux.kill(pid, sig0))) < 0) break;
                sleepShort(100);
            }
            if (@as(isize, @bitCast(linux.kill(pid, sig0))) == 0) {
                _ = linux.kill(pid, linux.SIG.KILL);
            }
            stopped = true;
        }
    }
    var p_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.AGENT_PID_PATH, &p_buf)) |pz| {
        _ = linux.unlink(pz.ptr);
    }
    var m_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.AGENT_MODE_PATH, &m_buf)) |mz| {
        _ = linux.unlink(mz.ptr);
    }
    return stopped;
}

/// Starts the background agent daemon cleanly, dropping to `UID 1000` unless
/// `mode == .root`.
pub fn startDaemon(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    mode: cfg_mod.AgentUserMode,
    interval_sec: u32,
    json_f: bool,
) !void {
    if (!builtin.is_test and linux.geteuid() != 0 and mode != .root) {
        return error.PermissionDenied;
    }
    _ = stopDaemon();
    prepareAgentEnvironment(mode);

    const pid_s: isize = @bitCast(linux.fork());
    if (pid_s < 0) return error.ForkFailed;
    if (pid_s > 0) {
        var pb: [32]u8 = undefined;
        const ps = std.fmt.bufPrint(&pb, "{d}\n", .{pid_s}) catch return;
        common.writeFileWithMode(sysconfig.AGENT_PID_PATH, ps, 0o644) catch {};
        chownAndChmodBestEffort(sysconfig.AGENT_PID_PATH, 0, 0, 0o644, false);
        if (json_f) {
            common.printFmt(
                "{{\"status\":\"started\",\"pid\":{d},\"mode\":\"{s}\"," ++
                    "\"interval_sec\":{d}}}\n",
                .{ pid_s, @tagName(mode), interval_sec },
            );
        } else {
            common.printFmt(
                "✓ Started agent daemon (pid={d}, mode={s}, " ++
                    "interval={d}s).\n",
                .{ pid_s, @tagName(mode), interval_sec },
            );
        }
        return;
    }

    _ = linux.setsid();
    loop.vote.redirectDaemonStdio();
    dropToAgentUserIfNeeded(client, mode) catch linux.exit_group(1);
    loop.runAgentLoop(allocator, client, interval_sec);
}

pub fn cmdStop(json_f: bool) void {
    const stopped = stopDaemon();
    if (json_f) {
        common.printFmt("{{\"status\":\"stopped\",\"was_running\":{}}}\n", .{
            stopped,
        });
    } else if (stopped) {
        common.printStr("✓ Stopped agent daemon.\n");
    } else {
        common.printStr("Agent daemon is already stopped.\n");
    }
}

test "agent/daemon: least-privilege defaults, doas policy, & nofollow" {
    _ = fs;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    try t.expectEqual(
        cfg_mod.AgentUserMode.@"non-sudoer",
        resolveEffectiveMode(&cfg, null, false),
    );
    try t.expectEqual(
        cfg_mod.AgentUserMode.root,
        resolveEffectiveMode(&cfg, null, true),
    );
    try t.expectEqual(
        cfg_mod.AgentUserMode.@"non-sudoer",
        resolveEffectiveMode(&cfg, .off, false),
    );
    // DSX-014: no apk, rc-service, or unconstrained dsx in DOAS_AGENT_CONF.
    try t.expect(std.mem.indexOf(u8, DOAS_AGENT_CONF, "/sbin/apk") == null);
    try t.expect(std.mem.indexOf(u8, DOAS_AGENT_CONF, "rc-service") == null);
    var lines = std.mem.splitScalar(u8, DOAS_AGENT_CONF, '\n');
    while (lines.next()) |ln| {
        if (ln.len == 0) continue;
        try t.expect(std.mem.indexOf(u8, ln, " args ") != null);
    }

    // DSX-052: chownAndChmodPathNoFollow rejects symlinks without chmodding
    // the symlink target.
    const td = ".zig-cache/test-daemon-nofollow";
    common.ensureDirRecursive(td);
    defer @import("../charter/bundle/reader.zig").unlinkTree(td);
    const secret = td ++ "/secret.txt";
    try common.writeFileWithMode(secret, "topsecret\n", 0o600);
    const link = td ++ "/resolved_models.toml";
    _ = linux.symlink("secret.txt", link);
    const uid = linux.geteuid();
    const gid = linux.getegid();
    try t.expectError(
        error.SymlinkBlocked,
        chownAndChmodPathNoFollow(link, uid, gid, 0o644, false),
    );
    var st: linux.Statx = undefined;
    const rc = linux.statx(
        linux.AT.FDCWD,
        secret,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .MODE = true },
        &st,
    );
    try t.expect(@as(isize, @bitCast(rc)) == 0);
    try t.expectEqual(@as(u16, 0o600), st.mode & 0o777);
    // Regular file succeeds cleanly.
    try chownAndChmodPathNoFollow(secret, uid, gid, 0o640, false);
    // DSX-063: harness overlay lives in root-owned cache dir, not agent dir.
    try t.expect(std.mem.startsWith(
        u8,
        sysconfig.AGENT_HARNESS_PATH,
        sysconfig.AGENT_CACHE_DIR ++ "/",
    ));
    try t.expect(!std.mem.startsWith(
        u8,
        sysconfig.AGENT_HARNESS_PATH,
        sysconfig.AGENT_WORK_DIR ++ "/",
    ));
    const eintr_expected: isize = -@as(isize, @backingInt(linux.E.INTR));
    try t.expectEqual(eintr_expected, E_INTR);
}
