// Shell-Free Argv Execution & Registered-Child HTTP KV Sync Primitive.
//
// Inner-VM SSH (`isSafeChildSshCmd`) has been removed (DSX-016).
// `validateArgvExec` enforces strict binary allowlisting plus read-only
// argument policy for `dsx` invocations (DSX-096).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const registry = @import("../../registry.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const capture = @import("capture.zig");
const prompt_mod = @import("prompt.zig");

const MAX_ARGV_ITEMS: usize = 24;
const MAX_KV_VAL_BYTES: usize = 4096;

pub fn isForbiddenExecBinaryPath(prog: []const u8) bool {
    const base = if (std.mem.lastIndexOfScalar(u8, prog, '/')) |s|
        prog[s + 1 ..]
    else
        prog;
    const ForbiddenBin = enum {
        sh,
        ash,
        dash,
        bash,
        zsh,
        busybox,
        wget,
        curl,
        apk,
        doas,
        sudo,
        su,
        nc,
        netcat,
        ssh,
        dbclient,
        scp,
        python,
        python3,
        perl,
        awk,
        env,
        ip,
        iptables,
    };
    return std.meta.stringToEnum(ForbiddenBin, base) != null;
}

fn isDsxBinaryPath(prog: []const u8) bool {
    const DsxPath = enum {
        @"/usr/sbin/dsx",
        @"/usr/bin/dsx",
        @"/usr/sbin/diosix-ctl",
    };
    return std.meta.stringToEnum(DsxPath, prog) != null;
}

fn hasOnlySafeReadFlags(args: []const []const u8) bool {
    for (args) |tok| {
        if (std.mem.eql(u8, tok, "--json") or std.mem.eql(u8, tok, "-j")) {
            continue;
        }
        return false;
    }
    return true;
}

/// Strictly restricts `run_cmd` `dsx` invocations to non-mutating inspection
/// subcommands so prompt-injected agents cannot invoke `dsx run/stop/set-key`.
pub fn isAllowedReadOnlyDsxRunArgv(argv: []const []const u8) bool {
    if (argv.len < 2 or !isDsxBinaryPath(argv[0])) return false;
    if (prompt_mod.isReadOnlyElevatedDsxArgv(argv)) return true;
    const Top = enum { list, ps, ls, info, agent, board, host, manifest };
    const top = std.meta.stringToEnum(Top, argv[1]) orelse return false;
    return switch (top) {
        .list, .ps, .ls => hasOnlySafeReadFlags(argv[2..]),
        .info => blk: {
            if (argv.len == 2) break :blk true;
            if (argv.len == 3) {
                break :blk hasOnlySafeReadFlags(argv[2..]) or
                    common.isValidVmIdentifier(argv[2]);
            }
            if (argv.len == 4) {
                break :blk common.isValidVmIdentifier(argv[2]) and
                    hasOnlySafeReadFlags(argv[3..]);
            }
            break :blk false;
        },
        .agent => blk: {
            if (argv.len < 3) break :blk false;
            const Sub = enum { status, models, quota, skills };
            _ = std.meta.stringToEnum(Sub, argv[2]) orelse break :blk false;
            break :blk hasOnlySafeReadFlags(argv[3..]);
        },
        .board => blk: {
            if (argv.len < 3) break :blk false;
            const Sub = enum { list, ls, status };
            _ = std.meta.stringToEnum(Sub, argv[2]) orelse break :blk false;
            break :blk hasOnlySafeReadFlags(argv[3..]);
        },
        .host => argv.len >= 3 and std.mem.eql(u8, argv[2], "info") and
            hasOnlySafeReadFlags(argv[3..]),
        .manifest => argv.len == 4 and
            std.mem.eql(u8, argv[2], "show") and
            std.mem.eql(u8, argv[3], "--hv"),
    };
}

pub fn validateArgvExec(
    argv: []const []const u8,
    cfg: *const cfg_mod.AgentConfig,
) bool {
    if (argv.len == 0 or argv.len >= MAX_ARGV_ITEMS) return false;
    const prog = argv[0];
    if (prog.len == 0 or prog[0] != '/') return false;
    if (isForbiddenExecBinaryPath(prog)) return false;
    if (!cfg.isExecBinAllowed(prog)) return false;
    for (argv) |tok| {
        if (tok.len > 1536) return false;
        for (tok) |c| {
            if (c == 0) return false;
        }
    }
    if (isDsxBinaryPath(prog)) {
        return isAllowedReadOnlyDsxRunArgv(argv);
    }
    return true;
}

pub fn runExecvCmdCaptured(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    argv_slice: []const []const u8,
) capture.ActionResult {
    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    if (!validateArgvExec(argv_slice, &cfg)) {
        return capture.makeResult(
            allocator,
            false,
            1,
            "",
            "exec argv rejected by policy",
        );
    }

    var c_ptrs: [MAX_ARGV_ITEMS + 2:null]?[*:0]const u8 = @splat(null);
    var owned: [MAX_ARGV_ITEMS]?[:0]u8 = @splat(null);
    defer for (owned) |o| {
        if (o) |s| allocator.free(s);
    };

    var out_idx: usize = 0;
    const elevate = prompt_mod.isReadOnlyElevatedDsxArgv(argv_slice);
    if (elevate) {
        if (prompt_mod.resolveDoasPrefix()) |dp| {
            c_ptrs[0] = dp;
            c_ptrs[1] = "-n";
            c_ptrs[2] = "/usr/sbin/dsx";
            out_idx = 3;
        }
    }
    const start_src: usize = if (out_idx == 3) 1 else 0;
    for (argv_slice[start_src..], 0..) |arg, idx| {
        const z = allocator.dupeSentinel(u8, arg, 0) catch {
            return capture.makeResult(allocator, false, 1, "", "oom");
        };
        owned[idx] = z;
        c_ptrs[out_idx + idx] = z.ptr;
    }
    return capture.spawnCapturedSubprocess(allocator, &c_ptrs, true);
}

pub fn runExecvCmd(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    argv_slice: []const []const u8,
) bool {
    var res = runExecvCmdCaptured(allocator, client, argv_slice);
    defer res.deinit(allocator);
    return res.ok;
}

fn resolveSyncTargetIp(reg_text: []const u8, vm_name: []const u8) ?u32 {
    var iter = registry.GuestRegistryIter.init(reg_text);
    while (iter.next()) |e| {
        if (std.mem.eql(u8, e.name, vm_name)) {
            if (std.mem.eql(u8, e.status, "stopped") or
                isProtectedGuestEntry(e) or e.ip.len == 0)
            {
                return null;
            }
            return ssh.parseIpv4(e.ip);
        }
    }
    return null;
}

fn isSafeKvToken(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    for (s) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

pub fn sanitizeKvValue(raw: []const u8, out: []u8) []const u8 {
    var n: usize = 0;
    for (raw) |c| {
        if (n >= out.len) break;
        const ok = std.ascii.isAlphanumeric(c) or
            c == '_' or c == '.' or c == '-';
        if (ok) {
            out[n] = c;
            n += 1;
        }
    }
    return out[0..n];
}

pub fn runSyncHttp(
    allocator: std.mem.Allocator,
    from_vm: []const u8,
    to_vm: []const u8,
    port: u16,
    key: []const u8,
) bool {
    if (!isSafeKvToken(key) or port < 1024) return false;
    const reg_raw = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return false;
    defer common.unmapBinaryFile(reg_raw);
    const from_ip = resolveSyncTargetIp(reg_raw, from_vm) orelse return false;
    const to_ip = resolveSyncTargetIp(reg_raw, to_vm) orelse return false;

    const get_path = allocator.print("/kv?key={s}", .{key}) catch
        return false;
    defer allocator.free(get_path);
    const get_resp = net_http.httpClientRequest(
        allocator,
        from_ip,
        port,
        "GET",
        get_path,
        null,
        "",
        MAX_KV_VAL_BYTES,
    ) catch return false;
    defer get_resp.deinit(allocator);
    if (get_resp.status >= 400) return false;

    var clean_buf: [256]u8 = undefined;
    const val = sanitizeKvValue(get_resp.body, &clean_buf);
    if (val.len == 0 or std.mem.eql(u8, val, "NOT_FOUND")) return true;

    const put_path = allocator.print(
        "/kv?key={s}&val={s}",
        .{ key, val },
    ) catch return false;
    defer allocator.free(put_path);
    const put_resp = net_http.httpClientRequest(
        allocator,
        to_ip,
        port,
        "GET",
        put_path,
        null,
        "",
        MAX_KV_VAL_BYTES,
    ) catch return false;
    defer put_resp.deinit(allocator);
    return put_resp.status < 400;
}

pub fn isProtectedGuestEntry(e: registry.GuestRegistryEntry) bool {
    return e.confidential or e.steward or e.standby_root or
        std.mem.eql(u8, e.trust, "trusted");
}

/// Returns true only when `tgt` is a live, unprotected workload VM.
pub fn isChildControlTargetPermitted(
    reg_text: []const u8,
    tgt: []const u8,
) bool {
    var iter = registry.GuestRegistryIter.init(reg_text);
    while (iter.next()) |e| {
        if (std.mem.eql(u8, e.name, tgt)) {
            if (std.mem.eql(u8, e.status, "stopped")) return false;
            return !isProtectedGuestEntry(e);
        }
    }
    return false;
}

/// Returns null if `tgt` is absent from `reg_text`, true if unprotected, or
/// false if marked confidential, steward, standby_root, or trusted.
pub fn isStopTargetPermitted(reg_text: []const u8, tgt: []const u8) ?bool {
    var iter = registry.GuestRegistryIter.init(reg_text);
    while (iter.next()) |e| {
        if (std.mem.eql(u8, e.name, tgt)) return !isProtectedGuestEntry(e);
    }
    return null;
}

test "agent/autonomy/exec: rejects shells, wget, apk, and mutating dsx argv" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();

    try t.expect(validateArgvExec(&.{ "/usr/sbin/dsx", "list" }, &cfg));
    try t.expect(validateArgvExec(
        &.{ "/usr/sbin/dsx", "tripwire", "check", "--json" },
        &cfg,
    ));
    // DSX-096: reject shells, wget, apk, iptables, and mutating dsx commands.
    try t.expect(!validateArgvExec(&.{ "/bin/sh", "-c", "id" }, &cfg));
    try t.expect(!validateArgvExec(&.{ "/bin/ash", "-c", "id" }, &cfg));
    try t.expect(!validateArgvExec(&.{ "/usr/bin/wget", "https://x" }, &cfg));
    try t.expect(!validateArgvExec(&.{ "/sbin/apk", "add", "curl" }, &cfg));
    try t.expect(!validateArgvExec(&.{ "/sbin/ip", "route" }, &cfg));
    try t.expect(
        !validateArgvExec(&.{ "/usr/sbin/dsx", "run", "a.elf" }, &cfg),
    );
    try t.expect(!validateArgvExec(
        &.{ "/usr/sbin/dsx", "agent", "start", "--mode", "root" },
        &cfg,
    ));
    try t.expect(!validateArgvExec(
        &.{ "/usr/sbin/dsx", "tripwire", "fim", "--init" },
        &cfg,
    ));
    try t.expect(!validateArgvExec(&.{ "dsx", "list" }, &cfg));
    try t.expect(!validateArgvExec(&.{"/usr/bin/python3"}, &cfg));

    var sbuf: [64]u8 = undefined;
    try t.expectEqualStrings(
        "online_v1",
        sanitizeKvValue("online_v1\r\n;&/", &sbuf),
    );
    try t.expect(!isSafeKvToken("serve.sh"));
    try t.expect(isSafeKvToken("mission_state"));

    const stop_reg =
        \\[[guest]]
        \\cid = 2
        \\name = "kv-1"
        \\status = "running"
        \\[[guest]]
        \\cid = 3
        \\name = "vault"
        \\confidential = true
        \\[[guest]]
        \\cid = 4
        \\name = "stw"
        \\steward = true
        \\[[guest]]
        \\cid = 5
        \\name = "stby"
        \\standby_root = true
        \\[[guest]]
        \\cid = 6
        \\name = "drv"
        \\trust = "trusted"
    ;
    try t.expectEqual(
        @as(?bool, null),
        isStopTargetPermitted(stop_reg, "none"),
    );
    try t.expectEqual(
        @as(?bool, true),
        isStopTargetPermitted(stop_reg, "kv-1"),
    );
    for ([_][]const u8{ "vault", "stw", "stby", "drv" }) |nm| {
        try t.expectEqual(
            @as(?bool, false),
            isStopTargetPermitted(stop_reg, nm),
        );
        try t.expect(!isChildControlTargetPermitted(stop_reg, nm));
    }

    const ro = prompt_mod.isReadOnlyElevatedDsxArgv;
    try t.expect(ro(&.{ "/usr/sbin/dsx", "tripwire", "check", "--json" }));
    try t.expect(ro(&.{ "/usr/bin/dsx", "tripwire", "events", "--json" }));
    try t.expect(ro(&.{ "/usr/sbin/dsx", "tripwire", "fim", "--check" }));
    try t.expect(ro(&.{ "/usr/sbin/dsx", "charter", "status", "--json" }));
    try t.expect(ro(&.{ "/usr/sbin/dsx", "swarm", "resources", "--json" }));
    try t.expect(!ro(&.{ "/usr/sbin/dsx", "tripwire", "fim", "--init" }));
    try t.expect(!ro(&.{ "/usr/sbin/dsx", "tripwire", "check", "--periodic" }));
    try t.expect(!ro(&.{ "/usr/sbin/dsx", "tripwire", "ids", "--scan" }));
    try t.expect(!ro(&.{ "/usr/sbin/dsx", "charter", "status", "--file" }));
    try t.expect(!ro(&.{ "/usr/sbin/dsx", "host", "poweroff" }));
    try t.expect(!ro(&.{ "/bin/sh", "-c", "id" }));
}
