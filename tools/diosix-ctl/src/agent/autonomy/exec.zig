// Shell-Free Argv Execution & Registered-Child HTTP KV Sync Primitive.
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

pub fn isShellBinaryPath(prog: []const u8) bool {
    const base = if (std.mem.lastIndexOfScalar(u8, prog, '/')) |s|
        prog[s + 1 ..]
    else
        prog;
    const ShellName = enum { sh, ash, dash, bash, zsh };
    return std.meta.stringToEnum(ShellName, base) != null;
}

pub fn validateArgvExec(
    argv: []const []const u8,
    cfg: *const cfg_mod.AgentConfig,
) bool {
    if (argv.len == 0 or argv.len >= MAX_ARGV_ITEMS) return false;
    const prog = argv[0];
    if (prog.len == 0 or prog[0] != '/') return false;
    if (isShellBinaryPath(prog)) return false;
    if (!cfg.isExecBinAllowed(prog)) return false;
    for (argv) |tok| {
        if (tok.len > 1536) return false;
        for (tok) |c| {
            if (c == 0) return false;
        }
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
    if (s.len == 0 or s.len > 128) return false;
    for (s) |c| {
        const ok = std.ascii.isAlphanumeric(c) or
            c == '_' or c == '.' or c == '-';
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

fn isWordChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '-';
}

fn containsCommandWord(haystack: []const u8, word: []const u8) bool {
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, haystack, pos, word)) |idx| {
        const left_ok = idx == 0 or !isWordChar(haystack[idx - 1]);
        const end = idx + word.len;
        const right_ok = end == haystack.len or !isWordChar(haystack[end]);
        if (left_ok and right_ok) return true;
        pos = idx + 1;
    }
    return false;
}

fn isSafeAssignmentRhsChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or
        c == '_' or c == '.' or c == '-' or c == '/';
}

fn isValidShellAssign(lhs: []const u8, rhs: []const u8) bool {
    if (std.mem.eql(u8, lhs, "PATH")) {
        if (!std.mem.startsWith(u8, rhs, "$PATH:")) return false;
        const tail = rhs["$PATH:".len..];
        if (tail.len == 0 or std.mem.indexOf(u8, tail, "..") != null) {
            return false;
        }
        for (tail) |c| {
            if (!isSafeAssignmentRhsChar(c) and c != ':') return false;
        }
        return true;
    }
    if (std.mem.eql(u8, lhs, "D")) {
        if (std.mem.eql(u8, rhs, "/var/lib/diosix-kv")) return true;
        if (!std.mem.startsWith(u8, rhs, "/tmp/") or
            rhs.len <= "/tmp/".len or
            std.mem.indexOf(u8, rhs, "..") != null)
        {
            return false;
        }
        for (rhs) |c| {
            if (!isSafeAssignmentRhsChar(c)) return false;
        }
        return true;
    }
    if (std.mem.eql(u8, lhs, "F")) {
        if (!std.mem.startsWith(u8, rhs, "$D/") or rhs.len <= "$D/".len) {
            return false;
        }
        for (rhs["$D/".len..]) |c| {
            if (!std.ascii.isAlphanumeric(c) and
                c != '_' and c != '.' and c != '-')
            {
                return false;
            }
        }
        return true;
    }
    return false;
}

fn isSafeDollarExpr(cmd: []const u8, idx: usize) ?usize {
    const rest = cmd[idx..];
    if (std.mem.startsWith(u8, rest, "$(cat $F)")) return "$(cat $F)".len;
    if (std.mem.startsWith(u8, rest, "$PATH")) {
        const next_idx = idx + "$PATH".len;
        if (next_idx == cmd.len) return "$PATH".len;
        const n = cmd[next_idx];
        if (n == ':' or n == ';' or n == ' ' or n == '&' or
            n == '|' or n == ')' or n == '\n')
        {
            return "$PATH".len;
        }
        return null;
    }
    if (std.mem.startsWith(u8, rest, "$D")) {
        const next_idx = idx + 2;
        if (next_idx == cmd.len) return 2;
        const n = cmd[next_idx];
        if (n == '/' or n == ';' or n == ' ' or n == '&' or
            n == '|' or n == ')' or n == '\n')
        {
            return 2;
        }
        return null;
    }
    if (std.mem.startsWith(u8, rest, "$F") or
        std.mem.startsWith(u8, rest, "$!"))
    {
        const next_idx = idx + 2;
        if (next_idx == cmd.len) return 2;
        const n = cmd[next_idx];
        if (n == ';' or n == ' ' or n == '&' or n == '|' or
            n == ')' or n == '\n')
        {
            return 2;
        }
        return null;
    }
    return null;
}

fn isDelimByte(c: u8) bool {
    return c == ' ' or c == '\t' or c == ';' or c == '&' or
        c == '|' or c == '(' or c == '\n';
}

fn isTokenEndByte(c: u8) bool {
    return isDelimByte(c) or c == ')' or c == '\'' or c == '"';
}

fn validateShellTokensAndVars(cmd: []const u8) bool {
    var seen_f = false;
    var in_sq = false;
    var i: usize = 0;
    while (i < cmd.len) {
        const c = cmd[i];
        if (c == '\'') {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if (in_sq) {
            i += 1;
            continue;
        }
        if (c == '\r') return false;
        if (c == '$') {
            if (std.mem.startsWith(u8, cmd[i..], "$(cat $F)") or
                std.mem.startsWith(u8, cmd[i..], "$F"))
            {
                if (!seen_f) return false;
            }
            const step = isSafeDollarExpr(cmd, i) orelse return false;
            i += step;
            continue;
        }
        if ((i == 0 or isDelimByte(cmd[i - 1])) and
            (std.ascii.isAlphabetic(c) or c == '_'))
        {
            var j = i + 1;
            while (j < cmd.len and
                (std.ascii.isAlphanumeric(cmd[j]) or cmd[j] == '_')) : (j += 1)
            {}
            if (j < cmd.len and cmd[j] == '=') {
                var k = j + 1;
                while (k < cmd.len and !isTokenEndByte(cmd[k])) : (k += 1) {}
                const lhs = cmd[i..j];
                const rhs = cmd[j + 1 .. k];
                if (!isValidShellAssign(lhs, rhs)) return false;
                if (std.mem.eql(u8, lhs, "F")) seen_f = true;
            }
        }
        i += 1;
    }
    return !in_sq;
}

/// Validates autonomous child SSH command payloads against pivot/tamper gates.
pub fn isSafeChildSshCmd(cmd: []const u8) bool {
    if (cmd.len == 0 or cmd.len > 1536) return false;
    for (cmd) |c| {
        if (c == 0 or c == '`') return false;
    }
    const denied_paths = [_][]const u8{
        "/dev/diosix", "/etc/diosix",     "/var/lib/diosix/",
        ".ssh",        "authorized_keys", "id_management",
        "dropbear",    "known_hosts",     "/etc/shadow",
        "/etc/passwd",
    };
    for (denied_paths) |pat| {
        if (std.mem.indexOf(u8, cmd, pat) != null) return false;
    }
    const denied_bins = [_][]const u8{
        "ssh",        "dbclient", "scp",  "sftp", "rsync",   "dsx",
        "diosix-ctl", "doas",     "sudo", "su",   "setpriv", "eval",
        "export",
    };
    for (denied_bins) |bin| {
        if (containsCommandWord(cmd, bin)) return false;
    }
    return validateShellTokensAndVars(cmd);
}

pub fn isProtectedGuestEntry(e: registry.GuestRegistryEntry) bool {
    return e.confidential or e.steward or e.standby_root or
        std.mem.eql(u8, e.trust, "trusted");
}

/// Returns true only when `tgt` is a live, unprotected workload VM.
pub fn isSshTargetPermitted(reg_text: []const u8, tgt: []const u8) bool {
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

test "agent/autonomy/exec: rejects shells and validates allowlisted argv" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();

    try t.expect(validateArgvExec(&.{ "/usr/sbin/dsx", "list" }, &cfg));
    try t.expect(!validateArgvExec(&.{ "/bin/sh", "-c", "id" }, &cfg));
    try t.expect(!validateArgvExec(&.{ "/bin/ash", "-c", "id" }, &cfg));
    try t.expect(!validateArgvExec(&.{ "dsx", "list" }, &cfg));
    try t.expect(!validateArgvExec(&.{"/usr/bin/python3"}, &cfg));

    var sbuf: [64]u8 = undefined;
    try t.expectEqualStrings(
        "online_v1",
        sanitizeKvValue("online_v1\r\n;&/", &sbuf),
    );

    const policy = @import("../llm/policy.zig");
    try t.expect(isSafeChildSshCmd(policy.KV_SETUP_CMD));
    try t.expect(
        !isSafeChildSshCmd("K=authorized_keys; echo key >> ~/.ssh/$K"),
    );
    try t.expect(!isSafeChildSshCmd("echo $(id)"));
    try t.expect(!isSafeChildSshCmd("echo ${HOME}"));
    try t.expect(!isSafeChildSshCmd("doas sh -c id"));
    try t.expect(
        !isSafeChildSshCmd("cat /var/lib/diosix/keys/id_management"),
    );
    try t.expect(isSafeChildSshCmd(
        "D=/tmp/c; printf 'HTTP/1.0 200 OK\r\n\r\nOK\n' > $D/r.http",
    ));
    try t.expect(!isSafeChildSshCmd("mkdir -p /tmp/a\rid"));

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
        try t.expect(!isSshTargetPermitted(stop_reg, nm));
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
