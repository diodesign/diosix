// Shell-Free Argv Execution & Registered-Child HTTP KV Sync Primitive.
//
// Inner-VM SSH (`isSafeChildSshCmd`) has been removed (DSX-016).
// `validateArgvExec` enforces strict binary allowlisting plus read-only
// argument policy for `dsx` invocations (DSX-096).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const broker = @import("../broker.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const registry = @import("../../registry.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const vsock_ctrl = @import("../vsock_ctrl.zig");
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

/// Strictly restricts `run_cmd` `dsx` invocations to the canonical read-only
/// classifier in `broker.inspect.classify` (DSX-096 / GAP-102).
pub fn isAllowedReadOnlyDsxRunArgv(argv: []const []const u8) bool {
    if (argv.len < 2 or !isDsxBinaryPath(argv[0])) return false;
    return broker.inspect.classify(argv[1..]) != null;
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

    if (isDsxBinaryPath(argv_slice[0]) and !builtin.is_test and
        linux.geteuid() != 0)
    {
        if (broker.inspect.classify(argv_slice[1..]) == .needs_root) {
            if (broker.client.isSocketPresent()) {
                return broker.client.inspectDsx(allocator, argv_slice[1..]);
            }
        }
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

pub fn parseKvTokenFromCtrlJsonAlloc(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
) ?[]u8 {
    const Resp = struct {
        ok: bool = false,
        kv_token: []const u8 = "",
    };
    const p = std.json.parseFromSlice(Resp, allocator, raw_json, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch return null;
    defer p.deinit();
    if (!p.value.ok or p.value.kv_token.len < 16 or
        !isSafeKvToken(p.value.kv_token)) return null;
    return allocator.dupe(u8, p.value.kv_token) catch null;
}

fn queryChildCtrlRawAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    vm_name: []const u8,
    ctrl_op: []const u8,
) ?[]u8 {
    if (!builtin.is_test and linux.geteuid() != 0) {
        var res = broker.client.childCtrl(allocator, vm_name, ctrl_op, "");
        defer {
            if (res.stdout.len > 0) std.crypto.secureZero(u8, res.stdout);
            res.deinit(allocator);
        }
        if (!res.ok) return null;
        return allocator.dupe(u8, res.stdout) catch null;
    }
    const op = std.meta.stringToEnum(vsock_ctrl.CtrlOp, ctrl_op) orelse
        return null;
    const cid = vsock_ctrl.resolvePermittedChildCid(client, vm_name) catch
        return null;
    return vsock_ctrl.sendChildCtrlRpcToCid(
        allocator,
        client,
        cid,
        .{ .op = op },
    ) catch null;
}

fn fetchChildKvTokenAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    vm_name: []const u8,
) ?[]u8 {
    for ([_][]const u8{ "status", "kv_start" }) |op_s| {
        const raw = queryChildCtrlRawAlloc(
            allocator,
            client,
            vm_name,
            op_s,
        ) orelse continue;
        defer {
            std.crypto.secureZero(u8, raw);
            allocator.free(raw);
        }
        if (parseKvTokenFromCtrlJsonAlloc(allocator, raw)) |tok| return tok;
    }
    return null;
}

/// Sends an authenticated `POST` to a child KV service with
/// `X-Diosix-Kv-Token` (GAP-122).
pub fn httpPostKvWithToken(
    allocator: std.mem.Allocator,
    ip_be: u32,
    port: u16,
    path: []const u8,
    token: []const u8,
    max_resp: usize,
) !net_http.HttpResponse {
    if (path.len == 0 or net_http.hasControlOrWhitespace(path) or
        token.len == 0 or net_http.hasControlOrCrlf(token))
    {
        return error.InvalidHttpHeader;
    }
    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return error.SocketFailed;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 15);
    var addr: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = ip_be,
        .zero = @splat(0),
    };
    const cs: isize = @bitCast(
        linux.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)),
    );
    if (cs < 0) return error.ConnectFailed;

    var host_buf: [16]u8 = undefined;
    const host_ip = net_http.formatIpv4(ip_be, &host_buf);
    const req_hdr = try allocator.print(
        "POST {s} HTTP/1.1\r\nHost: {s}:{d}\r\nX-Diosix-Kv-Token: {s}\r\n" ++
            "Content-Length: 0\r\nConnection: close\r\n\r\n",
        .{ path, host_ip, port, token },
    );
    defer {
        std.crypto.secureZero(u8, req_hdr);
        allocator.free(req_hdr);
    }
    try net_http.writeAllFd(fd, req_hdr);

    const frame = net_http.readHttpFrame(
        allocator,
        fd,
        max_resp,
        false,
        15,
        15,
    ) catch |e| return if (e == error.InvalidHttpRequest)
        error.InvalidHttpResponse
    else
        e;
    defer allocator.free(frame.buf);
    const st = try net_http.parseHttpStatusLine(frame.buf[0..frame.hdr_end]);
    const raw_body = frame.buf[frame.hdr_end + 4 ..];
    const end_idx: usize = if (frame.content_len_opt) |cl| blk: {
        if (raw_body.len < cl) return error.TruncatedHttpBody;
        break :blk cl;
    } else blk: {
        if (raw_body.len > max_resp) return error.ResponseTooLarge;
        break :blk raw_body.len;
    };
    return .{
        .status = st,
        .body = try allocator.dupe(u8, raw_body[0..end_idx]),
    };
}

pub fn runSyncHttp(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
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

    const kv_tok = fetchChildKvTokenAlloc(allocator, client, to_vm) orelse
        return false;
    defer {
        std.crypto.secureZero(u8, kv_tok);
        allocator.free(kv_tok);
    }

    const put_path = allocator.print(
        "/kv?key={s}&val={s}",
        .{ key, val },
    ) catch return false;
    defer allocator.free(put_path);
    const put_resp = httpPostKvWithToken(
        allocator,
        to_ip,
        port,
        put_path,
        kv_tok,
        MAX_KV_VAL_BYTES,
    ) catch return false;
    defer put_resp.deinit(allocator);
    return put_resp.status < 400;
}

pub const isProtectedGuestEntry = registry.isProtectedGuestEntry;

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
        "[[guest]]\ncid = 2\nname = \"kv-1\"\nstatus = \"running\"\n" ++
        "[[guest]]\ncid = 3\nname = \"vault\"\nconfidential = true\n" ++
        "[[guest]]\ncid = 4\nname = \"stw\"\nsteward = true\n" ++
        "[[guest]]\ncid = 5\nname = \"stby\"\nstandby_root = true\n" ++
        "[[guest]]\ncid = 6\nname = \"drv\"\ntrust = \"trusted\"\n";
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

    // GAP-122: kv_token parsing and authenticated POST header validation.
    const tok_ok = parseKvTokenFromCtrlJsonAlloc(
        t.allocator,
        "{\"ok\":true,\"op\":\"kv_start\"," ++
            "\"kv_token\":\"0123456789abcdef0123456789abcdef\"}\n",
    ).?;
    defer t.allocator.free(tok_ok);
    try t.expectEqualStrings("0123456789abcdef0123456789abcdef", tok_ok);
    try t.expect(parseKvTokenFromCtrlJsonAlloc(
        t.allocator,
        "{\"ok\":false,\"kv_token\":\"0123456789abcdef0123456789abcdef\"}",
    ) == null);
    try t.expectError(
        error.InvalidHttpHeader,
        httpPostKvWithToken(t.allocator, 0x0100007f, 8088, "/kv", "", 1024),
    );
}
