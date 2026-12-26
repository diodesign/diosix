// Isolated Native Policy KV HTTP Service (Zero-Shell, Confined Data Dir).
//
// Replaces the legacy BusyBox shell script (`KV_SERVE_B64` / `serve.sh`) with
// an in-process, symlink-safe HTTP KV handler that stores data strictly inside
// `/var/lib/diosix-kv/data/`, rejects `.` / `..` / path traversal keys, and
// authorizes writes strictly from the parent VM IP or root token.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const actions_fs = @import("autonomy/actions/fs.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const skills = @import("skills.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");

const MAX_KV_REQ_BYTES: usize = 4096;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VAL_LEN: usize = 256;
const DEFAULT_KV_PORT: u16 = 8088;
const MAX_IPT_FLUSH_TRIES: usize = 8;

pub const KvBindTarget = struct {
    ip_be: u32,
    dev: ?[:0]const u8,
};

/// Resolves a non-wildcard bind address for the KV daemon: binds to `eth0`
/// when present, or loopback `127.0.0.1` otherwise (never `0.0.0.0`, DSX-054).
pub fn resolveKvBindTarget(eth0_ip_opt: ?u32, lo_ip: u32) KvBindTarget {
    if (eth0_ip_opt) |ip| {
        if (ip != 0) return .{ .ip_be = ip, .dev = "eth0" };
    }
    return .{ .ip_be = lo_ip, .dev = "lo" };
}

/// Authorizes incoming KV TCP peers strictly to the parent gateway IP (or
/// loopback only when no parent exists, DSX-054).
pub fn isAuthorizedKvPeer(
    peer_ip_be: u32,
    parent_ip_be: u32,
    lo_ip: u32,
) bool {
    if (peer_ip_be == 0) return false;
    if (parent_ip_be != 0) return peer_ip_be == parent_ip_be;
    return lo_ip != 0 and peer_ip_be == lo_ip;
}

fn writeKvText(cfd: i32, st: u16, rsn: []const u8, body: []const u8) void {
    net_http.writeHttpResponse(cfd, st, rsn, "text/plain", body) catch {};
}

fn getPeerIpv4(cfd: i32) u32 {
    var psa: linux.sockaddr.in = undefined;
    var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    const rc: isize = @bitCast(linux.getpeername(cfd, @ptrCast(&psa), &plen));
    if (rc < 0 or plen < @sizeOf(linux.sockaddr.in)) return 0;
    if (psa.family != linux.AF.INET) return 0;
    return psa.addr;
}

fn syncKvParentFirewallRule(parent_ip_be: u32, port: u16, insert: bool) void {
    if (builtin.is_test or parent_ip_be == 0 or linux.geteuid() != 0) return;
    const ipt_bin = sysconfig.resolveFirstBin(&.{
        sysconfig.IPTABLES_LOCAL_BIN,
        sysconfig.IPTABLES_BIN,
        sysconfig.IPTABLES_SBIN,
    });
    var ip_buf: [16]u8 = undefined;
    const ip_s = net_http.formatIpv4(parent_ip_be, &ip_buf);
    var ip_zbuf: [20]u8 = undefined;
    const ip_z = common.toPathZ(ip_s, &ip_zbuf) orelse return;
    var port_zbuf: [8]u8 = undefined;
    const port_z = std.fmt.bufPrintSentinel(
        &port_zbuf,
        "{d}",
        .{port},
        0,
    ) catch return;

    const del_argv = [_:null]?[*:0]const u8{
        ipt_bin.ptr, "-D",     "INPUT",  "-i",  "eth0",
        "-s",        ip_z.ptr, "-p",     "tcp", "--dport",
        port_z.ptr,  "-j",     "ACCEPT", null,
    };
    var tries: usize = 0;
    while (tries < MAX_IPT_FLUSH_TRIES) : (tries += 1) {
        if (common.runSubprocess(&del_argv) != 0) break;
    }
    if (!insert) return;
    const ins_argv = [_:null]?[*:0]const u8{
        ipt_bin.ptr, "-I",     "INPUT",   "1",
        "-i",        "eth0",   "-s",      ip_z.ptr,
        "-p",        "tcp",    "--dport", port_z.ptr,
        "-j",        "ACCEPT", null,
    };
    _ = common.runSubprocess(&ins_argv);
}

/// Strictly allows `[A-Za-z0-9_-]` (1..64 bytes); rejects `.` / `..` / `/`
/// so executable filenames like `serve.sh` or traversal paths are impossible.
pub fn isSafeKvKey(key: []const u8) bool {
    if (key.len == 0 or key.len > MAX_KV_KEY_LEN) return false;
    for (key) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

pub fn isSafeKvValue(val: []const u8) bool {
    if (val.len == 0 or val.len > MAX_KV_VAL_LEN) return false;
    for (val) |c| {
        const ok = std.ascii.isAlphanumeric(c) or
            c == '_' or c == '.' or c == '-';
        if (!ok) return false;
    }
    return true;
}

fn extractQueryParam(query: []const u8, name: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], name)) return pair[eq + 1 ..];
    }
    return null;
}

fn extractHeaderVal(headers: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = common.trimWhitespace(line[0..colon]);
        if (std.ascii.eqlIgnoreCase(k, name)) {
            return common.trimWhitespace(line[colon + 1 ..]);
        }
    }
    return null;
}

fn constTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= (x ^ y);
    return diff == 0;
}

fn writeConfinedKvValue(
    data_dir: []const u8,
    key: []const u8,
    val: []const u8,
) !void {
    common.ensureDirRecursive(data_dir);
    const dfd = try skills.openDirNoFollow(linux.AT.FDCWD, data_dir);
    defer _ = linux.close(dfd);
    var line_buf: [MAX_KV_VAL_LEN + 2]u8 = undefined;
    const payload = std.fmt.bufPrint(&line_buf, "{s}\n", .{val}) catch
        return error.WriteFailed;
    try actions_fs.writeConfinedUnderDirNoFollow(dfd, key, payload);
}

fn readConfinedKvValueAlloc(
    allocator: std.mem.Allocator,
    data_dir: []const u8,
    key: []const u8,
) !?[]u8 {
    const dfd = skills.openDirNoFollow(linux.AT.FDCWD, data_dir) catch
        return null;
    defer _ = linux.close(dfd);
    return skills.readRegularFileNoFollow(
        allocator,
        dfd,
        key,
        MAX_KV_VAL_LEN + 16,
    ) catch |err| switch (err) {
        error.FileNotFound => null,
        else => err,
    };
}

/// Handles one KV HTTP request on `cfd`. State mutations require `POST` or
/// `PUT` AND a matching `X-Diosix-Kv-Token` header even from `parent_ip`
/// (GAP-122); state-mutating `GET ?key=...&val=...` is unconditionally denied.
pub fn handleKvHttpClient(
    allocator: std.mem.Allocator,
    cfd: i32,
    data_dir: []const u8,
    peer_write_ok: bool,
    token_opt: ?[]const u8,
) void {
    _ = peer_write_ok;
    const req = net_http.readHttpRequest(
        allocator,
        cfd,
        MAX_KV_REQ_BYTES,
    ) catch return writeKvText(cfd, 400, "Bad Request", "malformed_http\n");
    defer req.deinit(allocator);

    const is_get = std.mem.eql(u8, req.method, "GET");
    const is_write_method = std.mem.eql(u8, req.method, "POST") or
        std.mem.eql(u8, req.method, "PUT");
    if (!is_get and !is_write_method) {
        return writeKvText(
            cfd,
            405,
            "Method Not Allowed",
            "method_not_allowed\n",
        );
    }

    const key = extractQueryParam(req.query, "key") orelse "default";
    if (!isSafeKvKey(key)) {
        return writeKvText(cfd, 400, "Bad Request", "invalid_key\n");
    }

    const query_val = extractQueryParam(req.query, "val");
    if (is_get and query_val != null) {
        return writeKvText(cfd, 405, "Method Not Allowed", "use_post_or_put\n");
    }
    if (is_write_method) {
        const hdr_tok = extractHeaderVal(
            req.headersSlice(),
            "X-Diosix-Kv-Token",
        ) orelse "";
        const tok = token_opt orelse "";
        if (tok.len == 0 or !constTimeEql(tok, hdr_tok)) {
            return writeKvText(cfd, 403, "Forbidden", "unauthorized_write\n");
        }
        const val = query_val orelse common.trimWhitespace(req.body);
        if (!isSafeKvValue(val)) {
            return writeKvText(cfd, 400, "Bad Request", "invalid_value\n");
        }
        writeConfinedKvValue(data_dir, key, val) catch {
            return writeKvText(
                cfd,
                500,
                "Internal Server Error",
                "write_failed\n",
            );
        };
        var ok_buf: [MAX_KV_VAL_LEN + 8]u8 = undefined;
        const ok_s = std.fmt.bufPrint(&ok_buf, "OK:{s}\n", .{val}) catch
            "OK\n";
        return writeKvText(cfd, 200, "OK", ok_s);
    }

    const val_opt = readConfinedKvValueAlloc(allocator, data_dir, key) catch {
        return writeKvText(cfd, 403, "Forbidden", "read_blocked\n");
    };
    if (val_opt) |v| {
        defer allocator.free(v);
        writeKvText(cfd, 200, "OK", v);
    } else {
        writeKvText(cfd, 200, "OK", "NOT_FOUND\n");
    }
}

pub fn ensureKvTokenAlloc(allocator: std.mem.Allocator) ?[]u8 {
    if (common.readBinaryFile(sysconfig.KV_TOKEN_PATH, 128)) |raw| {
        defer common.zeroAndUnmapBinaryFile(raw);
        const trimmed = common.trimWhitespace(raw);
        if (trimmed.len >= 32) return allocator.dupe(u8, trimmed) catch null;
    } else |_| {}
    var rnd: [16]u8 = undefined;
    common.generateEntropyBytes(&rnd) catch return null;
    defer std.crypto.secureZero(u8, &rnd);
    var hex: [32]u8 = undefined;
    _ = common.bytesToHex(&rnd, &hex);
    common.ensureParentDir(sysconfig.KV_TOKEN_PATH);
    common.writePrivateFile(sysconfig.KV_TOKEN_PATH, &hex) catch return null;
    return allocator.dupe(u8, &hex) catch null;
}

pub fn stopKvServerDaemon() bool {
    var client = api.DiosixClient.init();
    defer client.deinit();
    const parent_ip = net_http.resolveParentIpv4(&client);
    syncKvParentFirewallRule(parent_ip, DEFAULT_KV_PORT, false);

    const pid = net_http.isPidFileRunning(sysconfig.KV_PID_PATH) orelse
        return false;
    _ = linux.kill(pid, linux.SIG.TERM);
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.KV_PID_PATH, &pbuf)) |pz| {
        _ = linux.unlink(pz.ptr);
    }
    return true;
}

pub fn startKvServerDaemon(port_opt: ?u16) !void {
    const port = port_opt orelse DEFAULT_KV_PORT;
    if (net_http.isPidFileRunning(sysconfig.KV_PID_PATH) != null) return;
    common.ensureDirRecursive(sysconfig.KV_DATA_DIR);

    var pre_client = api.DiosixClient.init();
    defer pre_client.deinit();
    const parent_ip = net_http.resolveParentIpv4(&pre_client);
    const lo_ip = ssh.parseIpv4("127.0.0.1") orelse 0;
    const bind_t = resolveKvBindTarget(
        net_http.peer.queryIfaceIpv4("eth0"),
        lo_ip,
    );
    const lfd = try net_http.peer.bindTcpOnAddr(port, bind_t.ip_be, bind_t.dev);
    syncKvParentFirewallRule(parent_ip, port, true);

    const allocator = std.heap.page_allocator;
    const tok_opt = ensureKvTokenAlloc(allocator);
    defer if (tok_opt) |tok| {
        std.crypto.secureZero(u8, tok);
        allocator.free(tok);
    };

    const is_child = net_http.daemonizeServer(
        lfd,
        sysconfig.KV_PID_PATH,
        sysconfig.KV_LOG_PATH,
    ) catch |err| {
        _ = linux.close(lfd);
        return err;
    };
    if (!is_child) return;
    defer _ = linux.close(lfd);

    while (true) {
        const cfd_s: isize = @bitCast(
            linux.accept4(lfd, null, null, linux.SOCK.CLOEXEC),
        );
        if (cfd_s < 0) continue;
        const cfd: i32 = @intCast(cfd_s);
        defer _ = linux.close(cfd);
        net_http.setSocketTimeouts(cfd, 5);
        const peer_ip = getPeerIpv4(cfd);
        if (!isAuthorizedKvPeer(peer_ip, parent_ip, lo_ip)) {
            writeKvText(cfd, 403, "Forbidden", "unauthorized_peer\n");
            continue;
        }
        handleKvHttpClient(
            allocator,
            cfd,
            sysconfig.KV_DATA_DIR,
            parent_ip != 0 and peer_ip == parent_ip,
            tok_opt,
        );
    }
}

fn runKvRoundtripTest(
    allocator: std.mem.Allocator,
    data_dir: []const u8,
    raw_req: []const u8,
    peer_write_ok: bool,
    tok_opt: ?[]const u8,
) ![]u8 {
    var pair: [2]i32 = undefined;
    const rc: isize = @bitCast(linux.socketpair(
        linux.AF.UNIX,
        linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
        0,
        &pair,
    ));
    if (rc < 0) return error.SocketFailed;
    defer {
        _ = linux.close(pair[0]);
        _ = linux.close(pair[1]);
    }
    try net_http.writeAllFd(pair[1], raw_req);
    _ = linux.shutdown(pair[1], linux.SHUT.WR);
    handleKvHttpClient(allocator, pair[0], data_dir, peer_write_ok, tok_opt);
    var buf: [512]u8 = undefined;
    const n: isize = @bitCast(linux.read(pair[1], &buf, buf.len));
    if (n <= 0) return error.ReadFailed;
    return allocator.dupe(u8, buf[0..@intCast(n)]);
}

fn expectKvResp(
    data_dir: []const u8,
    raw_req: []const u8,
    peer_ok: bool,
    tok_opt: ?[]const u8,
    needle: []const u8,
) !void {
    const resp = try runKvRoundtripTest(
        std.testing.allocator,
        data_dir,
        raw_req,
        peer_ok,
        tok_opt,
    );
    defer std.testing.allocator.free(resp);
    try std.testing.expect(std.mem.indexOf(u8, resp, needle) != null);
}

test "agent/kv_service: blocks serve.sh overwrite, traversal, unauth writes" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const root = ".zig-cache/test-kv-service";
    const data_dir = root ++ "/data";
    common.ensureDirRecursive(data_dir);
    defer @import("../charter/bundle/reader.zig").unlinkTree(root);

    try t.expect(isSafeKvKey("mission_state"));
    try t.expect(isSafeKvKey("kv-1_val"));
    try t.expect(!isSafeKvKey("serve.sh"));
    try t.expect(!isSafeKvKey("."));
    try t.expect(!isSafeKvKey(".."));
    try t.expect(!isSafeKvKey("../escape"));

    // DSX-054 / GAP-122: reject state-mutating GET even from parent_ip,
    // require POST/PUT + valid X-Diosix-Kv-Token, and block serve.sh/symlinks.
    const tok = "secret-token-value";
    try expectKvResp(
        data_dir,
        "POST /?key=serve.sh&val=id HTTP/1.1\r\nHost: kv\r\n" ++
            "X-Diosix-Kv-Token: secret-token-value\r\n\r\n",
        true,
        tok,
        "400 Bad Request",
    );
    try expectKvResp(
        data_dir,
        "GET /kv?key=mission_state&val=pwn HTTP/1.1\r\nHost: kv\r\n" ++
            "X-Diosix-Kv-Token: secret-token-value\r\n\r\n",
        true,
        tok,
        "405 Method Not Allowed",
    );
    try expectKvResp(
        data_dir,
        "POST /kv?key=mission_state&val=pwn HTTP/1.1\r\nHost: kv\r\n\r\n",
        true,
        tok,
        "403 Forbidden",
    );
    try expectKvResp(
        data_dir,
        "POST /kv?key=mission_state&val=online_v1 HTTP/1.1\r\nHost: kv\r\n" ++
            "X-Diosix-Kv-Token: secret-token-value\r\n\r\n",
        true,
        tok,
        "OK:online_v1",
    );
    try expectKvResp(
        data_dir,
        "PUT /kv?key=mission_state&val=online_v2 HTTP/1.1\r\nHost: kv\r\n" ++
            "X-Diosix-Kv-Token: secret-token-value\r\n\r\n",
        false,
        tok,
        "OK:online_v2",
    );
    try expectKvResp(
        data_dir,
        "GET /kv?key=mission_state HTTP/1.1\r\nHost: kv\r\n\r\n",
        false,
        tok,
        "online_v2",
    );
    _ = linux.symlink("/etc/passwd", data_dir ++ "/sym_key");
    try expectKvResp(
        data_dir,
        "POST /kv?key=sym_key&val=abc HTTP/1.1\r\nHost: kv\r\n" ++
            "X-Diosix-Kv-Token: secret-token-value\r\n\r\n",
        true,
        tok,
        "500 ",
    );

    // DSX-054: non-wildcard bind selection & strict parent peer authorization.
    const lo_ip = ssh.parseIpv4("127.0.0.1").?;
    const eth0_ip = ssh.parseIpv4("10.0.3.2").?;
    const parent_ip = ssh.parseIpv4("10.0.3.1").?;
    const sibling_ip = ssh.parseIpv4("10.0.3.3").?;
    const b_eth = resolveKvBindTarget(eth0_ip, lo_ip);
    try t.expectEqual(eth0_ip, b_eth.ip_be);
    try t.expectEqualStrings("eth0", b_eth.dev.?);
    const b_lo = resolveKvBindTarget(null, lo_ip);
    try t.expectEqual(lo_ip, b_lo.ip_be);
    try t.expect(b_lo.ip_be != 0);
    try t.expect(isAuthorizedKvPeer(parent_ip, parent_ip, lo_ip));
    try t.expect(!isAuthorizedKvPeer(sibling_ip, parent_ip, lo_ip));
    try t.expect(!isAuthorizedKvPeer(lo_ip, parent_ip, lo_ip));
    try t.expect(!isAuthorizedKvPeer(0, parent_ip, lo_ip));
    try t.expect(isAuthorizedKvPeer(lo_ip, 0, lo_ip));
    try t.expect(!isAuthorizedKvPeer(sibling_ip, 0, lo_ip));
}
