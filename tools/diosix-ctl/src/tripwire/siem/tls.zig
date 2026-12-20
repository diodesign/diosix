// TLS 1.3 Webhook & RFC 5425 Syslog Transports for SIEM Export.
//
// Avoids BusyBox `wget` GNU-flag breakage by preferring `curl`, then verified
// GNU `wget`, then `openssl s_client -tls1_3` piped over stdin/stdout.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const models_validate = @import("../../agent/admin/models/validate.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");

const OPENSSL_BINS = [_][:0]const u8{
    "/usr/bin/openssl", "/bin/openssl", "/usr/local/bin/openssl",
};
pub const TLS_CMD_TIMEOUT_MS: i64 = 15_000;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));
const E_AGAIN: isize = -@as(isize, @backingInt(linux.E.AGAIN));

fn isBusyBoxSymlink(path: [:0]const u8) bool {
    var target: [256]u8 = undefined;
    const rc: isize = @bitCast(linux.readlink(path.ptr, &target, target.len));
    return rc > 0 and
        std.mem.indexOf(u8, target[0..@intCast(rc)], "busybox") != null;
}

fn findNonBusyboxBin(cands: []const [:0]const u8) ?[:0]const u8 {
    for (cands) |c| {
        if (common.fileExistsPath(c.ptr) and !isBusyBoxSymlink(c)) return c;
    }
    return null;
}

fn setFdNonBlocking(fd: i32) void {
    const cur: isize = @bitCast(linux.fcntl(fd, linux.F.GETFL, 0));
    if (cur < 0) return;
    const nb: usize = @as(u32, @bitCast(linux.O{ .NONBLOCK = true }));
    _ = linux.fcntl(fd, linux.F.SETFL, @as(usize, @intCast(cur)) | nb);
}

fn closeFdSlot(slot: *i32) void {
    if (slot.* >= 0) {
        _ = linux.close(slot.*);
        slot.* = -1;
    }
}

fn dup2Close(src: i32, dst: i32) void {
    _ = linux.dup2(src, dst);
    if (src > 2) _ = linux.close(src);
}

const TlsPeerSpec = struct {
    is_ip: bool,
    needs_brackets: bool = false,
    verify_val: []const u8,
};

fn classifyTlsPeer(host: []const u8) !TlsPeerSpec {
    if (host.len == 0 or host[0] == '-' or net_http.hasControlOrCrlf(host))
        return error.InvalidSinkUrl;
    if (host[0] == '[') {
        if (host.len < 3 or host[host.len - 1] != ']')
            return error.InvalidSinkUrl;
        const bare = host[1 .. host.len - 1];
        if (models_validate.parseIpv6Bytes(bare) == null)
            return error.InvalidSinkUrl;
        return .{ .is_ip = true, .verify_val = bare };
    }
    if (ssh.parseIpv4(host) != null)
        return .{ .is_ip = true, .verify_val = host };
    if (std.mem.indexOfScalar(u8, host, ':') != null) {
        if (models_validate.parseIpv6Bytes(host) == null)
            return error.InvalidSinkUrl;
        return .{ .is_ip = true, .needs_brackets = true, .verify_val = host };
    }
    for (host) |c| {
        if (c <= 0x20 or c >= 0x7f or c == '[' or c == ']' or c == '/')
            return error.InvalidSinkUrl;
    }
    return .{ .is_ip = false, .verify_val = host };
}

pub const OpenSslArgv = struct {
    conn_z: [:0]u8,
    verify_z: [:0]u8,
    argv: [16:null]?[*:0]const u8 = @splat(null),
    len: usize = 0,

    pub fn deinit(self: *OpenSslArgv, a: std.mem.Allocator) void {
        a.free(self.conn_z);
        a.free(self.verify_z);
    }

    pub fn slice(self: *const OpenSslArgv) [*:null]const ?[*:0]const u8 {
        return &self.argv;
    }

    fn push(self: *OpenSslArgv, items: []const [*:0]const u8) void {
        for (items) |it| {
            self.argv[self.len] = it;
            self.len += 1;
        }
    }
};

/// Builds `openssl s_client` argv with strict TLS 1.3 and SAN hostname or IP
/// verification (`-verify_hostname` / `-verify_ip`, RFC 6066 SNI only on DNS).
pub fn buildOpenSslClientArgs(
    alloc: std.mem.Allocator,
    bin: [:0]const u8,
    host: []const u8,
    port: u16,
    ign_eof: bool,
) !OpenSslArgv {
    const peer = try classifyTlsPeer(host);
    const conn_z = if (peer.needs_brackets)
        try alloc.printSentinel("[{s}]:{d}", .{ host, port }, 0)
    else
        try alloc.printSentinel("{s}:{d}", .{ host, port }, 0);
    errdefer alloc.free(conn_z);
    const verify_z = try alloc.printSentinel("{s}", .{peer.verify_val}, 0);
    errdefer alloc.free(verify_z);

    var res = OpenSslArgv{ .conn_z = conn_z, .verify_z = verify_z };
    res.push(&.{ bin.ptr, "s_client", "-quiet" });
    if (ign_eof) res.push(&.{"-ign_eof"});
    res.push(&.{ "-verify_return_error", "-tls1_3", "-connect", conn_z.ptr });
    if (peer.is_ip) {
        res.push(&.{ "-verify_ip", verify_z.ptr });
    } else {
        res.push(&.{
            "-verify_hostname", verify_z.ptr,
            "-servername",      verify_z.ptr,
        });
    }
    res.argv[res.len] = null;
    return res;
}

const MuxResult = struct {
    got: usize = 0,
    write_failed: bool = false,
    timed_out: bool = false,
};

fn muxPipesWithDeadline(
    in_fd: *i32,
    out_fd: *i32,
    stdin_data: []const u8,
    out_buf: ?[]u8,
    dl: i64,
) MuxResult {
    var r = MuxResult{};
    var wr: usize = 0;
    if (stdin_data.len == 0) closeFdSlot(in_fd);
    var discard: [1024]u8 = undefined;
    const wr_err = linux.POLL.ERR | linux.POLL.HUP | linux.POLL.NVAL;
    const rd_mask = linux.POLL.IN | wr_err;

    while (in_fd.* >= 0 or out_fd.* >= 0) {
        const rem_ms = dl - common.nowMonotonicMs();
        if (rem_ms <= 0) {
            r.timed_out = true;
            break;
        }
        var pfds = [2]linux.pollfd{
            .{ .fd = in_fd.*, .events = linux.POLL.OUT, .revents = 0 },
            .{ .fd = out_fd.*, .events = linux.POLL.IN, .revents = 0 },
        };
        const prc: isize = @bitCast(
            linux.poll(&pfds, 2, @intCast(@min(rem_ms, 500))),
        );
        if (prc <= 0) {
            if (prc == 0 or prc == E_INTR) continue;
            break;
        }
        if (in_fd.* >= 0) {
            if ((pfds[0].revents & wr_err) != 0) {
                r.write_failed = true;
                closeFdSlot(in_fd);
            } else if ((pfds[0].revents & linux.POLL.OUT) != 0) {
                const s = stdin_data[wr..];
                const wc: isize = @bitCast(linux.write(in_fd.*, s.ptr, s.len));
                if (wc > 0) {
                    wr += @intCast(wc);
                    if (wr >= stdin_data.len) closeFdSlot(in_fd);
                } else if (wc != E_INTR and wc != E_AGAIN) {
                    r.write_failed = true;
                    closeFdSlot(in_fd);
                }
            }
        }
        if (out_fd.* >= 0 and (pfds[1].revents & rd_mask) != 0) {
            const dst: []u8 = if (out_buf) |ob|
                (if (r.got < ob.len) ob[r.got..] else &discard)
            else
                &discard;
            const rc: isize = @bitCast(linux.read(out_fd.*, dst.ptr, dst.len));
            if (rc > 0) {
                if (out_buf) |ob| if (r.got < ob.len) {
                    r.got += @intCast(rc);
                };
            } else if (rc != E_INTR and rc != E_AGAIN) {
                closeFdSlot(out_fd);
            }
        }
    }
    return r;
}

/// Runs `argv` with `stdin_data` multiplexed over non-blocking `poll(2)` pipes
/// under a strict monotonic deadline, killing hung children via process-group
/// `SIGKILL` + `waitpid` so `TRIPWIRE_SIEM_LOCK_PATH` can never deadlock.
pub fn runPipedTlsCommandWithTimeout(
    argv: [*:null]const ?[*:0]const u8,
    stdin_data: []const u8,
    out_buf: ?[]u8,
    timeout_ms: i64,
) !usize {
    const sp_ign: linux.Sigaction = .{
        .handler = .{ .handler = linux.SIG.IGN },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.PIPE, &sp_ign, null);

    var in_p: [2]i32 = .{ -1, -1 };
    var out_p: [2]i32 = .{ -1, -1 };
    defer for ([4]*i32{ &in_p[0], &in_p[1], &out_p[0], &out_p[1] }) |s|
        closeFdSlot(s);
    const p1: isize = @bitCast(linux.pipe2(&in_p, .{ .CLOEXEC = true }));
    const p2: isize = @bitCast(linux.pipe2(&out_p, .{ .CLOEXEC = true }));
    if (p1 < 0 or p2 < 0) return error.PipeFailed;
    const pid_s: isize = @bitCast(linux.fork());
    if (pid_s < 0) return error.ForkFailed;
    if (pid_s == 0) {
        _ = linux.setpgid(0, 0);
        _ = linux.close(in_p[1]);
        _ = linux.close(out_p[0]);
        dup2Close(in_p[0], 0);
        dup2Close(out_p[1], 1);
        const dn: isize = @bitCast(
            linux.open(sysconfig.DEV_NULL_PATH, .{ .ACCMODE = .WRONLY }, 0),
        );
        if (dn >= 0) dup2Close(@intCast(dn), 2);
        const env = [_:null]?[*:0]const u8{null};
        _ = linux.execve(argv[0] orelse linux.exit_group(127), argv, &env);
        linux.exit_group(127);
    }
    const pid: linux.pid_t = @intCast(pid_s);
    _ = linux.setpgid(pid, pid);
    closeFdSlot(&in_p[0]);
    closeFdSlot(&out_p[1]);
    setFdNonBlocking(in_p[1]);
    setFdNonBlocking(out_p[0]);
    const dl = common.nowMonotonicMs() +| @max(@as(i64, 1), timeout_ms);
    var mux = muxPipesWithDeadline(
        &in_p[1],
        &out_p[0],
        stdin_data,
        out_buf,
        dl,
    );
    closeFdSlot(&in_p[1]);
    closeFdSlot(&out_p[0]);

    var status: i32 = 0;
    var reaped = false;
    while (!mux.timed_out) {
        const ws: isize = @bitCast(linux.waitpid(pid, &status, linux.W.NOHANG));
        if (ws == E_INTR) continue;
        if (ws != 0) {
            reaped = ws > 0;
            break;
        }
        const rem = dl - common.nowMonotonicMs();
        if (rem <= 0) {
            mux.timed_out = true;
            break;
        }
        const ns: i64 = @min(rem, 10) * 1_000_000;
        const ts = linux.timespec{ .sec = 0, .nsec = ns };
        _ = linux.nanosleep(&ts, null);
    }
    if (mux.timed_out) {
        _ = linux.kill(-pid, linux.SIG.KILL);
        _ = linux.kill(pid, linux.SIG.KILL);
        while (!reaped) {
            const ws: isize = @bitCast(linux.waitpid(pid, &status, 0));
            if (ws != E_INTR) break;
        }
        return error.TlsTransportTimeout;
    }
    if ((status & 0x7f) != 0 or ((status >> 8) & 0xff) != 0)
        return error.TlsTransportFailed;
    if (mux.write_failed) return error.WriteFailed;
    return mux.got;
}

/// Sends a single RFC 5425 octet-counted TLS 1.3 syslog frame (`<len> <msg>`).
pub fn sendSyslogTls(
    alloc: std.mem.Allocator,
    host: []const u8,
    port: u16,
    line: []const u8,
) !void {
    const bin = findNonBusyboxBin(&OPENSSL_BINS) orelse
        return error.TlsClientUnavailable;
    var ossl = try buildOpenSslClientArgs(alloc, bin, host, port, false);
    defer ossl.deinit(alloc);
    const frame = try alloc.print("{d} {s}", .{ line.len, line });
    defer alloc.free(frame);
    _ = try runPipedTlsCommandWithTimeout(
        ossl.slice(),
        frame,
        null,
        TLS_CMD_TIMEOUT_MS,
    );
}

fn postHttpsViaOpenSsl(
    alloc: std.mem.Allocator,
    host: []const u8,
    port: u16,
    path: []const u8,
    sig_hex: *const [96]u8,
    body_json: []const u8,
) !void {
    const bin = findNonBusyboxBin(&OPENSSL_BINS) orelse
        return error.TlsClientUnavailable;
    var ossl = try buildOpenSslClientArgs(alloc, bin, host, port, true);
    defer ossl.deinit(alloc);
    const req = try alloc.print(
        "POST {s} HTTP/1.1\r\nHost: {s}:{d}\r\n" ++
            "Content-Type: application/json\r\n" ++
            "X-Diosix-Signature-384: sha384={s}\r\n" ++
            "Content-Length: {d}\r\nConnection: close\r\n\r\n{s}",
        .{ path, host, port, sig_hex.*, body_json.len, body_json },
    );
    defer {
        std.crypto.secureZero(u8, req);
        alloc.free(req);
    }
    var rbuf: [512]u8 = undefined;
    const n = try runPipedTlsCommandWithTimeout(
        ossl.slice(),
        req,
        &rbuf,
        TLS_CMD_TIMEOUT_MS,
    );
    if (n == 0) return error.WebhookEmptyResponse;
    const sp = std.mem.indexOfScalar(u8, rbuf[0..n], ' ') orelse
        return error.WebhookBadResponse;
    if (n < sp + 4 or rbuf[sp + 1] != '2') return error.WebhookHttpRejected;
}

/// Posts an HMAC-SHA384 signed JSON batch over TLS using `curl`, GNU `wget`,
/// or `openssl s_client -tls1_3` fallback with CSPRNG private temp files.
pub fn postHttpsWebhook(
    alloc: std.mem.Allocator,
    host: []const u8,
    port: u16,
    path: []const u8,
    url: []const u8,
    sig_hex: *const [96]u8,
    body_json: []const u8,
) !void {
    if (net_http.hasControlOrCrlf(url)) return error.InvalidSinkUrl;
    const curl_bin = findNonBusyboxBin(&.{
        sysconfig.CURL_LOCAL_BIN, sysconfig.CURL_BIN,
    });
    const gnu_wget = if (curl_bin == null) findNonBusyboxBin(&.{
        sysconfig.WGET_LOCAL_BIN, sysconfig.WGET_BIN,
    }) else null;
    if (curl_bin == null and gnu_wget == null)
        return postHttpsViaOpenSsl(alloc, host, port, path, sig_hex, body_json);
    common.ensurePrivateDir(sysconfig.TRIPWIRE_DIR);
    var rnd: [16]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var tag: [32]u8 = undefined;
    _ = common.bytesToHex(&rnd, &tag);
    const dir = sysconfig.TRIPWIRE_DIR;
    const cz = try alloc.printSentinel("{s}/siem-{s}.cfg", .{ dir, tag }, 0);
    defer alloc.free(cz);
    const rz = try alloc.printSentinel("{s}/siem-{s}.req", .{ dir, tag }, 0);
    defer alloc.free(rz);
    var uz_b: [512]u8 = undefined;
    const uz = common.toPathZ(url, &uz_b) orelse return error.InvalidSinkUrl;
    defer {
        _ = linux.unlink(cz.ptr);
        _ = linux.unlink(rz.ptr);
    }
    try common.writePrivateFile(rz, body_json);
    const cfg = if (curl_bin != null) try alloc.print(
        "header = \"Content-Type: application/json\"\n" ++
            "header = \"X-Diosix-Signature-384: sha384={s}\"\n",
        .{sig_hex.*},
    ) else try alloc.print(
        "check_certificate = on\nmax_redirect = 0\n" ++
            "header = Content-Type: application/json\n" ++
            "header = X-Diosix-Signature-384: sha384={s}\n",
        .{sig_hex.*},
    );
    defer {
        std.crypto.secureZero(u8, cfg);
        alloc.free(cfg);
    }
    try common.writePrivateFile(cz, cfg);
    if (curl_bin) |cb| {
        const darg = try alloc.printSentinel("@{s}", .{rz}, 0);
        defer alloc.free(darg);
        const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
            cb.ptr,       "-sS",               "--fail",
            "--proto",    "=https",            "--proto-redir",
            "=https",     "--max-redirs",      "0",
            "--tlsv1.3",  "--connect-timeout", "10",
            "--max-time", "15",                "-K",
            cz.ptr,       "--data-binary",     darg.ptr,
            "--",         uz.ptr,              null,
        };
        if (common.runSubprocess(argv) != 0) return error.WebhookHttpsFailed;
        return;
    }
    const wc = try alloc.printSentinel("--config={s}", .{cz}, 0);
    defer alloc.free(wc);
    const wp = try alloc.printSentinel("--post-file={s}", .{rz}, 0);
    defer alloc.free(wp);
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        gnu_wget.?.ptr,     "-q",           "-T",
        "15",               "-t",           "1",
        "--max-redirect=0", "--https-only", wc.ptr,
        wp.ptr,             "-O",           "/dev/null",
        "--",               uz.ptr,         null,
    };
    if (common.runSubprocess(argv) != 0) return error.WebhookHttpsFailed;
}

fn argvHas(o: *const OpenSslArgv, fl: []const u8, val: ?[]const u8) bool {
    for (o.argv[0..o.len], 0..) |it, i| {
        if (!std.mem.eql(u8, std.mem.span(it.?), fl)) continue;
        const v = val orelse return true;
        if (i + 1 < o.len and
            std.mem.eql(u8, std.mem.span(o.argv[i + 1].?), v)) return true;
    }
    return false;
}

test "tripwire/siem/tls: DSX-086 verify_hostname/ip, timeout & pipe mux" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a = t.allocator;
    const bin: [:0]const u8 = "/usr/bin/openssl";
    try t.expect(!isBusyBoxSymlink("/nonexistent/wget"));
    var d = try buildOpenSslClientArgs(a, bin, "s.ex", 6514, false);
    defer d.deinit(a);
    try t.expect(argvHas(&d, "-verify_return_error", null) and
        argvHas(&d, "-verify_hostname", "s.ex") and
        argvHas(&d, "-servername", "s.ex") and
        argvHas(&d, "-connect", "s.ex:6514"));
    var v4 = try buildOpenSslClientArgs(a, bin, "198.51.100.1", 443, true);
    defer v4.deinit(a);
    try t.expect(argvHas(&v4, "-ign_eof", null) and
        argvHas(&v4, "-verify_ip", "198.51.100.1") and
        !argvHas(&v4, "-servername", null) and
        !argvHas(&v4, "-verify_hostname", null));
    const ip6 = "[2606:4700:4700::1111]";
    var v6 = try buildOpenSslClientArgs(a, bin, ip6, 443, true);
    defer v6.deinit(a);
    try t.expect(argvHas(&v6, "-verify_ip", "2606:4700:4700::1111") and
        argvHas(&v6, "-connect", "[2606:4700:4700::1111]:443") and
        !argvHas(&v6, "-servername", null));
    try t.expectError(
        error.InvalidSinkUrl,
        buildOpenSslClientArgs(a, bin, "-evil", 443, false),
    );
    const slow = [_:null]?[*:0]const u8{ "/bin/sh", "-c", "sleep 30" };
    const t0 = common.nowMonotonicMs();
    try t.expectError(
        error.TlsTransportTimeout,
        runPipedTlsCommandWithTimeout(&slow, "hi", null, 150),
    );
    try t.expect(common.nowMonotonicMs() - t0 < 3000);
    const big = try a.alloc(u8, 128 * 1024);
    defer a.free(big);
    @memset(big, 'Q');
    var out: [64]u8 = undefined;
    const cat = [_:null]?[*:0]const u8{"/bin/cat"};
    const got = try runPipedTlsCommandWithTimeout(&cat, big, &out, 5000);
    try t.expectEqual(@as(usize, 64), got);
    try t.expect(std.mem.allEqual(u8, out[0..got], 'Q'));
}
