// Non-Blocking Poll-Multiplexed Subprocess Pipe Runner for SIEM TLS.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));
const E_AGAIN: isize = -@as(isize, @backingInt(linux.E.AGAIN));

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

test "tripwire/siem/pipe: timeout kill & 128KiB non-blocking pipe mux" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const slow = [_:null]?[*:0]const u8{ "/bin/sh", "-c", "sleep 30" };
    const t0 = common.nowMonotonicMs();
    try t.expectError(
        error.TlsTransportTimeout,
        runPipedTlsCommandWithTimeout(&slow, "hi", null, 150),
    );
    try t.expect(common.nowMonotonicMs() - t0 < 3000);
    const big = try t.allocator.alloc(u8, 128 * 1024);
    defer t.allocator.free(big);
    @memset(big, 'Q');
    var out: [64]u8 = undefined;
    const cat = [_:null]?[*:0]const u8{"/bin/cat"};
    const got = try runPipedTlsCommandWithTimeout(&cat, big, &out, 5000);
    try t.expectEqual(@as(usize, 64), got);
    try t.expect(std.mem.allEqual(u8, out[0..got], 'Q'));
}
