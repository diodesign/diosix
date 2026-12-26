// Zero-Trust Router-Chained Decoy Service VM (`dsx tripwire decoy`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
pub const deploy = @import("decoy/deploy.zig");
pub const policy = @import("decoy/policy.zig");

const isSafeDecoyImage = deploy.isSafeDecoyImage;
const cmdDeployDecoy = deploy.cmdDeployDecoy;

const DecoyTrapSpec = struct {
    port: u16,
    service: []const u8,
    banner: []const u8,
    banner_first: bool,
};

const DECOY_TRAPS = [_]DecoyTrapSpec{
    .{
        .port = 2222,
        .service = "ssh-decoy",
        .banner = "SSH-2.0-OpenSSH_9.9p1 Diosix-Maint\r\n",
        .banner_first = true,
    },
    .{
        .port = 6379,
        .service = "redis-decoy",
        .banner = "-ERR NOAUTH Authentication required.\r\n",
        .banner_first = false,
    },
    .{
        .port = 8088,
        .service = "vault-decoy",
        .banner = "HTTP/1.1 403 Forbidden\r\n" ++
            "Content-Type: application/json\r\nContent-Length: 32\r\n" ++
            "Connection: close\r\n\r\n{\"errors\":[\"permission denied\"]}",
        .banner_first = false,
    },
};

fn closeListenerFds(fds: []const i32) void {
    for (fds) |fd| {
        if (fd >= 0) _ = linux.close(fd);
    }
}

fn handleDecoyClient(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    peer_addr_be: u32,
    spec: DecoyTrapSpec,
) void {
    defer _ = linux.close(cfd);
    if (peer_addr_be == 0) return;
    var ip_buf: [16]u8 = undefined;
    const peer_ip = net_http.formatIpv4(peer_addr_be, &ip_buf);
    net_http.setSocketTimeouts(cfd, 1);

    var ev_buf: [256]u8 = undefined;
    var ev_len: usize = 0;
    if (spec.banner_first) {
        net_http.writeAllFd(cfd, spec.banner) catch {};
        const n: isize = @bitCast(linux.read(cfd, &ev_buf, ev_buf.len));
        if (n > 0) ev_len = @intCast(n);
    } else {
        var pfd = [_]linux.pollfd{.{
            .fd = cfd,
            .events = linux.POLL.IN,
            .revents = 0,
        }};
        if (@as(isize, @bitCast(linux.poll(&pfd, 1, 200))) > 0) {
            const n: isize = @bitCast(linux.read(cfd, &ev_buf, ev_buf.len));
            if (n > 0) ev_len = @intCast(n);
        }
        net_http.writeAllFd(cfd, spec.banner) catch {};
    }

    const arp = common.readBinaryFile(
        sysconfig.PROC_NET_ARP_PATH,
        65536,
    ) catch return;
    defer common.unmapBinaryFile(arp);
    const offender_cid = policy.resolveDecoyArpCid(arp, peer_ip) orelse return;
    if (!net_http.isHasParent(client)) return;

    var safe_ev: [256]u8 = undefined;
    const clean_ev = common.sanitizeJsonStr(&safe_ev, ev_buf[0..ev_len]);
    const ev_esc = common.escapeJsonAlloc(allocator, clean_ev) catch return;
    defer allocator.free(ev_esc);

    const parent_ip = net_http.resolveParentIpv4(client);
    const body = allocator.print(
        "{{\"offender_cid\":{d},\"service\":\"{s}\",\"port\":{d}," ++
            "\"peer_ip\":\"{s}\",\"evidence\":\"{s}\"}}",
        .{ offender_cid, spec.service, spec.port, peer_ip, ev_esc },
    ) catch return;
    defer allocator.free(body);

    const resp = net_http.httpClientRequestWithTimeout(
        allocator,
        parent_ip,
        sysconfig.DEFAULT_PKG_PORT,
        "POST",
        "/v1/tripwire/decoy-report",
        "application/json",
        body,
        4096,
        3,
    ) catch return;
    resp.deinit(allocator);
}

pub const DecoyBindTarget = struct {
    ip: u32,
    dev: [:0]const u8,
};

/// Fails closed when `eth0` or its IPv4 address is unavailable (`DSX-043`);
/// never falls back to wildcard `0.0.0.0`.
pub fn resolveDecoyBindTarget(
    ip_opt: ?u32,
    has_eth0: bool,
) !DecoyBindTarget {
    if (!has_eth0) return error.DecoyInterfaceUnavailable;
    const ip = ip_opt orelse return error.DecoyInterfaceUnavailable;
    if (ip == 0) return error.DecoyInterfaceUnavailable;
    return .{ .ip = ip, .dev = "eth0" };
}

const DecoyWorkerArg = struct {
    client: *api.DiosixClient,
    cfd: i32,
    peer_addr_be: u32,
    spec: DecoyTrapSpec,
};

fn decoyWorkerMain(arg: DecoyWorkerArg) void {
    handleDecoyClient(
        std.heap.page_allocator,
        arg.client,
        arg.cfd,
        arg.peer_addr_be,
        arg.spec,
    );
}

fn serveDecoyPorts(
    _: std.mem.Allocator,
    client: *api.DiosixClient,
    daemon: bool,
) void {
    var target_opt: ?DecoyBindTarget = null;
    var tries: usize = 0;
    while (tries < 10) : (tries += 1) {
        const has_eth0 = common.fileExistsPath("/sys/class/net/eth0");
        const ip_opt = if (has_eth0)
            net_http.peer.queryIfaceIpv4("eth0")
        else
            null;
        if (resolveDecoyBindTarget(ip_opt, has_eth0)) |t| {
            target_opt = t;
            break;
        } else |_| {}
        const ts = linux.timespec{ .sec = 0, .nsec = 200_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
    const target = target_opt orelse {
        common.printStr(
            "decoy serve: eth0 IPv4 unavailable; refusing 0.0.0.0\n",
        );
        return common.failExit();
    };

    var lfds: [DECOY_TRAPS.len]i32 = @splat(-1);
    var bound: usize = 0;
    for (DECOY_TRAPS, 0..) |spec, idx| {
        lfds[idx] = net_http.peer.bindTcpOnAddr(
            spec.port,
            target.ip,
            target.dev,
        ) catch |err| {
            common.printFmt("decoy serve bind :{d} failed: {s}\n", .{
                spec.port, @errorName(err),
            });
            closeListenerFds(lfds[0..bound]);
            return;
        };
        bound += 1;
    }

    if (daemon) {
        if (net_http.isPidFileRunning(sysconfig.DECOY_PID_PATH) != null) {
            closeListenerFds(lfds[0..bound]);
            return;
        }
        const am_child = net_http.peer.daemonizeFds(
            &lfds,
            sysconfig.DECOY_PID_PATH,
            sysconfig.DECOY_LOG_PATH,
        ) catch {
            closeListenerFds(lfds[0..bound]);
            return;
        };
        if (!am_child) return;
    } else {
        common.ensurePrivateParentDir(sysconfig.DECOY_PID_PATH);
        net_http.writePidFile(sysconfig.DECOY_PID_PATH, linux.getpid());
    }
    defer closeListenerFds(&lfds);

    var limiter = net_http.ConnLimiter{
        .max_total = 12,
        .max_per_child_cid = 2,
        .max_per_local = 2,
    };
    var pfds: [DECOY_TRAPS.len]linux.pollfd = undefined;
    while (true) {
        for (lfds, 0..) |fd, idx| {
            pfds[idx] = .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };
        }
        const pr: isize = @bitCast(linux.poll(&pfds, pfds.len, 2000));
        if (pr <= 0) continue;
        for (pfds, 0..) |pfd, idx| {
            if ((pfd.revents & linux.POLL.IN) == 0) continue;
            var psa: linux.sockaddr.in = undefined;
            var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const cfd_s: isize = @bitCast(linux.accept4(
                lfds[idx],
                @ptrCast(&psa),
                &plen,
                linux.SOCK.CLOEXEC,
            ));
            if (cfd_s < 0) continue;
            const cfd: i32 = @intCast(cfd_s);
            const key: usize = @intCast(psa.addr);
            net_http.spawnBounded(
                &limiter,
                key,
                decoyWorkerMain,
                DecoyWorkerArg{
                    .client = client,
                    .cfd = cfd,
                    .peer_addr_be = psa.addr,
                    .spec = DECOY_TRAPS[idx],
                },
            ) catch {
                _ = linux.close(cfd);
            };
        }
    }
}

fn cmdDecoyStatus(json_out: bool) void {
    const pid = net_http.isPidFileRunning(sysconfig.DECOY_PID_PATH);
    const raw = common.readBinaryFile(
        sysconfig.TRIPWIRE_DECOYS_PATH,
        16384,
    ) catch "";
    defer if (raw.len > 0) common.unmapBinaryFile(raw);
    if (json_out) {
        common.printFmt(
            "{{\"daemon_running\":{},\"pid\":{d},\"registered\":{d}}}\n",
            .{
                pid != null,
                pid orelse 0,
                std.mem.count(u8, raw, "\n"),
            },
        );
    } else {
        common.printFmt("Decoy daemon running={} (pid={d})\n{s}", .{
            pid != null, pid orelse 0, raw,
        });
    }
}

const DecoyAction = enum {
    deploy,
    serve,
    status,
    help,
    @"--help",
    @"-h",
};

const ServeDecoyFlag = enum {
    @"--daemon",
    @"--json",
    @"-j",
};

pub fn cmdDecoy(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    base_json: bool,
) void {
    var json_out = base_json;
    if (args.len == 0) {
        cmdDecoyStatus(json_out);
        return;
    }
    const act = std.meta.stringToEnum(
        DecoyAction,
        std.mem.span(args[0]),
    ) orelse {
        common.printStr("Usage: dsx tripwire decoy <deploy|serve|status>\n");
        return common.failExit();
    };
    switch (act) {
        .deploy => {
            for (args[1..]) |a| {
                if (common.isJsonFlag(std.mem.span(a))) json_out = true;
            }
            cmdDeployDecoy(allocator, args[1..], json_out);
        },
        .serve => {
            var daemon = false;
            for (args[1..]) |a| {
                const s = std.mem.span(a);
                const fl = std.meta.stringToEnum(ServeDecoyFlag, s) orelse {
                    common.printFmt(
                        "tripwire decoy serve: unknown flag '{s}'\n",
                        .{s},
                    );
                    return common.failExit();
                };
                if (fl == .@"--daemon") daemon = true;
            }
            serveDecoyPorts(allocator, client, daemon);
        },
        .status => {
            for (args[1..]) |a| {
                const s = std.mem.span(a);
                if (common.isJsonFlag(s)) {
                    json_out = true;
                } else {
                    common.printFmt(
                        "tripwire decoy status: unknown flag '{s}'\n",
                        .{s},
                    );
                    return common.failExit();
                }
            }
            cmdDecoyStatus(json_out);
        },
        .help, .@"--help", .@"-h" => common.printStr(
            "Usage: dsx tripwire decoy <deploy|serve [--daemon]|status>\n",
        ),
    }
}

test "tripwire/decoy: fail-closed bind, trap ports & vault Content-Length" {
    _ = deploy;
    _ = policy;
    try std.testing.expectEqual(@as(usize, 3), DECOY_TRAPS.len);
    const vb = DECOY_TRAPS[2].banner;
    const sep = std.mem.indexOf(u8, vb, "\r\n\r\n").?;
    const vbody = vb[sep + 4 ..];
    try std.testing.expectEqual(@as(usize, 32), vbody.len);
    try std.testing.expect(
        std.mem.indexOf(u8, vb, "Content-Length: 32\r\n") != null,
    );
    try std.testing.expect(!isSafeDecoyImage("--evil"));
    try std.testing.expect(isSafeDecoyImage("diosix-node"));
    for ([_]?u32{ null, 0 }) |bad_ip| {
        try std.testing.expectError(
            error.DecoyInterfaceUnavailable,
            resolveDecoyBindTarget(bad_ip, true),
        );
    }
    try std.testing.expectError(
        error.DecoyInterfaceUnavailable,
        resolveDecoyBindTarget(0x0203000a, false),
    );
    try std.testing.expect(
        std.meta.stringToEnum(DecoyAction, "--serve") == null,
    );
    const ok_bind = try resolveDecoyBindTarget(0x0203000a, true);
    try std.testing.expectEqualStrings("eth0", ok_bind.dev);
    std.testing.refAllDecls(@This());
}
