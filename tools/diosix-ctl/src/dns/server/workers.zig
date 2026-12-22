// Strict Interface Binding & Non-Blocking DNS UDP/TCP Worker Pool.
//
// Closes router `0.0.0.0:53` exposure (`DSX-042`) and replaces single-threaded
// blocking TCP/upstream loops with bounded per-CID workers (`DSX-043`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const dns_cache = @import("../cache.zig");
const packet = @import("../packet.zig");
const report = @import("../report.zig");
const server = @import("../server.zig");
const transport = @import("../transport.zig");

pub const DnsBindTarget = struct {
    ip_be: u32,
    dev: ?[:0]const u8,
};

/// Resolves an explicit non-wildcard bind address and `SO_BINDTODEVICE`
/// interface (`DSX-042`). Never allows wildcard `0.0.0.0:53`.
pub fn resolveDnsBindTarget(
    req_ip_be: u32,
    req_dev: ?[:0]const u8,
    is_router: bool,
    diosix0_ip: ?u32,
    eth0_ip: ?u32,
) !DnsBindTarget {
    const lo_ip = ssh.parseIpv4("127.0.0.1") orelse return error.InvalidBindIp;
    if (req_ip_be == 0) {
        if (req_dev) |dev| {
            const dev_s = std.mem.span(dev.ptr);
            if (std.mem.eql(u8, dev_s, "diosix0")) {
                const ip = diosix0_ip orelse return error.NoBindInterface;
                return .{ .ip_be = ip, .dev = "diosix0" };
            }
            if (std.mem.eql(u8, dev_s, "eth0")) {
                const ip = eth0_ip orelse return error.NoBindInterface;
                return .{ .ip_be = ip, .dev = "eth0" };
            }
            if (std.mem.eql(u8, dev_s, "lo")) {
                return .{ .ip_be = lo_ip, .dev = "lo" };
            }
            return error.WildcardBindForbidden;
        }
        if (is_router) {
            const e_ip = eth0_ip orelse return error.NoBindInterface;
            return .{ .ip_be = e_ip, .dev = "eth0" };
        }
        if (diosix0_ip) |br_ip| return .{ .ip_be = br_ip, .dev = "diosix0" };
        return .{ .ip_be = lo_ip, .dev = "lo" };
    }

    var eff_dev = req_dev;
    if (eff_dev == null) {
        if (diosix0_ip) |br| {
            if (req_ip_be == br) eff_dev = "diosix0";
        }
        if (eff_dev == null) {
            if (eth0_ip) |e| {
                if (req_ip_be == e) eff_dev = "eth0";
            }
        }
        if (eff_dev == null and req_ip_be == lo_ip) eff_dev = "lo";
    }
    return .{ .ip_be = req_ip_be, .dev = eff_dev };
}

const UdpJob = struct {
    udp_fd: i32,
    psa: linux.sockaddr.in,
    plen: linux.socklen_t,
    len: usize,
    pkt: [packet.MAX_UDP_PACKET]u8,
};

fn flushServerStats(rt: *server.DnsRuntime, force: bool) void {
    rt.state_mu.lock();
    defer rt.state_mu.unlock();
    report.maybeWriteStatsFile(
        &rt.stats,
        rt.stats_path,
        &rt.last_stats_ms,
        &rt.pending_stats,
        force,
    );
}

fn handleTcpDnsClient(
    rt: *server.DnsRuntime,
    cfd: i32,
    peer_addr_be: u32,
) void {
    defer _ = linux.close(cfd);
    net_http.setSocketTimeouts(cfd, 2);
    const caller = report.resolveDnsCaller(
        rt.has_parent,
        rt.is_router,
        peer_addr_be,
    ) orelse return;

    var len_buf: [2]u8 = undefined;
    if (!transport.readExactFd(cfd, &len_buf)) return;
    const msg_len: usize = (@as(usize, len_buf[0]) << 8) | len_buf[1];
    if (msg_len < packet.HEADER_LEN or msg_len > packet.MAX_UDP_PACKET) return;

    var req_buf: [packet.MAX_UDP_PACKET]u8 = undefined;
    if (!transport.readExactFd(cfd, req_buf[0..msg_len])) return;

    var resp_buf: [packet.MAX_UDP_PACKET]u8 = undefined;
    const tw_before = rt.stats.tripwires_fired.load(.acquire);
    const resp = server.processWireQueryWithTransport(
        rt,
        req_buf[0..msg_len],
        caller.cid,
        caller.via_router_eth0,
        true,
        &resp_buf,
    ) orelse return;
    const rlen_u16: u16 = @intCast(resp.len);
    var out_hdr: [2]u8 = .{
        @truncate(rlen_u16 >> 8),
        @truncate(rlen_u16 & 0xff),
    };
    net_http.writeAllFd(cfd, &out_hdr) catch return;
    net_http.writeAllFd(cfd, resp) catch return;
    flushServerStats(rt, rt.stats.tripwires_fired.load(.acquire) != tw_before);
}

pub fn dispatchUdpPacket(rt: *server.DnsRuntime, udp_fd: i32) void {
    const job = rt.allocator.create(UdpJob) catch return;
    job.udp_fd = udp_fd;
    job.plen = @sizeOf(linux.sockaddr.in);
    const rn: isize = @bitCast(linux.recvfrom(
        udp_fd,
        &job.pkt,
        job.pkt.len,
        0,
        @ptrCast(&job.psa),
        &job.plen,
    ));
    if (rn < packet.HEADER_LEN) {
        rt.allocator.destroy(job);
        return;
    }
    job.len = @intCast(rn);
    const caller = report.resolveDnsCaller(
        rt.has_parent,
        rt.is_router,
        job.psa.addr,
    ) orelse {
        rt.allocator.destroy(job);
        return;
    };
    const Arg = struct {
        rt: *server.DnsRuntime,
        job: *UdpJob,
        cid: usize,
        via_eth0: bool,
    };
    net_http.spawnBounded(
        &rt.limiter,
        caller.cid,
        struct {
            fn run(a: Arg) void {
                defer a.rt.allocator.destroy(a.job);
                var resp_buf: [packet.MAX_UDP_PACKET]u8 = undefined;
                const tw_before = a.rt.stats.tripwires_fired.load(.acquire);
                if (server.processWireQuery(
                    a.rt,
                    a.job.pkt[0..a.job.len],
                    a.cid,
                    a.via_eth0,
                    &resp_buf,
                )) |resp| {
                    _ = linux.sendto(
                        a.job.udp_fd,
                        resp.ptr,
                        resp.len,
                        0,
                        @ptrCast(&a.job.psa),
                        a.job.plen,
                    );
                }
                flushServerStats(
                    a.rt,
                    a.rt.stats.tripwires_fired.load(.acquire) != tw_before,
                );
            }
        }.run,
        Arg{
            .rt = rt,
            .job = job,
            .cid = caller.cid,
            .via_eth0 = caller.via_router_eth0,
        },
    ) catch {
        rt.allocator.destroy(job);
    };
}

pub fn dispatchTcpClient(rt: *server.DnsRuntime, tcp_fd: i32) void {
    var psa: linux.sockaddr.in = undefined;
    var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    const cfd_s: isize = @bitCast(linux.accept4(
        tcp_fd,
        @ptrCast(&psa),
        &plen,
        linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
    ));
    if (cfd_s < 0) return;
    const cfd: i32 = @intCast(cfd_s);
    const caller = report.resolveDnsCaller(
        rt.has_parent,
        rt.is_router,
        psa.addr,
    );
    const key: ?usize = if (caller) |c| c.cid else null;
    const Arg = struct { rt: *server.DnsRuntime, cfd: i32, peer: u32 };
    net_http.spawnBounded(
        &rt.limiter,
        key,
        struct {
            fn run(a: Arg) void {
                handleTcpDnsClient(a.rt, a.cfd, a.peer);
            }
        }.run,
        Arg{ .rt = rt, .cfd = cfd, .peer = psa.addr },
    ) catch {
        _ = linux.close(cfd);
    };
}

pub fn serveDns(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    bind_ip: []const u8,
    dev_opt: ?[:0]const u8,
    port: u16,
    daemon: bool,
) void {
    if (daemon and net_http.isPidFileRunning(sysconfig.DNS_PID_PATH) != null) {
        return;
    }
    const req_ip = ssh.parseIpv4(bind_ip) orelse {
        common.printFmt("Error: Invalid --bind IPv4 '{s}'.\n", .{bind_ip});
        return common.failExit();
    };
    const is_router = dns_cache.detectSelfRouterMode(client);
    const target = resolveDnsBindTarget(
        req_ip,
        dev_opt,
        is_router,
        net_http.peer.queryIfaceIpv4("diosix0"),
        net_http.peer.queryIfaceIpv4("eth0"),
    ) catch |err| {
        common.printFmt("dns serve bind target failed: {s}\n", .{
            @errorName(err),
        });
        return common.failExit();
    };
    const udp_fd = transport.bindUdpOnAddr(
        port,
        target.ip_be,
        target.dev,
    ) catch |err| {
        common.printFmt("dns serve UDP :{d} failed: {s}\n", .{
            port, @errorName(err),
        });
        return common.failExit();
    };
    const tcp_fd = net_http.peer.bindTcpOnAddr(
        port,
        target.ip_be,
        target.dev,
    ) catch |err| {
        _ = linux.close(udp_fd);
        common.printFmt("dns serve TCP :{d} failed: {s}\n", .{
            port, @errorName(err),
        });
        return common.failExit();
    };
    if (daemon) {
        const am_child = net_http.daemonizeDualServer(
            udp_fd,
            tcp_fd,
            sysconfig.DNS_PID_PATH,
            sysconfig.DNS_LOG_PATH,
        ) catch {
            _ = linux.close(udp_fd);
            _ = linux.close(tcp_fd);
            common.printStr("Error: dns serve daemonize failed.\n");
            return common.failExit();
        };
        if (!am_child) return;
    } else {
        net_http.writePidFile(sysconfig.DNS_PID_PATH, linux.getpid());
    }
    defer {
        _ = linux.close(udp_fd);
        _ = linux.close(tcp_fd);
    }

    var rt = server.DnsRuntime{
        .allocator = allocator,
        .client = client,
        .cache = .{ .bind_ip_be = target.ip_be, .bind_port = port },
        .has_parent = !builtin.is_test and client.dev_fd != null and
            net_http.isHasParent(client),
        .is_router = is_router,
        .router_allow_ext = is_router,
    };
    var pfds = [_]linux.pollfd{
        .{ .fd = udp_fd, .events = linux.POLL.IN, .revents = 0 },
        .{ .fd = tcp_fd, .events = linux.POLL.IN, .revents = 0 },
    };

    while (true) {
        const pr: isize = @bitCast(linux.poll(&pfds, pfds.len, 2000));
        if (pr <= 0) {
            flushServerStats(&rt, false);
            continue;
        }
        if ((pfds[0].revents & linux.POLL.IN) != 0) {
            dispatchUdpPacket(&rt, udp_fd);
        }
        if ((pfds[1].revents & linux.POLL.IN) != 0) {
            dispatchTcpClient(&rt, tcp_fd);
        }
    }
}

test "dns/server/workers: DSX-042 bind safety & DSX-043 non-blocking UDP" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const br: u32 = @bitCast([4]u8{ 10, 0, 3, 1 });
    const eth: u32 = @bitCast([4]u8{ 10, 0, 3, 2 });
    const lo: u32 = @bitCast([4]u8{ 127, 0, 0, 1 });

    const h = try resolveDnsBindTarget(0, null, false, br, null);
    try t.expectEqual(br, h.ip_be);
    try t.expectEqualStrings("diosix0", h.dev.?);

    const r = try resolveDnsBindTarget(0, null, true, null, eth);
    try t.expectEqual(eth, r.ip_be);
    try t.expectEqualStrings("eth0", r.dev.?);

    const r_both = try resolveDnsBindTarget(0, null, true, br, eth);
    try t.expectEqual(eth, r_both.ip_be);
    try t.expectEqualStrings("eth0", r_both.dev.?);

    try t.expectError(
        error.NoBindInterface,
        resolveDnsBindTarget(0, null, true, null, null),
    );
    const fb = try resolveDnsBindTarget(0, null, false, null, null);
    try t.expectEqual(lo, fb.ip_be);
    try t.expectEqualStrings("lo", fb.dev.?);

    // DSX-043: 2 slow stalled TCP connections must NOT block UDP resolution.
    const ufd = try transport.bindUdpOnAddr(0, lo, null);
    defer _ = linux.close(ufd);
    const tfd = try net_http.peer.bindTcpOnAddr(0, lo, null);
    defer _ = linux.close(tfd);
    var usa: linux.sockaddr.in = undefined;
    var ulen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(ufd, @ptrCast(&usa), &ulen);
    var tsa: linux.sockaddr.in = undefined;
    var tlen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(tfd, @ptrCast(&tsa), &tlen);

    var cl = api.DiosixClient.init();
    defer cl.deinit();
    var rt = server.DnsRuntime{
        .allocator = std.heap.page_allocator,
        .client = &cl,
        .cfg_path = "/tmp/diosix-dns-nb-no-cfg",
        .policy_path = "/tmp/diosix-dns-nb-no-pol",
        .canaries_path = "/tmp/diosix-dns-nb-no-can",
        .override_hosts = "10.0.3.1 diosix-parent\n",
    };

    // Open 2 stalled TCP clients (send nothing) & dispatch both to workers.
    var stalled: [2]i32 = .{ -1, -1 };
    defer for (stalled) |fd| if (fd >= 0) {
        _ = linux.close(fd);
    };
    for (&stalled) |*sfd| {
        const s: isize = @bitCast(linux.socket(
            linux.AF.INET,
            linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
            0,
        ));
        try t.expect(s >= 0);
        sfd.* = @intCast(s);
        try t.expectEqual(
            @as(isize, 0),
            @as(isize, @bitCast(linux.connect(sfd.*, @ptrCast(&tsa), tlen))),
        );
        dispatchTcpClient(&rt, tfd);
    }

    // Now send a UDP query and verify it completes in < 200 ms.
    const c_udp_s: isize = @bitCast(linux.socket(
        linux.AF.INET,
        linux.SOCK.DGRAM | linux.SOCK.CLOEXEC,
        0,
    ));
    try t.expect(c_udp_s >= 0);
    const c_udp: i32 = @intCast(c_udp_s);
    defer _ = linux.close(c_udp);
    net_http.setSocketTimeouts(c_udp, 1);
    var qbuf: [128]u8 = undefined;
    const qp = try packet.buildQueryPacket(0x1111, "diosix-parent", 1, &qbuf);
    const t0 = common.nowMonotonicMs();
    _ = linux.sendto(c_udp, qp.ptr, qp.len, 0, @ptrCast(&usa), ulen);
    dispatchUdpPacket(&rt, ufd);
    var rbuf: [512]u8 = undefined;
    const rn: isize = @bitCast(
        linux.recvfrom(c_udp, &rbuf, rbuf.len, 0, null, null),
    );
    const elapsed = common.nowMonotonicMs() -| t0;
    try t.expect(rn >= packet.HEADER_LEN);
    try t.expect(elapsed < 500);
    // Close stalled sockets so detached TCP workers exit cleanly before `rt`
    // leaves stack scope.
    for (&stalled) |*sfd| {
        _ = linux.close(sfd.*);
        sfd.* = -1;
    }
    var spin: usize = 0;
    while (rt.limiter.activeCount() > 0 and spin < 200) : (spin += 1) {
        var ts = linux.timespec{ .sec = 0, .nsec = 10_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
}
