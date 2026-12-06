// Parent & Router-VM DNS Guard Server (`diosix0:53` UDP & TCP).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
const andon = @import("../tripwire/andon.zig");
const ledger = @import("../tripwire/andon/ledger.zig");
const dns_cache = @import("cache.zig");
const fanout = @import("fanout.zig");
const inspect = @import("inspect.zig");
const packet = @import("packet.zig");
const policy = @import("policy.zig");
const report = @import("report.zig");
const transport = @import("transport.zig");

pub const DnsRuntime = struct {
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    tracker: inspect.FanoutTracker = .{},
    tunnels: fanout.TunnelEscalationTracker = .{},
    cache: dns_cache.DnsCache = .{},
    stats: report.DnsStats = .{},
    has_parent: bool = false,
    is_router: bool = false,
    last_stats_ms: i64 = 0,
    pending_stats: u32 = 0,
    cfg_path: []const u8 = sysconfig.TRIPWIRE_CONFIG_PATH,
    policy_path: []const u8 = sysconfig.DNS_POLICY_PATH,
    canaries_path: []const u8 = sysconfig.DNS_CANARIES_PATH,
    registry_path: []const u8 = sysconfig.GUEST_REGISTRY_PATH,
    secret_path: []const u8 = sysconfig.TRIPWIRE_SECRET_PATH,
    llm_secret_path: []const u8 = sysconfig.LLM_SECRET_KEY_PATH,
    stats_path: []const u8 = sysconfig.DNS_STATS_PATH,
    override_upstream: ?policy.UpstreamAddr = null,
    override_hosts: ?[]const u8 = null,
};

fn triggerOrForwardTripwire(
    rt: *DnsRuntime,
    caller_cid: usize,
    via_router_eth0: bool,
    kind: ledger.TripwireKind,
    qname: []const u8,
    reason: []const u8,
    contain: bool,
) void {
    if (builtin.is_test or caller_cid < common.CID_FIRST_CHILD) return;
    if (via_router_eth0) {
        report.forwardReportToParent(
            rt.allocator,
            rt.client,
            caller_cid,
            kind,
            qname,
            reason,
        );
        return;
    }
    const det = rt.allocator.print("q={s} ({s})", .{ qname, reason }) catch
        reason;
    defer if (!std.mem.eql(u8, det, reason)) rt.allocator.free(det);
    andon.triggerAndonCord(
        rt.allocator,
        rt.client,
        .parent_bridge,
        kind,
        caller_cid,
        det,
        contain,
    );
}

pub fn processWireQuery(
    rt: *DnsRuntime,
    pkt: []const u8,
    caller_cid: usize,
    via_router_eth0: bool,
    out_buf: *[packet.MAX_UDP_PACKET]u8,
) ?[]const u8 {
    _ = rt.stats.queries_total.fetchAdd(1, .monotonic);
    const cfg = rt.cache.config(rt.cfg_path);

    var nbuf: [256]u8 = undefined;
    const pq = packet.parseQuery(pkt, &nbuf) catch {
        return packet.buildFormErrReply(pkt, out_buf) catch null;
    };

    const now_mono = common.nowMonotonicSec();
    const insp = inspect.inspectQuery(
        pq.qname,
        pq.qtype,
        caller_cid,
        cfg,
        rt.canaries_path,
        rt.secret_path,
        rt.llm_secret_path,
        &rt.tracker,
        now_mono,
    );
    if (insp.kind != .clean) {
        const tw_kind: ledger.TripwireKind = switch (insp.kind) {
            .canary_hit => .dns_canary_hit,
            .secret_exfil => .dns_secret_exfil,
            .tunneling => .dns_tunneling_detected,
            .clean => unreachable,
        };
        const esc = (insp.kind == .tunneling) and
            rt.tunnels.record(caller_cid, now_mono);
        const contain = switch (insp.kind) {
            .canary_hit => cfg.auto_jail_canary,
            .secret_exfil => true,
            .tunneling => cfg.auto_jail_tunnel or esc,
            .clean => unreachable,
        };
        _ = rt.stats.tripwires_fired.fetchAdd(1, .monotonic);
        if (insp.emit_alert or contain) {
            triggerOrForwardTripwire(
                rt,
                caller_cid,
                via_router_eth0,
                tw_kind,
                pq.qname,
                insp.reason,
                contain,
            );
        }
        return packet.buildStatusReply(pkt, pq, .nxdomain, out_buf) catch null;
    }

    const hosts_raw = rt.cache.hostsSlice(rt.override_hosts);
    if (transport.resolveLocalHostIpv4(
        hosts_raw,
        pq.qname,
        via_router_eth0,
    )) |local_ip| {
        _ = rt.stats.local_hits.fetchAdd(1, .monotonic);
        if (pq.qtype == @backingInt(packet.QType.a)) {
            return packet.buildAReply(pkt, pq, local_ip, 60, out_buf) catch
                null;
        }
        return packet.buildStatusReply(pkt, pq, .noerror, out_buf) catch null;
    }

    var allow_ext = true;
    if (!builtin.is_test and !via_router_eth0 and
        caller_cid >= common.CID_FIRST_CHILD)
    {
        allow_ext = report.lookupChildAllowExternalNet(
            rt.registry_path,
            caller_cid,
        );
    }

    const outcome = policy.evaluateDomainAllowlistAtPath(
        rt.policy_path,
        caller_cid,
        pq.qname,
        allow_ext,
        cfg,
    );
    switch (outcome) {
        .allowed => {},
        .denied_silent => {
            _ = rt.stats.policy_refused.fetchAdd(1, .monotonic);
            return packet.buildStatusReply(pkt, pq, .refused, out_buf) catch
                null;
        },
        .denied_explicit => {
            _ = rt.stats.policy_refused.fetchAdd(1, .monotonic);
            if (cfg.alert_unallowed and caller_cid >= common.CID_FIRST_CHILD) {
                _ = rt.stats.tripwires_fired.fetchAdd(1, .monotonic);
                triggerOrForwardTripwire(
                    rt,
                    caller_cid,
                    via_router_eth0,
                    .dns_policy_violation,
                    pq.qname,
                    "allowlist_denied",
                    cfg.auto_jail_policy,
                );
            }
            return packet.buildStatusReply(pkt, pq, .refused, out_buf) catch
                null;
        },
    }

    const upstream = rt.override_upstream orelse
        rt.cache.upstreamAddr(rt.cfg_path);
    if (transport.forwardUdpQuery(pq, upstream, out_buf)) |resp| {
        _ = rt.stats.forwarded.fetchAdd(1, .monotonic);
        return resp;
    }
    return packet.buildStatusReply(pkt, pq, .servfail, out_buf) catch null;
}

fn handleTcpDnsClient(rt: *DnsRuntime, cfd: i32, peer_addr_be: u32) void {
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
    const resp = processWireQuery(
        rt,
        req_buf[0..msg_len],
        caller.cid,
        caller.via_router_eth0,
        &resp_buf,
    ) orelse return;
    const rlen_u16: u16 = @intCast(resp.len);
    var out_hdr: [2]u8 = .{
        @truncate(rlen_u16 >> 8),
        @truncate(rlen_u16 & 0xff),
    };
    net_http.writeAllFd(cfd, &out_hdr) catch return;
    net_http.writeAllFd(cfd, resp) catch return;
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
    var ip_be = ssh.parseIpv4(bind_ip) orelse {
        common.printFmt("Error: Invalid --bind IPv4 '{s}'.\n", .{bind_ip});
        if (!builtin.is_test) std.process.exit(1);
        return;
    };
    const is_router = dns_cache.detectSelfRouterMode(client);
    var eff_dev: ?[:0]const u8 = dev_opt;
    if (ip_be == 0 and eff_dev == null and !is_router) {
        if (net_http.peer.queryIfaceIpv4("diosix0") != null) {
            eff_dev = "diosix0";
        } else {
            ip_be = ssh.parseIpv4("127.0.0.1") orelse 0;
            eff_dev = "lo";
        }
    }
    const udp_fd = transport.bindUdpOnAddr(port, ip_be, eff_dev) catch |err| {
        common.printFmt("dns serve UDP :{d} failed: {s}\n", .{
            port, @errorName(err),
        });
        return;
    };
    const tcp_fd = net_http.peer.bindTcpOnAddr(
        port,
        ip_be,
        eff_dev,
    ) catch |err| {
        _ = linux.close(udp_fd);
        common.printFmt("dns serve TCP :{d} failed: {s}\n", .{
            port, @errorName(err),
        });
        return;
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
            return;
        };
        if (!am_child) return;
    } else {
        var pb: [32]u8 = undefined;
        const ps = std.fmt.bufPrint(&pb, "{d}\n", .{linux.getpid()}) catch "";
        common.writePrivateFile(sysconfig.DNS_PID_PATH, ps) catch {};
    }
    defer {
        _ = linux.close(udp_fd);
        _ = linux.close(tcp_fd);
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var rt = DnsRuntime{
        .allocator = if (builtin.is_test) allocator else arena.allocator(),
        .client = client,
        .cache = .{ .bind_ip_be = ip_be, .bind_port = port },
        .has_parent = !builtin.is_test and client.dev_fd != null and
            net_http.isHasParent(client),
        .is_router = is_router,
    };
    var pfds = [_]linux.pollfd{
        .{ .fd = udp_fd, .events = linux.POLL.IN, .revents = 0 },
        .{ .fd = tcp_fd, .events = linux.POLL.IN, .revents = 0 },
    };
    var req_buf: [packet.MAX_UDP_PACKET]u8 = undefined;
    var resp_buf: [packet.MAX_UDP_PACKET]u8 = undefined;

    while (true) {
        _ = arena.reset(.{ .retain_with_limit = 65536 });
        const pr: isize = @bitCast(linux.poll(&pfds, pfds.len, 2000));
        if (pr <= 0) {
            flushServerStats(&rt, false);
            continue;
        }
        if ((pfds[0].revents & linux.POLL.IN) != 0) {
            serveOneUdpPacket(&rt, udp_fd, &req_buf, &resp_buf);
        }
        if ((pfds[1].revents & linux.POLL.IN) != 0) {
            serveOneTcpClient(&rt, tcp_fd);
        }
    }
}

fn flushServerStats(rt: *DnsRuntime, force: bool) void {
    report.maybeWriteStatsFile(
        &rt.stats,
        rt.stats_path,
        &rt.last_stats_ms,
        &rt.pending_stats,
        force,
    );
}

fn serveOneUdpPacket(
    rt: *DnsRuntime,
    udp_fd: i32,
    req_buf: *[packet.MAX_UDP_PACKET]u8,
    resp_buf: *[packet.MAX_UDP_PACKET]u8,
) void {
    var psa: linux.sockaddr.in = undefined;
    var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    const rn: isize = @bitCast(linux.recvfrom(
        udp_fd,
        req_buf,
        req_buf.len,
        0,
        @ptrCast(&psa),
        &plen,
    ));
    if (rn < packet.HEADER_LEN) return;
    const c = report.resolveDnsCaller(
        rt.has_parent,
        rt.is_router,
        psa.addr,
    ) orelse return;
    const tw_before = rt.stats.tripwires_fired.load(.acquire);
    if (processWireQuery(
        rt,
        req_buf[0..@intCast(rn)],
        c.cid,
        c.via_router_eth0,
        resp_buf,
    )) |resp| {
        _ = linux.sendto(udp_fd, resp.ptr, resp.len, 0, @ptrCast(&psa), plen);
    }
    flushServerStats(rt, rt.stats.tripwires_fired.load(.acquire) != tw_before);
}

fn serveOneTcpClient(rt: *DnsRuntime, tcp_fd: i32) void {
    var psa: linux.sockaddr.in = undefined;
    var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    const cfd_s: isize = @bitCast(
        linux.accept4(
            tcp_fd,
            @ptrCast(&psa),
            &plen,
            linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC,
        ),
    );
    if (cfd_s < 0) return;
    const tw_before = rt.stats.tripwires_fired.load(.acquire);
    handleTcpDnsClient(rt, @intCast(cfd_s), psa.addr);
    flushServerStats(rt, rt.stats.tripwires_fired.load(.acquire) != tw_before);
}

test "dns/server: hosts lookup AAAA NODATA upstream forward and canary block" {
    const t = std.testing;
    const lo_be: u32 = @bitCast([4]u8{ 127, 0, 0, 1 });
    const up_fd = try transport.bindUdpOnAddr(0, lo_be, null);
    defer _ = linux.close(up_fd);
    var usa: linux.sockaddr.in = undefined;
    var ulen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(up_fd, @ptrCast(&usa), &ulen);
    const up_port = std.mem.bigToNative(u16, usa.port);

    var upstream_hits = std.atomic.Value(usize).init(0);
    const thr = try std.Thread.spawn(.{}, struct {
        fn run(srv: i32, hits: *std.atomic.Value(usize)) void {
            var buf: [512]u8 = undefined;
            var psa: linux.sockaddr.in = undefined;
            var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const n: isize = @bitCast(
                linux.recvfrom(srv, &buf, buf.len, 0, @ptrCast(&psa), &plen),
            );
            if (n < packet.HEADER_LEN) return;
            _ = hits.fetchAdd(1, .monotonic);
            var nb: [256]u8 = undefined;
            const pq = packet.parseQuery(buf[0..@intCast(n)], &nb) catch
                return;
            var obuf: [512]u8 = undefined;
            const ip: u32 = @bitCast([4]u8{ 198, 51, 100, 42 });
            const r = packet.buildAReply(
                buf[0..@intCast(n)],
                pq,
                ip,
                60,
                &obuf,
            ) catch return;
            _ = linux.sendto(srv, r.ptr, r.len, 0, @ptrCast(&psa), plen);
        }
    }.run, .{ up_fd, &upstream_hits });

    var cl = api.DiosixClient.init();
    defer cl.deinit();
    var rt = DnsRuntime{
        .allocator = t.allocator,
        .client = &cl,
        .cfg_path = "/tmp/diosix-dns-srv-no-cfg",
        .policy_path = "/tmp/diosix-dns-srv-no-pol",
        .canaries_path = "/tmp/diosix-dns-srv-no-can",
        .secret_path = "/tmp/diosix-dns-srv-no-sec",
        .llm_secret_path = "/tmp/diosix-dns-srv-no-llm",
        .override_hosts = "10.0.3.1 diosix-parent parent\n",
        .override_upstream = .{ .ip_be = lo_be, .port = up_port },
    };

    var qbuf: [256]u8 = undefined;
    var obuf: [packet.MAX_UDP_PACKET]u8 = undefined;

    const q1 = try packet.buildQueryPacket(1, "diosix-parent", 1, &qbuf);
    const r1 = processWireQuery(&rt, q1, 0, false, &obuf).?;
    const s1 = try packet.parseReplySummary(r1);
    try t.expectEqual(@as(u8, 0), s1.rcode);
    try t.expectEqual(@as(u32, @bitCast([4]u8{ 10, 0, 3, 1 })), s1.a_ipv4_be);

    const q2 = try packet.buildQueryPacket(2, "diosix-parent", 28, &qbuf);
    const r2 = processWireQuery(&rt, q2, 0, false, &obuf).?;
    const s2 = try packet.parseReplySummary(r2);
    try t.expectEqual(@as(u8, 0), s2.rcode);
    try t.expectEqual(@as(u16, 0), s2.ancount);

    const q3 = try packet.buildQueryPacket(
        3,
        "vault-0002-deadbeefcafe.canary.diosix.internal",
        1,
        &qbuf,
    );
    const r3 = processWireQuery(&rt, q3, 2, false, &obuf).?;
    const s3 = try packet.parseReplySummary(r3);
    try t.expectEqual(@as(u8, 3), s3.rcode);
    try t.expectEqual(@as(usize, 0), upstream_hits.load(.acquire));

    const q4 = try packet.buildQueryPacket(
        0x4242,
        "dl-cdn.alpinelinux.org",
        1,
        &qbuf,
    );
    const r4 = processWireQuery(&rt, q4, 0, false, &obuf).?;
    const s4 = try packet.parseReplySummary(r4);
    thr.join();
    try t.expectEqual(@as(u16, 0x4242), s4.id);
    try t.expectEqual(@as(u8, 0), s4.rcode);
    try t.expectEqual(
        @as(u32, @bitCast([4]u8{ 198, 51, 100, 42 })),
        s4.a_ipv4_be,
    );
    try t.expectEqual(@as(usize, 1), upstream_hits.load(.acquire));
    std.testing.refAllDecls(@This());
}
