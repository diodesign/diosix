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
const sysconfig = @import("../sysconfig.zig");
const andon = @import("../tripwire/andon.zig");
const ledger = @import("../tripwire/andon/ledger.zig");
const dns_cache = @import("cache.zig");
const fanout = @import("fanout.zig");
const inspect = @import("inspect.zig");
const packet = @import("packet.zig");
const policy = @import("policy.zig");
const rebinding = @import("rebinding.zig");
const report = @import("report.zig");
const transport = @import("transport.zig");
pub const workers = @import("server/workers.zig");

pub const serveDns = workers.serveDns;

pub const DnsRuntime = struct {
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    state_mu: net_http.Mutex = .{},
    tracker: inspect.FanoutTracker = .{},
    tunnels: fanout.TunnelEscalationTracker = .{},
    cache: dns_cache.DnsCache = .{},
    stats: report.DnsStats = .{},
    limiter: net_http.ConnLimiter = .{
        .max_total = 16,
        .max_per_child_cid = 2,
    },
    has_parent: bool = false,
    is_router: bool = false,
    router_allow_ext: bool = false,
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

fn snapshotConfigAndHosts(
    rt: *DnsRuntime,
    hosts_out: *[16384]u8,
) struct { cfg: policy.DnsConfig, hosts: ?[]const u8 } {
    rt.state_mu.lock();
    defer rt.state_mu.unlock();
    const cfg = rt.cache.config(rt.cfg_path).*;
    if (rt.override_hosts) |oh| return .{ .cfg = cfg, .hosts = oh };
    const hs = rt.cache.hostsSlice(null) orelse
        return .{ .cfg = cfg, .hosts = null };
    const take: usize = @min(hs.len, hosts_out.len);
    @memcpy(hosts_out[0..take], hs[0..take]);
    return .{ .cfg = cfg, .hosts = hosts_out[0..take] };
}

fn snapshotUpstream(rt: *DnsRuntime) policy.UpstreamAddr {
    if (rt.override_upstream) |u| return u;
    rt.state_mu.lock();
    defer rt.state_mu.unlock();
    return rt.cache.upstreamAddr(rt.cfg_path);
}

pub fn processWireQuery(
    rt: *DnsRuntime,
    pkt: []const u8,
    caller_cid: usize,
    via_router_eth0: bool,
    out_buf: *[packet.MAX_UDP_PACKET]u8,
) ?[]const u8 {
    return processWireQueryWithTransport(
        rt,
        pkt,
        caller_cid,
        via_router_eth0,
        false,
        out_buf,
    );
}

pub fn processWireQueryWithTransport(
    rt: *DnsRuntime,
    pkt: []const u8,
    caller_cid: usize,
    via_router_eth0: bool,
    use_tcp_upstream: bool,
    out_buf: *[packet.MAX_UDP_PACKET]u8,
) ?[]const u8 {
    _ = rt.stats.queries_total.fetchAdd(1, .monotonic);
    var hosts_copy: [16384]u8 = undefined;
    const snap = snapshotConfigAndHosts(rt, &hosts_copy);
    const cfg = &snap.cfg;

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

    if (transport.resolveLocalHostIpv4(
        snap.hosts,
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

    // DSX-042: enforce allow_ext on BOTH direct bridge and router-VM children.
    var allow_ext = true;
    if (caller_cid >= common.CID_FIRST_CHILD) {
        if (via_router_eth0) {
            allow_ext = rt.router_allow_ext;
        } else if (!builtin.is_test) {
            allow_ext = report.lookupChildAllowExternalNet(
                rt.registry_path,
                caller_cid,
            );
        }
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

    const upstream = snapshotUpstream(rt);
    const fwd_resp = if (use_tcp_upstream)
        transport.forwardTcpQuery(pq, upstream, out_buf)
    else
        transport.forwardUdpQuery(pq, upstream, out_buf);
    if (fwd_resp) |resp| {
        var rule_buf: [policy.MAX_POLICY_LIST_BYTES]u8 = undefined;
        const allow_csv = policy.lookupChildRuleBuf(
            rt.policy_path,
            caller_cid,
            cfg,
            &rule_buf,
        );
        const rv = rebinding.inspectUpstreamReply(
            resp,
            caller_cid,
            allow_csv,
            cfg,
            rt.canaries_path,
        );
        if (rv != .clean) {
            _ = rt.stats.policy_refused.fetchAdd(1, .monotonic);
            if (rv == .canary_cname and caller_cid >= common.CID_FIRST_CHILD) {
                _ = rt.stats.tripwires_fired.fetchAdd(1, .monotonic);
                triggerOrForwardTripwire(
                    rt,
                    caller_cid,
                    via_router_eth0,
                    .dns_canary_hit,
                    pq.qname,
                    "canary_cname_reply",
                    cfg.auto_jail_canary,
                );
                return packet.buildStatusReply(
                    pkt,
                    pq,
                    .nxdomain,
                    out_buf,
                ) catch null;
            }
            return packet.buildStatusReply(pkt, pq, .refused, out_buf) catch
                null;
        }
        _ = rt.stats.forwarded.fetchAdd(1, .monotonic);
        return resp;
    }
    return packet.buildStatusReply(pkt, pq, .servfail, out_buf) catch null;
}

test "dns/server: hosts lookup, rebinding block, canary block & forward" {
    _ = workers;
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
            var count: usize = 0;
            while (count < 2) : (count += 1) {
                var pfd = [1]linux.pollfd{.{
                    .fd = srv,
                    .events = linux.POLL.IN,
                    .revents = 0,
                }};
                const pr: isize = @bitCast(linux.poll(&pfd, 1, 2000));
                if (pr <= 0) return;
                var buf: [512]u8 = undefined;
                var psa: linux.sockaddr.in = undefined;
                var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
                const n: isize = @bitCast(linux.recvfrom(
                    srv,
                    &buf,
                    buf.len,
                    0,
                    @ptrCast(&psa),
                    &plen,
                ));
                if (n < packet.HEADER_LEN) return;
                _ = hits.fetchAdd(1, .monotonic);
                var nb: [256]u8 = undefined;
                const pq = packet.parseQuery(buf[0..@intCast(n)], &nb) catch
                    return;
                var obuf: [512]u8 = undefined;
                const ip: u32 = if (std.mem.startsWith(u8, pq.qname, "rebind"))
                    @bitCast([4]u8{ 169, 254, 169, 254 })
                else
                    @bitCast([4]u8{ 198, 51, 100, 42 });
                const r = packet.buildAReply(
                    buf[0..@intCast(n)],
                    pq,
                    ip,
                    60,
                    &obuf,
                ) catch return;
                _ = linux.sendto(srv, r.ptr, r.len, 0, @ptrCast(&psa), plen);
            }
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
    const s1 = try packet.parseReplySummary(
        processWireQuery(&rt, q1, 0, false, &obuf).?,
    );
    try t.expectEqual(@as(u8, 0), s1.rcode);
    try t.expectEqual(@as(u32, @bitCast([4]u8{ 10, 0, 3, 1 })), s1.a_ipv4_be);

    const q2 = try packet.buildQueryPacket(2, "diosix-parent", 28, &qbuf);
    const s2 = try packet.parseReplySummary(
        processWireQuery(&rt, q2, 0, false, &obuf).?,
    );
    try t.expectEqual(@as(u8, 0), s2.rcode);
    try t.expectEqual(@as(u16, 0), s2.ancount);

    const q3 = try packet.buildQueryPacket(
        3,
        "vault-0002-deadbeefcafe.canary.diosix.internal",
        1,
        &qbuf,
    );
    const s3 = try packet.parseReplySummary(
        processWireQuery(&rt, q3, 2, false, &obuf).?,
    );
    try t.expectEqual(@as(u8, 3), s3.rcode);

    const q4 = try packet.buildQueryPacket(
        0x4242,
        "dl-cdn.alpinelinux.org",
        1,
        &qbuf,
    );
    const s4 = try packet.parseReplySummary(
        processWireQuery(&rt, q4, 0, false, &obuf).?,
    );
    try t.expectEqual(@as(u16, 0x4242), s4.id);
    try t.expectEqual(@as(u8, 0), s4.rcode);
    try t.expectEqual(
        @as(u32, @bitCast([4]u8{ 198, 51, 100, 42 })),
        s4.a_ipv4_be,
    );

    // DSX-042: upstream A record returning IMDS 169.254.169.254 is REFUSED.
    const q5 = try packet.buildQueryPacket(
        0x5555,
        "rebind.example.com",
        1,
        &qbuf,
    );
    const s5 = try packet.parseReplySummary(
        processWireQuery(&rt, q5, 0, false, &obuf).?,
    );
    thr.join();
    try t.expectEqual(@as(u8, 5), s5.rcode);
    try t.expectEqual(@as(usize, 2), upstream_hits.load(.acquire));
    std.testing.refAllDecls(@This());
}
