// DNS Guard Low-Level UDP/TCP Socket Transport & /etc/hosts Resolution.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const packet = @import("packet.zig");
const policy = @import("policy.zig");
pub const cli = @import("transport/cli.zig");

pub const runCliQuery = cli.runCliQuery;

const UDP_TIMEOUT_MS: i64 = 1500;
const TCP_READ_TIMEOUT_MS: i64 = 2000;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));
const E_AGAIN: isize = -@as(isize, @backingInt(linux.E.AGAIN));

pub fn bindUdpOnAddr(port: u16, ip_be: u32, dev_name: ?[:0]const u8) !i32 {
    const stype = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return error.SocketFailed;
    const fd: i32 = @intCast(fd_s);
    errdefer _ = linux.close(fd);

    const enable: c_int = 1;
    _ = linux.setsockopt(
        fd,
        linux.SOL.SOCKET,
        linux.SO.REUSEADDR,
        @ptrCast(&enable),
        @sizeOf(c_int),
    );
    if (dev_name) |dn| {
        const s_rc: isize = @bitCast(linux.setsockopt(
            fd,
            linux.SOL.SOCKET,
            linux.SO.BINDTODEVICE,
            dn.ptr,
            @intCast(dn.len + 1),
        ));
        if (s_rc < 0) return error.BindDeviceFailed;
    }
    var addr: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = ip_be,
        .zero = @splat(0),
    };
    const b: isize = @bitCast(
        linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)),
    );
    if (b < 0) return error.BindFailed;
    return fd;
}

fn waitReadable(fd: i32, deadline_ms: i64) bool {
    while (true) {
        const rem = deadline_ms - common.nowMonotonicMs();
        if (rem <= 0) return false;
        const slice: i32 = @intCast(@min(rem, 1500));
        var pfds = [1]linux.pollfd{.{
            .fd = fd,
            .events = linux.POLL.IN,
            .revents = 0,
        }};
        const rc: isize = @bitCast(linux.poll(&pfds, 1, slice));
        if (rc == E_INTR) continue;
        if (rc <= 0) return false;
        if ((pfds[0].revents & (linux.POLL.IN | linux.POLL.HUP |
            linux.POLL.ERR)) != 0)
        {
            return true;
        }
    }
}

pub fn forwardUdpQuery(
    pq: packet.ParsedQuery,
    upstream: policy.UpstreamAddr,
    out_buf: *[packet.MAX_UDP_PACKET]u8,
) ?[]const u8 {
    if (upstream.ip_be == 0 or upstream.port == 0) return null;

    var rnd: [2]u8 = undefined;
    common.generateEntropyBytes(&rnd) catch return null;
    const rnd_txid: u16 = (@as(u16, rnd[0]) << 8) | rnd[1];

    var req_copy: [packet.MAX_UDP_PACKET]u8 = undefined;
    const req_wire = packet.buildQueryPacket(
        rnd_txid,
        pq.qname,
        pq.qtype,
        &req_copy,
    ) catch return null;

    const stype = linux.SOCK.DGRAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return null;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    const sa: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, upstream.port),
        .addr = upstream.ip_be,
        .zero = @splat(0),
    };
    const cr: isize = @bitCast(
        linux.connect(fd, @ptrCast(&sa), @sizeOf(@TypeOf(sa))),
    );
    if (cr < 0) return null;

    var sent: isize = 0;
    while (true) {
        sent = @bitCast(
            linux.sendto(fd, req_wire.ptr, req_wire.len, 0, null, 0),
        );
        if (sent != E_INTR) break;
    }
    if (sent != @as(isize, @intCast(req_wire.len))) return null;

    const deadline_ms = common.nowMonotonicMs() +| UDP_TIMEOUT_MS;
    while (waitReadable(fd, deadline_ms)) {
        const rn: isize = @bitCast(
            linux.recvfrom(fd, out_buf, out_buf.len, 0, null, null),
        );
        if (rn == E_INTR or rn == E_AGAIN) continue;
        if (rn < packet.HEADER_LEN) return null;
        var rep_len: usize = @intCast(rn);
        if (!packet.verifyUpstreamReplyMatchesQuery(
            out_buf[0..rep_len],
            rnd_txid,
            pq,
        )) {
            continue;
        }
        if (!pq.has_edns and rep_len > 512) {
            rep_len = packet.truncateUdpReplyInPlace(out_buf[0..rep_len]);
        }
        out_buf[0] = @truncate(pq.id >> 8);
        out_buf[1] = @truncate(pq.id & 0xff);
        return out_buf[0..rep_len];
    }
    return null;
}

/// Forwards a DNS query over TCP to `upstream` using RFC 1035 2-byte length
/// framing so large (`>512B`) TCP fallback replies are never UDP-truncated.
pub fn forwardTcpQuery(
    pq: packet.ParsedQuery,
    upstream: policy.UpstreamAddr,
    out_buf: *[packet.MAX_UDP_PACKET]u8,
) ?[]const u8 {
    if (upstream.ip_be == 0 or upstream.port == 0) return null;

    var rnd: [2]u8 = undefined;
    common.generateEntropyBytes(&rnd) catch return null;
    const rnd_txid: u16 = (@as(u16, rnd[0]) << 8) | rnd[1];

    var req_copy: [packet.MAX_UDP_PACKET]u8 = undefined;
    const req_wire = packet.buildQueryPacket(
        rnd_txid,
        pq.qname,
        pq.qtype,
        &req_copy,
    ) catch return null;

    const stype = linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return null;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 2);

    const sa: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, upstream.port),
        .addr = upstream.ip_be,
        .zero = @splat(0),
    };
    if (!connectQuerySocket(fd, &sa)) return null;

    const ql: u16 = @intCast(req_wire.len);
    var hdr: [2]u8 = .{ @truncate(ql >> 8), @truncate(ql & 0xff) };
    net_http.writeAllFd(fd, &hdr) catch return null;
    net_http.writeAllFd(fd, req_wire) catch return null;

    var rl: [2]u8 = undefined;
    if (!readExactFd(fd, &rl)) return null;
    const rep_len: usize = (@as(usize, rl[0]) << 8) | rl[1];
    if (rep_len < packet.HEADER_LEN or rep_len > out_buf.len) return null;
    if (!readExactFd(fd, out_buf[0..rep_len])) return null;
    if (!packet.verifyUpstreamReplyMatchesQuery(
        out_buf[0..rep_len],
        rnd_txid,
        pq,
    )) {
        return null;
    }
    out_buf[0] = @truncate(pq.id >> 8);
    out_buf[1] = @truncate(pq.id & 0xff);
    return out_buf[0..rep_len];
}

pub fn resolveLocalHostIpv4(
    override_hosts: ?[]const u8,
    qname: []const u8,
    via_router_eth0: bool,
) ?u32 {
    if (override_hosts) |hosts| {
        if (net_http.parseHostsIpv4(hosts, qname)) |ip| return ip;
    } else if (common.readBinaryFile(sysconfig.ETC_HOSTS_PATH, 65536)) |raw| {
        defer common.unmapBinaryFile(raw);
        if (net_http.parseHostsIpv4(raw, qname)) |ip| return ip;
    } else |_| {}

    if (!builtin.is_test and !via_router_eth0 and
        (std.ascii.eqlIgnoreCase(qname, "diosix-parent") or
            std.ascii.eqlIgnoreCase(qname, "parent")))
    {
        return net_http.peer.queryIfaceIpv4("diosix0");
    }
    return null;
}

pub fn readExactFd(fd: i32, buf: []u8) bool {
    const deadline_ms = common.nowMonotonicMs() +| TCP_READ_TIMEOUT_MS;
    var off: usize = 0;
    while (off < buf.len) {
        if (!waitReadable(fd, deadline_ms)) return false;
        const n: isize = @bitCast(linux.read(fd, buf.ptr + off, buf.len - off));
        if (n == E_INTR or n == E_AGAIN) continue;
        if (n <= 0) return false;
        off += @intCast(n);
    }
    return true;
}

pub fn connectQuerySocket(fd: i32, sa: *const linux.sockaddr.in) bool {
    const crc: isize = @bitCast(
        linux.connect(fd, @ptrCast(sa), @sizeOf(linux.sockaddr.in)),
    );
    if (crc == 0) return true;
    const e_inprog: isize = -@as(isize, @backingInt(linux.E.INPROGRESS));
    if (crc != e_inprog) return false;

    const deadline_ms = common.nowMonotonicMs() +| TCP_READ_TIMEOUT_MS;
    while (true) {
        const rem = deadline_ms - common.nowMonotonicMs();
        if (rem <= 0) return false;
        const slice: i32 = @intCast(@min(rem, 1500));
        var pfd = [1]linux.pollfd{.{
            .fd = fd,
            .events = linux.POLL.OUT,
            .revents = 0,
        }};
        const pr: isize = @bitCast(linux.poll(&pfd, 1, slice));
        if (pr == E_INTR) continue;
        if (pr <= 0) return false;
        if ((pfd[0].revents & linux.POLL.OUT) == 0) return false;
        var so_err: i32 = 0;
        var optlen: u32 = @sizeOf(i32);
        const gr: isize = @bitCast(linux.getsockopt(
            fd,
            linux.SOL.SOCKET,
            linux.SO.ERROR,
            @ptrCast(&so_err),
            &optlen,
        ));
        return gr == 0 and so_err == 0;
    }
}

test "dns/transport: UDP NONBLOCK, TCP >512B forward & TXID restore" {
    _ = cli;
    const fd = try bindUdpOnAddr(0, @bitCast([4]u8{ 127, 0, 0, 1 }), null);
    defer _ = linux.close(fd);
    // GAP-064: UDP socket must be non-blocking (empty recv returns EAGAIN).
    var empty_b: [16]u8 = undefined;
    const nb_rc: isize = @bitCast(
        linux.recvfrom(fd, &empty_b, empty_b.len, 0, null, null),
    );
    try std.testing.expectEqual(E_AGAIN, nb_rc);

    const ip = resolveLocalHostIpv4(
        "10.0.3.1 diosix-parent\n",
        "diosix-parent",
        false,
    );
    try std.testing.expectEqual(@as(?u32, @bitCast([4]u8{ 10, 0, 3, 1 })), ip);

    var sa: linux.sockaddr.in = undefined;
    var slen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try std.testing.expectEqual(
        @as(usize, 0),
        linux.getsockname(fd, @ptrCast(&sa), &slen),
    );
    const port = std.mem.bigToNative(u16, sa.port);
    const th = try std.Thread.spawn(.{}, mockDnsServer, .{fd});
    defer th.join();

    var qbuf: [256]u8 = undefined;
    const qpkt = try packet.buildQueryPacket(0x4242, "example.com", 1, &qbuf);
    var nbuf: [256]u8 = undefined;
    const pq = try packet.parseQuery(qpkt, &nbuf);
    var out: [packet.MAX_UDP_PACKET]u8 = undefined;
    const up = policy.UpstreamAddr{
        .ip_be = @bitCast([4]u8{ 127, 0, 0, 1 }),
        .port = port,
    };
    const resp = forwardUdpQuery(pq, up, &out) orelse return error.ForwardFail;
    const sum = try packet.parseReplySummary(resp);
    try std.testing.expectEqual(@as(u16, 0x4242), sum.id);
    try std.testing.expect(sum.has_a);

    // GAP-064: forwardTcpQuery preserves >512B upstream TCP replies intact.
    const lfd = try net_http.peer.bindTcpOnAddr(
        0,
        @bitCast([4]u8{ 127, 0, 0, 1 }),
        null,
    );
    defer _ = linux.close(lfd);
    var tsa: linux.sockaddr.in = undefined;
    var tlen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try std.testing.expectEqual(
        @as(usize, 0),
        linux.getsockname(lfd, @ptrCast(&tsa), &tlen),
    );
    const tport = std.mem.bigToNative(u16, tsa.port);
    const tth = try std.Thread.spawn(.{}, mockLargeTcpDnsServer, .{lfd});
    defer tth.join();

    const tcp_up = policy.UpstreamAddr{
        .ip_be = @bitCast([4]u8{ 127, 0, 0, 1 }),
        .port = tport,
    };
    const tcp_resp = forwardTcpQuery(pq, tcp_up, &out) orelse
        return error.ForwardFail;
    try std.testing.expect(tcp_resp.len > 512);
    try std.testing.expectEqual(@as(u16, 0x4242), (@as(u16, tcp_resp[0]) << 8) |
        tcp_resp[1]);
    // TC bit (0x0200) must remain clear on full TCP response.
    try std.testing.expectEqual(@as(u8, 0), tcp_resp[2] & 0x02);
    std.testing.refAllDecls(@This());
}

fn mockDnsServer(fd: i32) void {
    const deadline = common.nowMonotonicMs() +| 2000;
    if (!waitReadable(fd, deadline)) return;
    var req: [packet.MAX_UDP_PACKET]u8 = undefined;
    var from: linux.sockaddr.in = undefined;
    var flen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    const rn: isize = @bitCast(
        linux.recvfrom(fd, &req, req.len, 0, @ptrCast(&from), &flen),
    );
    if (rn < packet.HEADER_LEN) return;
    var nb: [256]u8 = undefined;
    const pq = packet.parseQuery(req[0..@intCast(rn)], &nb) catch return;
    var rep: [512]u8 = undefined;
    const ip_be: u32 = @bitCast([4]u8{ 93, 184, 216, 34 });
    const real = packet.buildAReply(
        req[0..@intCast(rn)],
        pq,
        ip_be,
        60,
        &rep,
    ) catch return;
    var spoof: [512]u8 = undefined;
    @memcpy(spoof[0..real.len], real);
    spoof[0] ^= 0xff;
    _ = linux.sendto(fd, &spoof, real.len, 0, @ptrCast(&from), flen);
    _ = linux.sendto(fd, real.ptr, real.len, 0, @ptrCast(&from), flen);
}

fn mockLargeTcpDnsServer(lfd: i32) void {
    var psa: linux.sockaddr.in = undefined;
    var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    const cfd_s: isize = @bitCast(
        linux.accept4(lfd, @ptrCast(&psa), &plen, linux.SOCK.CLOEXEC),
    );
    if (cfd_s < 0) return;
    const cfd: i32 = @intCast(cfd_s);
    defer _ = linux.close(cfd);

    var rl: [2]u8 = undefined;
    if (!readExactFd(cfd, &rl)) return;
    const mlen: usize = (@as(usize, rl[0]) << 8) | rl[1];
    if (mlen < packet.HEADER_LEN or mlen > 512) return;
    var req: [512]u8 = undefined;
    if (!readExactFd(cfd, req[0..mlen])) return;
    var nb: [256]u8 = undefined;
    const pq = packet.parseQuery(req[0..mlen], &nb) catch return;

    // Build a >512B reply with 40 A records (40 * 16 = 640B answer section).
    var rep: [1024]u8 = undefined;
    _ = packet.buildStatusReply(req[0..mlen], pq, .noerror, &rep) catch return;
    rep[6] = 0;
    rep[7] = 40;
    var off = pq.question_end;
    const ip_be: u32 = @bitCast([4]u8{ 198, 51, 100, 42 });
    var i: usize = 0;
    while (i < 40) : (i += 1) {
        rep[off] = 0xc0;
        rep[off + 1] = 0x0c;
        rep[off + 2] = 0;
        rep[off + 3] = 1;
        rep[off + 4] = 0;
        rep[off + 5] = 1;
        @memset(rep[off + 6 .. off + 10], 0);
        rep[off + 9] = 60;
        rep[off + 10] = 0;
        rep[off + 11] = 4;
        @memcpy(rep[off + 12 .. off + 16], std.mem.asBytes(&ip_be));
        off += 16;
    }
    const ol: u16 = @intCast(off);
    var oh: [2]u8 = .{ @truncate(ol >> 8), @truncate(ol & 0xff) };
    net_http.writeAllFd(cfd, &oh) catch return;
    net_http.writeAllFd(cfd, rep[0..off]) catch return;
}
