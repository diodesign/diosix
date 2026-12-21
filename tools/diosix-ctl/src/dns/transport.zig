// DNS Guard Low-Level UDP/TCP Socket Transport & /etc/hosts Resolution.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
const packet = @import("packet.zig");
const policy = @import("policy.zig");

const UDP_TIMEOUT_MS: i64 = 1500;
const TCP_READ_TIMEOUT_MS: i64 = 2000;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));
const E_AGAIN: isize = -@as(isize, @backingInt(linux.E.AGAIN));

pub fn bindUdpOnAddr(port: u16, ip_be: u32, dev_name: ?[:0]const u8) !i32 {
    const stype = linux.SOCK.DGRAM | linux.SOCK.CLOEXEC;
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

fn cliErr(msg: []const u8) void {
    common.printFmt("Error: {s}\n", .{msg});
    if (!builtin.is_test) std.process.exit(1);
}

fn parseQTypeArg(raw: []const u8) u16 {
    if (std.ascii.eqlIgnoreCase(raw, "A")) return 1;
    if (std.ascii.eqlIgnoreCase(raw, "NS")) return 2;
    if (std.ascii.eqlIgnoreCase(raw, "CNAME")) return 5;
    if (std.ascii.eqlIgnoreCase(raw, "SOA")) return 6;
    if (std.ascii.eqlIgnoreCase(raw, "NULL")) return 10;
    if (std.ascii.eqlIgnoreCase(raw, "PTR")) return 12;
    if (std.ascii.eqlIgnoreCase(raw, "MX")) return 15;
    if (std.ascii.eqlIgnoreCase(raw, "TXT")) return 16;
    if (std.ascii.eqlIgnoreCase(raw, "AAAA")) return 28;
    if (std.ascii.eqlIgnoreCase(raw, "SRV")) return 33;
    return std.fmt.parseInt(u16, raw, 10) catch 1;
}

fn connectQuerySocket(fd: i32, sa: *const linux.sockaddr.in) bool {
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

pub fn runCliQuery(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_mode: bool,
) void {
    var domain: ?[]const u8 = null;
    var server_ip: ?[]const u8 = null;
    var port: u16 = sysconfig.DEFAULT_DNS_PORT;
    var qtype: u16 = 1;
    var use_tcp = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.mem.eql(u8, s, "--server") and i + 1 < args.len) {
            i += 1;
            server_ip = std.mem.span(args[i]);
        } else if (std.mem.eql(u8, s, "--port") and i + 1 < args.len) {
            i += 1;
            const pv = std.fmt.parseInt(u16, std.mem.span(args[i]), 10) catch 0;
            if (pv == 0) return cliErr("Invalid --port value.");
            port = pv;
        } else if (std.mem.eql(u8, s, "--type") and i + 1 < args.len) {
            i += 1;
            qtype = parseQTypeArg(std.mem.span(args[i]));
        } else if (std.mem.eql(u8, s, "--tcp")) {
            use_tcp = true;
        } else if (!std.mem.startsWith(u8, s, "-") and domain == null) {
            domain = s;
        }
    }
    const dom = domain orelse {
        common.printStr(
            "Usage: dsx dns query <domain> [--server IP] [--tcp]\n",
        );
        return;
    };
    const ip_be: u32 = if (server_ip) |sip|
        ssh.parseIpv4(sip) orelse return cliErr("Invalid --server IPv4.")
    else blk: {
        const raw = common.readBinaryFile(
            sysconfig.RESOLV_CONF_PATH,
            4096,
        ) catch "";
        defer if (raw.len > 0) common.unmapBinaryFile(raw);
        if (policy.pickUpstreamFromResolv(raw, null, null)) |u| {
            break :blk u.ip_be;
        }
        break :blk net_http.peer.queryIfaceIpv4("diosix0") orelse
            ssh.parseIpv4("127.0.0.1") orelse 0;
    };

    var rnd: [2]u8 = undefined;
    common.generateEntropyBytes(&rnd) catch return cliErr("RNG unavailable.");
    const txid: u16 = (@as(u16, rnd[0]) << 8) | rnd[1];
    var qbuf: [512]u8 = undefined;
    const pkt = packet.buildQueryPacket(txid, dom, qtype, &qbuf) catch
        return cliErr("Invalid query domain.");
    var qnbuf: [256]u8 = undefined;
    const pq = packet.parseQuery(pkt, &qnbuf) catch return;

    const stype: u32 = if (use_tcp)
        linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC
    else
        linux.SOCK.DGRAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 2);

    var sa: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = ip_be,
        .zero = @splat(0),
    };
    if (!connectQuerySocket(fd, &sa)) return cliErr("DNS connect failed.");

    var rbuf: [packet.MAX_UDP_PACKET]u8 = undefined;
    var rlen: usize = 0;
    if (use_tcp) {
        const ql: u16 = @intCast(pkt.len);
        var hdr: [2]u8 = .{ @truncate(ql >> 8), @truncate(ql & 0xff) };
        net_http.writeAllFd(fd, &hdr) catch return cliErr("TCP write failed.");
        net_http.writeAllFd(fd, pkt) catch return cliErr("TCP write failed.");
        var rl: [2]u8 = undefined;
        if (readExactFd(fd, &rl)) {
            const exp: usize = (@as(usize, rl[0]) << 8) | rl[1];
            if (exp <= rbuf.len and readExactFd(fd, rbuf[0..exp])) {
                rlen = exp;
            }
        }
    } else {
        _ = linux.write(fd, pkt.ptr, pkt.len);
        const rn: isize = @bitCast(linux.read(fd, &rbuf, rbuf.len));
        if (rn > 0) rlen = @intCast(rn);
    }

    if (rlen < packet.HEADER_LEN or
        !packet.verifyUpstreamReplyMatchesQuery(rbuf[0..rlen], txid, pq))
    {
        return cliErr("DNS query timed out or reply mismatched.");
    }
    const sum = packet.parseReplySummary(rbuf[0..rlen]) catch
        return cliErr("Malformed DNS response.");
    var ipb: [16]u8 = undefined;
    const ans_ip = if (sum.has_a)
        net_http.formatIpv4(sum.a_ipv4_be, &ipb)
    else
        "";
    if (json_mode) {
        const de = common.escapeJsonAlloc(allocator, dom) catch return;
        defer allocator.free(de);
        common.printFmt(
            "{{\"domain\":\"{s}\",\"qtype\":{d},\"rcode\":{d}," ++
                "\"rcode_name\":\"{s}\",\"answers\":{d},\"ip\":\"{s}\"}}\n",
            .{
                de,
                qtype,
                sum.rcode,
                packet.rcodeName(sum.rcode),
                sum.ancount,
                ans_ip,
            },
        );
    } else {
        common.printFmt("{s}: {s} answers={d} ip={s}\n", .{
            dom, packet.rcodeName(sum.rcode), sum.ancount, ans_ip,
        });
    }
}

test "dns/transport: UDP bind hosts resolve and TXID restore" {
    const fd = try bindUdpOnAddr(0, @bitCast([4]u8{ 127, 0, 0, 1 }), null);
    defer _ = linux.close(fd);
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
    const cflags =
        linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const cfd: i32 = @intCast(linux.socket(linux.AF.INET, cflags, 0));
    defer _ = linux.close(cfd);
    try std.testing.expect(connectQuerySocket(cfd, &tsa));
    try std.testing.expectEqual(@as(u16, 12), parseQTypeArg("PTR"));
    try std.testing.expectEqual(@as(u16, 2), parseQTypeArg("NS"));
    try std.testing.expectEqual(@as(u16, 6), parseQTypeArg("SOA"));
    try std.testing.expectEqual(@as(u16, 33), parseQTypeArg("SRV"));
    try std.testing.expectEqual(@as(u16, 1), parseQTypeArg("a"));
    try std.testing.expectEqual(@as(u16, 28), parseQTypeArg("28"));
    std.testing.refAllDecls(@This());
}

fn mockDnsServer(fd: i32) void {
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
