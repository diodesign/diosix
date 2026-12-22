// Live DNS Resolution CLI (`dsx dns query`) & Strict QTYPE Argument Parser.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const packet = @import("../packet.zig");
const policy = @import("../policy.zig");
const transport = @import("../transport.zig");

const QueryFlag = enum {
    @"--server",
    @"--port",
    @"--type",
    @"--tcp",
    @"--json",
    @"-j",
};

const QTypeName = enum {
    a,
    ns,
    cname,
    soa,
    null,
    ptr,
    mx,
    txt,
    aaaa,
    srv,
    any,
};

fn cliErr(msg: []const u8) void {
    common.printFmt("Error: {s}\n", .{msg});
    common.failExit();
}

pub fn parseQTypeArg(raw: []const u8) ?u16 {
    if (raw.len == 0) return null;
    if (raw.len <= 8) {
        var lc: [8]u8 = undefined;
        for (raw, 0..) |c, idx| lc[idx] = std.ascii.toLower(c);
        if (std.meta.stringToEnum(QTypeName, lc[0..raw.len])) |qt| {
            return switch (qt) {
                .a => 1,
                .ns => 2,
                .cname => 5,
                .soa => 6,
                .null => 10,
                .ptr => 12,
                .mx => 15,
                .txt => 16,
                .aaaa => 28,
                .srv => 33,
                .any => 255,
            };
        }
    }
    for (raw) |c| {
        if (!std.ascii.isDigit(c)) return null;
    }
    const num = std.fmt.parseInt(u16, raw, 10) catch return null;
    if (num == 0) return null;
    return num;
}

pub const ParsedQueryArgs = struct {
    domain: []const u8,
    server_ip: ?[]const u8 = null,
    port: u16 = sysconfig.DEFAULT_DNS_PORT,
    qtype: u16 = 1,
    use_tcp: bool = false,
};

pub const QueryArgError = error{
    MissingDomain,
    MissingFlagValue,
    InvalidPort,
    InvalidType,
    UnknownFlag,
    UnexpectedArg,
};

pub fn parseCliQueryArgs(
    args: []const [*:0]const u8,
) QueryArgError!ParsedQueryArgs {
    var domain: ?[]const u8 = null;
    var server_ip: ?[]const u8 = null;
    var port: u16 = sysconfig.DEFAULT_DNS_PORT;
    var qtype: u16 = 1;
    var use_tcp = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(QueryFlag, s)) |fl| {
            switch (fl) {
                .@"--server" => {
                    if (i + 1 >= args.len) return error.MissingFlagValue;
                    i += 1;
                    server_ip = std.mem.span(args[i]);
                },
                .@"--port" => {
                    if (i + 1 >= args.len) return error.MissingFlagValue;
                    i += 1;
                    const pv = std.fmt.parseInt(
                        u16,
                        std.mem.span(args[i]),
                        10,
                    ) catch 0;
                    if (pv == 0) return error.InvalidPort;
                    port = pv;
                },
                .@"--type" => {
                    if (i + 1 >= args.len) return error.MissingFlagValue;
                    i += 1;
                    qtype = parseQTypeArg(std.mem.span(args[i])) orelse
                        return error.InvalidType;
                },
                .@"--tcp" => use_tcp = true,
                .@"--json", .@"-j" => {},
            }
        } else if (std.mem.startsWith(u8, s, "-")) {
            return error.UnknownFlag;
        } else if (domain == null) {
            domain = s;
        } else {
            return error.UnexpectedArg;
        }
    }
    const dom = domain orelse return error.MissingDomain;
    return .{
        .domain = dom,
        .server_ip = server_ip,
        .port = port,
        .qtype = qtype,
        .use_tcp = use_tcp,
    };
}

pub fn runCliQuery(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_mode: bool,
) void {
    const qa = parseCliQueryArgs(args) catch |err| {
        return switch (err) {
            error.MissingDomain => cliErr(
                "Usage: dsx dns query <domain> [--server IP] [--tcp]",
            ),
            error.MissingFlagValue => cliErr("Missing value for query option."),
            error.InvalidPort => cliErr("Invalid --port value."),
            error.InvalidType => cliErr("Invalid --type value."),
            error.UnknownFlag => cliErr("Unknown option for 'dns query'."),
            error.UnexpectedArg => cliErr("Unexpected extra query argument."),
        };
    };
    const ip_be: u32 = if (qa.server_ip) |sip|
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
    const pkt = packet.buildQueryPacket(txid, qa.domain, qa.qtype, &qbuf) catch
        return cliErr("Invalid query domain.");
    var qnbuf: [256]u8 = undefined;
    const pq = packet.parseQuery(pkt, &qnbuf) catch
        return cliErr("Invalid query packet.");

    const stype: u32 = if (qa.use_tcp)
        linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC
    else
        linux.SOCK.DGRAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return cliErr("Failed to create DNS socket.");
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 2);

    var sa: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, qa.port),
        .addr = ip_be,
        .zero = @splat(0),
    };
    if (!transport.connectQuerySocket(fd, &sa)) {
        return cliErr("DNS connect failed.");
    }

    var rbuf: [packet.MAX_UDP_PACKET]u8 = undefined;
    var rlen: usize = 0;
    if (qa.use_tcp) {
        const ql: u16 = @intCast(pkt.len);
        var hdr: [2]u8 = .{ @truncate(ql >> 8), @truncate(ql & 0xff) };
        net_http.writeAllFd(fd, &hdr) catch return cliErr("TCP write failed.");
        net_http.writeAllFd(fd, pkt) catch return cliErr("TCP write failed.");
        var rl: [2]u8 = undefined;
        if (transport.readExactFd(fd, &rl)) {
            const exp: usize = (@as(usize, rl[0]) << 8) | rl[1];
            if (exp <= rbuf.len and transport.readExactFd(fd, rbuf[0..exp])) {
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
        const de = common.escapeJsonAlloc(allocator, qa.domain) catch return;
        defer allocator.free(de);
        common.printFmt(
            "{{\"domain\":\"{s}\",\"qtype\":{d},\"rcode\":{d}," ++
                "\"rcode_name\":\"{s}\",\"answers\":{d},\"ip\":\"{s}\"}}\n",
            .{
                de,
                qa.qtype,
                sum.rcode,
                packet.rcodeName(sum.rcode),
                sum.ancount,
                ans_ip,
            },
        );
    } else {
        common.printFmt("{s}: {s} answers={d} ip={s}\n", .{
            qa.domain, packet.rcodeName(sum.rcode), sum.ancount, ans_ip,
        });
    }
}

test "dns/transport/cli: GAP-064 strict --type and unknown-flag rejection" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(@as(?u16, 12), parseQTypeArg("PTR"));
    try t.expectEqual(@as(?u16, 2), parseQTypeArg("NS"));
    try t.expectEqual(@as(?u16, 6), parseQTypeArg("SOA"));
    try t.expectEqual(@as(?u16, 33), parseQTypeArg("SRV"));
    try t.expectEqual(@as(?u16, 1), parseQTypeArg("a"));
    try t.expectEqual(@as(?u16, 28), parseQTypeArg("28"));
    try t.expectEqual(@as(?u16, null), parseQTypeArg("BOGUS"));
    try t.expectEqual(@as(?u16, null), parseQTypeArg("0"));
    try t.expectEqual(@as(?u16, null), parseQTypeArg(""));
    try t.expectEqual(@as(?u16, null), parseQTypeArg("+1"));

    const bad_type = [_][*:0]const u8{ "example.com", "--type", "BOGUS" };
    try t.expectError(error.InvalidType, parseCliQueryArgs(&bad_type));
    const unk_flag = [_][*:0]const u8{ "example.com", "--bogus" };
    try t.expectError(error.UnknownFlag, parseCliQueryArgs(&unk_flag));
    const miss_val = [_][*:0]const u8{ "example.com", "--port" };
    try t.expectError(error.MissingFlagValue, parseCliQueryArgs(&miss_val));
    const ok_args = [_][*:0]const u8{
        "example.com", "--type", "TXT", "--tcp", "--json",
    };
    const parsed = try parseCliQueryArgs(&ok_args);
    try t.expectEqualStrings("example.com", parsed.domain);
    try t.expectEqual(@as(u16, 16), parsed.qtype);
    try t.expect(parsed.use_tcp);
}
