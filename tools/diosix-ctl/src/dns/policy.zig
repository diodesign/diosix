// DNS Resolver Policy: Config, Domain Allowlists, Canaries & Upstreams.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");

const store = @import("store.zig");

pub const isValidCanaryDomain = store.isValidCanaryDomain;
pub const listCanariesAlloc = store.listCanariesAlloc;
pub const addCanaryAtPath = store.addCanaryAtPath;
pub const removeCanaryAtPath = store.removeCanaryAtPath;
pub const setChildAllowlistAtPath = store.setChildAllowlistAtPath;

pub const BUILTIN_CANARY_SUFFIXES = [_][]const u8{
    "canary.diosix.internal",
    "parent-vault.diosix.internal",
    "steward-keys.diosix.internal",
    "metadata.google.internal",
    "instance-data.ec2.internal",
};

pub const MAX_POLICY_LIST_BYTES: usize = 2048;

pub const DnsConfig = struct {
    upstream_buf: [64]u8 = @splat(0),
    upstream_len: usize = 0,
    max_label_len: usize = 36,
    max_sub_bytes: usize = 52,
    max_distinct_subs_per_min: usize = 15,
    auto_jail_canary: bool = true,
    auto_jail_tunnel: bool = false,
    auto_jail_policy: bool = false,
    alert_unallowed: bool = true,
    default_allow_buf: [MAX_POLICY_LIST_BYTES]u8 = @splat(0),
    default_allow_len: usize = 0,
    extra_canary_buf: [MAX_POLICY_LIST_BYTES]u8 = @splat(0),
    extra_canary_len: usize = 0,

    pub fn upstream(self: *const DnsConfig) []const u8 {
        return self.upstream_buf[0..self.upstream_len];
    }

    pub fn defaultAllow(self: *const DnsConfig) []const u8 {
        return self.default_allow_buf[0..self.default_allow_len];
    }

    pub fn extraCanaries(self: *const DnsConfig) []const u8 {
        return self.extra_canary_buf[0..self.extra_canary_len];
    }
};

const DnsConfigKey = enum {
    dns_upstream,
    dns_max_label_len,
    dns_max_sub_bytes,
    dns_max_distinct_subs_per_min,
    auto_jail_dns_canary,
    auto_jail_dns_tunnel,
    auto_jail_dns_policy,
    dns_alert_unallowed,
    dns_allow_domains,
    dns_canary_domains,
};

fn parseBoolVal(v: []const u8) ?bool {
    if (std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "1")) return true;
    if (std.mem.eql(u8, v, "false") or std.mem.eql(u8, v, "0")) return false;
    return null;
}

fn copyIntoChecked(buf: []u8, len_out: *usize, val: []const u8) void {
    if (val.len > buf.len) {
        common.printFmt(
            "Warning: DNS config value exceeds {d}B limit; ignored.\n",
            .{buf.len},
        );
        return;
    }
    common.setFixedBuf(buf, len_out, val);
}

pub fn loadDnsConfigFromPath(path: []const u8) DnsConfig {
    var cfg = DnsConfig{};
    const raw = common.readBinaryFile(path, 65536) catch return cfg;
    defer common.unmapBinaryFile(raw);

    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = common.stripTomlComment(line_raw);
        if (line.len == 0 or line[0] == '[') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = common.trimWhitespace(line[0..eq]);
        const v = common.unquoteToml(line[eq + 1 ..]);
        const dk = std.meta.stringToEnum(DnsConfigKey, k) orelse continue;
        switch (dk) {
            .dns_upstream => copyIntoChecked(
                &cfg.upstream_buf,
                &cfg.upstream_len,
                v,
            ),
            .dns_max_label_len => {
                cfg.max_label_len = std.fmt.parseInt(usize, v, 10) catch
                    cfg.max_label_len;
            },
            .dns_max_sub_bytes => {
                cfg.max_sub_bytes = std.fmt.parseInt(usize, v, 10) catch
                    cfg.max_sub_bytes;
            },
            .dns_max_distinct_subs_per_min => {
                cfg.max_distinct_subs_per_min = std.fmt.parseInt(
                    usize,
                    v,
                    10,
                ) catch cfg.max_distinct_subs_per_min;
            },
            .auto_jail_dns_canary => {
                if (parseBoolVal(v)) |b| cfg.auto_jail_canary = b;
            },
            .auto_jail_dns_tunnel => {
                if (parseBoolVal(v)) |b| cfg.auto_jail_tunnel = b;
            },
            .auto_jail_dns_policy => {
                if (parseBoolVal(v)) |b| cfg.auto_jail_policy = b;
            },
            .dns_alert_unallowed => {
                if (parseBoolVal(v)) |b| cfg.alert_unallowed = b;
            },
            .dns_allow_domains => copyIntoChecked(
                &cfg.default_allow_buf,
                &cfg.default_allow_len,
                v,
            ),
            .dns_canary_domains => copyIntoChecked(
                &cfg.extra_canary_buf,
                &cfg.extra_canary_len,
                v,
            ),
        }
    }
    return cfg;
}

pub const UpstreamAddr = struct {
    ip_be: u32,
    port: u16,
};

pub fn parseIpPortSpec(spec: []const u8) ?UpstreamAddr {
    const t = common.trimWhitespace(spec);
    if (t.len == 0) return null;
    if (std.mem.lastIndexOfScalar(u8, t, ':')) |c| {
        const ip = ssh.parseIpv4(t[0..c]) orelse return null;
        const port = std.fmt.parseInt(u16, t[c + 1 ..], 10) catch return null;
        if (port == 0) return null;
        return .{ .ip_be = ip, .port = port };
    }
    const ip = ssh.parseIpv4(t) orelse return null;
    return .{ .ip_be = ip, .port = sysconfig.DEFAULT_DNS_PORT };
}

pub fn isSafeUpstreamIp(
    ip_be: u32,
    bind_ip_be: u32,
    self_br_ip: ?u32,
    self_eth_ip: ?u32,
    bind_port: u16,
    up_port: u16,
    allow_loopback_diff_port: bool,
) bool {
    const b: [4]u8 = @bitCast(ip_be);
    if (ip_be == 0 or b[0] >= 224) return false;
    if (b[0] == 169 and b[1] == 254) return false;
    if (b[0] == 127) {
        if (!allow_loopback_diff_port or up_port == bind_port) return false;
    }
    if (up_port == bind_port) {
        if (bind_ip_be != 0 and ip_be == bind_ip_be) return false;
        if (self_br_ip) |br| if (ip_be == br) return false;
        if (self_eth_ip) |eth| if (ip_be == eth) return false;
    }
    return true;
}

pub fn pickUpstreamFromResolv(
    resolv_raw: []const u8,
    self_br_ip: ?u32,
    self_eth_ip: ?u32,
) ?UpstreamAddr {
    var lines = std.mem.splitScalar(u8, resolv_raw, '\n');
    while (lines.next()) |line_raw| {
        const line = common.stripTomlComment(line_raw);
        if (!std.mem.startsWith(u8, line, "nameserver")) continue;
        const ip_s = common.trimWhitespace(line["nameserver".len..]);
        if (std.mem.indexOfScalar(u8, ip_s, ':') != null) continue;
        const ip_be = ssh.parseIpv4(ip_s) orelse continue;
        if (!isSafeUpstreamIp(
            ip_be,
            0,
            self_br_ip,
            self_eth_ip,
            sysconfig.DEFAULT_DNS_PORT,
            sysconfig.DEFAULT_DNS_PORT,
            false,
        )) {
            continue;
        }
        return .{ .ip_be = ip_be, .port = sysconfig.DEFAULT_DNS_PORT };
    }
    return null;
}

pub fn resolveUpstreamAddrForBind(
    cfg: *const DnsConfig,
    bind_ip_be: u32,
    bind_port: u16,
) UpstreamAddr {
    const br_ip = net_http.peer.queryIfaceIpv4("diosix0");
    const eth_ip = net_http.peer.queryIfaceIpv4("eth0");
    if (parseIpPortSpec(cfg.upstream())) |u| {
        if (isSafeUpstreamIp(
            u.ip_be,
            bind_ip_be,
            br_ip,
            eth_ip,
            bind_port,
            u.port,
            true,
        )) {
            return u;
        }
        return .{ .ip_be = 0, .port = 0 };
    }
    if (common.readBinaryFile(sysconfig.RESOLV_CONF_PATH, 4096)) |raw| {
        defer common.unmapBinaryFile(raw);
        if (pickUpstreamFromResolv(raw, br_ip, eth_ip)) |u| {
            if (isSafeUpstreamIp(
                u.ip_be,
                bind_ip_be,
                br_ip,
                eth_ip,
                bind_port,
                u.port,
                false,
            )) {
                return u;
            }
        }
    } else |_| {}
    const fb = ssh.parseIpv4("10.0.2.3") orelse 0;
    if (isSafeUpstreamIp(fb, bind_ip_be, br_ip, eth_ip, bind_port, 53, false)) {
        return .{ .ip_be = fb, .port = sysconfig.DEFAULT_DNS_PORT };
    }
    return .{ .ip_be = 0, .port = 0 };
}

pub fn resolveUpstreamAddr(cfg: *const DnsConfig) UpstreamAddr {
    return resolveUpstreamAddrForBind(cfg, 0, sysconfig.DEFAULT_DNS_PORT);
}

/// Strict label-boundary domain matcher (`qname == rule` or `qname` ends with
/// `.rule`). Strips trailing dots and optional leading `*.` / `.` on `rule`.
pub fn domainMatchesRule(qname_raw: []const u8, rule_raw: []const u8) bool {
    const qn = std.mem.trim(u8, common.trimWhitespace(qname_raw), ".");
    var rl = common.trimWhitespace(rule_raw);
    if (std.mem.eql(u8, rl, "*")) return true;
    if (std.mem.startsWith(u8, rl, "*.")) rl = rl[2..];
    rl = std.mem.trim(u8, rl, ".");
    if (qn.len == 0 or rl.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(qn, rl)) return true;
    if (qn.len <= rl.len) return false;
    const dot_idx = qn.len - rl.len - 1;
    return qn[dot_idx] == '.' and
        std.ascii.eqlIgnoreCase(qn[dot_idx + 1 ..], rl);
}

pub fn matchesCanaryDomain(
    qname: []const u8,
    cfg: *const DnsConfig,
    canaries_path: []const u8,
) bool {
    for (BUILTIN_CANARY_SUFFIXES) |sfx| {
        if (domainMatchesRule(qname, sfx)) return true;
    }
    var cfg_it = std.mem.splitScalar(u8, cfg.extraCanaries(), ',');
    while (cfg_it.next()) |tok| {
        if (domainMatchesRule(qname, tok)) return true;
    }
    const raw = common.readBinaryFile(canaries_path, 65536) catch return false;
    defer common.unmapBinaryFile(raw);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |lr| {
        const ln = common.stripTomlComment(lr);
        if (ln.len == 0) continue;
        if (domainMatchesRule(qname, ln)) return true;
    }
    return false;
}

pub const AllowOutcome = enum {
    allowed,
    denied_silent,
    denied_explicit,
};

pub fn lookupChildRuleBuf(
    policy_path: []const u8,
    cid: usize,
    cfg: *const DnsConfig,
    out_buf: *[MAX_POLICY_LIST_BYTES]u8,
) []const u8 {
    var cid_buf: [24]u8 = undefined;
    const cid_s = std.fmt.bufPrint(&cid_buf, "{d}", .{cid}) catch "0";
    if (common.readBinaryFile(policy_path, 65536)) |raw| {
        defer common.unmapBinaryFile(raw);
        var exact: ?[]const u8 = null;
        var wild: ?[]const u8 = null;
        var lines = std.mem.splitScalar(u8, raw, '\n');
        while (lines.next()) |lr| {
            const ln = common.stripTomlComment(lr);
            if (ln.len == 0) continue;
            var it = std.mem.tokenizeAny(u8, ln, " \t");
            const k = it.next() orelse continue;
            const v = it.next() orelse continue;
            if (std.mem.eql(u8, k, cid_s)) exact = v;
            if (std.mem.eql(u8, k, "*")) wild = v;
        }
        if (exact) |e| {
            if (e.len <= out_buf.len) {
                @memcpy(out_buf[0..e.len], e);
                return out_buf[0..e.len];
            }
        }
        if (wild) |w| {
            if (w.len <= out_buf.len) {
                @memcpy(out_buf[0..w.len], w);
                return out_buf[0..w.len];
            }
        }
    } else |_| {}
    const def = cfg.defaultAllow();
    if (def.len > 0 and def.len <= out_buf.len) {
        @memcpy(out_buf[0..def.len], def);
        return out_buf[0..def.len];
    }
    out_buf[0] = '*';
    return out_buf[0..1];
}

pub fn evaluateDomainAllowlistAtPath(
    policy_path: []const u8,
    cid: usize,
    qname: []const u8,
    allow_external_net: bool,
    cfg: *const DnsConfig,
) AllowOutcome {
    var rule_buf: [MAX_POLICY_LIST_BYTES]u8 = undefined;
    const csv = lookupChildRuleBuf(policy_path, cid, cfg, &rule_buf);
    if (std.mem.eql(u8, csv, "*")) {
        return if (allow_external_net) .allowed else .denied_silent;
    }
    if (!allow_external_net) return .denied_explicit;
    if (std.ascii.eqlIgnoreCase(csv, "none")) return .denied_explicit;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |tok| {
        if (domainMatchesRule(qname, tok)) return .allowed;
    }
    return .denied_explicit;
}

test "dns/policy: label boundary rules allowlist CRUD and canary matching" {
    const a = std.testing.allocator;
    const t = std.testing;
    try t.expect(
        domainMatchesRule("dl-cdn.alpinelinux.org", "alpinelinux.org"),
    );
    try t.expect(domainMatchesRule("alpinelinux.org.", "*.alpinelinux.org"));
    try t.expect(!domainMatchesRule("evil-alpinelinux.org", "alpinelinux.org"));

    const linux = std.os.linux;
    _ = linux.mkdir("/tmp/diosix-dns-pol-test", 0o700);
    const pol_p = "/tmp/diosix-dns-pol-test/pol.tab";
    const can_p = "/tmp/diosix-dns-pol-test/can.txt";
    const lk_p = "/tmp/diosix-dns-pol-test/dns.lock";
    defer {
        _ = linux.unlink(pol_p);
        _ = linux.unlink(can_p);
        _ = linux.unlink(lk_p);
        _ = linux.rmdir("/tmp/diosix-dns-pol-test");
    }

    const cfg = DnsConfig{};
    try t.expect(!cfg.auto_jail_tunnel);
    try setChildAllowlistAtPath(
        a,
        pol_p,
        lk_p,
        "2",
        "alpinelinux.org,cdn-check.com",
    );
    try setChildAllowlistAtPath(a, pol_p, lk_p, "6", "NONE");
    try t.expectEqual(
        AllowOutcome.allowed,
        evaluateDomainAllowlistAtPath(
            pol_p,
            2,
            "dl-cdn.alpinelinux.org",
            true,
            &cfg,
        ),
    );
    try t.expectEqual(
        AllowOutcome.denied_explicit,
        evaluateDomainAllowlistAtPath(pol_p, 6, "alpinelinux.org", true, &cfg),
    );
    try t.expectEqual(
        AllowOutcome.denied_explicit,
        evaluateDomainAllowlistAtPath(pol_p, 2, "evil.org", true, &cfg),
    );
    try t.expectEqual(
        AllowOutcome.denied_silent,
        evaluateDomainAllowlistAtPath(pol_p, 3, "evil.org", false, &cfg),
    );

    try t.expectError(
        error.InvalidDomainName,
        addCanaryAtPath(a, can_p, lk_p, "*"),
    );
    try addCanaryAtPath(a, can_p, lk_p, "secrets.corp.internal");
    try t.expect(
        matchesCanaryDomain("a.secrets.corp.internal", &cfg, can_p),
    );
    try t.expect(
        matchesCanaryDomain(
            "vault-0002-abc.canary.diosix.internal",
            &cfg,
            can_p,
        ),
    );
    try t.expect(
        try removeCanaryAtPath(a, can_p, lk_p, "secrets.corp.internal"),
    );
    try t.expect(!matchesCanaryDomain("a.secrets.corp.internal", &cfg, can_p));

    const bind_ip: u32 = @bitCast([4]u8{ 10, 0, 3, 1 });
    var loop_cfg = DnsConfig{};
    common.setFixedBuf(
        &loop_cfg.upstream_buf,
        &loop_cfg.upstream_len,
        "10.0.3.1:53",
    );
    try t.expectEqual(
        @as(u32, 0),
        resolveUpstreamAddrForBind(&loop_cfg, bind_ip, 53).ip_be,
    );
    std.testing.refAllDecls(@This());
}
