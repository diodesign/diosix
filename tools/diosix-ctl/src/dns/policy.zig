// DNS Resolver Policy: Config, Domain Allowlists, Canaries & Upstreams.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");

const store = @import("store.zig");
pub const upstream_mod = @import("policy/upstream.zig");

pub const UpstreamAddr = upstream_mod.UpstreamAddr;
pub const parseIpPortSpec = upstream_mod.parseIpPortSpec;
pub const isSafeUpstreamIp = upstream_mod.isSafeUpstreamIp;
pub const pickUpstreamFromResolv = upstream_mod.pickUpstreamFromResolv;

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

fn copyIntoChecked(
    buf: []u8,
    len_out: *usize,
    val: []const u8,
    fail_closed_none: bool,
) void {
    if (val.len > buf.len) {
        common.printFmt(
            "Warning: DNS config value exceeds {d}B limit; fail-closed.\n",
            .{buf.len},
        );
        if (fail_closed_none) common.setFixedBuf(buf, len_out, "none");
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
                false,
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
                true,
            ),
            .dns_canary_domains => copyIntoChecked(
                &cfg.extra_canary_buf,
                &cfg.extra_canary_len,
                v,
                false,
            ),
        }
    }
    return cfg;
}

pub fn resolveUpstreamAddrForBind(
    cfg: *const DnsConfig,
    bind_ip_be: u32,
    bind_port: u16,
) UpstreamAddr {
    return upstream_mod.resolveUpstreamAddrForBindSpec(
        cfg.upstream(),
        bind_ip_be,
        bind_port,
    );
}

pub fn resolveUpstreamAddr(cfg: *const DnsConfig) UpstreamAddr {
    return resolveUpstreamAddrForBind(cfg, 0, sysconfig.DEFAULT_DNS_PORT);
}

/// Strict label-boundary domain matcher (`qname == rule` or `qname` ends with
/// `.rule`). Strips trailing dots and optional leading `*.` / `.` on `rule`.
/// Bare `"*"` wildcard fails closed (`DSX-042`).
pub fn domainMatchesRule(qname_raw: []const u8, rule_raw: []const u8) bool {
    const qn = std.mem.trim(u8, common.trimWhitespace(qname_raw), ".");
    var rl = common.trimWhitespace(rule_raw);
    if (std.mem.eql(u8, rl, "*")) return false;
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

pub const RuleReadState = enum {
    ok,
    not_found,
    io_error,
};

/// Pure fail-closed rule selection kernel for DNS per-CID allowlists.
/// Precedence: `io_error` -> `"none"`; `exact_rule` > `wildcard_rule` >
/// `default_allow` > host fallback (`"*"` only for `cid < CID_FIRST_CHILD`,
/// `"none"` for all child VMs). Any rule exceeding `max_len` fails closed.
pub fn selectChildRule(
    cid: usize,
    read_state: RuleReadState,
    exact_rule: ?[]const u8,
    wildcard_rule: ?[]const u8,
    default_allow: []const u8,
    max_len: usize,
) []const u8 {
    if (read_state == .io_error) return "none";
    if (read_state == .ok) {
        if (exact_rule) |e| return if (e.len > max_len) "none" else e;
        if (wildcard_rule) |w| return if (w.len > max_len) "none" else w;
    }
    if (default_allow.len > 0) {
        return if (default_allow.len > max_len) "none" else default_allow;
    }
    if (cid < common.CID_FIRST_CHILD) return "*";
    return "none";
}

fn copyRuleInto(
    out_buf: *[MAX_POLICY_LIST_BYTES]u8,
    rule: []const u8,
) []const u8 {
    const src = if (rule.len <= out_buf.len) rule else "none";
    @memcpy(out_buf[0..src.len], src);
    return out_buf[0..src.len];
}

pub fn lookupChildRuleBuf(
    policy_path: []const u8,
    cid: usize,
    cfg: *const DnsConfig,
    out_buf: *[MAX_POLICY_LIST_BYTES]u8,
) []const u8 {
    var cid_buf: [24]u8 = undefined;
    const cid_s = std.fmt.bufPrint(&cid_buf, "{d}", .{cid}) catch "0";
    var exact: ?[]const u8 = null;
    var wild: ?[]const u8 = null;
    if (common.readBinaryFile(policy_path, 65536)) |raw| {
        defer common.unmapBinaryFile(raw);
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
        const sel = selectChildRule(
            cid,
            .ok,
            exact,
            wild,
            cfg.defaultAllow(),
            out_buf.len,
        );
        return copyRuleInto(out_buf, sel);
    } else |err| {
        const state: RuleReadState = if (err == error.FileNotFound)
            .not_found
        else
            .io_error;
        const sel = selectChildRule(
            cid,
            state,
            null,
            null,
            cfg.defaultAllow(),
            out_buf.len,
        );
        return copyRuleInto(out_buf, sel);
    }
}

/// Pure fail-closed allowlist evaluator for a selected CSV policy rule.
pub fn evaluateDomainRule(
    cid: usize,
    csv: []const u8,
    qname: []const u8,
    allow_external_net: bool,
) AllowOutcome {
    if (std.mem.eql(u8, csv, "*")) {
        // DSX-042: wildcard "*" fails closed for child VMs; allowed only for
        // parent host loopback queries (cid == 0).
        if (cid < common.CID_FIRST_CHILD) {
            return if (allow_external_net) .allowed else .denied_silent;
        }
        return if (allow_external_net) .denied_explicit else .denied_silent;
    }
    if (std.ascii.eqlIgnoreCase(csv, "none")) {
        return if (allow_external_net) .denied_explicit else .denied_silent;
    }
    if (!allow_external_net) return .denied_explicit;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |tok| {
        if (domainMatchesRule(qname, tok)) return .allowed;
    }
    return .denied_explicit;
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
    return evaluateDomainRule(cid, csv, qname, allow_external_net);
}

test "dns/policy: label boundary rules allowlist CRUD and canary matching" {
    _ = upstream_mod;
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

    // DSX-042: wildcard "*" fails closed for child CIDs & oversized policy
    // fails closed ("none") instead of opening allow-all.
    try t.expect(!domainMatchesRule("evil.org", "*"));
    try setChildAllowlistAtPath(a, pol_p, lk_p, "7", "*");
    try t.expectEqual(
        AllowOutcome.denied_explicit,
        evaluateDomainAllowlistAtPath(pol_p, 7, "evil.org", true, &cfg),
    );
    const big_pol = try a.alloc(u8, 70000);
    defer a.free(big_pol);
    @memset(big_pol, ' ');
    try common.writePrivateFile(pol_p, big_pol);
    try t.expectEqual(
        AllowOutcome.denied_explicit,
        evaluateDomainAllowlistAtPath(pol_p, 2, "alpinelinux.org", true, &cfg),
    );
    std.testing.refAllDecls(@This());
}
