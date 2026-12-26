// Parent & Router DNS Canary & Exfiltration Guard CLI (`dsx dns`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("api.zig");
const common = @import("common.zig");
const net_http = @import("net/http.zig");
const pkg = @import("pkg.zig");
const sysconfig = @import("sysconfig.zig");
pub const cache = @import("dns/cache.zig");
pub const canary_cli = @import("dns/canary.zig");
pub const fanout = @import("dns/fanout.zig");
pub const inspect = @import("dns/inspect.zig");
pub const packet = @import("dns/packet.zig");
pub const policy = @import("dns/policy.zig");
pub const rebinding = @import("dns/rebinding.zig");
pub const report = @import("dns/report.zig");
pub const secret_exfil = @import("dns/secret_exfil.zig");
pub const server = @import("dns/server.zig");
pub const store = @import("dns/store.zig");
pub const transport = @import("dns/transport.zig");

fn cliFail(msg: []const u8) void {
    common.printFmt("Error: {s}\n", .{msg});
    common.failExit();
}

const ServeFlag = enum {
    @"--bind",
    @"--dev",
    @"--port",
    @"--daemon",
};

const DnsSubcmd = enum {
    serve,
    status,
    policy,
    allow,
    canary,
    query,
    help,
    @"--help",
    @"-h",
};

fn printDnsUsage() void {
    const exe = common.getExeName();
    common.printFmt(
        \\Usage: {s} dns <subcommand> [options]
        \\
        \\Subcommands:
        \\  serve [--bind IP] [--dev IF] [--port 53] [--daemon]
        \\  status [--json]                           Show DNS stats & upstream
        \\  policy [<vm|cid|*>] [--json]              Show domain allowlists
        \\  allow <vm|cid|*> <none|csv> [--json]      Set child allowlist
        \\  canary <--list|--add D|--remove D>        Manage canary domains
        \\  query <domain> [--server IP] [--tcp]      Test live DNS resolution
        \\
    , .{exe});
}

fn cmdStatus(allocator: std.mem.Allocator, json_mode: bool) void {
    const cfg = policy.loadDnsConfigFromPath(sysconfig.TRIPWIRE_CONFIG_PATH);
    const up = policy.resolveUpstreamAddr(&cfg);
    var ub: [16]u8 = undefined;
    const up_ip = net_http.formatIpv4(up.ip_be, &ub);
    const pid = net_http.isPidFileRunning(sysconfig.DNS_PID_PATH);
    const st = report.readStatsFile(sysconfig.DNS_STATS_PATH);
    const cans = policy.listCanariesAlloc(
        allocator,
        sysconfig.DNS_CANARIES_PATH,
    ) catch &.{};
    defer {
        for (cans) |c| allocator.free(c);
        if (cans.len > 0) allocator.free(cans);
    }

    if (json_mode) {
        common.printFmt(
            "{{\"daemon_running\":{},\"pid\":{d}," ++
                "\"upstream\":\"{s}:{d}\",\"queries_total\":{d}," ++
                "\"local_hits\":{d},\"forwarded\":{d}," ++
                "\"policy_refused\":{d},\"tripwires_fired\":{d}," ++
                "\"canary_rules\":{d}}}\n",
            .{
                pid != null,
                pid orelse 0,
                up_ip,
                up.port,
                st.queries_total,
                st.local_hits,
                st.forwarded,
                st.policy_refused,
                st.tripwires_fired,
                cans.len,
            },
        );
    } else {
        common.printFmt(
            "DNS Guard: running={} pid={d} upstream={s}:{d} " ++
                "queries={d} local={d} fwd={d} refused={d} tripwires={d}\n",
            .{
                pid != null,
                pid orelse 0,
                up_ip,
                up.port,
                st.queries_total,
                st.local_hits,
                st.forwarded,
                st.policy_refused,
                st.tripwires_fired,
            },
        );
    }
}

/// Rejects wildcard `"*"` tokens in DNS allowlists upfront (`DSX-042`) so
/// operators never save a rule that child VMs fail closed on at query time.
pub fn validateAllowlistCsv(csv_raw: []const u8) !void {
    const csv = common.trimWhitespace(csv_raw);
    if (csv.len == 0) return error.InvalidPolicyRule;
    if (std.mem.eql(u8, csv, "*")) return error.WildcardAllowlistDenied;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |tok_raw| {
        const tok = common.trimWhitespace(tok_raw);
        if (std.mem.eql(u8, tok, "*")) return error.WildcardAllowlistDenied;
    }
}

fn cmdAllow(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_mode: bool,
) void {
    var pos_count: usize = 0;
    var target: ?[]const u8 = null;
    var csv: ?[]const u8 = null;
    for (args) |a| {
        const s = std.mem.span(a);
        if (common.isJsonFlag(s)) continue;
        if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            common.failExit();
            return;
        }
        if (pos_count == 0) {
            target = s;
        } else if (pos_count == 1) {
            csv = s;
        } else {
            common.printFmt("Error: Unexpected argument '{s}'.\n", .{s});
            common.failExit();
            return;
        }
        pos_count += 1;
    }
    const tgt = target orelse {
        common.printStr("Usage: dsx dns allow <vm|cid|*> <none|csv>\n");
        common.failExit();
        return;
    };
    const domains = csv orelse {
        common.printStr("Usage: dsx dns allow <vm|cid|*> <none|csv>\n");
        common.failExit();
        return;
    };
    validateAllowlistCsv(domains) catch |err| {
        switch (err) {
            error.WildcardAllowlistDenied => common.printStr(
                "Error: Wildcard '*' DNS allowlist is denied (DSX-042); " ++
                    "child VMs require explicit domain allowlists " ++
                    "(e.g. 'alpinelinux.org') or 'none'.\n",
            ),
            error.InvalidPolicyRule => common.printStr(
                "Error: DNS allowlist cannot be empty.\n",
            ),
        }
        common.failExit();
        return;
    };
    var key_buf: [24]u8 = undefined;
    const key = if (std.mem.eql(u8, tgt, "*"))
        "*"
    else blk: {
        const cid = pkg.resolveChildTargetCid(tgt) orelse {
            common.printFmt("Error: Unknown child VM '{s}'.\n", .{tgt});
            common.failExit();
            return;
        };
        break :blk std.fmt.bufPrint(&key_buf, "{d}", .{cid}) catch "0";
    };

    policy.setChildAllowlistAtPath(
        allocator,
        sysconfig.DNS_POLICY_PATH,
        sysconfig.DNS_LOCK_PATH,
        key,
        domains,
    ) catch |err| {
        common.printFmt("Error: Failed to save DNS policy: {s}\n", .{
            @errorName(err),
        });
        common.failExit();
        return;
    };

    if (json_mode) {
        const ke = common.escapeJsonAlloc(allocator, key) catch return;
        defer allocator.free(ke);
        const de = common.escapeJsonAlloc(allocator, domains) catch return;
        defer allocator.free(de);
        common.printFmt(
            "{{\"ok\":true,\"target\":\"{s}\",\"allow\":\"{s}\"}}\n",
            .{ ke, de },
        );
    } else {
        common.printFmt("✓ Updated DNS allowlist [{s}] = {s}\n", .{
            key, domains,
        });
    }
}

fn cmdPolicy(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_mode: bool,
) void {
    const cfg = policy.loadDnsConfigFromPath(sysconfig.TRIPWIRE_CONFIG_PATH);
    var target: ?[]const u8 = null;
    for (args) |a| {
        const s = std.mem.span(a);
        if (common.isJsonFlag(s)) continue;
        if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            common.failExit();
            return;
        }
        if (target == null) {
            target = s;
        } else {
            common.printFmt("Error: Unexpected argument '{s}'.\n", .{s});
            common.failExit();
            return;
        }
    }
    if (target) |tgt| {
        const cid = if (std.mem.eql(u8, tgt, "*"))
            @as(usize, 0)
        else
            pkg.resolveChildTargetCid(tgt) orelse {
                common.printFmt("Error: Unknown child VM '{s}'.\n", .{tgt});
                common.failExit();
                return;
            };
        var rb: [policy.MAX_POLICY_LIST_BYTES]u8 = undefined;
        const rule = policy.lookupChildRuleBuf(
            sysconfig.DNS_POLICY_PATH,
            cid,
            &cfg,
            &rb,
        );
        if (json_mode) {
            const re = common.escapeJsonAlloc(allocator, rule) catch return;
            defer allocator.free(re);
            common.printFmt("{{\"cid\":{d},\"allow\":\"{s}\"}}\n", .{
                cid, re,
            });
        } else {
            common.printFmt("DNS allowlist CID {d}: {s}\n", .{ cid, rule });
        }
        return;
    }
    const raw = common.readBinaryFile(sysconfig.DNS_POLICY_PATH, 65536) catch
        "";
    defer if (raw.len > 0) common.unmapBinaryFile(raw);
    if (json_mode) {
        var rb: [policy.MAX_POLICY_LIST_BYTES]u8 = undefined;
        const w = policy.lookupChildRuleBuf(
            sysconfig.DNS_POLICY_PATH,
            0,
            &cfg,
            &rb,
        );
        const we = common.escapeJsonAlloc(allocator, w) catch return;
        defer allocator.free(we);
        common.printFmt("{{\"default\":\"{s}\",\"raw_len\":{d}}}\n", .{
            we, raw.len,
        });
    } else {
        common.printStr(
            if (raw.len > 0) raw else "(default wildcard policy)\n",
        );
    }
}

pub fn cmdDns(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    if (args.len == 0) {
        printDnsUsage();
        return;
    }
    const allocator = std.heap.page_allocator;
    var json_mode = false;
    for (args[1..]) |a| {
        if (common.isJsonFlag(std.mem.span(a))) json_mode = true;
    }
    const sub_raw = std.mem.span(args[0]);
    const sub = std.meta.stringToEnum(DnsSubcmd, sub_raw) orelse {
        common.printFmt("Error: Unknown dns subcommand '{s}'.\n", .{sub_raw});
        printDnsUsage();
        return common.failExit();
    };
    switch (sub) {
        .serve => {
            var bind_ip: []const u8 = "0.0.0.0";
            var dev_opt: ?[:0]const u8 = null;
            var port: u16 = sysconfig.DEFAULT_DNS_PORT;
            var daemon = false;
            var i: usize = 1;
            while (i < args.len) : (i += 1) {
                const s = std.mem.span(args[i]);
                if (std.meta.stringToEnum(ServeFlag, s)) |fl| {
                    switch (fl) {
                        .@"--bind" => {
                            if (i + 1 >= args.len) {
                                return cliFail("Missing value for --bind.");
                            }
                            i += 1;
                            bind_ip = std.mem.span(args[i]);
                        },
                        .@"--dev" => {
                            if (i + 1 >= args.len) {
                                return cliFail("Missing value for --dev.");
                            }
                            i += 1;
                            dev_opt = std.mem.span(args[i]);
                        },
                        .@"--port" => {
                            if (i + 1 >= args.len) {
                                return cliFail("Missing value for --port.");
                            }
                            i += 1;
                            const ps = std.mem.span(args[i]);
                            const pv = std.fmt.parseInt(u16, ps, 10) catch 0;
                            if (pv == 0) {
                                return cliFail("Invalid --port value.");
                            }
                            port = pv;
                        },
                        .@"--daemon" => daemon = true,
                    }
                } else if (std.mem.startsWith(u8, s, "-")) {
                    common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                    return common.failExit();
                } else {
                    common.printFmt(
                        "Error: Unexpected argument '{s}'.\n",
                        .{s},
                    );
                    return common.failExit();
                }
            }
            server.serveDns(allocator, client, bind_ip, dev_opt, port, daemon);
        },
        .status => {
            for (args[1..]) |a| {
                const s = std.mem.span(a);
                if (common.isJsonFlag(s)) continue;
                common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                return common.failExit();
            }
            cmdStatus(allocator, json_mode);
        },
        .policy => cmdPolicy(allocator, args[1..], json_mode),
        .allow => cmdAllow(allocator, args[1..], json_mode),
        .canary => canary_cli.cmdCanary(allocator, args[1..], json_mode),
        .query => transport.runCliQuery(allocator, args[1..], json_mode),
        .help, .@"--help", .@"-h" => printDnsUsage(),
    }
}

test "dns: all submodules compile and wildcard allowlist fails closed" {
    _ = cache;
    _ = canary_cli;
    _ = fanout;
    _ = packet;
    _ = policy;
    _ = rebinding;
    _ = inspect;
    _ = report;
    _ = secret_exfil;
    _ = store;
    _ = transport;
    _ = server;
    const t = std.testing;
    try t.expectError(
        error.WildcardAllowlistDenied,
        validateAllowlistCsv("*"),
    );
    try t.expectError(
        error.WildcardAllowlistDenied,
        validateAllowlistCsv(" * "),
    );
    try t.expectError(
        error.WildcardAllowlistDenied,
        validateAllowlistCsv("alpinelinux.org,*"),
    );
    try t.expectError(error.InvalidPolicyRule, validateAllowlistCsv("   "));
    try validateAllowlistCsv("none");
    try validateAllowlistCsv("alpinelinux.org,*.example.com");
    std.testing.refAllDecls(@This());
}
