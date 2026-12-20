// Parent & Router DNS Canary & Exfiltration Guard CLI (`dsx dns`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("api.zig");
const common = @import("common.zig");
const net_http = @import("net/http.zig");
const pkg = @import("pkg.zig");
const sysconfig = @import("sysconfig.zig");
pub const cache = @import("dns/cache.zig");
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
    if (!builtin.is_test) std.process.exit(1);
}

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
        \\  allow <vm|cid|*> <*|none|csv> [--json]    Set child allowlist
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
        if (std.mem.startsWith(u8, s, "-")) continue;
        if (pos_count == 0) target = s else if (pos_count == 1) csv = s;
        pos_count += 1;
    }
    const tgt = target orelse {
        common.printStr("Usage: dsx dns allow <vm|cid|*> <*|none|csv>\n");
        return;
    };
    const domains = csv orelse {
        common.printStr("Usage: dsx dns allow <vm|cid|*> <*|none|csv>\n");
        return;
    };
    var key_buf: [24]u8 = undefined;
    const key = if (std.mem.eql(u8, tgt, "*"))
        "*"
    else blk: {
        const cid = pkg.resolveChildTargetCid(tgt) orelse {
            common.printFmt("Error: Unknown child VM '{s}'.\n", .{tgt});
            if (!builtin.is_test) std.process.exit(1);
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
        if (!builtin.is_test) std.process.exit(1);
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
        if (!std.mem.startsWith(u8, s, "-") and target == null) target = s;
    }
    if (target) |tgt| {
        const cid = if (std.mem.eql(u8, tgt, "*"))
            @as(usize, 0)
        else
            pkg.resolveChildTargetCid(tgt) orelse 0;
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

fn cmdCanary(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_mode: bool,
) void {
    var add_dom: ?[]const u8 = null;
    var rem_dom: ?[]const u8 = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.mem.eql(u8, s, "--add") and i + 1 < args.len) {
            i += 1;
            add_dom = std.mem.span(args[i]);
        } else if (std.mem.eql(u8, s, "--remove") and i + 1 < args.len) {
            i += 1;
            rem_dom = std.mem.span(args[i]);
        }
    }
    if (add_dom) |d| {
        policy.addCanaryAtPath(
            allocator,
            sysconfig.DNS_CANARIES_PATH,
            sysconfig.DNS_LOCK_PATH,
            d,
        ) catch {
            cliFail("Invalid or unwriteable canary domain.");
            return;
        };
        if (json_mode) {
            const de = common.escapeJsonAlloc(allocator, d) catch return;
            defer allocator.free(de);
            common.printFmt("{{\"ok\":true,\"added\":\"{s}\"}}\n", .{de});
        } else {
            common.printFmt("✓ Added canary domain '{s}'\n", .{d});
        }
        return;
    }
    if (rem_dom) |d| {
        const removed = policy.removeCanaryAtPath(
            allocator,
            sysconfig.DNS_CANARIES_PATH,
            sysconfig.DNS_LOCK_PATH,
            d,
        ) catch {
            cliFail("Failed to update canary domains.");
            return;
        };
        if (json_mode) {
            const de = common.escapeJsonAlloc(allocator, d) catch return;
            defer allocator.free(de);
            common.printFmt(
                "{{\"ok\":true,\"removed\":{},\"domain\":\"{s}\"}}\n",
                .{ removed, de },
            );
        } else {
            common.printFmt("Canary remove '{s}': {}\n", .{ d, removed });
        }
        return;
    }
    const list = policy.listCanariesAlloc(
        allocator,
        sysconfig.DNS_CANARIES_PATH,
    ) catch return;
    defer {
        for (list) |it| allocator.free(it);
        allocator.free(list);
    }
    if (json_mode) {
        common.printStr("{\"canaries\":[");
        for (list, 0..) |c, idx| {
            if (idx > 0) common.printStr(",");
            const ce = common.escapeJsonAlloc(allocator, c) catch continue;
            defer allocator.free(ce);
            common.printFmt("\"{s}\"", .{ce});
        }
        common.printStr("]}\n");
    } else {
        for (list) |c| common.printFmt("  {s}\n", .{c});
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
        printDnsUsage();
        return;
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
                if (std.mem.eql(u8, s, "--bind") and i + 1 < args.len) {
                    i += 1;
                    bind_ip = std.mem.span(args[i]);
                } else if (std.mem.eql(u8, s, "--dev") and i + 1 < args.len) {
                    i += 1;
                    dev_opt = std.mem.span(args[i]);
                } else if (std.mem.eql(u8, s, "--port") and i + 1 < args.len) {
                    i += 1;
                    const ps = std.mem.span(args[i]);
                    const pv = std.fmt.parseInt(u16, ps, 10) catch 0;
                    if (pv == 0) return cliFail("Invalid --port value.");
                    port = pv;
                } else if (std.mem.eql(u8, s, "--daemon")) {
                    daemon = true;
                }
            }
            server.serveDns(allocator, client, bind_ip, dev_opt, port, daemon);
        },
        .status => cmdStatus(allocator, json_mode),
        .policy => cmdPolicy(allocator, args[1..], json_mode),
        .allow => cmdAllow(allocator, args[1..], json_mode),
        .canary => cmdCanary(allocator, args[1..], json_mode),
        .query => transport.runCliQuery(allocator, args[1..], json_mode),
        .help, .@"--help", .@"-h" => printDnsUsage(),
    }
}

test "dns: all submodules compile cleanly" {
    _ = cache;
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
    std.testing.refAllDecls(@This());
}
