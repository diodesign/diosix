// Multi-Host Autonomous Fleet Collaboration CLI (`dsx swarm`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("api.zig");
const charter = @import("charter.zig");
const charter_ops = @import("charter/ops.zig");
const common = @import("common.zig");
const net_http = @import("net/http.zig");
const ssh = @import("ssh.zig");
const sysconfig = @import("sysconfig.zig");
pub const appliance = @import("swarm/appliance.zig");
pub const client_mod = @import("swarm/client.zig");
pub const enroll = @import("swarm/enroll.zig");
pub const envelope = @import("swarm/envelope.zig");
pub const failover = @import("swarm/failover.zig");
pub const protocol = @import("swarm/protocol.zig");
pub const server = @import("swarm/server.zig");
const status_mod = @import("swarm/status.zig");

const SwarmSubcmd = enum {
    status,
    serve,
    join,
    @"enroll-peer",
    @"allow-peer",
    propose,
    sync,
    @"failover-sync",
    @"failover-promote",
    bootstrap,
    @"guest-init",
    resources,
    @"validate-appliance",
    help,
    @"--help",
    @"-h",
};

const SwarmOption = enum {
    @"--port",
    @"-p",
    @"--daemon",
    @"-d",
    @"--file",
    @"-f",
    @"--bundle",
    @"-b",
    @"--require-signed",
    @"--trust-principal",
    @"--json",
    @"-j",
};

fn failExit() void {
    common.failExit();
}

fn printSwarmUsage() void {
    const exe = common.getExeName();
    common.printFmt(
        \\Usage:
        \\  {s} swarm status [--json]            Show node identity and peers
        \\  {s} swarm serve [--port P] [-d]      Start multi-host fleet server
        \\  {s} swarm join <ip[:port]> [--trust-principal P] [--json]
        \\  {s} swarm enroll-peer --node-pub P --kem-pub K [--key S] [--out O]
        \\  {s} swarm allow-peer <node_pubkey_hex|file> [--json]
        \\  {s} swarm propose --file <toml> [-j] Broadcast Charter proposal
        \\  {s} swarm sync [--json]              Refresh status with peers
        \\  {s} swarm failover-sync --standby-kem <hex|file> [--out P] [--json]
        \\  {s} swarm failover-promote [--bundle B] [--root-pub P] [--kem-key K]
        \\  {s} swarm bootstrap [--json]         Bootstrap Root Swarm Appliance
        \\  {s} swarm guest-init [--json]        Sync & run signed guest startup
        \\  {s} swarm resources [--json]         Show host & proportional quotas
        \\  {s} swarm validate-appliance [-b DIR] [--require-signed]
        \\      [--trust-principal <hex|file>] [--json]
        \\
    , .{ exe, exe, exe, exe, exe, exe, exe, exe, exe, exe, exe, exe, exe });
}

fn freeJoinResponse(alloc: std.mem.Allocator, r: server.JoinResponse) void {
    server.freeJoinResponse(alloc, r);
}

fn joinImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) !void {
    var target_opt: ?[]const u8 = null;
    var trust_arg: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(SwarmOption, s)) |opt| {
            if (opt == .@"--trust-principal") {
                if (i + 1 >= args.len) {
                    common.printStr(
                        "Error: --trust-principal requires hex or file.\n",
                    );
                    return error.MissingArgument;
                }
                i += 1;
                trust_arg = std.mem.span(args[i]);
            } else if (opt == .@"--json" or opt == .@"-j") {
                continue;
            } else {
                common.printFmt(
                    "Error: Option '{s}' is not valid for join.\n",
                    .{s},
                );
                return error.InvalidArgument;
            }
            continue;
        }
        if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.InvalidArgument;
        }
        if (target_opt == null) target_opt = s;
    }
    const target = target_opt orelse {
        common.printStr(
            "Usage: dsx swarm join <ip[:port]> " ++
                "[--trust-principal <hex|file>] [--json]\n",
        );
        return error.MissingArgument;
    };
    const trusted_hex = if (trust_arg) |ta|
        enroll.readHexArgOrFileAlloc(
            allocator,
            ta,
            api.MISSION_PUBKEY_LEN * 2,
        ) catch |e| {
            common.printApiError("Load trusted Principal public key", e);
            return e;
        }
    else
        null;
    defer if (trusted_hex) |th| allocator.free(th);

    const res = server.joinPeerEndpointWithTrust(
        allocator,
        client,
        target,
        trusted_hex,
    ) catch |e| {
        common.printApiError("Join swarm peer", e);
        return e;
    };
    defer freeJoinResponse(allocator, res);
    if (json_f) {
        const ep_e = try common.escapeJsonAlloc(allocator, res.peer.endpoint);
        defer allocator.free(ep_e);
        const np_e = try common.escapeJsonAlloc(
            allocator,
            res.peer.node_pubkey,
        );
        defer allocator.free(np_e);
        common.printFmt(
            "{{\"status\":\"joined\",\"peer_endpoint\":\"{s}\"," ++
                "\"peer_pubkey\":\"{s}\",\"adopted_charter\":{}}}\n",
            .{ ep_e, np_e, res.adopted_charter },
        );
    } else {
        common.printFmt("✓ Joined swarm peer {s} (key: {s}...).\n", .{
            res.peer.endpoint,
            res.peer.node_pubkey[0..@min(res.peer.node_pubkey.len, 16)],
        });
    }
}

fn cmdJoin(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    joinImpl(allocator, client, args, json_f) catch failExit();
}

fn postProposeToEndpoint(
    allocator: std.mem.Allocator,
    ep: []const u8,
    req_json: []const u8,
) bool {
    var host_part = ep;
    var port: u16 = sysconfig.DEFAULT_SWARM_PORT;
    if (std.mem.lastIndexOfScalar(u8, ep, ':')) |colon| {
        host_part = ep[0..colon];
        port = std.fmt.parseInt(u16, ep[colon + 1 ..], 10) catch
            sysconfig.DEFAULT_SWARM_PORT;
    }
    const ip = ssh.parseIpv4(host_part) orelse return false;
    const resp = net_http.httpClientRequest(
        allocator,
        ip,
        port,
        "POST",
        "/v1/swarm/propose",
        "application/json",
        req_json,
        32 * 1024,
    ) catch return false;
    defer resp.deinit(allocator);
    return resp.status < 400;
}

fn proposeImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) !void {
    var file_path: []const u8 = sysconfig.DEFAULT_CHARTER_CONFIG_PATH;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(SwarmOption, s) orelse {
            if (std.mem.startsWith(u8, s, "-")) {
                common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                return error.InvalidArgument;
            }
            continue;
        };
        switch (opt) {
            .@"--file", .@"-f" => {
                if (i + 1 >= args.len) {
                    common.printFmt("Error: {s} requires a path.\n", .{s});
                    return error.MissingArgument;
                }
                i += 1;
                file_path = std.mem.span(args[i]);
            },
            .@"--json", .@"-j" => {},
            else => {
                common.printFmt(
                    "Error: Option '{s}' is not valid for propose.\n",
                    .{s},
                );
                return error.InvalidArgument;
            },
        }
    }
    const content = common.readBinaryFile(
        file_path,
        envelope.MAX_PLAINTEXT_BYTES,
    ) catch |e| {
        common.printApiError("Read Charter proposal", e);
        return e;
    };
    defer common.unmapBinaryFile(content);
    const parsed = try allocator.create(charter.ParsedCharter);
    defer allocator.destroy(parsed);
    charter.parseCharterTomlInto(content, parsed) catch |e| {
        common.printStr("Error: Invalid Charter TOML.\n");
        return e;
    };

    const pinned_pk = charter_ops.loadPinnedPrincipalKey();
    const pinned_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pinned_pk) |*pk| pk else null;
    const sig_valid = server.verifyProposalPrincipalKey(
        client,
        parsed,
        pinned_ptr,
    ) catch false;
    const chk = charter_ops.evaluateProposalAgainstState(client, parsed);
    // DSX-121: gate local dissemination AND fleet broadcast strictly on a
    // valid Principal signature and constitutional invariant check.
    if (!sig_valid or !chk.allowed) {
        const rsn = if (!sig_valid)
            "Invalid or missing ML-DSA-87 Principal signature"
        else
            chk.reason;
        common.printFmt("Error: Refusing to broadcast proposal: {s}\n", .{rsn});
        return error.ConstitutionalViolation;
    }
    charter_ops.savePendingCharterFileChecked(content) catch |e| {
        common.printApiError("Persist pending Charter proposal", e);
        return e;
    };
    const lo = ssh.parseIpv4("127.0.0.1") orelse 0;
    charter_ops.postProposalToBoard(
        allocator,
        lo,
        sysconfig.DEFAULT_BOARD_PORT,
        content,
        parsed,
    ) catch |e| {
        common.printApiError("Post Charter proposal to local board", e);
        return e;
    };

    const peers_parsed = protocol.loadPeersAlloc(allocator) catch |e| {
        common.printApiError("Load swarm peer store", e);
        return e;
    };
    defer peers_parsed.deinit();
    var sent: usize = 0;
    var accepted: usize = @intFromBool(chk.allowed);
    for (peers_parsed.value) |p| {
        if (p.kem_pubkey.len != envelope.KEM_PUBKEY_HEX_LEN) continue;
        const env_json = envelope.sealProposal(
            allocator,
            p.kem_pubkey,
            content,
        ) catch continue;
        defer allocator.free(env_json);
        sent += 1;
        if (postProposeToEndpoint(allocator, p.endpoint, env_json)) {
            accepted += 1;
        }
    }
    if (json_f) {
        const r_e = try common.escapeJsonAlloc(allocator, chk.reason);
        defer allocator.free(r_e);
        common.printFmt(
            "{{\"version\":{d},\"local_allowed\":{},\"peers_notified\":{d}," ++
                "\"hosts_accepting\":{d},\"reason\":\"{s}\"}}\n",
            .{ parsed.version, chk.allowed, sent, accepted, r_e },
        );
    } else {
        const m = if (chk.allowed) "✓" else "!";
        common.printFmt(
            "{s} Disseminated v{d} locally + {d} peer(s) ({s}).\n",
            .{ m, parsed.version, sent, chk.reason },
        );
    }
}

fn cmdPropose(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    proposeImpl(allocator, client, args, json_f) catch failExit();
}

fn checkJsonOnlyFlags(args: []const [*:0]const u8) bool {
    for (args[1..]) |a| {
        const s = std.mem.span(a);
        if (std.mem.eql(u8, s, "--json") or std.mem.eql(u8, s, "-j")) continue;
        if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            failExit();
            return false;
        }
    }
    return true;
}

pub fn cmdSwarm(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    if (args.len == 0) return printSwarmUsage();
    const allocator = std.heap.page_allocator;
    const sub_s = std.mem.span(args[0]);
    const sub = std.meta.stringToEnum(SwarmSubcmd, sub_s) orelse {
        common.printFmt(
            "Error: Unknown swarm subcommand '{s}'.\n",
            .{sub_s},
        );
        return failExit();
    };

    var port: u16 = sysconfig.DEFAULT_SWARM_PORT;
    var daemon = false;
    var json_f = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.mem.eql(u8, s, "--json") or std.mem.eql(u8, s, "-j")) {
            json_f = true;
            continue;
        }
        if (sub == .serve) {
            const opt = std.meta.stringToEnum(SwarmOption, s) orelse {
                if (std.mem.startsWith(u8, s, "-")) {
                    common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                    return failExit();
                }
                continue;
            };
            switch (opt) {
                .@"--daemon", .@"-d" => daemon = true,
                .@"--port", .@"-p" => {
                    if (i + 1 >= args.len) {
                        common.printFmt("Error: {s} requires a port.\n", .{s});
                        return failExit();
                    }
                    i += 1;
                    port = std.fmt.parseInt(
                        u16,
                        std.mem.span(args[i]),
                        10,
                    ) catch {
                        common.printStr("Error: Invalid --port value.\n");
                        return failExit();
                    };
                    if (port == 0) {
                        common.printStr("Error: --port must be non-zero.\n");
                        return failExit();
                    }
                },
                else => {
                    common.printFmt(
                        "Error: Option '{s}' is not valid for serve.\n",
                        .{s},
                    );
                    return failExit();
                },
            }
        }
    }

    switch (sub) {
        .status => {
            if (!checkJsonOnlyFlags(args)) return;
            status_mod.cmdStatus(allocator, client, json_f);
        },
        .serve => server.runSwarmServer(port, daemon) catch |e| {
            common.printApiError("Start swarm server", e);
            failExit();
        },
        .join => cmdJoin(allocator, client, args, json_f),
        .@"enroll-peer" => enroll.cmdEnrollPeer(allocator, args, json_f),
        .@"allow-peer" => enroll.cmdAllowPeer(allocator, args, json_f),
        .propose => cmdPropose(allocator, client, args, json_f),
        .sync => {
            if (!checkJsonOnlyFlags(args)) return;
            status_mod.cmdSync(allocator, client, json_f);
        },
        .@"failover-sync" => failover.cmdFailoverSync(
            allocator,
            client,
            args,
            json_f,
        ),
        .@"failover-promote" => failover.cmdFailoverPromote(
            allocator,
            client,
            args,
            json_f,
        ),
        .bootstrap => {
            if (!checkJsonOnlyFlags(args)) return;
            appliance.cmdBootstrap(client, json_f);
        },
        .@"guest-init" => {
            if (!checkJsonOnlyFlags(args)) return;
            appliance.cmdGuestInit(client, json_f);
        },
        .resources => {
            if (!checkJsonOnlyFlags(args)) return;
            appliance.cmdResources(client, json_f);
        },
        .@"validate-appliance" => appliance.cmdValidateAppliance(
            allocator,
            args,
            json_f,
        ),
        .help, .@"--help", .@"-h" => printSwarmUsage(),
    }
}

test "swarm: subcommand enum and submodule declarations compile" {
    std.testing.refAllDecls(@This());
    _ = appliance;
    _ = client_mod;
    _ = enroll;
    _ = failover;
    _ = protocol;
    _ = server;
    _ = status_mod;
    try std.testing.expectEqual(
        SwarmSubcmd.propose,
        std.meta.stringToEnum(SwarmSubcmd, "propose").?,
    );
    try std.testing.expectEqual(
        SwarmSubcmd.@"enroll-peer",
        std.meta.stringToEnum(SwarmSubcmd, "enroll-peer").?,
    );
}
