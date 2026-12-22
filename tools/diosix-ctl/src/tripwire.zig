// Host & Guest Security Tripwires, Honeytokens, Andon Cord & FIM CLI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("api.zig");
const common = @import("common.zig");
const pkg = @import("pkg.zig");
const registry = @import("registry.zig");
const sysconfig = @import("sysconfig.zig");
pub const canary = @import("tripwire/canary.zig");
pub const andon = @import("tripwire/andon.zig");
pub const http_trap = @import("tripwire/http_trap.zig");
pub const fim = @import("tripwire/fim.zig");
pub const views = @import("tripwire/views.zig");
pub const siem = @import("tripwire/siem.zig");
pub const siem_cli = @import("tripwire/siem/cli.zig");
pub const ids = @import("tripwire/ids.zig");
pub const decoy = @import("tripwire/decoy.zig");
pub const watchdog = @import("tripwire/watchdog.zig");
pub const dns_mod = @import("dns.zig");

const printStr = common.printStr;
const printFmt = common.printFmt;

const Subcommand = enum {
    status,
    seed,
    verify,
    @"init-guest",
    fim,
    check,
    poll,
    events,
    siem,
    ids,
    decoy,
    dns,
    watchdog,
    help,
    @"--help",
    @"-h",
};

pub fn printUsage() void {
    const exe = common.getExeName();
    printFmt(
        \\Usage: {s} tripwire <subcommand> [options]
        \\
        \\Subcommands:
        \\  status [--json]                   Show secret, M-mode traps & ledger
        \\  seed <vm|cid> [--json]            Stage inert child VM honeytokens
        \\  verify <token> [--json]           Verify & attribute a canary token
        \\  init-guest [--json]               Materialize guest canaries & FIM
        \\  fim <--init|--check> [--json]     Manage guest SHA-384 FIM baseline
        \\  check [--self-act] [--self-jail]  Run FIM, port audit & canary check
        \\  poll [--json]                     Drain M-mode security trap events
        \\  events [--json]                   Verify & list SHA-384 event ledger
        \\  siem [--flush|--status|--format]  Export OCSF/RFC 5424/CEF/webhook
        \\  ids [--scan] [--json]             Inspect M-mode flow/heartbeat IDS
        \\  decoy <deploy|serve|status>       Manage zero-trust decoy service VM
        \\  dns <serve|status|allow|canary>   Manage DNS canary & exfil guard
        \\  watchdog <serve|--daemon|status>  Isolated non-network trap watchdog
        \\
    , .{exe});
}

fn hasJsonFlag(args: []const [*:0]const u8) bool {
    for (args) |arg| {
        if (common.isJsonFlag(std.mem.span(arg))) return true;
    }
    return false;
}

fn cmdStatus(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_mode: bool,
) void {
    const has_secret = common.fileExistsPath(sysconfig.TRIPWIRE_SECRET_PATH);
    const has_fim = common.fileExistsPath(sysconfig.TRIPWIRE_FIM_PATH);
    var ledger = andon.loadAndVerifyEventsAtPath(
        allocator,
        sysconfig.TRIPWIRE_EVENTS_PATH,
    ) catch andon.LedgerLoadResult{};
    defer ledger.deinit(allocator);

    const self_ct = if (client.dev_fd != null)
        client.queryContainment(common.CID_SELF) catch api.ContainmentArgs{}
    else
        api.ContainmentArgs{};

    if (!json_mode) {
        printFmt(
            "Diosix Tripwire & IDS Posture\n" ++
                "  Honeytoken HMAC Secret : {s}\n" ++
                "  FIM SHA-384 Baseline   : {s}\n" ++
                "  Audit Event Ledger     : {d} event(s) (chain_valid={})\n" ++
                "  Self M-mode Traps      : {d} (mode={s}, flags=0x{x})\n",
            .{
                if (has_secret) "configured" else "absent",
                if (has_fim) "present" else "absent",
                ledger.events.items.len,
                ledger.chain_valid,
                self_ct.security_traps,
                @tagName(self_ct.effectiveMode()),
                self_ct.flags,
            },
        );
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    if (json_mode) {
        const hdr = allocator.print(
            "{{\"has_secret\":{},\"fim_baseline\":{},\"events_count\":{d}," ++
                "\"chain_valid\":{},\"self_traps\":{d}," ++
                "\"self_mode\":\"{s}\",\"children\":[",
            .{
                has_secret,
                has_fim,
                ledger.events.items.len,
                ledger.chain_valid,
                self_ct.security_traps,
                @tagName(self_ct.effectiveMode()),
            },
        ) catch return;
        defer allocator.free(hdr);
        out.appendSlice(allocator, hdr) catch return;
    }

    var first = true;
    if (common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |reg| {
        defer common.unmapBinaryFile(reg);
        var it = registry.GuestRegistryIter.init(reg);
        while (it.next()) |e| {
            if (e.cid < common.CID_FIRST_CHILD) continue;
            if (std.mem.eql(u8, e.status, "stopped")) continue;
            const ct = if (client.dev_fd != null)
                client.queryContainment(e.cid) catch api.ContainmentArgs{
                    .target_cid = e.cid,
                }
            else
                api.ContainmentArgs{ .target_cid = e.cid };
            const aj = (ct.flags &
                api.ContainmentFlags.AUTO_JAILED_ON_TRAP) != 0;
            if (json_mode) {
                if (!first) out.append(allocator, ',') catch return;
                first = false;
                const nm = common.escapeJsonAlloc(allocator, e.name) catch
                    return;
                defer allocator.free(nm);
                const row = allocator.print(
                    "{{\"cid\":{d},\"name\":\"{s}\",\"mode\":\"{s}\"," ++
                        "\"security_traps\":{d},\"auto_jailed\":{}," ++
                        "\"flags\":{d}}}",
                    .{
                        e.cid,
                        nm,
                        @tagName(ct.effectiveMode()),
                        ct.security_traps,
                        aj,
                        ct.flags,
                    },
                ) catch return;
                defer allocator.free(row);
                out.appendSlice(allocator, row) catch return;
            } else {
                printFmt(
                    "  Child CID {d} ({s}): mode={s}, traps={d}, " ++
                        "auto_jailed={}\n",
                    .{
                        e.cid,
                        e.name,
                        @tagName(ct.effectiveMode()),
                        ct.security_traps,
                        aj,
                    },
                );
            }
        }
    } else |_| {}

    if (json_mode) {
        out.appendSlice(allocator, "]}\n") catch return;
        printStr(out.items);
    }
}

fn cmdSeed(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_mode: bool,
) void {
    var target: ?[]const u8 = null;
    for (args) |a| {
        const s = std.mem.span(a);
        if (!std.mem.startsWith(u8, s, "-") and target == null) target = s;
    }
    const ts = target orelse {
        printFmt("Usage: {s} tripwire seed <vm|cid> [--json]\n", .{
            common.getExeName(),
        });
        return common.failExit();
    };
    const cid = pkg.resolveChildTargetCid(ts) orelse {
        printFmt("Error: Unknown child VM '{s}'.\n", .{ts});
        return common.failExit();
    };
    canary.stageChildCanaries(allocator, client, cid) catch |err| {
        common.printApiError("Stage child canary tokens", err);
        return common.failExit();
    };
    if (json_mode) {
        printFmt("{{\"ok\":true,\"cid\":{d}}}\n", .{cid});
    } else {
        printFmt("✓ Staged inert honeytoken for child CID {d}.\n", .{cid});
    }
}

fn cmdVerify(args: []const [*:0]const u8, json_mode: bool) void {
    cmdVerifyImpl(args, json_mode) catch common.failExit();
}

fn cmdVerifyImpl(args: []const [*:0]const u8, json_mode: bool) !void {
    var tok_opt: ?[]const u8 = null;
    for (args) |a| {
        const s = std.mem.span(a);
        if (!std.mem.startsWith(u8, s, "-") and tok_opt == null) tok_opt = s;
    }
    const tok = tok_opt orelse {
        printFmt("Usage: {s} tripwire verify <token> [--json]\n", .{
            common.getExeName(),
        });
        return error.InvalidArg;
    };
    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    if (!canary.loadSecretIntoAtPath(sysconfig.TRIPWIRE_SECRET_PATH, &sec)) {
        if (json_mode) {
            printStr("{\"valid\":false,\"reason\":\"no_secret\"}\n");
        } else {
            printStr("Error: No tripwire secret configured.\n");
        }
        return error.MissingSecret;
    }
    const cid_opt = canary.verifyActiveCanaryTokenAtDir(
        &sec,
        sysconfig.TRIPWIRE_CANARY_NONCE_DIR,
        tok,
    );
    if (json_mode) {
        printFmt("{{\"valid\":{},\"child_cid\":{d}}}\n", .{
            cid_opt != null,
            cid_opt orelse 0,
        });
    } else if (cid_opt) |cid| {
        printFmt("✓ Verified inert canary token for child CID {d}.\n", .{cid});
    } else {
        printStr("Token is not a valid canary from this host.\n");
    }
    if (cid_opt == null) return error.InvalidToken;
}

pub fn cmdTripwire(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    if (args.len == 0) {
        printUsage();
        return;
    }
    const allocator = std.heap.page_allocator;
    const sub_raw = std.mem.span(args[0]);
    const sub = std.meta.stringToEnum(Subcommand, sub_raw) orelse {
        printFmt("Unknown tripwire subcommand '{s}'.\n", .{sub_raw});
        printUsage();
        return common.failExit();
    };
    const json_mode = hasJsonFlag(args[1..]);
    switch (sub) {
        .status => cmdStatus(allocator, client, json_mode),
        .seed => cmdSeed(allocator, client, args[1..], json_mode),
        .verify => cmdVerify(args[1..], json_mode),
        .@"init-guest" => {
            const can = canary.initGuestCanaryFiles(allocator, client);
            const fim_n = fim.initBaselineAtConfig(allocator, .{}) catch |err| {
                common.printApiError("Initialize guest FIM baseline", err);
                return common.failExit();
            };
            if (json_mode) {
                printFmt("{{\"canaries_staged\":{},\"fim_files\":{d}}}\n", .{
                    can,
                    fim_n,
                });
            } else {
                printFmt("✓ Guest tripwire ready (canaries={}, fim={d}).\n", .{
                    can,
                    fim_n,
                });
            }
        },
        .fim => views.cmdCheckOrFim(
            allocator,
            client,
            true,
            args[1..],
            json_mode,
        ),
        .check => views.cmdCheckOrFim(
            allocator,
            client,
            false,
            args[1..],
            json_mode,
        ),
        .poll => {
            const n = andon.pollAndActOnMmodeTraps(allocator, client);
            if (json_mode) {
                printFmt("{{\"processed\":{d}}}\n", .{n});
            } else {
                printFmt("Processed {d} M-mode security trap event(s).\n", .{
                    n,
                });
            }
        },
        .events => views.cmdEvents(allocator, json_mode),
        .siem => siem_cli.cmdSiem(allocator, args[1..], json_mode),
        .ids => ids.cmdIds(allocator, client, args[1..], json_mode),
        .decoy => decoy.cmdDecoy(allocator, client, args[1..], json_mode),
        .dns => dns_mod.cmdDns(client, args[1..]) catch |err| {
            common.printApiError("Tripwire DNS", err);
            return common.failExit();
        },
        .watchdog => watchdog.cmdWatchdog(client, args[1..]) catch |err| {
            common.printApiError("Tripwire watchdog", err);
            return common.failExit();
        },
        .help, .@"--help", .@"-h" => printUsage(),
    }
}

test "tripwire: submodules wired and enum dispatch complete" {
    _ = canary;
    _ = andon;
    _ = http_trap;
    _ = fim;
    _ = views;
    _ = siem;
    _ = siem_cli;
    _ = ids;
    _ = decoy;
    _ = watchdog;
    _ = dns_mod;
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        Subcommand.siem,
        std.meta.stringToEnum(Subcommand, "siem").?,
    );
}
