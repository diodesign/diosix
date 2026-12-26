// Tripwire CLI Output Views: Guest Integrity Reports & Ledger Listing.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
const andon = @import("andon.zig");
const fim = @import("fim.zig");

const printStr = common.printStr;
const printFmt = common.printFmt;

pub const CheckFlag = enum {
    @"--json",
    @"-j",
    @"--init",
    @"--check",
    @"--self-act",
    @"--self-jail",
    @"--periodic",
};

fn sanitizeTtyAlloc(allocator: std.mem.Allocator, raw: []const u8) []u8 {
    var out: std.ArrayList(u8) = .empty;
    for (raw) |c| {
        if (c >= 0x20 and c != 0x7f) {
            out.append(allocator, c) catch break;
        } else {
            out.append(allocator, ' ') catch break;
        }
    }
    return out.toOwnedSlice(allocator) catch return @constCast("");
}

fn freeSanitizedTty(allocator: std.mem.Allocator, s: []u8) void {
    if (s.len > 0) allocator.free(s);
}

pub fn printCheckReport(
    allocator: std.mem.Allocator,
    rep: *const fim.CheckReport,
    json_mode: bool,
) void {
    if (!json_mode) {
        printFmt(
            "Guest Integrity Check: clean={} anomalies={d} ports={d} " ++
                "canary_tamper={} self_mode={s}\n",
            .{
                rep.totalAnomalies() == 0,
                rep.anomalies.items.len,
                rep.unexpected_ports.items.len,
                rep.canary_tamper,
                @tagName(rep.self_mode),
            },
        );
        for (rep.anomalies.items) |a| {
            const sa = sanitizeTtyAlloc(allocator, a);
            defer freeSanitizedTty(allocator, sa);
            printFmt("  anomaly: {s}\n", .{sa});
        }
        for (rep.unexpected_ports.items) |p| {
            printFmt("  unexpected_listen_port: {d}\n", .{p});
        }
        return;
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    const hdr = allocator.print(
        "{{\"clean\":{},\"baseline_present\":{},\"canary_tamper\":{}," ++
            "\"alert_posted\":{},\"self_mode\":\"{s}\",\"anomalies\":[",
        .{
            rep.totalAnomalies() == 0,
            rep.baseline_present,
            rep.canary_tamper,
            rep.alert_posted,
            @tagName(rep.self_mode),
        },
    ) catch return;
    defer allocator.free(hdr);
    out.appendSlice(allocator, hdr) catch return;
    for (rep.anomalies.items, 0..) |a, idx| {
        if (idx > 0) out.append(allocator, ',') catch return;
        const esc = common.escapeJsonAlloc(allocator, a) catch return;
        defer allocator.free(esc);
        const q = allocator.print("\"{s}\"", .{esc}) catch return;
        defer allocator.free(q);
        out.appendSlice(allocator, q) catch return;
    }
    out.appendSlice(allocator, "],\"unexpected_ports\":[") catch return;
    for (rep.unexpected_ports.items, 0..) |p, idx| {
        if (idx > 0) out.append(allocator, ',') catch return;
        const ps = allocator.print("{d}", .{p}) catch return;
        defer allocator.free(ps);
        out.appendSlice(allocator, ps) catch return;
    }
    out.appendSlice(allocator, "]}\n") catch return;
    printStr(out.items);
}

pub fn cmdCheckOrFim(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    is_fim: bool,
    args: []const [*:0]const u8,
    json_mode: bool,
) void {
    cmdCheckOrFimImpl(allocator, client, is_fim, args, json_mode) catch
        common.failExit();
}

pub const CheckOrFimOpts = struct {
    want_init: bool = false,
    self_act: bool = false,
    self_jail: bool = false,
    periodic: bool = false,
};

/// Parses `dsx tripwire check` / `dsx tripwire fim` flags fail-closed,
/// rejecting unknown options and disallowing `--self-act`/`--self-jail`/
/// `--periodic` on `fim` and `--init` on `check` (GAP-122).
pub fn parseCheckOrFimFlags(
    is_fim: bool,
    args: []const [*:0]const u8,
) !CheckOrFimOpts {
    var opts = CheckOrFimOpts{};
    for (args) |a| {
        const s = std.mem.span(a);
        const f = std.meta.stringToEnum(CheckFlag, s) orelse {
            printFmt("tripwire: unknown flag '{s}'\n", .{s});
            return error.UnknownFlag;
        };
        switch (f) {
            .@"--init" => {
                if (!is_fim) {
                    printStr("tripwire check: '--init' is valid only on fim\n");
                    return error.UnsupportedFlag;
                }
                opts.want_init = true;
            },
            .@"--self-act" => {
                if (is_fim) {
                    printStr(
                        "tripwire fim: '--self-act' is not supported " ++
                            "(use 'tripwire check --self-act')\n",
                    );
                    return error.UnsupportedFlag;
                }
                opts.self_act = true;
            },
            .@"--self-jail" => {
                if (is_fim) {
                    printStr(
                        "tripwire fim: '--self-jail' is not supported " ++
                            "(use 'tripwire check --self-jail')\n",
                    );
                    return error.UnsupportedFlag;
                }
                opts.self_act = true;
                opts.self_jail = true;
            },
            .@"--periodic" => {
                if (is_fim) {
                    printStr(
                        "tripwire fim: '--periodic' is valid only on check\n",
                    );
                    return error.UnsupportedFlag;
                }
                opts.periodic = true;
            },
            .@"--json", .@"-j", .@"--check" => {},
        }
    }
    return opts;
}

fn cmdCheckOrFimImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    is_fim: bool,
    args: []const [*:0]const u8,
    json_mode: bool,
) !void {
    const opts = try parseCheckOrFimFlags(is_fim, args);
    if (opts.periodic and !is_fim) {
        fim.runPeriodicSelfDefense(allocator, client);
        return;
    }
    if (is_fim and opts.want_init) {
        const cnt = fim.initBaselineAtConfig(allocator, .{}) catch |e| {
            common.printApiError("Initialize FIM baseline", e);
            return e;
        };
        if (json_mode) {
            printFmt("{{\"ok\":true,\"hashed_files\":{d}}}\n", .{cnt});
        } else {
            printFmt("✓ Initialized SHA-384 FIM baseline ({d} files).\n", .{
                cnt,
            });
        }
        return;
    }
    var rep = fim.runCheckAtConfig(
        allocator,
        client,
        .{},
        opts.self_act,
        opts.self_jail,
    ) catch |e| {
        common.printApiError("Run FIM check", e);
        return e;
    };
    defer rep.deinit(allocator);
    printCheckReport(allocator, &rep, json_mode);
}

pub fn cmdEvents(allocator: std.mem.Allocator, json_mode: bool) void {
    cmdEventsImpl(allocator, json_mode) catch common.failExit();
}

fn cmdEventsImpl(allocator: std.mem.Allocator, json_mode: bool) !void {
    var res = andon.loadAndVerifyEventsAtPath(
        allocator,
        sysconfig.TRIPWIRE_EVENTS_PATH,
    ) catch |e| {
        common.printApiError("Load tripwire ledger", e);
        return e;
    };
    defer res.deinit(allocator);

    if (!json_mode) {
        printFmt("Tripwire Ledger ({d} events, chain_valid={})\n", .{
            res.events.items.len,
            res.chain_valid,
        });
        for (res.events.items) |ev| {
            const st = sanitizeTtyAlloc(allocator, ev.source_tier);
            defer freeSanitizedTty(allocator, st);
            const kn = sanitizeTtyAlloc(allocator, ev.kind);
            defer freeSanitizedTty(allocator, kn);
            const vn = sanitizeTtyAlloc(allocator, ev.vm_name);
            defer freeSanitizedTty(allocator, vn);
            const dt = sanitizeTtyAlloc(allocator, ev.detail);
            defer freeSanitizedTty(allocator, dt);
            printFmt("  #{d} [{s}] {s} cid={d} ({s}) contained={} {s}\n", .{
                ev.seq,
                st,
                kn,
                ev.child_cid,
                vn,
                ev.contained,
                dt,
            });
        }
        if (!res.chain_valid) return error.InvalidEventChain;
        return;
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    const hdr = try allocator.print(
        "{{\"chain_valid\":{},\"events\":[",
        .{res.chain_valid},
    );
    defer allocator.free(hdr);
    try out.appendSlice(allocator, hdr);
    for (res.events.items, 0..) |ev, i| {
        if (i > 0) try out.append(allocator, ',');
        const vm_e = try common.escapeJsonAlloc(allocator, ev.vm_name);
        defer allocator.free(vm_e);
        const sn_e = try common.escapeJsonAlloc(allocator, ev.snapshot);
        defer allocator.free(sn_e);
        const dt_e = try common.escapeJsonAlloc(allocator, ev.detail);
        defer allocator.free(dt_e);
        const row = try allocator.print(
            "{{\"seq\":{d},\"ts\":{d},\"source_tier\":\"{s}\"," ++
                "\"kind\":\"{s}\",\"child_cid\":{d},\"vm_name\":\"{s}\"," ++
                "\"contained\":{},\"snapshot\":\"{s}\",\"detail\":\"{s}\"}}",
            .{
                ev.seq,
                ev.ts,
                ev.source_tier,
                ev.kind,
                ev.child_cid,
                vm_e,
                ev.contained,
                sn_e,
                dt_e,
            },
        );
        defer allocator.free(row);
        try out.appendSlice(allocator, row);
    }
    try out.appendSlice(allocator, "]}\n");
    printStr(out.items);
    if (!res.chain_valid) return error.InvalidEventChain;
}

test "tripwire/views: fail-closed flags, fim gating & TTY sanitization" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(
        CheckFlag.@"--self-jail",
        std.meta.stringToEnum(CheckFlag, "--self-jail").?,
    );
    const bad = [_][*:0]const u8{"--bogus"};
    try t.expectError(error.UnknownFlag, parseCheckOrFimFlags(false, &bad));
    try t.expectError(error.UnknownFlag, parseCheckOrFimFlags(true, &bad));
    const sa = [_][*:0]const u8{"--self-act"};
    const sj = [_][*:0]const u8{"--self-jail"};
    const init_f = [_][*:0]const u8{"--init"};
    try t.expectError(error.UnsupportedFlag, parseCheckOrFimFlags(true, &sa));
    try t.expectError(error.UnsupportedFlag, parseCheckOrFimFlags(true, &sj));
    try t.expectError(
        error.UnsupportedFlag,
        parseCheckOrFimFlags(false, &init_f),
    );
    const ok_chk = try parseCheckOrFimFlags(false, &sj);
    try t.expect(ok_chk.self_act and ok_chk.self_jail);
    const ok_fim = try parseCheckOrFimFlags(true, &init_f);
    try t.expect(ok_fim.want_init);

    const s = sanitizeTtyAlloc(t.allocator, "a\x1b[31m\x7fb");
    defer freeSanitizedTty(t.allocator, s);
    try t.expect(std.mem.indexOfScalar(u8, s, 0x1b) == null);
    try t.expect(std.mem.indexOfScalar(u8, s, 0x7f) == null);
}
