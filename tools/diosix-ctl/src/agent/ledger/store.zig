// Ledger Data Types, JSON Persistence, and Amount Parsers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const parse = @import("parse.zig");

const ThinkingLevel = cfg_mod.ThinkingLevel;
const MAX_LEDGER_BYTES: usize = 512 * 1024;
pub const STALE_RESERVE_SEC: i64 = 120;

pub const ChildQuotaEntry = parse.ChildQuotaEntry;
pub const LedgerState = parse.LedgerState;
pub const Reservation = parse.Reservation;
pub const UsageSummary = parse.UsageSummary;
pub const QuotaView = parse.QuotaView;
pub const ParsedAmount = parse.ParsedAmount;
pub const ChildGrantReq = parse.ChildGrantReq;
pub const canonicalThinkingName = parse.canonicalThinkingName;
pub const parseTokenAmount = parse.parseTokenAmount;
pub const parseUsdToMicros = parse.parseUsdToMicros;

pub const ManagedLedger = struct {
    parsed: ?std.json.Parsed(LedgerState) = null,
    state: LedgerState = .{},
    children_list: std.ArrayList(ChildQuotaEntry) = .empty,

    pub fn deinit(self: *ManagedLedger, allocator: std.mem.Allocator) void {
        self.children_list.deinit(allocator);
        if (self.parsed) |p| p.deinit();
    }

    pub fn findChildMut(
        self: *ManagedLedger,
        cid: usize,
    ) ?*ChildQuotaEntry {
        for (self.children_list.items) |*c| {
            if (c.cid == cid) return c;
        }
        return null;
    }

    pub fn findChild(
        self: *const ManagedLedger,
        cid: usize,
    ) ?*const ChildQuotaEntry {
        for (self.children_list.items) |*c| {
            if (c.cid == cid) return c;
        }
        return null;
    }

    pub fn sumOtherChildren(
        self: *const ManagedLedger,
        skip_cid: usize,
    ) struct { tok: u64, cost: u64 } {
        var tok: u64 = 0;
        var cost: u64 = 0;
        for (self.children_list.items) |c| {
            if (c.cid == skip_cid) continue;
            tok +|= c.max_tokens;
            cost +|= c.max_cost_micros;
        }
        return .{ .tok = tok, .cost = cost };
    }

    pub fn recoverStale(self: *ManagedLedger, now_sec: i64) void {
        const last_self = self.state.last_reserve_sec;
        if (last_self > 0 and now_sec > last_self and
            now_sec - last_self > STALE_RESERVE_SEC)
        {
            self.state.self_reserved_tokens = 0;
            self.state.self_reserved_cost_micros = 0;
        }
        for (self.children_list.items) |*c| {
            const last_c = c.last_reserve_sec;
            if (last_c > 0 and now_sec > last_c and
                now_sec - last_c > STALE_RESERVE_SEC)
            {
                c.reserved_tokens = 0;
                c.reserved_cost_micros = 0;
            }
        }
    }
};

pub const nowUnixSec = common.nowUnixSec;

pub fn acquireLock(
    allocator: std.mem.Allocator,
    custom_path: ?[]const u8,
) !common.FileLock {
    if (custom_path) |p| {
        const lp = try std.fmt.allocPrint(allocator, "{s}.lock", .{p});
        defer allocator.free(lp);
        return common.FileLock.acquireExclusive(lp);
    }
    return common.FileLock.acquireExclusive(sysconfig.GATEWAY_LEDGER_LOCK_PATH);
}

pub fn readManagedLedger(
    allocator: std.mem.Allocator,
    custom_path: ?[]const u8,
) !ManagedLedger {
    var ml = ManagedLedger{};
    errdefer ml.deinit(allocator);
    const raw = blk: {
        if (custom_path) |p| {
            break :blk common.readBinaryFile(p, MAX_LEDGER_BYTES) catch |err|
                switch (err) {
                    error.FileNotFound => return ml,
                    else => return err,
                };
        }
        break :blk common.readBinaryFile(
            sysconfig.GATEWAY_LEDGER_RUN_PATH,
            MAX_LEDGER_BYTES,
        ) catch |run_err| switch (run_err) {
            error.FileNotFound => common.readBinaryFile(
                sysconfig.GATEWAY_LEDGER_PATH,
                MAX_LEDGER_BYTES,
            ) catch |var_err| switch (var_err) {
                error.FileNotFound => return ml,
                else => return var_err,
            },
            else => return run_err,
        };
    };
    defer common.unmapBinaryFile(raw);
    if (common.trimWhitespace(raw).len == 0) return ml;

    const opts = std.json.ParseOptions{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    };
    const parsed = std.json.parseFromSlice(
        LedgerState,
        allocator,
        raw,
        opts,
    ) catch return error.CorruptLedger;
    ml.parsed = parsed;
    ml.state = parsed.value;
    ml.state.self_max_thinking =
        canonicalThinkingName(ml.state.self_max_thinking);
    try ml.children_list.appendSlice(allocator, parsed.value.children);
    for (ml.children_list.items) |*c| {
        c.max_thinking = canonicalThinkingName(c.max_thinking);
    }
    return ml;
}

pub fn writeManagedLedger(
    allocator: std.mem.Allocator,
    ml: *const ManagedLedger,
    custom_path: ?[]const u8,
) !void {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);

    const mt_esc = try common.escapeJsonAlloc(
        allocator,
        ml.state.self_max_thinking,
    );
    defer allocator.free(mt_esc);
    const hdr = try allocator.print(
        "{{\"self_max_tokens\":{d},\"self_used_tokens\":{d}," ++
            "\"self_reserved_tokens\":{d},\"self_max_cost_micros\":{d}," ++
            "\"self_used_cost_micros\":{d}," ++
            "\"self_reserved_cost_micros\":{d}," ++
            "\"self_max_thinking\":\"{s}\",\"rpm_limit\":{d}," ++
            "\"tpm_limit\":{d},\"window_min\":{d},\"window_reqs\":{d}," ++
            "\"window_tokens\":{d},\"last_reserve_sec\":{d},\"children\":[",
        .{
            ml.state.self_max_tokens,
            ml.state.self_used_tokens,
            ml.state.self_reserved_tokens,
            ml.state.self_max_cost_micros,
            ml.state.self_used_cost_micros,
            ml.state.self_reserved_cost_micros,
            mt_esc,
            ml.state.rpm_limit,
            ml.state.tpm_limit,
            ml.state.window_min,
            ml.state.window_reqs,
            ml.state.window_tokens,
            ml.state.last_reserve_sec,
        },
    );
    defer allocator.free(hdr);
    try buf.appendSlice(allocator, hdr);

    for (ml.children_list.items, 0..) |c, idx| {
        if (idx > 0) try buf.append(allocator, ',');
        const ct_esc = try common.escapeJsonAlloc(allocator, c.max_thinking);
        defer allocator.free(ct_esc);
        const item = try allocator.print(
            "{{\"cid\":{d},\"max_tokens\":{d},\"used_tokens\":{d}," ++
                "\"reserved_tokens\":{d},\"max_cost_micros\":{d}," ++
                "\"used_cost_micros\":{d},\"reserved_cost_micros\":{d}," ++
                "\"max_thinking\":\"{s}\",\"rpm_limit\":{d}," ++
                "\"tpm_limit\":{d},\"window_min\":{d},\"window_reqs\":{d}," ++
                "\"window_tokens\":{d},\"last_reserve_sec\":{d}}}",
            .{
                c.cid,
                c.max_tokens,
                c.used_tokens,
                c.reserved_tokens,
                c.max_cost_micros,
                c.used_cost_micros,
                c.reserved_cost_micros,
                ct_esc,
                c.rpm_limit,
                c.tpm_limit,
                c.window_min,
                c.window_reqs,
                c.window_tokens,
                c.last_reserve_sec,
            },
        );
        defer allocator.free(item);
        try buf.appendSlice(allocator, item);
    }
    try buf.appendSlice(allocator, "]}\n");

    if (custom_path) |p| {
        common.ensureParentDir(p);
        try common.writePrivateFile(p, buf.items);
        return;
    }
    common.ensureParentDir(sysconfig.GATEWAY_LEDGER_PATH);
    if (common.writePrivateFile(sysconfig.GATEWAY_LEDGER_PATH, buf.items)) {
        _ = linux.unlink(sysconfig.GATEWAY_LEDGER_RUN_PATH);
    } else |_| {
        common.ensureParentDir(sysconfig.GATEWAY_LEDGER_RUN_PATH);
        try common.writePrivateFile(
            sysconfig.GATEWAY_LEDGER_RUN_PATH,
            buf.items,
        );
    }
}

fn parseManifestDirective(line: []const u8, pfx: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, line, pfx)) return null;
    return common.trimWhitespace(line[pfx.len..]);
}

pub fn syncNodeCeiling(
    allocator: std.mem.Allocator,
    ml: *ManagedLedger,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    has_parent: bool,
) !void {
    if (!has_parent) {
        if (ml.state.self_max_tokens == 0 and cfg.root_token_budget > 0) {
            ml.state.self_max_tokens = cfg.root_token_budget;
        }
        if (ml.state.self_max_cost_micros == 0 and
            cfg.root_cost_budget_micros > 0)
        {
            ml.state.self_max_cost_micros = cfg.root_cost_budget_micros;
        }
        if (ml.state.rpm_limit == 0) ml.state.rpm_limit = cfg.requests_per_min;
        if (ml.state.tpm_limit == 0) ml.state.tpm_limit = cfg.tokens_per_min;
        return;
    }

    const cl = client orelse return;
    const mbuf = allocator.alloc(u8, common.MAX_MANIFEST_SIZE) catch return;
    defer allocator.free(mbuf);
    const mlen = cl.getManifest(common.CID_SELF, mbuf) catch return;
    var lines = std.mem.splitScalar(u8, mbuf[0..mlen], '\n');
    while (lines.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (parseManifestDirective(line, "# diosix-llm-max-tokens:")) |v| {
            ml.state.self_max_tokens = std.fmt.parseInt(u64, v, 10) catch
                ml.state.self_max_tokens;
        } else if (parseManifestDirective(
            line,
            "# diosix-llm-max-cost-micros:",
        )) |v| {
            ml.state.self_max_cost_micros = std.fmt.parseInt(u64, v, 10) catch
                ml.state.self_max_cost_micros;
        } else if (parseManifestDirective(
            line,
            "# diosix-llm-max-thinking:",
        )) |v| {
            if (cfg_mod.parseThinkingLevel(v) != null) {
                ml.state.self_max_thinking = canonicalThinkingName(v);
            }
        } else if (parseManifestDirective(line, "# diosix-llm-rpm:")) |v| {
            ml.state.rpm_limit = std.fmt.parseInt(u32, v, 10) catch
                ml.state.rpm_limit;
        } else if (parseManifestDirective(line, "# diosix-llm-tpm:")) |v| {
            ml.state.tpm_limit = std.fmt.parseInt(u32, v, 10) catch
                ml.state.tpm_limit;
        }
    }
}

pub fn resetChildQuota(
    allocator: std.mem.Allocator,
    target_cid: usize,
    custom_path: ?[]const u8,
) void {
    if (target_cid < common.CID_FIRST_CHILD) return;
    var lk = acquireLock(allocator, custom_path) catch return;
    defer lk.release();
    var ml = readManagedLedger(allocator, custom_path) catch return;
    defer ml.deinit(allocator);
    if (ml.findChildMut(target_cid)) |c| {
        c.* = .{ .cid = target_cid };
        writeManagedLedger(allocator, &ml, custom_path) catch {};
    }
}

pub fn queryQuotaView(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    has_parent: bool,
    cid: usize,
    custom_path: ?[]const u8,
) !QuotaView {
    var ml = try readManagedLedger(allocator, custom_path);
    defer ml.deinit(allocator);
    try syncNodeCeiling(allocator, &ml, client, cfg, has_parent);

    if (cid == common.CID_PARENT or cid == common.CID_SELF) {
        const kids = ml.sumOtherChildren(0);
        return .{
            .cid = 0,
            .provider = cfg.resolved_provider,
            .max_tokens = ml.state.self_max_tokens,
            .used_tokens = ml.state.self_used_tokens,
            .reserved_tokens = ml.state.self_reserved_tokens,
            .delegated_tokens = kids.tok,
            .remaining_tokens = ml.state.self_max_tokens -|
                (ml.state.self_used_tokens +| ml.state.self_reserved_tokens +|
                    kids.tok),
            .max_cost_micros = ml.state.self_max_cost_micros,
            .used_cost_micros = ml.state.self_used_cost_micros,
            .reserved_cost_micros = ml.state.self_reserved_cost_micros,
            .delegated_cost_micros = kids.cost,
            .remaining_cost_micros = ml.state.self_max_cost_micros -|
                (ml.state.self_used_cost_micros +|
                    ml.state.self_reserved_cost_micros +| kids.cost),
            .max_thinking = cfg_mod.parseThinkingLevel(
                ml.state.self_max_thinking,
            ) orelse .low,
            .rpm_limit = ml.state.rpm_limit,
            .tpm_limit = ml.state.tpm_limit,
        };
    }

    const c = ml.findChild(cid) orelse return .{
        .cid = cid,
        .provider = cfg.resolved_provider,
    };
    return .{
        .cid = cid,
        .provider = cfg.resolved_provider,
        .max_tokens = c.max_tokens,
        .used_tokens = c.used_tokens,
        .reserved_tokens = c.reserved_tokens,
        .remaining_tokens = c.max_tokens -|
            (c.used_tokens +| c.reserved_tokens),
        .max_cost_micros = c.max_cost_micros,
        .used_cost_micros = c.used_cost_micros,
        .reserved_cost_micros = c.reserved_cost_micros,
        .remaining_cost_micros = c.max_cost_micros -|
            (c.used_cost_micros +| c.reserved_cost_micros),
        .max_thinking = cfg_mod.parseThinkingLevel(c.max_thinking) orelse .low,
        .rpm_limit = c.rpm_limit,
        .tpm_limit = c.tpm_limit,
    };
}

/// Queries live gateway quota and provider state from `127.0.0.1:port`.
pub fn queryLocalQuotaHttp(
    allocator: std.mem.Allocator,
    port: u16,
) ?QuotaView {
    const lo = std.mem.nativeToBig(u32, 0x7f000001);
    const resp = net_http.httpClientRequest(
        allocator,
        lo,
        port,
        "GET",
        "/v1/quota",
        null,
        "",
        64 * 1024,
    ) catch return null;
    defer resp.deinit(allocator);
    if (resp.status >= 400) return null;
    const QJson = struct {
        cid: usize = 0,
        provider: []const u8 = "policy",
        max_tokens: u64 = 0,
        used_tokens: u64 = 0,
        reserved_tokens: u64 = 0,
        delegated_tokens: u64 = 0,
        remaining_tokens: u64 = 0,
        max_cost_micros: u64 = 0,
        used_cost_micros: u64 = 0,
        reserved_cost_micros: u64 = 0,
        delegated_cost_micros: u64 = 0,
        remaining_cost_micros: u64 = 0,
        max_thinking: []const u8 = "low",
        rpm_limit: u32 = 0,
        tpm_limit: u32 = 0,
    };
    const p = std.json.parseFromSlice(
        QJson,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    ) catch return null;
    defer p.deinit();
    const v = p.value;
    const prov = std.meta.stringToEnum(
        cfg_mod.AgentProvider,
        v.provider,
    ) orelse .policy;
    return .{
        .cid = v.cid,
        .provider = prov,
        .max_tokens = v.max_tokens,
        .used_tokens = v.used_tokens,
        .reserved_tokens = v.reserved_tokens,
        .delegated_tokens = v.delegated_tokens,
        .remaining_tokens = v.remaining_tokens,
        .max_cost_micros = v.max_cost_micros,
        .used_cost_micros = v.used_cost_micros,
        .reserved_cost_micros = v.reserved_cost_micros,
        .delegated_cost_micros = v.delegated_cost_micros,
        .remaining_cost_micros = v.remaining_cost_micros,
        .max_thinking = cfg_mod.parseThinkingLevel(v.max_thinking) orelse
            .low,
        .rpm_limit = v.rpm_limit,
        .tpm_limit = v.tpm_limit,
    };
}

test "agent/ledger/store: USD parsing and corrupt ledger rejection" {
    _ = parse;
    std.testing.refAllDecls(@This());
    const usd1 = try parseUsdToMicros("1.25");
    try std.testing.expect(!usd1.is_delta);
    try std.testing.expectEqual(@as(u64, 1_250_000), usd1.value);

    const bad_p = ".zig-cache/test-corrupt-ledger.json";
    var pz: [common.MAX_PATH_LEN]u8 = undefined;
    const z = common.toPathZ(bad_p, &pz).?;
    defer _ = linux.unlink(z.ptr);
    try common.writePrivateFile(bad_p, "{corrupt json");
    try std.testing.expectError(
        error.CorruptLedger,
        readManagedLedger(std.testing.allocator, bad_p),
    );
}
