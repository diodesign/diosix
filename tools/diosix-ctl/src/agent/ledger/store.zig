// Ledger Data Types, JSON Persistence, and Amount Parsers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const http = @import("http.zig");
pub const parse = @import("parse.zig");

const ThinkingLevel = cfg_mod.ThinkingLevel;
const MAX_LEDGER_BYTES: usize = 512 * 1024;
pub const STALE_RESERVE_SEC: i64 = 120;

pub const InflightReservation = parse.InflightReservation;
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
pub const queryLocalQuotaHttp = http.queryLocalQuotaHttp;

pub const ManagedLedger = struct {
    parsed: ?std.json.Parsed(LedgerState) = null,
    state: LedgerState = .{},
    children_list: std.ArrayList(ChildQuotaEntry) = .empty,
    inflight_list: std.ArrayList(InflightReservation) = .empty,

    pub fn deinit(self: *ManagedLedger, allocator: std.mem.Allocator) void {
        self.inflight_list.deinit(allocator);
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

    pub fn sumAllSpend(
        self: *const ManagedLedger,
    ) struct { tok: u64, cost: u64 } {
        var tok = self.state.self_used_tokens +|
            self.state.self_reserved_tokens;
        var cost = self.state.self_used_cost_micros +|
            self.state.self_reserved_cost_micros;
        for (self.children_list.items) |c| {
            tok +|= c.used_tokens +| c.reserved_tokens;
            cost +|= c.used_cost_micros +| c.reserved_cost_micros;
        }
        return .{ .tok = tok, .cost = cost };
    }

    pub fn recomputeReserved(self: *ManagedLedger) void {
        self.state.self_reserved_tokens = 0;
        self.state.self_reserved_cost_micros = 0;
        for (self.children_list.items) |*c| {
            c.reserved_tokens = 0;
            c.reserved_cost_micros = 0;
        }
        for (self.inflight_list.items) |inf| {
            if (inf.cid == common.CID_PARENT) {
                self.state.self_reserved_tokens +|= inf.tokens;
                self.state.self_reserved_cost_micros +|= inf.cost_micros;
            } else if (self.findChildMut(inf.cid)) |c| {
                c.reserved_tokens +|= inf.tokens;
                c.reserved_cost_micros +|= inf.cost_micros;
            }
        }
    }

    pub fn addInflight(
        self: *ManagedLedger,
        allocator: std.mem.Allocator,
        cid: usize,
        tokens: u64,
        cost_micros: u64,
        expires_sec: i64,
    ) !u64 {
        if (self.inflight_list.items.len >= parse.MAX_INFLIGHT_RESERVATIONS) {
            return error.RateLimited;
        }
        const rid: u64 = if (self.state.next_reserve_id == 0)
            1
        else
            self.state.next_reserve_id;
        self.state.next_reserve_id = rid +| 1;
        try self.inflight_list.append(allocator, .{
            .cid = cid,
            .id = rid,
            .tokens = tokens,
            .cost_micros = cost_micros,
            .expires_sec = expires_sec,
        });
        self.recomputeReserved();
        return rid;
    }

    pub fn releaseInflight(
        self: *ManagedLedger,
        cid: usize,
        reserve_id: u64,
    ) bool {
        for (self.inflight_list.items, 0..) |inf, idx| {
            if (inf.id == reserve_id and inf.cid == cid) {
                _ = self.inflight_list.orderedRemove(idx);
                self.recomputeReserved();
                return true;
            }
        }
        return false;
    }

    pub fn recoverStale(self: *ManagedLedger, now_sec: i64) void {
        if (self.inflight_list.items.len > 0) {
            var i: usize = 0;
            while (i < self.inflight_list.items.len) {
                if (now_sec > self.inflight_list.items[i].expires_sec) {
                    _ = self.inflight_list.orderedRemove(i);
                } else {
                    i += 1;
                }
            }
            self.recomputeReserved();
            return;
        }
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
    // DSX-099: never let `/run` shadow `/var/lib`, and fail closed on 0-byte.
    const path = custom_path orelse sysconfig.GATEWAY_LEDGER_PATH;
    const raw = common.readBinaryFile(path, MAX_LEDGER_BYTES) catch |err|
        switch (err) {
            error.FileNotFound => return ml,
            else => return err,
        };
    defer common.unmapBinaryFile(raw);
    if (common.trimWhitespace(raw).len == 0) return error.CorruptLedger;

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
    try ml.inflight_list.appendSlice(allocator, parsed.value.inflight);
    if (ml.inflight_list.items.len > 0) ml.recomputeReserved();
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
            "\"window_tokens\":{d},\"last_reserve_sec\":{d}," ++
            "\"next_reserve_id\":{d},\"inflight\":[",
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
            ml.state.next_reserve_id,
        },
    );
    defer allocator.free(hdr);
    try buf.appendSlice(allocator, hdr);

    for (ml.inflight_list.items, 0..) |inf, idx| {
        if (idx > 0) try buf.append(allocator, ',');
        const it = try allocator.print(
            "{{\"cid\":{d},\"id\":{d},\"tokens\":{d}," ++
                "\"cost_micros\":{d},\"expires_sec\":{d}}}",
            .{ inf.cid, inf.id, inf.tokens, inf.cost_micros, inf.expires_sec },
        );
        defer allocator.free(it);
        try buf.appendSlice(allocator, it);
    }
    try buf.appendSlice(allocator, "],\"children\":[");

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

    // DSX-099: persist atomically to the canonical ledger path without split-
    // brain fallback to `/run/diosix/gateway-ledger.json`.
    const out_path = custom_path orelse sysconfig.GATEWAY_LEDGER_PATH;
    common.ensureParentDir(out_path);
    try common.writePrivateFile(out_path, buf.items);
    if (custom_path == null) {
        _ = linux.unlink(sysconfig.GATEWAY_LEDGER_RUN_PATH);
    }
}

pub fn syncNodeCeiling(
    allocator: std.mem.Allocator,
    ml: *ManagedLedger,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    has_parent: bool,
) !void {
    return http.syncNodeCeilingState(
        allocator,
        &ml.state,
        client,
        cfg,
        has_parent,
    );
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
        // DSX-060: roll spent + unsettled reserved tokens and cost into parent
        // cumulative spend so child restarts never recover spent budget.
        ml.state.self_used_tokens +|= c.used_tokens +| c.reserved_tokens;
        ml.state.self_used_cost_micros +|=
            c.used_cost_micros +| c.reserved_cost_micros;
        var i: usize = 0;
        while (i < ml.inflight_list.items.len) {
            if (ml.inflight_list.items[i].cid == target_cid) {
                _ = ml.inflight_list.orderedRemove(i);
            } else {
                i += 1;
            }
        }
        c.* = .{ .cid = target_cid };
        ml.recomputeReserved();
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

test "agent/ledger/store: USD parsing, corrupt and 0-byte ledger rejection" {
    _ = http;
    _ = parse;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const usd1 = try parseUsdToMicros("1.25");
    try t.expect(!usd1.is_delta);
    try t.expectEqual(@as(u64, 1_250_000), usd1.value);

    const bad_p = ".zig-cache/test-corrupt-ledger.json";
    var pz: [common.MAX_PATH_LEN]u8 = undefined;
    const z = common.toPathZ(bad_p, &pz).?;
    defer _ = linux.unlink(z.ptr);
    try common.writePrivateFile(bad_p, "{corrupt json");
    try t.expectError(
        error.CorruptLedger,
        readManagedLedger(t.allocator, bad_p),
    );
    // DSX-099: existing 0-byte ledger file must fail closed as CorruptLedger.
    try common.writePrivateFile(bad_p, "");
    try t.expectError(
        error.CorruptLedger,
        readManagedLedger(t.allocator, bad_p),
    );
}
