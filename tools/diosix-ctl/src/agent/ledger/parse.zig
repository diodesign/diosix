// Ledger Data Structures and Amount Parsers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");

const ThinkingLevel = cfg_mod.ThinkingLevel;

pub const ChildQuotaEntry = struct {
    cid: usize = 0,
    max_tokens: u64 = 0,
    used_tokens: u64 = 0,
    reserved_tokens: u64 = 0,
    max_cost_micros: u64 = 0,
    used_cost_micros: u64 = 0,
    reserved_cost_micros: u64 = 0,
    max_thinking: []const u8 = "low",
    rpm_limit: u32 = 30,
    tpm_limit: u32 = 60_000,
    window_min: i64 = 0,
    window_reqs: u32 = 0,
    window_tokens: u64 = 0,
    last_reserve_sec: i64 = 0,
};

pub const LedgerState = struct {
    self_max_tokens: u64 = 0,
    self_used_tokens: u64 = 0,
    self_reserved_tokens: u64 = 0,
    self_max_cost_micros: u64 = 0,
    self_used_cost_micros: u64 = 0,
    self_reserved_cost_micros: u64 = 0,
    self_max_thinking: []const u8 = "high",
    rpm_limit: u32 = 60,
    tpm_limit: u32 = 120_000,
    window_min: i64 = 0,
    window_reqs: u32 = 0,
    window_tokens: u64 = 0,
    last_reserve_sec: i64 = 0,
    children: []const ChildQuotaEntry = &.{},
};

pub const Reservation = struct {
    caller_cid: usize,
    thinking: ThinkingLevel,
    reserved_tokens: u64,
    reserved_cost_micros: u64,
    window_min: i64,
    global_window_min: i64 = 0,
};

pub const UsageSummary = struct {
    input_tokens: u64 = 0,
    output_tokens: u64 = 0,
    total_tokens: u64 = 0,
    cost_micros_usd: u64 = 0,
    remaining_tokens: u64 = 0,
    remaining_cost_micros_usd: u64 = 0,
};

pub const QuotaView = struct {
    cid: usize = 0,
    provider: cfg_mod.AgentProvider = .policy,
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
    max_thinking: ThinkingLevel = .low,
    rpm_limit: u32 = 0,
    tpm_limit: u32 = 0,
};

pub const ParsedAmount = struct {
    is_delta: bool = false,
    value: u64 = 0,
};

pub const ChildGrantReq = struct {
    tokens: ?ParsedAmount = null,
    cost_micros: ?ParsedAmount = null,
    max_thinking: ?ThinkingLevel = null,
    rpm_limit: ?u32 = null,
    tpm_limit: ?u32 = null,
};

pub fn advanceMinuteWindow(
    now_sec: i64,
    w_start: *i64,
    w_reqs: *u32,
    w_tok: *u64,
) void {
    if (w_start.* <= 0 or now_sec < w_start.* or now_sec - w_start.* >= 60) {
        w_start.* = now_sec;
        w_reqs.* = 0;
        w_tok.* = 0;
    }
}

pub fn checkAndBumpWindow(
    w_start: *i64,
    w_reqs: *u32,
    w_tok: *u64,
    now_sec: i64,
    rpm: u32,
    tpm: u32,
    res_tok: u64,
) !void {
    advanceMinuteWindow(now_sec, w_start, w_reqs, w_tok);
    if (rpm > 0 and w_reqs.* >= rpm) return error.RateLimited;
    if (tpm > 0 and w_tok.* +| res_tok > tpm) return error.RateLimited;
    w_reqs.* += 1;
    w_tok.* +|= res_tok;
}

pub fn resolveTier(
    requested: ?ThinkingLevel,
    max_allowed: ThinkingLevel,
    default_lvl: ThinkingLevel,
) !ThinkingLevel {
    if (requested) |req| {
        if (@backingInt(req) > @backingInt(max_allowed)) {
            return error.ThinkingTierDenied;
        }
        return req;
    }
    const clamped: u8 = @min(
        @backingInt(default_lvl),
        @backingInt(max_allowed),
    );
    return @fromBackingInt(@intCast(clamped));
}

/// Maps a thinking-tier name to a static literal slice, defaulting to "low".
pub fn canonicalThinkingName(str: []const u8) []const u8 {
    const lvl = cfg_mod.parseThinkingLevel(str) orelse .low;
    return @tagName(lvl);
}

pub fn parseTokenAmount(str: []const u8) !ParsedAmount {
    var s = common.trimWhitespace(str);
    if (s.len == 0) return error.InvalidAmount;
    var is_delta = false;
    if (s[0] == '+') {
        is_delta = true;
        s = common.trimWhitespace(s[1..]);
    }
    const val = std.fmt.parseInt(u64, s, 10) catch return error.InvalidAmount;
    return .{ .is_delta = is_delta, .value = val };
}

pub fn parseUsdToMicros(str: []const u8) !ParsedAmount {
    var s = common.trimWhitespace(str);
    if (s.len == 0) return error.InvalidAmount;
    var is_delta = false;
    if (s[0] == '+') {
        is_delta = true;
        s = common.trimWhitespace(s[1..]);
    }
    if (s.len == 0) return error.InvalidAmount;
    const dot = std.mem.indexOfScalar(u8, s, '.');
    const whole_s = if (dot) |d| s[0..d] else s;
    const frac_s = if (dot) |d| s[d + 1 ..] else "";
    if (std.mem.indexOfScalar(u8, frac_s, '.') != null or
        (whole_s.len == 0 and frac_s.len == 0) or frac_s.len > 6)
    {
        return error.InvalidAmount;
    }
    const whole: u64 = if (whole_s.len == 0)
        0
    else
        std.fmt.parseInt(u64, whole_s, 10) catch return error.InvalidAmount;
    var frac_micros: u64 = 0;
    var mult: u64 = 100_000;
    for (frac_s) |ch| {
        if (!std.ascii.isDigit(ch)) return error.InvalidAmount;
        frac_micros += @as(u64, ch - '0') * mult;
        mult /= 10;
    }
    const base = std.math.mul(u64, whole, 1_000_000) catch
        return error.InvalidAmount;
    const total = std.math.add(u64, base, frac_micros) catch
        return error.InvalidAmount;
    return .{ .is_delta = is_delta, .value = total };
}

test "agent/ledger/parse: token and micro-USD parsing" {
    std.testing.refAllDecls(@This());
    const usd1 = try parseUsdToMicros("1.25");
    try std.testing.expect(!usd1.is_delta);
    try std.testing.expectEqual(@as(u64, 1_250_000), usd1.value);
    const tok1 = try parseTokenAmount("+500");
    try std.testing.expect(tok1.is_delta);
    try std.testing.expectEqual(@as(u64, 500), tok1.value);
}
