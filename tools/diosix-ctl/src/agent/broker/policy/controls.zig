// Hold, Grant-Quota & REPLICA_DOWN Alert Policy Validators (UID 0).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../../api.zig");
const cfg_mod = @import("../../config.zig");
const common = @import("../../../common.zig");
const ledger_parse = @import("../../ledger/parse.zig");
const appliance_spec = @import("../../../swarm/appliance/spec.zig");
const target_mod = @import("../target.zig");
const types = @import("../types.zig");

pub const LOCAL_AGENT_MAX_THINKING: cfg_mod.ThinkingLevel = .medium;

/// Validates monotonic hold transitions (`release` and `jail -> restricted`
/// downgrade are unconditionally denied on the broker).
pub fn validateBrokerHoldPolicy(
    current_kernel: api.ContainmentMode,
    current_store: api.ContainmentMode,
    req_mode_str: []const u8,
) !api.ContainmentMode {
    const mode_s = if (req_mode_str.len == 0) "jail" else req_mode_str;
    const M = enum { normal, restricted, jail };
    const parsed = std.meta.stringToEnum(M, mode_s) orelse
        return error.InvalidHoldMode;
    const target_mode: api.ContainmentMode = switch (parsed) {
        .normal => return error.ReleaseDenied,
        .restricted => .restricted,
        .jail => .jail,
    };
    const cur_eff = @max(
        @backingInt(current_kernel),
        @backingInt(current_store),
    );
    if (@backingInt(target_mode) < cur_eff) return error.HoldDowngradeDenied;
    return target_mode;
}

pub fn validateBrokerGrantPolicy(
    req: types.GrantQuotaReq,
    target_jailed: bool,
    is_steward: bool,
    sw_opt: ?*const appliance_spec.SwarmApplianceConfig,
    root_tokens: u64,
    root_cost_micros: u64,
    existing_tokens: u64,
    existing_cost_micros: u64,
) !ledger_parse.ChildGrantReq {
    if (target_jailed) return error.TargetJailed;
    var out = ledger_parse.ChildGrantReq{};
    var any = false;
    if (req.tokens.len > 0) {
        out.tokens = ledger_parse.parseTokenAmount(req.tokens) catch
            return error.InvalidTokens;
        any = true;
    }
    if (req.budget_usd.len > 0) {
        out.cost_micros = ledger_parse.parseUsdToMicros(req.budget_usd) catch
            return error.InvalidBudgetUsd;
        any = true;
    }
    if (req.max_thinking.len > 0) {
        const lvl = cfg_mod.parseThinkingLevel(req.max_thinking) orelse
            return error.InvalidThinkingLevel;
        if (@backingInt(lvl) > @backingInt(LOCAL_AGENT_MAX_THINKING)) {
            return error.ThinkingTierDenied;
        }
        out.max_thinking = lvl;
        any = true;
    }
    if (!any) return error.EmptyGrantRequest;

    if (sw_opt) |sw| {
        const pct: u64 = if (is_steward)
            sw.quotas.steward_token_share_pct
        else
            sw.quotas.workload_token_share_pct;
        if (out.tokens) |t_amt| {
            const post_tok = if (t_amt.is_delta)
                existing_tokens +| t_amt.value
            else
                t_amt.value;
            if (pct == 0 and (t_amt.value > 0 or post_tok > 0)) {
                return if (is_steward)
                    error.ShareCapExceeded
                else
                    error.WorkloadQuotaDisabled;
            }
            const cap = (root_tokens *| pct) / 100;
            if ((cap > 0 or root_tokens > 0) and post_tok > cap) {
                return error.ShareCapExceeded;
            }
        }
        if (out.cost_micros) |c_amt| {
            const post_cost = if (c_amt.is_delta)
                existing_cost_micros +| c_amt.value
            else
                c_amt.value;
            if (pct == 0 and (c_amt.value > 0 or post_cost > 0)) {
                return if (is_steward)
                    error.ShareCapExceeded
                else
                    error.WorkloadQuotaDisabled;
            }
            const cap = (root_cost_micros *| pct) / 100;
            if ((cap > 0 or root_cost_micros > 0) and post_cost > cap) {
                return error.ShareCapExceeded;
            }
        }
    }
    return out;
}

pub fn formatBudgetUsdCanonicalAlloc(
    allocator: std.mem.Allocator,
    micros: u64,
) ![]u8 {
    const dollars = micros / 1_000_000;
    const frac = micros % 1_000_000;
    if (frac == 0) return allocator.print("{d}.00", .{dollars});
    return allocator.print("{d}.{d:0>6}", .{ dollars, frac });
}

/// Parses a child `REPLICA_DOWN` board message body (JSON or `REPLICA_DOWN:`),
/// returning the validated target name on exact match.
pub fn extractReplicaDownTarget(
    allocator: std.mem.Allocator,
    raw_body: []const u8,
) ?[]u8 {
    const trimmed = common.trimWhitespace(raw_body);
    if (std.mem.startsWith(u8, trimmed, "{")) {
        const AlertMsg = struct {
            kind: []const u8 = "",
            target: []const u8 = "",
        };
        const p = std.json.parseFromSlice(
            AlertMsg,
            allocator,
            trimmed,
            .{ .ignore_unknown_fields = true },
        ) catch return null;
        defer p.deinit();
        if (!std.mem.eql(u8, p.value.kind, "replica_down")) return null;
        if (!target_mod.isSafeVmTargetName(p.value.target)) return null;
        return allocator.dupe(u8, p.value.target) catch null;
    }
    if (std.mem.startsWith(u8, trimmed, "REPLICA_DOWN:")) {
        const rest = trimmed["REPLICA_DOWN:".len..];
        const end = std.mem.indexOfAny(u8, rest, " \t\r\n") orelse rest.len;
        const tgt = rest[0..end];
        if (!target_mod.isSafeVmTargetName(tgt)) return null;
        return allocator.dupe(u8, tgt) catch null;
    }
    return null;
}
