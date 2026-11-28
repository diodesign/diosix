// Steward Model Diversity Selector (Anand & Pappas Assumption 5.2).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");

pub const ModelSelection = struct {
    model: []const u8,
    reason: cfg_mod.ModelReason,
};

/// Deterministically rotates configured `steward_models` across child callers
/// (`caller_cid >= CID_FIRST_CHILD`) to mitigate correlated blind spots across
/// quorum stewards.
pub fn selectModelWithReason(
    cfg: *const cfg_mod.AgentConfig,
    caller_cid: usize,
    lvl: cfg_mod.ThinkingLevel,
) ModelSelection {
    if (caller_cid >= common.CID_FIRST_CHILD) {
        const csv = cfg.stewardModels();
        if (csv.len > 0) {
            var count: usize = 0;
            var it = std.mem.splitScalar(u8, csv, ',');
            while (it.next()) |raw| {
                if (common.trimWhitespace(raw).len > 0) count += 1;
            }
            if (count > 0) {
                const rel_cid = caller_cid - common.CID_FIRST_CHILD;
                const target_idx = rel_cid % count;
                var idx: usize = 0;
                var it2 = std.mem.splitScalar(u8, csv, ',');
                while (it2.next()) |raw| {
                    const m = common.trimWhitespace(raw);
                    if (m.len == 0) continue;
                    if (idx == target_idx) {
                        return .{ .model = m, .reason = .steward_rotation };
                    }
                    idx += 1;
                }
            }
        }
    }
    return .{ .model = cfg.tierModel(lvl), .reason = cfg.tierReason(lvl) };
}

pub fn selectModelForCaller(
    cfg: *const cfg_mod.AgentConfig,
    caller_cid: usize,
    lvl: cfg_mod.ThinkingLevel,
) []const u8 {
    return selectModelWithReason(cfg, caller_cid, lvl).model;
}

test "agent/gateway/diversity: rotates steward models across child CIDs" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();

    common.setFixedBuf(
        &cfg.steward_models_buf,
        &cfg.steward_models_len,
        "google/gemini-3.8-flash,anthropic/claude-sonnet-4,openai/gpt-5",
    );

    try t.expectEqualStrings(
        "google/gemini-4-hydrogen",
        selectModelForCaller(&cfg, common.CID_PARENT, .low),
    );
    try t.expectEqualStrings(
        "google/gemini-3.8-flash",
        selectModelForCaller(&cfg, 2, .low),
    );
    try t.expectEqualStrings(
        "anthropic/claude-sonnet-4",
        selectModelForCaller(&cfg, 3, .low),
    );
    try t.expectEqualStrings(
        "openai/gpt-5",
        selectModelForCaller(&cfg, 4, .low),
    );
    try t.expectEqualStrings(
        "google/gemini-3.8-flash",
        selectModelForCaller(&cfg, 5, .low),
    );
}
