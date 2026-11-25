// Steward Model Diversity Selector (Anand & Pappas Assumption 5.2).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");

/// Deterministically rotates configured `steward_models` across child callers
/// (`caller_cid >= CID_FIRST_CHILD`) to mitigate correlated blind spots across
/// quorum stewards.
pub fn selectModelForCaller(
    cfg: *const cfg_mod.AgentConfig,
    caller_cid: usize,
    lvl: cfg_mod.ThinkingLevel,
) []const u8 {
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
                    if (idx == target_idx) return m;
                    idx += 1;
                }
            }
        }
    }
    return cfg.tierModel(lvl);
}

test "agent/gateway/diversity: rotates steward models across child CIDs" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();

    common.setFixedBuf(
        &cfg.steward_models_buf,
        &cfg.steward_models_len,
        "openai/gpt-4o-mini,anthropic/claude-3.5-sonnet," ++
            "google/gemini-2.5-pro",
    );

    try t.expectEqualStrings(
        "openai/gpt-4o-mini",
        selectModelForCaller(&cfg, common.CID_PARENT, .low),
    );
    try t.expectEqualStrings(
        "openai/gpt-4o-mini",
        selectModelForCaller(&cfg, 2, .low),
    );
    try t.expectEqualStrings(
        "anthropic/claude-3.5-sonnet",
        selectModelForCaller(&cfg, 3, .low),
    );
    try t.expectEqualStrings(
        "google/gemini-2.5-pro",
        selectModelForCaller(&cfg, 4, .low),
    );
    try t.expectEqualStrings(
        "openai/gpt-4o-mini",
        selectModelForCaller(&cfg, 5, .low),
    );
}
