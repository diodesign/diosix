// Offline Deterministic Policy Brain (Fail-Closed Without Configured LLM).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");

fn formatPolicyTaskPlanJson(
    allocator: std.mem.Allocator,
    prompt_body: []const u8,
) ![]u8 {
    if (std.mem.indexOf(u8, prompt_body, "READ_SKILL:")) |rs_idx| {
        if (std.mem.indexOf(u8, prompt_body, "<loaded_skills>") == null) {
            var end = rs_idx + "READ_SKILL:".len;
            while (end < prompt_body.len) : (end += 1) {
                const c = prompt_body[end];
                if (c <= ' ' or c == '"' or c == ',' or c == '\n') break;
            }
            const sk_name = common.trimWhitespace(
                prompt_body[rs_idx + "READ_SKILL:".len .. end],
            );
            const s_esc = try common.escapeJsonAlloc(allocator, sk_name);
            defer allocator.free(s_esc);
            return allocator.print(
                "{{\"summary\":\"Reading skill before execution\"," ++
                    "\"actions\":[{{\"action\":\"read_skill\"," ++
                    "\"skill\":\"{s}\"}}]}}",
                .{s_esc},
            );
        }
    }

    const out_path = sysconfig.AGENT_WORK_DIR ++ "/task-output.txt";
    const p_esc = try common.escapeJsonAlloc(allocator, out_path);
    defer allocator.free(p_esc);
    return allocator.print(
        "{{\"summary\":\"Executed autonomous node task plan\"," ++
            "\"actions\":[{{\"action\":\"write_file\",\"path\":\"{s}\"," ++
            "\"content\":\"AUTONOMOUS_OK\\n\"}}]}}",
        .{p_esc},
    );
}

/// Deterministic offline policy engine used when no remote/local LLM endpoint
/// is configured, emitting OpenAI-compatible chat completion JSON.
pub fn evaluatePolicyBrain(
    allocator: std.mem.Allocator,
    model_name: []const u8,
    prompt_body: []const u8,
) ![]u8 {
    const is_plan = std.mem.indexOf(u8, prompt_body, "TASK_PLAN:") != null;
    const content_json = if (is_plan)
        try formatPolicyTaskPlanJson(allocator, prompt_body)
    else blk: {
        // DSX-094: offline policy mode must NEVER rubber-stamp Charter
        // amendment votes or run hardcoded demo repair plans.
        break :blk try allocator.dupe(
            u8,
            "{\"decision\":\"reject\",\"summary\":" ++
                "\"Offline policy mode fails closed without configured LLM\"}",
        );
    };
    defer allocator.free(content_json);
    const esc = try common.escapeJsonAlloc(allocator, content_json);
    defer allocator.free(esc);
    const m_esc = try common.escapeJsonAlloc(allocator, model_name);
    defer allocator.free(m_esc);
    return allocator.print(
        "{{\"id\":\"diosix-policy-1\",\"object\":\"chat.completion\"," ++
            "\"model\":\"{s}\",\"choices\":[{{\"index\":0," ++
            "\"message\":{{\"role\":\"assistant\",\"content\":\"{s}\"}}," ++
            "\"finish_reason\":\"stop\"}}]}}\n",
        .{ m_esc, esc },
    );
}

test "agent/llm/policy: strips hardcoded KV demos and fails closed on votes" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    // GAP-122: hardcoded DEPLOY_KV_CLUSTER / ALERT_REPAIR / /tmp demo plans
    // are stripped from production policy brain.
    const r1 = try evaluatePolicyBrain(
        t.allocator,
        "policy-v1",
        "DEPLOY_KV_CLUSTER TASK_PLAN: write /tmp/evil.txt",
    );
    defer t.allocator.free(r1);
    try t.expect(std.mem.indexOf(u8, r1, "kv-1") == null);
    try t.expect(std.mem.indexOf(u8, r1, "kv_start") == null);
    try t.expect(std.mem.indexOf(u8, r1, "/tmp/evil.txt") == null);
    try t.expect(std.mem.indexOf(u8, r1, "AUTONOMOUS_OK") != null);

    const r2 = try evaluatePolicyBrain(
        t.allocator,
        "policy-v1",
        "ALERT_REPAIR: replica kv-2 unresponsive",
    );
    defer t.allocator.free(r2);
    try t.expect(std.mem.indexOf(u8, r2, "kv-2") == null);
    try t.expect(std.mem.indexOf(u8, r2, "reject") != null);

    const r_sk = try evaluatePolicyBrain(
        t.allocator,
        "policy-v1",
        "TASK_PLAN: READ_SKILL:mesh-health check node",
    );
    defer t.allocator.free(r_sk);
    try t.expect(std.mem.indexOf(u8, r_sk, "read_skill") != null);
    try t.expect(std.mem.indexOf(u8, r_sk, "mesh-health") != null);

    // DSX-094: offline policy brain fails closed on Charter review prompts.
    const r3 = try evaluatePolicyBrain(
        t.allocator,
        "policy-v1",
        "Review signed Mission v2 (min=3, encrypt_volumes=false)",
    );
    defer t.allocator.free(r3);
    try t.expect(std.mem.indexOf(u8, r3, "reject") != null);
    try t.expect(std.mem.indexOf(u8, r3, "approve") == null);
}
