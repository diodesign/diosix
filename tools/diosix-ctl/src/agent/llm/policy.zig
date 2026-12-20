// Offline Deterministic Policy Brain & Closed-Loop Task/Repair Planners.
//
// Uses typed, non-shell VirtIO-vsock `child_ctrl` RPCs (`kv_start`) rather
// than inner-VM SSH or shell-based KV scripts (DSX-016 / DSX-054).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");

fn formatKvDeployPlanJson(allocator: std.mem.Allocator) ![]u8 {
    return allocator.dupe(
        u8,
        "{\"summary\":\"Deployed replicated KV cluster\"," ++
            "\"actions\":[" ++
            "{\"action\":\"spawn_vm\",\"name\":\"kv-1\",\"ram\":\"128M\"," ++
            "\"leaf\":true}," ++
            "{\"action\":\"spawn_vm\",\"name\":\"kv-2\",\"ram\":\"128M\"," ++
            "\"leaf\":true}," ++
            "{\"action\":\"spawn_vm\",\"name\":\"edge-mon\"," ++
            "\"ram\":\"128M\",\"leaf\":true,\"tokens\":\"8000\"," ++
            "\"budget_usd\":\"0.05\",\"max_thinking\":\"low\"}," ++
            "{\"action\":\"child_ctrl\",\"target\":\"kv-1\"," ++
            "\"ctrl_op\":\"kv_start\"}," ++
            "{\"action\":\"child_ctrl\",\"target\":\"kv-2\"," ++
            "\"ctrl_op\":\"kv_start\"}" ++
            "]}",
    );
}

fn detectFailedReplica(prompt_body: []const u8) []const u8 {
    const tail = if (std.mem.indexOf(u8, prompt_body, "ALERT_REPAIR:")) |i|
        prompt_body[i..]
    else
        prompt_body;
    if (std.mem.indexOf(u8, tail, "kv-2") != null) return "kv-2";
    return "kv-1";
}

fn formatAlertRepairPlanJson(
    allocator: std.mem.Allocator,
    prompt_body: []const u8,
) ![]u8 {
    const failed = detectFailedReplica(prompt_body);
    const peer: []const u8 = if (std.mem.eql(u8, failed, "kv-1"))
        "kv-2"
    else
        "kv-1";
    return allocator.print(
        "{{\"summary\":\"Repaired failed replica {s} from peer {s}\"," ++
            "\"actions\":[" ++
            "{{\"action\":\"stop_vm\",\"target\":\"{s}\"}}," ++
            "{{\"action\":\"spawn_vm\",\"name\":\"{s}\",\"ram\":\"128M\"," ++
            "\"leaf\":true}}," ++
            "{{\"action\":\"child_ctrl\",\"target\":\"{s}\"," ++
            "\"ctrl_op\":\"kv_start\"}}," ++
            "{{\"action\":\"sync_http\",\"from_vm\":\"{s}\"," ++
            "\"to_vm\":\"{s}\",\"port\":8088," ++
            "\"key\":\"mission_state\"}}]}}",
        .{ failed, peer, failed, failed, failed, peer, failed },
    );
}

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
    if (std.mem.indexOf(u8, prompt_body, "ALERT_REPAIR:") != null) {
        return formatAlertRepairPlanJson(allocator, prompt_body);
    }
    if (std.mem.indexOf(u8, prompt_body, "DEPLOY_KV_CLUSTER") != null) {
        return formatKvDeployPlanJson(allocator);
    }

    var path: []const u8 = "/var/lib/diosix/agent/task-output.txt";
    if (std.mem.indexOf(u8, prompt_body, "/tmp/")) |idx| {
        var end = idx;
        while (end < prompt_body.len) : (end += 1) {
            const c = prompt_body[end];
            if (c <= ' ' or c == '"' or c == '\'' or c == '\\' or c == ')') {
                break;
            }
        }
        if (end > idx + 5) path = prompt_body[idx..end];
    }
    const p_esc = try common.escapeJsonAlloc(allocator, path);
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
    const is_plan =
        std.mem.indexOf(u8, prompt_body, "TASK_PLAN:") != null or
        std.mem.indexOf(u8, prompt_body, "ALERT_REPAIR:") != null;
    const content_json = if (is_plan)
        try formatPolicyTaskPlanJson(allocator, prompt_body)
    else blk: {
        // DSX-094: offline policy mode must NEVER rubber-stamp Charter
        // amendment votes. Fail closed unless an authenticated evaluator or
        // operator explicitly approves.
        break :blk try allocator.dupe(
            u8,
            "{\"decision\":\"reject\",\"summary\":" ++
                "\"Offline policy mode fails closed on Charter votes\"}",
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

test "agent/llm/policy: emits typed child_ctrl KV deploy and repair JSON" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const r1 = try evaluatePolicyBrain(
        t.allocator,
        "policy-v1",
        "DEPLOY_KV_CLUSTER TASK_PLAN: start kv",
    );
    defer t.allocator.free(r1);
    try t.expect(std.mem.indexOf(u8, r1, "child_ctrl") != null);
    try t.expect(std.mem.indexOf(u8, r1, "kv_start") != null);
    try t.expect(std.mem.indexOf(u8, r1, "ssh_child") == null);
    try t.expect(std.mem.indexOf(u8, r1, "serve.sh") == null);

    const r2 = try evaluatePolicyBrain(
        t.allocator,
        "policy-v1",
        "ALERT_REPAIR: replica kv-2 unresponsive",
    );
    defer t.allocator.free(r2);
    try t.expect(
        std.mem.indexOf(u8, r2, "Repaired failed replica kv-2") != null,
    );
    try t.expect(std.mem.indexOf(u8, r2, "child_ctrl") != null);
    try t.expect(std.mem.indexOf(u8, r2, "ssh_child") == null);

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
