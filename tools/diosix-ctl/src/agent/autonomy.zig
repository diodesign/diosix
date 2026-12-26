// Autonomous VM-Organizing Board Task & Child Alert Execution Loop.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const board_client = @import("../board/client.zig");
const cfg_mod = @import("config.zig");
const capture = @import("autonomy/capture.zig");
const common = @import("../common.zig");
const fence = @import("fence.zig");
const gateway = @import("gateway.zig");
const llm = @import("llm.zig");
const net_http = @import("../net/http.zig");
const sim = @import("sim.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
const vote = @import("loop/vote.zig");
pub const actions = @import("autonomy/actions.zig");
pub const alert = @import("autonomy/alert.zig");
pub const drift = @import("autonomy/drift.zig");
pub const exec = @import("autonomy/exec.zig");
pub const interlock = @import("autonomy/interlock.zig");
pub const prompt_mod = @import("autonomy/prompt.zig");
pub const telemetry = @import("autonomy/telemetry.zig");

const MAX_PLAN_TURNS: usize = 6;

pub const hasCompletedSeq = telemetry.hasCompletedSeq;
pub const recordCompletedSeq = telemetry.recordCompletedSeq;
pub const isSafeAgentWritePath = actions.isSafeAgentWritePath;

const MAX_BOARD_LIST_BYTES: usize = 512 * 1024;
const MAX_ACTIONS_PER_TASK: usize = 8;
const BoardEntryJson = telemetry.BoardEntryJson;
const TaskPlanJson = actions.TaskPlanJson;

pub fn executePlanPrompt(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    board_ip: u32,
    seq: u64,
    prompt: []const u8,
    req_thinking: ?cfg_mod.ThinkingLevel,
    receipt_kind: []const u8,
    ceiling_opt: ?*const alert.AlertActionCeiling,
    report: *vote.StepReport,
) bool {
    const reg_raw: ?[]u8 = if (ceiling_opt != null)
        common.readBinaryFile(
            sysconfig.GUEST_REGISTRY_PATH,
            common.MAX_MANIFEST_SIZE,
        ) catch null
    else
        null;
    defer if (reg_raw) |rr| common.unmapBinaryFile(rr);

    var scratchpad = std.ArrayList(u8).empty;
    defer scratchpad.deinit(allocator);
    var step_msgs = std.ArrayList(llm.ChatTurnMsg).empty;
    defer step_msgs.deinit(allocator);
    var owned_msgs = std.ArrayList([]u8).empty;
    defer {
        for (owned_msgs.items) |m| allocator.free(m);
        owned_msgs.deinit(allocator);
    }

    var ok_cnt: usize = 0;
    var fail_cnt: usize = 0;
    var last_artifact: ?[]const u8 = null;
    defer if (last_artifact) |la| allocator.free(la);
    var last_summary: []u8 = allocator.dupe(u8, "") catch return false;
    defer allocator.free(last_summary);
    var cur_prompt: []u8 = allocator.dupe(u8, prompt) catch return false;
    defer allocator.free(cur_prompt);

    var cfg = cfg_mod.loadAgentConfig(allocator, net_http.isHasParent(client));
    defer cfg.deinit();
    var ov_d = sim.store.loadOverlayDoc(allocator, .{});
    defer ov_d.deinit();
    var obs = capture.ObsLog{
        .allocator = allocator,
        .obs_inline_bytes = ov_d.val.obs_inline_bytes,
        .masked_head_bytes = ov_d.val.masked_head_bytes,
    };
    defer obs.deinit();
    var il = interlock.ExecutionGatingInterlock{};
    var turns_used: u8 = 0;

    var turn: usize = 0;
    while (turn < MAX_PLAN_TURNS) : (turn += 1) {
        turns_used = @intCast(turn + 1);
        const sys_p = prompt_mod.buildSystemPromptWithObsAlloc(
            allocator,
            client,
            scratchpad.items,
            "",
        ) catch return false;
        defer allocator.free(sys_p);

        const gw_res = gateway.queryLocalGatewayWithHistory(
            allocator,
            client,
            sys_p,
            step_msgs.items,
            cur_prompt,
            req_thinking,
            cfg.max_tokens,
            "json",
        ) catch |e| {
            telemetry.logStepErr("gw", e);
            const transient = e == error.UpstreamLlmFailed or
                e == error.InvalidLlmResponse or
                e == error.ReadFailed;
            if (transient and turn + 1 < MAX_PLAN_TURNS) {
                const ts: linux.timespec = .{ .sec = 1, .nsec = 0 };
                _ = linux.nanosleep(&ts, null);
                continue;
            }
            return false;
        };
        defer gw_res.deinit(allocator);

        var plan = actions.parseTaskPlanAlloc(
            allocator,
            gw_res.answer,
        ) catch |e| {
            telemetry.logPlanSnippet("plan_json", e, gw_res.answer);
            il.noteParseRetry();
            if (turn + 1 < MAX_PLAN_TURNS and
                interlock.appendTurnPair(
                    allocator,
                    &owned_msgs,
                    &step_msgs,
                    cur_prompt,
                    gw_res.answer,
                ))
            {
                const retry_p = allocator.print(
                    "Invalid TaskPlanJson ({s}). Return ONE valid JSON " ++
                        "object matching TaskPlanJson schema with string " ++
                        "fields and escaped quotes.",
                    .{@errorName(e)},
                ) catch return false;
                allocator.free(cur_prompt);
                cur_prompt = retry_p;
                continue;
            }
            return false;
        };
        defer plan.deinit();

        const next_sum = allocator.dupe(u8, plan.value.summary) catch
            return false;
        allocator.free(last_summary);
        last_summary = next_sum;

        var loaded_skill_this_turn = false;
        var executed_action = false;
        var failed_this_turn = false;
        const limit: usize = @min(plan.value.actions.len, MAX_ACTIONS_PER_TASK);
        for (plan.value.actions[0..limit]) |act| {
            const op_s = if (act.action.len > 0) act.action else act.op;
            const tgt = if (act.target.len > 0)
                act.target
            else if (act.name.len > 0)
                act.name
            else if (act.path.len > 0)
                act.path
            else if (act.from_vm.len > 0)
                act.from_vm
            else
                "";
            if (ceiling_opt) |ceiling| {
                if (!ceiling.permitsAction(act, reg_raw)) {
                    fail_cnt += 1;
                    failed_this_turn = true;
                    il.recordAction(op_s, false);
                    var cr = capture.makeResult(
                        allocator,
                        false,
                        1,
                        "",
                        "blocked by alert action ceiling",
                    );
                    defer cr.deinit(allocator);
                    obs.record(turn + 1, op_s, tgt, &cr);
                    continue;
                }
            }
            if (std.mem.eql(u8, op_s, "read_skill") or
                std.mem.eql(u8, op_s, "read_skill_ref"))
            {
                if (fence.resolveSelfMode(allocator, client) == .jail) {
                    fail_cnt += 1;
                    failed_this_turn = true;
                    il.recordAction(op_s, false);
                    var jr = capture.makeResult(
                        allocator,
                        false,
                        1,
                        "",
                        "blocked by containment jail",
                    );
                    defer jr.deinit(allocator);
                    obs.record(turn + 1, op_s, act.skill, &jr);
                    continue;
                }
                const sk_ok = interlock.appendLoadedSkillToScratchpad(
                    allocator,
                    act,
                    op_s,
                    &scratchpad,
                );
                il.recordAction(op_s, sk_ok);
                if (sk_ok) {
                    loaded_skill_this_turn = true;
                    ok_cnt += 1;
                } else {
                    fail_cnt += 1;
                    failed_this_turn = true;
                }
                var sr = capture.makeResult(
                    allocator,
                    sk_ok,
                    if (sk_ok) 0 else 1,
                    if (sk_ok) "skill loaded" else "",
                    if (sk_ok) "" else "skill not found",
                );
                defer sr.deinit(allocator);
                obs.record(turn + 1, op_s, act.skill, &sr);
                continue;
            }
            if (std.mem.eql(u8, op_s, "noop")) continue;
            executed_action = true;
            const alert_seq: u64 = if (ceiling_opt != null) seq else 0;
            var res = actions.executeActionWithContext(
                allocator,
                client,
                act,
                alert_seq,
            );
            defer res.deinit(allocator);
            il.recordAction(op_s, res.ok);
            obs.record(turn + 1, op_s, tgt, &res);
            if (res.ok) {
                ok_cnt += 1;
                if (std.mem.eql(u8, op_s, "write_file") and act.path.len > 0) {
                    const next_art = allocator.dupe(u8, act.path) catch null;
                    if (last_artifact) |la| allocator.free(la);
                    last_artifact = next_art;
                }
            } else {
                fail_cnt += 1;
                failed_this_turn = true;
            }
        }
        const is_pol = std.mem.eql(u8, gw_res.provider, "policy");
        const need_cont = loaded_skill_this_turn or
            (executed_action and !plan.value.done) or
            (failed_this_turn and !is_pol);
        const gate_msg = if (!need_cont)
            il.checkCompletionGateAlloc(
                allocator,
                &ov_d.val,
                plan.value.done,
                executed_action,
                failed_this_turn,
                is_pol,
            )
        else
            null;
        defer if (gate_msg) |gm| allocator.free(gm);
        il.finishTurn(failed_this_turn);
        if ((!need_cont and gate_msg == null) or turn + 1 == MAX_PLAN_TURNS) {
            break;
        }

        if (!interlock.appendTurnPair(
            allocator,
            &owned_msgs,
            &step_msgs,
            cur_prompt,
            gw_res.answer,
        )) return false;

        const obs_xml = obs.formatContextAlloc() catch return false;
        defer allocator.free(obs_xml);
        const tail = gate_msg orelse
            "Continue execution using <observations> and " ++
                "<loaded_skills>; set \"done\":true once verified.";
        const next_p = allocator.print("{s}\n{s}", .{ obs_xml, tail }) catch
            return false;
        allocator.free(cur_prompt);
        cur_prompt = next_p;
    }
    const art_sha = interlock.computeArtifactSha256Alloc(
        allocator,
        last_artifact,
    );
    defer if (art_sha) |s| allocator.free(s);
    telemetry.postTaskReceipt(
        allocator,
        board_ip,
        receipt_kind,
        seq,
        ok_cnt,
        fail_cnt,
        last_summary,
        art_sha,
    );
    report.tasks_completed += 1;
    if (ceiling_opt == null) {
        const tr = il.toEvolveTrace(
            seq,
            turns_used,
            ok_cnt,
            fail_cnt,
            common.nowUnixSec(),
        );
        sim.recordTrustedTrace(allocator, client, tr);
    }
    return true;
}

fn processChildAlerts(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    report: *vote.StepReport,
) void {
    const lo = ssh.parseIpv4("127.0.0.1") orelse return;
    const since = telemetry.readLastSeq(null);
    const alerts = telemetry.fetchUnreadChildAlertsAlloc(allocator, since) catch
        return;
    defer alerts.deinit();

    var max_seq = since;
    for (alerts.value) |m| {
        if (m.author_cid < common.CID_FIRST_CHILD) {
            if (m.seq > max_seq) max_seq = m.seq;
            continue;
        }
        const parsed = alert.parseAndRedactChildAlert(
            allocator,
            m.author_cid,
            m.body,
        ) catch break;
        defer parsed.deinit(allocator);
        if (!parsed.ceiling.hasAllowedTarget()) {
            if (m.seq > max_seq) max_seq = m.seq;
            continue;
        }
        const prompt = alert.formatRepairPromptAlloc(allocator, &parsed) catch
            break;
        defer allocator.free(prompt);
        if (!executePlanPrompt(
            allocator,
            client,
            lo,
            m.seq,
            prompt,
            .low,
            "repair_receipt",
            &parsed.ceiling,
            report,
        )) break;
        if (m.seq > max_seq) max_seq = m.seq;
    }
    if (max_seq > since) telemetry.writeLastSeq(allocator, max_seq, null);
}

pub fn isExecutableBoardTask(
    has_parent: bool,
    author_cid: usize,
    target_cid: usize,
) bool {
    if (author_cid != common.CID_PARENT) return false;
    if (has_parent) return target_cid >= common.CID_FIRST_CHILD;
    return target_cid < common.CID_FIRST_CHILD;
}

pub fn processBoardTasks(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    report: *vote.StepReport,
) void {
    const has_p = net_http.isHasParent(client);
    const board_ip = if (has_p)
        net_http.resolveParentIpv4(client)
    else
        (ssh.parseIpv4("127.0.0.1") orelse return);

    const resp = board_client.request(
        allocator,
        client,
        has_p,
        sysconfig.DEFAULT_BOARD_PORT,
        "GET",
        "/v1/messages?topic=task",
        null,
        "",
        MAX_BOARD_LIST_BYTES,
    ) catch {
        processChildAlerts(allocator, client, report);
        return;
    };
    defer resp.deinit(allocator);
    if (resp.status < 400) {
        if (std.json.parseFromSlice(
            []const BoardEntryJson,
            allocator,
            resp.body,
            .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
        )) |msgs| {
            defer msgs.deinit();
            for (msgs.value) |m| {
                if (!isExecutableBoardTask(
                    has_p,
                    m.author_cid,
                    m.target_cid,
                )) continue;
                if (hasCompletedSeq(m.seq, null)) continue;
                const prompt = allocator.print(
                    "TASK_PLAN: {s}",
                    .{m.body},
                ) catch continue;
                defer allocator.free(prompt);
                if (executePlanPrompt(
                    allocator,
                    client,
                    board_ip,
                    m.seq,
                    prompt,
                    null,
                    "task_receipt",
                    null,
                    report,
                )) {
                    recordCompletedSeq(allocator, m.seq, null);
                }
            }
        } else |_| {}
    }

    processChildAlerts(allocator, client, report);
}

test "agent/autonomy: persists task seqs and checks task ownership" {
    _ = actions;
    _ = alert;
    _ = drift;
    _ = exec;
    _ = interlock;
    _ = sim;
    _ = telemetry;
    std.testing.refAllDecls(@This());
    const t = std.testing;

    const seq_p = ".zig-cache/test-done-seqs.txt";
    var pz: [common.MAX_PATH_LEN]u8 = undefined;
    const pzs = common.toPathZ(seq_p, &pz).?;
    _ = linux.unlink(pzs.ptr);
    defer _ = linux.unlink(pzs.ptr);
    recordCompletedSeq(t.allocator, 12, seq_p);
    try t.expect(hasCompletedSeq(12, seq_p));
    try t.expect(!hasCompletedSeq(1, seq_p));
    try t.expect(!isExecutableBoardTask(false, 2, 0));
    try t.expect(!isExecutableBoardTask(false, common.CID_SELF, 0));
    try t.expect(!isExecutableBoardTask(true, 2, 0));
    try t.expect(!isExecutableBoardTask(true, 0, 0));
    try t.expect(!isExecutableBoardTask(false, 0, 2));
    try t.expect(isExecutableBoardTask(false, 0, 0));
    try t.expect(isExecutableBoardTask(true, 0, 2));
}
