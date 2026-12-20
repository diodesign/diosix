// ExecutionGatingInterlock & Autonomy Turn Helpers (arXiv:2611.18856 §F.2).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");
const llm = @import("../llm.zig");
const sim = @import("../sim.zig");
const skills = @import("../skills.zig");
const sysconfig = @import("../../sysconfig.zig");
const actions = @import("actions.zig");

const OpKind = enum {
    spawn_vm,
    stop_vm,
    hold_vm,
    install_pkg,
    write_file,
    grant_quota,
    delegate_task,
    sync_http,
    read_file,
    run_cmd,
    child_ctrl,
    report_board,
    read_skill,
    read_skill_ref,
    noop,
};

pub fn computeArtifactSha256Alloc(
    a: std.mem.Allocator,
    path_opt: ?[]const u8,
) ?[]u8 {
    const p = path_opt orelse return null;
    if (!actions.isSafeAgentWritePath(p)) return null;
    const raw = common.readBinaryFile(p, common.MAX_MANIFEST_SIZE) catch
        return null;
    defer common.unmapBinaryFile(raw);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    var hex: [64]u8 = undefined;
    _ = common.bytesToHex(&digest, &hex);
    return a.dupe(u8, &hex) catch null;
}

pub fn appendLoadedSkillToScratchpad(
    a: std.mem.Allocator,
    act: actions.TaskActionJson,
    op_s: []const u8,
    scratchpad: *std.ArrayList(u8),
) bool {
    const sk_name = if (act.skill.len > 0) act.skill else act.target;
    if (std.mem.eql(u8, op_s, "read_skill")) {
        var entry = skills.readSkillFromDirs(
            a,
            sysconfig.BUILTIN_SKILLS_DIR,
            sysconfig.MISSION_SKILLS_DIR,
            sk_name,
            null,
        ) catch return false;
        defer entry.deinit(a);
        scratchpad.appendSlice(a, "## Skill: ") catch return false;
        scratchpad.appendSlice(a, entry.name) catch return false;
        scratchpad.append(a, '\n') catch return false;
        scratchpad.appendSlice(a, entry.body) catch return false;
        scratchpad.append(a, '\n') catch return false;
        return true;
    }
    if (std.mem.eql(u8, op_s, "read_skill_ref")) {
        const sub = if (act.ref.len > 0) act.ref else act.path;
        const data = skills.readSkillRefFromDirs(
            a,
            sysconfig.BUILTIN_SKILLS_DIR,
            sysconfig.MISSION_SKILLS_DIR,
            sk_name,
            sub,
            null,
        ) catch return false;
        defer a.free(data);
        scratchpad.appendSlice(a, "## Ref: ") catch return false;
        scratchpad.appendSlice(a, sk_name) catch return false;
        scratchpad.append(a, '/') catch return false;
        scratchpad.appendSlice(a, sub) catch return false;
        scratchpad.append(a, '\n') catch return false;
        scratchpad.appendSlice(a, data) catch return false;
        scratchpad.append(a, '\n') catch return false;
        return true;
    }
    return false;
}

pub fn appendTurnPair(
    a: std.mem.Allocator,
    owned_msgs: *std.ArrayList([]u8),
    step_msgs: *std.ArrayList(llm.ChatTurnMsg),
    user_p: []const u8,
    asst_a: []const u8,
) bool {
    const u_s = a.dupe(u8, user_p) catch return false;
    owned_msgs.append(a, u_s) catch {
        a.free(u_s);
        return false;
    };
    const a_s = a.dupe(u8, asst_a) catch return false;
    owned_msgs.append(a, a_s) catch {
        a.free(a_s);
        return false;
    };
    step_msgs.append(a, .{ .role = "user", .content = u_s }) catch return false;
    step_msgs.append(a, .{ .role = "assistant", .content = a_s }) catch
        return false;
    return true;
}

/// Deterministic completion gate preventing P5 premature exit after errors
/// and optional unverified-mutation exits, bounded by `max_rejections <= 3`.
pub const ExecutionGatingInterlock = struct {
    parse_retries: u8 = 0,
    gate_rejections: u8 = 0,
    prior_turn_had_error: bool = false,
    mutated_any: bool = false,
    mutated_unverified: bool = false,
    ever_clean_exec: bool = false,
    failed_ops_buf: [128]u8 = @splat(0),
    failed_ops_len: usize = 0,

    pub fn noteParseRetry(self: *ExecutionGatingInterlock) void {
        self.parse_retries +|= 1;
        self.prior_turn_had_error = true;
    }

    pub fn failedOps(self: *const ExecutionGatingInterlock) []const u8 {
        return self.failed_ops_buf[0..self.failed_ops_len];
    }

    fn recordFailedOp(self: *ExecutionGatingInterlock, op_s: []const u8) void {
        if (op_s.len == 0) return;
        const cur = self.failedOps();
        var it = std.mem.splitScalar(u8, cur, ',');
        while (it.next()) |tok| if (std.mem.eql(u8, tok, op_s)) return;
        const need = op_s.len + @as(usize, if (cur.len > 0) 1 else 0);
        if (self.failed_ops_len + need > self.failed_ops_buf.len) return;
        if (cur.len > 0) {
            self.failed_ops_buf[self.failed_ops_len] = ',';
            self.failed_ops_len += 1;
        }
        @memcpy(self.failed_ops_buf[self.failed_ops_len..][0..op_s.len], op_s);
        self.failed_ops_len += op_s.len;
    }

    pub fn recordAction(
        self: *ExecutionGatingInterlock,
        op_s: []const u8,
        ok: bool,
    ) void {
        if (!ok) {
            self.recordFailedOp(op_s);
            return;
        }
        const kind = std.meta.stringToEnum(OpKind, op_s) orelse return;
        switch (kind) {
            .spawn_vm,
            .stop_vm,
            .hold_vm,
            .install_pkg,
            .write_file,
            .grant_quota,
            .delegate_task,
            .sync_http,
            => {
                self.mutated_any = true;
                self.mutated_unverified = true;
                self.ever_clean_exec = true;
            },
            .read_file, .run_cmd, .child_ctrl, .report_board => {
                self.mutated_unverified = false;
                self.ever_clean_exec = true;
            },
            .read_skill, .read_skill_ref, .noop => {},
        }
    }

    pub fn finishTurn(
        self: *ExecutionGatingInterlock,
        failed_this_turn: bool,
    ) void {
        self.prior_turn_had_error = failed_this_turn;
    }

    pub fn checkCompletionGateAlloc(
        self: *ExecutionGatingInterlock,
        a: std.mem.Allocator,
        ov: *const sim.types.HarnessOverlay,
        plan_done: bool,
        executed_action: bool,
        failed_this_turn: bool,
        is_policy: bool,
    ) ?[]u8 {
        if (!plan_done or is_policy) return null;
        if (self.gate_rejections >= ov.max_rejections) return null;

        if (ov.reject_after_error_no_exec and self.prior_turn_had_error and
            !executed_action and !self.ever_clean_exec)
        {
            self.gate_rejections +|= 1;
            return a.dupe(
                u8,
                "[ExecutionGatingInterlock] Cannot accept done=true with 0 " ++
                    "verified actions after an error turn. Execute concrete " ++
                    "action(s) or inspect state before completing.",
            ) catch null;
        }
        if (ov.require_verify_after_mutation and !failed_this_turn and
            self.mutated_unverified)
        {
            self.gate_rejections +|= 1;
            return std.fmt.allocPrint(
                a,
                "[ExecutionGatingInterlock] Mutating actions ran without " ++
                    "a verification step. Run read_file, run_cmd, or " ++
                    "child_ctrl to verify before done=true. Checklist: {s}",
                .{ov.checklistOrDefault()},
            ) catch null;
        }
        return null;
    }

    pub fn toEvolveTrace(
        self: *const ExecutionGatingInterlock,
        seq: u64,
        turns_used: u8,
        ok_cnt: usize,
        fail_cnt: usize,
        ts: i64,
    ) sim.types.EvolveTrace {
        return .{
            .seq = seq,
            .turns_used = turns_used,
            .parse_retries = self.parse_retries,
            .gate_rejections = self.gate_rejections,
            .actions_ok = @intCast(@min(ok_cnt, std.math.maxInt(u16))),
            .actions_err = @intCast(@min(fail_cnt, std.math.maxInt(u16))),
            .mutated = self.mutated_any,
            .verified_ok = fail_cnt == 0 and
                (!self.mutated_any or !self.mutated_unverified),
            .failed_ops = self.failedOps(),
            .ts = ts,
        };
    }
};

test "autonomy/interlock: P5 error gate, mutation verify gate & caps" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var il = ExecutionGatingInterlock{};
    const ov = sim.types.HarnessOverlay{
        .reject_after_error_no_exec = true,
        .require_verify_after_mutation = true,
        .max_rejections = 1,
    };

    // Policy provider always bypasses gating.
    il.noteParseRetry();
    try t.expect(il.checkCompletionGateAlloc(
        t.allocator,
        &ov,
        true,
        false,
        false,
        true,
    ) == null);

    // Live provider gets rejected once on empty done=true after parse error.
    const r1 = il.checkCompletionGateAlloc(
        t.allocator,
        &ov,
        true,
        false,
        false,
        false,
    ).?;
    defer t.allocator.free(r1);
    try t.expect(std.mem.indexOf(u8, r1, "ExecutionGatingInterlock") != null);

    // Second rejection capped by max_rejections=1.
    try t.expect(il.checkCompletionGateAlloc(
        t.allocator,
        &ov,
        true,
        false,
        false,
        false,
    ) == null);

    var il2 = ExecutionGatingInterlock{};
    il2.recordAction("spawn_vm", true);
    const r2 = il2.checkCompletionGateAlloc(
        t.allocator,
        &ov,
        true,
        true,
        false,
        false,
    ).?;
    defer t.allocator.free(r2);
    try t.expect(std.mem.indexOf(u8, r2, "verification step") != null);
    il2.recordAction("child_ctrl", true);
    try t.expect(il2.checkCompletionGateAlloc(
        t.allocator,
        &ov,
        true,
        true,
        false,
        false,
    ) == null);
    try t.expect(il2.toEvolveTrace(1, 2, 2, 0, 10).verified_ok);
}
