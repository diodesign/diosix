// Bounded Autonomous Steward Action Executors (Spawn, Stop, Ctrl, Grant).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const exec = @import("exec.zig");
const fence = @import("../fence.zig");
const prompt_mod = @import("prompt.zig");
const vsock_ctrl = @import("../vsock_ctrl.zig");
const capture = @import("capture.zig");
pub const fs = @import("actions/fs.zig");
pub const vm_ops = @import("actions/vm_ops.zig");

pub const ActionKind = enum {
    write_file,
    read_file,
    install_pkg,
    spawn_vm,
    stop_vm,
    hold_vm,
    run_cmd,
    sync_http,
    report_board,
    delegate_task,
    read_skill,
    read_skill_ref,
    noop,
    child_ctrl,
    grant_quota,
};

pub const TaskActionJson = struct {
    action: []const u8 = "",
    op: []const u8 = "",
    path: []const u8 = "",
    content: []const u8 = "",
    package: []const u8 = "",
    pkg: []const u8 = "",
    name: []const u8 = "",
    image: []const u8 = "",
    ram: []const u8 = "192M",
    ram_quota: []const u8 = "",
    packages: []const u8 = "",
    vcpus: u16 = 0,
    mode: []const u8 = "",
    net: []const u8 = "",
    target: []const u8 = "",
    cmd: []const u8 = "",
    ctrl_op: []const u8 = "",
    unit: []const u8 = "",
    argv: []const []const u8 = &.{},
    from_vm: []const u8 = "",
    to_vm: []const u8 = "",
    port: u16 = 8088,
    key: []const u8 = "",
    tokens: []const u8 = "",
    budget_usd: []const u8 = "",
    max_thinking: []const u8 = "",
    topic: []const u8 = "",
    body: []const u8 = "",
    reason: []const u8 = "",
    skill: []const u8 = "",
    ref: []const u8 = "",
    target_cid: usize = 0,
    leaf: bool = true,
    delegate_stake: bool = false,
};

pub const TaskPlanJson = struct {
    summary: []const u8 = "",
    actions: []const TaskActionJson = &.{},
    done: bool = true,
};

pub const ParsedTaskPlan = struct {
    arena: std.heap.ArenaAllocator,
    value: TaskPlanJson,

    pub fn deinit(self: *ParsedTaskPlan) void {
        self.arena.deinit();
    }
};

fn normalizeObjForStruct(
    comptime T: type,
    arena: std.mem.Allocator,
    obj: *std.json.ObjectMap,
) void {
    const st = @typeInfo(T).@"struct";
    inline for (st.field_names, st.field_types) |fname, ftype| {
        if (obj.getPtr(fname)) |vp| {
            if (vp.* == .null) {
                _ = obj.swapRemove(fname);
            } else if (ftype == []const u8) {
                if (vp.* == .integer) {
                    if (std.fmt.allocPrint(arena, "{d}", .{vp.integer})) |s| {
                        vp.* = .{ .string = s };
                    } else |_| {}
                } else if (vp.* == .float) {
                    if (std.fmt.allocPrint(arena, "{d}", .{vp.float})) |s| {
                        vp.* = .{ .string = s };
                    } else |_| {}
                } else if (vp.* == .bool) {
                    vp.* = .{ .string = if (vp.bool) "true" else "false" };
                }
            } else if (ftype == u16 or ftype == usize) {
                if (vp.* == .string) {
                    if (std.fmt.parseInt(i64, vp.string, 10)) |n| {
                        vp.* = .{ .integer = n };
                    } else |_| {}
                }
            } else if (ftype == bool) {
                if (vp.* == .string) {
                    if (std.mem.eql(u8, vp.string, "true")) {
                        vp.* = .{ .bool = true };
                    } else if (std.mem.eql(u8, vp.string, "false")) {
                        vp.* = .{ .bool = false };
                    }
                }
            }
        }
    }
}

fn tryParseOnePlanSlice(
    backing: std.mem.Allocator,
    json_slice: []const u8,
) !ParsedTaskPlan {
    var arena_state = std.heap.ArenaAllocator.init(backing);
    errdefer arena_state.deinit();
    const aa = arena_state.allocator();
    var root = try std.json.parseFromSliceLeaky(
        std.json.Value,
        aa,
        json_slice,
        .{},
    );
    if (root != .object) return error.UnexpectedToken;
    normalizeObjForStruct(TaskPlanJson, aa, &root.object);
    if (root.object.getPtr("actions")) |ap| {
        if (ap.* == .array) {
            for (ap.array.items) |*item| {
                if (item.* == .object) {
                    normalizeObjForStruct(TaskActionJson, aa, &item.object);
                }
            }
        }
    }
    const val = try std.json.parseFromValueLeaky(
        TaskPlanJson,
        aa,
        root,
        .{ .ignore_unknown_fields = true },
    );
    return .{ .arena = arena_state, .value = val };
}

/// Scans `raw` for the first valid `TaskPlanJson` object, coercing numeric,
/// boolean, and null field variants emitted by LLMs.
pub fn parseTaskPlanAlloc(
    allocator: std.mem.Allocator,
    raw: []const u8,
) !ParsedTaskPlan {
    var pos: usize = 0;
    var last_err: anyerror = error.UnexpectedToken;
    while (std.mem.indexOfScalarPos(u8, raw, pos, '{')) |open_idx| {
        const cand = common.extractJsonObject(raw[open_idx..]);
        if (cand.len > 0 and cand[0] == '{') {
            if (tryParseOnePlanSlice(allocator, cand)) |ok_plan| {
                return ok_plan;
            } else |err| {
                last_err = err;
            }
        }
        pos = open_idx + 1;
    }
    return last_err;
}

pub const isSafeAgentWritePath = fs.isSafeAgentWritePath;
pub const writeConfinedUnderDirNoFollow = fs.writeConfinedUnderDirNoFollow;
pub const isInstallPkgAllowedByPolicy = fs.isInstallPkgAllowedByPolicy;
pub const isSafeChildName = prompt_mod.isSafeChildName;
pub const isSafeBudgetToken = prompt_mod.isSafeBudgetToken;
pub const isChildControlTargetPermitted = exec.isChildControlTargetPermitted;

pub fn failRes(a: std.mem.Allocator, msg: []const u8) capture.ActionResult {
    return capture.makeResult(a, false, 1, "", msg);
}

pub fn okBoolRes(a: std.mem.Allocator, ok: bool) capture.ActionResult {
    return capture.makeResult(
        a,
        ok,
        if (ok) 0 else 1,
        if (ok) "ok" else "",
        if (ok) "" else "action failed",
    );
}

fn runChildCtrl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    a: TaskActionJson,
) capture.ActionResult {
    // DSX-016: unconditionally reject arbitrary shell `cmd` or `argv`.
    if (a.cmd.len > 0 or a.argv.len > 0) {
        return failRes(allocator, "raw shell cmd/argv forbidden on child_ctrl");
    }
    const tgt = if (a.target.len > 0) a.target else a.name;
    if (!isSafeChildName(tgt)) {
        return failRes(allocator, "invalid ctrl target");
    }
    const op = std.meta.stringToEnum(vsock_ctrl.CtrlOp, a.ctrl_op) orelse
        return failRes(allocator, "invalid ctrl_op");
    if (op == .route_sync) return failRes(allocator, "route_sync forbidden");
    if (op == .reload_unit and !common.isValidVmIdentifier(a.unit)) {
        return failRes(allocator, "invalid ctrl unit");
    }
    const cid = vsock_ctrl.resolvePermittedChildCid(client, tgt) catch
        return failRes(allocator, "ctrl target denied");
    const resp = vsock_ctrl.sendChildCtrlRpcToCid(allocator, client, cid, .{
        .op = op,
        .unit = if (op == .reload_unit) a.unit else "",
    }) catch return failRes(allocator, "ctrl rpc failed");
    defer allocator.free(resp);
    const ok = std.mem.indexOf(u8, resp, "\"ok\":true") != null;
    return capture.makeResult(allocator, ok, if (ok) 0 else 1, resp, "");
}

pub fn executeActionDetailed(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    a: TaskActionJson,
) capture.ActionResult {
    const op_str = if (a.action.len > 0) a.action else a.op;
    const kind = std.meta.stringToEnum(ActionKind, op_str) orelse
        return failRes(allocator, "unknown action");
    const mode = fence.resolveSelfMode(allocator, client);
    switch (mode) {
        .jail => return failRes(allocator, "jail containment"),
        .restricted => {
            if (kind != .report_board and kind != .read_skill and
                kind != .read_skill_ref and kind != .read_file and
                kind != .noop) return failRes(allocator, "restricted mode");
        },
        .normal => {},
    }
    return switch (kind) {
        .write_file => fs.runWriteFile(allocator, a.path, a.content),
        .read_file => capture.readConfinedFileResult(allocator, a.path),
        .install_pkg => fs.runInstallPkg(
            allocator,
            client,
            if (a.package.len > 0) a.package else a.pkg,
        ),
        .spawn_vm => vm_ops.runSpawnVm(allocator, client, a),
        .stop_vm => vm_ops.runStopVm(allocator, a),
        .hold_vm => vm_ops.runHoldVm(allocator, a),
        .run_cmd => exec.runExecvCmdCaptured(allocator, client, a.argv),
        .sync_http => okBoolRes(allocator, exec.runSyncHttp(
            allocator,
            a.from_vm,
            a.to_vm,
            a.port,
            a.key,
        )),
        .report_board => okBoolRes(allocator, prompt_mod.runReportBoard(
            allocator,
            client,
            a.topic,
            a.target,
            if (a.body.len > 0) a.body else if (a.reason.len > 0)
                a.reason
            else
                a.content,
            a.target_cid,
        )),
        .delegate_task => okBoolRes(allocator, prompt_mod.runDelegateTask(
            allocator,
            a.target,
            if (a.body.len > 0) a.body else a.reason,
        )),
        .read_skill, .read_skill_ref, .noop => okBoolRes(allocator, true),
        .child_ctrl => runChildCtrl(allocator, client, a),
        .grant_quota => prompt_mod.runGrantQuotaCaptured(
            allocator,
            if (a.target.len > 0) a.target else a.name,
            a.tokens,
            a.budget_usd,
            a.max_thinking,
        ),
    };
}

test "agent/autonomy/actions: confined write, pkg allowlist & zero ssh_child" {
    _ = fs;
    _ = vm_ops;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isSafeAgentWritePath("/var/lib/diosix/agent/out.txt"));
    try t.expect(isSafeAgentWritePath("/tmp/health.ok"));
    try t.expect(!isSafeAgentWritePath("/var/lib/diosix/agent/sim.json"));
    try t.expect(
        !isSafeAgentWritePath("/var/lib/diosix/agent/diosix-node.elf"),
    );
    try t.expect(!isSafeAgentWritePath("/tmp/evil.elf"));
    try t.expect(!isSafeAgentWritePath("/etc/passwd"));
    try t.expect(!isSafeAgentWritePath("/tmp/../etc/shadow"));
    try t.expect(isSafeChildName("kv-1"));
    try t.expect(!isSafeChildName("-evil"));
    try t.expect(isSafeBudgetToken("+0.10"));
    try t.expect(!isSafeBudgetToken("-1"));

    // DSX-016: ssh_child is completely removed and rejected as unknown action.
    try t.expect(std.meta.stringToEnum(ActionKind, "ssh_child") == null);
    try t.expectEqual(
        ActionKind.child_ctrl,
        std.meta.stringToEnum(ActionKind, "child_ctrl").?,
    );
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    var bad_ctrl = runChildCtrl(t.allocator, &cl, .{
        .action = "child_ctrl",
        .target = "kv-1",
        .ctrl_op = "health",
        .cmd = "id",
    });
    defer bad_ctrl.deinit(t.allocator);
    try t.expect(!bad_ctrl.ok);

    const sample_reg =
        \\[[guest]]
        \\cid = 2
        \\name = "kv-1"
        \\status = "running"
        \\confidential = false
        \\[[guest]]
        \\cid = 3
        \\name = "vault"
        \\status = "running"
        \\confidential = true
    ;
    try t.expect(isChildControlTargetPermitted(sample_reg, "kv-1"));
    try t.expect(!isChildControlTargetPermitted(sample_reg, "vault"));

    const mixed =
        \\note {bad} ```json
        \\{"summary":null,"done":"false","actions":[
        \\  {"action":"spawn_vm","name":"kv-2","tokens":0,"port":"8088"}
        \\]}```
    ;
    var pp = try parseTaskPlanAlloc(t.allocator, mixed);
    defer pp.deinit();
    try t.expect(!pp.value.done);
    try t.expectEqualStrings("kv-2", pp.value.actions[0].name);
    try t.expectEqualStrings("0", pp.value.actions[0].tokens);
    try t.expectEqual(@as(u16, 8088), pp.value.actions[0].port);
}
