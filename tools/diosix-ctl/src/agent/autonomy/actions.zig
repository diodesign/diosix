// Bounded Autonomous Steward Action Executors (Spawn, Stop, SSH, Grant, Write).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const exec = @import("exec.zig");
const fence = @import("../fence.zig");
const net_http = @import("../../net/http.zig");
const pkg_policy = @import("../../pkg/policy.zig");
const prompt_mod = @import("prompt.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const capture = @import("capture.zig");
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
    ssh_child,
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

pub fn isSafeAgentWritePath(path: []const u8) bool {
    if (path.len == 0 or path.len >= common.MAX_PATH_LEN) return false;
    for ([_][]const u8{ "..", "//", "/./" }) |bad| {
        if (std.mem.indexOf(u8, path, bad) != null) return false;
    }
    for ([_][]const u8{
        sysconfig.AGENT_SIM_PATH,
        sysconfig.AGENT_HARNESS_PATH,
        sysconfig.AGENT_EVOLVE_TRACE_PATH,
        sysconfig.AGENT_MODELS_CACHE_PATH,
        sysconfig.CONTRACT_STATE_PATH,
        sysconfig.AGENT_CHAT_HISTORY_PATH,
        sysconfig.AGENT_CHAT_SUMMARY_PATH,
    }) |protected| {
        if (std.mem.eql(u8, path, protected)) return false;
    }
    const w_pfx = sysconfig.AGENT_WORK_DIR ++ "/";
    if (std.mem.startsWith(u8, path, w_pfx) and path.len > w_pfx.len) {
        return true;
    }
    if (std.mem.startsWith(u8, path, sysconfig.TMP_SLASH_PREFIX) and
        path.len > sysconfig.TMP_SLASH_PREFIX.len)
    {
        return true;
    }
    return false;
}

pub const isSafeChildName = prompt_mod.isSafeChildName;
pub const isSafeBudgetToken = prompt_mod.isSafeBudgetToken;
const resolveDoasPrefix = prompt_mod.resolveDoasPrefix;
const resolveDsxBin = sysconfig.resolveDsxBin;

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

fn runWriteFile(
    allocator: std.mem.Allocator,
    a: TaskActionJson,
) capture.ActionResult {
    if (!isSafeAgentWritePath(a.path)) return failRes(allocator, "unsafe path");
    net_http.ensureParentDir(a.path);
    common.writeFile(a.path, a.content) catch
        return failRes(allocator, "write failed");
    return capture.makeResult(allocator, true, 0, a.path, "");
}

fn runInstallPkg(
    allocator: std.mem.Allocator,
    a: TaskActionJson,
) capture.ActionResult {
    const pkg_name = if (a.package.len > 0) a.package else a.pkg;
    if (!pkg_policy.isValidPkgName(pkg_name)) {
        return failRes(allocator, "invalid pkg");
    }
    const pz = allocator.printSentinel("{s}", .{pkg_name}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(pz);
    if (resolveDoasPrefix()) |dp| {
        const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
            dp, "/sbin/apk", "add", "--no-cache", pz.ptr, null,
        };
        return capture.spawnCapturedSubprocess(allocator, argv, true);
    }
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        "/sbin/apk", "add", "--no-cache", pz.ptr, null,
    };
    return capture.spawnCapturedSubprocess(allocator, argv, true);
}

pub const isSafeChildSshCmd = exec.isSafeChildSshCmd;
pub const isSshTargetPermitted = exec.isSshTargetPermitted;

fn runSshChild(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    a: TaskActionJson,
) capture.ActionResult {
    const tgt = if (a.target.len > 0) a.target else a.name;
    if (!isSafeChildName(tgt)) return failRes(allocator, "invalid ssh target");
    const reg_raw = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return failRes(allocator, "registry missing");
    defer common.unmapBinaryFile(reg_raw);
    if (!isSshTargetPermitted(reg_raw, tgt)) {
        return failRes(allocator, "ssh target denied");
    }

    const has_p = net_http.isHasParent(client);
    const cfg_mod = @import("../config.zig");
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();

    var owned_cmd: ?[]u8 = null;
    defer if (owned_cmd) |oc| allocator.free(oc);
    const cmd_slice: []const u8 = if (a.argv.len > 0) blk: {
        if (!exec.validateArgvExec(a.argv, &cfg)) {
            return failRes(allocator, "ssh argv denied");
        }
        var buf: std.ArrayList(u8) = .empty;
        errdefer buf.deinit(allocator);
        for (a.argv, 0..) |tok, i| {
            const q = ssh.quotePosixShellArg(allocator, tok) catch
                return failRes(allocator, "oom");
            defer allocator.free(q);
            if (i > 0) buf.append(allocator, ' ') catch
                return failRes(allocator, "oom");
            buf.appendSlice(allocator, q) catch
                return failRes(allocator, "oom");
        }
        owned_cmd = buf.toOwnedSlice(allocator) catch
            return failRes(allocator, "oom");
        break :blk owned_cmd.?;
    } else blk: {
        if (!isSafeChildSshCmd(a.cmd)) return failRes(allocator, "cmd denied");
        break :blk a.cmd;
    };

    const dsx_bin = resolveDsxBin();
    const tgt_z = allocator.printSentinel("{s}", .{tgt}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(tgt_z);
    const cmd_z = allocator.printSentinel("{s}", .{cmd_slice}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(cmd_z);
    var argv: [8:null]?[*:0]const u8 = @splat(null);
    var argc: usize = 0;
    if (resolveDoasPrefix()) |dp| {
        argv[argc] = dp;
        argc += 1;
    }
    argv[argc] = dsx_bin.ptr;
    argv[argc + 1] = "ssh";
    argv[argc + 2] = tgt_z.ptr;
    argv[argc + 3] = "--";
    argv[argc + 4] = cmd_z.ptr;
    return capture.spawnCapturedSubprocess(allocator, &argv, true);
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
        .write_file => runWriteFile(allocator, a),
        .read_file => capture.readConfinedFileResult(allocator, a.path),
        .install_pkg => runInstallPkg(allocator, a),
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
        .ssh_child => runSshChild(allocator, client, a),
        .grant_quota => prompt_mod.runGrantQuotaCaptured(
            allocator,
            if (a.target.len > 0) a.target else a.name,
            a.tokens,
            a.budget_usd,
            a.max_thinking,
        ),
    };
}

test "agent/autonomy/actions: validates paths, child names, and budgets" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isSafeAgentWritePath("/var/lib/diosix/agent/out.txt"));
    try t.expect(isSafeAgentWritePath("/tmp/health.ok"));
    try t.expect(!isSafeAgentWritePath("/var/lib/diosix/agent/sim.json"));
    try t.expect(!isSafeAgentWritePath(
        "/var/lib/diosix/agent/harness_overlay.json",
    ));
    try t.expect(!isSafeAgentWritePath("/var/lib/diosix/agent//sim.json"));
    try t.expect(!isSafeAgentWritePath("/etc/passwd"));
    try t.expect(!isSafeAgentWritePath("/tmp/../etc/shadow"));
    try t.expect(!isSafeAgentWritePath("/var/lib/diosix/agent-evil/x"));
    try t.expect(isSafeChildName("kv-1"));
    try t.expect(!isSafeChildName("-evil"));
    try t.expect(isSafeBudgetToken("+0.10"));
    try t.expect(isSafeBudgetToken("50000"));
    try t.expect(!isSafeBudgetToken("-1"));
    try t.expect(
        isSafeChildSshCmd(@import("../llm/policy.zig").KV_SETUP_CMD),
    );
    try t.expect(isSafeChildSshCmd("F=$D/nc.pid; kill $(cat $F)"));
    try t.expect(!isSafeChildSshCmd("kill $(cat $F)"));
    try t.expect(!isSafeChildSshCmd("F=$D/nc.pid; kill $(cat $F) $(id)"));
    try t.expect(!isSafeChildSshCmd("echo $(cat /etc/shadow)"));
    try t.expect(!isSafeChildSshCmd("ssh root@10.0.3.1 id"));
    try t.expect(!isSafeChildSshCmd("echo k >> /root/.ssh/authorized_keys"));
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
    try t.expect(isSshTargetPermitted(sample_reg, "kv-1"));
    try t.expect(!isSshTargetPermitted(sample_reg, "vault"));
    try t.expect(!isSshTargetPermitted(sample_reg, "missing"));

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
