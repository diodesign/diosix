// Bounded Autonomous Steward Action Executors (Spawn, Stop, SSH, Grant, Write).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const exec = @import("exec.zig");
const fence = @import("../fence.zig");
const net_http = @import("../../net/http.zig");
const pkg_policy = @import("../../pkg/policy.zig");
const prompt_mod = @import("prompt.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const capture = @import("capture.zig");

pub const ActionKind = enum {
    write_file,
    read_file,
    install_pkg,
    spawn_vm,
    stop_vm,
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

pub fn isSafeAgentWritePath(path: []const u8) bool {
    if (path.len == 0 or path.len >= common.MAX_PATH_LEN) return false;
    if (std.mem.indexOf(u8, path, "..") != null) return false;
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

fn ensureLocalDefaultImage(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req_img: []const u8,
) ?[]u8 {
    if (!std.mem.eql(u8, req_img, sysconfig.DEFAULT_GUEST_IMAGE_PATH)) {
        return null;
    }
    if (common.fileExistsPath(sysconfig.DEFAULT_GUEST_IMAGE_PATH)) return null;
    const dst: []const u8 = if (linux.geteuid() == 0)
        sysconfig.DEFAULT_GUEST_IMAGE_PATH
    else
        sysconfig.AGENT_WORK_DIR ++ "/diosix-node.elf";
    var dst_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const dst_z = common.toPathZ(dst, &dst_buf) orelse return null;
    if (common.fileExistsPath(dst_z.ptr)) {
        return allocator.dupe(u8, dst) catch null;
    }
    if (!net_http.isHasParent(client)) return null;
    net_http.ensureParentDir(dst);

    const part_z = allocator.printSentinel("{s}.part", .{dst}, 0) catch
        return null;
    defer allocator.free(part_z);
    const parent_ip = net_http.resolveParentIpv4(client);
    var ip_buf: [16]u8 = undefined;
    const ip_str = net_http.formatIpv4(parent_ip, &ip_buf);
    const url_z = allocator.printSentinel(
        "http://{s}:{d}/v1/images/diosix-node.elf",
        .{ ip_str, sysconfig.DEFAULT_PKG_PORT },
        0,
    ) catch return null;
    defer allocator.free(url_z);
    const wget_bin = sysconfig.resolveBin(
        sysconfig.WGET_LOCAL_BIN,
        sysconfig.WGET_BIN,
    );
    const wget_argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        wget_bin.ptr, "-q", "-T", "15", "-O", part_z.ptr, url_z.ptr, null,
    };
    var wres = capture.spawnCapturedSubprocess(allocator, wget_argv, true);
    defer wres.deinit(allocator);
    if (!wres.ok) {
        _ = linux.unlink(part_z.ptr);
        return null;
    }
    const rn: isize = @bitCast(linux.rename(part_z.ptr, dst_z.ptr));
    if (rn < 0) {
        _ = linux.unlink(part_z.ptr);
        return null;
    }
    return allocator.dupe(u8, dst) catch null;
}

fn failRes(a: std.mem.Allocator, msg: []const u8) capture.ActionResult {
    return capture.makeResult(a, false, 1, "", msg);
}

fn okBoolRes(a: std.mem.Allocator, ok: bool) capture.ActionResult {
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

fn runSpawnVm(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    a: TaskActionJson,
) capture.ActionResult {
    if (!isSafeChildName(a.name)) return failRes(allocator, "invalid vm name");
    const req_img = if (a.image.len > 0)
        a.image
    else
        sysconfig.DEFAULT_GUEST_IMAGE_PATH;
    if (req_img[0] == '-' or std.mem.indexOf(u8, req_img, "..") != null) {
        return failRes(allocator, "invalid image");
    }
    for (req_img) |c| {
        if (c <= 0x20 or c >= 0x7f) return failRes(allocator, "bad img char");
    }
    const cached_img = ensureLocalDefaultImage(allocator, client, req_img);
    defer if (cached_img) |ci| allocator.free(ci);
    const img = cached_img orelse req_img;
    const ram = if (a.ram.len > 0 and isSafeChildName(a.ram)) a.ram else "192M";

    const dsx_bin = resolveDsxBin();
    const img_z = allocator.printSentinel("{s}", .{img}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(img_z);
    const name_z = allocator.printSentinel("{s}", .{a.name}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(name_z);
    const ram_z = allocator.printSentinel("{s}", .{ram}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(ram_z);
    const tok_z: ?[:0]u8 = if (isSafeBudgetToken(a.tokens))
        allocator.printSentinel("{s}", .{a.tokens}, 0) catch null
    else
        null;
    defer if (tok_z) |v| allocator.free(v);
    const usd_z: ?[:0]u8 = if (isSafeBudgetToken(a.budget_usd))
        allocator.printSentinel("{s}", .{a.budget_usd}, 0) catch null
    else
        null;
    defer if (usd_z) |v| allocator.free(v);
    const tier_z: ?[:0]u8 = if (cfg_mod.parseThinkingLevel(a.max_thinking)) |l|
        allocator.printSentinel("{s}", .{@tagName(l)}, 0) catch null
    else
        null;
    defer if (tier_z) |v| allocator.free(v);

    var argv: [24:null]?[*:0]const u8 = @splat(null);
    var argc: usize = 0;
    if (resolveDoasPrefix()) |dp| {
        argv[argc] = dp;
        argc += 1;
    }
    argv[argc] = dsx_bin.ptr;
    argv[argc + 1] = "run";
    argv[argc + 2] = img_z.ptr;
    argv[argc + 3] = "--name";
    argv[argc + 4] = name_z.ptr;
    argv[argc + 5] = "--ram";
    argv[argc + 6] = ram_z.ptr;
    argc += 7;
    if (a.leaf) {
        argv[argc] = "--leaf";
        argv[argc + 1] = "--pcpu";
        argv[argc + 2] = "10";
        argc += 3;
    }
    // Dynamic LLM-planned child spawns start zero-stake under PRV.
    argv[argc] = "--no-stake";
    argc += 1;
    if (tok_z) |v| {
        argv[argc] = "--tokens";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (usd_z) |v| {
        argv[argc] = "--budget-usd";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (tier_z) |v| {
        argv[argc] = "--max-thinking";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    return capture.spawnCapturedSubprocess(allocator, &argv, true);
}

fn runStopVm(
    allocator: std.mem.Allocator,
    a: TaskActionJson,
) capture.ActionResult {
    const tgt = if (a.target.len > 0) a.target else a.name;
    if (!isSafeChildName(tgt)) return failRes(allocator, "invalid target");
    const reg_raw = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch |err| switch (err) {
        error.FileNotFound => return okBoolRes(allocator, true),
        else => return failRes(allocator, "registry read failed"),
    };
    defer common.unmapBinaryFile(reg_raw);
    const allowed = exec.isStopTargetPermitted(reg_raw, tgt) orelse
        return okBoolRes(allocator, true);
    if (!allowed) return failRes(allocator, "stop target denied");
    const dsx_bin = resolveDsxBin();
    const tgt_z = allocator.printSentinel("{s}", .{tgt}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(tgt_z);
    if (resolveDoasPrefix()) |dp| {
        const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
            dp, dsx_bin.ptr, "stop", tgt_z.ptr, null,
        };
        return capture.spawnCapturedSubprocess(allocator, argv, true);
    }
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        dsx_bin.ptr, "stop", tgt_z.ptr, null,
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
        .spawn_vm => runSpawnVm(allocator, client, a),
        .stop_vm => runStopVm(allocator, a),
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

pub fn executeAction(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    a: TaskActionJson,
) bool {
    var r = executeActionDetailed(allocator, client, a);
    defer r.deinit(allocator);
    return r.ok;
}

test "agent/autonomy/actions: validates paths, child names, and budgets" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isSafeAgentWritePath("/var/lib/diosix/agent/out.txt"));
    try t.expect(isSafeAgentWritePath("/tmp/health.ok"));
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
}
