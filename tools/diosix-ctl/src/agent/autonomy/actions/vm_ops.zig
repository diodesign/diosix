// Bounded Steward VM Spawn, Stop & Quarantine Hold Actions.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../../api.zig");
const cfg_mod = @import("../../config.zig");
const common = @import("../../../common.zig");
const net_http = @import("../../../net/http.zig");
const pkg_policy = @import("../../../pkg/policy.zig");
const sysconfig = @import("../../../sysconfig.zig");
const actions = @import("../actions.zig");
const capture = @import("../capture.zig");
const exec = @import("../exec.zig");
const prompt_mod = @import("../prompt.zig");

const resolveDoasPrefix = prompt_mod.resolveDoasPrefix;
const resolveDsxBin = sysconfig.resolveDsxBin;
const isSafeChildName = actions.isSafeChildName;
const isSafeBudgetToken = actions.isSafeBudgetToken;
const failRes = actions.failRes;
const okBoolRes = actions.okBoolRes;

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
        wget_bin.ptr, "-q", "-T", "60", "-O", part_z.ptr, url_z.ptr, null,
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

pub fn runSpawnVm(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    a: actions.TaskActionJson,
) capture.ActionResult {
    if (!isSafeChildName(a.name)) return failRes(allocator, "invalid vm name");
    if (a.ram_quota.len > 0 and !isSafeChildName(a.ram_quota)) {
        return failRes(allocator, "invalid ram_quota");
    }
    if (a.packages.len > 0 and
        !pkg_policy.isValidPkgListCsv(a.packages, false))
    {
        return failRes(allocator, "invalid packages");
    }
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
    const rq_z: ?[:0]u8 = if (a.ram_quota.len > 0)
        allocator.printSentinel("{s}", .{a.ram_quota}, 0) catch null
    else
        null;
    defer if (rq_z) |v| allocator.free(v);
    const vc_z: ?[:0]u8 = if (a.vcpus > 0 and a.vcpus <= 16)
        allocator.printSentinel("{d}", .{a.vcpus}, 0) catch null
    else
        null;
    defer if (vc_z) |v| allocator.free(v);
    const pkg_z: ?[:0]u8 = if (a.packages.len > 0)
        allocator.printSentinel("{s}", .{a.packages}, 0) catch null
    else
        null;
    defer if (pkg_z) |v| allocator.free(v);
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
    const mode_z: ?[:0]u8 = if (a.mode.len > 0) blk: {
        const am = std.meta.stringToEnum(cfg_mod.AgentUserMode, a.mode) orelse
            return failRes(allocator, "invalid agent mode");
        if (am == .off) return failRes(allocator, "invalid agent mode");
        break :blk allocator.printSentinel("{s}", .{@tagName(am)}, 0) catch
            return failRes(allocator, "oom");
    } else null;
    defer if (mode_z) |v| allocator.free(v);
    const SpawnNetMode = enum { local, wan, none };
    const net_z: ?[:0]u8 = if (a.net.len > 0) blk: {
        const nm = std.meta.stringToEnum(SpawnNetMode, a.net) orelse
            return failRes(allocator, "invalid net mode");
        break :blk allocator.printSentinel("{s}", .{@tagName(nm)}, 0) catch
            return failRes(allocator, "oom");
    } else null;
    defer if (net_z) |v| allocator.free(v);

    var argv: [36:null]?[*:0]const u8 = @splat(null);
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
    if (rq_z) |v| {
        argv[argc] = "--ram-quota";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (vc_z) |v| {
        argv[argc] = "--vcpus";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (pkg_z) |v| {
        argv[argc] = "--packages";
        argv[argc + 1] = v.ptr;
        argc += 2;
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
    if (mode_z) |v| {
        argv[argc] = "--agent-mode";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (net_z) |v| {
        argv[argc] = "--net";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    return capture.spawnCapturedSubprocess(allocator, &argv, true);
}

pub fn runStopVm(
    allocator: std.mem.Allocator,
    a: actions.TaskActionJson,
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

pub fn isValidHoldMode(mode_s: []const u8) bool {
    return std.mem.eql(u8, mode_s, "jail") or
        std.mem.eql(u8, mode_s, "restricted");
}

pub fn isHoldPermittedForRegistry(
    reg_raw: []const u8,
    tgt: []const u8,
    mode_s: []const u8,
) bool {
    if (!isSafeChildName(tgt) or !isValidHoldMode(mode_s)) return false;
    const allowed = exec.isStopTargetPermitted(reg_raw, tgt) orelse
        return false;
    return allowed;
}

pub fn runHoldVm(
    allocator: std.mem.Allocator,
    a: actions.TaskActionJson,
) capture.ActionResult {
    const tgt = if (a.target.len > 0) a.target else a.name;
    if (!isSafeChildName(tgt)) return failRes(allocator, "invalid hold target");
    const mode_s = if (a.mode.len > 0) a.mode else "jail";
    if (!isValidHoldMode(mode_s)) {
        return failRes(allocator, "invalid hold mode");
    }

    const reg_raw = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return failRes(allocator, "registry missing");
    defer common.unmapBinaryFile(reg_raw);
    if (!isHoldPermittedForRegistry(reg_raw, tgt, mode_s)) {
        return failRes(allocator, "hold target denied");
    }

    const dsx_bin = resolveDsxBin();
    const tgt_z = allocator.printSentinel("{s}", .{tgt}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(tgt_z);
    const mode_z = allocator.printSentinel("{s}", .{mode_s}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(mode_z);
    var argv: [8:null]?[*:0]const u8 = @splat(null);
    var argc: usize = 0;
    if (resolveDoasPrefix()) |dp| {
        argv[argc] = dp;
        argc += 1;
    }
    argv[argc] = dsx_bin.ptr;
    argv[argc + 1] = "agent";
    argv[argc + 2] = "hold";
    argv[argc + 3] = tgt_z.ptr;
    argv[argc + 4] = "--mode";
    argv[argc + 5] = mode_z.ptr;
    argv[argc + 6] = "--json";
    return capture.spawnCapturedSubprocess(allocator, &argv, true);
}

test "agent/autonomy/actions/vm_ops: validates hold targets & modes" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const reg =
        \\[[guest]]
        \\cid = 2
        \\name = "edge-web"
        \\status = "running"
        \\confidential = false
        \\[[guest]]
        \\cid = 3
        \\name = "vault"
        \\status = "running"
        \\confidential = true
    ;
    try t.expect(isHoldPermittedForRegistry(reg, "edge-web", "jail"));
    try t.expect(isHoldPermittedForRegistry(reg, "edge-web", "restricted"));
    try t.expect(!isHoldPermittedForRegistry(reg, "edge-web", "normal"));
    try t.expect(!isHoldPermittedForRegistry(reg, "vault", "jail"));
    try t.expect(!isHoldPermittedForRegistry(reg, "missing", "jail"));
}
