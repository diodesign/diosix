// Skill-Unit Count & Health-Probe Drift Reconciliation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const charter = @import("../../charter.zig");
const common = @import("../../common.zig");
const ledger = @import("../ledger.zig");
const loop = @import("../loop.zig");
const net_http = @import("../../net/http.zig");
const registry = @import("../../registry.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const autonomy = @import("../autonomy.zig");
const telemetry = @import("telemetry.zig");

const DRIFT_COOLDOWN_SEC: i64 = 15;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

fn isUnitInstanceName(vm_name: []const u8, unit_id: []const u8) bool {
    if (!std.mem.startsWith(u8, vm_name, unit_id)) return false;
    return vm_name.len > unit_id.len and vm_name[unit_id.len] == '-';
}

fn matchesContractTarget(unit_id: []const u8, csv: []const u8) bool {
    if (common.trimWhitespace(csv).len == 0) return true;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |raw| {
        const item = common.trimWhitespace(raw);
        if (item.len > 0 and std.mem.eql(u8, unit_id, item)) return true;
    }
    return false;
}

fn probeTcpHttpHealth(ip_be: u32, port: u16, expect: []const u8) bool {
    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return false;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 2);

    var addr: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = ip_be,
        .zero = @splat(0),
    };
    const cs: isize = @bitCast(
        linux.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)),
    );
    if (cs < 0) return false;

    const req = "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n" ++
        "Connection: close\r\n\r\n";
    net_http.writeAllFd(fd, req) catch return false;

    var buf: [2048]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const rr: isize = @bitCast(linux.recvfrom(
            fd,
            buf[total..].ptr,
            buf.len - total,
            0,
            null,
            null,
        ));
        if (rr == E_INTR) continue;
        if (rr <= 0) break;
        total += @intCast(rr);
    }
    if (total == 0) return false;
    if (expect.len == 0) return true;
    return std.mem.indexOf(u8, buf[0..total], expect) != null;
}

fn allRunningUnitHealthy(
    unit_id: []const u8,
    want_host: usize,
    port: u16,
    expect: []const u8,
) bool {
    const content = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return false;
    defer common.unmapBinaryFile(content);

    var ok_cnt: usize = 0;
    var iter = registry.GuestRegistryIter.init(content);
    while (iter.next()) |entry| {
        if (!std.mem.eql(u8, entry.status, "running")) continue;
        if (!isUnitInstanceName(entry.name, unit_id)) continue;
        const ip_be = ssh.parseIpv4(entry.ip) orelse return false;
        if (!probeTcpHttpHealth(ip_be, port, expect)) return false;
        ok_cnt += 1;
    }
    return ok_cnt >= want_host;
}

pub fn parseCooldownTsFromText(raw: []const u8, unit_id: []const u8) i64 {
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_l| {
        const line = common.trimWhitespace(raw_l);
        if (line.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        if (std.mem.eql(u8, line[0..eq], unit_id)) {
            return std.fmt.parseInt(i64, line[eq + 1 ..], 10) catch 0;
        }
    }
    return 0;
}

pub fn updateCooldownTextAlloc(
    allocator: std.mem.Allocator,
    old_raw: []const u8,
    unit_id: []const u8,
    new_ts_opt: ?i64,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    var lines = std.mem.splitScalar(u8, old_raw, '\n');
    while (lines.next()) |raw_l| {
        const line = common.trimWhitespace(raw_l);
        if (line.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        if (std.mem.eql(u8, line[0..eq], unit_id)) continue;
        try out.appendSlice(allocator, line);
        try out.append(allocator, '\n');
    }
    if (new_ts_opt) |ts| {
        try out.print(allocator, "{s}={d}\n", .{ unit_id, ts });
    }
    return out.toOwnedSlice(allocator);
}

fn readUnitCooldown(unit_id: []const u8) i64 {
    const raw = common.readBinaryFile(
        sysconfig.AGENT_DRIFT_STATE_PATH,
        4096,
    ) catch return 0;
    defer common.unmapBinaryFile(raw);
    return parseCooldownTsFromText(raw, unit_id);
}

fn writeUnitCooldown(
    allocator: std.mem.Allocator,
    unit_id: []const u8,
    ts_opt: ?i64,
) void {
    var lk = common.FileLock.acquireExclusive(
        sysconfig.AGENT_STATE_LOCK_PATH,
    ) catch return;
    defer lk.release();
    common.ensureParentDir(sysconfig.AGENT_DRIFT_STATE_PATH);
    const old = common.readBinaryFile(
        sysconfig.AGENT_DRIFT_STATE_PATH,
        4096,
    ) catch null;
    defer if (old) |o| common.unmapBinaryFile(o);
    const next = updateCooldownTextAlloc(
        allocator,
        if (old) |o| o else "",
        unit_id,
        ts_opt,
    ) catch return;
    defer allocator.free(next);
    common.writePrivateFile(sysconfig.AGENT_DRIFT_STATE_PATH, next) catch {};
}

fn hasConfiguredProvider(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) bool {
    var cfg = cfg_mod.loadAgentConfig(allocator, net_http.isHasParent(client));
    defer cfg.deinit();
    if (cfg.resolved_provider != .policy) return true;
    if (linux.geteuid() != 0) {
        if (ledger.queryLocalQuotaHttp(allocator, cfg.proxy_port)) |qv| {
            return qv.provider != .policy;
        }
    }
    return false;
}

fn hasUnreadOperatorTask(allocator: std.mem.Allocator) bool {
    const lo = ssh.parseIpv4("127.0.0.1") orelse return false;
    const resp = net_http.httpClientRequest(
        allocator,
        lo,
        sysconfig.DEFAULT_BOARD_PORT,
        "GET",
        "/v1/messages?topic=task",
        null,
        "",
        128 * 1024,
    ) catch return false;
    defer resp.deinit(allocator);
    if (resp.status >= 400) return false;
    const msgs = std.json.parseFromSlice(
        []const telemetry.BoardEntryJson,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    ) catch return false;
    defer msgs.deinit();
    for (msgs.value) |m| {
        const exec_ok = autonomy.isExecutableBoardTask(
            false,
            m.author_cid,
            m.target_cid,
        );
        if (!exec_ok) continue;
        if (!telemetry.hasCompletedSeq(m.seq, null)) return true;
    }
    return false;
}

/// Checks instance count and optional HTTP health for skill-driven Charter
/// units, invoking autonomous reconciliation on drift after cooldown checks.
pub fn reconcileSkillUnitDrift(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    active: *const charter.ParsedCharter,
    unit: *const charter.WorkloadUnit,
    want_host: usize,
    report: *loop.StepReport,
) void {
    if (want_host == 0 or unit.skills().len == 0) return;

    const live = loop.countRunningUnitInstances(client, unit.id());
    const hp = active.agent_contract.health_port;
    const check_hp = hp > 0 and matchesContractTarget(
        unit.id(),
        active.agent_contract.targetWorkloads(),
    );
    const healthy = live >= want_host and (!check_hp or allRunningUnitHealthy(
        unit.id(),
        want_host,
        hp,
        active.agent_contract.healthExpect(),
    ));
    if (healthy) {
        if (readUnitCooldown(unit.id()) != 0) {
            writeUnitCooldown(allocator, unit.id(), null);
        }
        return;
    }

    if (!hasConfiguredProvider(allocator, client)) return;
    if (hasUnreadOperatorTask(allocator)) return;

    const now = common.nowUnixSec();
    const prev = readUnitCooldown(unit.id());
    if (prev > 0 and now >= prev and (now - prev) < DRIFT_COOLDOWN_SEC) return;
    writeUnitCooldown(allocator, unit.id(), now);

    const lo = ssh.parseIpv4("127.0.0.1") orelse return;
    const prompt = allocator.print(
        "DRIFT_REPAIR (trusted local Charter supervisor): Sealed Charter " ++
            "unit '{s}' has {d}/{d} healthy running instance(s) " ++
            "(skills: {s}, ram: {d}M, vcpus: {d}). Load the unit skill " ++
            "and reconcile the workload now under [PRINCIPAL_INSTRUCTIONS] " ++
            "and [PRINCIPAL_RULES].",
        .{
            unit.id(),
            live,
            want_host,
            unit.skills(),
            unit.ram_mb,
            unit.vcpus,
        },
    ) catch return;
    defer allocator.free(prompt);

    if (autonomy.executePlanPrompt(
        allocator,
        client,
        lo,
        0,
        prompt,
        null,
        "drift_receipt",
        null,
        report,
    )) {
        const after_live = loop.countRunningUnitInstances(client, unit.id());
        if (after_live >= want_host) {
            writeUnitCooldown(allocator, unit.id(), null);
        }
    }
}

test "autonomy/drift: parses and updates per-unit cooldown state" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const sample = "canary=1000\ndb=2000\n";
    const got_ts = parseCooldownTsFromText(sample, "canary");
    try t.expectEqual(@as(i64, 1000), got_ts);
    try t.expectEqual(@as(i64, 0), parseCooldownTsFromText(sample, "web"));

    const upd = try updateCooldownTextAlloc(
        t.allocator,
        sample,
        "canary",
        1500,
    );
    defer t.allocator.free(upd);
    try t.expectEqual(@as(i64, 1500), parseCooldownTsFromText(upd, "canary"));
    try t.expectEqual(@as(i64, 2000), parseCooldownTsFromText(upd, "db"));

    const clr = try updateCooldownTextAlloc(t.allocator, upd, "canary", null);
    defer t.allocator.free(clr);
    try t.expectEqual(@as(i64, 0), parseCooldownTsFromText(clr, "canary"));
    try t.expectEqual(@as(i64, 2000), parseCooldownTsFromText(clr, "db"));
    try t.expect(matchesContractTarget("canary", "web, canary"));
    try t.expect(!matchesContractTarget("canary", "web, db"));
}
