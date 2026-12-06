// DNS Stats, Zero-Trust Router Report Ceiling & Tripwire Dispatch.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const registry = @import("../registry.zig");
const sysconfig = @import("../sysconfig.zig");
const andon = @import("../tripwire/andon.zig");
const decoy_policy = @import("../tripwire/decoy/policy.zig");
const ids = @import("../tripwire/ids.zig");
const ledger = @import("../tripwire/andon/ledger.zig");
const fanout = @import("fanout.zig");
const policy = @import("policy.zig");

pub const DnsStats = struct {
    queries_total: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    local_hits: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    forwarded: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    policy_refused: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    tripwires_fired: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    pub fn snapshot(self: *const DnsStats) StatsView {
        return .{
            .queries_total = self.queries_total.load(.acquire),
            .local_hits = self.local_hits.load(.acquire),
            .forwarded = self.forwarded.load(.acquire),
            .policy_refused = self.policy_refused.load(.acquire),
            .tripwires_fired = self.tripwires_fired.load(.acquire),
        };
    }
};

pub const StatsView = struct {
    queries_total: u64 = 0,
    local_hits: u64 = 0,
    forwarded: u64 = 0,
    policy_refused: u64 = 0,
    tripwires_fired: u64 = 0,
};

pub fn writeStatsFile(stats: *const DnsStats, path: []const u8) void {
    const v = stats.snapshot();
    var buf: [192]u8 = undefined;
    const body = std.fmt.bufPrint(
        &buf,
        "queries={d}\nlocal={d}\nforwarded={d}\nrefused={d}\ntripwires={d}\n",
        .{
            v.queries_total,
            v.local_hits,
            v.forwarded,
            v.policy_refused,
            v.tripwires_fired,
        },
    ) catch return;
    common.ensureParentDir(path);
    var tmp_raw: [common.MAX_PATH_LEN]u8 = undefined;
    const tmp_s = std.fmt.bufPrint(&tmp_raw, "{s}.tmp.{d}", .{
        path, linux.getpid(),
    }) catch return;
    var tmp_zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    var dst_zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const tmp_z = common.toPathZ(tmp_s, &tmp_zbuf) orelse return;
    const dst_z = common.toPathZ(path, &dst_zbuf) orelse return;
    const flags: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.open(tmp_z.ptr, flags, 0o600));
    if (fd_s < 0) return;
    const fd: i32 = @intCast(fd_s);
    var off: usize = 0;
    while (off < body.len) {
        const w: isize = @bitCast(
            linux.write(fd, body.ptr + off, body.len - off),
        );
        if (w < 0 and linux.errno(@as(usize, @bitCast(w))) == .INTR) continue;
        if (w <= 0) {
            _ = linux.close(fd);
            _ = linux.unlink(tmp_z.ptr);
            return;
        }
        off += @intCast(w);
    }
    _ = linux.close(fd);
    if (@as(isize, @bitCast(linux.rename(tmp_z.ptr, dst_z.ptr))) < 0) {
        _ = linux.unlink(tmp_z.ptr);
    }
}

pub fn maybeWriteStatsFile(
    stats: *const DnsStats,
    path: []const u8,
    last_ms: *i64,
    pending: *u32,
    force: bool,
) void {
    pending.* +|= 1;
    const now_ms = common.nowMonotonicMs();
    if (!force and pending.* < 32 and now_ms -| last_ms.* < 2000) return;
    writeStatsFile(stats, path);
    last_ms.* = now_ms;
    pending.* = 0;
}

const StatsKey = enum { queries, local, forwarded, refused, tripwires };

pub fn readStatsFile(path: []const u8) StatsView {
    var v = StatsView{};
    const raw = common.readBinaryFile(path, 4096) catch return v;
    defer common.unmapBinaryFile(raw);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |lr| {
        const line = common.trimWhitespace(lr);
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = std.meta.stringToEnum(StatsKey, line[0..eq]) orelse continue;
        const n = std.fmt.parseInt(u64, line[eq + 1 ..], 10) catch continue;
        switch (k) {
            .queries => v.queries_total = n,
            .local => v.local_hits = n,
            .forwarded => v.forwarded = n,
            .refused => v.policy_refused = n,
            .tripwires => v.tripwires_fired = n,
        }
    }
    return v;
}

pub const CallerIdentity = struct {
    cid: usize,
    via_router_eth0: bool,
};

pub fn resolveDnsCaller(
    has_parent: bool,
    is_router: bool,
    peer_addr_be: u32,
) ?CallerIdentity {
    var ip_buf: [16]u8 = undefined;
    const ip_s = net_http.formatIpv4(peer_addr_be, &ip_buf);
    const lo = CallerIdentity{ .cid = 0, .via_router_eth0 = false };
    if (std.mem.eql(u8, ip_s, "127.0.0.1")) return lo;
    if (!builtin.is_test) {
        if (net_http.resolvePeerChildCid(peer_addr_be)) |cid| {
            return .{ .cid = cid, .via_router_eth0 = false };
        }
        // Only child router VMs accept downstream DNS traffic on eth0.
        if (has_parent and is_router) {
            if (common.readBinaryFile(
                sysconfig.PROC_NET_ARP_PATH,
                65536,
            )) |arp| {
                defer common.unmapBinaryFile(arp);
                if (decoy_policy.resolveDecoyArpCid(arp, ip_s)) |cid| {
                    return .{ .cid = cid, .via_router_eth0 = true };
                }
            } else |_| {}
        }
    }
    return null;
}

pub fn lookupChildAllowExternalNet(reg_path: []const u8, cid: usize) bool {
    const reg = common.readBinaryFile(reg_path, common.MAX_MANIFEST_SIZE) catch
        return false;
    defer common.unmapBinaryFile(reg);
    var it = registry.GuestRegistryIter.init(reg);
    while (it.next()) |e| {
        if (e.cid != cid) continue;
        return std.mem.eql(u8, e.net_mode, "wan") or
            std.mem.eql(u8, e.net_mode, "router");
    }
    return false;
}

pub fn forwardReportToParent(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    offender_cid: usize,
    kind: ledger.TripwireKind,
    qname: []const u8,
    detail: []const u8,
) void {
    if (builtin.is_test or client.dev_fd == null) return;
    if (!net_http.isHasParent(client)) return;
    const parent_ip = net_http.resolveParentIpv4(client);
    const qe = common.escapeJsonAlloc(allocator, qname) catch return;
    defer allocator.free(qe);
    const de = common.escapeJsonAlloc(allocator, detail) catch return;
    defer allocator.free(de);
    const body = allocator.print(
        "{{\"offender_cid\":{d},\"kind\":\"{s}\",\"qname\":\"{s}\"," ++
            "\"detail\":\"{s}\"}}",
        .{ offender_cid, @tagName(kind), qe, de },
    ) catch return;
    defer allocator.free(body);

    const resp = net_http.httpClientRequest(
        allocator,
        parent_ip,
        sysconfig.DEFAULT_PKG_PORT,
        "POST",
        "/v1/tripwire/dns-report",
        "application/json",
        body,
        4096,
    ) catch return;
    resp.deinit(allocator);
}

pub const DnsCeilingVerdict = enum {
    allowed,
    ceiling_denied,
};

pub fn validateDnsReportCeiling(
    registry_path: []const u8,
    caller_cid: usize,
    offender_cid: usize,
) DnsCeilingVerdict {
    if (caller_cid < common.CID_FIRST_CHILD or
        offender_cid < common.CID_FIRST_CHILD or offender_cid == caller_cid)
    {
        return .ceiling_denied;
    }
    const reg = common.readBinaryFile(
        registry_path,
        common.MAX_MANIFEST_SIZE,
    ) catch return .ceiling_denied;
    defer common.unmapBinaryFile(reg);

    var caller_is_router = false;
    var offender_ok = false;
    var it = registry.GuestRegistryIter.init(reg);
    while (it.next()) |e| {
        if (e.cid == caller_cid and
            std.mem.eql(u8, e.status, "running") and
            std.mem.eql(u8, e.net_mode, "router"))
        {
            caller_is_router = true;
        }
        if (e.cid == offender_cid and
            std.mem.eql(u8, e.status, "running") and
            !e.confidential and !e.steward and !e.standby_root and
            e.upstream_cid == caller_cid)
        {
            offender_ok = true;
        }
    }
    return if (caller_is_router and offender_ok) .allowed else .ceiling_denied;
}

const DnsReportPayload = struct {
    offender_cid: usize = 0,
    kind: []const u8 = "dns_canary_hit",
    qname: []const u8 = "",
    detail: []const u8 = "",
};

const ReportKindMap = enum {
    dns_canary_hit,
    dns_secret_exfil,
    dns_tunneling_detected,
    dns_policy_violation,
};

const DnsReportSlot = struct {
    caller_cid: usize = 0,
    offender_cid: usize = 0,
    kind_id: u8 = 0,
    last_mono_sec: i64 = 0,
};

var report_rl_lock = std.atomic.Value(bool).init(false);
var report_rl_slots: [32]DnsReportSlot = @splat(.{});
var report_tunnel_esc: fanout.TunnelEscalationTracker = .{};

fn allowParentDnsReport(
    caller_cid: usize,
    offender_cid: usize,
    kind_id: u8,
) bool {
    const now_s = common.nowMonotonicSec();
    while (report_rl_lock.swap(true, .acquire)) std.atomic.spinLoopHint();
    defer report_rl_lock.store(false, .release);
    var old_i: usize = 0;
    for (&report_rl_slots, 0..) |*s, i| {
        if (s.caller_cid == caller_cid and s.offender_cid == offender_cid and
            s.kind_id == kind_id)
        {
            if (now_s -| s.last_mono_sec < 10) return false;
            s.last_mono_sec = now_s;
            return true;
        }
        if (s.last_mono_sec < report_rl_slots[old_i].last_mono_sec) old_i = i;
    }
    report_rl_slots[old_i] = .{
        .caller_cid = caller_cid,
        .offender_cid = offender_cid,
        .kind_id = kind_id,
        .last_mono_sec = now_s,
    };
    return true;
}

pub fn handleParentDnsReport(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    body: []const u8,
) void {
    const parsed = std.json.parseFromSlice(
        DnsReportPayload,
        allocator,
        body,
        .{ .ignore_unknown_fields = true },
    ) catch {
        net_http.writeHttpResponse(
            cfd,
            400,
            "Bad Request",
            "application/json",
            "{\"error\":\"invalid_dns_report\"}\n",
        ) catch {};
        return;
    };
    defer parsed.deinit();

    const p = parsed.value;
    const rk = std.meta.stringToEnum(ReportKindMap, p.kind) orelse {
        net_http.writeHttpResponse(
            cfd,
            400,
            "Bad Request",
            "application/json",
            "{\"error\":\"invalid_dns_kind\"}\n",
        ) catch {};
        return;
    };
    if (validateDnsReportCeiling(
        sysconfig.GUEST_REGISTRY_PATH,
        caller_cid,
        p.offender_cid,
    ) != .allowed) {
        net_http.writeHttpResponse(
            cfd,
            403,
            "Forbidden",
            "application/json",
            "{\"error\":\"dns_ceiling_denied\"}\n",
        ) catch {};
        return;
    }

    const jailed = ids.store.isCidCurrentlyJailed(
        allocator,
        client,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        p.offender_cid,
    );
    const kid: u8 = @backingInt(rk);
    if (jailed or !allowParentDnsReport(caller_cid, p.offender_cid, kid)) {
        const dresp = allocator.print(
            "{{\"ok\":true,\"offender_cid\":{d},\"contained\":{}," ++
                "\"deduplicated\":true}}\n",
            .{ p.offender_cid, jailed },
        ) catch "{\"ok\":true,\"deduplicated\":true}\n";
        defer if (!std.mem.startsWith(u8, dresp, "{\"ok\":true,\"dedup"))
            allocator.free(dresp);
        net_http.writeHttpResponse(
            cfd,
            200,
            "OK",
            "application/json",
            dresp,
        ) catch {};
        return;
    }

    const cfg = policy.loadDnsConfigFromPath(sysconfig.TRIPWIRE_CONFIG_PATH);
    const tw_kind: ledger.TripwireKind = switch (rk) {
        .dns_canary_hit => .dns_canary_hit,
        .dns_secret_exfil => .dns_secret_exfil,
        .dns_tunneling_detected => .dns_tunneling_detected,
        .dns_policy_violation => .dns_policy_violation,
    };
    const esc = (rk == .dns_tunneling_detected) and
        report_tunnel_esc.record(p.offender_cid, common.nowMonotonicSec());
    const contain = switch (rk) {
        .dns_canary_hit => cfg.auto_jail_canary,
        .dns_secret_exfil => true,
        .dns_tunneling_detected => cfg.auto_jail_tunnel or esc,
        .dns_policy_violation => cfg.auto_jail_policy,
    };
    const sq = common.sanitizeForTtyAlloc(
        allocator,
        p.qname[0..@min(p.qname.len, 96)],
    ) catch "dns";
    defer allocator.free(sq);
    const sd = common.sanitizeForTtyAlloc(
        allocator,
        p.detail[0..@min(p.detail.len, 96)],
    ) catch "tripwire";
    defer allocator.free(sd);
    const det = allocator.print("router_cid={d} q={s} ({s})", .{
        caller_cid, sq, sd,
    }) catch "router_dns_tripwire";
    defer if (!std.mem.eql(u8, det, "router_dns_tripwire"))
        allocator.free(det);

    andon.triggerAndonCord(
        allocator,
        client,
        .service_vm,
        tw_kind,
        p.offender_cid,
        det,
        contain,
    );
    const resp = allocator.print(
        "{{\"ok\":true,\"offender_cid\":{d},\"contained\":{}}}\n",
        .{ p.offender_cid, contain },
    ) catch "{\"ok\":true}\n";
    defer if (!std.mem.eql(u8, resp, "{\"ok\":true}\n")) allocator.free(resp);
    net_http.writeHttpResponse(
        cfd,
        200,
        "OK",
        "application/json",
        resp,
    ) catch {};
}

test "dns/report: router ceiling validation and stats persistence" {
    _ = linux.mkdir("/tmp/diosix-dns-rep-test", 0o700);
    const reg_p = "/tmp/diosix-dns-rep-test/guests.toml";
    const st_p = "/tmp/diosix-dns-rep-test/stats.tab";
    defer {
        _ = linux.unlink(reg_p);
        _ = linux.unlink(st_p);
        _ = linux.rmdir("/tmp/diosix-dns-rep-test");
    }

    try common.writePrivateFile(
        reg_p,
        "[[guests]]\ncid = 2\nname = \"rtr-2\"\nstatus = \"running\"\n" ++
            "net_mode = \"router\"\n\n" ++
            "[[guests]]\ncid = 3\nname = \"ch-3\"\nstatus = \"running\"\n" ++
            "upstream_cid = 2\n\n" ++
            "[[guests]]\ncid = 4\nname = \"sib-4\"\nstatus = \"running\"\n" ++
            "upstream_cid = 0\n\n" ++
            "[[guests]]\ncid = 5\nname = \"stew-5\"\nstatus = \"running\"\n" ++
            "steward = true\nupstream_cid = 2\n",
    );

    const t = std.testing;
    try t.expectEqual(
        DnsCeilingVerdict.allowed,
        validateDnsReportCeiling(reg_p, 2, 3),
    );
    try t.expectEqual(
        DnsCeilingVerdict.ceiling_denied,
        validateDnsReportCeiling(reg_p, 2, 4),
    );
    try t.expectEqual(
        DnsCeilingVerdict.ceiling_denied,
        validateDnsReportCeiling(reg_p, 2, 5),
    );
    try t.expectEqual(
        DnsCeilingVerdict.ceiling_denied,
        validateDnsReportCeiling(reg_p, 4, 3),
    );

    var st = DnsStats{};
    _ = st.queries_total.fetchAdd(3, .monotonic);
    _ = st.tripwires_fired.fetchAdd(1, .monotonic);
    writeStatsFile(&st, st_p);
    const loaded = readStatsFile(st_p);
    try t.expectEqual(@as(u64, 3), loaded.queries_total);
    try t.expectEqual(@as(u64, 1), loaded.tripwires_fired);
    std.testing.refAllDecls(@This());
}
