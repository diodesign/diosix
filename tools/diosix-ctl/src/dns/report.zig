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
const inspect = @import("inspect.zig");
const policy = @import("policy.zig");
const secret_exfil = @import("secret_exfil.zig");
pub const stats_mod = @import("report/stats.zig");

pub const DnsStats = stats_mod.DnsStats;
pub const StatsView = stats_mod.StatsView;
pub const writeStatsFile = stats_mod.writeStatsFile;
pub const maybeWriteStatsFile = stats_mod.maybeWriteStatsFile;
pub const readStatsFile = stats_mod.readStatsFile;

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

pub const ReportKindMap = enum {
    dns_canary_hit,
    dns_secret_exfil,
    dns_tunneling_detected,
    dns_policy_violation,
};

/// Re-verifies router-supplied `qname` on the parent before allowing automatic
/// containment (`DSX-090`). Unverified claims downgrade to alert-only.
pub fn verifyRouterDnsEvidence(
    rk: ReportKindMap,
    qname: []const u8,
    offender_cid: usize,
    cfg: *const policy.DnsConfig,
    canaries_path: []const u8,
    secret_path: []const u8,
    llm_secret_path: []const u8,
    policy_path: []const u8,
) bool {
    if (qname.len == 0 or qname.len > 255) return false;
    return switch (rk) {
        .dns_secret_exfil => secret_exfil.matchesSecretExfil(
            qname,
            offender_cid,
            secret_path,
            llm_secret_path,
        ),
        .dns_canary_hit => policy.matchesCanaryDomain(
            qname,
            cfg,
            canaries_path,
        ),
        .dns_tunneling_detected => inspect.isTunnelingQname(qname, cfg),
        .dns_policy_violation => policy.evaluateDomainAllowlistAtPath(
            policy_path,
            offender_cid,
            qname,
            true,
            cfg,
        ) != .allowed,
    };
}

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

fn formatRouterReportDetailAlloc(
    allocator: std.mem.Allocator,
    caller_cid: usize,
    evidence_ok: bool,
    qname: []const u8,
    detail: []const u8,
) ?[]u8 {
    const sq_owned: ?[]u8 = common.sanitizeForTtyAlloc(
        allocator,
        qname[0..@min(qname.len, 96)],
    ) catch null;
    defer if (sq_owned) |s| allocator.free(s);
    const sq: []const u8 = sq_owned orelse "dns";

    const sd_owned: ?[]u8 = common.sanitizeForTtyAlloc(
        allocator,
        detail[0..@min(detail.len, 96)],
    ) catch null;
    defer if (sd_owned) |s| allocator.free(s);
    const sd: []const u8 = sd_owned orelse "tripwire";

    const ver_tag: []const u8 = if (evidence_ok) "verified" else "unverified";
    return allocator.print(
        "router_cid={d} [{s}] q={s} ({s})",
        .{ caller_cid, ver_tag, sq, sd },
    ) catch null;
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
        const dresp_owned: ?[]u8 = allocator.print(
            "{{\"ok\":true,\"offender_cid\":{d},\"contained\":{}," ++
                "\"deduplicated\":true}}\n",
            .{ p.offender_cid, jailed },
        ) catch null;
        defer if (dresp_owned) |d| allocator.free(d);
        const dresp: []const u8 = dresp_owned orelse
            "{\"ok\":true,\"deduplicated\":true}\n";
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
    const evidence_ok = verifyRouterDnsEvidence(
        rk,
        p.qname,
        p.offender_cid,
        &cfg,
        sysconfig.DNS_CANARIES_PATH,
        sysconfig.TRIPWIRE_SECRET_PATH,
        sysconfig.LLM_SECRET_KEY_PATH,
        sysconfig.DNS_POLICY_PATH,
    );
    const esc = evidence_ok and (rk == .dns_tunneling_detected) and
        report_tunnel_esc.record(p.offender_cid, common.nowMonotonicSec());
    const contain = evidence_ok and switch (rk) {
        .dns_canary_hit => cfg.auto_jail_canary,
        .dns_secret_exfil => true,
        .dns_tunneling_detected => cfg.auto_jail_tunnel or esc,
        .dns_policy_violation => cfg.auto_jail_policy,
    };
    const det_owned = formatRouterReportDetailAlloc(
        allocator,
        caller_cid,
        evidence_ok,
        p.qname,
        p.detail,
    );
    defer if (det_owned) |d| allocator.free(d);
    const det: []const u8 = det_owned orelse "router_dns_tripwire";

    andon.triggerAndonCord(
        allocator,
        client,
        .service_vm,
        tw_kind,
        p.offender_cid,
        det,
        contain,
    );
    const resp_owned: ?[]u8 = allocator.print(
        "{{\"ok\":true,\"offender_cid\":{d},\"contained\":{}}}\n",
        .{ p.offender_cid, contain },
    ) catch null;
    defer if (resp_owned) |r| allocator.free(r);
    const resp: []const u8 = resp_owned orelse "{\"ok\":true}\n";
    net_http.writeHttpResponse(
        cfd,
        200,
        "OK",
        "application/json",
        resp,
    ) catch {};
}

test "dns/report: router ceiling validation and DSX-090 qname verification" {
    _ = stats_mod;
    _ = linux.mkdir("/tmp/diosix-dns-rep-test", 0o700);
    const reg_p = "/tmp/diosix-dns-rep-test/guests.toml";
    defer {
        _ = linux.unlink(reg_p);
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

    // DSX-090: parent must re-verify router qname before auto-jailing.
    const cfg = policy.DnsConfig{};
    try t.expect(!verifyRouterDnsEvidence(
        .dns_secret_exfil,
        "example.com",
        3,
        &cfg,
        "/tmp/no-can",
        "/tmp/no-sec",
        "/tmp/no-llm",
        "/tmp/no-pol",
    ));
    try t.expect(verifyRouterDnsEvidence(
        .dns_canary_hit,
        "vault-0003-dead.canary.diosix.internal",
        3,
        &cfg,
        "/tmp/no-can",
        "/tmp/no-sec",
        "/tmp/no-llm",
        "/tmp/no-pol",
    ));
    // DSX-090: OOM during sanitizeForTtyAlloc must never free .rodata fallback.
    for (0..4) |fi| {
        var fa = std.testing.FailingAllocator.init(t.allocator, .{
            .fail_index = fi,
        });
        const out = formatRouterReportDetailAlloc(
            fa.allocator(),
            2,
            true,
            "evil.test",
            "canary",
        );
        if (out) |s| {
            defer fa.allocator().free(s);
            try t.expectEqualStrings(
                "router_cid=2 [verified] q=evil.test (canary)",
                s,
            );
        } else {
            try t.expect(fi < 3);
        }
    }
    std.testing.refAllDecls(@This());
}
