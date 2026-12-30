// Zero-Trust Decoy Topology Policy, ARP Attribution & Report Validation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const registry = @import("../../registry.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const andon = @import("../andon.zig");
const canary = @import("../canary.zig");
const ids = @import("../ids.zig");

pub const DECOY_LOCK_PATH = "/run/diosix/tripwire-decoy.lock";
const REPORT_COOLDOWN_SEC: i64 = 2;

const DecoyReportSlot = struct {
    caller_cid: usize = 0,
    offender_cid: usize = 0,
    last_ts: i64 = -1000,
};

var report_slots_mu: net_http.Mutex = .{};
var report_slots: [16]DecoyReportSlot = @splat(.{});

fn allowDecoyReport(caller_cid: usize, offender_cid: usize) bool {
    const now = common.nowMonotonicSec();
    report_slots_mu.lock();
    defer report_slots_mu.unlock();
    var empty_idx: ?usize = null;
    var oldest_idx: usize = 0;
    for (report_slots, 0..) |slot, i| {
        if (slot.caller_cid == caller_cid and
            slot.offender_cid == offender_cid)
        {
            if (now -| slot.last_ts < REPORT_COOLDOWN_SEC) return false;
            report_slots[i].last_ts = now;
            return true;
        }
        if (slot.caller_cid == 0 and empty_idx == null) empty_idx = i;
        if (slot.last_ts < report_slots[oldest_idx].last_ts) oldest_idx = i;
    }
    const dst = empty_idx orelse oldest_idx;
    report_slots[dst] = .{
        .caller_cid = caller_cid,
        .offender_cid = offender_cid,
        .last_ts = now,
    };
    return true;
}

/// Resolves a peer IP from upstream `eth0` ARP ONLY when Flags != 0 and the
/// peer IP host byte matches the synthetic Diosix `02:00:00:00:hi:lo` MAC.
pub fn resolveDecoyArpCid(arp_raw: []const u8, peer_ip: []const u8) ?usize {
    const ip_be = ssh.parseIpv4(peer_ip) orelse return null;
    const host_byte: u8 = @truncate(ip_be >> 24);
    var lines = std.mem.splitScalar(u8, arp_raw, '\n');
    _ = lines.next();
    while (lines.next()) |line_raw| {
        const line = common.trimWhitespace(line_raw);
        if (line.len == 0) continue;
        var it = std.mem.tokenizeScalar(u8, line, ' ');
        const ip = it.next() orelse continue;
        if (!std.mem.eql(u8, ip, peer_ip)) continue;
        _ = it.next() orelse continue;
        const flags_s = it.next() orelse continue;
        const flags = std.fmt.parseInt(u32, flags_s, 0) catch continue;
        if (flags == 0) continue;
        const mac = it.next() orelse continue;
        _ = it.next() orelse continue;
        const dev = it.next() orelse continue;
        if (!std.mem.eql(u8, dev, "eth0")) continue;
        if (mac.len != 17) continue;
        if (!std.ascii.eqlIgnoreCase(mac[0..12], "02:00:00:00:")) continue;
        if (mac[14] != ':') continue;
        const hi = std.fmt.parseInt(u8, mac[12..14], 16) catch continue;
        const lo = std.fmt.parseInt(u8, mac[15..17], 16) catch continue;
        if (lo != host_byte) continue;
        const cid = (@as(usize, hi) << 8) | lo;
        if (cid >= common.CID_FIRST_CHILD) return cid;
    }
    return null;
}

pub fn registerDecoyAtPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    cid: usize,
    name: []const u8,
) !void {
    common.ensureParentDir(path);
    const old = common.readBinaryFile(path, 65536) catch "";
    defer if (old.len > 0) common.unmapBinaryFile(old);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);
    var lines = std.mem.splitScalar(u8, old, '\n');
    while (lines.next()) |lr| {
        const ln = common.trimWhitespace(lr);
        if (ln.len == 0) continue;
        var tok = std.mem.tokenizeScalar(u8, ln, ' ');
        const old_cid = std.fmt.parseInt(usize, tok.next() orelse "", 10) catch
            continue;
        if (old_cid == cid) continue;
        try out.appendSlice(allocator, ln);
        try out.append(allocator, '\n');
    }
    const row = try allocator.print("{d} {s}\n", .{ cid, name });
    defer allocator.free(row);
    try out.appendSlice(allocator, row);
    try common.writePrivateFile(path, out.items);
}

pub fn unregisterDecoyAtPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    cid: usize,
) !void {
    const old = common.readBinaryFile(path, 65536) catch |e| {
        if (e == error.FileNotFound) return;
        return e;
    };
    defer common.unmapBinaryFile(old);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);
    var removed = false;
    var lines = std.mem.splitScalar(u8, old, '\n');
    while (lines.next()) |lr| {
        const ln = common.trimWhitespace(lr);
        if (ln.len == 0) continue;
        var tok = std.mem.tokenizeScalar(u8, ln, ' ');
        const old_cid = std.fmt.parseInt(usize, tok.next() orelse "", 10) catch
            continue;
        if (old_cid == cid) {
            removed = true;
            continue;
        }
        try out.appendSlice(allocator, ln);
        try out.append(allocator, '\n');
    }
    if (removed) try common.writePrivateFile(path, out.items);
}

pub fn unregisterDecoyCid(allocator: std.mem.Allocator, cid: usize) void {
    if (cid < common.CID_FIRST_CHILD) return;
    common.ensureParentDir(DECOY_LOCK_PATH);
    var lk = common.FileLock.acquireExclusive(DECOY_LOCK_PATH) catch null;
    defer if (lk) |*l| l.release();
    unregisterDecoyAtPath(allocator, sysconfig.TRIPWIRE_DECOYS_PATH, cid) catch
        {};
}

pub fn isRegisteredDecoyAtPath(path: []const u8, cid: usize) bool {
    const raw = common.readBinaryFile(path, 65536) catch return false;
    defer common.unmapBinaryFile(raw);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |lr| {
        const ln = common.trimWhitespace(lr);
        if (ln.len == 0) continue;
        var tok = std.mem.tokenizeScalar(u8, ln, ' ');
        const parsed = std.fmt.parseInt(usize, tok.next() orelse "", 10) catch
            continue;
        if (parsed == cid) return true;
    }
    return false;
}

pub const CeilingCheck = enum {
    allowed,
    unregistered_decoy,
    ceiling_denied,
};

pub fn validateDecoyReportCeiling(
    decoys_path: []const u8,
    registry_path: []const u8,
    caller_cid: usize,
    offender_cid: usize,
) CeilingCheck {
    if (caller_cid < common.CID_FIRST_CHILD or
        !isRegisteredDecoyAtPath(decoys_path, caller_cid))
    {
        return .unregistered_decoy;
    }
    if (offender_cid < common.CID_FIRST_CHILD or offender_cid == caller_cid) {
        return .ceiling_denied;
    }
    const reg = common.readBinaryFile(
        registry_path,
        common.MAX_MANIFEST_SIZE,
    ) catch return .ceiling_denied;
    defer common.unmapBinaryFile(reg);

    var caller_is_router = false;
    var offender_entry: ?registry.GuestRegistryEntry = null;
    var it = registry.GuestRegistryIter.init(reg);
    while (it.next()) |e| {
        if (e.cid == caller_cid) {
            caller_is_router = std.mem.eql(u8, e.status, "running") and
                std.mem.eql(u8, e.net_mode, "router");
        } else if (e.cid == offender_cid) {
            offender_entry = e;
        }
    }
    if (!caller_is_router) return .unregistered_decoy;
    const e = offender_entry orelse return .ceiling_denied;
    if (!std.mem.eql(u8, e.status, "running")) return .ceiling_denied;
    if (e.confidential or e.steward or e.standby_root or
        std.mem.eql(u8, e.trust, "trusted"))
    {
        return .ceiling_denied;
    }
    if (e.upstream_cid != caller_cid) return .ceiling_denied;
    return .allowed;
}

pub fn isValidServiceName(s: []const u8) bool {
    if (s.len == 0 or s.len > 32) return false;
    for (s) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
        if (!ok) return false;
    }
    return true;
}

pub fn isKnownDecoyPort(port: u16) bool {
    return port == 2222 or port == 6379 or port == 8088;
}

/// Corroborates a decoy VM's accusation before allowing automatic jailing
/// (`DSX-090`): requires either a parent-verified active canary token for
/// `offender_cid` in `evidence` OR M-mode flow anomaly counters.
pub fn isDecoyEvidenceCorroborated(
    client_opt: ?*api.DiosixClient,
    offender_cid: usize,
    evidence: []const u8,
    secret_path: []const u8,
    nonce_dir: []const u8,
) bool {
    if (evidence.len >= canary.CANARY_TOKEN_LEN) {
        var sec: [canary.SECRET_BYTES]u8 = undefined;
        defer std.crypto.secureZero(u8, &sec);
        if (canary.loadSecretIntoAtPath(secret_path, &sec)) {
            if (canary.findVerifiedCanaryInSlice(
                evidence,
                &sec,
                nonce_dir,
            )) |m| {
                if (m.cid == offender_cid) return true;
            }
        }
    }
    if (client_opt) |cl| {
        if (cl.dev_fd != null) {
            if (cl.queryFlowStats(offender_cid)) |fs| {
                if (fs.lateral_probes > 0 or fs.upward_syn_probes > 0 or
                    fs.spoof_drops > 0)
                {
                    return true;
                }
            } else |_| {}
        }
    }
    return false;
}

const DecoyReportPayload = struct {
    offender_cid: usize = 0,
    service: []const u8 = "decoy",
    port: u16 = 0,
    peer_ip: []const u8 = "",
    evidence: []const u8 = "",
};

pub fn handleParentDecoyReport(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    body: []const u8,
) void {
    const parsed = std.json.parseFromSlice(
        DecoyReportPayload,
        allocator,
        body,
        .{ .ignore_unknown_fields = true },
    ) catch {
        net_http.writeHttpResponse(
            cfd,
            400,
            "Bad Request",
            "application/json",
            "{\"error\":\"invalid_decoy_report\"}\n",
        ) catch {};
        return;
    };
    defer parsed.deinit();

    const p = parsed.value;
    if (!isValidServiceName(p.service) or !isKnownDecoyPort(p.port) or
        ssh.parseIpv4(p.peer_ip) == null)
    {
        net_http.writeHttpResponse(
            cfd,
            400,
            "Bad Request",
            "application/json",
            "{\"error\":\"invalid_decoy_fields\"}\n",
        ) catch {};
        return;
    }

    const verdict = validateDecoyReportCeiling(
        sysconfig.TRIPWIRE_DECOYS_PATH,
        sysconfig.GUEST_REGISTRY_PATH,
        caller_cid,
        p.offender_cid,
    );
    switch (verdict) {
        .unregistered_decoy => {
            net_http.writeHttpResponse(
                cfd,
                403,
                "Forbidden",
                "application/json",
                "{\"error\":\"decoy_unregistered\"}\n",
            ) catch {};
            return;
        },
        .ceiling_denied => {
            net_http.writeHttpResponse(
                cfd,
                403,
                "Forbidden",
                "application/json",
                "{\"error\":\"decoy_ceiling_denied\"}\n",
            ) catch {};
            return;
        },
        .allowed => {},
    }

    if (ids.store.isCidCurrentlyJailed(
        allocator,
        client,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        p.offender_cid,
    ) or !allowDecoyReport(caller_cid, p.offender_cid)) {
        const dedup_owned: ?[]u8 = allocator.print(
            "{{\"ok\":true,\"offender_cid\":{d},\"contained\":true," ++
                "\"deduplicated\":true}}\n",
            .{p.offender_cid},
        ) catch null;
        defer if (dedup_owned) |d| allocator.free(d);
        net_http.writeHttpResponse(
            cfd,
            200,
            "OK",
            "application/json",
            dedup_owned orelse "{\"ok\":true,\"deduplicated\":true}\n",
        ) catch {};
        return;
    }

    const corroborated = isDecoyEvidenceCorroborated(
        client,
        p.offender_cid,
        p.evidence,
        sysconfig.TRIPWIRE_SECRET_PATH,
        sysconfig.TRIPWIRE_CANARY_NONCE_DIR,
    );
    const contain = corroborated and ids.shouldAutoJailDecoy();
    const tag: []const u8 = if (corroborated) "verified" else "uncorroborated";
    const det_owned: ?[]u8 = allocator.print(
        "decoy_cid={d} [{s}] service={s} port={d} peer={s}",
        .{ caller_cid, tag, p.service, p.port, p.peer_ip },
    ) catch null;
    defer if (det_owned) |d| allocator.free(d);

    andon.triggerAndonCord(
        allocator,
        client,
        .service_vm,
        .decoy_vm_interaction,
        p.offender_cid,
        det_owned orelse "decoy_vm_interaction",
        contain,
    );
    const resp_owned: ?[]u8 = allocator.print(
        "{{\"ok\":true,\"offender_cid\":{d},\"contained\":{}}}\n",
        .{ p.offender_cid, contain },
    ) catch null;
    defer if (resp_owned) |r| allocator.free(r);
    net_http.writeHttpResponse(
        cfd,
        200,
        "OK",
        "application/json",
        resp_owned orelse "{\"ok\":true}\n",
    ) catch {};
}

test "decoy eth0-only ARP lookup, unregister & zero-trust ceiling" {
    const a = std.testing.allocator;
    const arp =
        "IP address       HW type     Flags       HW address            " ++
        "Mask     Device\n" ++
        "10.0.3.3         0x1         0x2         02:00:00:00:00:03     " ++
        "*        eth0\n" ++
        "10.0.3.4         0x1         0x0         02:00:00:00:00:04     " ++
        "*        eth0\n" ++
        "10.0.4.5         0x1         0x2         02:00:00:00:00:05     " ++
        "*        diosix0\n" ++
        "10.0.3.99        0x1         0x2         02:00:00:00:00:06     " ++
        "*        eth0\n";
    try std.testing.expectEqual(
        @as(?usize, 3),
        resolveDecoyArpCid(arp, "10.0.3.3"),
    );
    try std.testing.expectEqual(
        @as(?usize, null),
        resolveDecoyArpCid(arp, "10.0.3.4"),
    );
    try std.testing.expectEqual(
        @as(?usize, null),
        resolveDecoyArpCid(arp, "10.0.4.5"),
    );
    try std.testing.expectEqual(
        @as(?usize, null),
        resolveDecoyArpCid(arp, "10.0.3.99"),
    );

    _ = linux.mkdir("/tmp/diosix-tw-decoy-test", 0o700);
    const dec_p = "/tmp/diosix-tw-decoy-test/decoys.tab";
    const reg_p = "/tmp/diosix-tw-decoy-test/guests.toml";
    defer {
        _ = linux.unlink(dec_p);
        _ = linux.unlink(reg_p);
        _ = linux.rmdir("/tmp/diosix-tw-decoy-test");
    }

    try registerDecoyAtPath(a, dec_p, 2, "decoy-gw");
    try registerDecoyAtPath(a, dec_p, 6, "not-router");
    try common.writePrivateFile(
        reg_p,
        "[[guests]]\ncid = 2\nname = \"decoy-gw\"\nstatus = \"running\"\n" ++
            "net_mode = \"router\"\n\n" ++
            "[[guests]]\ncid = 6\nname = \"not-router\"\n" ++
            "status = \"running\"\nnet_mode = \"local\"\n\n" ++
            "[[guests]]\ncid = 3\nname = \"chained-3\"\n" ++
            "status = \"running\"\nupstream_cid = 2\n\n" ++
            "[[guests]]\ncid = 4\nname = \"sib-4\"\nstatus = \"running\"\n" ++
            "upstream_cid = 0\n\n" ++
            "[[guests]]\ncid = 5\nname = \"stew-5\"\nstatus = \"running\"\n" ++
            "steward = true\nupstream_cid = 2\n",
    );

    try std.testing.expectEqual(
        CeilingCheck.allowed,
        validateDecoyReportCeiling(dec_p, reg_p, 2, 3),
    );
    try std.testing.expectEqual(
        CeilingCheck.unregistered_decoy,
        validateDecoyReportCeiling(dec_p, reg_p, 6, 3),
    );
    try std.testing.expectEqual(
        CeilingCheck.ceiling_denied,
        validateDecoyReportCeiling(dec_p, reg_p, 2, 4),
    );
    try std.testing.expectEqual(
        CeilingCheck.ceiling_denied,
        validateDecoyReportCeiling(dec_p, reg_p, 2, 5),
    );
    try unregisterDecoyAtPath(a, dec_p, 2);
    try std.testing.expectEqual(
        CeilingCheck.unregistered_decoy,
        validateDecoyReportCeiling(dec_p, reg_p, 2, 3),
    );
    // DSX-090: uncorroborated decoy reports must NOT allow blind jailing.
    try std.testing.expect(!isDecoyEvidenceCorroborated(
        null,
        3,
        "",
        "/tmp/diosix-no-tw-sec",
        "/tmp/diosix-no-tw-nonce",
    ));
    try std.testing.expect(isKnownDecoyPort(2222));
    try std.testing.expect(!isKnownDecoyPort(443));
    std.testing.refAllDecls(@This());
}
