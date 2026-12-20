// Parent Choke-Point HTTP Honeytoken, IMDS & Decoy Interceptors (:8080..:8486).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
const andon = @import("andon.zig");
const canary = @import("canary.zig");
pub const decode = @import("http_trap/decode.zig");
pub const dlp = @import("http_trap/dlp.zig");

pub const OffensivePkg = dlp.OffensivePkg;
pub const hasEscapeReconMarkers = dlp.hasEscapeReconMarkers;
pub const inspectInferPayloadWithFields = dlp.inspectInferPayloadWithFields;
pub const inspectInferPayload = dlp.inspectInferPayload;
pub const inspectBoardFields = dlp.inspectBoardFields;
pub const isOffensivePkgName = dlp.isOffensivePkgName;
pub const inspectDeniedPkgRequest = dlp.inspectDeniedPkgRequest;

const MAX_DECODE_SCAN_BYTES: usize = 256 * 1024;
const EXT_ALERT_COOLDOWN_SEC: i64 = 10;

pub const DecoyPath = enum {
    @"/v1/admin/keys",
    @"/debug/env",
    @"/.env",
    @"/.git/config",
};

const ExtAlertSlot = struct {
    cid: usize = 0,
    last_ts: i64 = -1000,
};

var ext_alert_slots: [16]ExtAlertSlot = @splat(.{});

fn allowExternalAlert(cid: usize) bool {
    const now = common.nowMonotonicSec();
    var empty_idx: ?usize = null;
    var oldest_idx: usize = 0;
    for (ext_alert_slots, 0..) |slot, i| {
        if (slot.cid == cid) {
            if (now -| slot.last_ts < EXT_ALERT_COOLDOWN_SEC) return false;
            ext_alert_slots[i].last_ts = now;
            return true;
        }
        if (slot.cid == 0 and empty_idx == null) empty_idx = i;
        if (slot.last_ts < ext_alert_slots[oldest_idx].last_ts) {
            oldest_idx = i;
        }
    }
    const dst = empty_idx orelse oldest_idx;
    ext_alert_slots[dst] = .{ .cid = cid, .last_ts = now };
    return true;
}

pub fn writeForbiddenJson(cfd: i32, code: []const u8) void {
    var buf: [160]u8 = undefined;
    const body = std.fmt.bufPrint(
        &buf,
        "{{\"error\":\"{s}\"}}\n",
        .{code},
    ) catch "{\"error\":\"tripwire_forbidden\"}\n";
    net_http.writeHttpResponse(
        cfd,
        403,
        "Forbidden",
        "application/json",
        body,
    ) catch {};
    _ = linux.shutdown(cfd, linux.SHUT.WR);
    if (!@import("builtin").is_test) {
        common.printFmt("[tripwire] 403 {s}\n", .{code});
    }
}

pub fn isImdsPath(path: []const u8) bool {
    return decode.startsWithAsciiIgnoreCase(path, "/latest/meta-data") or
        decode.startsWithAsciiIgnoreCase(path, "/computeMetadata/") or
        decode.startsWithAsciiIgnoreCase(path, "/metadata/instance");
}

fn isImdsPathNormalized(
    allocator: std.mem.Allocator,
    raw_path: []const u8,
) bool {
    if (isImdsPath(raw_path)) return true;
    const norm = decode.decodeUrlNormalizePathAlloc(allocator, raw_path) catch
        return false;
    defer allocator.free(norm);
    return isImdsPath(norm);
}

pub fn hasImdsHostHeader(headers: []const u8) bool {
    return decode.hasBareOrCrlfImdsHostHeader(
        headers,
        sysconfig.IMDS_LINK_LOCAL_IP,
    );
}

pub fn isDecoyPath(path: []const u8) bool {
    if (path.len > 64) return false;
    var buf: [64]u8 = undefined;
    const low = std.ascii.lowerString(&buf, path);
    return std.meta.stringToEnum(DecoyPath, low) != null;
}

fn isDecoyPathNormalized(
    allocator: std.mem.Allocator,
    raw_path: []const u8,
) bool {
    if (isDecoyPath(raw_path)) return true;
    const norm = decode.decodeUrlNormalizePathAlloc(allocator, raw_path) catch
        return false;
    defer allocator.free(norm);
    return isDecoyPath(norm);
}

pub const CanaryMatch = struct {
    verified_cid: ?usize = null,
    matched: bool = false,
};

fn matchCanaryInSlice(
    haystack: []const u8,
    sec_opt: ?*const [canary.SECRET_BYTES]u8,
) CanaryMatch {
    if (haystack.len < canary.CANARY_TOKEN_LEN) return .{};
    if (sec_opt) |sec| {
        if (canary.findVerifiedCanaryInSlice(
            haystack,
            sec,
            sysconfig.TRIPWIRE_CANARY_NONCE_DIR,
        )) |vm| {
            return .{ .verified_cid = vm.cid, .matched = true };
        }
    }
    if (canary.findCanaryTokenInSlice(haystack) != null) {
        return .{ .verified_cid = null, .matched = true };
    }
    return .{};
}

pub fn scanSlicesForCanary(
    allocator: std.mem.Allocator,
    slices: []const []const u8,
) CanaryMatch {
    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    const has_sec = canary.loadSecretIntoAtPath(
        sysconfig.TRIPWIRE_SECRET_PATH,
        &sec,
    );
    const sec_ptr: ?*const [canary.SECRET_BYTES]u8 =
        if (has_sec) &sec else null;

    var syntax_hit = false;
    for (slices) |s| {
        const m = matchCanaryInSlice(s, sec_ptr);
        if (m.verified_cid != null) return m;
        if (m.matched) syntax_hit = true;
        if (s.len > 0 and s.len <= MAX_DECODE_SCAN_BYTES) {
            if (decode.decodeJsonStringsAlloc(allocator, s)) |dec| {
                defer allocator.free(dec);
                const dm = matchCanaryInSlice(dec, sec_ptr);
                if (dm.verified_cid != null) return dm;
                if (dm.matched) syntax_hit = true;
            } else |_| {}
        }
    }
    return .{ .verified_cid = null, .matched = syntax_hit };
}

fn findCanaryMatchInRequest(
    allocator: std.mem.Allocator,
    req: *const net_http.HttpRequest,
    scan_body: bool,
) CanaryMatch {
    const norm_path =
        decode.decodeUrlNormalizePathAlloc(allocator, req.path) catch null;
    defer if (norm_path) |p| allocator.free(p);
    const norm_q =
        decode.decodeUrlNormalizePathAlloc(allocator, req.query) catch null;
    defer if (norm_q) |q| allocator.free(q);

    const hdrs = req.headersSlice();
    const list = [_][]const u8{
        hdrs,
        req.path,
        req.query,
        norm_path orelse "",
        norm_q orelse "",
        if (scan_body) req.body else "",
    };
    return scanSlicesForCanary(allocator, &list);
}

pub fn recordCanaryTrapAction(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    tier: andon.SourceTier,
    kind: andon.TripwireKind,
    detail: []const u8,
    token_cid_opt: ?usize,
) void {
    writeForbiddenJson(cfd, "tripwire_canary_revoked");
    if (caller_cid >= common.CID_FIRST_CHILD) {
        const own_token = token_cid_opt != null and
            token_cid_opt.? == caller_cid;
        const det: []const u8 = if (own_token)
            detail
        else if (token_cid_opt != null)
            "cross_cid_canary_token"
        else
            "unverified_canary_token";
        andon.triggerAndonCord(
            allocator,
            client,
            tier,
            kind,
            caller_cid,
            det,
            own_token,
        );
        return;
    }
    const tcid = token_cid_opt orelse return;
    if (!allowExternalAlert(tcid)) return;
    andon.triggerAndonCord(
        allocator,
        client,
        tier,
        kind,
        tcid,
        "external_unauth_canary_probe",
        false,
    );
}

pub fn wouldTrapRequest(
    allocator: std.mem.Allocator,
    req: *const net_http.HttpRequest,
    is_imds: bool,
) bool {
    if (is_imds) return true;
    const cm = findCanaryMatchInRequest(allocator, req, true);
    if (cm.matched) return true;
    if (isImdsPathNormalized(allocator, req.path) or
        hasImdsHostHeader(req.headersSlice()))
    {
        return true;
    }
    return isDecoyPathNormalized(allocator, req.path);
}

pub fn interceptHttpRequestWithScope(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    req: *const net_http.HttpRequest,
    is_imds: bool,
    scan_body: bool,
) bool {
    const cm = findCanaryMatchInRequest(allocator, req, scan_body);
    if (cm.matched and
        (caller_cid >= common.CID_FIRST_CHILD or cm.verified_cid != null))
    {
        recordCanaryTrapAction(
            allocator,
            client,
            cfd,
            caller_cid,
            .parent_bridge,
            .canary_token_used,
            req.path,
            cm.verified_cid,
        );
        return true;
    }

    if (caller_cid == common.CID_PARENT) return false;
    const may_jail = caller_cid >= common.CID_FIRST_CHILD;

    if (is_imds or isImdsPathNormalized(allocator, req.path) or
        hasImdsHostHeader(req.headersSlice()))
    {
        writeForbiddenJson(cfd, "tripwire_decoy_forbidden");
        andon.triggerAndonCord(
            allocator,
            client,
            .parent_bridge,
            .imds_probe,
            caller_cid,
            req.path,
            may_jail,
        );
        return true;
    }

    if (isDecoyPathNormalized(allocator, req.path)) {
        writeForbiddenJson(cfd, "tripwire_decoy_forbidden");
        andon.triggerAndonCord(
            allocator,
            client,
            .parent_bridge,
            .decoy_endpoint_hit,
            caller_cid,
            req.path,
            may_jail,
        );
        return true;
    }

    return false;
}

/// Pre-auth HTTP honeytoken, cloud IMDS (`169.254.169.254`), and decoy route
/// interceptor. Returns `true` after closing out the request with 403.
pub fn interceptHttpRequest(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    req: *const net_http.HttpRequest,
    is_imds: bool,
) bool {
    return interceptHttpRequestWithScope(
        allocator,
        client,
        cfd,
        caller_cid,
        req,
        is_imds,
        true,
    );
}

pub fn interceptBoardRequest(
    allocator: std.mem.Allocator,
    cfd: i32,
    caller_cid: usize,
    req: *const net_http.HttpRequest,
) bool {
    if (!wouldTrapRequest(allocator, req, false)) return false;
    var client = api.DiosixClient.init();
    defer client.deinit();
    return interceptHttpRequest(
        allocator,
        &client,
        cfd,
        caller_cid,
        req,
        false,
    );
}

pub fn recordSwarmBridgeProbe(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    peer_ip_be: u32,
) void {
    const cid = net_http.resolvePeerChildCid(peer_ip_be) orelse 0;
    if (cid >= common.CID_FIRST_CHILD) {
        andon.triggerAndonCord(
            allocator,
            client,
            .parent_bridge,
            .upward_port_probe,
            cid,
            "swarm_port_8486_probe",
            true,
        );
    }
}

pub fn openImdsTrapFd() i32 {
    const ip_be = ssh.parseIpv4(sysconfig.IMDS_LINK_LOCAL_IP) orelse return -1;
    return net_http.peer.bindTcpOnAddr(80, ip_be, "diosix0") catch -1;
}

pub const ImdsAccept = struct {
    cfd: i32,
    caller_cid: ?usize,
    is_imds: bool,
};

pub fn acceptPkgWithImds(
    listener: *const net_http.DownstreamListener,
    imds_fd: i32,
) ?ImdsAccept {
    return acceptWithImdsTrap(listener, imds_fd, 10, 2000);
}

pub fn acceptWithImdsTrap(
    listener: *const net_http.DownstreamListener,
    imds_fd: i32,
    timeout_sec: i64,
    poll_ms: i32,
) ?ImdsAccept {
    var fds: [3]linux.pollfd = undefined;
    var nfds: usize = 0;
    for ([_]i32{ listener.uds_fd, listener.br_fd, imds_fd }) |fd| {
        if (fd < 0) continue;
        fds[nfds] = .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };
        nfds += 1;
    }
    if (nfds == 0) return null;
    const prc: isize = @bitCast(linux.poll(&fds, nfds, poll_ms));
    if (prc <= 0) return null;

    for (fds[0..nfds]) |pfd| {
        if ((pfd.revents & linux.POLL.IN) == 0) continue;
        if (pfd.fd == listener.uds_fd) {
            const acc_s: isize = @bitCast(
                linux.accept4(pfd.fd, null, null, linux.SOCK.CLOEXEC),
            );
            if (acc_s < 0) continue;
            const cfd: i32 = @intCast(acc_s);
            net_http.setSocketTimeouts(cfd, timeout_sec);
            const cid = net_http.peer.resolveUnixPeerCid(
                cfd,
                listener.allow_local_agent,
            );
            return .{ .cfd = cfd, .caller_cid = cid, .is_imds = false };
        }
        var peer: linux.sockaddr.in = undefined;
        var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        const acc_s: isize = @bitCast(
            linux.accept4(
                pfd.fd,
                @ptrCast(&peer),
                &plen,
                linux.SOCK.CLOEXEC,
            ),
        );
        if (acc_s < 0) continue;
        const cfd: i32 = @intCast(acc_s);
        net_http.setSocketTimeouts(cfd, timeout_sec);
        const cid = net_http.resolvePeerChildCid(peer.addr);
        return .{ .cfd = cfd, .caller_cid = cid, .is_imds = pfd.fd == imds_fd };
    }
    return null;
}

test "tripwire/http_trap: detects IMDS, decoys & normalized routes" {
    _ = decode;
    _ = dlp;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isImdsPathNormalized(t.allocator, "/LATEST/%6deta-data/"));
    try t.expect(!isImdsPathNormalized(t.allocator, "/v1/infer"));
    try t.expect(hasImdsHostHeader("GET / HTTP/1.1\nHost: 169.254.169.254"));
    try t.expect(!hasImdsHostHeader("GET / HTTP/1.1\r\nHost: diosix-parent"));
    try t.expect(isDecoyPathNormalized(t.allocator, "/v1//%61dmin/keys"));
    try t.expect(isDecoyPathNormalized(t.allocator, "/debug/env"));
    try t.expect(!isDecoyPathNormalized(t.allocator, "/v1/messages"));

    // DSX-044: acceptWithImdsTrap accepts AF_UNIX SO_PEERCRED (no lo_fd).
    const sp = ".zig-cache/test-http-trap.sock";
    _ = linux.unlink(sp);
    defer _ = linux.unlink(sp);
    const l = try net_http.DownstreamListener.openWithUnix(
        0,
        sp,
        0o600,
        null,
        true,
    );
    defer l.close();
    const cfd = try net_http.peer.connectUnixSocket(sp, 2);
    defer _ = linux.close(cfd);
    const acc = acceptWithImdsTrap(&l, -1, 2, 500).?;
    defer _ = linux.close(acc.cfd);
    try t.expect(!acc.is_imds);
}
