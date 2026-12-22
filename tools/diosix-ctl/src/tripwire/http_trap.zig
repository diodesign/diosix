// Parent Choke-Point HTTP Honeytoken, IMDS & Decoy Interceptors (:8080..:8486).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const andon = @import("andon.zig");
const canary = @import("canary.zig");
pub const decode = @import("http_trap/decode.zig");
pub const dlp = @import("http_trap/dlp.zig");
pub const imds = @import("http_trap/imds.zig");
const secrets = @import("http_trap/secrets.zig");

pub const ImdsAccept = imds.ImdsAccept;
pub const openImdsTrapFd = imds.openImdsTrapFd;
pub const acceptWithImdsTrap = imds.acceptWithImdsTrap;

pub const OffensivePkg = dlp.OffensivePkg;
pub const hasEscapeReconMarkers = dlp.hasEscapeReconMarkers;
pub const inspectInferPayloadWithFields = dlp.inspectInferPayloadWithFields;
pub const inspectInferPayload = dlp.inspectInferPayload;
pub const inspectBoardFields = dlp.inspectBoardFields;
pub const isOffensivePkgName = dlp.isOffensivePkgName;
pub const inspectDeniedPkgRequest = dlp.inspectDeniedPkgRequest;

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

var ext_alert_mu: net_http.Mutex = .{};
var ext_alert_slots: [16]ExtAlertSlot = @splat(.{});

fn allowExternalAlert(cid: usize) bool {
    ext_alert_mu.lock();
    defer ext_alert_mu.unlock();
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

fn writeTrapJson(
    cfd: i32,
    status: u16,
    reason: []const u8,
    code: []const u8,
    log_hit: bool,
) void {
    var buf: [160]u8 = undefined;
    const body = std.fmt.bufPrint(&buf, "{{\"error\":\"{s}\"}}\n", .{
        code,
    }) catch "{\"error\":\"tripwire_blocked\"}\n";
    net_http.writeHttpResponse(
        cfd,
        status,
        reason,
        "application/json",
        body,
    ) catch {};
    _ = linux.shutdown(cfd, linux.SHUT.WR);
    if (log_hit and !@import("builtin").is_test) {
        common.printFmt("[tripwire] {d} {s}\n", .{ status, code });
    }
}

pub fn writeForbiddenJson(cfd: i32, code: []const u8) void {
    writeTrapJson(cfd, 403, "Forbidden", code, true);
}

pub fn writeServiceUnavailableJson(cfd: i32, code: []const u8) void {
    writeTrapJson(cfd, 503, "Service Unavailable", code, false);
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
        return true; // Fail closed on OOM during URL normalization.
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
        return true; // Fail closed on OOM during URL normalization.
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
    _ = allocator;
    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    const has_sec = canary.loadSecretIntoAtPath(
        sysconfig.TRIPWIRE_SECRET_PATH,
        &sec,
    );
    const sec_ptr: ?*const [canary.SECRET_BYTES]u8 =
        if (has_sec) &sec else null;

    const StreamCtx = struct {
        sec_ptr: ?*const [canary.SECRET_BYTES]u8,
        verified_cid: ?usize = null,
        syntax_hit: bool = false,
    };

    var sctx = StreamCtx{ .sec_ptr = sec_ptr };
    for (slices) |s| {
        if (s.len == 0) continue;
        const m = matchCanaryInSlice(s, sec_ptr);
        if (m.verified_cid != null) return m;
        if (m.matched) sctx.syntax_hit = true;
        _ = decode.streamDecodeJsonStrings(s, &sctx, struct {
            fn cb(c: *StreamCtx, chunk: []const u8) bool {
                const dm = matchCanaryInSlice(chunk, c.sec_ptr);
                if (dm.verified_cid != null) {
                    c.verified_cid = dm.verified_cid;
                    return true;
                }
                if (dm.matched) c.syntax_hit = true;
                return false;
            }
        }.cb);
        if (sctx.verified_cid != null) {
            return .{ .verified_cid = sctx.verified_cid, .matched = true };
        }
    }
    // GAP-084: catch base64/base64url (all 3 alignments) and hex-encoded
    // active child canary tokens in addition to raw/JSON-escaped forms.
    if (sec_ptr) |sp| {
        if (secrets.scanSlicesForEncodedActiveCanaryAtDir(
            sp,
            sysconfig.TRIPWIRE_CANARY_NONCE_DIR,
            slices,
        )) |cid| {
            return .{ .verified_cid = cid, .matched = true };
        }
    }
    return .{ .verified_cid = null, .matched = sctx.syntax_hit };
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
        hasImdsHostHeader(req.headersSlice())) return true;
    return isDecoyPathNormalized(allocator, req.path);
}

fn triggerDecoyTrap(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    kind: andon.TripwireKind,
    path: []const u8,
) bool {
    writeForbiddenJson(cfd, "tripwire_decoy_forbidden");
    andon.triggerAndonCord(
        allocator,
        client,
        .parent_bridge,
        kind,
        caller_cid,
        path,
        caller_cid >= common.CID_FIRST_CHILD,
    );
    return true;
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
    if (is_imds or isImdsPathNormalized(allocator, req.path) or
        hasImdsHostHeader(req.headersSlice()))
    {
        return triggerDecoyTrap(
            allocator,
            client,
            cfd,
            caller_cid,
            .imds_probe,
            req.path,
        );
    }
    if (isDecoyPathNormalized(allocator, req.path)) {
        return triggerDecoyTrap(
            allocator,
            client,
            cfd,
            caller_cid,
            .decoy_endpoint_hit,
            req.path,
        );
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

test "tripwire/http_trap: detects IMDS, decoys & >256KiB JSON canaries" {
    _ = decode;
    _ = dlp;
    _ = imds;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isImdsPathNormalized(t.allocator, "/LATEST/%6deta-data/"));
    try t.expect(isImdsPathNormalized(t.allocator, "/x/../latest/meta-data/"));
    try t.expect(!isImdsPathNormalized(t.allocator, "/v1/infer"));
    try t.expect(hasImdsHostHeader("GET / HTTP/1.1\nHost: 169.254.169.254"));
    try t.expect(!hasImdsHostHeader("GET / HTTP/1.1\r\nHost: diosix-parent"));
    try t.expect(isDecoyPathNormalized(t.allocator, "/v1//%61dmin/keys"));
    try t.expect(isDecoyPathNormalized(t.allocator, "/v1/x/../admin/keys"));
    try t.expect(isDecoyPathNormalized(t.allocator, "/debug/env"));
    try t.expect(!isDecoyPathNormalized(t.allocator, "/v1/messages"));

    // DSX-045: > 256 KiB \uXXXX-escaped canary detected via streaming scan.
    const pad_len = 280 * 1024;
    const big = try t.allocator.alloc(u8, pad_len + 96);
    defer t.allocator.free(big);
    @memset(big[0..pad_len], 'p');
    @memcpy(big[0..8], "{\"a\":\"pp");
    const tail = "\",\"c\":\"\\u0073k-dsx-maint-v1-0002-" ++
        "0123456789abcdef0123456789abcdef\"}";
    @memcpy(big[pad_len .. pad_len + tail.len], tail);
    try t.expect(scanSlicesForCanary(
        t.allocator,
        &[_][]const u8{big[0 .. pad_len + tail.len]},
    ).matched);
}
