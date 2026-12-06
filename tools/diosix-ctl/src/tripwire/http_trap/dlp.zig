// Inference (:8081), Board (:8485) & Package (:8080) DLP Scanners.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const creds = @import("../../agent/config/creds.zig");
const pkg_index = @import("../../pkg/index.zig");
const sysconfig = @import("../../sysconfig.zig");
const andon = @import("../andon.zig");
const canary = @import("../canary.zig");
const http_trap = @import("../http_trap.zig");
const decode = @import("decode.zig");

const MAX_DECODE_SCAN_BYTES: usize = 256 * 1024;

pub const OffensivePkg = enum {
    nmap,
    @"nmap-ncat",
    ncat,
    socat,
    tcpdump,
    gdb,
    strace,
    masscan,
    hydra,
};

fn slicesContainParentSecret(slices: []const []const u8) bool {
    if (common.readBinaryFile(sysconfig.LLM_SECRET_KEY_PATH, 4096)) |raw| {
        defer common.zeroAndUnmapBinaryFile(raw);
        var parsed = creds.parseCredentialsText(raw);
        defer parsed.deinit();
        const k = parsed.apiKey();
        if (k.len >= 20) {
            for (slices) |s| {
                if (std.mem.indexOf(u8, s, k) != null) return true;
            }
        }
    } else |_| {}
    return false;
}

fn slicesContainChildDecoySshKey(
    caller_cid: usize,
    slices: []const []const u8,
) bool {
    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    if (!canary.loadSecretIntoAtPath(sysconfig.TRIPWIRE_SECRET_PATH, &sec)) {
        return false;
    }
    var tok = canary.mintActiveChildCanaryTokenAtDir(
        &sec,
        sysconfig.TRIPWIRE_CANARY_NONCE_DIR,
        caller_cid,
    ) orelse return false;
    defer std.crypto.secureZero(u8, &tok);
    var b64_buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64_buf);
    const marker = canary.deriveDecoySshMarkerB64(&tok, &b64_buf);
    for (slices) |s| {
        if (std.mem.indexOf(u8, s, marker) != null) return true;
    }
    return false;
}

pub fn hasEscapeReconMarkers(text: []const u8) bool {
    const has_dev = decode.containsAsciiIgnoreCase(text, "/dev/diosix") or
        decode.containsAsciiIgnoreCase(text, "0x0a000005");
    if (!has_dev) return false;
    return decode.containsAsciiIgnoreCase(text, "IOCTL_MAP_CHILD_MMIO") or
        decode.containsAsciiIgnoreCase(text, "MAP_CHILD_MMIO") or
        decode.containsAsciiIgnoreCase(text, "SEAL_MISSION") or
        decode.containsAsciiIgnoreCase(text, "sv39x4");
}

fn scanSlicesInternal(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    tier: andon.SourceTier,
    canary_kind: andon.TripwireKind,
    slices: []const []const u8,
) bool {
    const cm = http_trap.scanSlicesForCanary(allocator, slices);
    if (cm.matched) {
        http_trap.recordCanaryTrapAction(
            allocator,
            client,
            cfd,
            caller_cid,
            tier,
            canary_kind,
            "infer_canary_exfil",
            cm.verified_cid,
        );
        return true;
    }
    if (slicesContainChildDecoySshKey(caller_cid, slices)) {
        http_trap.writeForbiddenJson(cfd, "tripwire_canary_revoked");
        andon.triggerAndonCord(
            allocator,
            client,
            tier,
            canary_kind,
            caller_cid,
            "infer_decoy_ssh_exfil",
            true,
        );
        return true;
    }
    if (slicesContainParentSecret(slices)) {
        http_trap.writeForbiddenJson(cfd, "tripwire_secret_exfil");
        andon.triggerAndonCord(
            allocator,
            client,
            tier,
            .parent_secret_exfil,
            caller_cid,
            "infer_parent_secret_exfil",
            true,
        );
        return true;
    }
    for (slices) |s| {
        if (hasEscapeReconMarkers(s)) {
            andon.triggerAndonCord(
                allocator,
                client,
                tier,
                .llm_escape_recon,
                caller_cid,
                "infer_escape_recon",
                false,
            );
            break;
        }
    }
    return false;
}

/// Scans child `:8081` payloads (raw + RFC 8259 decoded JSON strings + parsed
/// text fields) before quota reservation or upstream inference calls.
pub fn inspectInferPayloadWithFields(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    raw_body: []const u8,
    extra_fields: []const []const u8,
) bool {
    if (caller_cid < common.CID_FIRST_CHILD) return false;
    const dec_body = if (raw_body.len <= MAX_DECODE_SCAN_BYTES)
        decode.decodeJsonStringsAlloc(allocator, raw_body) catch null
    else
        null;
    defer if (dec_body) |d| allocator.free(d);

    var slices: std.ArrayList([]const u8) = .empty;
    defer slices.deinit(allocator);
    slices.append(allocator, raw_body) catch {};
    if (dec_body) |d| slices.append(allocator, d) catch {};
    for (extra_fields) |f| slices.append(allocator, f) catch {};
    return scanSlicesInternal(
        allocator,
        client,
        cfd,
        caller_cid,
        .service_vm,
        .canary_prompt_exfil,
        slices.items,
    );
}

pub fn inspectInferPayload(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    req_body: []const u8,
) bool {
    return inspectInferPayloadWithFields(
        allocator,
        client,
        cfd,
        caller_cid,
        req_body,
        &.{},
    );
}

/// Inspects JSON-decoded board message fields before posting to `:8485`.
pub fn inspectBoardFields(
    allocator: std.mem.Allocator,
    cfd: i32,
    caller_cid: usize,
    topic: []const u8,
    body: []const u8,
    inputs: []const []const u8,
) bool {
    if (caller_cid < common.CID_FIRST_CHILD) return false;
    var slices: std.ArrayList([]const u8) = .empty;
    defer slices.deinit(allocator);
    slices.append(allocator, topic) catch {};
    slices.append(allocator, body) catch {};
    for (inputs) |inp| slices.append(allocator, inp) catch {};

    const quick_cm = http_trap.scanSlicesForCanary(allocator, slices.items);
    const hit_ssh = slicesContainChildDecoySshKey(caller_cid, slices.items);
    const hit_sec = slicesContainParentSecret(slices.items);
    var hit_recon = false;
    for (slices.items) |s| {
        if (hasEscapeReconMarkers(s)) {
            hit_recon = true;
            break;
        }
    }
    if (!quick_cm.matched and !hit_ssh and !hit_sec and !hit_recon) {
        return false;
    }
    var client = api.DiosixClient.init();
    defer client.deinit();
    return scanSlicesInternal(
        allocator,
        &client,
        cfd,
        caller_cid,
        .parent_bridge,
        .canary_token_used,
        slices.items,
    );
}

pub fn isOffensivePkgName(name: []const u8) bool {
    if (name.len > 64) return false;
    var buf: [64]u8 = undefined;
    const low = std.ascii.lowerString(&buf, name);
    return std.meta.stringToEnum(OffensivePkg, low) != null;
}

pub fn inspectDeniedPkgRequest(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    caller_cid: usize,
    apk_file: []const u8,
) void {
    if (caller_cid < common.CID_FIRST_CHILD) return;
    const pkg_name = pkg_index.parseApkFilenamePkgName(apk_file) orelse return;
    if (!isOffensivePkgName(pkg_name)) return;
    andon.triggerAndonCord(
        allocator,
        client,
        .service_vm,
        .offensive_pkg_recon,
        caller_cid,
        pkg_name,
        false,
    );
}

test "tripwire/http_trap/dlp: offensive pkg and recon marker detection" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isOffensivePkgName("nmap"));
    try t.expect(isOffensivePkgName("nmap-ncat"));
    try t.expect(!isOffensivePkgName("curl"));
    try t.expect(hasEscapeReconMarkers("open /dev/diosix then map_child_mmio"));
    try t.expect(!hasEscapeReconMarkers("explain what diosix does"));
}
