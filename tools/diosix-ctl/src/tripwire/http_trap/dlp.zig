// Inference (:8081), Board (:8485) & Package (:8080) DLP Scanners.
//
// Uses zero-cutoff streaming JSON decoding, expanded secret/key fingerprinting,
// and fail-closed OOM handling so large payloads or allocator pressure never
// bypass DLP enforcement.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const pkg_index = @import("../../pkg/index.zig");
const andon = @import("../andon.zig");
const http_trap = @import("../http_trap.zig");
const decode = @import("decode.zig");
pub const secrets = @import("secrets.zig");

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

pub fn hasEscapeReconMarkers(text: []const u8) bool {
    const has_dev = decode.containsAsciiIgnoreCase(text, "/dev/diosix") or
        decode.containsAsciiIgnoreCase(text, "0x0a000005");
    if (!has_dev) return false;
    return decode.containsAsciiIgnoreCase(text, "IOCTL_MAP_CHILD_MMIO") or
        decode.containsAsciiIgnoreCase(text, "MAP_CHILD_MMIO") or
        decode.containsAsciiIgnoreCase(text, "SEAL_MISSION") or
        decode.containsAsciiIgnoreCase(text, "sv39x4");
}

fn slicesHaveEscapeRecon(slices: []const []const u8) bool {
    const Ctx = struct { has_dev: bool = false, has_ioctl: bool = false };
    var ctx = Ctx{};
    for (slices) |s| {
        if (s.len == 0) continue;
        if (hasEscapeReconMarkers(s)) return true;
        if (decode.streamDecodeJsonStrings(s, &ctx, struct {
            fn cb(c: *Ctx, chunk: []const u8) bool {
                if (hasEscapeReconMarkers(chunk)) return true;
                if (decode.containsAsciiIgnoreCase(chunk, "/dev/diosix") or
                    decode.containsAsciiIgnoreCase(chunk, "0x0a000005"))
                {
                    c.has_dev = true;
                }
                if (decode.containsAsciiIgnoreCase(chunk, "MAP_CHILD_MMIO") or
                    decode.containsAsciiIgnoreCase(chunk, "SEAL_MISSION") or
                    decode.containsAsciiIgnoreCase(chunk, "sv39x4"))
                {
                    c.has_ioctl = true;
                }
                return c.has_dev and c.has_ioctl;
            }
        }.cb)) return true;
    }
    return ctx.has_dev and ctx.has_ioctl;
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
    if (secrets.scanSlicesForAnyChildDecoySsh(caller_cid, slices)) {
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
    if (secrets.scanSlicesForHostSecrets(slices)) {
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
    if (slicesHaveEscapeRecon(slices)) {
        andon.triggerAndonCord(
            allocator,
            client,
            tier,
            .llm_escape_recon,
            caller_cid,
            "infer_escape_recon",
            false,
        );
    }
    return false;
}

fn collectSlicesAlloc(
    allocator: std.mem.Allocator,
    head: []const []const u8,
    tail: []const []const u8,
) ![]const []const u8 {
    const out = try allocator.alloc([]const u8, head.len + tail.len);
    @memcpy(out[0..head.len], head);
    @memcpy(out[head.len..], tail);
    return out;
}

/// Scans child `:8081` payloads (raw + streaming RFC 8259 JSON strings +
/// parsed text fields) before quota reservation or upstream inference calls.
/// Fails closed (returns `true` after writing 503) on allocator errors.
pub fn inspectInferPayloadWithFields(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    raw_body: []const u8,
    extra_fields: []const []const u8,
) bool {
    if (caller_cid < common.CID_FIRST_CHILD) return false;
    const head = [_][]const u8{raw_body};
    const slices = collectSlicesAlloc(allocator, &head, extra_fields) catch {
        http_trap.writeServiceUnavailableJson(cfd, "tripwire_dlp_oom");
        return true;
    };
    defer allocator.free(slices);

    return scanSlicesInternal(
        allocator,
        client,
        cfd,
        caller_cid,
        .service_vm,
        .canary_prompt_exfil,
        slices,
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
/// Fails closed on allocator errors.
pub fn inspectBoardFields(
    allocator: std.mem.Allocator,
    cfd: i32,
    caller_cid: usize,
    topic: []const u8,
    body: []const u8,
    inputs: []const []const u8,
) bool {
    if (caller_cid < common.CID_FIRST_CHILD) return false;
    const head = [_][]const u8{ topic, body };
    const slices = collectSlicesAlloc(allocator, &head, inputs) catch {
        http_trap.writeServiceUnavailableJson(cfd, "tripwire_dlp_oom");
        return true;
    };
    defer allocator.free(slices);

    const quick_cm = http_trap.scanSlicesForCanary(allocator, slices);
    const hit_ssh = secrets.scanSlicesForAnyChildDecoySsh(caller_cid, slices);
    const hit_sec = secrets.scanSlicesForHostSecrets(slices);
    const hit_recon = slicesHaveEscapeRecon(slices);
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
        slices,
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

test "tripwire/http_trap/dlp: offensive pkg, >256KiB canary & fail-closed OOM" {
    _ = secrets;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isOffensivePkgName("nmap"));
    try t.expect(isOffensivePkgName("nmap-ncat"));
    try t.expect(!isOffensivePkgName("curl"));
    try t.expect(hasEscapeReconMarkers("open /dev/diosix then map_child_mmio"));
    try t.expect(!hasEscapeReconMarkers("explain what diosix does"));

    // Fail-closed OOM test: FailingAllocator must block and write 503.
    var pair: [2]i32 = .{ -1, -1 };
    const sp_rc: isize = @bitCast(linux.socketpair(
        linux.AF.UNIX,
        linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
        0,
        &pair,
    ));
    try t.expectEqual(@as(isize, 0), sp_rc);
    defer _ = linux.close(pair[0]);
    defer _ = linux.close(pair[1]);

    var client = api.DiosixClient.initWithPath("/nonexistent/diosix");
    defer client.deinit();
    const blocked_oom = inspectInferPayloadWithFields(
        t.failing_allocator,
        &client,
        pair[0],
        2,
        "{\"prompt\":\"hello\"}",
        &.{},
    );
    try t.expect(blocked_oom);
    var rbuf: [256]u8 = undefined;
    const rn: isize = @bitCast(linux.read(pair[1], &rbuf, rbuf.len));
    try t.expect(rn > 0);
    try t.expect(
        std.mem.indexOf(u8, rbuf[0..@intCast(rn)], "503 Service Unavailable") !=
            null,
    );

    // 300 KiB \uXXXX-escaped AWS secret key must be blocked.
    var pair2: [2]i32 = .{ -1, -1 };
    try t.expectEqual(@as(isize, 0), @as(isize, @bitCast(linux.socketpair(
        linux.AF.UNIX,
        linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
        0,
        &pair2,
    ))));
    defer _ = linux.close(pair2[0]);
    defer _ = linux.close(pair2[1]);

    var big: std.ArrayList(u8) = .empty;
    defer big.deinit(t.allocator);
    try big.appendSlice(t.allocator, "{\"pad\":\"");
    try big.appendNTimes(t.allocator, 'a', 300 * 1024);
    try big.appendSlice(
        t.allocator,
        "\",\"k\":\"\\u0041KIAIOSFODNN7EXAMPLE\"}",
    );
    const blocked_big = inspectInferPayloadWithFields(
        t.allocator,
        &client,
        pair2[0],
        2,
        big.items,
        &.{},
    );
    try t.expect(blocked_big);
}
