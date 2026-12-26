// Cryptographically Verified Child Startup & Mission Bundle Sync (Guest Init).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const capture = @import("../../agent/autonomy/capture.zig");
const charter = @import("../../charter.zig");
const charter_crypto = @import("../../charter/crypto.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const pkg_mission = @import("../../pkg/mission.zig");
const sysconfig = @import("../../sysconfig.zig");
const verify_mod = @import("guest/verify.zig");

pub const extractManifestVmName = verify_mod.extractManifestVmName;
pub const verifyChildStartupMatchesManifest =
    verify_mod.verifyChildStartupMatchesManifest;
pub const verifySignedScriptBytes = verify_mod.verifySignedScriptBytes;
const resolveSelfVmName = verify_mod.resolveSelfVmName;

const RETRY_SLEEP_NS: isize = 200 * 1000 * 1000;
const ManifestRespJson = pkg_mission.sync.ManifestRespJson;

pub fn appendStartupLog(
    path: []const u8,
    header: []const u8,
    body: []const u8,
) void {
    common.ensureParentDir(path);
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &pbuf) orelse return;
    const fl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.open(pz.ptr, fl, 0o600));
    if (fd_s < 0) return;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    _ = linux.write(fd, header.ptr, header.len);
    if (body.len > 0) _ = linux.write(fd, body.ptr, body.len);
}

fn fetchWithRetry(
    allocator: std.mem.Allocator,
    ip_be: u32,
    path: []const u8,
    max_bytes: usize,
    tries: usize,
) ?net_http.HttpResponse {
    var attempt: usize = 0;
    while (attempt < tries) : (attempt += 1) {
        if (net_http.httpClientRequest(
            allocator,
            ip_be,
            sysconfig.DEFAULT_PKG_PORT,
            "GET",
            path,
            null,
            "",
            max_bytes,
        )) |resp| {
            if (resp.status == 200) return resp;
            resp.deinit(allocator);
            if (resp.status == 403 or resp.status == 404) return null;
        } else |_| {}
        var ts: linux.timespec = .{ .sec = 0, .nsec = RETRY_SLEEP_NS };
        _ = linux.nanosleep(&ts, null);
    }
    return null;
}

const SealedAnchor = struct {
    hash: ?[charter.SHA384_DIGEST_LEN]u8 = null,
    pk: ?[api.MISSION_PUBKEY_LEN]u8 = null,
};

fn waitForSealedAnchor(client: *api.DiosixClient) !SealedAnchor {
    if (client.dev_fd == null) {
        // DSX-038: non-root / dev_fd==null path MUST fail closed unless a
        // pinned Principal pubkey exists on `/etc/diosix/principal.pub`.
        const pinned = charter_ops.loadPinnedPrincipalKey() orelse
            return error.MissingPinnedPrincipal;
        return .{ .hash = null, .pk = pinned };
    }
    var attempt: usize = 0;
    while (attempt < 150) : (attempt += 1) {
        var out = SealedAnchor{};
        if (client.getCharter()) |hv_c| {
            if (hv_c.is_sealed != 0) out.hash = hv_c.charter_hash;
        } else |_| {}
        // Non-Steward leaf VMs receive PermissionDenied on getCharter();
        // query M-mode getMission(null) directly for the sealed hash & key.
        if (client.getMission(null)) |hv_m| {
            if (hv_m.is_sealed != 0) {
                if (out.hash == null) out.hash = hv_m.charter_hash;
                if (hv_m.has_pubkey != 0) out.pk = hv_m.principal_pubkey;
            }
        } else |_| {}
        if (out.hash != null) {
            if (out.pk == null) {
                out.pk = charter_ops.loadPinnedPrincipalKey();
            }
            if (out.pk == null) return error.MissingPinnedPrincipal;
            return out;
        }
        var ts: linux.timespec = .{ .sec = 0, .nsec = RETRY_SLEEP_NS };
        _ = linux.nanosleep(&ts, null);
    }
    return error.UnsealedCharter;
}

pub fn executeVerifiedScript(
    allocator: std.mem.Allocator,
    script_bytes: []const u8,
    label: []const u8,
) !void {
    common.ensureParentDir(sysconfig.CHILD_VERIFIED_STARTUP_PATH);
    try common.writePrivateFile(
        sysconfig.CHILD_VERIFIED_STARTUP_PATH,
        script_bytes,
    );
    var sz_buf: [common.MAX_PATH_LEN]u8 = undefined;
    defer if (common.toPathZ(
        sysconfig.CHILD_VERIFIED_STARTUP_PATH,
        &sz_buf,
    )) |z| {
        _ = linux.unlink(z.ptr);
    };

    const argv = [_:null]?[*:0]const u8{
        sysconfig.SH_BIN_PATH.ptr,
        sysconfig.CHILD_VERIFIED_STARTUP_PATH,
        null,
    };
    var res = capture.spawnCapturedSubprocess(allocator, &argv, false);
    defer res.deinit(allocator);
    const hdr = allocator.print(
        "[startup] {s} rc={d}\n",
        .{ label, res.exit_code },
    ) catch "";
    defer if (hdr.len > 0) allocator.free(hdr);
    appendStartupLog(sysconfig.STARTUP_LOG_PATH, hdr, res.stdout);
    if (res.stderr.len > 0) {
        appendStartupLog(sysconfig.STARTUP_LOG_PATH, "[stderr]\n", res.stderr);
    }
    if (!res.ok) {
        if (!@import("builtin").is_test) {
            common.printFmt(
                "Error: Startup '{s}' exited {d}; see {s}\n",
                .{ label, res.exit_code, sysconfig.STARTUP_LOG_PATH },
            );
        }
        return error.GuestStartupFailed;
    }
}

pub fn runGuestInit(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_mode: bool,
) !void {
    if (!net_http.isHasParent(client)) {
        if (json_mode) common.printStr("{\"status\":\"skipped_root\"}\n");
        return;
    }
    if (common.fileExistsPath(sysconfig.CHILD_STARTUP_STAMP_PATH)) {
        if (json_mode) {
            common.printStr("{\"status\":\"already_initialized\"}\n");
        }
        return;
    }

    const parent_ip = net_http.resolveParentIpv4(client);
    const m_resp = fetchWithRetry(
        allocator,
        parent_ip,
        "/v1/mission/manifest.json",
        64 * 1024,
        50,
    ) orelse {
        if (json_mode) common.printStr("{\"status\":\"no_mission\"}\n");
        return;
    };
    defer m_resp.deinit(allocator);

    const parsed_m = try std.json.parseFromSlice(
        ManifestRespJson,
        allocator,
        m_resp.body,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    );
    defer parsed_m.deinit();

    pkg_mission.syncFromParentMission(allocator, client);

    var executed = false;
    if (parsed_m.value.has_startup and parsed_m.value.startup_path.len > 0) {
        var name_buf: [64]u8 = @splat(0);
        const self_name = resolveSelfVmName(allocator, client, &name_buf);
        try verifyChildStartupMatchesManifest(
            self_name,
            parsed_m.value.unit,
            parsed_m.value.role,
            parsed_m.value.startup_path,
        );
        const anchor = try waitForSealedAnchor(client);
        const c_resp = fetchWithRetry(
            allocator,
            parent_ip,
            "/v1/mission/charter.toml",
            common.MAX_MANIFEST_SIZE,
            25,
        ) orelse return error.MissingMissionCharter;
        defer c_resp.deinit(allocator);
        const s_resp = fetchWithRetry(
            allocator,
            parent_ip,
            "/v1/mission/startup.sh",
            pkg_mission.sync.MAX_MISSION_GET_BYTES,
            25,
        ) orelse return error.MissingMissionStartup;
        defer s_resp.deinit(allocator);

        const pk_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
            if (anchor.pk) |*p| p else null;
        try verifySignedScriptBytes(
            allocator,
            c_resp.body,
            anchor.hash,
            pk_ptr,
            parsed_m.value.startup_path,
            s_resp.body,
        );
        try executeVerifiedScript(
            allocator,
            s_resp.body,
            parsed_m.value.startup_path,
        );
        common.writeFile(sysconfig.CHILD_STARTUP_STAMP_PATH, "ok\n") catch {};
        executed = true;
    } else {
        common.writeFile(sysconfig.CHILD_STARTUP_STAMP_PATH, "none\n") catch {};
    }

    if (json_mode) {
        common.printFmt(
            "{{\"status\":\"initialized\",\"startup_executed\":{}}}\n",
            .{executed},
        );
    } else {
        common.printFmt(
            "✓ Synced scoped mission bundle (startup_executed={}).\n",
            .{executed},
        );
    }
}

pub fn cmdGuestInit(client: *api.DiosixClient, json_mode: bool) void {
    runGuestInit(std.heap.page_allocator, client, json_mode) catch |e| {
        common.printApiError("Initialize appliance guest", e);
        common.failExit();
    };
}

test "swarm/appliance/guest: signed startup verification and tamper checks" {
    _ = verify_mod;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try verifyChildStartupMatchesManifest(
        "ops-steward",
        "ops-steward",
        "steward",
        "startup/stewards/ops-steward.sh",
    );
    try t.expectError(
        error.IdentityMismatch,
        verifyChildStartupMatchesManifest(
            "sec-steward",
            "ops-steward",
            "steward",
            "startup/stewards/ops-steward.sh",
        ),
    );
    try t.expectError(
        error.IdentityMismatch,
        verifyChildStartupMatchesManifest(
            null,
            "ops-steward",
            "steward",
            "startup/stewards/ops-steward.sh",
        ),
    );
    try t.expectError(
        error.StartupPathMismatch,
        verifyChildStartupMatchesManifest(
            "edge-http-1",
            "edge-http",
            "unit",
            "startup/stewards/ops-steward.sh",
        ),
    );

    const script = "#!/bin/sh\necho verified\n";
    var sh_hex: [charter.SHA384_HEX_LEN]u8 = undefined;
    _ = common.sha384Hex(script, &sh_hex);
    const unsigned = try std.fmt.allocPrint(
        t.allocator,
        "[charter]\nid=\"g\"\nversion=1\nprincipal_pubkey=\"\"\n" ++
            "[bundle]\n\"startup/stewards/ops-steward.sh\" = \"{s}\"\n",
        .{&sh_hex},
    );
    defer t.allocator.free(unsigned);

    const seed: [charter_crypto.PRIV_SEED_BYTES]u8 = @splat(0x41);
    var seed_hex: [charter_crypto.PRIV_SEED_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&seed, &seed_hex);
    const signed = try charter_crypto.signCharterContent(
        t.allocator,
        unsigned,
        &seed_hex,
        null,
    );
    defer t.allocator.free(signed);

    const parsed = try t.allocator.create(charter.ParsedCharter);
    defer t.allocator.destroy(parsed);
    try charter.parseCharterTomlInto(signed, parsed);
    const pk_bytes = parsed.decodePrincipalPubkey().?;
    // DSX-038: null (self-embedded) pubkey MUST be rejected.
    try t.expectError(
        error.MissingPinnedPrincipal,
        verifySignedScriptBytes(
            t.allocator,
            signed,
            parsed.sha384_bytes,
            null,
            "startup/stewards/ops-steward.sh",
            script,
        ),
    );
    try verifySignedScriptBytes(
        t.allocator,
        signed,
        parsed.sha384_bytes,
        &pk_bytes,
        "startup/stewards/ops-steward.sh",
        script,
    );
    try t.expectError(
        error.StartupDigestMismatch,
        verifySignedScriptBytes(
            t.allocator,
            signed,
            parsed.sha384_bytes,
            &pk_bytes,
            "startup/stewards/ops-steward.sh",
            "#!/bin/sh\necho evil\n",
        ),
    );
    var bad_h = parsed.sha384_bytes;
    bad_h[0] ^= 0xff;
    try t.expectError(
        error.CharterHashMismatch,
        verifySignedScriptBytes(
            t.allocator,
            signed,
            bad_h,
            &pk_bytes,
            "startup/stewards/ops-steward.sh",
            script,
        ),
    );
}
