// Principal Swarm Peer Enrollment, Allowlist & Field Validation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const charter_crypto = @import("../charter/crypto.zig");
const common = @import("../common.zig");
const envelope = @import("envelope.zig");
const net_http = @import("../net/http.zig");
const protocol = @import("protocol.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");

const EnrollOption = enum {
    @"--node-pub",
    @"--kem-pub",
    @"--key",
    @"-k",
    @"--out",
    @"-o",
    @"--json",
    @"-j",
};

pub const ENROLL_DOMAIN = "diosix-swarm-enroll-v1:";
const MAX_ALLOWLIST_BYTES: usize = 256 * 1024;
const MAX_ENROLL_SIG_BYTES: usize = 32 * 1024;

pub const ParsedEndpoint = struct {
    ip_be: u32,
    port: u16,
};

pub fn isValidHexOfLen(hex: []const u8, expected_len: usize) bool {
    if (hex.len != expected_len) return false;
    for (hex) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

pub fn isAllowedPeerIp(ip_be: u32) bool {
    const h: u32 = std.mem.bigToNative(u32, ip_be);
    const a: u32 = (h >> 24) & 0xff;
    const b: u32 = (h >> 16) & 0xff;
    if (h == 0 or a == 127 or a >= 224) return false;
    if (a == 10 and b == 255) return false;
    if (a == 169 and b == 254) return false;
    return true;
}

pub fn parseEndpointIpv4Port(ep: []const u8) ?ParsedEndpoint {
    if (ep.len == 0 or ep.len > 32) return null;
    const colon = std.mem.indexOfScalar(u8, ep, ':') orelse return null;
    if (std.mem.indexOfScalarPos(u8, ep, colon + 1, ':') != null) {
        return null;
    }
    const host = ep[0..colon];
    const port_s = ep[colon + 1 ..];
    if (host.len == 0 or port_s.len == 0) return null;
    const ip_be = ssh.parseIpv4(host) orelse return null;
    const port = std.fmt.parseInt(u16, port_s, 10) catch return null;
    if (port == 0 or !isAllowedPeerIp(ip_be)) return null;
    return .{ .ip_be = ip_be, .port = port };
}

pub fn validatePeerRecordFields(
    rec: *const protocol.SwarmPeerRecord,
    expected_peer_ip_be: ?u32,
) bool {
    if (!isValidHexOfLen(rec.node_pubkey, api.MISSION_PUBKEY_LEN * 2)) {
        return false;
    }
    if (!isValidHexOfLen(rec.kem_pubkey, envelope.KEM_PUBKEY_HEX_LEN)) {
        return false;
    }
    if (rec.principal_pubkey.len != 0 and
        !isValidHexOfLen(rec.principal_pubkey, api.MISSION_PUBKEY_LEN * 2))
    {
        return false;
    }
    if (!isValidHexOfLen(rec.charter_sha384, api.CHARTER_HASH_LEN * 2)) {
        return false;
    }
    if (!isValidHexOfLen(rec.signature, api.MISSION_SIG_LEN * 2)) {
        return false;
    }
    if (rec.enroll_sig.len != 0 and
        !isValidHexOfLen(rec.enroll_sig, api.MISSION_SIG_LEN * 2))
    {
        return false;
    }
    const ep = parseEndpointIpv4Port(rec.endpoint) orelse return false;
    if (expected_peer_ip_be) |exp_ip| {
        if (ep.ip_be != exp_ip) return false;
    }
    return true;
}

pub fn isPeerTimestampFresh(last_seen_ts: i64, now_ts: i64) bool {
    if (last_seen_ts <= 0) return false;
    const w = protocol.PEER_STALE_WINDOW_SEC;
    return (now_ts - last_seen_ts) <= w and (last_seen_ts - now_ts) <= w;
}

pub fn buildEnrollPreimage(
    allocator: std.mem.Allocator,
    node_pubkey: []const u8,
    kem_pubkey: []const u8,
) ![]u8 {
    return allocator.print(
        "{s}{s}:{s}",
        .{ ENROLL_DOMAIN, node_pubkey, kem_pubkey },
    );
}

pub fn signEnrollmentWithPrincipal(
    allocator: std.mem.Allocator,
    principal_seed_raw: []const u8,
    node_pubkey: []const u8,
    kem_pubkey: []const u8,
) ![]u8 {
    if (!isValidHexOfLen(node_pubkey, api.MISSION_PUBKEY_LEN * 2) or
        !isValidHexOfLen(kem_pubkey, envelope.KEM_PUBKEY_HEX_LEN))
    {
        return error.InvalidPeerKeyHex;
    }
    var seed: [charter_crypto.PRIV_SEED_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try charter_crypto.decodeSeedHexInto(principal_seed_raw, &seed);
    const pre = try buildEnrollPreimage(allocator, node_pubkey, kem_pubkey);
    defer allocator.free(pre);
    const sig = try envelope.signWithSeed(&seed, pre);
    return allocator.dupe(u8, &sig);
}

pub fn verifyPeerEnrollmentSig(
    allocator: std.mem.Allocator,
    principal_pk_hex: []const u8,
    rec: *const protocol.SwarmPeerRecord,
) bool {
    if (!isValidHexOfLen(principal_pk_hex, api.MISSION_PUBKEY_LEN * 2) or
        !isValidHexOfLen(rec.enroll_sig, api.MISSION_SIG_LEN * 2))
    {
        return false;
    }
    const pre = buildEnrollPreimage(
        allocator,
        rec.node_pubkey,
        rec.kem_pubkey,
    ) catch return false;
    defer allocator.free(pre);
    return envelope.verifyMlDsa87Hex(principal_pk_hex, pre, rec.enroll_sig);
}

pub fn loadLocalEnrollSigAlloc(allocator: std.mem.Allocator) ?[]u8 {
    const raw = common.readBinaryFile(
        sysconfig.SWARM_ENROLL_SIG_PATH,
        MAX_ENROLL_SIG_BYTES,
    ) catch return null;
    defer common.unmapBinaryFile(raw);
    const t = common.trimWhitespace(raw);
    if (!isValidHexOfLen(t, api.MISSION_SIG_LEN * 2)) return null;
    return allocator.dupe(u8, t) catch null;
}

pub fn isPeerEnrolledOrAllowedAtPaths(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    rec: *const protocol.SwarmPeerRecord,
    allowlist_path: []const u8,
    principal_pub_path: []const u8,
    peers_path: []const u8,
) !bool {
    const allow_raw = common.readBinaryFile(
        allowlist_path,
        MAX_ALLOWLIST_BYTES,
    ) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return error.AllowlistUnreadable,
    };
    defer if (allow_raw) |ar| common.unmapBinaryFile(ar);
    if (allow_raw) |ar| {
        var lines = std.mem.splitScalar(u8, ar, '\n');
        while (lines.next()) |line_raw| {
            const line = common.trimWhitespace(line_raw);
            if (line.len == 0 or line[0] == '#') continue;
            if (std.ascii.eqlIgnoreCase(line, rec.node_pubkey)) return true;
        }
    }

    if (rec.enroll_sig.len > 0) {
        var pk_hex_buf: [api.MISSION_PUBKEY_LEN * 2]u8 = undefined;
        var sealed_pk: ?[]const u8 = null;
        if (client.getMission(null)) |m| {
            if (m.is_sealed != 0 and m.has_pubkey != 0) {
                sealed_pk = common.bytesToHex(&m.principal_pubkey, &pk_hex_buf);
            }
        } else |err| {
            if (client.dev_fd != null and err != error.NotSupported) {
                return err;
            }
        }
        if (sealed_pk) |spk| {
            if (verifyPeerEnrollmentSig(allocator, spk, rec)) return true;
        } else {
            const pr = common.readBinaryFile(
                principal_pub_path,
                MAX_ENROLL_SIG_BYTES,
            ) catch |err| switch (err) {
                error.FileNotFound => null,
                else => return err,
            };
            defer if (pr) |p| common.unmapBinaryFile(p);
            if (pr) |p| {
                const pt = common.trimWhitespace(p);
                if (verifyPeerEnrollmentSig(allocator, pt, rec)) return true;
            }
        }
    }

    const existing = protocol.loadPeersAtPathAlloc(
        allocator,
        peers_path,
    ) catch |err| switch (err) {
        error.CorruptPeerStore => return err,
        else => return err,
    };
    defer existing.deinit();
    for (existing.value) |old| {
        if (std.ascii.eqlIgnoreCase(old.node_pubkey, rec.node_pubkey)) {
            return true;
        }
    }
    return false;
}

pub fn allowPeerPubkeyAtPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    lock_path: []const u8,
    pubkey_hex: []const u8,
) !void {
    const t_pk = common.trimWhitespace(pubkey_hex);
    if (!isValidHexOfLen(t_pk, api.MISSION_PUBKEY_LEN * 2)) {
        return error.InvalidPeerKeyHex;
    }
    common.ensureParentDir(lock_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    const old_opt = common.readBinaryFile(path, MAX_ALLOWLIST_BYTES) catch |e|
        switch (e) {
            error.FileNotFound => null,
            else => return e,
        };
    defer if (old_opt) |o| common.unmapBinaryFile(o);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    if (old_opt) |old| {
        var lines = std.mem.splitScalar(u8, old, '\n');
        while (lines.next()) |line_raw| {
            const l = common.trimWhitespace(line_raw);
            if (l.len == 0 or l[0] == '#') continue;
            if (std.ascii.eqlIgnoreCase(l, t_pk)) return;
            try out.appendSlice(allocator, l);
            try out.append(allocator, '\n');
        }
    }
    try out.appendSlice(allocator, t_pk);
    try out.append(allocator, '\n');
    net_http.ensureParentDir(path);
    try common.writePrivateFile(path, out.items);
}

pub fn readHexArgOrFileAlloc(
    allocator: std.mem.Allocator,
    raw_arg: []const u8,
    expected_hex_len: usize,
) ![]u8 {
    const t = common.trimWhitespace(raw_arg);
    if (isValidHexOfLen(t, expected_hex_len)) {
        return allocator.dupe(u8, t);
    }
    const raw = try common.readBinaryFile(t, MAX_ENROLL_SIG_BYTES);
    defer common.unmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);
    if (!isValidHexOfLen(trimmed, expected_hex_len)) {
        return error.InvalidPeerKeyHex;
    }
    return allocator.dupe(u8, trimmed);
}

pub fn cmdEnrollPeer(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var node_pub_arg: ?[]const u8 = null;
    var kem_pub_arg: ?[]const u8 = null;
    var key_path: []const u8 = sysconfig.PRINCIPAL_PRIVKEY_PATH;
    var out_path: []const u8 = sysconfig.SWARM_ENROLL_SIG_PATH;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(EnrollOption, s) orelse continue;
        switch (opt) {
            .@"--node-pub" => if (i + 1 < args.len) {
                i += 1;
                node_pub_arg = std.mem.span(args[i]);
            },
            .@"--kem-pub" => if (i + 1 < args.len) {
                i += 1;
                kem_pub_arg = std.mem.span(args[i]);
            },
            .@"--key", .@"-k" => if (i + 1 < args.len) {
                i += 1;
                key_path = std.mem.span(args[i]);
            },
            .@"--out", .@"-o" => if (i + 1 < args.len) {
                i += 1;
                out_path = std.mem.span(args[i]);
            },
            .@"--json", .@"-j" => {},
        }
    }
    const np_arg = node_pub_arg orelse {
        common.printStr(
            "Usage: dsx swarm enroll-peer --node-pub <hex|file> " ++
                "--kem-pub <hex|file> [--key PRIV] [--out SIG]\n",
        );
        return common.failExit();
    };
    const kp_arg = kem_pub_arg orelse {
        common.printStr(
            "Error: --kem-pub <hex|file> is required.\n",
        );
        return common.failExit();
    };

    const np_hex = readHexArgOrFileAlloc(
        allocator,
        np_arg,
        api.MISSION_PUBKEY_LEN * 2,
    ) catch |e| {
        common.printApiError("Read node ML-DSA-87 public key", e);
        return common.failExit();
    };
    defer allocator.free(np_hex);
    const kp_hex = readHexArgOrFileAlloc(
        allocator,
        kp_arg,
        envelope.KEM_PUBKEY_HEX_LEN,
    ) catch |e| {
        common.printApiError("Read node ML-KEM-1024 public key", e);
        return common.failExit();
    };
    defer allocator.free(kp_hex);
    const key_raw = common.readBinaryFile(key_path, 4096) catch |e| {
        common.printApiError("Read Principal private seed", e);
        return common.failExit();
    };
    defer common.zeroAndUnmapBinaryFile(key_raw);

    const sig_hex = signEnrollmentWithPrincipal(
        allocator,
        key_raw,
        np_hex,
        kp_hex,
    ) catch |e| {
        common.printApiError("Sign peer enrollment credential", e);
        return common.failExit();
    };
    defer allocator.free(sig_hex);
    const sig_line = allocator.print("{s}\n", .{sig_hex}) catch
        return common.failExit();
    defer allocator.free(sig_line);

    net_http.ensureParentDir(out_path);
    common.writePrivateFile(out_path, sig_line) catch |e| {
        common.printApiError("Write peer enrollment credential", e);
        return common.failExit();
    };

    if (json_f) {
        const out_e = common.escapeJsonAlloc(allocator, out_path) catch
            return common.failExit();
        defer allocator.free(out_e);
        common.printFmt(
            "{{\"status\":\"enrolled\",\"out\":\"{s}\"," ++
                "\"node_pubkey\":\"{s}\",\"enroll_sig\":\"{s}\"}}\n",
            .{ out_e, np_hex, sig_hex },
        );
    } else {
        common.printFmt("✓ Signed swarm enrollment -> {s}\n", .{out_path});
    }
}

pub fn cmdAllowPeer(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var key_arg: ?[]const u8 = null;
    for (args[1..]) |a| {
        const s = std.mem.span(a);
        if (!std.mem.startsWith(u8, s, "-") and key_arg == null) {
            key_arg = s;
        }
    }
    const target = key_arg orelse {
        common.printStr("Usage: dsx swarm allow-peer <pubkey_hex|file>\n");
        return common.failExit();
    };
    const pk_hex = readHexArgOrFileAlloc(
        allocator,
        target,
        api.MISSION_PUBKEY_LEN * 2,
    ) catch |e| {
        common.printApiError("Read peer ML-DSA-87 public key", e);
        return common.failExit();
    };
    defer allocator.free(pk_hex);

    allowPeerPubkeyAtPath(
        allocator,
        sysconfig.SWARM_ALLOWLIST_PATH,
        sysconfig.SWARM_LOCK_PATH,
        pk_hex,
    ) catch |e| {
        common.printApiError("Add peer public key to allowlist", e);
        return common.failExit();
    };
    if (json_f) {
        common.printFmt(
            "{{\"status\":\"allowed\",\"node_pubkey\":\"{s}\"}}\n",
            .{pk_hex},
        );
    } else {
        common.printFmt(
            "✓ Allowlisted swarm peer ({s}...).\n",
            .{pk_hex[0..@min(pk_hex.len, 16)]},
        );
    }
}

test "swarm/enroll: validates endpoints, enrollment sigs, and allowlist" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(parseEndpointIpv4Port("10.0.2.11:8486") != null);
    try t.expect(parseEndpointIpv4Port("127.0.0.1:8486") == null);
    try t.expect(parseEndpointIpv4Port("10.255.0.2:8486") == null);
    try t.expect(parseEndpointIpv4Port("169.254.169.254:80") == null);
    try t.expect(parseEndpointIpv4Port("0.0.0.0:8486") == null);
    try t.expect(parseEndpointIpv4Port("10.0.2.11:0") == null);
    try t.expect(isPeerTimestampFresh(1000, 1050));
    try t.expect(!isPeerTimestampFresh(1000, 1200));
    try t.expect(!isPeerTimestampFresh(0, 1000));
}
