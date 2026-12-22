// Cryptographic Verification Helpers for Appliance Guest Startup Scripts.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../../api.zig");
const charter = @import("../../../charter.zig");
const common = @import("../../../common.zig");

pub fn extractManifestVmName(raw: []const u8, buf: *[64]u8) ?[]const u8 {
    var in_vm = false;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_l| {
        const line = common.trimWhitespace(common.stripTomlComment(raw_l));
        if (line.len == 0) continue;
        if (line[0] == '[' and line[line.len - 1] == ']') {
            in_vm = std.mem.eql(u8, line, "[vm]");
            continue;
        }
        if (!in_vm) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = common.trimWhitespace(line[0..eq]);
        if (!std.mem.eql(u8, k, "name")) continue;
        const v = common.unquoteToml(line[eq + 1 ..]);
        if (v.len == 0 or v.len > buf.len) return null;
        @memcpy(buf[0..v.len], v);
        return buf[0..v.len];
    }
    return null;
}

pub fn resolveSelfVmName(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    buf: *[64]u8,
) ?[]const u8 {
    if (client.dev_fd != null) {
        if (allocator.alloc(u8, common.MAX_MANIFEST_SIZE)) |mbuf| {
            defer allocator.free(mbuf);
            if (client.getManifest(common.CID_SELF, mbuf)) |mlen| {
                if (extractManifestVmName(mbuf[0..mlen], buf)) |n| return n;
            } else |_| {}
        } else |_| {}
    }
    if (common.readBinaryFile("/etc/hostname", 128)) |raw| {
        defer common.unmapBinaryFile(raw);
        const tr = common.trimWhitespace(raw);
        if (tr.len > 0 and tr.len <= buf.len) {
            @memcpy(buf[0..tr.len], tr);
            return buf[0..tr.len];
        }
    } else |_| {}
    return null;
}

pub fn verifyChildStartupMatchesManifest(
    self_vm_name: ?[]const u8,
    unit: []const u8,
    role: []const u8,
    startup_path: []const u8,
) !void {
    const Role = enum { steward, unit };
    const r = std.meta.stringToEnum(Role, role) orelse
        return error.InvalidWorkloadRole;
    if (unit.len == 0 or !common.isValidVmIdentifier(unit)) {
        return error.InvalidWorkloadUnit;
    }
    const vm_n = self_vm_name orelse return error.IdentityMismatch;
    switch (r) {
        .steward => if (!std.mem.eql(u8, vm_n, unit)) {
            return error.IdentityMismatch;
        },
        .unit => {
            const exact = std.mem.eql(u8, vm_n, unit);
            const pfx = vm_n.len > unit.len and
                std.mem.startsWith(u8, vm_n, unit) and
                vm_n[unit.len] == '-';
            if (!exact and !pfx) return error.IdentityMismatch;
        },
    }
    var exp_buf: [128]u8 = undefined;
    const expected = switch (r) {
        .steward => try std.fmt.bufPrint(
            &exp_buf,
            "startup/stewards/{s}.sh",
            .{unit},
        ),
        .unit => try std.fmt.bufPrint(
            &exp_buf,
            "startup/units/{s}.sh",
            .{unit},
        ),
    };
    if (!std.mem.eql(u8, startup_path, expected)) {
        return error.StartupPathMismatch;
    }
}

pub fn verifySignedScriptBytes(
    allocator: std.mem.Allocator,
    charter_bytes: []const u8,
    mmode_hash_opt: ?[charter.SHA384_DIGEST_LEN]u8,
    mmode_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
    startup_rel_path: []const u8,
    script_bytes: []const u8,
) !void {
    const parsed = try allocator.create(charter.ParsedCharter);
    defer allocator.destroy(parsed);
    try charter.parseCharterTomlInto(charter_bytes, parsed);

    if (mmode_hash_opt) |expected_h| {
        if (!std.crypto.timing_safe.eql(
            [charter.SHA384_DIGEST_LEN]u8,
            parsed.sha384_bytes,
            expected_h,
        )) {
            return error.CharterHashMismatch;
        }
    }
    // DSX-038: require an explicit M-mode or pinned Principal pubkey; never
    // fall back to verifying against the bundle's own self-embedded pubkey.
    const verify_pk = mmode_pk_opt orelse return error.MissingPinnedPrincipal;
    if (!charter.verifyCharterSignature(parsed, verify_pk)) {
        return error.InvalidCharterSignature;
    }

    var expected_hex: ?[charter.SHA384_HEX_LEN]u8 = null;
    for (parsed.bundle_files[0..parsed.bundle_file_count]) |entry| {
        if (std.mem.eql(u8, entry.path(), startup_rel_path)) {
            expected_hex = entry.sha384_hex;
            break;
        }
    }
    const exp = expected_hex orelse return error.UnsignedStartupScript;
    var got_hex: [charter.SHA384_HEX_LEN]u8 = undefined;
    _ = common.sha384Hex(script_bytes, &got_hex);
    if (!std.crypto.timing_safe.eql(
        [charter.SHA384_HEX_LEN]u8,
        got_hex,
        exp,
    )) {
        return error.StartupDigestMismatch;
    }
}

test "swarm/appliance/guest/verify: fails closed on null self_vm_name" {
    std.testing.refAllDecls(@This());
    try std.testing.expectError(
        error.IdentityMismatch,
        verifyChildStartupMatchesManifest(
            null,
            "ops-steward",
            "steward",
            "startup/stewards/ops-steward.sh",
        ),
    );
}
