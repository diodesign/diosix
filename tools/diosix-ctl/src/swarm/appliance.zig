// Declarative Swarm Appliance Manager, Validator & Bootstrap Dispatch.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const charter = @import("../charter.zig");
const charter_crypto = @import("../charter/crypto.zig");
const common = @import("../common.zig");
const enroll = @import("enroll.zig");
const sysconfig = @import("../sysconfig.zig");
pub const spec = @import("appliance/spec.zig");
pub const quota = @import("appliance/quota.zig");
pub const bootstrap = @import("appliance/bootstrap.zig");
pub const guest = @import("appliance/guest.zig");

pub const cmdBootstrap = bootstrap.cmdBootstrap;
pub const cmdGuestInit = guest.cmdGuestInit;
pub const cmdResources = quota.cmdResources;

const ValidateOpt = enum {
    @"--bundle",
    @"-b",
    @"--require-signed",
    @"--trust-principal",
    @"--json",
    @"-j",
};

fn loadPinnedPrincipalPubkey(
    allocator: std.mem.Allocator,
    trust_arg_opt: ?[]const u8,
    require_signed: bool,
) !?[api.MISSION_PUBKEY_LEN]u8 {
    const src: []const u8 = if (trust_arg_opt) |ta|
        ta
    else if (require_signed and
        common.fileExistsPath(sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH))
        sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH
    else
        return null;
    const hex = try enroll.readHexArgOrFileAlloc(
        allocator,
        src,
        api.MISSION_PUBKEY_LEN * 2,
    );
    defer allocator.free(hex);
    var pk: [api.MISSION_PUBKEY_LEN]u8 = undefined;
    if (@import("../passkey.zig").hexToBytes(hex, &pk) == null) {
        return error.InvalidPrincipalPubkey;
    }
    return pk;
}

/// Validates a Swarm Appliance directory (`charter.toml` + `swarm.toml` +
/// prompts + skills + startup scripts), checking ML-DSA-87 & SHA-384 against
/// any pinned Principal pubkey (`--trust-principal` or
/// `/etc/diosix/principal.pub`; DSX-107).
pub fn validateApplianceDirWithTrust(
    allocator: std.mem.Allocator,
    dir_path: []const u8,
    require_signed: bool,
    trust_principal_opt: ?[]const u8,
    json_mode: bool,
) !void {
    var bundle = try charter.bundle.readBundleDirectoryOnce(
        allocator,
        dir_path,
    );
    defer bundle.deinit(allocator);

    const parsed = try allocator.create(charter.ParsedCharter);
    defer allocator.destroy(parsed);
    try charter.parseCharterTomlInto(bundle.charter_bytes, parsed);

    const pinned_pk = try loadPinnedPrincipalPubkey(
        allocator,
        trust_principal_opt,
        require_signed,
    );
    const pk_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pinned_pk) |*pk| pk else null;

    const is_signed = parsed.hasPrincipalPubkey();
    if (require_signed or is_signed or pk_ptr != null) {
        try charter.bundle.verifyBundleInMemoryInto(&bundle, pk_ptr, parsed);
    }

    const sw_file = bundle.findFile("swarm.toml") orelse
        return error.MissingSwarmToml;
    const sw_cfg = try allocator.create(spec.SwarmApplianceConfig);
    defer allocator.destroy(sw_cfg);
    try spec.parseSwarmTomlInto(sw_file.bytes, sw_cfg);
    try spec.validateApplianceBundle(&bundle, parsed, sw_cfg);

    if (json_mode) {
        const s_esc = try common.escapeJsonAlloc(allocator, sw_cfg.name());
        defer allocator.free(s_esc);
        const c_esc = try common.escapeJsonAlloc(allocator, parsed.id());
        defer allocator.free(c_esc);
        common.printFmt(
            "{{\"status\":\"valid\",\"swarm\":\"{s}\"," ++
                "\"charter_id\":\"{s}\",\"version\":{d}," ++
                "\"signed\":{},\"stewards\":{d},\"units\":{d}," ++
                "\"bundle_files\":{d}}}\n",
            .{
                s_esc,
                c_esc,
                parsed.version,
                is_signed,
                sw_cfg.steward_count,
                parsed.unit_count,
                bundle.files.items.len + 1,
            },
        );
    } else {
        common.printFmt(
            "✓ Validated Swarm Appliance '{s}' (charter={s} v{d}, " ++
                "signed={}, {d} stewards, {d} units, {d} bundle files).\n",
            .{
                sw_cfg.name(),
                parsed.id(),
                parsed.version,
                is_signed,
                sw_cfg.steward_count,
                parsed.unit_count,
                bundle.files.items.len + 1,
            },
        );
    }
}

pub fn cmdValidateAppliance(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_in: bool,
) void {
    var bundle_dir: []const u8 = sysconfig.MISSION_BUNDLE_DIR;
    var req_sig = false;
    var trust_principal: ?[]const u8 = null;
    var json_f = json_in;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(ValidateOpt, s) orelse {
            if (std.mem.startsWith(u8, s, "-")) {
                common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                return common.failExit();
            }
            if (std.mem.eql(u8, bundle_dir, sysconfig.MISSION_BUNDLE_DIR)) {
                bundle_dir = s;
            }
            continue;
        };
        switch (opt) {
            .@"--bundle", .@"-b" => {
                if (i + 1 >= args.len) {
                    common.printFmt("Error: {s} requires a dir.\n", .{s});
                    return common.failExit();
                }
                i += 1;
                bundle_dir = std.mem.span(args[i]);
            },
            .@"--require-signed" => req_sig = true,
            .@"--trust-principal" => {
                if (i + 1 >= args.len) {
                    common.printStr(
                        "Error: --trust-principal requires hex or file.\n",
                    );
                    return common.failExit();
                }
                i += 1;
                trust_principal = std.mem.span(args[i]);
            },
            .@"--json", .@"-j" => json_f = true,
        }
    }

    validateApplianceDirWithTrust(
        allocator,
        bundle_dir,
        req_sig,
        trust_principal,
        json_f,
    ) catch |e| {
        common.printApiError("Validate Swarm Appliance", e);
        common.failExit();
    };
}

test "swarm/appliance: validates unsigned and signed appliance directories" {
    std.testing.refAllDecls(@This());
    _ = spec;
    _ = quota;
    _ = bootstrap;
    _ = guest;
    const t = std.testing;
    const dir = ".zig-cache/test-validate-appliance";
    charter.bundle.unlinkTree(dir);
    defer charter.bundle.unlinkTree(dir);

    common.ensureDirRecursive(dir ++ "/prompts/stewards");
    common.ensureDirRecursive(dir ++ "/skills/mesh-ops");
    common.ensureDirRecursive(dir ++ "/startup/stewards");
    try common.writeFile(
        dir ++ "/charter.toml",
        "[charter]\nid=\"v-mesh\"\nversion=1\n" ++
            "quorum={ required = 1, total = 1 }\n" ++
            "[invariants]\nmin_stewards=1\n[[units]]\nid=\"api\"\n",
    );
    try common.writeFile(
        dir ++ "/swarm.toml",
        "[swarm]\nname=\"v-mesh\"\n[[stewards]]\nid=\"ops-steward\"\n" ++
            "skills=\"mesh-ops\"\n" ++
            "startup=\"startup/stewards/ops-steward.sh\"\n",
    );
    try common.writeFile(dir ++ "/prompts/root.md", "Root prompt\n");
    try common.writeFile(
        dir ++ "/prompts/stewards/ops-steward.md",
        "Ops prompt\n",
    );
    try common.writeFile(
        dir ++ "/startup/stewards/ops-steward.sh",
        "#!/bin/sh\necho ok\n",
    );
    try common.writeFile(
        dir ++ "/skills/mesh-ops/SKILL.md",
        "---\nname: mesh-ops\ndescription: Mesh ops.\n---\nCheck health.\n",
    );

    try validateApplianceDirWithTrust(t.allocator, dir, false, null, false);
    try t.expectError(
        error.InvalidBundleSignature,
        validateApplianceDirWithTrust(t.allocator, dir, true, null, false),
    );

    // DSX-107: pinned --trust-principal rejects wrong key, accepts real key.
    const k1_priv = ".zig-cache/test-app-k1.key";
    const k1_pub = ".zig-cache/test-app-k1.pub";
    const k2_priv = ".zig-cache/test-app-k2.key";
    const k2_pub = ".zig-cache/test-app-k2.pub";
    defer {
        _ = linux.unlink(k1_priv);
        _ = linux.unlink(k1_pub);
        _ = linux.unlink(k2_priv);
        _ = linux.unlink(k2_pub);
    }
    _ = try charter_crypto.generatePrincipalKeypair(k1_priv, k1_pub);
    _ = try charter_crypto.generatePrincipalKeypair(k2_priv, k2_pub);
    _ = try charter.bundle.signBundleDir(t.allocator, dir, k1_priv, null);
    try validateApplianceDirWithTrust(t.allocator, dir, true, k1_pub, false);
    try t.expectError(
        error.InvalidBundleSignature,
        validateApplianceDirWithTrust(t.allocator, dir, true, k2_pub, false),
    );

    // DSX-107: signed 0-steward bundle fails if min_stewards > 0.
    try common.writeFile(dir ++ "/swarm.toml", "[swarm]\nname=\"v-mesh\"\n");
    _ = try charter.bundle.signBundleDir(t.allocator, dir, k1_priv, null);
    try t.expectError(
        error.StewardQuorumCountMismatch,
        validateApplianceDirWithTrust(t.allocator, dir, true, k1_pub, false),
    );
}
