// Child Manifest Staging Validation & Parent Ceiling Enforcement (DSX-091).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const manifest = @import("../manifest.zig");
const net = @import("../net.zig");
const net_http = @import("../net/http.zig");
const pkg_policy = @import("../pkg/policy.zig");

fn netModeRank(mode: net.NetMode) u8 {
    return switch (mode) {
        .none => 0,
        .local => 1,
        .wan => 2,
        .router => 3,
    };
}

/// Validates `# diosix-*` directives, child TOML syntax, and monotonic
/// parent network/package/leaf ceilings before `dsx manifest set` stages
/// a manifest into M-mode (DSX-091).
pub fn validateStagedChildManifestWithParent(
    allocator: std.mem.Allocator,
    content: []const u8,
    parent_manifest_opt: ?[]const u8,
) !void {
    if (common.trimWhitespace(content).len == 0) return error.EmptyManifest;
    var has_vm_sec = false;
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_l| {
        const line = common.trimWhitespace(raw_l);
        if (std.mem.eql(u8, line, "[vm]")) has_vm_sec = true;
        if (std.mem.startsWith(u8, line, "# diosix-")) {
            for (line) |c| {
                if (c < 0x20 or c == 0x7f) return error.InvalidManifestHeader;
            }
            if (std.mem.startsWith(u8, line, "# diosix-net-mode:")) {
                const v = common.trimWhitespace(
                    line["# diosix-net-mode:".len..],
                );
                if (net.parseNetMode(v) == null) return error.InvalidNetMode;
            }
        }
    }
    if (!has_vm_sec) return error.MissingVmSection;

    var child = try manifest.parseChildManifest(allocator, content);
    defer child.deinit();
    try manifest.validateChildManifest(&child);
    if (!common.isSafeTomlBasicStr(child.name)) {
        return error.InvalidManifestField;
    }

    if (parent_manifest_opt) |self_raw| {
        if (pkg_policy.isLeafManifest(self_raw) and
            !pkg_policy.isLeafManifest(content))
        {
            return error.ExceedsParentCeiling;
        }
        const self_net = net.extractManifestNetPolicy(self_raw);
        const req_net = net.extractManifestNetPolicy(content);
        if (netModeRank(req_net.mode) > netModeRank(self_net.mode)) {
            return error.ExceedsParentNetCeiling;
        }
        var self_pol = try pkg_policy.parsePolicy(allocator, self_raw);
        defer self_pol.deinit(allocator);
        var req_pol = try pkg_policy.parsePolicy(allocator, content);
        defer req_pol.deinit(allocator);
        if (!pkg_policy.isWithinParentCeiling(
            &self_pol,
            req_pol.allow_all,
            req_pol.allow.items,
            req_pol.deny.items,
        )) {
            return error.ExceedsParentPkgCeiling;
        }
    }
}

pub fn validateStagedChildManifest(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    content: []const u8,
) !void {
    if (net_http.isHasParent(client)) {
        const mbuf = try allocator.alloc(u8, common.MAX_MANIFEST_SIZE);
        defer allocator.free(mbuf);
        const mlen = client.getManifest(common.CID_SELF, mbuf) catch
            return error.ParentManifestUnavailable;
        return validateStagedChildManifestWithParent(
            allocator,
            content,
            mbuf[0..mlen],
        );
    }
    return validateStagedChildManifestWithParent(allocator, content, null);
}

test "manifest/stage: DSX-091 validates TOML and enforces parent ceilings" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a = t.allocator;

    // Raw garbage without [vm] section is rejected.
    try t.expectError(
        error.MissingVmSection,
        validateStagedChildManifestWithParent(a, "not toml at all", null),
    );
    // Invalid net mode is rejected.
    try t.expectError(
        error.InvalidNetMode,
        validateStagedChildManifestWithParent(
            a,
            "# diosix-net-mode: bogus\n[vm]\nname = \"w1\"\n",
            null,
        ),
    );
    // Parent with local net + restricted pkg allowlist blocks wan and *.
    const parent_m =
        "# diosix-net-mode: local\n" ++
        "# diosix-pkg-allow: curl,jq\n" ++
        "# diosix-pkg-deny: openssh\n" ++
        "[vm]\nname = \"steward-1\"\n";
    try t.expectError(
        error.ExceedsParentNetCeiling,
        validateStagedChildManifestWithParent(
            a,
            "# diosix-net-mode: wan\n# diosix-pkg-allow: curl\n" ++
                "[vm]\nname = \"w1\"\n",
            parent_m,
        ),
    );
    try t.expectError(
        error.ExceedsParentPkgCeiling,
        validateStagedChildManifestWithParent(
            a,
            "# diosix-net-mode: local\n# diosix-pkg-allow: *\n" ++
                "[vm]\nname = \"w1\"\n",
            parent_m,
        ),
    );
    // Valid attenuated child passes.
    try validateStagedChildManifestWithParent(
        a,
        "# diosix-net-mode: local\n# diosix-pkg-allow: curl\n" ++
            "# diosix-pkg-deny: openssh\n[vm]\nname = \"w1\"\n",
        parent_m,
    );
}
