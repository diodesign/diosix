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
const ssh = @import("../ssh.zig");

const AllowedStageDirective = enum {
    @"# diosix-net-mode:",
    @"# diosix-net-ip:",
    @"# diosix-pkg-allow:",
    @"# diosix-pkg-deny:",
    @"# diosix-leaf:",
};

const PARENT_MANAGED_PREFIXES = [_][]const u8{
    "# diosix-parent-maint-token:",
    "# diosix-agent-wipe-ts:",
    "# diosix-wipe-ts:",
    "# diosix-net-upstream-cid:",
    "# diosix-agent-mode:",
    "# diosix-llm-max-tokens:",
    "# diosix-llm-max-cost-micros:",
    "# diosix-llm-max-thinking:",
    "# diosix-llm-rpm:",
    "# diosix-llm-tpm:",
    "# diosix-clone-id:",
    "# diosix-clone-seed:",
    "# diosix-vm-role:",
};

fn isParentManagedDirective(line: []const u8) bool {
    for (PARENT_MANAGED_PREFIXES) |pfx| {
        if (std.mem.startsWith(u8, line, pfx)) return true;
    }
    return false;
}

fn validateStageDirectiveLine(line: []const u8) !void {
    for (line) |c| {
        if (c < 0x20 or c == 0x7f) return error.InvalidManifestHeader;
    }
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse
        return error.DisallowedManifestHeader;
    const key = line[0 .. colon + 1];
    const val = common.trimWhitespace(line[colon + 1 ..]);
    const dir = std.meta.stringToEnum(AllowedStageDirective, key) orelse
        return error.DisallowedManifestHeader;
    switch (dir) {
        .@"# diosix-net-mode:" => {
            if (net.parseNetMode(val) == null) return error.InvalidNetMode;
        },
        .@"# diosix-net-ip:" => {
            if (ssh.parseIpv4(val) == null) return error.InvalidManifestHeader;
        },
        .@"# diosix-pkg-allow:" => {
            if (!pkg_policy.isValidPkgListCsv(val, true)) {
                return error.InvalidPackageList;
            }
        },
        .@"# diosix-pkg-deny:" => {
            if (!pkg_policy.isValidPkgListCsv(val, false)) {
                return error.InvalidPackageList;
            }
        },
        .@"# diosix-leaf:" => {
            if (!std.mem.eql(u8, val, "true") and
                !std.mem.eql(u8, val, "false"))
            {
                return error.InvalidManifestHeader;
            }
        },
    }
}

/// Preserves parent-managed security headers (canary tokens, wipe timestamps,
/// upstream router CID, LLM budgets, agent mode, clone identity) from an
/// existing child manifest when `dsx manifest set` updates it (`GAP-085`).
pub fn preserveParentManagedHeadersAlloc(
    allocator: std.mem.Allocator,
    existing_child: []const u8,
    staged_content: []const u8,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    var it = std.mem.splitScalar(u8, existing_child, '\n');
    while (it.next()) |raw_l| {
        const line = common.trimWhitespace(raw_l);
        if (!isParentManagedDirective(line)) continue;
        try out.appendSlice(allocator, line);
        try out.append(allocator, '\n');
    }
    try out.appendSlice(allocator, staged_content);
    if (out.items.len > common.MAX_MANIFEST_SIZE) {
        return error.ManifestTooLarge;
    }
    return out.toOwnedSlice(allocator);
}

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
            try validateStageDirectiveLine(line);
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
    // GAP-085: omitting parent-denied package fails (transitive APK bypass).
    try t.expectError(
        error.ExceedsParentPkgCeiling,
        validateStagedChildManifestWithParent(
            a,
            "# diosix-net-mode: local\n# diosix-pkg-allow: curl\n" ++
                "[vm]\nname = \"w1\"\n",
            parent_m,
        ),
    );
    // GAP-085: disallowed/parent-managed directives & bad pkg CSV rejected.
    try t.expectError(
        error.DisallowedManifestHeader,
        validateStagedChildManifestWithParent(
            a,
            "# diosix-agent-mode: root\n[vm]\nname = \"w1\"\n",
            null,
        ),
    );
    try t.expectError(
        error.DisallowedManifestHeader,
        validateStagedChildManifestWithParent(
            a,
            "# diosix-llm-max-tokens: 999999\n[vm]\nname = \"w1\"\n",
            null,
        ),
    );
    try t.expectError(
        error.InvalidPackageList,
        validateStagedChildManifestWithParent(
            a,
            "# diosix-pkg-allow: bad;pkg\n[vm]\nname = \"w1\"\n",
            null,
        ),
    );
    const preserved = try preserveParentManagedHeadersAlloc(
        a,
        "# diosix-parent-maint-token: sk-dsx-maint-v1-0002-00\n" ++
            "# diosix-net-upstream-cid: 3\n# diosix-net-mode: local\n[vm]\n",
        "# diosix-net-mode: none\n[vm]\nname = \"w1\"\n",
    );
    defer a.free(preserved);
    try t.expect(
        std.mem.indexOf(u8, preserved, "# diosix-parent-maint-token:") != null,
    );
    try t.expect(
        std.mem.indexOf(u8, preserved, "# diosix-net-upstream-cid: 3") != null,
    );
}
