// Child VM APK Allow/Deny ACL Mutation Helpers (`dsx pkg allow|deny`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../api.zig");
const common = @import("../common.zig");
const restart_state = @import("../vm/restart/state.zig");
const pkg_policy = @import("policy.zig");

pub fn resolveChildTargetCid(target: []const u8) ?usize {
    const parsed = std.fmt.parseInt(usize, target, 10) catch 0;
    if (common.readBinaryFile(
        common.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |raw| {
        defer common.unmapBinaryFile(raw);
        var it = common.GuestRegistryIter.init(raw);
        while (it.next()) |entry| {
            if (common.matchTarget(target, parsed, entry.cid, entry.name)) {
                return entry.cid;
            }
        }
    } else |_| {}
    if (parsed >= common.CID_FIRST_CHILD) return parsed;
    return null;
}

fn persistPkgSidecar(
    alloc: std.mem.Allocator,
    cid: usize,
    allow_csv: ?[]const u8,
    deny_csv: ?[]const u8,
) void {
    if (builtin.is_test or cid < common.CID_FIRST_CHILD) return;
    var b: [common.MAX_PATH_LEN]u8 = undefined;
    const sp = restart_state.sidecarPath(cid, &b) orelse return;
    restart_state.patchSidecarAtPath(
        alloc,
        sp,
        .{ .pkg_allow = allow_csv, .pkg_deny = deny_csv },
    ) catch {};
}

pub fn cmdAllow(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    if (args.len < 3) {
        common.printStr("Usage: dsx pkg allow <vm|cid> <*|none|pkg1,pkg2>\n");
        return error.PkgCliFailed;
    }
    const target = std.mem.span(args[1]);
    const csv = common.trimWhitespace(std.mem.span(args[2]));
    const cid = resolveChildTargetCid(target) orelse {
        common.printFmt("Error: Unknown child VM '{s}'.\n", .{target});
        return error.PkgCliFailed;
    };
    if (!pkg_policy.isValidPkgListCsv(csv, true)) {
        common.printFmt("Error: Invalid package list '{s}'.\n", .{csv});
        return error.PkgCliFailed;
    }

    var req_allow: std.ArrayList([]const u8) = .empty;
    defer {
        for (req_allow.items) |it| allocator.free(it);
        req_allow.deinit(allocator);
    }
    const req_allow_all = std.mem.eql(u8, csv, "*");
    if (!req_allow_all) {
        try pkg_policy.parseCsvIntoList(allocator, csv, &req_allow);
    }

    var self_pol = pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        common.CID_SELF,
    ) catch |err| {
        common.printApiError("Read own policy", err);
        return error.PkgCliFailed;
    };
    defer self_pol.deinit(allocator);
    var child_pol = pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        cid,
    ) catch |err| {
        common.printApiError("Read child policy", err);
        return error.PkgCliFailed;
    };
    defer child_pol.deinit(allocator);

    var filtered_deny: std.ArrayList([]const u8) = .empty;
    defer {
        for (filtered_deny.items) |it| allocator.free(it);
        filtered_deny.deinit(allocator);
    }
    for (child_pol.deny.items) |d| {
        if (!pkg_policy.containsPkg(req_allow.items, d)) {
            const cpy = try allocator.dupe(u8, d);
            errdefer allocator.free(cpy);
            try filtered_deny.append(allocator, cpy);
        }
    }
    const eff_deny = try pkg_policy.mergeDenyCsv(
        allocator,
        self_pol.deny.items,
        filtered_deny.items,
    );
    defer allocator.free(eff_deny);

    var deny_check: std.ArrayList([]const u8) = .empty;
    defer {
        for (deny_check.items) |it| allocator.free(it);
        deny_check.deinit(allocator);
    }
    try pkg_policy.parseCsvIntoList(allocator, eff_deny, &deny_check);

    if (!pkg_policy.isWithinParentCeiling(
        &self_pol,
        req_allow_all,
        req_allow.items,
        deny_check.items,
    )) {
        common.printStr(
            "Error: Requested allow list exceeds parent's own " ++
                "package ceiling.\n",
        );
        return error.PkgCliFailed;
    }

    pkg_policy.updateChildPkgHeaders(
        allocator,
        client,
        cid,
        csv,
        eff_deny,
    ) catch |err| {
        common.printApiError("Update child package policy", err);
        return error.PkgCliFailed;
    };
    persistPkgSidecar(allocator, cid, csv, eff_deny);
    common.printFmt("✓ Child CID {d} package allowlist set to '{s}'.\n", .{
        cid, csv,
    });
}

pub fn cmdDeny(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    if (args.len < 3) {
        common.printStr("Usage: dsx pkg deny <vm|cid> <none|pkg1,pkg2>\n");
        return error.PkgCliFailed;
    }
    const target = std.mem.span(args[1]);
    const csv = common.trimWhitespace(std.mem.span(args[2]));
    const cid = resolveChildTargetCid(target) orelse {
        common.printFmt("Error: Unknown child VM '{s}'.\n", .{target});
        return error.PkgCliFailed;
    };
    if (!pkg_policy.isValidPkgListCsv(csv, false)) {
        common.printFmt("Error: Invalid deny package list '{s}'.\n", .{csv});
        return error.PkgCliFailed;
    }

    var self_pol = pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        common.CID_SELF,
    ) catch |err| {
        common.printApiError("Read own policy", err);
        return error.PkgCliFailed;
    };
    defer self_pol.deinit(allocator);
    var req_deny: std.ArrayList([]const u8) = .empty;
    defer {
        for (req_deny.items) |it| allocator.free(it);
        req_deny.deinit(allocator);
    }
    try pkg_policy.parseCsvIntoList(allocator, csv, &req_deny);

    const merged = try pkg_policy.mergeDenyCsv(
        allocator,
        self_pol.deny.items,
        req_deny.items,
    );
    defer allocator.free(merged);

    pkg_policy.updateChildPkgHeaders(
        allocator,
        client,
        cid,
        null,
        merged,
    ) catch |err| {
        common.printApiError("Update child deny policy", err);
        return error.PkgCliFailed;
    };
    persistPkgSidecar(allocator, cid, null, merged);
    common.printFmt("✓ Child CID {d} package denylist set to '{s}'.\n", .{
        cid, merged,
    });
}

test "pkg/acl: resolves child CIDs and rejects invalid target" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(?usize, 3), resolveChildTargetCid("3"));
    try std.testing.expect(resolveChildTargetCid("1") == null);
    try std.testing.expect(resolveChildTargetCid("0") == null);
}
