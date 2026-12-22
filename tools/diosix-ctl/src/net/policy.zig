// Diosix Network Policy Types, Manifest Parsing & Route Target Validation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const manifest = @import("../manifest.zig");

const CID_FIRST_CHILD = common.CID_FIRST_CHILD;
const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const GUEST_REGISTRY_PATH = common.GUEST_REGISTRY_PATH;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;
const matchTarget = common.matchTarget;

pub const NetMode = enum {
    none,
    local,
    wan,
    router,

    pub fn asStr(self: NetMode) []const u8 {
        return switch (self) {
            .none => "none",
            .local => "local",
            .wan => "wan",
            .router => "router",
        };
    }
};

const NetModeAlias = enum {
    none,
    isolated,
    airgap,
    off,
    local,
    host,
    internal,
    wan,
    internet,
    external,
    router,
    gateway,
    filter,
};

pub fn parseNetMode(str: []const u8) ?NetMode {
    const alias = std.meta.stringToEnum(NetModeAlias, str) orelse return null;
    return switch (alias) {
        .none, .isolated, .airgap, .off => .none,
        .local, .host, .internal => .local,
        .wan, .internet, .external => .wan,
        .router, .gateway, .filter => .router,
    };
}

const IsolatedDomain = enum {
    @"vault-domain",
    vault,
};

pub fn inferDomainNetMode(dom: manifest.DomainSpec) NetMode {
    for (dom.provides.items) |offer| {
        if (std.mem.startsWith(u8, offer.service, "net.")) return .router;
    }
    for (dom.routes.items) |route| {
        if (std.mem.startsWith(u8, route.require_pattern, "net.")) return .wan;
    }
    if (std.meta.stringToEnum(IsolatedDomain, dom.name) != null) {
        return .none;
    }
    return .local;
}

pub const NetPolicyState = struct {
    mode: NetMode = .local,
    upstream_cid: usize = 0,
};

pub fn extractManifestNetPolicy(content: []const u8) NetPolicyState {
    var state = NetPolicyState{};
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (std.mem.startsWith(u8, line, "# diosix-net-mode:")) {
            const val = common.trimWhitespace(line["# diosix-net-mode:".len..]);
            if (parseNetMode(val)) |m| state.mode = m;
        } else if (std.mem.startsWith(u8, line, "# diosix-net-upstream-cid:")) {
            const val = common.trimWhitespace(
                line["# diosix-net-upstream-cid:".len..],
            );
            state.upstream_cid = std.fmt.parseInt(usize, val, 10) catch 0;
        }
    }
    return state;
}

const ParentViaAlias = enum {
    parent,
    root,
    @"0",
    @"1",
};

pub const RouteOption = enum {
    @"--via",
};

pub const RouteParseError = error{
    MissingViaTarget,
    MissingViaValue,
    UnknownOption,
    UnexpectedArgument,
};

/// Parses the `--via <vm|parent>` arguments after `dsx net route <vm>`.
/// Rejects missing `--via` values, empty strings, and unknown `-*` flags.
pub fn parseRouteViaArg(
    args: []const [*:0]const u8,
) RouteParseError![]const u8 {
    if (args.len == 0) return error.MissingViaTarget;
    var via_str: ?[]const u8 = null;
    var idx: usize = 0;
    while (idx < args.len) : (idx += 1) {
        const s = std.mem.span(args[idx]);
        if (std.meta.stringToEnum(RouteOption, s) != null) {
            if (idx + 1 >= args.len) return error.MissingViaValue;
            idx += 1;
            const v = std.mem.span(args[idx]);
            if (v.len == 0 or std.mem.startsWith(u8, v, "-")) {
                return error.MissingViaValue;
            }
            if (via_str != null) return error.UnexpectedArgument;
            via_str = v;
        } else if (std.mem.startsWith(u8, s, "-")) {
            return error.UnknownOption;
        } else {
            if (s.len == 0) return error.MissingViaValue;
            if (via_str != null) return error.UnexpectedArgument;
            via_str = s;
        }
    }
    return via_str orelse error.MissingViaTarget;
}

pub fn isActiveRouterVmAtPath(registry_path: []const u8, cid: usize) bool {
    if (cid < CID_FIRST_CHILD) return false;
    const content = readBinaryFile(registry_path, MAX_MANIFEST_SIZE) catch
        return false;
    defer unmapBinaryFile(content);
    var iter = common.GuestRegistryIter.init(content);
    while (iter.next()) |entry| {
        if (entry.cid == cid and
            std.mem.eql(u8, entry.status, "running") and
            std.mem.eql(u8, entry.net_mode, "router"))
        {
            return true;
        }
    }
    return false;
}

pub fn resolveUpstreamCidAtPath(
    registry_path: []const u8,
    via_str: []const u8,
) ?usize {
    if (via_str.len == 0) return null;
    if (std.meta.stringToEnum(ParentViaAlias, via_str) != null) return 0;
    const parsed_cid = std.fmt.parseInt(usize, via_str, 10) catch 0;
    const content = readBinaryFile(registry_path, MAX_MANIFEST_SIZE) catch
        return null;
    defer unmapBinaryFile(content);
    var iter = common.GuestRegistryIter.init(content);
    while (iter.next()) |entry| {
        if (matchTarget(via_str, parsed_cid, entry.cid, entry.name)) {
            if (std.mem.eql(u8, entry.status, "running") and
                std.mem.eql(u8, entry.net_mode, "router"))
            {
                return entry.cid;
            }
            return null;
        }
    }
    return null;
}

pub fn resolveUpstreamCid(via_str: []const u8) ?usize {
    return resolveUpstreamCidAtPath(GUEST_REGISTRY_PATH, via_str);
}

pub fn isModeWithinSelfCeiling(parent_mode: NetMode, req_mode: NetMode) bool {
    return switch (parent_mode) {
        .none => req_mode == .none,
        .local => req_mode == .none or req_mode == .local,
        .wan, .router => true,
    };
}

test "net/policy: GAP-061 route arg parsing & active router verification" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const linux = std.os.linux;

    const a_missing = [_][*:0]const u8{"--via"};
    try t.expectError(error.MissingViaValue, parseRouteViaArg(&a_missing));

    const a_empty = [_][*:0]const u8{ "--via", "" };
    try t.expectError(error.MissingViaValue, parseRouteViaArg(&a_empty));

    const a_unk = [_][*:0]const u8{"--bogus"};
    try t.expectError(error.UnknownOption, parseRouteViaArg(&a_unk));

    const a_flag_val = [_][*:0]const u8{ "--via", "--bogus" };
    try t.expectError(error.MissingViaValue, parseRouteViaArg(&a_flag_val));

    const a_ok = [_][*:0]const u8{ "--via", "fw-router" };
    try t.expectEqualStrings("fw-router", try parseRouteViaArg(&a_ok));

    const a_pos = [_][*:0]const u8{"parent"};
    try t.expectEqualStrings("parent", try parseRouteViaArg(&a_pos));

    const reg_p = "/tmp/diosix-net-pol-test.toml";
    try common.writePrivateFile(
        reg_p,
        "[[guest]]\ncid = 2\nname = \"fw-router\"\nstatus = \"running\"\n" ++
            "net_mode = \"router\"\n\n" ++
            "[[guest]]\ncid = 3\nname = \"worker\"\nstatus = \"running\"\n" ++
            "net_mode = \"wan\"\n\n" ++
            "[[guest]]\ncid = 4\nname = \"old-rtr\"\nstatus = \"stopped\"\n" ++
            "net_mode = \"router\"\n",
    );
    defer _ = linux.unlink(reg_p);

    try t.expectEqual(@as(?usize, null), resolveUpstreamCidAtPath(reg_p, ""));
    try t.expectEqual(@as(?usize, 0), resolveUpstreamCidAtPath(reg_p, "root"));
    try t.expectEqual(
        @as(?usize, 2),
        resolveUpstreamCidAtPath(reg_p, "fw-router"),
    );
    try t.expectEqual(@as(?usize, 2), resolveUpstreamCidAtPath(reg_p, "2"));
    try t.expectEqual(
        @as(?usize, null),
        resolveUpstreamCidAtPath(reg_p, "worker"),
    );
    try t.expectEqual(@as(?usize, null), resolveUpstreamCidAtPath(reg_p, "3"));
    try t.expectEqual(
        @as(?usize, null),
        resolveUpstreamCidAtPath(reg_p, "old-rtr"),
    );
    try t.expectEqual(@as(?usize, null), resolveUpstreamCidAtPath(reg_p, "99"));
    try t.expect(isActiveRouterVmAtPath(reg_p, 2));
    try t.expect(!isActiveRouterVmAtPath(reg_p, 3));
    try t.expect(!isActiveRouterVmAtPath(reg_p, 4));
}
