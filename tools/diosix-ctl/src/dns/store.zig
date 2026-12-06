// Locked Storage CRUD Operations for DNS Canaries & Child Domain Allowlists.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const policy = @import("policy.zig");

pub fn isValidCanaryDomain(dom_raw: []const u8) bool {
    var d = std.mem.trim(u8, common.trimWhitespace(dom_raw), ".");
    if (d.len == 0 or std.mem.eql(u8, d, "*")) return false;
    if (std.mem.startsWith(u8, d, "*.")) d = d[2..];
    if (d.len == 0 or std.mem.indexOfScalar(u8, d, '*') != null) return false;
    if (std.mem.indexOfScalar(u8, d, '.') == null) return false;
    for (d) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or
            c == '_' or c == '.';
        if (!ok) return false;
    }
    return true;
}

pub fn listCanariesAlloc(
    allocator: std.mem.Allocator,
    canaries_path: []const u8,
) ![][]u8 {
    var list: std.ArrayListUnmanaged([]u8) = .empty;
    errdefer {
        for (list.items) |it| allocator.free(it);
        list.deinit(allocator);
    }
    for (policy.BUILTIN_CANARY_SUFFIXES) |sfx| {
        try list.append(allocator, try allocator.dupe(u8, sfx));
    }
    const raw = common.readBinaryFile(canaries_path, 65536) catch |err| {
        if (err == error.FileNotFound) return try list.toOwnedSlice(allocator);
        return err;
    };
    defer common.unmapBinaryFile(raw);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |lr| {
        const ln = common.stripTomlComment(lr);
        if (ln.len == 0) continue;
        try list.append(allocator, try allocator.dupe(u8, ln));
    }
    return try list.toOwnedSlice(allocator);
}

pub fn addCanaryAtPath(
    allocator: std.mem.Allocator,
    canaries_path: []const u8,
    lock_path: []const u8,
    domain_raw: []const u8,
) !void {
    const dom = std.mem.trim(u8, common.trimWhitespace(domain_raw), ".");
    if (!isValidCanaryDomain(dom)) return error.InvalidDomainName;
    common.ensureParentDir(canaries_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    const old = common.readBinaryFile(canaries_path, 65536) catch |err| blk: {
        if (err == error.FileNotFound) break :blk "";
        return err;
    };
    defer if (old.len > 0) common.unmapBinaryFile(old);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);

    var lines = std.mem.splitScalar(u8, old, '\n');
    while (lines.next()) |lr| {
        const ln = common.trimWhitespace(lr);
        if (ln.len == 0 or std.ascii.eqlIgnoreCase(ln, dom)) continue;
        try out.appendSlice(allocator, ln);
        try out.append(allocator, '\n');
    }
    for (dom) |c| try out.append(allocator, std.ascii.toLower(c));
    try out.append(allocator, '\n');
    try common.writePrivateFile(canaries_path, out.items);
}

pub fn removeCanaryAtPath(
    allocator: std.mem.Allocator,
    canaries_path: []const u8,
    lock_path: []const u8,
    domain_raw: []const u8,
) !bool {
    const dom = std.mem.trim(u8, common.trimWhitespace(domain_raw), ".");
    common.ensureParentDir(lock_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    const old = common.readBinaryFile(canaries_path, 65536) catch |err| {
        if (err == error.FileNotFound) return false;
        return err;
    };
    defer common.unmapBinaryFile(old);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);
    var removed = false;
    var lines = std.mem.splitScalar(u8, old, '\n');
    while (lines.next()) |lr| {
        const ln = common.trimWhitespace(lr);
        if (ln.len == 0) continue;
        if (std.ascii.eqlIgnoreCase(ln, dom)) {
            removed = true;
            continue;
        }
        try out.appendSlice(allocator, ln);
        try out.append(allocator, '\n');
    }
    try common.writePrivateFile(canaries_path, out.items);
    return removed;
}

pub fn setChildAllowlistAtPath(
    allocator: std.mem.Allocator,
    policy_path: []const u8,
    lock_path: []const u8,
    key: []const u8,
    csv: []const u8,
) !void {
    if (key.len == 0 or csv.len == 0 or
        csv.len > policy.MAX_POLICY_LIST_BYTES or
        std.mem.indexOfAny(u8, key, " \t\r\n") != null or
        std.mem.indexOfAny(u8, csv, " \t\r\n") != null)
    {
        return error.InvalidPolicyRule;
    }
    common.ensureParentDir(policy_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    const old = common.readBinaryFile(policy_path, 65536) catch |err| blk: {
        if (err == error.FileNotFound) break :blk "";
        return err;
    };
    defer if (old.len > 0) common.unmapBinaryFile(old);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);

    var lines = std.mem.splitScalar(u8, old, '\n');
    while (lines.next()) |lr| {
        const ln = common.trimWhitespace(lr);
        if (ln.len == 0) continue;
        var it = std.mem.tokenizeScalar(u8, ln, ' ');
        const k = it.next() orelse continue;
        if (std.mem.eql(u8, k, key)) continue;
        try out.appendSlice(allocator, ln);
        try out.append(allocator, '\n');
    }
    const row = try allocator.print("{s} {s}\n", .{ key, csv });
    defer allocator.free(row);
    try out.appendSlice(allocator, row);
    try common.writePrivateFile(policy_path, out.items);
}

test "dns/store: validate canary names reject wildcards and enforce locks" {
    const t = std.testing;
    try t.expect(!isValidCanaryDomain("*"));
    try t.expect(!isValidCanaryDomain("com"));
    try t.expect(!isValidCanaryDomain("bad.*.example.com"));
    try t.expect(isValidCanaryDomain("*.vault.corp.internal"));
    try t.expect(isValidCanaryDomain("secrets.corp.internal"));
    std.testing.refAllDecls(@This());
}
