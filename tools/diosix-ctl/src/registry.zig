// Diosix Guest Registry Persistence (/run/diosix/guests.toml).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("common.zig");
const sysconfig = @import("sysconfig.zig");
const iter_mod = @import("registry/iter.zig");

pub const GUEST_REGISTRY_PATH = sysconfig.GUEST_REGISTRY_PATH;
pub const GuestRegistryKey = iter_mod.GuestRegistryKey;
pub const GuestSecurityFlags = iter_mod.GuestSecurityFlags;
pub const GuestRegistryEntry = iter_mod.GuestRegistryEntry;
pub const GuestRegistryIter = iter_mod.GuestRegistryIter;

pub fn isProtectedGuestEntry(e: GuestRegistryEntry) bool {
    return e.confidential or e.steward or e.standby_root or
        std.mem.eql(u8, e.trust, "trusted");
}

pub fn matchTarget(
    target_str: []const u8,
    target_cid: usize,
    entry_cid: usize,
    entry_name: []const u8,
) bool {
    if (target_cid > 0 and entry_cid == target_cid) return true;
    if (target_str.len == 0 or entry_name.len == 0) return false;
    return std.mem.eql(u8, target_str, entry_name);
}

/// Matches two disk paths by exact equality or `/` path-boundary basename so
/// `data.img` never falsely matches `user-data.img` (`GAP-056`).
pub fn diskPathsMatch(a: []const u8, b: []const u8) bool {
    if (a.len == 0 or b.len == 0) return false;
    if (std.mem.eql(u8, a, b)) return true;
    const base_a = if (std.mem.lastIndexOfScalar(u8, a, '/')) |s|
        a[s + 1 ..]
    else
        a;
    const base_b = if (std.mem.lastIndexOfScalar(u8, b, '/')) |s|
        b[s + 1 ..]
    else
        b;
    return base_a.len > 0 and std.mem.eql(u8, base_a, base_b) and
        (std.mem.indexOfScalar(u8, a, '/') == null or
            std.mem.indexOfScalar(u8, b, '/') == null);
}

pub fn findAttachedGuest(disk_path: []const u8, out_buf: []u8) []const u8 {
    const content = common.readBinaryFile(
        GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return "-";
    defer common.unmapBinaryFile(content);

    var iter = GuestRegistryIter.init(content);
    while (iter.next()) |entry| {
        if (entry.disk.len == 0) continue;
        if (diskPathsMatch(entry.disk, disk_path) and
            std.mem.eql(u8, entry.status, "running"))
        {
            // The registry mapping is released on return, so a name that
            // does not fit alongside the CID is copied into `out_buf`.
            return std.fmt.bufPrint(
                out_buf,
                "{s} (CID {d})",
                .{ entry.name, entry.cid },
            ) catch common.copyStr(out_buf, entry.name);
        }
    }
    return "-";
}

const REGISTRY_ENTRY_FMT =
    \\[[guest]]
    \\cid = {d}
    \\name = "{s}"
    \\image = "{s}"
    \\vcpus = {d}
    \\ram = "{s}"
    \\disk = "{s}"
    \\cdrom = "{s}"
    \\ip = "{s}"
    \\trust = "{s}"
    \\status = "{s}"
    \\confidential = {}
    \\steward = {}
    \\standby_root = {}
    \\leaf = {}
    \\net_mode = "{s}"
    \\upstream_cid = {d}
    \\
    \\
;

fn validateEntryStrings(
    name: []const u8,
    image: []const u8,
    ram: []const u8,
    disk: []const u8,
    cdrom: []const u8,
    ip: []const u8,
    trust: []const u8,
    status: []const u8,
    net_mode: []const u8,
) !void {
    const fields = [_][]const u8{
        name, image, ram, disk, cdrom, ip, trust, status, net_mode,
    };
    for (fields) |f| {
        if (!common.isSafeTomlBasicStr(f)) return error.InvalidRegistryField;
    }
}

fn formatRegistryEntryAlloc(
    allocator: std.mem.Allocator,
    cid: usize,
    name: []const u8,
    image: []const u8,
    vcpus: usize,
    ram: []const u8,
    disk: []const u8,
    cdrom: []const u8,
    ip: []const u8,
    trust: []const u8,
    status: []const u8,
    sec: GuestSecurityFlags,
) ![]u8 {
    try validateEntryStrings(
        name,
        image,
        ram,
        disk,
        cdrom,
        ip,
        trust,
        status,
        sec.net_mode,
    );
    return allocator.print(REGISTRY_ENTRY_FMT, .{
        cid,              name,
        image,            vcpus,
        ram,              disk,
        cdrom,            ip,
        trust,            status,
        sec.confidential, sec.steward,
        sec.standby_root, sec.leaf,
        sec.net_mode,     sec.upstream_cid,
    });
}

fn appendFormattedEntry(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    e: GuestRegistryEntry,
) !void {
    const entry = try formatRegistryEntryAlloc(
        allocator,
        e.cid,
        e.name,
        e.image,
        e.vcpus,
        e.ram,
        e.disk,
        e.cdrom,
        e.ip,
        e.trust,
        e.status,
        .{
            .confidential = e.confidential,
            .steward = e.steward,
            .standby_root = e.standby_root,
            .leaf = e.leaf,
            .net_mode = e.net_mode,
            .upstream_cid = e.upstream_cid,
        },
    );
    defer allocator.free(entry);
    try out.appendSlice(allocator, entry);
}

fn rewriteRegistryAtPath(
    allocator: std.mem.Allocator,
    reg_path: []const u8,
    lock_path: []const u8,
    skip_cid: ?usize,
    append_entry: ?GuestRegistryEntry,
) !void {
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    common.ensureParentDir(reg_path);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    const content = common.readBinaryFile(
        reg_path,
        common.MAX_MANIFEST_SIZE,
    ) catch |err| switch (err) {
        error.FileNotFound => &[_]u8{},
        else => return err,
    };
    defer if (content.len > 0) common.unmapBinaryFile(content);

    var iter = GuestRegistryIter.init(content);
    while (iter.next()) |e| {
        if (e.cid < common.CID_FIRST_CHILD) continue;
        if (skip_cid) |sc| {
            if (e.cid == sc) continue;
        }
        try appendFormattedEntry(allocator, &out, e);
    }
    if (append_entry) |ae| {
        try appendFormattedEntry(allocator, &out, ae);
    }
    try common.writeFile(reg_path, out.items);
}

pub fn removeGuestFromRegistry(target_cid: usize) void {
    rewriteRegistryAtPath(
        std.heap.page_allocator,
        GUEST_REGISTRY_PATH,
        sysconfig.GUESTS_LOCK_PATH,
        target_cid,
        null,
    ) catch |err| {
        common.printApiError("Update guest registry", err);
    };
}

pub fn updateGuestNetModeInRegistryAtPath(
    allocator: std.mem.Allocator,
    reg_path: []const u8,
    lock_path: []const u8,
    target_cid: usize,
    mode_str: []const u8,
    upstream_cid: usize,
) !void {
    if (!common.isSafeTomlBasicStr(mode_str)) {
        return error.InvalidRegistryField;
    }
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    const content = common.readBinaryFile(
        reg_path,
        common.MAX_MANIFEST_SIZE,
    ) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    defer common.unmapBinaryFile(content);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var updated = false;
    var iter = GuestRegistryIter.init(content);
    while (iter.next()) |raw_e| {
        if (raw_e.cid < common.CID_FIRST_CHILD) continue;
        var e = raw_e;
        if (e.cid == target_cid) {
            e.net_mode = mode_str;
            e.upstream_cid = upstream_cid;
            updated = true;
        }
        try appendFormattedEntry(allocator, &out, e);
    }
    if (updated) {
        try common.writeFile(reg_path, out.items);
    }
}

pub fn updateGuestNetModeInRegistry(
    allocator: std.mem.Allocator,
    target_cid: usize,
    mode_str: []const u8,
    upstream_cid: usize,
) void {
    updateGuestNetModeInRegistryAtPath(
        allocator,
        GUEST_REGISTRY_PATH,
        sysconfig.GUESTS_LOCK_PATH,
        target_cid,
        mode_str,
        upstream_cid,
    ) catch |err| {
        common.printApiError("Update guest network registry", err);
    };
}

pub fn saveGuestRegistry(
    cid: usize,
    name: []const u8,
    image: []const u8,
    vcpus: usize,
    ram: []const u8,
    disk: []const u8,
    cdrom: []const u8,
    ip: []const u8,
    trust: []const u8,
    status: []const u8,
    sec: GuestSecurityFlags,
) void {
    rewriteRegistryAtPath(
        std.heap.page_allocator,
        GUEST_REGISTRY_PATH,
        sysconfig.GUESTS_LOCK_PATH,
        cid,
        .{
            .cid = cid,
            .name = name,
            .image = image,
            .vcpus = vcpus,
            .ram = ram,
            .disk = disk,
            .cdrom = cdrom,
            .ip = ip,
            .trust = trust,
            .status = status,
            .confidential = sec.confidential,
            .steward = sec.steward,
            .standby_root = sec.standby_root,
            .leaf = sec.leaf,
            .net_mode = sec.net_mode,
            .upstream_cid = sec.upstream_cid,
        },
    ) catch |err| {
        common.printApiError("Save guest registry", err);
    };
}

const NAME_COL_WIDTH: usize = 20;
const NAME_PAD_SPACES: []const u8 = "                    ";

fn namePaddingSpaces(name: []const u8) []const u8 {
    const cp_len = std.unicode.utf8CountCodepoints(name) catch name.len;
    const pad_spaces: usize = NAME_COL_WIDTH -| cp_len;
    return NAME_PAD_SPACES[0..pad_spaces];
}

pub fn printGuestLine(
    cid: usize,
    name: []const u8,
    vcpus: usize,
    ram: []const u8,
    status: []const u8,
    trust: []const u8,
    ip: []const u8,
) void {
    const ep_str = if (ip.len > 0)
        ip
    else if (cid == 1)
        "local"
    else
        "dsx console";

    const display_name = if (name.len > 0) name else "guest";
    const pad = namePaddingSpaces(display_name);
    common.printFmt(
        "{d:<4} {s}{s} {d:<6} {s:<8} {s:<8} {s:<9} {s}\n",
        .{ cid, display_name, pad, vcpus, ram, status, trust, ep_str },
    );
}

/// Allocates and returns the registered IP string for a guest matching either
/// `target_name` or `target_cid`.
pub fn findGuestIpAlloc(
    allocator: std.mem.Allocator,
    target_name: ?[]const u8,
    target_cid: ?usize,
    custom_path: ?[]const u8,
) ?[]u8 {
    const path = custom_path orelse GUEST_REGISTRY_PATH;
    const raw = common.readBinaryFile(path, common.MAX_MANIFEST_SIZE) catch
        return null;
    defer common.unmapBinaryFile(raw);
    var iter = GuestRegistryIter.init(raw);
    while (iter.next()) |e| {
        const name_hit = if (target_name) |n|
            (n.len > 0 and std.mem.eql(u8, e.name, n))
        else
            false;
        const cid_hit = if (target_cid) |c|
            (c >= common.CID_FIRST_CHILD and e.cid == c)
        else
            false;
        if ((name_hit or cid_hit) and e.ip.len > 0) {
            return allocator.dupe(u8, e.ip) catch null;
        }
    }
    return null;
}

test "registry: matchTarget and GuestRegistryIter" {
    _ = iter_mod;
    std.testing.refAllDecls(@This());
    const sample_pad = namePaddingSpaces("├─ trusted-svc");
    try std.testing.expectEqual(@as(usize, 6), sample_pad.len);
    try std.testing.expectEqualStrings(
        "/run/diosix/guests.toml",
        GUEST_REGISTRY_PATH,
    );
    try std.testing.expect(matchTarget("2", 2, 2, "worker"));
    try std.testing.expect(!matchTarget("2", 2, 20, "20-worker"));
    try std.testing.expect(!matchTarget("", 0, 2, "worker"));
    try std.testing.expect(!matchTarget("work", 0, 2, "worker"));
    try std.testing.expect(matchTarget("worker", 0, 2, "worker"));
    try std.testing.expect(
        diskPathsMatch("/var/lib/diosix/disks/data.img", "data.img"),
    );
    try std.testing.expect(
        !diskPathsMatch("/var/lib/diosix/disks/user-data.img", "data.img"),
    );
    try std.testing.expect(!diskPathsMatch("/a/data.img", "/b/data.img"));

    const reg_path = "/tmp/diosix-test-registry.toml";
    const lock_path = "/tmp/diosix-test-registry.lock";
    defer {
        var zb: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(reg_path, &zb)) |z| _ = linux.unlink(z.ptr);
        if (common.toPathZ(lock_path, &zb)) |z| _ = linux.unlink(z.ptr);
    }
    try rewriteRegistryAtPath(
        std.testing.allocator,
        reg_path,
        lock_path,
        null,
        .{
            .cid = 2,
            .name = "web",
            .net_mode = "local",
            .upstream_cid = 0,
        },
    );
    try updateGuestNetModeInRegistryAtPath(
        std.testing.allocator,
        reg_path,
        lock_path,
        2,
        "router",
        3,
    );
    const saved = try common.readBinaryFile(reg_path, common.MAX_MANIFEST_SIZE);
    defer common.unmapBinaryFile(saved);
    var r_iter = GuestRegistryIter.init(saved);
    const rec = r_iter.next().?;
    try std.testing.expectEqualStrings("router", rec.net_mode);
    try std.testing.expectEqual(@as(usize, 3), rec.upstream_cid);
    try std.testing.expectError(
        error.InvalidRegistryField,
        rewriteRegistryAtPath(
            std.testing.allocator,
            reg_path,
            lock_path,
            null,
            .{ .cid = 2, .name = "bad\"name" },
        ),
    );

    const sample =
        \\[[guest]]
        \\cid = 2
        \\name = "alpha"
        \\ip = "10.0.3.2"
        \\[[guest]]
        \\cid = 3
        \\name = "beta"
        \\ip = "10.0.3.3"
    ;
    var iter = GuestRegistryIter.init(sample);
    const e1 = iter.next().?;
    try std.testing.expectEqual(@as(usize, 2), e1.cid);
    try std.testing.expectEqualStrings("alpha", e1.name);
    const e2 = iter.next().?;
    try std.testing.expectEqual(@as(usize, 3), e2.cid);
    try std.testing.expectEqualStrings("beta", e2.name);
    try std.testing.expect(iter.next() == null);
}
