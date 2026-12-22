// Guest Restart Sidecar Persistence (`vm-policy-<cid>.toml`, `DSX-050`).
//
// Stores full image, boot, verified-boot, passthrough, quota, and containment
// policies with `O_NOFOLLOW` + `0o600` for atomic `dsx restart` restoration.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const owned = @import("../owned.zig");
const passthrough = @import("../passthrough.zig");

const OwnedStrings = owned.OwnedStrings;

/// Guest registry, live M-mode quota, manifest, boot, passthrough & DNS state.
pub const SavedGuest = struct {
    cid: usize = 0,
    name: []const u8,
    image: []const u8 = "",
    vcpus: usize,
    ram: []const u8,
    ram_quota_mb: usize = 0,
    pcpu_quota_pct: ?u32 = null,
    max_children: ?usize = null,
    max_depth: ?usize = null,
    delegate_stake: bool = false,
    target_arch: api.TargetArch = .riscv64,
    disk: []const u8 = "",
    cdrom: []const u8 = "",
    ip: []const u8 = "",
    cmdline: ?[]const u8 = null,
    dtb_path: ?[]const u8 = null,
    initrd_str: ?[]const u8 = null,
    kernel_sha384: []const u8 = "",
    initrd_sha384: []const u8 = "",
    dma_trusted: bool = false,
    mmios_csv: []const u8 = "",
    irqs_csv: []const u8 = "",
    keep_fdt_csv: []const u8 = "",
    propagate_dev_mode: bool = false,
    trusted: bool = false,
    confidential: bool = false,
    steward: bool = false,
    standby_root: bool = false,
    leaf: bool = false,
    net_mode: []const u8 = "",
    upstream_cid: usize = 0,
    dns_allow: []const u8 = "",
    pkg_allow: []const u8 = "",
    pkg_deny: []const u8 = "",
    llm_max_tokens: []const u8 = "",
    llm_max_cost_micros: []const u8 = "",
    llm_max_thinking: []const u8 = "",
    llm_rpm: []const u8 = "",
    llm_tpm: []const u8 = "",
    agent_mode: []const u8 = "",
    wipe_ts: []const u8 = "",
};

pub fn sidecarPath(cid: usize, buf: *[common.MAX_PATH_LEN]u8) ?[]const u8 {
    return std.fmt.bufPrint(
        buf,
        "{s}/vm-policy-{d}.toml",
        .{ sysconfig.RUN_DIOSIX_DIR, cid },
    ) catch null;
}

const SidecarKey = enum {
    image,
    dtb_path,
    initrd_str,
    kernel_sha384,
    initrd_sha384,
    dma_trusted,
    mmios,
    irqs,
    keep_fdt_prefixes,
    propagate_dev_mode,
    pkg_allow,
    pkg_deny,
    llm_max_tokens,
    llm_max_cost_micros,
    llm_max_thinking,
    llm_rpm,
    llm_tpm,
    agent_mode,
    dns_allow,
    wipe_ts,
    pcpu_quota_pct,
    ram_quota_mb,
    max_children,
    max_depth,
    delegate_stake,
    cmdline,
};

fn fillStrIfEmpty(slot: *[]const u8, s: *OwnedStrings, v: []const u8) void {
    if (slot.*.len == 0) slot.* = s.dupe(v) catch slot.*;
}

fn fillOptStrIfNull(slot: *?[]const u8, s: *OwnedStrings, v: []const u8) void {
    if (slot.* == null) slot.* = s.dupe(v) catch null;
}

fn fillOptInt(comptime T: type, slot: *?T, v: []const u8) void {
    if (slot.* == null) slot.* = std.fmt.parseInt(T, v, 10) catch null;
}

fn readSidecarNoFollowAlloc(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &pbuf) orelse return error.PathTooLong;
    const fd_s: isize = @bitCast(linux.open(pz.ptr, .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .CLOEXEC = true,
        .NONBLOCK = true,
    }, 0));
    if (fd_s < 0) return error.CannotOpenFile;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(
        linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st),
    );
    if (sx < 0 or !st.mask.TYPE or !linux.S.ISREG(@as(linux.mode_t, st.mode))) {
        return error.CannotOpenFile;
    }
    const buf = try alloc.alloc(u8, 16384);
    defer alloc.free(buf);
    var n: usize = 0;
    while (n < buf.len) {
        const rc: isize = @bitCast(linux.read(fd, buf[n..].ptr, buf.len - n));
        if (rc == -@as(isize, @backingInt(linux.E.INTR))) continue;
        if (rc <= 0) break;
        n += @intCast(rc);
    }
    return alloc.dupe(u8, buf[0..n]);
}

pub fn loadSidecarAtPath(
    path: []const u8,
    strings: *OwnedStrings,
    saved: *SavedGuest,
) void {
    const raw = readSidecarNoFollowAlloc(strings.allocator, path) catch return;
    defer strings.allocator.free(raw);
    const f = fillStrIfEmpty;
    const fo = fillOptStrIfNull;
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |rl| {
        const line = common.trimWhitespace(rl);
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = std.meta.stringToEnum(
            SidecarKey,
            common.trimWhitespace(line[0..eq]),
        ) orelse continue;
        const v = common.trimWhitespace(line[eq + 1 ..]);
        if (v.len == 0) continue;
        switch (k) {
            // Sidecar keeps full image path (overriding registry basename).
            .image => saved.image = strings.dupe(v) catch saved.image,
            .dtb_path => fo(&saved.dtb_path, strings, v),
            .initrd_str => fo(&saved.initrd_str, strings, v),
            .kernel_sha384 => f(&saved.kernel_sha384, strings, v),
            .initrd_sha384 => f(&saved.initrd_sha384, strings, v),
            .dma_trusted => if (std.mem.eql(u8, v, "true")) {
                saved.dma_trusted = true;
            },
            .mmios => f(&saved.mmios_csv, strings, v),
            .irqs => f(&saved.irqs_csv, strings, v),
            .keep_fdt_prefixes => f(&saved.keep_fdt_csv, strings, v),
            .propagate_dev_mode => if (std.mem.eql(u8, v, "true")) {
                saved.propagate_dev_mode = true;
            },
            .pkg_allow => f(&saved.pkg_allow, strings, v),
            .pkg_deny => f(&saved.pkg_deny, strings, v),
            .llm_max_tokens => f(&saved.llm_max_tokens, strings, v),
            .llm_max_cost_micros => f(&saved.llm_max_cost_micros, strings, v),
            .llm_max_thinking => f(&saved.llm_max_thinking, strings, v),
            .llm_rpm => f(&saved.llm_rpm, strings, v),
            .llm_tpm => f(&saved.llm_tpm, strings, v),
            .agent_mode => f(&saved.agent_mode, strings, v),
            .dns_allow => f(&saved.dns_allow, strings, v),
            .wipe_ts => f(&saved.wipe_ts, strings, v),
            .pcpu_quota_pct => fillOptInt(u32, &saved.pcpu_quota_pct, v),
            .max_children => fillOptInt(usize, &saved.max_children, v),
            .max_depth => fillOptInt(usize, &saved.max_depth, v),
            .ram_quota_mb => if (saved.ram_quota_mb == 0) {
                saved.ram_quota_mb = std.fmt.parseInt(usize, v, 10) catch 0;
            },
            .delegate_stake => if (std.mem.eql(u8, v, "true")) {
                saved.delegate_stake = true;
            },
            .cmdline => fo(&saved.cmdline, strings, v),
        }
    }
}

fn appendSidecarKv(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    key: []const u8,
    val: []const u8,
) !void {
    if (val.len == 0) return;
    try out.print(allocator, "{s} = ", .{key});
    for (val) |c| {
        try out.append(allocator, if (c == '\n' or c == '\r') ' ' else c);
    }
    try out.append(allocator, '\n');
}

pub fn saveSidecarAtPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    saved: *const SavedGuest,
) !void {
    common.ensurePrivateParentDir(path);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    const pairs = [_]struct { []const u8, []const u8 }{
        .{ "image", saved.image },
        .{ "dtb_path", saved.dtb_path orelse "" },
        .{ "initrd_str", saved.initrd_str orelse "" },
        .{ "kernel_sha384", saved.kernel_sha384 },
        .{ "initrd_sha384", saved.initrd_sha384 },
        .{ "mmios", saved.mmios_csv },
        .{ "irqs", saved.irqs_csv },
        .{ "keep_fdt_prefixes", saved.keep_fdt_csv },
        .{ "pkg_allow", saved.pkg_allow },
        .{ "pkg_deny", saved.pkg_deny },
        .{ "llm_max_tokens", saved.llm_max_tokens },
        .{ "llm_max_cost_micros", saved.llm_max_cost_micros },
        .{ "llm_max_thinking", saved.llm_max_thinking },
        .{ "llm_rpm", saved.llm_rpm },
        .{ "llm_tpm", saved.llm_tpm },
        .{ "agent_mode", saved.agent_mode },
        .{ "dns_allow", saved.dns_allow },
        .{ "wipe_ts", saved.wipe_ts },
        .{ "cmdline", saved.cmdline orelse "" },
    };
    for (pairs) |kv| try appendSidecarKv(allocator, &out, kv[0], kv[1]);
    if (saved.dma_trusted)
        try out.appendSlice(allocator, "dma_trusted = true\n");
    if (saved.propagate_dev_mode)
        try out.appendSlice(allocator, "propagate_dev_mode = true\n");
    if (saved.pcpu_quota_pct) |p|
        try out.print(allocator, "pcpu_quota_pct = {d}\n", .{p});
    if (saved.ram_quota_mb > 0)
        try out.print(allocator, "ram_quota_mb = {d}\n", .{saved.ram_quota_mb});
    if (saved.max_children) |mc|
        try out.print(allocator, "max_children = {d}\n", .{mc});
    if (saved.max_depth) |md|
        try out.print(allocator, "max_depth = {d}\n", .{md});
    if (saved.delegate_stake)
        try out.appendSlice(allocator, "delegate_stake = true\n");
    try common.writePrivateFile(path, out.items);
}

pub const SidecarPatch = struct {
    pkg_allow: ?[]const u8 = null,
    pkg_deny: ?[]const u8 = null,
    ram_quota_mb: ?usize = null,
    pcpu_quota_pct: ?u32 = null,
    max_children: ?usize = null,
    max_depth: ?usize = null,
};

/// Read-modify-writes selected sidecar fields while preserving all others.
pub fn patchSidecarAtPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    patch: SidecarPatch,
) !void {
    var strings = OwnedStrings.init(allocator);
    defer strings.deinit();
    var saved = SavedGuest{ .name = "", .vcpus = 1, .ram = "" };
    loadSidecarAtPath(path, &strings, &saved);
    if (patch.pkg_allow) |v| saved.pkg_allow = v;
    if (patch.pkg_deny) |v| saved.pkg_deny = v;
    if (patch.ram_quota_mb) |v| saved.ram_quota_mb = v;
    if (patch.pcpu_quota_pct) |v| saved.pcpu_quota_pct = v;
    if (patch.max_children) |v| saved.max_children = v;
    if (patch.max_depth) |v| saved.max_depth = v;
    try saveSidecarAtPath(allocator, path, &saved);
}

pub fn formatMmiosCsvAlloc(
    allocator: std.mem.Allocator,
    mmios: []const passthrough.MmioRangeSpec,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (mmios, 0..) |m, idx| {
        if (idx > 0) try out.append(allocator, ',');
        const mode: []const u8 = if (m.read_only) "ro" else "rw";
        try out.print(
            allocator,
            "0x{x}:0x{x}:{s}",
            .{ m.host_pa, m.size, mode },
        );
    }
    return out.toOwnedSlice(allocator);
}

pub fn formatIrqsCsvAlloc(
    allocator: std.mem.Allocator,
    irqs: []const passthrough.IrqSpec,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (irqs, 0..) |q, idx| {
        if (idx > 0) try out.append(allocator, ',');
        if (q.virt_irq > 0) {
            try out.print(allocator, "{d}:{d}", .{ q.phys_irq, q.virt_irq });
        } else {
            try out.print(allocator, "{d}", .{q.phys_irq});
        }
    }
    return out.toOwnedSlice(allocator);
}

pub fn formatPrefixesCsvAlloc(
    allocator: std.mem.Allocator,
    prefixes: []const []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (prefixes, 0..) |p, idx| {
        if (idx > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, p);
    }
    return out.toOwnedSlice(allocator);
}

pub fn parseMmiosCsv(
    csv: []const u8,
    out: *[passthrough.MAX_PASSTHROUGH_RANGES]passthrough.MmioRangeSpec,
) !usize {
    var count: usize = 0;
    var it = std.mem.tokenizeScalar(u8, csv, ',');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) continue;
        if (count >= out.len) return error.InvalidMmioSpec;
        out[count] = try passthrough.parseMmioSpec(tok);
        count += 1;
    }
    return count;
}

pub fn parseIrqsCsv(
    csv: []const u8,
    out: *[passthrough.MAX_PASSTHROUGH_IRQS]passthrough.IrqSpec,
) !usize {
    var count: usize = 0;
    var it = std.mem.tokenizeScalar(u8, csv, ',');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) continue;
        if (count >= out.len) return error.InvalidIrqSpec;
        out[count] = try passthrough.parseIrqSpec(tok);
        count += 1;
    }
    return count;
}

pub fn parsePrefixesCsv(
    csv: []const u8,
    out: *[passthrough.MAX_KEEP_FDT_PREFIXES][]const u8,
) usize {
    var count: usize = 0;
    var it = std.mem.tokenizeScalar(u8, csv, ',');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0 or count >= out.len) continue;
        out[count] = tok;
        count += 1;
    }
    return count;
}

test "vm/restart/sidecar: round-trips full boot, verified-boot & passthrough" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const sp = ".zig-cache/test-restart-sidecar-full.toml";
    defer _ = linux.unlink(sp);

    const mmios = [_]passthrough.MmioRangeSpec{
        .{ .host_pa = 0x3000_0000, .size = 0x10_0000, .read_only = false },
        .{ .host_pa = 0x1010_0000, .size = 0x1000, .read_only = true },
    };
    const irqs = [_]passthrough.IrqSpec{
        .{ .phys_irq = 32, .virt_irq = 0 },
        .{ .phys_irq = 150, .virt_irq = 48 },
    };
    const m_csv = try formatMmiosCsvAlloc(alloc, &mmios);
    defer alloc.free(m_csv);
    const i_csv = try formatIrqsCsvAlloc(alloc, &irqs);
    defer alloc.free(i_csv);
    const k_csv = try formatPrefixesCsvAlloc(alloc, &.{ "pci@", "gpu@" });
    defer alloc.free(k_csv);

    const k_hex: [96]u8 = @splat('a');
    const i_hex: [96]u8 = @splat('c');
    const orig = SavedGuest{
        .cid = 2,
        .name = "gpu-vm",
        .image = "/opt/custom/kernel.elf",
        .vcpus = 2,
        .ram = "512M",
        .dtb_path = "/etc/diosix/custom.dtb",
        .initrd_str = "/var/lib/diosix/images/initrd.cpio",
        .kernel_sha384 = &k_hex,
        .initrd_sha384 = &i_hex,
        .dma_trusted = true,
        .mmios_csv = m_csv,
        .irqs_csv = i_csv,
        .keep_fdt_csv = k_csv,
        .propagate_dev_mode = true,
    };
    try saveSidecarAtPath(alloc, sp, &orig);

    var strings = OwnedStrings.init(alloc);
    defer strings.deinit();
    var loaded = SavedGuest{
        .cid = 2,
        .name = "gpu-vm",
        .image = "kernel.elf",
        .vcpus = 2,
        .ram = "512M",
    };
    loadSidecarAtPath(sp, &strings, &loaded);
    try t.expectEqualStrings("/opt/custom/kernel.elf", loaded.image);
    try t.expectEqualStrings("/etc/diosix/custom.dtb", loaded.dtb_path.?);
    try t.expectEqualStrings(
        "/var/lib/diosix/images/initrd.cpio",
        loaded.initrd_str.?,
    );
    try t.expectEqualStrings(&k_hex, loaded.kernel_sha384);
    try t.expectEqualStrings(&i_hex, loaded.initrd_sha384);
    try t.expect(loaded.dma_trusted and loaded.propagate_dev_mode);
    const Range = passthrough.MmioRangeSpec;
    var parsed_m: [passthrough.MAX_PASSTHROUGH_RANGES]Range = undefined;
    try t.expectEqual(
        @as(usize, 2),
        try parseMmiosCsv(loaded.mmios_csv, &parsed_m),
    );
    try t.expect(parsed_m[1].read_only);
    var parsed_q: [passthrough.MAX_PASSTHROUGH_IRQS]passthrough.IrqSpec =
        undefined;
    try t.expectEqual(
        @as(usize, 2),
        try parseIrqsCsv(loaded.irqs_csv, &parsed_q),
    );
    try t.expectEqual(@as(u32, 48), parsed_q[1].virt_irq);
    var parsed_k: [passthrough.MAX_KEEP_FDT_PREFIXES][]const u8 = undefined;
    try t.expectEqual(
        @as(usize, 2),
        parsePrefixesCsv(loaded.keep_fdt_csv, &parsed_k),
    );
    try t.expectEqualStrings("gpu@", parsed_k[1]);
}
