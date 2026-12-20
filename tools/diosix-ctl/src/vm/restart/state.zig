// Guest Restart Policy Capture, Sidecar Persistence & Exact Quota Builder.
//
// Captures live hypervisor quotas, manifest directives, LLM ceilings, and DNS
// allowlists prior to stopping a VM, failing closed on read errors (`DSX-050`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const agent_cfg = @import("../../agent/config.zig");
const ledger = @import("../../agent/ledger.zig");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const dns_policy = @import("../../dns/policy.zig");
const pkg_policy = @import("../../pkg/policy.zig");
const sysconfig = @import("../../sysconfig.zig");
const owned = @import("../owned.zig");
const run_opts = @import("../run_opts.zig");

const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const OwnedStrings = owned.OwnedStrings;

/// Guest registry, live M-mode quota, manifest, LLM & DNS state across restart.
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

fn parseHeaderVal(line: []const u8, pfx: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, line, pfx)) return null;
    const v = common.trimWhitespace(line[pfx.len..]);
    return if (v.len > 0) v else null;
}

/// Parses all `# diosix-*` containment directives from a manifest buffer.
pub fn parseManifestIntoSaved(
    strings: *OwnedStrings,
    saved: *SavedGuest,
    raw_manifest: []const u8,
) !void {
    const str_map = [_]struct { []const u8, *[]const u8 }{
        .{ "# diosix-net-mode:", &saved.net_mode },
        .{ pkg_policy.PKG_ALLOW_PREFIX, &saved.pkg_allow },
        .{ pkg_policy.PKG_DENY_PREFIX, &saved.pkg_deny },
        .{ "# diosix-llm-max-tokens:", &saved.llm_max_tokens },
        .{ "# diosix-llm-max-cost-micros:", &saved.llm_max_cost_micros },
        .{ "# diosix-llm-max-thinking:", &saved.llm_max_thinking },
        .{ "# diosix-llm-rpm:", &saved.llm_rpm },
        .{ "# diosix-llm-tpm:", &saved.llm_tpm },
        .{ "# diosix-agent-mode:", &saved.agent_mode },
        .{ "# diosix-agent-wipe-ts:", &saved.wipe_ts },
        .{ "# diosix-wipe-ts:", &saved.wipe_ts },
    };
    var it = std.mem.splitScalar(u8, raw_manifest, '\n');
    while (it.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (parseHeaderVal(line, "# diosix-net-upstream-cid:")) |v| {
            saved.upstream_cid = std.fmt.parseInt(usize, v, 10) catch
                saved.upstream_cid;
        } else if (parseHeaderVal(line, pkg_policy.LEAF_POLICY_PREFIX)) |v| {
            if (std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "1")) {
                saved.leaf = true;
            }
        } else {
            for (str_map) |m| {
                if (parseHeaderVal(line, m[0])) |v| {
                    m[1].* = try strings.dupe(v);
                    break;
                }
            }
        }
    }
}

pub fn sidecarPath(cid: usize, buf: *[common.MAX_PATH_LEN]u8) ?[]const u8 {
    return std.fmt.bufPrint(
        buf,
        "{s}/vm-policy-{d}.toml",
        .{ sysconfig.RUN_DIOSIX_DIR, cid },
    ) catch null;
}

const SidecarKey = enum {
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

fn fillOptInt(comptime T: type, slot: *?T, v: []const u8) void {
    if (slot.* == null) slot.* = std.fmt.parseInt(T, v, 10) catch null;
}

fn fillU64IfEmpty(slot: *[]const u8, s: *OwnedStrings, v: u64) void {
    if (slot.*.len == 0 and v > 0) slot.* = s.print("{d}", .{v}) catch "";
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
    errdefer alloc.free(buf);
    var n: usize = 0;
    while (n < buf.len) {
        const rc: isize = @bitCast(linux.read(fd, buf[n..].ptr, buf.len - n));
        if (rc == -@as(isize, @backingInt(linux.E.INTR))) continue;
        if (rc <= 0) break;
        n += @intCast(rc);
    }
    return alloc.realloc(buf, n) catch buf[0..n];
}

pub fn loadSidecarAtPath(
    path: []const u8,
    strings: *OwnedStrings,
    saved: *SavedGuest,
) void {
    const raw = readSidecarNoFollowAlloc(strings.allocator, path) catch return;
    defer strings.allocator.free(raw);
    const f = fillStrIfEmpty;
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
            .cmdline => if (saved.cmdline == null) {
                saved.cmdline = strings.dupe(v) catch null;
            },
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

fn fillLedgerQuotasIntoSaved(
    allocator: std.mem.Allocator,
    strings: *OwnedStrings,
    saved: *SavedGuest,
) void {
    var ml = ledger.store.readManagedLedger(allocator, null) catch return;
    defer ml.deinit(allocator);
    const ce = ml.findChild(saved.cid) orelse return;
    fillU64IfEmpty(&saved.llm_max_tokens, strings, ce.max_tokens);
    fillU64IfEmpty(&saved.llm_max_cost_micros, strings, ce.max_cost_micros);
    if (saved.llm_max_thinking.len == 0 and ce.max_thinking.len > 0) {
        saved.llm_max_thinking = strings.dupe(ce.max_thinking) catch "";
    }
    fillU64IfEmpty(&saved.llm_rpm, strings, ce.rpm_limit);
    fillU64IfEmpty(&saved.llm_tpm, strings, ce.tpm_limit);
}

/// Captures registry, live hypervisor quotas, manifest headers, sidecar,
/// ledger quotas, and DNS allowlist. Fails closed on `getInfo`/`getManifest`
/// errors prior to stopping the running VM (`DSX-050`).
pub fn captureGuest(
    strings: *OwnedStrings,
    client: *api.DiosixClient,
    entry: common.GuestRegistryEntry,
) !SavedGuest {
    var b: [common.MAX_PATH_LEN]u8 = undefined;
    const sp = sidecarPath(entry.cid, &b);
    return captureGuestWithSidecarPath(strings, client, entry, sp);
}

pub fn captureGuestWithSidecarPath(
    strings: *OwnedStrings,
    client: *api.DiosixClient,
    entry: common.GuestRegistryEntry,
    sidecar_opt: ?[]const u8,
) !SavedGuest {
    var saved = SavedGuest{
        .cid = entry.cid,
        .name = try strings.dupe(entry.name),
        .image = try strings.dupe(entry.image),
        .vcpus = entry.vcpus,
        .ram = try strings.dupe(entry.ram),
        .disk = try strings.dupe(entry.disk),
        .cdrom = try strings.dupe(entry.cdrom),
        .ip = try strings.dupe(entry.ip),
        .trusted = std.mem.eql(u8, entry.trust, "trusted"),
        .confidential = entry.confidential,
        .steward = entry.steward,
        .standby_root = entry.standby_root,
        .leaf = entry.leaf,
        .net_mode = try strings.dupe(entry.net_mode),
        .upstream_cid = entry.upstream_cid,
    };
    const alloc = std.heap.page_allocator;
    const locked = entry.confidential or entry.steward or entry.standby_root;
    if (client.dev_fd != null) {
        const info = try client.getInfo(entry.cid);
        if (info.vcpus > 0) saved.vcpus = @intCast(info.vcpus);
        saved.trusted = info.is_trusted != 0;
        saved.target_arch = std.enums.fromInt(
            api.TargetArch,
            info.target_arch,
        ) orelse .riscv64;
        if (info.pcpu_quota_pct > 0 and info.pcpu_quota_pct <= 100) {
            saved.pcpu_quota_pct = info.pcpu_quota_pct;
        }
        const ppm = common.KB_PER_MB / common.PAGE_SIZE_KB;
        if (info.self_ram_pages >= ppm) {
            const mb: usize = @intCast(info.self_ram_pages / ppm);
            saved.ram = try strings.print("{d} MB", .{mb});
        }
        if (info.max_ram_pages >= ppm) {
            saved.ram_quota_mb = @intCast(info.max_ram_pages / ppm);
        }
        const mbuf = try alloc.alloc(u8, MAX_MANIFEST_SIZE);
        defer alloc.free(mbuf);
        if (client.getManifest(entry.cid, mbuf)) |mlen| {
            try parseManifestIntoSaved(strings, &saved, mbuf[0..mlen]);
        } else |err| {
            if (!(err == error.PermissionDenied and locked)) return err;
        }
    }
    if (sidecar_opt) |sp| loadSidecarAtPath(sp, strings, &saved);
    fillLedgerQuotasIntoSaved(alloc, strings, &saved);
    if (!builtin.is_test and saved.dns_allow.len == 0) {
        const dcfg = dns_policy.loadDnsConfigFromPath(
            sysconfig.TRIPWIRE_CONFIG_PATH,
        );
        var dbuf: [dns_policy.MAX_POLICY_LIST_BYTES]u8 = undefined;
        const r = dns_policy.lookupChildRuleBuf(
            sysconfig.DNS_POLICY_PATH,
            entry.cid,
            &dcfg,
            &dbuf,
        );
        if (r.len > 0) saved.dns_allow = try strings.dupe(r);
    }
    return saved;
}

/// Builds an exact `ChildGrantReq` preserving `cost_micros`, `rpm_limit`, and
/// `tpm_limit` without synthesizing a higher default cost cap (`DSX-050`).
pub fn buildExactChildGrantReq(
    s: *const SavedGuest,
) !?ledger.ChildGrantReq {
    if (s.llm_max_tokens.len == 0 and s.llm_max_cost_micros.len == 0 and
        s.llm_max_thinking.len == 0 and s.llm_rpm.len == 0 and
        s.llm_tpm.len == 0) return null;
    const p = std.fmt.parseInt;
    var req = ledger.ChildGrantReq{};
    if (s.llm_max_tokens.len > 0)
        req.tokens = .{ .value = try p(u64, s.llm_max_tokens, 10) };
    if (s.llm_max_cost_micros.len > 0)
        req.cost_micros = .{ .value = try p(u64, s.llm_max_cost_micros, 10) };
    if (s.llm_max_thinking.len > 0) {
        const th = agent_cfg.parseThinkingLevel(s.llm_max_thinking) orelse
            return error.InvalidThinking;
        req.max_thinking = th;
    }
    if (s.llm_rpm.len > 0) req.rpm_limit = try p(u32, s.llm_rpm, 10);
    if (s.llm_tpm.len > 0) req.tpm_limit = try p(u32, s.llm_tpm, 10);
    return req;
}

pub fn buildRestartRunOpts(saved: *const SavedGuest) run_opts.ParsedRunOptions {
    const pkg_opt = if (saved.pkg_allow.len > 0) saved.pkg_allow else null;
    const am_opt = if (saved.agent_mode.len > 0) saved.agent_mode else null;
    return .{
        .vm_name = saved.name,
        .vcpus = saved.vcpus,
        .ram_str = saved.ram,
        .pcpu_pct = @as(usize, saved.pcpu_quota_pct orelse 0),
        .max_children = saved.max_children,
        .max_depth = saved.max_depth,
        .delegate_stake = saved.delegate_stake,
        .trusted = saved.trusted,
        .is_confidential = saved.confidential,
        .is_steward = saved.steward,
        .is_standby_root = saved.standby_root,
        .is_leaf = saved.leaf,
        .cmdline_str = saved.cmdline,
        .packages_str = pkg_opt,
        .agent_mode_str = am_opt,
    };
}

test "vm/restart/state: preserves pkg_deny, cost/RPM/TPM, quotas & sidecar" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var strings = OwnedStrings.init(t.allocator);
    defer strings.deinit();
    var saved = SavedGuest{ .cid = 2, .name = "c", .vcpus = 2, .ram = "256M" };
    try parseManifestIntoSaved(
        &strings,
        &saved,
        "# diosix-pkg-allow: curl,jq\n# diosix-pkg-deny: nmap,socat\n" ++
            "# diosix-llm-max-tokens: 50000\n" ++
            "# diosix-llm-max-cost-micros: 12500\n" ++
            "# diosix-llm-max-thinking: low\n# diosix-llm-rpm: 7\n" ++
            "# diosix-llm-tpm: 9000\n# diosix-agent-mode: non-sudoer\n" ++
            "# diosix-agent-wipe-ts: 1796472000\n# diosix-leaf: true\n",
    );
    const req = (try buildExactChildGrantReq(&saved)).?;
    try t.expect(req.tokens.?.value == 50000 and
        req.cost_micros.?.value == 12500 and
        req.max_thinking.? == .low and
        req.rpm_limit.? == 7 and req.tpm_limit.? == 9000);
    try t.expectEqualStrings("nmap,socat", saved.pkg_deny);
    try t.expectEqualStrings("1796472000", saved.wipe_ts);
    try t.expect(saved.leaf);
    const sp = ".zig-cache/test-restart-sidecar.toml";
    defer _ = linux.unlink(sp);
    saved.pcpu_quota_pct = 25;
    saved.ram_quota_mb = 512;
    saved.max_depth = 1;
    saved.dns_allow = "alpinelinux.org";
    try saveSidecarAtPath(t.allocator, sp, &saved);
    try patchSidecarAtPath(t.allocator, sp, .{
        .pkg_allow = "curl",
        .pkg_deny = "socat",
    });
    var res = SavedGuest{ .cid = 2, .name = "c", .vcpus = 2, .ram = "256M" };
    loadSidecarAtPath(sp, &strings, &res);
    try t.expectEqualStrings("curl", res.pkg_allow);
    try t.expectEqualStrings("socat", res.pkg_deny);
    try t.expectEqualStrings("12500", res.llm_max_cost_micros);
    try t.expectEqualStrings("7", res.llm_rpm);
    try t.expectEqualStrings("alpinelinux.org", res.dns_allow);
    try t.expectEqualStrings("1796472000", res.wipe_ts);
    try t.expect(res.pcpu_quota_pct.? == 25 and res.ram_quota_mb == 512 and
        res.max_depth.? == 1);
    const sym = ".zig-cache/test-restart-sidecar-sym.toml";
    _ = linux.unlink(sym);
    defer _ = linux.unlink(sym);
    _ = linux.symlink(sp, sym);
    var sres = SavedGuest{ .name = "s", .vcpus = 1, .ram = "256M" };
    loadSidecarAtPath(sym, &strings, &sres);
    try t.expectEqualStrings("", sres.pkg_allow);
}
