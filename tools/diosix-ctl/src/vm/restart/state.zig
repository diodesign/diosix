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
const fdt_guest = @import("../fdt_guest.zig");
const owned = @import("../owned.zig");
const run_opts = @import("../run_opts.zig");
pub const sidecar = @import("sidecar.zig");

pub const SavedGuest = sidecar.SavedGuest;
pub const SidecarPatch = sidecar.SidecarPatch;
pub const sidecarPath = sidecar.sidecarPath;
pub const loadSidecarAtPath = sidecar.loadSidecarAtPath;
pub const saveSidecarAtPath = sidecar.saveSidecarAtPath;
pub const patchSidecarAtPath = sidecar.patchSidecarAtPath;

const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const OwnedStrings = owned.OwnedStrings;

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

fn fillU64IfEmpty(slot: *[]const u8, s: *OwnedStrings, v: u64) void {
    if (slot.*.len == 0 and v > 0) slot.* = s.print("{d}", .{v}) catch "";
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
        if (info.max_ram_pages >= ppm and
            info.max_ram_pages < std.math.maxInt(usize) / 2)
        {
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
        .dma_trusted = saved.dma_trusted,
        .dtb_path = saved.dtb_path,
        .initrd_str = saved.initrd_str,
        .cmdline_str = saved.cmdline,
        .packages_str = pkg_opt,
        .agent_mode_str = am_opt,
    };
}

pub const RunSidecarExtras = struct {
    image_path: []const u8 = "",
    kernel_sha384: ?[fdt_guest.SHA384_DIGEST_LEN]u8 = null,
    initrd_sha384: ?[fdt_guest.SHA384_DIGEST_LEN]u8 = null,
    propagate_dev_mode: bool = false,
};

/// Persists initial launch policies and quotas into `/run/diosix/vm-policy-*`
/// (`0o600`, `O_NOFOLLOW`) so the very first `dsx restart` preserves settings
/// on Confidential, Steward, Standby Root, and normal VMs (`DSX-050`,
/// `GAP-051`).
pub fn saveRunSidecarAtPath(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    path: []const u8,
    opts: run_opts.ParsedRunOptions,
    ram_quota_mb: usize,
    eff_pcpu: usize,
    llm_entry: ?ledger.ChildQuotaEntry,
    extras: RunSidecarExtras,
) !void {
    var self_pol = pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        common.CID_SELF,
    ) catch pkg_policy.PkgPolicy{};
    defer self_pol.deinit(allocator);

    var owned_allow: ?[]u8 = null;
    defer if (owned_allow) |oa| allocator.free(oa);
    const allow_s: []const u8 = if (opts.packages_str) |p|
        common.trimWhitespace(p)
    else if (!self_pol.allow_all) blk: {
        owned_allow = try pkg_policy.formatCsv(
            allocator,
            self_pol.allow.items,
            "none",
        );
        break :blk owned_allow.?;
    } else "";

    var owned_deny: ?[]u8 = null;
    defer if (owned_deny) |od| allocator.free(od);
    const deny_s: []const u8 = if (self_pol.deny.items.len > 0) blk: {
        owned_deny = try pkg_policy.formatCsv(
            allocator,
            self_pol.deny.items,
            "none",
        );
        break :blk owned_deny.?;
    } else "";

    const mmios_csv = try sidecar.formatMmiosCsvAlloc(
        allocator,
        opts.mmios[0..opts.mmio_count],
    );
    defer allocator.free(mmios_csv);
    const irqs_csv = try sidecar.formatIrqsCsvAlloc(
        allocator,
        opts.irqs[0..opts.irq_count],
    );
    defer allocator.free(irqs_csv);
    const keep_fdt_csv = try sidecar.formatPrefixesCsvAlloc(
        allocator,
        opts.keep_fdt_prefixes[0..opts.keep_fdt_count],
    );
    defer allocator.free(keep_fdt_csv);
    var k_hex: [fdt_guest.SHA384_DIGEST_LEN * 2]u8 = undefined;
    var i_hex: [fdt_guest.SHA384_DIGEST_LEN * 2]u8 = undefined;
    const k_hex_s: []const u8 = if (extras.kernel_sha384) |d|
        common.bytesToHex(&d, &k_hex)
    else
        "";
    const i_hex_s: []const u8 = if (extras.initrd_sha384) |d|
        common.bytesToHex(&d, &i_hex)
    else
        "";

    var strings = OwnedStrings.init(allocator);
    defer strings.deinit();
    var saved = SavedGuest{
        .name = opts.vm_name orelse "",
        .image = if (extras.image_path.len > 0)
            extras.image_path
        else
            opts.elf_path orelse "",
        .vcpus = opts.vcpus,
        .ram = opts.ram_str,
        .ram_quota_mb = ram_quota_mb,
        .pcpu_quota_pct = if (eff_pcpu > 0) @intCast(eff_pcpu) else null,
        .max_children = opts.max_children,
        .max_depth = opts.max_depth,
        .delegate_stake = opts.delegate_stake,
        .cmdline = opts.cmdline_str,
        .dtb_path = opts.dtb_path,
        .initrd_str = opts.initrd_str,
        .kernel_sha384 = k_hex_s,
        .initrd_sha384 = i_hex_s,
        .dma_trusted = opts.dma_trusted,
        .mmios_csv = mmios_csv,
        .irqs_csv = irqs_csv,
        .keep_fdt_csv = keep_fdt_csv,
        .propagate_dev_mode = extras.propagate_dev_mode,
        .trusted = opts.trusted,
        .confidential = opts.is_confidential,
        .steward = opts.is_steward,
        .standby_root = opts.is_standby_root,
        .leaf = opts.is_leaf,
        .pkg_allow = allow_s,
        .pkg_deny = deny_s,
        .agent_mode = opts.agent_mode_str orelse "",
    };
    if (llm_entry) |ent| {
        if (ent.max_tokens > 0) {
            saved.llm_max_tokens = try strings.print("{d}", .{ent.max_tokens});
        }
        if (ent.max_cost_micros > 0) {
            saved.llm_max_cost_micros = try strings.print(
                "{d}",
                .{ent.max_cost_micros},
            );
        }
        if (ent.max_thinking.len > 0) {
            saved.llm_max_thinking = ent.max_thinking;
        }
        if (ent.rpm_limit > 0) {
            saved.llm_rpm = try strings.print("{d}", .{ent.rpm_limit});
        }
        if (ent.tpm_limit > 0) {
            saved.llm_tpm = try strings.print("{d}", .{ent.tpm_limit});
        }
    }
    try saveSidecarAtPath(allocator, path, &saved);
}

test "vm/restart/state: preserves pkg_deny, cost/RPM/TPM, quotas & sidecar" {
    _ = sidecar;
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
