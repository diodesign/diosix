// Authoritative APK Install Policy Evaluator (Deny-First + Charter Ceiling).
//
// Fixes the `# diosix-pkg-deny` fallthrough bug by checking manifest deny
// rules unconditionally BEFORE parent ceiling and verified Charter allowlists.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../api.zig");
const trusted_file = @import("../agent/broker/trusted_file.zig");
const charter = @import("../charter.zig");
const charter_ops = @import("../charter/ops.zig");
const common = @import("../common.zig");
const appliance_spec = @import("../swarm/appliance/spec.zig");
const sysconfig = @import("../sysconfig.zig");
const index = @import("index.zig");
const pkg_policy = @import("policy.zig");
const verify = @import("verify.zig");

pub const ApkAddArgv = [6:null]?[*:0]const u8;

pub fn buildApkAddArgv(pkg_z: [*:0]const u8) ApkAddArgv {
    return .{ "/sbin/apk", "add", "--no-cache", "--", pkg_z, null };
}

pub fn isValidInstallPkgName(pkg_name: []const u8) bool {
    if (!pkg_policy.isValidPkgName(pkg_name)) return false;
    if (std.mem.endsWith(u8, pkg_name, ".apk")) return false;
    return true;
}

pub fn csvContainsExplicitPkg(csv: []const u8, pkg_name: []const u8) bool {
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0 or std.mem.eql(u8, tok, "*") or
            std.mem.eql(u8, tok, "none")) continue;
        if (std.mem.eql(u8, tok, pkg_name)) return true;
    }
    return false;
}

fn charterExplicitlyAllowsPkg(
    active: *const charter.ParsedCharter,
    sw_opt: ?*const appliance_spec.SwarmApplianceConfig,
    pkg_name: []const u8,
) bool {
    if (csvContainsExplicitPkg(
        active.principal_contract.requiredPackages(),
        pkg_name,
    )) return true;
    for (active.units[0..active.unit_count]) |*u| {
        if (csvContainsExplicitPkg(u.packages(), pkg_name)) return true;
    }
    if (sw_opt) |sw| {
        for (sw.stewards[0..sw.steward_count]) |*st| {
            if (csvContainsExplicitPkg(st.packages(), pkg_name)) return true;
        }
    }
    return false;
}

fn dependsTransitivelyOnDenied(
    allocator: std.mem.Allocator,
    graph: *const index.ApkGraph,
    deny: []const []const u8,
    root_pkg: []const u8,
) !bool {
    if (deny.len == 0) return false;
    var visited: std.StringHashMapUnmanaged(void) = .empty;
    defer visited.deinit(allocator);
    var queue: std.ArrayList([]const u8) = .empty;
    defer queue.deinit(allocator);
    try visited.put(allocator, root_pkg, {});
    try queue.append(allocator, root_pkg);

    var head: usize = 0;
    while (head < queue.items.len and head < 2048) : (head += 1) {
        const cur = queue.items[head];
        if (pkg_policy.containsPkg(deny, cur)) return true;
        const deps_line = graph.deps.get(cur) orelse continue;
        var tok = std.mem.tokenizeScalar(u8, deps_line, ' ');
        while (tok.next()) |raw_dep| {
            if (raw_dep.len == 0 or raw_dep[0] == '!' or raw_dep[0] == '/') {
                continue;
            }
            const dep = index.stripVersionConstraint(raw_dep);
            if (graph.deps.contains(dep)) {
                const gop = try visited.getOrPut(allocator, dep);
                if (!gop.found_existing) try queue.append(allocator, dep);
            }
            if (graph.provides.get(dep)) |providers| {
                var max_p: u32 = 0;
                for (providers.items) |pp| {
                    const pr = graph.provider_priority.get(pp) orelse 0;
                    max_p = @max(max_p, pr);
                }
                for (providers.items) |pp| {
                    if ((graph.provider_priority.get(pp) orelse 0) < max_p) {
                        continue;
                    }
                    const gop = try visited.getOrPut(allocator, pp);
                    if (!gop.found_existing) try queue.append(allocator, pp);
                }
            }
        }
    }
    return false;
}

/// Pure policy evaluator enforcing strict precedence:
/// 1) Valid package name (no `.apk`, `-flag`, `*`, `none`, URLs)
/// 2) Unconditional `# diosix-pkg-deny` check (NEVER falls through to Charter)
/// 3) Parent `!allow_all` manifest ceiling
/// 4) Explicit verified Charter allowlist when `allow_all == true`
/// 5) Optional transitive `APKINDEX` deny check.
pub fn evaluateInstallPolicy(
    allocator: std.mem.Allocator,
    mp: *const pkg_policy.PkgPolicy,
    verified_charter_opt: ?*const charter.ParsedCharter,
    sw_opt: ?*const appliance_spec.SwarmApplianceConfig,
    graph_opt: ?*const index.ApkGraph,
    pkg_name: []const u8,
) !void {
    if (!isValidInstallPkgName(pkg_name)) return error.InvalidPkgName;
    if (pkg_policy.containsPkg(mp.deny.items, pkg_name)) {
        return error.PkgDeniedByManifest;
    }
    if (!mp.allow_all) {
        if (!pkg_policy.containsPkg(mp.allow.items, pkg_name)) {
            return error.PkgDeniedByManifest;
        }
    } else {
        const ch = verified_charter_opt orelse return error.PkgDeniedByCharter;
        if (!charterExplicitlyAllowsPkg(ch, sw_opt, pkg_name)) {
            return error.PkgDeniedByCharter;
        }
    }
    if (graph_opt) |g| {
        if (mp.deny.items.len > 0) {
            const ok = try index.isPackagePermitted(
                allocator,
                g,
                mp,
                mp,
                pkg_name,
            );
            if (!ok) return error.PkgDeniedByManifest;
            if (try dependsTransitivelyOnDenied(
                allocator,
                g,
                mp.deny.items,
                pkg_name,
            )) {
                return error.PkgDeniedByManifest;
            }
        }
    }
}

fn loadVerifiedLocalApkGraph(
    allocator: std.mem.Allocator,
    require_root: bool,
) ?index.ApkGraph {
    const suffix = "/" ++ sysconfig.DEFAULT_APK_BRANCH ++ "/" ++
        sysconfig.DEFAULT_APK_REPO ++ "/riscv64/APKINDEX.tar.gz";
    const cands = [_][]const u8{
        sysconfig.DEFAULT_APK_SEED_DIR ++ suffix,
        sysconfig.DEFAULT_PKG_CACHE_DIR ++ suffix,
    };
    for (cands) |p| {
        const gz = trusted_file.readRootOwnedAlloc(
            allocator,
            p,
            index.MAX_APKINDEX_BYTES,
            require_root,
        ) catch continue;
        defer allocator.free(gz);
        const raw = verify.verifySignedApkIndex(
            allocator,
            gz,
            &verify.DEFAULT_APK_KEY_DIRS,
        ) catch continue;
        defer allocator.free(raw);
        return index.ApkGraph.parse(allocator, raw) catch continue;
    }
    return null;
}

fn isActiveCharterVerified(
    client: *api.DiosixClient,
    active: *const charter.ParsedCharter,
) bool {
    const m_info = client.getMission(null) catch
        std.mem.zeroes(api.MissionArgs);
    const c_info = client.getCharter() catch std.mem.zeroes(api.CharterArgs);
    if (m_info.is_sealed != 0) {
        return std.mem.eql(u8, &active.sha384_bytes, &m_info.charter_hash);
    }
    if (c_info.is_sealed != 0) {
        return std.mem.eql(u8, &active.sha384_bytes, &c_info.charter_hash);
    }
    const pinned = charter_ops.loadPinnedPrincipalKey() orelse return false;
    return charter.verifyCharterSignature(active, &pinned);
}

/// Authoritative UID 0 gate for `install_pkg` (used by broker and root loop).
pub fn isInstallPermitted(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    pkg_name: []const u8,
) !void {
    if (!isValidInstallPkgName(pkg_name)) return error.InvalidPkgName;
    if (client.dev_fd == null) return error.DeviceUnavailable;
    var mp = try pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        common.CID_SELF,
    );
    defer mp.deinit(allocator);

    const req_root = !builtin.is_test;
    var active_opt: ?*charter.ParsedCharter = null;
    defer if (active_opt) |a| allocator.destroy(a);
    if (trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        common.MAX_MANIFEST_SIZE,
        req_root,
    )) |raw| {
        defer allocator.free(raw);
        const a = try allocator.create(charter.ParsedCharter);
        if (charter.parseCharterTomlInto(raw, a)) |_| {
            if (isActiveCharterVerified(client, a)) {
                active_opt = a;
            } else {
                allocator.destroy(a);
            }
        } else |_| {
            allocator.destroy(a);
        }
    } else |_| {}

    var sw_opt: ?*appliance_spec.SwarmApplianceConfig = null;
    defer if (sw_opt) |sw| allocator.destroy(sw);
    if (trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.MISSION_SWARM_TOML_PATH,
        common.MAX_MANIFEST_SIZE,
        req_root,
    )) |raw| {
        defer allocator.free(raw);
        const sw = try allocator.create(appliance_spec.SwarmApplianceConfig);
        if (appliance_spec.parseSwarmTomlInto(raw, sw)) |_| {
            sw_opt = sw;
        } else |_| {
            allocator.destroy(sw);
        }
    } else |_| {}

    var graph_opt = if (mp.deny.items.len > 0)
        loadVerifiedLocalApkGraph(allocator, req_root)
    else
        null;
    defer if (graph_opt) |*g| g.deinit(allocator);

    try evaluateInstallPolicy(
        allocator,
        &mp,
        active_opt,
        sw_opt,
        if (graph_opt) |*g| g else null,
        pkg_name,
    );
}

test "pkg/install: deny precedence beats Charter allowlist & blocks .apk" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const ch = try alloc.create(charter.ParsedCharter);
    defer alloc.destroy(ch);
    try charter.parseCharterTomlInto(
        \\[charter]
        \\id = "pkg-test"
        \\version = 1
        \\[[units]]
        \\id = "web"
        \\packages = "jq,curl"
        \\[[units]]
        \\id = "wild"
        \\packages = "*"
    ,
        ch,
    );

    // Regression: # diosix-pkg-deny MUST win even when Charter lists "curl".
    var mp_deny = try pkg_policy.parsePolicy(
        alloc,
        "# diosix-pkg-allow: *\n# diosix-pkg-deny: curl\n",
    );
    defer mp_deny.deinit(alloc);
    try t.expectError(
        error.PkgDeniedByManifest,
        evaluateInstallPolicy(alloc, &mp_deny, ch, null, null, "curl"),
    );
    try evaluateInstallPolicy(alloc, &mp_deny, ch, null, null, "jq");
    // Unlisted pkg is denied even if another unit declares "*".
    try t.expectError(
        error.PkgDeniedByCharter,
        evaluateInstallPolicy(alloc, &mp_deny, ch, null, null, "nmap"),
    );

    // Non-allow-all parent ceiling denies packages outside manifest allowlist.
    var mp_lim = try pkg_policy.parsePolicy(
        alloc,
        "# diosix-pkg-allow: jq\n",
    );
    defer mp_lim.deinit(alloc);
    try evaluateInstallPolicy(alloc, &mp_lim, ch, null, null, "jq");
    try t.expectError(
        error.PkgDeniedByManifest,
        evaluateInstallPolicy(alloc, &mp_lim, ch, null, null, "curl"),
    );

    // Invalid names (.apk, URLs, flags, *, none) rejected.
    for ([_][]const u8{
        "/tmp/x.apk",
        "foo.apk",
        "https://evil/x.apk",
        "--allow-untrusted",
        "*",
        "none",
    }) |bad| {
        try t.expectError(
            error.InvalidPkgName,
            evaluateInstallPolicy(alloc, &mp_deny, ch, null, null, bad),
        );
    }

    // Transitive deny via APKINDEX.
    var graph = try index.ApkGraph.parse(
        alloc,
        "C:Q1\nP:jq\nV:1-r0\nD:curl\n\nC:Q2\nP:curl\nV:1-r0\n\n",
    );
    defer graph.deinit(alloc);
    try t.expectError(
        error.PkgDeniedByManifest,
        evaluateInstallPolicy(alloc, &mp_deny, ch, null, &graph, "jq"),
    );
}
