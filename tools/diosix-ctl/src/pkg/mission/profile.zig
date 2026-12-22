// Workload Role Profile Resolution (Root, Steward, Unit) for :8080 Mission.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const skills = @import("../../agent/skills.zig");
const charter_mod = @import("../../charter.zig");
const common = @import("../../common.zig");
const registry = @import("../../registry.zig");
const appliance_spec = @import("../../swarm/appliance/spec.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const RoleKind = enum {
    root,
    steward,
    unit,
    unknown,
};

pub const WorkloadProfile = struct {
    unit_buf: [64]u8 = @splat(0),
    unit_len: usize = 0,
    role: RoleKind = .unknown,
    prompt_buf: [128]u8 = @splat(0),
    prompt_len: usize = 0,
    startup_buf: [128]u8 = @splat(0),
    startup_len: usize = 0,
    allowed_csv: []u8,

    pub fn unitName(self: *const WorkloadProfile) []const u8 {
        return self.unit_buf[0..self.unit_len];
    }

    pub fn promptRel(self: *const WorkloadProfile) []const u8 {
        return self.prompt_buf[0..self.prompt_len];
    }

    pub fn startupRel(self: *const WorkloadProfile) []const u8 {
        return self.startup_buf[0..self.startup_len];
    }

    pub fn deinit(self: *WorkloadProfile, allocator: std.mem.Allocator) void {
        allocator.free(self.allowed_csv);
    }
};

pub fn matchUnitForVmName(
    active: *const charter_mod.ParsedCharter,
    vm_name: []const u8,
) ?*const charter_mod.WorkloadUnit {
    var best: ?*const charter_mod.WorkloadUnit = null;
    var best_len: usize = 0;
    for (active.units[0..active.unit_count]) |*u| {
        const uid = u.id();
        if (uid.len == 0) continue;
        const exact = std.mem.eql(u8, vm_name, uid);
        const prefixed = vm_name.len > uid.len and
            std.mem.startsWith(u8, vm_name, uid) and
            vm_name[uid.len] == '-';
        if ((exact or prefixed) and uid.len > best_len) {
            best = u;
            best_len = uid.len;
        }
    }
    return best;
}

pub fn bundleRelExists(rel: []const u8) bool {
    if (rel.len == 0 or
        !charter_mod.contract.isSafeBundleRelPath(rel)) return false;
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = std.fmt.bufPrintSentinel(
        &pbuf,
        "{s}/{s}",
        .{ sysconfig.MISSION_BUNDLE_DIR, rel },
        0,
    ) catch return false;
    return common.fileExistsPath(pz.ptr);
}

pub fn bundleHasSignedEntry(
    active: *const charter_mod.ParsedCharter,
    rel: []const u8,
) bool {
    for (active.bundle_files[0..active.bundle_file_count]) |*entry| {
        if (std.mem.eql(u8, entry.path(), rel)) return true;
    }
    return false;
}

pub fn resolveProfileForVmName(
    allocator: std.mem.Allocator,
    vm_name: []const u8,
    is_steward: bool,
    active: *const charter_mod.ParsedCharter,
    sw_opt: ?*const appliance_spec.SwarmApplianceConfig,
) ?WorkloadProfile {
    if (is_steward) {
        if (sw_opt) |sw| {
            if (sw.findSteward(vm_name)) |st| {
                var prof = WorkloadProfile{
                    .role = .steward,
                    .allowed_csv = allocator.dupe(
                        u8,
                        st.skillsCsv(),
                    ) catch return null,
                };
                common.setFixedBuf(&prof.unit_buf, &prof.unit_len, st.id());
                var ptmp: [128]u8 = undefined;
                const prel = st.resolvePromptRel(&ptmp);
                if (bundleRelExists(prel)) {
                    common.setFixedBuf(
                        &prof.prompt_buf,
                        &prof.prompt_len,
                        prel,
                    );
                }
                var stmp: [128]u8 = undefined;
                const srel = st.resolveStartupRel(&stmp);
                if (bundleHasSignedEntry(active, srel) and
                    bundleRelExists(srel))
                {
                    common.setFixedBuf(
                        &prof.startup_buf,
                        &prof.startup_len,
                        srel,
                    );
                }
                return prof;
            }
        }
    }
    if (matchUnitForVmName(active, vm_name)) |u| {
        var prof = WorkloadProfile{
            .role = .unit,
            .allowed_csv = allocator.dupe(u8, u.skills()) catch return null,
        };
        common.setFixedBuf(&prof.unit_buf, &prof.unit_len, u.id());
        var pbuf: [128]u8 = undefined;
        const u_prompt = std.fmt.bufPrint(
            &pbuf,
            "prompts/units/{s}.md",
            .{u.id()},
        ) catch "";
        // DSX-055: never fall back to INSTRUCTIONS.md (which holds the
        // Steward's private prompt on depth-1 Stewards).
        if (bundleRelExists(u_prompt)) {
            common.setFixedBuf(&prof.prompt_buf, &prof.prompt_len, u_prompt);
        }
        var sbuf: [128]u8 = undefined;
        const u_start = std.fmt.bufPrint(
            &sbuf,
            "startup/units/{s}.sh",
            .{u.id()},
        ) catch "";
        if (bundleHasSignedEntry(active, u_start) and
            bundleRelExists(u_start))
        {
            common.setFixedBuf(&prof.startup_buf, &prof.startup_len, u_start);
        }
        return prof;
    }
    if (appliance_spec.isValidSwarmSlug(vm_name)) {
        var pbuf: [128]u8 = undefined;
        const u_prompt = std.fmt.bufPrint(
            &pbuf,
            "prompts/units/{s}.md",
            .{vm_name},
        ) catch "";
        var sbuf: [128]u8 = undefined;
        const u_start = std.fmt.bufPrint(
            &sbuf,
            "startup/units/{s}.sh",
            .{vm_name},
        ) catch "";
        const has_p = bundleRelExists(u_prompt);
        const has_s = bundleHasSignedEntry(active, u_start) and
            bundleRelExists(u_start);
        if (has_p or has_s) {
            // DSX-055 / DSX-091: unlisted slugs receive empty skills (""),
            // never wildcard "*", and never fall back to Steward prompt.
            var prof = WorkloadProfile{
                .role = .unit,
                .allowed_csv = allocator.dupe(u8, "") catch return null,
            };
            common.setFixedBuf(&prof.unit_buf, &prof.unit_len, vm_name);
            if (has_p) {
                common.setFixedBuf(
                    &prof.prompt_buf,
                    &prof.prompt_len,
                    u_prompt,
                );
            }
            if (has_s) {
                common.setFixedBuf(
                    &prof.startup_buf,
                    &prof.startup_len,
                    u_start,
                );
            }
            return prof;
        }
    }
    var prof = WorkloadProfile{
        .role = .unknown,
        .allowed_csv = allocator.dupe(u8, "") catch return null,
    };
    common.setFixedBuf(&prof.unit_buf, &prof.unit_len, vm_name);
    return prof;
}

/// Reports whether a depth-1 Steward may fetch `rel` from `/v1/mission/bundle/`
/// to propagate verified depth-2 unit sub-bundles and swarm configuration.
pub fn isStewardPropagableRel(rel: []const u8) bool {
    if (!charter_mod.contract.isSafeBundleRelPath(rel)) return false;
    if (std.mem.eql(u8, rel, "swarm.toml")) return true;
    return std.mem.startsWith(u8, rel, "prompts/units/") or
        std.mem.startsWith(u8, rel, "startup/units/");
}

pub const MissionRoute = union(enum) {
    manifest,
    instructions,
    rules,
    charter_toml,
    startup,
    bundle_file: []const u8,
    skill_md: []const u8,
    skill_ref: struct { name: []const u8, rel: []const u8 },
};

const StaticRouteKey = enum {
    @"manifest.json",
    @"instructions.md",
    @"rules.md",
    @"charter.toml",
    @"startup.sh",
};

pub fn parseMissionRoute(url_path: []const u8) ?MissionRoute {
    const pfx = "/v1/mission/";
    if (!std.mem.startsWith(u8, url_path, pfx)) return null;
    const rel = url_path[pfx.len..];
    if (std.meta.stringToEnum(StaticRouteKey, rel)) |sk| {
        return switch (sk) {
            .@"manifest.json" => .manifest,
            .@"instructions.md" => .instructions,
            .@"rules.md" => .rules,
            .@"charter.toml" => .charter_toml,
            .@"startup.sh" => .startup,
        };
    }
    const bnd_pfx = "bundle/";
    if (std.mem.startsWith(u8, rel, bnd_pfx)) {
        const sub = rel[bnd_pfx.len..];
        if (!isStewardPropagableRel(sub)) return null;
        return .{ .bundle_file = sub };
    }
    const sk_pfx = "skills/";
    if (!std.mem.startsWith(u8, rel, sk_pfx)) return null;
    const after_sk = rel[sk_pfx.len..];
    const slash = std.mem.indexOfScalar(u8, after_sk, '/') orelse return null;
    const sk_name = after_sk[0..slash];
    const sub = after_sk[slash + 1 ..];
    if (!skills.isValidSkillName(sk_name)) return null;
    if (std.mem.eql(u8, sub, "SKILL.md")) return .{ .skill_md = sk_name };
    if (!skills.isSafeSubpath(sub)) return null;
    return .{ .skill_ref = .{ .name = sk_name, .rel = sub } };
}

pub fn resolveWorkloadProfileForCid(
    allocator: std.mem.Allocator,
    cid: usize,
    active: *const charter_mod.ParsedCharter,
    sw_opt: ?*const appliance_spec.SwarmApplianceConfig,
) ?WorkloadProfile {
    if (cid == 0) {
        var prof = WorkloadProfile{
            .role = .root,
            .allowed_csv = allocator.dupe(u8, "*") catch return null,
        };
        common.setFixedBuf(&prof.unit_buf, &prof.unit_len, "root");
        const rp = if (sw_opt) |sw| sw.rootPrompt() else "prompts/root.md";
        const p_src = if (bundleRelExists(rp)) rp else "INSTRUCTIONS.md";
        common.setFixedBuf(&prof.prompt_buf, &prof.prompt_len, p_src);
        return prof;
    }
    const reg = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return null;
    defer common.unmapBinaryFile(reg);

    var iter = registry.GuestRegistryIter.init(reg);
    while (iter.next()) |entry| {
        if (entry.cid != cid) continue;
        return resolveProfileForVmName(
            allocator,
            entry.name,
            entry.steward,
            active,
            sw_opt,
        );
    }
    return null;
}

test "pkg/mission/profile: matches units and enforces steward flag" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const ch = try t.allocator.create(charter_mod.ParsedCharter);
    defer t.allocator.destroy(ch);
    ch.* = .{};
    const u = ch.findOrCreateUnit("db").?;
    common.setFixedBuf(&u.skills_buf, &u.skills_len, "db-ops");
    try t.expectEqualStrings("db", matchUnitForVmName(ch, "db-1").?.id());
    try t.expect(matchUnitForVmName(ch, "web-1") == null);

    const sw = try t.allocator.create(appliance_spec.SwarmApplianceConfig);
    defer t.allocator.destroy(sw);
    try appliance_spec.parseSwarmTomlInto(
        "[swarm]\nname=\"t\"\n[[stewards]]\nid=\"ops-steward\"\n" ++
            "skills=\"mesh-health-ops\"\n",
        sw,
    );
    var prof = resolveProfileForVmName(
        t.allocator,
        "ops-steward",
        true,
        ch,
        sw,
    ).?;
    defer prof.deinit(t.allocator);
    try t.expectEqual(RoleKind.steward, prof.role);
    try t.expectEqualStrings("mesh-health-ops", prof.allowed_csv);
    // GAP-085: non-steward child named after a steward MUST NOT get .steward.
    var spoof = resolveProfileForVmName(
        t.allocator,
        "ops-steward",
        false,
        ch,
        sw,
    ).?;
    defer spoof.deinit(t.allocator);
    try t.expect(spoof.role != .steward);
    try t.expectEqualStrings("", spoof.allowed_csv);
    const dyn_p = resolveProfileForVmName(
        t.allocator,
        "child-a",
        false,
        ch,
        sw,
    ).?;
    defer @constCast(&dyn_p).deinit(t.allocator);
    try t.expectEqual(RoleKind.unknown, dyn_p.role);
    try t.expectEqualStrings("", dyn_p.allowed_csv);
    try t.expectEqualStrings("", dyn_p.promptRel());
    try t.expect(appliance_spec.isValidSwarmSlug("child-a"));

    // DSX-055: declared unit with absent prompt does NOT fall back to
    // INSTRUCTIONS.md (Steward prompt), preventing prompt leakage.
    var db_p = resolveProfileForVmName(t.allocator, "db-1", false, ch, sw).?;
    defer db_p.deinit(t.allocator);
    try t.expectEqual(RoleKind.unit, db_p.role);
    try t.expect(!std.mem.eql(u8, db_p.promptRel(), "INSTRUCTIONS.md"));
    try t.expect(isStewardPropagableRel("prompts/units/web.md"));
    try t.expect(isStewardPropagableRel("startup/units/web.sh"));
    try t.expect(isStewardPropagableRel("swarm.toml"));
    try t.expect(!isStewardPropagableRel("prompts/stewards/other.md"));
    try t.expect(!isStewardPropagableRel("INSTRUCTIONS.md"));
}
