// Workload Role Profile Resolution (Root, Steward, Unit) for :8080 Mission.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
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
    active: *const charter_mod.ParsedCharter,
    sw_opt: ?*const appliance_spec.SwarmApplianceConfig,
) ?WorkloadProfile {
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
            const p_src = if (bundleRelExists(prel))
                prel
            else
                "INSTRUCTIONS.md";
            common.setFixedBuf(&prof.prompt_buf, &prof.prompt_len, p_src);
            var stmp: [128]u8 = undefined;
            const srel = st.resolveStartupRel(&stmp);
            if (bundleHasSignedEntry(active, srel) and bundleRelExists(srel)) {
                common.setFixedBuf(&prof.startup_buf, &prof.startup_len, srel);
            }
            return prof;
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
        const p_src = if (bundleRelExists(u_prompt))
            u_prompt
        else
            "INSTRUCTIONS.md";
        common.setFixedBuf(&prof.prompt_buf, &prof.prompt_len, p_src);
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
            var prof = WorkloadProfile{
                .role = .unit,
                .allowed_csv = allocator.dupe(u8, "*") catch return null,
            };
            common.setFixedBuf(&prof.unit_buf, &prof.unit_len, vm_name);
            const p_src = if (has_p) u_prompt else "INSTRUCTIONS.md";
            common.setFixedBuf(&prof.prompt_buf, &prof.prompt_len, p_src);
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
    common.setFixedBuf(&prof.prompt_buf, &prof.prompt_len, "INSTRUCTIONS.md");
    return prof;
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
        return resolveProfileForVmName(allocator, entry.name, active, sw_opt);
    }
    return null;
}

test "pkg/mission/profile: matches units and steward profiles" {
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
    var prof = resolveProfileForVmName(t.allocator, "ops-steward", ch, sw).?;
    defer prof.deinit(t.allocator);
    try t.expectEqual(RoleKind.steward, prof.role);
    try t.expectEqualStrings("mesh-health-ops", prof.allowed_csv);
    const dyn_p = resolveProfileForVmName(t.allocator, "child-a", ch, sw).?;
    defer @constCast(&dyn_p).deinit(t.allocator);
    try t.expectEqual(RoleKind.unknown, dyn_p.role);
    try t.expect(appliance_spec.isValidSwarmSlug("child-a"));
}
