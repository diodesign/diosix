// Attenuated Per-Workload Mission & Skill HTTP Distribution Server (:8080).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const skills = @import("../agent/skills.zig");
const charter_mod = @import("../charter.zig");
const charter_ops = @import("../charter/ops.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const registry = @import("../registry.zig");
const confined = @import("../storage/seed/confined.zig");
const sysconfig = @import("../sysconfig.zig");

const MAX_MISSION_GET_BYTES: usize = 256 * 1024;

pub const MissionRoute = union(enum) {
    manifest,
    instructions,
    rules,
    skill_md: []const u8,
    skill_ref: struct { name: []const u8, rel: []const u8 },
};

pub fn parseMissionRoute(url_path: []const u8) ?MissionRoute {
    const pfx = "/v1/mission/";
    if (!std.mem.startsWith(u8, url_path, pfx)) return null;
    const rel = url_path[pfx.len..];
    if (std.mem.eql(u8, rel, "manifest.json")) return .manifest;
    if (std.mem.eql(u8, rel, "instructions.md")) return .instructions;
    if (std.mem.eql(u8, rel, "rules.md")) return .rules;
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

fn matchUnitForVmName(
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

fn resolveAllowedSkillsForCid(
    allocator: std.mem.Allocator,
    cid: usize,
    active: *const charter_mod.ParsedCharter,
    unit_out_buf: *[64]u8,
    unit_len: *usize,
) ?[]u8 {
    if (cid == 0) {
        common.setFixedBuf(unit_out_buf, unit_len, "root");
        return allocator.dupe(u8, "*") catch null;
    }
    const reg = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return null;
    defer common.unmapBinaryFile(reg);

    var iter = registry.GuestRegistryIter.init(reg);
    while (iter.next()) |entry| {
        if (entry.cid != cid) continue;
        if (matchUnitForVmName(active, entry.name)) |u| {
            common.setFixedBuf(unit_out_buf, unit_len, u.id());
            return allocator.dupe(u8, u.skills()) catch null;
        }
        common.setFixedBuf(unit_out_buf, unit_len, entry.name);
        return allocator.dupe(u8, "") catch null;
    }
    return null;
}

fn sendMissionText(
    cfd: i32,
    status: u16,
    reason: []const u8,
    ct: []const u8,
    body: []const u8,
    is_head: bool,
) void {
    const payload = if (is_head) "" else body;
    net_http.writeHttpResponse(cfd, status, reason, ct, payload) catch {};
}

fn handleManifestJson(
    allocator: std.mem.Allocator,
    cfd: i32,
    active: *const charter_mod.ParsedCharter,
    unit_name: []const u8,
    allowed_csv: []const u8,
    is_head: bool,
) void {
    const sk_list: ?[]skills.SkillEntry = skills.listSkills(
        allocator,
        allowed_csv,
    ) catch null;
    defer if (sk_list) |items| skills.freeSkills(allocator, items);

    var sk_arr = std.ArrayList(u8).empty;
    defer sk_arr.deinit(allocator);
    sk_arr.append(allocator, '[') catch return;
    if (sk_list) |items| {
        for (items, 0..) |s, idx| {
            if (idx > 0) sk_arr.append(allocator, ',') catch return;
            const n_esc = common.escapeJsonAlloc(allocator, s.name) catch
                return;
            defer allocator.free(n_esc);
            const item = allocator.print("\"{s}\"", .{n_esc}) catch return;
            defer allocator.free(item);
            sk_arr.appendSlice(allocator, item) catch return;
        }
    }
    sk_arr.append(allocator, ']') catch return;

    var ib: [common.MAX_PATH_LEN]u8 = undefined;
    var rb: [common.MAX_PATH_LEN]u8 = undefined;
    const has_inst = if (common.toPathZ(
        sysconfig.MISSION_INSTRUCTIONS_PATH,
        &ib,
    )) |pz| common.fileExistsPath(pz.ptr) else false;
    const has_rules = if (common.toPathZ(
        sysconfig.MISSION_RULES_PATH,
        &rb,
    )) |pz| common.fileExistsPath(pz.ptr) else false;

    const id_esc = common.escapeJsonAlloc(allocator, active.id()) catch return;
    defer allocator.free(id_esc);
    const u_esc = common.escapeJsonAlloc(allocator, unit_name) catch return;
    defer allocator.free(u_esc);
    const a_esc = common.escapeJsonAlloc(allocator, allowed_csv) catch return;
    defer allocator.free(a_esc);

    const body = allocator.print(
        "{{\"charter_id\":\"{s}\",\"version\":{d},\"unit\":\"{s}\"," ++
            "\"allowed_skills\":\"{s}\",\"has_instructions\":{}," ++
            "\"has_rules\":{},\"skills\":{s}}}\n",
        .{
            id_esc,
            active.version,
            u_esc,
            a_esc,
            has_inst,
            has_rules,
            sk_arr.items,
        },
    ) catch return;
    defer allocator.free(body);
    sendMissionText(cfd, 200, "OK", "application/json", body, is_head);
}

pub fn handleMissionRequest(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    cid: usize,
    url_path: []const u8,
    is_head: bool,
) void {
    const route = parseMissionRoute(url_path) orelse {
        return sendMissionText(
            cfd,
            400,
            "Bad Request",
            "text/plain",
            "Invalid mission path\n",
            is_head,
        );
    };

    const active = charter_ops.loadActiveCharterFile() orelse
        charter_mod.ParsedCharter{};
    _ = client;
    var unit_buf: [64]u8 = @splat(0);
    var unit_len: usize = 0;
    const allowed_csv = resolveAllowedSkillsForCid(
        allocator,
        cid,
        &active,
        &unit_buf,
        &unit_len,
    ) orelse {
        return sendMissionText(
            cfd,
            403,
            "Forbidden",
            "text/plain",
            "Unknown caller workload\n",
            is_head,
        );
    };
    defer allocator.free(allowed_csv);
    const unit_name = unit_buf[0..unit_len];

    switch (route) {
        .manifest => return handleManifestJson(
            allocator,
            cfd,
            &active,
            unit_name,
            allowed_csv,
            is_head,
        ),
        .instructions => {
            const raw = common.readBinaryFile(
                sysconfig.MISSION_INSTRUCTIONS_PATH,
                MAX_MISSION_GET_BYTES,
            ) catch {
                return sendMissionText(
                    cfd,
                    404,
                    "Not Found",
                    "text/plain",
                    "INSTRUCTIONS.md absent\n",
                    is_head,
                );
            };
            defer common.unmapBinaryFile(raw);
            return sendMissionText(
                cfd,
                200,
                "OK",
                "text/markdown",
                raw,
                is_head,
            );
        },
        .rules => {
            const raw = common.readBinaryFile(
                sysconfig.MISSION_RULES_PATH,
                MAX_MISSION_GET_BYTES,
            ) catch {
                return sendMissionText(
                    cfd,
                    404,
                    "Not Found",
                    "text/plain",
                    "RULES.md absent\n",
                    is_head,
                );
            };
            defer common.unmapBinaryFile(raw);
            return sendMissionText(
                cfd,
                200,
                "OK",
                "text/markdown",
                raw,
                is_head,
            );
        },
        .skill_md => |sk_name| {
            if (!skills.isSkillAllowedByCsv(sk_name, allowed_csv)) {
                return sendMissionText(
                    cfd,
                    403,
                    "Forbidden",
                    "text/plain",
                    "Skill denied for workload\n",
                    is_head,
                );
            }
            const md_rel = if (skills.isReservedPlatformSkill(sk_name))
                allocator.print(
                    "{s}/{s}/SKILL.md",
                    .{ sysconfig.BUILTIN_SKILLS_DIR, sk_name },
                ) catch return
            else
                allocator.print(
                    "{s}/{s}/SKILL.md",
                    .{ sysconfig.MISSION_SKILLS_DIR, sk_name },
                ) catch return;
            defer allocator.free(md_rel);
            const raw = common.readBinaryFile(
                md_rel,
                skills.MAX_SKILL_BODY_BYTES,
            ) catch {
                return sendMissionText(
                    cfd,
                    404,
                    "Not Found",
                    "text/plain",
                    "Skill not found\n",
                    is_head,
                );
            };
            defer common.unmapBinaryFile(raw);
            return sendMissionText(
                cfd,
                200,
                "OK",
                "text/markdown",
                raw,
                is_head,
            );
        },
        .skill_ref => |sr| {
            const data = skills.readSkillRefFromDirs(
                allocator,
                sysconfig.BUILTIN_SKILLS_DIR,
                sysconfig.MISSION_SKILLS_DIR,
                sr.name,
                sr.rel,
                allowed_csv,
            ) catch |e| {
                const st: u16 = if (e == error.AccessDenied) 403 else 404;
                const rsn = if (st == 403) "Forbidden" else "Not Found";
                return sendMissionText(
                    cfd,
                    st,
                    rsn,
                    "text/plain",
                    "Skill reference unavailable\n",
                    is_head,
                );
            };
            defer allocator.free(data);
            return sendMissionText(cfd, 200, "OK", "text/plain", data, is_head);
        },
    }
}

const ManifestRespJson = struct {
    has_instructions: bool = false,
    has_rules: bool = false,
    skills: []const []const u8 = &.{},
};

/// Fetches scoped mission instructions, rules, and allowed skills from parent.
pub fn syncFromParentMission(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) void {
    if (!net_http.isHasParent(client)) return;
    const parent_ip = net_http.resolveParentIpv4(client);
    const resp = net_http.httpClientRequest(
        allocator,
        parent_ip,
        sysconfig.DEFAULT_PKG_PORT,
        "GET",
        "/v1/mission/manifest.json",
        null,
        "",
        64 * 1024,
    ) catch return;
    defer resp.deinit(allocator);
    if (resp.status >= 400) return;

    const parsed = std.json.parseFromSlice(
        ManifestRespJson,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    ) catch return;
    defer parsed.deinit();

    net_http.ensureDirRecursive(sysconfig.MISSION_BUNDLE_DIR);
    const bfd = confined.openRootDirFd(sysconfig.MISSION_BUNDLE_DIR) orelse
        return;
    defer _ = linux.close(bfd);

    if (parsed.value.has_instructions) {
        if (net_http.httpClientRequest(
            allocator,
            parent_ip,
            sysconfig.DEFAULT_PKG_PORT,
            "GET",
            "/v1/mission/instructions.md",
            null,
            "",
            MAX_MISSION_GET_BYTES,
        )) |ir| {
            defer ir.deinit(allocator);
            if (ir.status == 200) {
                _ = confined.writeFileRelConfined(
                    bfd,
                    "INSTRUCTIONS.md",
                    ir.body,
                    0o644,
                );
            }
        } else |_| {}
    }
    if (parsed.value.has_rules) {
        if (net_http.httpClientRequest(
            allocator,
            parent_ip,
            sysconfig.DEFAULT_PKG_PORT,
            "GET",
            "/v1/mission/rules.md",
            null,
            "",
            MAX_MISSION_GET_BYTES,
        )) |rr| {
            defer rr.deinit(allocator);
            if (rr.status == 200) {
                _ = confined.writeFileRelConfined(
                    bfd,
                    "RULES.md",
                    rr.body,
                    0o644,
                );
            }
        } else |_| {}
    }
    for (parsed.value.skills) |sk_name| {
        if (!skills.isValidSkillName(sk_name) or
            skills.isReservedPlatformSkill(sk_name))
        {
            continue;
        }
        const url = allocator.print(
            "/v1/mission/skills/{s}/SKILL.md",
            .{sk_name},
        ) catch continue;
        defer allocator.free(url);
        if (net_http.httpClientRequest(
            allocator,
            parent_ip,
            sysconfig.DEFAULT_PKG_PORT,
            "GET",
            url,
            null,
            "",
            skills.MAX_SKILL_BODY_BYTES,
        )) |sr| {
            defer sr.deinit(allocator);
            if (sr.status == 200) {
                var parsed_sk = skills.parseSkillMd(
                    allocator,
                    sk_name,
                    sr.body,
                    .mission,
                ) catch continue;
                parsed_sk.deinit(allocator);
                const rel = allocator.print(
                    "skills/{s}/SKILL.md",
                    .{sk_name},
                ) catch continue;
                defer allocator.free(rel);
                _ = confined.writeFileRelConfined(bfd, rel, sr.body, 0o644);
            }
        } else |_| {}
    }
}

test "pkg/mission: route parser, traversal rejection, and unit matching" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(parseMissionRoute("/v1/mission/manifest.json").? == .manifest);
    try t.expect(
        parseMissionRoute("/v1/mission/instructions.md").? == .instructions,
    );
    try t.expectEqualStrings(
        "db-ops",
        parseMissionRoute("/v1/mission/skills/db-ops/SKILL.md").?.skill_md,
    );
    const ref_r = parseMissionRoute(
        "/v1/mission/skills/db-ops/references/runbook.md",
    ).?.skill_ref;
    try t.expectEqualStrings("db-ops", ref_r.name);
    try t.expectEqualStrings("references/runbook.md", ref_r.rel);
    try t.expect(
        parseMissionRoute("/v1/mission/skills/db-ops/../etc/passwd") == null,
    );
    try t.expect(
        parseMissionRoute("/v1/mission/skills/db-ops/secrets/k.txt") == null,
    );

    var ch = charter_mod.ParsedCharter{};
    const u = ch.findOrCreateUnit("db").?;
    common.setFixedBuf(&u.skills_buf, &u.skills_len, "db-ops");
    try t.expectEqualStrings("db", matchUnitForVmName(&ch, "db-1").?.id());
    try t.expect(matchUnitForVmName(&ch, "web-1") == null);
}
