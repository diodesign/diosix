// Attenuated Per-Workload Mission, Prompt & Skill HTTP Server (:8080).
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
const appliance_spec = @import("../swarm/appliance/spec.zig");
const sysconfig = @import("../sysconfig.zig");
pub const io = @import("mission/io.zig");
pub const profile = @import("mission/profile.zig");
pub const sync = @import("mission/sync.zig");

const MAX_MISSION_GET_BYTES = sync.MAX_MISSION_GET_BYTES;
pub const RoleKind = profile.RoleKind;
pub const WorkloadProfile = profile.WorkloadProfile;
pub const syncFromParentMission = sync.syncFromParentMission;
pub const readRelFileNoFollowAlloc = io.readRelFileNoFollowAlloc;

pub const MissionRoute = profile.MissionRoute;
pub const parseMissionRoute = profile.parseMissionRoute;

fn sendMissionText(
    cfd: i32,
    status: u16,
    reason: []const u8,
    ct: []const u8,
    body: []const u8,
    is_head: bool,
) void {
    var hbuf: [512]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hbuf,
        "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\n" ++
            "Content-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, reason, ct, body.len },
    ) catch return;
    net_http.writeAllFd(cfd, hdr) catch return;
    if (!is_head and body.len > 0) net_http.writeAllFd(cfd, body) catch {};
}

fn sendBundleFileOr404(
    allocator: std.mem.Allocator,
    cfd: i32,
    rel: []const u8,
    ct: []const u8,
    missing_msg: []const u8,
    is_head: bool,
) void {
    if (!charter_mod.contract.isSafeBundleRelPath(rel)) {
        return sendMissionText(
            cfd,
            404,
            "Not Found",
            "text/plain",
            missing_msg,
            is_head,
        );
    }
    const raw = io.readRelFileNoFollowAlloc(
        allocator,
        sysconfig.MISSION_BUNDLE_DIR,
        rel,
        MAX_MISSION_GET_BYTES,
    ) catch {
        return sendMissionText(
            cfd,
            404,
            "Not Found",
            "text/plain",
            missing_msg,
            is_head,
        );
    };
    defer allocator.free(raw);
    sendMissionText(cfd, 200, "OK", ct, raw, is_head);
}

fn handleManifestJson(
    allocator: std.mem.Allocator,
    cfd: i32,
    active: *const charter_mod.ParsedCharter,
    prof: *const WorkloadProfile,
    is_head: bool,
) void {
    const sk_list: ?[]skills.SkillEntry = skills.listSkills(
        allocator,
        prof.allowed_csv,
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

    var rb: [common.MAX_PATH_LEN]u8 = undefined;
    const has_inst = prof.prompt_len > 0 and
        profile.bundleRelExists(prof.promptRel());
    const has_rules = if (common.toPathZ(
        sysconfig.MISSION_RULES_PATH,
        &rb,
    )) |pz| common.fileExistsPath(pz.ptr) else false;
    const has_startup = prof.startup_len > 0;

    const id_esc = common.escapeJsonAlloc(allocator, active.id()) catch return;
    defer allocator.free(id_esc);
    const u_esc = common.escapeJsonAlloc(allocator, prof.unitName()) catch
        return;
    defer allocator.free(u_esc);
    const a_esc = common.escapeJsonAlloc(allocator, prof.allowed_csv) catch
        return;
    defer allocator.free(a_esc);
    const p_esc = common.escapeJsonAlloc(allocator, prof.promptRel()) catch
        return;
    defer allocator.free(p_esc);
    const s_esc = common.escapeJsonAlloc(allocator, prof.startupRel()) catch
        return;
    defer allocator.free(s_esc);

    const body = allocator.print(
        "{{\"charter_id\":\"{s}\",\"version\":{d},\"unit\":\"{s}\"," ++
            "\"role\":\"{s}\",\"allowed_skills\":\"{s}\"," ++
            "\"has_instructions\":{},\"prompt_path\":\"{s}\"," ++
            "\"has_rules\":{},\"has_startup\":{}," ++
            "\"startup_path\":\"{s}\",\"skills\":{s}}}\n",
        .{
            id_esc,
            active.version,
            u_esc,
            @tagName(prof.role),
            a_esc,
            has_inst,
            p_esc,
            has_rules,
            has_startup,
            s_esc,
            sk_arr.items,
        },
    ) catch return;
    defer allocator.free(body);
    sendMissionText(cfd, 200, "OK", "application/json", body, is_head);
}

fn serveInstructionsForProfile(
    allocator: std.mem.Allocator,
    cfd: i32,
    prof: *const WorkloadProfile,
    is_head: bool,
) void {
    // DSX-055: never fall back to Steward's own INSTRUCTIONS.md when a
    // depth-2 unit prompt is absent — return 404.
    if (prof.prompt_len == 0 or !profile.bundleRelExists(prof.promptRel())) {
        return sendMissionText(
            cfd,
            404,
            "Not Found",
            "text/plain",
            "Unit prompt absent\n",
            is_head,
        );
    }
    sendBundleFileOr404(
        allocator,
        cfd,
        prof.promptRel(),
        "text/markdown",
        "Unit prompt absent\n",
        is_head,
    );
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

    const active = allocator.create(charter_mod.ParsedCharter) catch return;
    defer allocator.destroy(active);
    active.* = .{};
    _ = charter_ops.loadActiveCharterFileInto(active);

    const sw_cfg = allocator.create(appliance_spec.SwarmApplianceConfig) catch
        return;
    defer allocator.destroy(sw_cfg);
    const sw_opt: ?*const appliance_spec.SwarmApplianceConfig =
        if (appliance_spec.loadInstalledSwarmConfigInto(sw_cfg))
            sw_cfg
        else
            null;

    _ = client;
    var prof = profile.resolveWorkloadProfileForCid(
        allocator,
        cid,
        active,
        sw_opt,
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
    defer prof.deinit(allocator);

    switch (route) {
        .manifest => return handleManifestJson(
            allocator,
            cfd,
            active,
            &prof,
            is_head,
        ),
        .instructions => return serveInstructionsForProfile(
            allocator,
            cfd,
            &prof,
            is_head,
        ),
        .bundle_file => |rel| {
            if (prof.role != .steward and prof.role != .root) {
                return sendMissionText(
                    cfd,
                    403,
                    "Forbidden",
                    "text/plain",
                    "Bundle propagation restricted to Stewards\n",
                    is_head,
                );
            }
            if (!profile.isStewardPropagableRel(rel) or
                !profile.bundleHasSignedEntry(active, rel))
            {
                return sendMissionText(
                    cfd,
                    404,
                    "Not Found",
                    "text/plain",
                    "Bundle file absent\n",
                    is_head,
                );
            }
            return sendBundleFileOr404(
                allocator,
                cfd,
                rel,
                "text/plain",
                "Bundle file absent\n",
                is_head,
            );
        },
        .rules => return sendBundleFileOr404(
            allocator,
            cfd,
            "RULES.md",
            "text/markdown",
            "RULES.md absent\n",
            is_head,
        ),
        .charter_toml => {
            const raw = io.readAbsFileNoFollowAlloc(
                allocator,
                sysconfig.ACTIVE_CHARTER_STATE_PATH,
                common.MAX_MANIFEST_SIZE,
            ) catch {
                return sendMissionText(
                    cfd,
                    404,
                    "Not Found",
                    "text/plain",
                    "Active Charter absent\n",
                    is_head,
                );
            };
            defer allocator.free(raw);
            return sendMissionText(
                cfd,
                200,
                "OK",
                "application/toml",
                raw,
                is_head,
            );
        },
        .startup => {
            if (prof.startup_len == 0) {
                return sendMissionText(
                    cfd,
                    404,
                    "Not Found",
                    "text/plain",
                    "No startup script for workload\n",
                    is_head,
                );
            }
            return sendBundleFileOr404(
                allocator,
                cfd,
                prof.startupRel(),
                "text/x-shellscript",
                "Startup script absent\n",
                is_head,
            );
        },
        .skill_md => |sk_name| {
            if (!skills.isSkillAllowedByCsv(sk_name, prof.allowed_csv)) {
                return sendMissionText(
                    cfd,
                    403,
                    "Forbidden",
                    "text/plain",
                    "Skill denied for workload\n",
                    is_head,
                );
            }
            const base_dir = if (skills.isReservedPlatformSkill(sk_name))
                sysconfig.BUILTIN_SKILLS_DIR
            else
                sysconfig.MISSION_SKILLS_DIR;
            const rel = allocator.print("{s}/SKILL.md", .{sk_name}) catch
                return;
            defer allocator.free(rel);
            const raw = readRelFileNoFollowAlloc(
                allocator,
                base_dir,
                rel,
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
            defer allocator.free(raw);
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
                prof.allowed_csv,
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
            return sendMissionText(
                cfd,
                200,
                "OK",
                "text/plain",
                data,
                is_head,
            );
        },
    }
}

test "pkg/mission: route parser, traversal rejection & submodules" {
    std.testing.refAllDecls(@This());
    _ = io;
    _ = profile;
    _ = sync;
    const t = std.testing;
    try t.expect(parseMissionRoute("/v1/mission/manifest.json").? == .manifest);
    try t.expect(
        parseMissionRoute("/v1/mission/charter.toml").? == .charter_toml,
    );
    try t.expect(parseMissionRoute("/v1/mission/startup.sh").? == .startup);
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
    const br = parseMissionRoute("/v1/mission/bundle/prompts/units/web.md").?;
    try t.expectEqualStrings("prompts/units/web.md", br.bundle_file);
    try t.expect(
        parseMissionRoute("/v1/mission/bundle/INSTRUCTIONS.md") == null,
    );
    try t.expect(
        parseMissionRoute("/v1/mission/bundle/../etc/passwd") == null,
    );
    // DSX-055: absent unit prompt returns HTTP 404 instead of Steward prompt.
    var pair: [2]i32 = undefined;
    try t.expectEqual(@as(isize, 0), @as(
        isize,
        @bitCast(linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
            0,
            &pair,
        )),
    ));
    defer {
        _ = linux.close(pair[0]);
        _ = linux.close(pair[1]);
    }
    var empty_p = WorkloadProfile{
        .role = .unit,
        .allowed_csv = try t.allocator.dupe(u8, ""),
    };
    defer empty_p.deinit(t.allocator);
    serveInstructionsForProfile(t.allocator, pair[0], &empty_p, false);
    var rb: [128]u8 = undefined;
    const rn: isize = @bitCast(linux.read(pair[1], &rb, rb.len));
    try t.expect(rn > 0);
    try t.expect(std.mem.startsWith(u8, rb[0..@intCast(rn)], "HTTP/1.1 404 "));
}
