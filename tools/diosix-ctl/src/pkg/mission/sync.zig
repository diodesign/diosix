// Parent-to-Child Scoped Mission Prompt, Rules & Skill Fetch Client.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const skills = @import("../../agent/skills.zig");
const net_http = @import("../../net/http.zig");
const confined = @import("../../storage/seed/confined.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const MAX_MISSION_GET_BYTES: usize = 256 * 1024;

pub const ManifestRespJson = struct {
    charter_id: []const u8 = "",
    version: u32 = 0,
    unit: []const u8 = "",
    role: []const u8 = "",
    allowed_skills: []const u8 = "",
    has_instructions: bool = false,
    has_rules: bool = false,
    has_startup: bool = false,
    startup_path: []const u8 = "",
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

test "pkg/mission/sync: ManifestRespJson parses extended fields" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const raw =
        \\{"unit":"ops-steward","role":"steward","has_instructions":true,
        \\"has_rules":true,"has_startup":true,
        \\"startup_path":"startup/stewards/ops-steward.sh",
        \\"skills":["mesh-health-ops"]}
    ;
    const p = try std.json.parseFromSlice(
        ManifestRespJson,
        t.allocator,
        raw,
        .{ .ignore_unknown_fields = true },
    );
    defer p.deinit();
    try t.expectEqualStrings("steward", p.value.role);
    try t.expect(p.value.has_startup);
    try t.expectEqualStrings(
        "startup/stewards/ops-steward.sh",
        p.value.startup_path,
    );
}
