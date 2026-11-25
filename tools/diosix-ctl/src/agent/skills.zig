// agentskills.io Standard SKILL.md Parser and Progressive-Disclosure Index.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
pub const loader = @import("skills/loader.zig");

pub const MAX_SKILL_NAME_LEN: usize = 64;
pub const MAX_SKILL_DESC_LEN: usize = 1024;
pub const MAX_SKILL_BODY_BYTES: usize = 64 * 1024;
pub const MAX_SKILL_REF_BYTES: usize = 32 * 1024;
pub const MAX_SKILLS_LOADED: usize = 64;

pub const direntName = loader.direntName;
pub const openDirNoFollow = loader.openDirNoFollow;
pub const readRegularFileNoFollow = loader.readRegularFileNoFollow;
pub const listSkillsFromDirs = loader.listSkillsFromDirs;
pub const listSkills = loader.listSkills;
pub const freeSkills = loader.freeSkills;
pub const readSkillFromDirs = loader.readSkillFromDirs;
pub const readSkillRefFromDirs = loader.readSkillRefFromDirs;

pub const PLATFORM_RESERVED_SKILLS = [_][]const u8{
    "diosix-board-protocol",
    "diosix-vm-hierarchy",
    "diosix-charter-and-contracts",
    "diosix-incident-containment",
};

pub const SkillSource = enum {
    builtin,
    mission,
};

pub const SkillEntry = struct {
    name: []u8,
    description: []u8,
    license: []u8,
    compatibility: []u8,
    allowed_tools: []u8,
    body: []u8,
    source: SkillSource,

    pub fn deinit(self: *SkillEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.description);
        allocator.free(self.license);
        allocator.free(self.compatibility);
        allocator.free(self.allowed_tools);
        allocator.free(self.body);
    }
};

pub fn isReservedPlatformSkill(name: []const u8) bool {
    for (PLATFORM_RESERVED_SKILLS) |res| {
        if (std.mem.eql(u8, res, name)) return true;
    }
    return false;
}

/// Validates an agentskills.io `name` field: lowercase alphanumeric + `-`,
/// 1..64 bytes, no leading/trailing/consecutive `-`.
pub fn isValidSkillName(name: []const u8) bool {
    if (name.len == 0 or name.len > MAX_SKILL_NAME_LEN) return false;
    if (name[0] == '-' or name[name.len - 1] == '-') return false;
    var prev_hyphen = false;
    for (name) |c| {
        const is_lower = c >= 'a' and c <= 'z';
        const is_digit = c >= '0' and c <= '9';
        if (c == '-') {
            if (prev_hyphen) return false;
            prev_hyphen = true;
        } else if (is_lower or is_digit) {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    return true;
}

pub fn hasControlChars(s: []const u8, allow_newlines: bool) bool {
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        if (c == 0x7f) return true;
        if (c < 0x20) {
            if (allow_newlines and (c == '\n' or c == '\r' or c == '\t')) {
                continue;
            }
            if (!allow_newlines and c == '\t') continue;
            return true;
        }
        if (c == 0xc2 and i + 1 < s.len and
            s[i + 1] >= 0x80 and s[i + 1] <= 0x9f)
        {
            return true;
        }
    }
    return false;
}

pub fn isSafeSubpath(rel: []const u8) bool {
    if (rel.len == 0 or rel.len > 256) return false;
    if (rel[0] == '/' or std.mem.indexOf(u8, rel, "..") != null) return false;
    const valid_root = std.mem.startsWith(u8, rel, "references/") or
        std.mem.startsWith(u8, rel, "scripts/") or
        std.mem.startsWith(u8, rel, "assets/");
    if (!valid_root) return false;
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or seg[0] == '.') {
            return false;
        }
        for (seg) |c| {
            const ok = std.ascii.isAlphanumeric(c) or
                c == '.' or c == '_' or c == '-';
            if (!ok) return false;
        }
    }
    return true;
}

pub fn isSkillAllowedByCsv(name: []const u8, csv_opt: ?[]const u8) bool {
    if (isReservedPlatformSkill(name)) return true;
    const csv = common.trimWhitespace(csv_opt orelse return true);
    if (csv.len == 0) return false;
    if (std.mem.eql(u8, csv, "*")) return true;
    if (std.mem.eql(u8, csv, "none")) return false;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |item| {
        if (std.mem.eql(u8, common.trimWhitespace(item), name)) return true;
    }
    return false;
}

fn unquoteYamlValue(raw: []const u8) []const u8 {
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len >= 2) {
        if ((trimmed[0] == '"' and trimmed[trimmed.len - 1] == '"') or
            (trimmed[0] == '\'' and trimmed[trimmed.len - 1] == '\''))
        {
            return trimmed[1 .. trimmed.len - 1];
        }
    }
    return trimmed;
}

/// Parses and validates an agentskills.io `SKILL.md` file.
pub fn parseSkillMd(
    allocator: std.mem.Allocator,
    expected_dir_name: ?[]const u8,
    raw: []const u8,
    source: SkillSource,
) !SkillEntry {
    if (raw.len > MAX_SKILL_BODY_BYTES) return error.SkillTooLarge;
    if (!std.unicode.utf8ValidateSlice(raw)) return error.InvalidUtf8;

    const rest_after_open = if (std.mem.startsWith(u8, raw, "---\n"))
        raw[4..]
    else if (std.mem.startsWith(u8, raw, "---\r\n"))
        raw[5..]
    else
        return error.MissingFrontmatter;

    var fm_end: ?usize = null;
    var body_start: usize = 0;
    var pos: usize = 0;
    while (pos <= rest_after_open.len) {
        const nl = std.mem.indexOfScalarPos(u8, rest_after_open, pos, '\n');
        const line_end = nl orelse rest_after_open.len;
        const line = std.mem.trimEnd(u8, rest_after_open[pos..line_end], "\r");
        if (std.mem.eql(u8, line, "---")) {
            fm_end = pos;
            body_start = if (nl) |n| n + 1 else rest_after_open.len;
            break;
        }
        if (nl == null) break;
        pos = nl.? + 1;
    }
    const end_idx = fm_end orelse return error.UnterminatedFrontmatter;
    const fm = rest_after_open[0..end_idx];
    const body_slice = common.trimWhitespace(rest_after_open[body_start..]);
    if (hasControlChars(body_slice, true)) return error.InvalidControlChars;

    var name_val: []const u8 = "";
    var desc_val: []const u8 = "";
    var lic_val: []const u8 = "";
    var compat_val: []const u8 = "";
    var tools_val: []const u8 = "";

    const FmKey = enum {
        name,
        description,
        license,
        compatibility,
        @"allowed-tools",
    };

    var lines = std.mem.splitScalar(u8, fm, '\n');
    while (lines.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0 or line[0] == '#') continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const key = common.trimWhitespace(line[0..colon]);
        const val = unquoteYamlValue(line[colon + 1 ..]);
        const fk = std.meta.stringToEnum(FmKey, key) orelse continue;
        switch (fk) {
            .name => name_val = val,
            .description => desc_val = val,
            .license => lic_val = val,
            .compatibility => compat_val = val,
            .@"allowed-tools" => tools_val = val,
        }
    }

    if (!isValidSkillName(name_val)) return error.InvalidSkillName;
    if (expected_dir_name) |exp| {
        if (!std.mem.eql(u8, name_val, exp)) return error.SkillNameMismatch;
    }
    if (desc_val.len == 0 or desc_val.len > MAX_SKILL_DESC_LEN or
        hasControlChars(desc_val, false))
    {
        return error.InvalidSkillDescription;
    }
    if (compat_val.len > 500 or hasControlChars(compat_val, false)) {
        return error.InvalidSkillCompatibility;
    }
    if (lic_val.len > 128 or hasControlChars(lic_val, false)) {
        return error.InvalidSkillLicense;
    }
    if (tools_val.len > 256 or hasControlChars(tools_val, false)) {
        return error.InvalidSkillTools;
    }

    const n_copy = try allocator.dupe(u8, name_val);
    errdefer allocator.free(n_copy);
    const d_copy = try allocator.dupe(u8, desc_val);
    errdefer allocator.free(d_copy);
    const l_copy = try allocator.dupe(u8, lic_val);
    errdefer allocator.free(l_copy);
    const c_copy = try allocator.dupe(u8, compat_val);
    errdefer allocator.free(c_copy);
    const t_copy = try allocator.dupe(u8, tools_val);
    errdefer allocator.free(t_copy);
    const b_copy = try allocator.dupe(u8, body_slice);

    return .{
        .name = n_copy,
        .description = d_copy,
        .license = l_copy,
        .compatibility = c_copy,
        .allowed_tools = t_copy,
        .body = b_copy,
        .source = source,
    };
}

pub fn renderAvailableSkillsXml(
    allocator: std.mem.Allocator,
    skills_list: []const SkillEntry,
) ![]u8 {
    var buf = std.ArrayList(u8).empty;
    errdefer buf.deinit(allocator);
    try buf.appendSlice(allocator, "<available_skills>\n");
    for (skills_list) |s| {
        const src_str = @tagName(s.source);
        try buf.appendSlice(allocator, "  <skill><name>");
        try buf.appendSlice(allocator, s.name);
        try buf.appendSlice(allocator, "</name><source>");
        try buf.appendSlice(allocator, src_str);
        try buf.appendSlice(allocator, "</source><description>");
        try buf.appendSlice(allocator, s.description);
        try buf.appendSlice(allocator, "</description></skill>\n");
    }
    try buf.appendSlice(allocator, "</available_skills>");
    return buf.toOwnedSlice(allocator);
}

test "skills: agentskills.io parser, validation, and XML index" {
    std.testing.refAllDecls(@This());
    _ = loader;
    const t = std.testing;
    const alloc = t.allocator;

    const valid_md =
        \\---
        \\name: web-ops
        \\description: Manage nginx workloads over board tasks.
        \\license: MIT
        \\allowed-tools: dsx-board dsx-ssh
        \\---
        \\# Web Ops
        \\Use `dsx board list` before restarting nginx.
    ;
    var parsed = try parseSkillMd(alloc, "web-ops", valid_md, .mission);
    defer parsed.deinit(alloc);
    try t.expectEqualStrings("web-ops", parsed.name);
    try t.expect(std.mem.indexOf(u8, parsed.body, "Web Ops") != null);

    try t.expectError(
        error.SkillNameMismatch,
        parseSkillMd(alloc, "other-name", valid_md, .mission),
    );
    try t.expect(!isValidSkillName("-bad"));
    try t.expect(!isValidSkillName("bad--name"));
    try t.expect(!isValidSkillName("BadName"));
    try t.expect(isSafeSubpath("references/runbook.md"));
    try t.expect(!isSafeSubpath("../secret.txt"));
    try t.expect(!isSafeSubpath("secrets/token.txt"));
    try t.expect(isSkillAllowedByCsv("diosix-board-protocol", ""));
    try t.expect(!isSkillAllowedByCsv("custom-skill", ""));
    try t.expect(isSkillAllowedByCsv("custom-skill", "custom-skill,other"));

    const xml = try renderAvailableSkillsXml(alloc, &.{parsed});
    defer alloc.free(xml);
    try t.expect(std.mem.indexOf(u8, xml, "<name>web-ops</name>") != null);
}
