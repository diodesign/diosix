// Grounded Operator Chat Context Assembly, Rolling History & Skill Lookup.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const charter_mod = @import("../../charter.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const registry = @import("../../registry.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const skills = @import("../skills.zig");
const telemetry = @import("../autonomy/telemetry.zig");

const MAX_CONTEXT_DOC_BYTES: usize = 2048;
const MAX_BOARD_CLIP_BYTES: usize = 1024;
const MAX_CHAT_HISTORY_LINES: usize = 6;
const MAX_SKILL_DIRECTIVES: usize = 4;

fn appendClippedDoc(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    path: []const u8,
    open_tag: []const u8,
    close_tag: []const u8,
) !void {
    const raw = common.readBinaryFile(path, MAX_CONTEXT_DOC_BYTES) catch
        return;
    defer common.unmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len == 0) return;
    try out.appendSlice(allocator, open_tag);
    try out.appendSlice(allocator, trimmed);
    try out.appendSlice(allocator, close_tag);
}

fn appendBoardTopicClip(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    lo_ip: u32,
    url_path: []const u8,
    label: []const u8,
) !void {
    const resp = net_http.httpClientRequest(
        allocator,
        lo_ip,
        sysconfig.DEFAULT_BOARD_PORT,
        "GET",
        url_path,
        null,
        "",
        16 * 1024,
    ) catch return;
    defer resp.deinit(allocator);
    if (resp.status == 200 and resp.body.len > 2) {
        const clip = @min(resp.body.len, MAX_BOARD_CLIP_BYTES);
        try out.appendSlice(allocator, label);
        try out.appendSlice(allocator, resp.body[0..clip]);
        try out.append(allocator, '\n');
    }
}

fn appendSummarySection(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    summary_path: []const u8,
) !void {
    const raw = common.readBinaryFile(summary_path, 4096) catch return;
    defer common.unmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len == 0) return;
    try out.appendSlice(allocator, "<conversation_summary>\n");
    try out.appendSlice(allocator, trimmed);
    try out.appendSlice(allocator, "\n</conversation_summary>\n");
}

fn appendSkillSection(
    allocator: std.mem.Allocator,
    dst: *std.ArrayList(u8),
    sk_name: []const u8,
) !void {
    var entry = try skills.readSkillFromDirs(
        allocator,
        sysconfig.BUILTIN_SKILLS_DIR,
        sysconfig.MISSION_SKILLS_DIR,
        sk_name,
        null,
    );
    defer entry.deinit(allocator);
    try dst.appendSlice(allocator, "## Skill: ");
    try dst.appendSlice(allocator, entry.name);
    try dst.append(allocator, '\n');
    try dst.appendSlice(allocator, entry.body);
    try dst.append(allocator, '\n');
}

fn appendSkillRefSection(
    allocator: std.mem.Allocator,
    dst: *std.ArrayList(u8),
    sk_name: []const u8,
    rel: []const u8,
) !void {
    const data = try skills.readSkillRefFromDirs(
        allocator,
        sysconfig.BUILTIN_SKILLS_DIR,
        sysconfig.MISSION_SKILLS_DIR,
        sk_name,
        rel,
        null,
    );
    defer allocator.free(data);
    try dst.appendSlice(allocator, "## Ref: ");
    try dst.appendSlice(allocator, sk_name);
    try dst.append(allocator, '/');
    try dst.appendSlice(allocator, rel);
    try dst.append(allocator, '\n');
    try dst.appendSlice(allocator, data);
    try dst.append(allocator, '\n');
}

fn appendMentionedSkills(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    items: []const skills.SkillEntry,
    question: []const u8,
    extra_loaded: []const u8,
) !void {
    var auto_buf = std.ArrayList(u8).empty;
    defer auto_buf.deinit(allocator);

    for (items) |s| {
        if (question.len > 0 and
            std.mem.indexOf(u8, question, s.name) != null and
            std.mem.indexOf(u8, extra_loaded, s.name) == null)
        {
            try auto_buf.appendSlice(allocator, "## Skill: ");
            try auto_buf.appendSlice(allocator, s.name);
            try auto_buf.append(allocator, '\n');
            try auto_buf.appendSlice(allocator, s.body);
            try auto_buf.append(allocator, '\n');
        }
    }

    if (auto_buf.items.len == 0 and extra_loaded.len == 0) return;
    try out.appendSlice(allocator, "<loaded_skills>\n");
    if (auto_buf.items.len > 0) {
        try out.appendSlice(allocator, auto_buf.items);
    }
    if (extra_loaded.len > 0) {
        try out.appendSlice(allocator, extra_loaded);
        if (extra_loaded[extra_loaded.len - 1] != '\n') {
            try out.append(allocator, '\n');
        }
    }
    try out.appendSlice(allocator, "</loaded_skills>\n");
}

fn appendLabel(
    allocator: std.mem.Allocator,
    labels_opt: ?*std.ArrayList(u8),
    name: []const u8,
    sub_opt: ?[]const u8,
) void {
    const lb = labels_opt orelse return;
    if (lb.items.len > 0) lb.appendSlice(allocator, ", ") catch return;
    lb.appendSlice(allocator, name) catch return;
    if (sub_opt) |sub| {
        lb.append(allocator, '/') catch return;
        lb.appendSlice(allocator, sub) catch return;
    }
}

/// Inspects Turn-1 chat LLM output for `READ_SKILL: <name>` or
/// `READ_SKILL_REF: <name> <subpath>` directives and loads them into
/// `scratchpad`, returning `true` when at least one skill/ref loaded.
pub fn parseSkillDirectivesAlloc(
    allocator: std.mem.Allocator,
    llm_reply: []const u8,
    scratchpad: *std.ArrayList(u8),
    loaded_labels_opt: ?*std.ArrayList(u8),
) bool {
    const trimmed_all = common.trimWhitespace(llm_reply);
    if (!std.mem.startsWith(u8, trimmed_all, "READ_SKILL:") and
        !std.mem.startsWith(u8, trimmed_all, "READ_SKILL_REF:"))
    {
        return false;
    }

    var loaded: usize = 0;
    var lines = std.mem.splitScalar(u8, trimmed_all, '\n');
    while (lines.next()) |raw| {
        if (loaded >= MAX_SKILL_DIRECTIVES) break;
        const ln = common.trimWhitespace(raw);
        if (ln.len == 0 or std.mem.startsWith(u8, ln, "```")) continue;
        if (std.mem.startsWith(u8, ln, "READ_SKILL:")) {
            const name = common.trimWhitespace(ln["READ_SKILL:".len..]);
            appendSkillSection(allocator, scratchpad, name) catch continue;
            appendLabel(allocator, loaded_labels_opt, name, null);
            loaded += 1;
        } else if (std.mem.startsWith(u8, ln, "READ_SKILL_REF:")) {
            const rest = common.trimWhitespace(ln["READ_SKILL_REF:".len..]);
            const sp = std.mem.indexOfAny(u8, rest, " \t") orelse continue;
            const name = common.trimWhitespace(rest[0..sp]);
            const rel = common.trimWhitespace(rest[sp + 1 ..]);
            appendSkillRefSection(
                allocator,
                scratchpad,
                name,
                rel,
            ) catch continue;
            appendLabel(allocator, loaded_labels_opt, name, rel);
            loaded += 1;
        }
    }
    return loaded > 0;
}

/// Builds grounded operator chat context covering live telemetry, charter &
/// `[contract.*]`, board events, `<available_skills>`, on-demand skills, and
/// rolling conversation history.
pub fn buildChatContextAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    question: []const u8,
    extra_loaded: []const u8,
) ![]u8 {
    return buildChatContextWithObsAlloc(
        allocator,
        client,
        question,
        extra_loaded,
        "",
    );
}

pub fn buildChatContextWithObsAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    question: []const u8,
    extra_loaded: []const u8,
    obs_xml: []const u8,
) ![]u8 {
    return buildChatContextForTurnAlloc(
        allocator,
        client,
        question,
        extra_loaded,
        obs_xml,
        obs_xml.len > 0,
    );
}

pub fn buildChatContextForTurnAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    question: []const u8,
    extra_loaded: []const u8,
    obs_in_sys: []const u8,
    has_prior_obs: bool,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(
        allocator,
        "You are the Diosix node supervisor chatting with the operator over " ++
            "SSH. Ground answers in telemetry, Charter, [contract.*], " ++
            "board logs, and loaded skills.\n",
    );
    if (extra_loaded.len == 0) {
        try out.appendSlice(
            allocator,
            "If you need full skill or reference details not yet in " ++
                "<loaded_skills>, reply on Turn 1 ONLY with up to 4 lines " ++
                "of `READ_SKILL: <name>` or `READ_SKILL_REF: <name> " ++
                "<references/file.md>`.\n",
        );
    } else {
        try out.appendSlice(
            allocator,
            "Requested skills are now in <loaded_skills>; answer without " ++
                "repeating READ_SKILL.\n",
        );
    }
    if (!has_prior_obs) {
        try out.appendSlice(
            allocator,
            "For read-only checks reply ONLY with `TOOL_CALL: {...}` " ++
                "lines: `read_file` " ++
                "({\"tool\":\"read_file\",\"path\":\"...\"}) or " ++
                "`dsx_inspect` " ++
                "({\"tool\":\"dsx_inspect\",\"argv\":[...]}).\n" ++
                "Allowed `dsx_inspect` argv: [\"list\"], " ++
                "[\"agent\",\"quota\"], [\"agent\",\"status\"], " ++
                "[\"agent\",\"models\"], [\"board\",\"list\"], " ++
                "[\"charter\",\"status\"]. Top-level [\"quota\"] is " ++
                "denied; use [\"agent\",\"quota\"].\n" ++
                "For mutating actions (`spawn_vm`, `stop_vm`, " ++
                "`run_cmd`, `ssh_child`, `install_pkg`, `grant_quota`, " ++
                "`write_file`, `report_board`, `delegate_task`, " ++
                "`sync_http`), emit `TOOL_CALL: {...}` and wait.\n",
        );
    } else {
        try out.appendSlice(
            allocator,
            "Tool results are now in <observations>. If they answer " ++
                "the prompt, reply now in plain prose without " ++
                "TOOL_CALL. Never repeat an executed TOOL_CALL.\n",
        );
    }

    try appendClippedDoc(
        allocator,
        &out,
        sysconfig.MISSION_RULES_PATH,
        "[PRINCIPAL_RULES]\n",
        "\n[/PRINCIPAL_RULES]\n",
    );
    try appendClippedDoc(
        allocator,
        &out,
        sysconfig.MISSION_INSTRUCTIONS_PATH,
        "[PRINCIPAL_INSTRUCTIONS]\n",
        "\n[/PRINCIPAL_INSTRUCTIONS]\n",
    );

    if (charter_ops.loadActiveCharterFile()) |active| {
        const audit = charter_mod.contract.evaluatePrincipalContract(
            allocator,
            client,
            &active,
        );
        const ln = try allocator.print(
            "Charter: {s} v{d} (goal: {s})\n" ++
                "Contract: {s} ({s}) - {s}\n",
            .{
                active.id(),
                active.version,
                active.goal(),
                if (audit.fulfilled) "FULFILLED" else "BREACHED",
                audit.reasonCode(),
                audit.details(),
            },
        );
        defer allocator.free(ln);
        try out.appendSlice(allocator, ln);
    } else {
        try out.appendSlice(allocator, "Charter: none deployed\n");
    }

    if (common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |reg| {
        defer common.unmapBinaryFile(reg);
        var cnt: usize = 0;
        var it = registry.GuestRegistryIter.init(reg);
        while (it.next()) |_| cnt += 1;
        const gl = try allocator.print("Child VMs registered: {d}\n", .{cnt});
        defer allocator.free(gl);
        try out.appendSlice(allocator, gl);
    } else |_| {}

    if (telemetry.collectNodeObservationAlloc(allocator, client)) |obs| {
        defer allocator.free(obs);
        try out.appendSlice(allocator, obs);
        if (obs.len > 0 and obs[obs.len - 1] != '\n') {
            try out.append(allocator, '\n');
        }
    } else |_| {}

    const lo_ip = ssh.parseIpv4("127.0.0.1") orelse 0;
    if (lo_ip != 0) {
        try appendBoardTopicClip(
            allocator,
            &out,
            lo_ip,
            "/v1/messages?topic=contract",
            "Contract board events: ",
        );
        try appendBoardTopicClip(
            allocator,
            &out,
            lo_ip,
            "/v1/messages?topic=alert",
            "Alert board events: ",
        );
        try appendBoardTopicClip(
            allocator,
            &out,
            lo_ip,
            "/v1/messages?topic=ops",
            "Ops board events: ",
        );
    }

    if (skills.listSkills(allocator, null)) |items| {
        defer skills.freeSkills(allocator, items);
        if (items.len > 0) {
            const xml = try skills.renderAvailableSkillsXml(allocator, items);
            defer allocator.free(xml);
            try out.appendSlice(allocator, xml);
            try out.append(allocator, '\n');
            try appendMentionedSkills(
                allocator,
                &out,
                items,
                question,
                extra_loaded,
            );
        }
    } else |_| if (extra_loaded.len > 0) {
        try appendMentionedSkills(allocator, &out, &.{}, "", extra_loaded);
    }

    try appendSummarySection(
        allocator,
        &out,
        sysconfig.AGENT_CHAT_SUMMARY_PATH,
    );
    if (obs_in_sys.len > 0) try out.appendSlice(allocator, obs_in_sys);
    return out.toOwnedSlice(allocator);
}

test "agent/chat/context: parses skill directives and builds chat context" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const bdir = ".zig-cache/test-chat-skills";
    const mdir = ".zig-cache/test-chat-skills-mission";
    const sroot = bdir ++ "/test-chat-sk/references";
    common.ensureDirRecursive(sroot);
    common.ensureDirRecursive(mdir);
    defer {
        @import("../../charter/bundle/reader.zig").unlinkTree(bdir);
        @import("../../charter/bundle/reader.zig").unlinkTree(mdir);
    }
    try common.writeFile(
        bdir ++ "/test-chat-sk/SKILL.md",
        "---\nname: test-chat-sk\ndescription: Test skill\n---\n" ++
            "# Body\nDo X.\n",
    );
    try common.writeFile(sroot ++ "/guide.md", "Ref details.\n");

    var sp = std.ArrayList(u8).empty;
    defer sp.deinit(alloc);
    try appendSkillSectionFromTest(alloc, bdir, mdir, "test-chat-sk", &sp);
    try t.expect(std.mem.indexOf(u8, sp.items, "Do X.") != null);
    try appendSkillRefFromTest(
        alloc,
        bdir,
        mdir,
        "test-chat-sk",
        "references/guide.md",
        &sp,
    );
    try t.expect(std.mem.indexOf(u8, sp.items, "Ref details.") != null);

    var unused = std.ArrayList(u8).empty;
    defer unused.deinit(alloc);
    try t.expect(
        !parseSkillDirectivesAlloc(alloc, "Normal answer.", &unused, null),
    );
}

fn appendSkillSectionFromTest(
    allocator: std.mem.Allocator,
    bdir: []const u8,
    mdir: []const u8,
    name: []const u8,
    dst: *std.ArrayList(u8),
) !void {
    var entry = try skills.readSkillFromDirs(allocator, bdir, mdir, name, null);
    defer entry.deinit(allocator);
    try dst.appendSlice(allocator, entry.body);
}

fn appendSkillRefFromTest(
    allocator: std.mem.Allocator,
    bdir: []const u8,
    mdir: []const u8,
    name: []const u8,
    rel: []const u8,
    dst: *std.ArrayList(u8),
) !void {
    const data = try skills.readSkillRefFromDirs(
        allocator,
        bdir,
        mdir,
        name,
        rel,
        null,
    );
    defer allocator.free(data);
    try dst.appendSlice(allocator, data);
}
