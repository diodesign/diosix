// Autonomous Agent Flexible LLM Client & Deterministic Policy Brain.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const cfg_mod = @import("config.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
pub const policy = @import("llm/policy.zig");

pub const evaluatePolicyBrain = policy.evaluatePolicyBrain;

const AgentConfig = cfg_mod.AgentConfig;
const MAX_HTTP_LLM_BYTES: usize = 256 * 1024;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const ParsedHttpUrl = struct {
    is_https: bool,
    host: []const u8,
    port: u16,
    path: []const u8,
};

pub fn parseHttpUrl(url: []const u8) ?ParsedHttpUrl {
    const is_https = std.mem.startsWith(u8, url, "https://");
    const is_http = std.mem.startsWith(u8, url, "http://");
    if (!is_https and !is_http) return null;
    const rest = if (is_https) url["https://".len..] else url["http://".len..];
    const slash = std.mem.indexOfScalar(u8, rest, '/');
    const authority = if (slash) |s| rest[0..s] else rest;
    const path = if (slash) |s| rest[s..] else "/";
    const colon = std.mem.indexOfScalar(u8, authority, ':');
    const host = if (colon) |c| authority[0..c] else authority;
    if (host.len == 0) return null;
    const def_port: u16 = if (is_https) 443 else 80;
    const port: u16 = if (colon) |c|
        std.fmt.parseInt(u16, authority[c + 1 ..], 10) catch return null
    else
        def_port;
    return .{ .is_https = is_https, .host = host, .port = port, .path = path };
}

pub fn resolveUrlHostIp(client: ?*api.DiosixClient, host: []const u8) ?u32 {
    if (ssh.parseIpv4(host)) |ip| return ip;
    if (std.mem.eql(u8, host, "localhost")) return ssh.parseIpv4("127.0.0.1");
    if (std.mem.eql(u8, host, "diosix-parent") or
        std.mem.eql(u8, host, "parent"))
    {
        return net_http.resolveParentIpv4(client);
    }
    return null;
}

fn readAllSocket(allocator: std.mem.Allocator, fd: i32) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var chunk: [4096]u8 = undefined;
    while (true) {
        const rr: isize = @bitCast(
            linux.recvfrom(fd, &chunk, chunk.len, 0, null, null),
        );
        if (rr == E_INTR) continue;
        if (rr < 0) return error.ReadFailed;
        if (rr == 0) break;
        const n: usize = @intCast(rr);
        if (out.items.len + n > MAX_HTTP_LLM_BYTES) {
            return error.ResponseTooLarge;
        }
        try out.appendSlice(allocator, chunk[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

fn hasHttpCtlChars(s: []const u8) bool {
    return net_http.hasControlOrCrlf(s);
}

fn parseStatusCode(hdr: []const u8) ?u16 {
    const le = std.mem.indexOf(u8, hdr, "\r\n") orelse hdr.len;
    var tok = std.mem.tokenizeScalar(u8, hdr[0..le], ' ');
    _ = tok.next() orelse return null;
    const code = tok.next() orelse return null;
    return std.fmt.parseInt(u16, code, 10) catch null;
}

pub fn httpPostJson(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    parsed: ParsedHttpUrl,
    bearer_key: []const u8,
    req_json: []const u8,
) ![]u8 {
    if (hasHttpCtlChars(parsed.path) or hasHttpCtlChars(parsed.host) or
        hasHttpCtlChars(bearer_key))
    {
        return error.InvalidHttpHeader;
    }
    const ip_be = resolveUrlHostIp(client, parsed.host) orelse
        return error.UnsupportedHost;
    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return error.SocketFailed;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 90);

    var addr: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, parsed.port),
        .addr = ip_be,
        .zero = @splat(0),
    };
    const cs: isize = @bitCast(
        linux.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)),
    );
    if (cs < 0) return error.ConnectFailed;

    var hdr: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, hdr.items);
        hdr.deinit(allocator);
    }
    const base_hdr = try allocator.print(
        "POST {s} HTTP/1.1\r\nHost: {s}:{d}\r\n" ++
            "Content-Type: application/json\r\nContent-Length: {d}\r\n",
        .{ parsed.path, parsed.host, parsed.port, req_json.len },
    );
    defer allocator.free(base_hdr);
    try hdr.appendSlice(allocator, base_hdr);
    if (bearer_key.len > 0) {
        const auth_line = try allocator.print(
            "Authorization: Bearer {s}\r\n",
            .{bearer_key},
        );
        defer {
            std.crypto.secureZero(u8, auth_line);
            allocator.free(auth_line);
        }
        try hdr.appendSlice(allocator, auth_line);
    }
    try hdr.appendSlice(allocator, "Connection: close\r\n\r\n");

    try net_http.writeAllFd(fd, hdr.items);
    try net_http.writeAllFd(fd, req_json);

    const raw = try readAllSocket(allocator, fd);
    defer allocator.free(raw);
    const sep = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse
        return error.InvalidHttpResponse;
    const body = raw[sep + 4 ..];
    const code = parseStatusCode(raw[0..sep]) orelse
        return error.InvalidHttpResponse;
    if (code == 429) {
        if (std.mem.indexOf(u8, body, "rate_limited") != null) {
            return error.RateLimited;
        }
        return error.QuotaExceeded;
    }
    if (code == 403) return error.ThinkingTierDenied;
    if (code >= 400) return error.UpstreamLlmFailed;
    return allocator.dupe(u8, body);
}

pub fn httpsPostJsonViaTool(
    allocator: std.mem.Allocator,
    url: []const u8,
    bearer_key: []const u8,
    req_json: []const u8,
) ![]u8 {
    if (hasHttpCtlChars(url) or hasHttpCtlChars(bearer_key)) {
        return error.InvalidHttpHeader;
    }
    net_http.ensureDirRecursive(sysconfig.CHARTER_SECRETS_DIR);
    var pid = linux.getpid();
    const cfg_p = try allocator.print(
        "{s}/llm-{d}.cfg",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid },
    );
    defer allocator.free(cfg_p);
    const req_p = try allocator.print(
        "{s}/llm-{d}.req",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid },
    );
    defer allocator.free(req_p);
    const resp_p = try allocator.print(
        "{s}/llm-{d}.resp",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid },
    );
    defer allocator.free(resp_p);
    _ = &pid;

    var cfg_z: [common.MAX_PATH_LEN]u8 = undefined;
    var req_z: [common.MAX_PATH_LEN]u8 = undefined;
    var resp_z: [common.MAX_PATH_LEN]u8 = undefined;
    var url_z: [512]u8 = undefined;
    const cfg_zs = common.toPathZ(cfg_p, &cfg_z) orelse
        return error.PathTooLong;
    const req_zs = common.toPathZ(req_p, &req_z) orelse
        return error.PathTooLong;
    const resp_zs = common.toPathZ(resp_p, &resp_z) orelse
        return error.PathTooLong;
    const url_zs = common.toPathZ(url, &url_z) orelse return error.InvalidUrl;

    defer {
        _ = linux.unlink(cfg_zs.ptr);
        _ = linux.unlink(req_zs.ptr);
        _ = linux.unlink(resp_zs.ptr);
    }

    const cfg_body = if (bearer_key.len > 0)
        try allocator.print(
            "header = Content-Type: application/json\n" ++
                "header = Authorization: Bearer {s}\n",
            .{bearer_key},
        )
    else
        try allocator.dupe(u8, "header = Content-Type: application/json\n");
    defer {
        std.crypto.secureZero(u8, cfg_body);
        allocator.free(cfg_body);
    }
    try common.writePrivateFile(cfg_p, cfg_body);
    try common.writePrivateFile(req_p, req_json);

    const wget_bin = sysconfig.resolveBin(
        sysconfig.WGET_LOCAL_BIN,
        sysconfig.WGET_BIN,
    );
    const w_cfg = try allocator.printSentinel("--config={s}", .{cfg_p}, 0);
    defer allocator.free(w_cfg);
    const w_post = try allocator.printSentinel("--post-file={s}", .{req_p}, 0);
    defer allocator.free(w_post);
    const wget_argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        wget_bin.ptr, "-q",       "-T", "90",        "-t",       "1",
        w_cfg.ptr,    w_post.ptr, "-O", resp_zs.ptr, url_zs.ptr, null,
    };
    if (common.runSubprocess(wget_argv) != 0) return error.UpstreamLlmFailed;
    const out_raw = try common.readBinaryFile(resp_p, MAX_HTTP_LLM_BYTES);
    defer common.unmapBinaryFile(out_raw);
    return allocator.dupe(u8, out_raw);
}

pub const ChatTurnMsg = struct {
    role: []const u8 = "",
    content: []const u8 = "",
};

pub fn buildChatMessagesWithFallbackAlloc(
    allocator: std.mem.Allocator,
    model: []const u8,
    system_prompt: []const u8,
    history: []const ChatTurnMsg,
    prompt: []const u8,
    max_tokens: u32,
    reasoning_effort_opt: ?[]const u8,
    fallback_model_opt: ?[]const u8,
) ![]u8 {
    const sys_msg = if (system_prompt.len > 0)
        system_prompt
    else
        "You are an autonomous Diosix VM node agent bound by the " ++
            "Constitutional Charter. Return concise JSON.";
    const m_esc = try common.escapeJsonAlloc(allocator, model);
    defer allocator.free(m_esc);
    const s_esc = try common.escapeJsonAlloc(allocator, sys_msg);
    defer allocator.free(s_esc);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(
        allocator,
        "{{\"model\":\"{s}\",\"max_tokens\":{d}",
        .{ m_esc, max_tokens },
    );
    const fb = fallback_model_opt orelse "";
    if (fb.len > 0 and !std.mem.eql(u8, fb, model)) {
        const fb_e = try common.escapeJsonAlloc(allocator, fb);
        defer allocator.free(fb_e);
        try out.print(allocator, ",\"models\":[\"{s}\",\"{s}\"]", .{
            m_esc, fb_e,
        });
    }
    const eff = reasoning_effort_opt orelse "";
    if (eff.len > 0) {
        const e_esc = try common.escapeJsonAlloc(allocator, eff);
        defer allocator.free(e_esc);
        try out.print(
            allocator,
            ",\"reasoning\":{{\"effort\":\"{s}\"}}",
            .{e_esc},
        );
    }
    try out.print(
        allocator,
        ",\"messages\":[{{\"role\":\"system\",\"content\":\"{s}\"}}",
        .{s_esc},
    );
    for (history) |msg| {
        if (msg.content.len == 0) continue;
        if (!std.mem.eql(u8, msg.role, "user") and
            !std.mem.eql(u8, msg.role, "assistant")) continue;
        const c_esc = try common.escapeJsonAlloc(allocator, msg.content);
        defer allocator.free(c_esc);
        try out.print(
            allocator,
            ",{{\"role\":\"{s}\",\"content\":\"{s}\"}}",
            .{ msg.role, c_esc },
        );
    }
    if (prompt.len > 0) {
        const p_esc = try common.escapeJsonAlloc(allocator, prompt);
        defer allocator.free(p_esc);
        try out.print(
            allocator,
            ",{{\"role\":\"user\",\"content\":\"{s}\"}}",
            .{p_esc},
        );
    }
    try out.appendSlice(allocator, "]}");
    return out.toOwnedSlice(allocator);
}

pub fn buildChatMessagesJsonAlloc(
    allocator: std.mem.Allocator,
    model: []const u8,
    system_prompt: []const u8,
    history: []const ChatTurnMsg,
    prompt: []const u8,
    max_tokens: u32,
    reasoning_effort_opt: ?[]const u8,
) ![]u8 {
    return buildChatMessagesWithFallbackAlloc(
        allocator,
        model,
        system_prompt,
        history,
        prompt,
        max_tokens,
        reasoning_effort_opt,
        null,
    );
}

pub fn buildChatRequestJsonWithReasoning(
    allocator: std.mem.Allocator,
    model: []const u8,
    system_prompt: []const u8,
    prompt: []const u8,
    max_tokens: u32,
    reasoning_effort_opt: ?[]const u8,
) ![]u8 {
    return buildChatMessagesJsonAlloc(
        allocator,
        model,
        system_prompt,
        &.{},
        prompt,
        max_tokens,
        reasoning_effort_opt,
    );
}

pub fn buildChatRequestJsonWithSystem(
    allocator: std.mem.Allocator,
    model: []const u8,
    system_prompt: []const u8,
    prompt: []const u8,
    max_tokens: u32,
) ![]u8 {
    return buildChatRequestJsonWithReasoning(
        allocator,
        model,
        system_prompt,
        prompt,
        max_tokens,
        null,
    );
}

pub fn extractAssistantContentAlloc(
    allocator: std.mem.Allocator,
    resp_json: []const u8,
) ![]u8 {
    const Msg = struct { content: []const u8 = "" };
    const Choice = struct { message: Msg = .{} };
    const Resp = struct { choices: []const Choice = &.{} };
    const p = std.json.parseFromSlice(
        Resp,
        allocator,
        resp_json,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    ) catch return error.InvalidLlmResponse;
    defer p.deinit();
    if (p.value.choices.len == 0) return error.InvalidLlmResponse;
    const content = p.value.choices[0].message.content;
    if (content.len == 0) return error.InvalidLlmResponse;
    return allocator.dupe(u8, content);
}

test "agent/llm: parses URLs, status codes, and TASK_PLAN policy" {
    _ = policy;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const url1 = parseHttpUrl(cfg_mod.DEFAULT_PARENT_INFER_URL).?;
    try t.expect(!url1.is_https);
    try t.expectEqualStrings("diosix-parent", url1.host);
    try t.expectEqual(@as(u16, 8081), url1.port);
    try t.expectEqualStrings("/v1/infer", url1.path);
    try t.expectEqual(@as(?u16, 429), parseStatusCode("HTTP/1.1 429 Too Many"));

    const out = try evaluatePolicyBrain(
        t.allocator,
        "policy-v1",
        "TASK_PLAN: Create health artifact",
    );
    defer t.allocator.free(out);
    const content = try extractAssistantContentAlloc(t.allocator, out);
    defer t.allocator.free(content);
    try t.expect(std.mem.indexOf(u8, content, "AUTONOMOUS_OK") != null);

    try t.expectError(
        error.InvalidLlmResponse,
        extractAssistantContentAlloc(t.allocator, "not valid json"),
    );
    try t.expectError(
        error.InvalidLlmResponse,
        extractAssistantContentAlloc(t.allocator, "{\"choices\":[]}"),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        httpPostJson(
            t.allocator,
            null,
            .{
                .is_https = false,
                .host = "localhost",
                .port = 8081,
                .path = "/v1\r\nX: 1",
            },
            "",
            "{}",
        ),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        httpsPostJsonViaTool(
            t.allocator,
            "https://example.org/v1",
            "sk\nX-Inject: 1",
            "{}",
        ),
    );

    const with_r = try buildChatRequestJsonWithReasoning(
        t.allocator,
        "google/gemini-3.8-flash",
        "sys",
        "hi",
        2048,
        "low",
    );
    defer t.allocator.free(with_r);
    try t.expect(
        std.mem.indexOf(u8, with_r, "\"reasoning\":{\"effort\":\"low\"}") !=
            null,
    );
    const no_r = try buildChatRequestJsonWithSystem(
        t.allocator,
        "google/gemini-3.8-flash",
        "sys",
        "hi",
        2048,
    );
    defer t.allocator.free(no_r);
    try t.expect(std.mem.indexOf(u8, no_r, "\"reasoning\"") == null);

    const hist = [_]ChatTurnMsg{
        .{ .role = "system", .content = "ignored" },
        .{ .role = "user", .content = "u1" },
        .{ .role = "assistant", .content = "a1" },
    };
    const multi = try buildChatMessagesJsonAlloc(
        t.allocator,
        "google/gemini-4-hydrogen",
        "sys",
        &hist,
        "u2",
        2048,
        null,
    );
    defer t.allocator.free(multi);
    try t.expect(std.mem.indexOf(u8, multi, "\"content\":\"a1\"") != null);
    try t.expect(std.mem.indexOf(u8, multi, "\"content\":\"ignored\"") == null);
}
