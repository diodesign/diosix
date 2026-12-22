// Upstream Model Catalog Discovery (/models/user and OpenAI /v1/models).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const llm = @import("../llm.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

/// Performs an in-VM plain HTTP GET request for JSON catalog endpoints.
pub fn httpGetJson(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    parsed: llm.ParsedHttpUrl,
    bearer_key: []const u8,
) ![]u8 {
    if (net_http.hasControlOrCrlf(parsed.host) or
        net_http.hasControlOrCrlf(parsed.path) or
        net_http.hasControlOrCrlf(bearer_key))
    {
        return error.InvalidHttpHeader;
    }
    if (!parsed.is_https and bearer_key.len > 0 and
        !llm.isLocalPlaintextHost(client, parsed.host))
    {
        return error.InsecureEndpointScheme;
    }
    const ip_be = llm.resolveUrlHostIp(client, parsed.host) orelse
        return error.UnsupportedHost;
    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return error.SocketFailed;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 20);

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
    try hdr.print(
        allocator,
        "GET {s} HTTP/1.0\r\nHost: {s}:{d}\r\nAccept: application/json\r\n",
        .{ parsed.path, parsed.host, parsed.port },
    );
    if (bearer_key.len > 0) {
        try hdr.print(
            allocator,
            "Authorization: Bearer {s}\r\n",
            .{bearer_key},
        );
    }
    try hdr.appendSlice(allocator, "Connection: close\r\n\r\n");
    try net_http.writeAllFd(fd, hdr.items);

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(allocator);
    var chunk: [4096]u8 = undefined;
    while (true) {
        const rr: isize = @bitCast(
            linux.recvfrom(fd, &chunk, chunk.len, 0, null, null),
        );
        if (rr == E_INTR) continue;
        if (rr < 0) return error.ReadFailed;
        if (rr == 0) break;
        const n: usize = @intCast(rr);
        if (raw.items.len + n > cfg_mod.byom.MAX_CATALOG_BYTES) {
            return error.ResponseTooLarge;
        }
        try raw.appendSlice(allocator, chunk[0..n]);
    }
    const sep = std.mem.indexOf(u8, raw.items, "\r\n\r\n") orelse
        return error.InvalidHttpResponse;
    const hdr_s = raw.items[0..sep];
    const le = std.mem.indexOf(u8, hdr_s, "\r\n") orelse hdr_s.len;
    var tok = std.mem.tokenizeScalar(u8, hdr_s[0..le], ' ');
    _ = tok.next() orelse return error.InvalidHttpResponse;
    const code = std.fmt.parseInt(u16, tok.next() orelse "", 10) catch
        return error.InvalidHttpResponse;
    if (code >= 400) return error.UpstreamLlmFailed;
    return allocator.dupe(u8, raw.items[sep + 4 ..]);
}

/// Derives the catalog discovery URL for a provider and chat endpoint.
pub fn deriveCatalogUrlForProviderAlloc(
    a: std.mem.Allocator,
    provider: cfg_mod.AgentProvider,
    endpoint: []const u8,
) ![]u8 {
    const t = common.trimWhitespace(endpoint);
    if (provider == .openrouter or
        std.mem.startsWith(u8, t, "https://openrouter.ai") or
        (t.len == 0 and provider != .local))
    {
        if (t.len == 0 or std.mem.startsWith(u8, t, "https://openrouter.ai")) {
            return a.dupe(u8, "https://openrouter.ai/api/v1/models/user");
        }
        const suffix = "/chat/completions";
        if (std.mem.endsWith(u8, t, suffix)) {
            return a.print("{s}/models/user", .{t[0 .. t.len - suffix.len]});
        }
        return if (std.mem.endsWith(u8, t, "/"))
            a.print("{s}models/user", .{t})
        else
            a.print("{s}/models/user", .{t});
    }
    const base_ep = if (t.len > 0) t else cfg_mod.DEFAULT_LOCAL_LLM_URL;
    const suffix = "/chat/completions";
    if (std.mem.endsWith(u8, base_ep, suffix)) {
        return a.print("{s}/models", .{base_ep[0 .. base_ep.len - suffix.len]});
    }
    return if (std.mem.endsWith(u8, base_ep, "/"))
        a.print("{s}models", .{base_ep})
    else
        a.print("{s}/models", .{base_ep});
}

/// Fetches a catalog JSON document enforcing DSX-096 scheme rules.
pub fn fetchCatalogForProviderAlloc(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    provider: cfg_mod.AgentProvider,
    url: []const u8,
    bearer_key: []const u8,
) ![]u8 {
    if (net_http.hasControlOrCrlf(url) or
        net_http.hasControlOrCrlf(bearer_key)) return error.InvalidHttpHeader;
    const parsed = llm.parseHttpUrl(url) orelse return error.InvalidUrl;
    if (!llm.canUsePlaintextBearer(provider, client, parsed, bearer_key)) {
        return error.InsecureEndpointScheme;
    }
    if (!parsed.is_https and
        llm.resolveUrlHostIp(client, parsed.host) != null)
    {
        return httpGetJson(allocator, client, parsed, bearer_key);
    }
    if (!parsed.is_https and bearer_key.len > 0) {
        return error.InsecureEndpointScheme;
    }
    common.ensurePrivateDir(sysconfig.CHARTER_SECRETS_DIR);
    const pid = linux.getpid();
    const nonce = try llm.randomHexSuffix();
    const cfg_p = try allocator.print(
        "{s}/byom-{d}-{s}.cfg",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid, &nonce },
    );
    defer allocator.free(cfg_p);
    var c_z: [common.MAX_PATH_LEN]u8 = undefined;
    var u_z: [512]u8 = undefined;
    const cz = common.toPathZ(cfg_p, &c_z) orelse return error.PathTooLong;
    const uz = common.toPathZ(url, &u_z) orelse return error.InvalidUrl;
    defer _ = linux.unlink(cz.ptr);
    const cfg_body = try llm.buildWgetConfigAlloc(
        allocator,
        "Accept: application/json",
        bearer_key,
    );
    defer {
        std.crypto.secureZero(u8, cfg_body);
        allocator.free(cfg_body);
    }
    try common.writePrivateFile(cfg_p, cfg_body);
    const wb = sysconfig.resolveBin(
        sysconfig.WGET_LOCAL_BIN,
        sysconfig.WGET_BIN,
    );
    const w_cfg = try allocator.printSentinel("--config={s}", .{cfg_p}, 0);
    defer allocator.free(w_cfg);
    const argv: [*:null]const ?[*:0]const u8 = if (parsed.is_https)
        &[_:null]?[*:0]const u8{
            wb.ptr,    "-q", "-T",               "15",
            "-t",      "1",  "--max-redirect=0", "--https-only",
            w_cfg.ptr, "-O", "-",                "--",
            uz.ptr,    null,
        }
    else
        &[_:null]?[*:0]const u8{
            wb.ptr, "-q", "-T",               "15",
            "-t",   "1",  "--max-redirect=0", w_cfg.ptr,
            "-O",   "-",  "--",               uz.ptr,
            null,
        };
    return llm.https.runWgetBoundedStdoutAlloc(
        allocator,
        argv,
        cfg_mod.byom.MAX_CATALOG_BYTES,
    );
}

/// Fetches a catalog JSON document over plain HTTP sockets or HTTPS (`wget`).
pub fn fetchOpenRouterCatalogAlloc(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    url: []const u8,
    bearer_key: []const u8,
) ![]u8 {
    return fetchCatalogForProviderAlloc(
        allocator,
        client,
        .openrouter,
        url,
        bearer_key,
    );
}

test "agent/gateway/catalog: derives OpenRouter and local /v1/models URLs" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const url_or = try deriveCatalogUrlForProviderAlloc(
        t.allocator,
        .openrouter,
        cfg_mod.DEFAULT_OPENROUTER_URL,
    );
    defer t.allocator.free(url_or);
    const want_or = "https://openrouter.ai/api/v1/models/user";
    try t.expectEqualStrings(want_or, url_or);

    const url_loc1 = try deriveCatalogUrlForProviderAlloc(
        t.allocator,
        .local,
        "http://10.0.2.2:11434/v1/chat/completions",
    );
    defer t.allocator.free(url_loc1);
    try t.expectEqualStrings("http://10.0.2.2:11434/v1/models", url_loc1);

    const url_loc2 = try deriveCatalogUrlForProviderAlloc(
        t.allocator,
        .local,
        "http://127.0.0.1:8080/v1/",
    );
    defer t.allocator.free(url_loc2);
    try t.expectEqualStrings("http://127.0.0.1:8080/v1/models", url_loc2);
    // DSX-096: refuse Bearer token over plaintext remote/public IPv4 HTTP,
    // and enforce CRLF validation inside httpGetJson.
    try t.expectError(
        error.InsecureEndpointScheme,
        fetchOpenRouterCatalogAlloc(
            t.allocator,
            null,
            "http://remote.example/v1/models",
            "sk-secret",
        ),
    );
    try t.expectError(
        error.InsecureEndpointScheme,
        fetchCatalogForProviderAlloc(
            t.allocator,
            null,
            .local,
            "http://203.0.113.10/v1/models",
            "sk-secret",
        ),
    );
    try t.expectError(
        error.InsecureEndpointScheme,
        fetchCatalogForProviderAlloc(
            t.allocator,
            null,
            .openrouter,
            "http://127.0.0.1:8080/v1/models",
            "sk-secret",
        ),
    );
    try t.expectError(
        error.InvalidHttpHeader,
        httpGetJson(
            t.allocator,
            null,
            .{
                .is_https = false,
                .host = "127.0.0.1",
                .port = 8080,
                .path = "/v1\r\nX: 1",
            },
            "",
        ),
    );
}
