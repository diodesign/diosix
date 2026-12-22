// Hardened Upstream HTTPS `wget` SSE Transport for Inference Streaming.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../../api.zig");
const cfg_mod = @import("../../config.zig");
const common = @import("../../../common.zig");
const llm = @import("../../llm.zig");
const net_http = @import("../../../net/http.zig");
const sysconfig = @import("../../../sysconfig.zig");
const upstream = @import("../upstream.zig");
const sse = @import("sse.zig");

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub fn streamViaWget(
    allocator: std.mem.Allocator,
    url: []const u8,
    bearer_key: []const u8,
    req_json: []const u8,
    cfd: i32,
    hdr_sent: *bool,
    acc: *sse.StreamAcc,
) !void {
    if (net_http.hasControlOrCrlf(url) or
        net_http.hasControlOrCrlf(bearer_key))
    {
        return error.InvalidHttpHeader;
    }
    const is_https = std.mem.startsWith(u8, url, "https://");
    if (bearer_key.len > 0 and !is_https) {
        return error.InsecureEndpointScheme;
    }
    common.ensurePrivateDir(sysconfig.CHARTER_SECRETS_DIR);
    const pid = linux.getpid();
    const nonce = try llm.randomHexSuffix();
    const cfg_p = try allocator.print(
        "{s}/llm-st-{d}-{s}.cfg",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid, &nonce },
    );
    defer allocator.free(cfg_p);
    const req_p = try allocator.print(
        "{s}/llm-st-{d}-{s}.req",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid, &nonce },
    );
    defer allocator.free(req_p);

    var cfg_z: [common.MAX_PATH_LEN]u8 = undefined;
    var req_z: [common.MAX_PATH_LEN]u8 = undefined;
    var url_z: [512]u8 = undefined;
    const cfg_zs = common.toPathZ(cfg_p, &cfg_z) orelse
        return error.PathTooLong;
    const req_zs = common.toPathZ(req_p, &req_z) orelse
        return error.PathTooLong;
    const url_zs = common.toPathZ(url, &url_z) orelse return error.InvalidUrl;
    defer {
        _ = linux.unlink(cfg_zs.ptr);
        _ = linux.unlink(req_zs.ptr);
    }

    const cfg_body = try llm.buildWgetConfigAlloc(
        allocator,
        "Content-Type: application/json",
        bearer_key,
    );
    defer {
        std.crypto.secureZero(u8, cfg_body);
        allocator.free(cfg_body);
    }
    try common.writePrivateFile(cfg_p, cfg_body);
    try common.writePrivateFile(req_p, req_json);

    var pfd: [2]linux.fd_t = undefined;
    const prc: isize = @bitCast(linux.pipe2(&pfd, .{ .CLOEXEC = true }));
    if (prc < 0) return error.UpstreamLlmFailed;
    const c_pid_s: isize = @bitCast(linux.fork());
    if (c_pid_s < 0) {
        _ = linux.close(pfd[0]);
        _ = linux.close(pfd[1]);
        return error.UpstreamLlmFailed;
    }
    if (c_pid_s == 0) {
        _ = linux.close(pfd[0]);
        const dn: isize = @bitCast(
            linux.open(sysconfig.DEV_NULL_PATH, .{ .ACCMODE = .RDWR }, 0),
        );
        if (dn >= 0) {
            const dfd: i32 = @intCast(dn);
            _ = linux.dup2(dfd, 0);
            _ = linux.dup2(dfd, 2);
            if (dfd > 2) _ = linux.close(dfd);
        }
        _ = linux.dup2(pfd[1], 1);
        _ = linux.close(pfd[1]);

        const wget_bin = sysconfig.resolveBin(
            sysconfig.WGET_LOCAL_BIN,
            sysconfig.WGET_BIN,
        );
        const w_cfg = allocator.printSentinel("--config={s}", .{cfg_p}, 0) catch
            linux.exit_group(127);
        const w_post = allocator.printSentinel(
            "--post-file={s}",
            .{req_p},
            0,
        ) catch linux.exit_group(127);
        var argv: [16:null]?[*:0]const u8 = @splat(null);
        var an: usize = 0;
        const head = [_][*:0]const u8{
            wget_bin.ptr, "-q", "-T", "90", "-t", "1", "--max-redirect=0",
        };
        for (head) |a| {
            argv[an] = a;
            an += 1;
        }
        if (is_https) {
            argv[an] = "--https-only";
            an += 1;
        }
        const tail = [_][*:0]const u8{
            w_cfg.ptr, w_post.ptr, "-O", "-", "--", url_zs.ptr,
        };
        for (tail) |a| {
            argv[an] = a;
            an += 1;
        }
        const envp = [_:null]?[*:0]const u8{
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin",
            null,
        };
        _ = linux.execve(wget_bin.ptr, &argv, &envp);
        linux.exit_group(127);
    }

    _ = linux.close(pfd[1]);
    var read_err: ?anyerror = null;
    sse.consumeSseFd(
        allocator,
        pfd[0],
        "",
        false,
        cfd,
        hdr_sent,
        acc,
    ) catch |e| {
        read_err = e;
        // DSX-053: immediately terminate upstream wget on client disconnect
        // or SSE framing/size error so billing stops promptly.
        _ = linux.kill(@intCast(c_pid_s), linux.SIG.KILL);
    };
    _ = linux.close(pfd[0]);

    var status: i32 = 0;
    while (true) {
        const wr: isize = @bitCast(
            linux.waitpid(@intCast(c_pid_s), &status, 0),
        );
        if (wr >= 0) break;
        if (wr == E_INTR) continue;
        return error.UpstreamLlmFailed;
    }
    if (read_err) |e| return e;
    const st_u: u32 = @bitCast(status);
    if (!linux.W.IFEXITED(st_u) or linux.W.EXITSTATUS(st_u) != 0) {
        if (!acc.saw_event) return error.UpstreamLlmFailed;
    }
    if (!acc.saw_event or acc.answer.items.len == 0) {
        return error.InvalidLlmResponse;
    }
}

pub fn streamModelWithRequest(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    model_id: []const u8,
    sys_prompt: []const u8,
    history: []const llm.ChatTurnMsg,
    prompt: []const u8,
    max_out: u32,
    eff_opt: ?[]const u8,
    fb_opt: ?[]const u8,
    is_or: bool,
    cfd: i32,
    hdr_sent: *bool,
    acc: *sse.StreamAcc,
) !void {
    const eff_max = upstream.effectiveUpstreamMaxTokens(max_out, eff_opt);
    const base_req = try llm.buildChatMessagesWithFallbackAlloc(
        allocator,
        model_id,
        sys_prompt,
        history,
        prompt,
        eff_max,
        eff_opt,
        fb_opt,
    );
    defer allocator.free(base_req);
    const st_req = try sse.appendStreamOptionsAlloc(allocator, base_req, is_or);
    defer allocator.free(st_req);
    if (llm.parseHttpUrl(cfg.endpoint())) |pu| {
        if (!llm.canUsePlaintextBearer(
            cfg.resolved_provider,
            client,
            pu,
            cfg.apiKey(),
        )) {
            return error.InsecureEndpointScheme;
        }
        if (!pu.is_https and llm.resolveUrlHostIp(client, pu.host) != null) {
            return sse.streamViaHttpSocket(
                allocator,
                client,
                pu,
                cfg.apiKey(),
                st_req,
                cfd,
                hdr_sent,
                acc,
            );
        }
    }
    try streamViaWget(
        allocator,
        cfg.endpoint(),
        cfg.apiKey(),
        st_req,
        cfd,
        hdr_sent,
        acc,
    );
}

test "agent/gateway/stream/wget: forbids Bearer key over plaintext http" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var hdr = false;
    var acc = sse.StreamAcc{};
    defer acc.deinit(t.allocator);
    try t.expectError(
        error.InsecureEndpointScheme,
        streamViaWget(
            t.allocator,
            "http://example.org/v1",
            "sk-1",
            "{}",
            -1,
            &hdr,
            &acc,
        ),
    );
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    cfg.resolved_provider = .local;
    common.setFixedBuf(
        &cfg.endpoint_buf,
        &cfg.endpoint_len,
        "http://203.0.113.10/v1/chat/completions",
    );
    common.setFixedBuf(&cfg.api_key_buf, &cfg.api_key_len, "sk-1");
    try t.expectError(
        error.InsecureEndpointScheme,
        streamModelWithRequest(
            t.allocator,
            null,
            &cfg,
            "m",
            "sys",
            &.{},
            "hi",
            64,
            null,
            null,
            false,
            -1,
            &hdr,
            &acc,
        ),
    );
}
