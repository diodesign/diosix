// Server-Sent Events (SSE) Upstream & Downstream Inference Streaming.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const fence = @import("../fence.zig");
const gateway = @import("../gateway.zig");
const ledger = @import("../ledger.zig");
const llm = @import("../llm.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
const backend = @import("backend.zig");
const upstream = @import("upstream.zig");
pub const client_mod = @import("stream/client.zig");
pub const sse = @import("stream/sse.zig");

pub const DeltaCallback = client_mod.DeltaCallback;
pub const queryLocalGatewayStream = client_mod.queryLocalGatewayStream;

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

fn streamViaWget(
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
    net_http.ensureDirRecursive(sysconfig.CHARTER_SECRETS_DIR);
    const pid = linux.getpid();
    const cfg_p = try allocator.print(
        "{s}/llm-st-{d}.cfg",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid },
    );
    defer allocator.free(cfg_p);
    const req_p = try allocator.print(
        "{s}/llm-st-{d}.req",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid },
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
        const argv = [_:null]?[*:0]const u8{
            wget_bin.ptr, "-q",       "-T", "90", "-t",       "1",
            w_cfg.ptr,    w_post.ptr, "-O", "-",  url_zs.ptr, null,
        };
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

fn emitDoneSseFrame(
    allocator: std.mem.Allocator,
    cfd: i32,
    hdr_sent: *bool,
    thinking: cfg_mod.ThinkingLevel,
    provider: []const u8,
    model_used: []const u8,
    model_reason: []const u8,
    u: ledger.UsageSummary,
) void {
    if (!hdr_sent.*) {
        net_http.writeAllFd(cfd, sse.SSE_HDR_PREFIX) catch return;
        hdr_sent.* = true;
    }
    const m_esc = common.escapeJsonAlloc(allocator, model_used) catch return;
    defer allocator.free(m_esc);
    const r_esc = common.escapeJsonAlloc(allocator, model_reason) catch return;
    defer allocator.free(r_esc);
    const frame = allocator.print(
        "data: {{\"done\":true,\"thinking_used\":\"{s}\"," ++
            "\"provider\":\"{s}\",\"model_used\":\"{s}\"," ++
            "\"model_reason\":\"{s}\"," ++
            "\"usage\":{{\"input_tokens\":{d},\"output_tokens\":{d}," ++
            "\"total_tokens\":{d},\"cost_micros_usd\":{d}," ++
            "\"remaining_tokens\":{d}," ++
            "\"remaining_cost_micros_usd\":{d}}}}}\n\n",
        .{
            @tagName(thinking),
            provider,
            m_esc,
            r_esc,
            u.input_tokens,
            u.output_tokens,
            u.total_tokens,
            u.cost_micros_usd,
            u.remaining_tokens,
            u.remaining_cost_micros_usd,
        },
    ) catch return;
    defer allocator.free(frame);
    net_http.writeAllFd(cfd, frame) catch {};
}

fn streamModelWithRequest(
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
    const base_req = try llm.buildChatMessagesWithFallbackAlloc(
        allocator,
        model_id,
        sys_prompt,
        history,
        prompt,
        max_out,
        eff_opt,
        fb_opt,
    );
    defer allocator.free(base_req);
    const st_req = try sse.appendStreamOptionsAlloc(allocator, base_req, is_or);
    defer allocator.free(st_req);
    if (llm.parseHttpUrl(cfg.endpoint())) |pu| {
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

/// Handles `POST /v1/infer` with `"stream": true`, forwarding SSE deltas live.
pub fn handleInferStreamPost(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    cfg: *const cfg_mod.AgentConfig,
    res: ledger.Reservation,
    sys_prompt: []const u8,
    history: []const llm.ChatTurnMsg,
    prompt: []const u8,
    max_out: u32,
    format: []const u8,
    in_est: u64,
) void {
    var hdr_sent = false;
    if (cfg.resolved_provider == .policy or cfg.resolved_provider == .parent) {
        const back = backend.invokeTieredBackendWithHistory(
            allocator,
            client,
            cfg,
            caller_cid,
            res.thinking,
            sys_prompt,
            history,
            prompt,
            max_out,
            format,
        ) catch |err| {
            ledger.abortInference(allocator, res, null);
            return gateway.mapGatewayErr(cfd, err, 502);
        };
        defer back.deinit(allocator);
        if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
            ledger.abortInference(allocator, res, null);
            return gateway.writeJsonErr(cfd, 423, "Locked", "containment_hold");
        }
        const u = ledger.settleInferenceWithCost(
            allocator,
            cfg,
            res,
            back.input_tokens,
            back.output_tokens,
            back.actual_cost_micros,
            null,
        ) catch return;
        sse.sendSseDeltaFrame(allocator, cfd, &hdr_sent, back.answer) catch
            return;
        emitDoneSseFrame(
            allocator,
            cfd,
            &hdr_sent,
            res.thinking,
            @tagName(cfg.resolved_provider),
            back.model_used,
            back.model_reason,
            u,
        );
        return;
    }

    const sel = backend.diversity.selectModelWithReason(
        cfg,
        caller_cid,
        res.thinking,
    );
    const is_or = cfg.resolved_provider == .openrouter;
    const eff_opt: ?[]const u8 = if (is_or) @tagName(res.thinking) else null;
    const allow_fb = is_or and !cfg_mod.byom.isAutoOrPreset(sel.model);
    const fb_opt: ?[]const u8 = if (allow_fb) "openrouter/auto" else null;

    var acc = sse.StreamAcc{};
    defer acc.deinit(allocator);
    var retried_auto = false;
    streamModelWithRequest(
        allocator,
        client,
        cfg,
        sel.model,
        sys_prompt,
        history,
        prompt,
        max_out,
        eff_opt,
        fb_opt,
        is_or,
        cfd,
        &hdr_sent,
        &acc,
    ) catch |e| blk: {
        if (hdr_sent or fb_opt == null) {
            ledger.abortInference(allocator, res, null);
            if (!hdr_sent) gateway.mapGatewayErr(cfd, e, 502);
            return;
        }
        retried_auto = true;
        acc.answer.clearRetainingCapacity();
        streamModelWithRequest(
            allocator,
            client,
            cfg,
            "openrouter/auto",
            sys_prompt,
            history,
            prompt,
            max_out,
            eff_opt,
            null,
            is_or,
            cfd,
            &hdr_sent,
            &acc,
        ) catch |e2| {
            ledger.abortInference(allocator, res, null);
            if (!hdr_sent) gateway.mapGatewayErr(cfd, e2, 502);
            return;
        };
        break :blk;
    };

    const in_t = acc.in_tokens orelse in_est;
    const out_t = acc.out_tokens orelse
        backend.approxTokens(acc.answer.items.len);
    if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
        ledger.abortInference(allocator, res, null);
        if (!hdr_sent) {
            gateway.writeJsonErr(cfd, 423, "Locked", "containment_hold");
        }
        return;
    }
    const u = ledger.settleInferenceWithCost(
        allocator,
        cfg,
        res,
        in_t,
        out_t,
        acc.actual_cost_micros,
        null,
    ) catch return;

    const used_m = if (acc.model_used.len > 0)
        acc.model_used
    else if (retried_auto)
        "openrouter/auto"
    else
        sel.model;
    const rsn = if (retried_auto)
        cfg_mod.ModelReason.auto_router_fallback.label()
    else
        sel.reason.label();

    if (allocator.print(
        "[infer] cid={d} tier={s} model={s} reason={s} tok={d}+{d}",
        .{ caller_cid, @tagName(res.thinking), used_m, rsn, in_t, out_t },
    )) |ll| {
        defer allocator.free(ll);
        upstream.appendAgentLogLine(ll);
    } else |_| {}

    emitDoneSseFrame(
        allocator,
        cfd,
        &hdr_sent,
        res.thinking,
        @tagName(cfg.resolved_provider),
        used_m,
        rsn,
        u,
    );
}

test "agent/gateway/stream: exports SSE server and client submodules" {
    _ = client_mod;
    _ = sse;
    std.testing.refAllDecls(@This());
}
