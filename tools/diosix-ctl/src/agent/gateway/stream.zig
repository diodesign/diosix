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
const backend = @import("backend.zig");
const upstream = @import("upstream.zig");
pub const client_mod = @import("stream/client.zig");
pub const sse = @import("stream/sse.zig");
pub const wget = @import("stream/wget.zig");

pub const DeltaCallback = client_mod.DeltaCallback;
pub const queryLocalGatewayStream = client_mod.queryLocalGatewayStream;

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

/// Settles observed or worst-case reserved usage when a stream aborts after
/// headers/events started, preventing 100% refund abuse on early disconnect
/// (DSX-053). Only refunds when zero upstream events/bytes were received.
pub fn settleOrAbortStream(
    allocator: std.mem.Allocator,
    cfg: *const cfg_mod.AgentConfig,
    res: ledger.Reservation,
    in_est: u64,
    hdr_sent: bool,
    acc: *const sse.StreamAcc,
    custom_path: ?[]const u8,
) void {
    if (hdr_sent or acc.saw_event or acc.answer.items.len > 0) {
        const in_t = acc.in_tokens orelse in_est;
        const obs_out = acc.out_tokens orelse
            backend.approxTokens(acc.answer.items.len);
        const worst_out = res.reserved_tokens -| in_est;
        const out_t = @max(obs_out, worst_out);
        _ = ledger.settleInferenceWithCost(
            allocator,
            cfg,
            res,
            in_t,
            out_t,
            acc.actual_cost_micros,
            custom_path,
        ) catch {};
        return;
    }
    ledger.abortInference(allocator, res, custom_path);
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
            _ = ledger.settleInferenceWithCost(
                allocator,
                cfg,
                res,
                back.input_tokens,
                back.output_tokens,
                back.actual_cost_micros,
                null,
            ) catch {};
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
    const fb_opt = upstream.resolveAutoFallbackModel(
        cfg,
        sel.model,
        sel.reason,
    );

    var acc = sse.StreamAcc{};
    defer acc.deinit(allocator);
    const start_ms = common.nowMonotonicMs();
    var retried_auto = false;
    wget.streamModelWithRequest(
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
        const started = hdr_sent or acc.saw_event or acc.answer.items.len > 0;
        const over_budget = common.nowMonotonicMs() - start_ms > 150_000;
        if (started or over_budget or fb_opt == null or
            e == error.ThinkingTierDenied)
        {
            settleOrAbortStream(
                allocator,
                cfg,
                res,
                in_est,
                hdr_sent,
                &acc,
                null,
            );
            if (!hdr_sent) gateway.mapGatewayErr(cfd, e, 502);
            return;
        }
        retried_auto = true;
        acc.answer.clearRetainingCapacity();
        wget.streamModelWithRequest(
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
            settleOrAbortStream(
                allocator,
                cfg,
                res,
                in_est,
                hdr_sent,
                &acc,
                null,
            );
            if (!hdr_sent) gateway.mapGatewayErr(cfd, e2, 502);
            return;
        };
        break :blk;
    };

    const in_t = acc.in_tokens orelse in_est;
    const out_t = acc.out_tokens orelse
        backend.approxTokens(acc.answer.items.len);
    if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
        settleOrAbortStream(allocator, cfg, res, in_est, hdr_sent, &acc, null);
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

test "agent/gateway/stream: DSX-053 early disconnect settles" {
    _ = client_mod;
    _ = sse;
    _ = wget;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a = t.allocator;

    // DSX-053: closing client socket mid-SSE settles used_tokens/cost rather
    // than refunding 100% via abortInference.
    const lp = ".zig-cache/test-stream-disc-ledger.json";
    const llp = ".zig-cache/test-stream-disc-ledger.json.lock";
    _ = linux.unlink(lp);
    _ = linux.unlink(llp);
    defer {
        _ = linux.unlink(lp);
        _ = linux.unlink(llp);
    }
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    cfg.root_token_budget = 5000;
    cfg.root_cost_budget_micros = 100_000;
    _ = try ledger.grantChildQuota(a, null, &cfg, false, 2, .{
        .tokens = .{ .value = 2000 },
        .cost_micros = .{ .value = 50_000 },
        .max_thinking = .low,
    }, lp);
    const res = try ledger.reserveInferenceAt(
        a,
        null,
        &cfg,
        false,
        2,
        .low,
        20,
        100,
        100,
        lp,
    );
    var p_up: [2]linux.fd_t = undefined;
    try t.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.pipe2(&p_up, .{ .CLOEXEC = true }))),
    );
    defer _ = linux.close(p_up[0]);
    const sse_in =
        "data: {\"choices\":[{\"delta\":{\"content\":\"tok1\"}}]}\n" ++
        "data: {\"choices\":[{\"delta\":{\"content\":\"tok2\"}}]}\n";
    _ = linux.write(p_up[1], sse_in.ptr, sse_in.len);
    _ = linux.close(p_up[1]);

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
    defer _ = linux.close(pair[0]);
    _ = linux.close(pair[1]); // Early client disconnect before [DONE].

    var hdr_sent = false;
    var acc = sse.StreamAcc{};
    defer acc.deinit(a);
    _ = sse.consumeSseFd(a, p_up[0], "", false, pair[0], &hdr_sent, &acc) catch
        {};
    settleOrAbortStream(a, &cfg, res, 20, hdr_sent, &acc, lp);

    const view = try ledger.queryQuotaView(a, null, &cfg, false, 2, lp);
    try t.expect(view.used_tokens >= 120);
    try t.expect(view.used_cost_micros > 0);
    try t.expectEqual(@as(u64, 0), view.reserved_tokens);
}
