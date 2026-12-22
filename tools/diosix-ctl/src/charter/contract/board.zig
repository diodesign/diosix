// Bilateral Contract Board Reconciliation & `dsx charter contract` CLI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const board_client = @import("../../board/client.zig");
const charter_mod = @import("../../charter.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
const contract = @import("../contract.zig");

const ContractAudit = contract.ContractAudit;

fn readPersistedReason(
    buf: *[96]u8,
    state_path: []const u8,
) struct { has_state: bool, fulfilled: bool, reason: []const u8 } {
    const raw = common.readBinaryFile(state_path, 1024) catch
        return .{ .has_state = false, .fulfilled = true, .reason = "" };
    defer common.unmapBinaryFile(raw);
    var ful = true;
    var reason: []const u8 = "";
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line| {
        const trimmed = common.trimWhitespace(line);
        if (std.mem.startsWith(u8, trimmed, "fulfilled=")) {
            ful = std.mem.eql(u8, trimmed["fulfilled=".len..], "true");
        } else if (std.mem.startsWith(u8, trimmed, "reason=")) {
            const val = trimmed["reason=".len..];
            const n = @min(val.len, buf.len);
            @memcpy(buf[0..n], val[0..n]);
            reason = buf[0..n];
        }
    }
    return .{ .has_state = true, .fulfilled = ful, .reason = reason };
}

pub fn reconcileContractOnBoard(
    allocator: std.mem.Allocator,
    parsed: *const charter_mod.ParsedCharter,
    audit: *const ContractAudit,
    board_port: u16,
) bool {
    if (!parsed.principal_contract.hasClauses()) return false;
    var prev_buf: [96]u8 = undefined;
    const prev = readPersistedReason(&prev_buf, sysconfig.CONTRACT_STATE_PATH);
    const same_state = prev.has_state and
        prev.fulfilled == audit.fulfilled and
        std.mem.eql(u8, prev.reason, audit.reasonCode());
    if (same_state) return false;
    if (!prev.has_state and audit.fulfilled) {
        net_http.ensureParentDir(sysconfig.CONTRACT_STATE_PATH);
        common.writePrivateFile(
            sysconfig.CONTRACT_STATE_PATH,
            "fulfilled=true\nreason=ok\n",
        ) catch {};
        return false;
    }

    const r_esc = common.escapeJsonAlloc(allocator, audit.reasonCode()) catch
        return false;
    defer allocator.free(r_esc);
    const d_esc = common.escapeJsonAlloc(allocator, audit.details()) catch
        return false;
    defer allocator.free(d_esc);
    const w_esc = common.escapeJsonAlloc(
        allocator,
        parsed.agent_contract.targetWorkloads(),
    ) catch return false;
    defer allocator.free(w_esc);

    const inner = if (audit.fulfilled)
        allocator.print(
            "{{\"event\":\"contract_resumed\",\"reason\":\"{s}\"," ++
                "\"details\":\"{s}\"}}",
            .{ r_esc, d_esc },
        ) catch return false
    else
        allocator.print(
            "{{\"event\":\"principal_contract_breach\"," ++
                "\"clause\":\"{s}\",\"details\":\"{s}\"," ++
                "\"paused_workloads\":\"{s}\"}}",
            .{ r_esc, d_esc, w_esc },
        ) catch return false;
    defer allocator.free(inner);

    const body_esc = common.escapeJsonAlloc(allocator, inner) catch
        return false;
    defer allocator.free(body_esc);
    const payload = allocator.print(
        "{{\"topic\":\"contract\",\"target_cid\":0,\"body\":\"{s}\"}}",
        .{body_esc},
    ) catch return false;
    defer allocator.free(payload);

    const lo_ip = std.mem.nativeToBig(u32, 0x7f000001);
    const resp = board_client.requestByIp(
        allocator,
        lo_ip,
        board_port,
        "POST",
        "/v1/messages",
        "application/json",
        payload,
        16 * 1024,
    ) catch return false;
    defer resp.deinit(allocator);
    if (resp.status >= 400) return false;

    const state_str = allocator.print(
        "fulfilled={s}\nreason={s}\n",
        .{ if (audit.fulfilled) "true" else "false", audit.reasonCode() },
    ) catch return true;
    defer allocator.free(state_str);
    net_http.ensureParentDir(sysconfig.CONTRACT_STATE_PATH);
    common.writePrivateFile(sysconfig.CONTRACT_STATE_PATH, state_str) catch {};
    return true;
}

/// Reports whether `file_path` targets the node's active/default Charter
/// (eligible for board contract breach reconciliation; DSX-120).
pub fn isActiveContractPath(file_path: []const u8) bool {
    return std.mem.eql(u8, file_path, sysconfig.DEFAULT_CHARTER_CONFIG_PATH) or
        std.mem.eql(u8, file_path, sysconfig.ACTIVE_CHARTER_STATE_PATH);
}

pub fn formatContractJsonAlloc(
    allocator: std.mem.Allocator,
    audit: *const ContractAudit,
    pc: *const contract.PrincipalContract,
    ac: *const contract.AgentDeliveryContract,
) ![]u8 {
    const r_esc = try common.escapeJsonAlloc(allocator, audit.reasonCode());
    defer allocator.free(r_esc);
    const d_esc = try common.escapeJsonAlloc(allocator, audit.details());
    defer allocator.free(d_esc);
    const s_esc = try common.escapeJsonAlloc(allocator, ac.summary());
    defer allocator.free(s_esc);
    // DSX-120: JSON-escape health_topic before emission.
    const h_esc = try common.escapeJsonAlloc(allocator, ac.healthTopic());
    defer allocator.free(h_esc);
    return allocator.print(
        "{{\"fulfilled\":{s},\"reason\":\"{s}\",\"details\":\"{s}\"," ++
            "\"principal_provides\":{{\"llm_provider_configured\":{}," ++
            "\"min_daily_tokens\":{d}," ++
            "\"min_daily_budget_usd_micros\":{d}}}," ++
            "\"agent_delivers\":{{\"summary\":\"{s}\"," ++
            "\"health_topic\":\"{s}\",\"report_interval_sec\":{d}}}}}\n",
        .{
            if (audit.fulfilled) "true" else "false",
            r_esc,
            d_esc,
            pc.llm_provider_configured,
            pc.min_daily_tokens,
            pc.min_daily_budget_usd_micros,
            s_esc,
            h_esc,
            ac.report_interval_sec,
        },
    );
}

fn contractCmdImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    file_path: []const u8,
    json_mode: bool,
) !void {
    const is_active = isActiveContractPath(file_path);
    const raw = if (is_active)
        common.readBinaryFile(
            sysconfig.ACTIVE_CHARTER_STATE_PATH,
            common.MAX_MANIFEST_SIZE,
        ) catch common.readBinaryFile(
            file_path,
            common.MAX_MANIFEST_SIZE,
        ) catch |err| {
            common.printApiError("Read Charter contract", err);
            return err;
        }
    else
        common.readBinaryFile(
            file_path,
            common.MAX_MANIFEST_SIZE,
        ) catch |err| {
            common.printApiError("Read Charter contract", err);
            return err;
        };
    defer common.unmapBinaryFile(raw);
    const parsed = charter_mod.parseCharterToml(raw) catch |err| {
        common.printStr("Error: Invalid Charter TOML.\n");
        return err;
    };
    const audit = contract.evaluatePrincipalContract(
        allocator,
        client,
        &parsed,
    );
    if (is_active and !net_http.isHasParent(client)) {
        _ = reconcileContractOnBoard(
            allocator,
            &parsed,
            &audit,
            sysconfig.DEFAULT_BOARD_PORT,
        );
    }
    const pc = &parsed.principal_contract;
    const ac = &parsed.agent_contract;

    if (json_mode) {
        const js = try formatContractJsonAlloc(allocator, &audit, pc, ac);
        defer allocator.free(js);
        common.printStr(js);
    } else {
        common.printFmt(
            \\=== Bilateral Mission Contract ===
            \\  Status              : {s} ({s})
            \\  Details             : {s}
            \\  Principal provides  : llm_key={} min_tokens={d} min_usd_u={d}
            \\  Required images     : {s}
            \\  Agent delivers      : {s}
            \\  Health topic / sec  : {s} ({d}s)
            \\
        , .{
            if (audit.fulfilled) "FULFILLED" else "BREACHED",
            audit.reasonCode(),
            audit.details(),
            pc.llm_provider_configured,
            pc.min_daily_tokens,
            pc.min_daily_budget_usd_micros,
            if (pc.required_images_len > 0) pc.requiredImages() else "none",
            if (ac.summary_len > 0) ac.summary() else "(unspecified)",
            ac.healthTopic(),
            ac.report_interval_sec,
        });
    }
}

pub fn cmdCharterContract(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    file_path: []const u8,
    json_mode: bool,
) void {
    contractCmdImpl(allocator, client, file_path, json_mode) catch {
        common.failExit();
    };
}

test "charter/contract/board: DSX-120 active path & JSON health_topic escape" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var buf: [96]u8 = undefined;
    const p = readPersistedReason(&buf, "/nonexistent-contract-state.toml");
    try t.expect(!p.has_state);
    try t.expect(p.fulfilled);

    try t.expect(isActiveContractPath(sysconfig.DEFAULT_CHARTER_CONFIG_PATH));
    try t.expect(isActiveContractPath(sysconfig.ACTIVE_CHARTER_STATE_PATH));
    try t.expect(!isActiveContractPath("/tmp/custom-charter.toml"));

    var ac = contract.AgentDeliveryContract{};
    common.setFixedBuf(&ac.health_topic_buf, &ac.health_topic_len, "t\"\\x");
    const pc = contract.PrincipalContract{};
    const aud = ContractAudit{};
    const js = try formatContractJsonAlloc(t.allocator, &aud, &pc, &ac);
    defer t.allocator.free(js);
    try t.expect(
        std.mem.indexOf(u8, js, "\"health_topic\":\"t\\\"\\\\x\"") != null,
    );
}
