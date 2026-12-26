// Lifecycle Broker Wire Protocol Routes, Strict Request Schemas & Errors.
//
// All request structs are parsed with `ignore_unknown_fields = false` so
// unexpected keys (`dev`, `dma_trusted`, `cmdline`, `steward`, `source`, etc.)
// fail deterministically with `400 invalid_json_schema`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const capture = @import("../autonomy/capture.zig");

pub const BROKER_PROTO_VERSION: u32 = 1;

pub const ReconcileClientResp = struct {
    ok: bool = false,
    contract_fulfilled: bool = false,
    task_seeded: bool = false,
    replicas_spawned: usize = 0,
    active_sha384: [api.CHARTER_HASH_LEN * 2]u8 = @splat(0),
    has_active_sha384: bool = false,
};

pub const BrokerRole = enum {
    root,
    steward,
    leaf,

    pub fn label(self: BrokerRole) []const u8 {
        return @tagName(self);
    }
};

pub const BrokerRoute = enum {
    @"/v1/healthz",
    @"/v1/lifecycle/spawn",
    @"/v1/lifecycle/reconcile",
    @"/v1/lifecycle/stop",
    @"/v1/lifecycle/hold",
    @"/v1/lifecycle/grant-quota",
    @"/v1/lifecycle/charter/deploy",
    @"/v1/lifecycle/charter/vote",
    @"/v1/lifecycle/install-pkg",
    @"/v1/lifecycle/delegate-task",
    @"/v1/lifecycle/child-ctrl",
    @"/v1/lifecycle/inspect",
    @"/v1/lifecycle/self-sync",

    pub fn fromPath(path: []const u8) ?BrokerRoute {
        return std.meta.stringToEnum(BrokerRoute, path);
    }

    pub fn expectedMethod(self: BrokerRoute) []const u8 {
        return if (self == .@"/v1/healthz") "GET" else "POST";
    }

    pub fn shortName(self: BrokerRoute) []const u8 {
        return switch (self) {
            .@"/v1/healthz" => "healthz",
            .@"/v1/lifecycle/spawn" => "spawn",
            .@"/v1/lifecycle/reconcile" => "reconcile",
            .@"/v1/lifecycle/stop" => "stop",
            .@"/v1/lifecycle/hold" => "hold",
            .@"/v1/lifecycle/grant-quota" => "grant-quota",
            .@"/v1/lifecycle/charter/deploy" => "charter/deploy",
            .@"/v1/lifecycle/charter/vote" => "charter/vote",
            .@"/v1/lifecycle/install-pkg" => "install-pkg",
            .@"/v1/lifecycle/delegate-task" => "delegate-task",
            .@"/v1/lifecycle/child-ctrl" => "child-ctrl",
            .@"/v1/lifecycle/inspect" => "inspect",
            .@"/v1/lifecycle/self-sync" => "self-sync",
        };
    }
};

pub const EmptyReq = struct {};

pub const SpawnReq = struct {
    name: []const u8 = "",
    image: []const u8 = "",
    ram: []const u8 = "",
    ram_quota: []const u8 = "",
    vcpus: u16 = 0,
    packages: []const u8 = "",
    net: []const u8 = "",
    mode: []const u8 = "",
    leaf: bool = true,
    delegate_stake: bool = false,
    tokens: []const u8 = "",
    budget_usd: []const u8 = "",
    max_thinking: []const u8 = "",
    repair_alert_seq: u64 = 0,
};

pub const StopReq = struct {
    target: []const u8 = "",
};

pub const HoldReq = struct {
    target: []const u8 = "",
    mode: []const u8 = "",
};

pub const GrantQuotaReq = struct {
    target: []const u8 = "",
    tokens: []const u8 = "",
    budget_usd: []const u8 = "",
    max_thinking: []const u8 = "",
};

pub const CharterVoteReq = struct {
    decision: []const u8 = "",
    toml: []const u8 = "",
};

pub const InstallPkgReq = struct {
    package: []const u8 = "",
};

pub const DelegateTaskReq = struct {
    target: []const u8 = "",
    body: []const u8 = "",
};

pub const ChildCtrlReq = struct {
    target: []const u8 = "",
    ctrl_op: []const u8 = "",
    unit: []const u8 = "",
};

pub const InspectReq = struct {
    argv: []const []const u8 = &.{},
};

pub const BrokerResponse = struct {
    status: u16 = 200,
    code: []const u8 = "ok",
    body: []u8,

    pub fn deinit(self: *const BrokerResponse, a: std.mem.Allocator) void {
        a.free(self.body);
    }
};

pub fn httpReason(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        504 => "Gateway Timeout",
        else => "Internal Server Error",
    };
}

pub fn parseStrictJson(
    comptime T: type,
    allocator: std.mem.Allocator,
    raw: []const u8,
) !std.json.Parsed(T) {
    return std.json.parseFromSlice(T, allocator, raw, .{
        .ignore_unknown_fields = false,
        .allocate = .alloc_always,
    });
}

pub fn makeErrorResp(
    allocator: std.mem.Allocator,
    status: u16,
    code: []const u8,
    detail: []const u8,
) !BrokerResponse {
    const c_esc = try common.escapeJsonAlloc(allocator, code);
    defer allocator.free(c_esc);
    const d_esc = try common.escapeJsonAlloc(allocator, detail);
    defer allocator.free(d_esc);
    const body = try allocator.print(
        "{{\"ok\":false,\"error\":\"{s}\",\"detail\":\"{s}\"}}\n",
        .{ c_esc, d_esc },
    );
    return .{ .status = status, .code = code, .body = body };
}

pub fn makeActionResp(
    allocator: std.mem.Allocator,
    res: *const capture.ActionResult,
    extra_kv: []const u8,
) !BrokerResponse {
    const out_lim =
        res.stdout[0..@min(res.stdout.len, capture.MAX_CAPTURE_BYTES)];
    const err_lim =
        res.stderr[0..@min(res.stderr.len, capture.MAX_CAPTURE_BYTES)];
    const out_esc = try common.escapeJsonAlloc(allocator, out_lim);
    defer allocator.free(out_esc);
    const err_esc = try common.escapeJsonAlloc(allocator, err_lim);
    defer allocator.free(err_esc);
    const body = if (extra_kv.len > 0)
        try allocator.print(
            "{{\"ok\":{},\"exit_code\":{d},{s},\"stdout\":\"{s}\"," ++
                "\"stderr\":\"{s}\",\"truncated\":{}}}\n",
            .{
                res.ok,  res.exit_code, extra_kv,
                out_esc, err_esc,       res.truncated,
            },
        )
    else
        try allocator.print(
            "{{\"ok\":{},\"exit_code\":{d},\"stdout\":\"{s}\"," ++
                "\"stderr\":\"{s}\",\"truncated\":{}}}\n",
            .{ res.ok, res.exit_code, out_esc, err_esc, res.truncated },
        );
    return .{
        .status = 200,
        .code = if (res.ok) "ok" else "exec_failed",
        .body = body,
    };
}

test "agent/broker/types: strict JSON rejects unknown fields & maps routes" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expectEqual(
        BrokerRoute.@"/v1/lifecycle/hold",
        BrokerRoute.fromPath("/v1/lifecycle/hold").?,
    );
    try t.expect(BrokerRoute.fromPath("/v1/lifecycle/evil") == null);

    // Unknown fields on SpawnReq and EmptyReq MUST fail closed.
    for ([_][]const u8{
        "{\"name\":\"a\",\"dev\":\"x\"}",
        "{\"name\":\"a\",\"dma_trusted\":true}",
        "{\"name\":\"a\",\"cmdline\":\"init=/bin/sh\"}",
        "{\"name\":\"a\",\"steward\":true}",
    }) |bad_spawn| {
        try t.expectError(
            error.UnknownField,
            parseStrictJson(SpawnReq, t.allocator, bad_spawn),
        );
    }
    try t.expectError(
        error.UnknownField,
        parseStrictJson(
            EmptyReq,
            t.allocator,
            "{\"source\":\"staged_bundle\"}",
        ),
    );
    try t.expectError(
        error.UnknownField,
        parseStrictJson(
            ChildCtrlReq,
            t.allocator,
            "{\"target\":\"kv-1\",\"ctrl_op\":\"health\",\"cmd\":\"id\"}",
        ),
    );
    const ok_e = try parseStrictJson(EmptyReq, t.allocator, "{}");
    defer ok_e.deinit();
    const ok_sp = try parseStrictJson(
        SpawnReq,
        t.allocator,
        "{\"name\":\"hello-leaf\",\"ram\":\"128M\",\"leaf\":true}",
    );
    defer ok_sp.deinit();
    try t.expectEqualStrings("hello-leaf", ok_sp.value.name);
}
