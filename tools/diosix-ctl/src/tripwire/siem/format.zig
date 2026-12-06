// SIEM Formatters: OCSF v1.3.0 Detection Finding, RFC 5424 Syslog, CEF.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");
const ledger = @import("../andon/ledger.zig");
const taxonomy = @import("taxonomy.zig");

pub const StoredEvent = ledger.StoredEvent;
pub const TripwireKind = ledger.TripwireKind;

pub fn formatUtcIso8601(ts: i64, out: *[20]u8) []const u8 {
    const safe_ts: u64 = if (ts < 0) 0 else @intCast(ts);
    const secs_day: u64 = 86400;
    const days: i64 = @intCast(safe_ts / secs_day);
    const rem: u64 = safe_ts % secs_day;
    const hh: u64 = rem / 3600;
    const mm: u64 = (rem % 3600) / 60;
    const ss: u64 = rem % 60;

    // Howard Hinnant civil_from_days (days since 1970-01-01).
    const z: i64 = days + 719468;
    const era: i64 = @divFloor(if (z >= 0) z else z - 146096, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    var yr: i64 = @as(i64, @intCast(yoe)) + era * 400;
    const doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp: u64 = (5 * doy + 2) / 153;
    const day: u64 = doy - (153 * mp + 2) / 5 + 1;
    const mon: u64 = if (mp < 10) mp + 3 else mp - 9;
    if (mon <= 2) yr += 1;

    const u_yr: u64 = if (yr < 0) 0 else @intCast(@min(yr, 9999));
    return std.fmt.bufPrint(
        out,
        "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z",
        .{ u_yr, mon, day, hh, mm, ss },
    ) catch "1970-01-01T00:00:00Z";
}

fn classifyEventMeta(raw: []const u8) taxonomy.SiemMeta {
    if (std.meta.stringToEnum(TripwireKind, raw)) |k| {
        return taxonomy.classifyKind(k);
    }
    return .{
        .finding_title = "Unrecognized Security Event",
        .ocsf_severity_id = 3,
        .ocsf_severity = "Medium",
        .syslog_severity = 4,
        .cef_severity = 5,
        .mitre_attack_id = "T1000",
        .mitre_attack_tactic = "Discovery",
        .mitre_atlas_id = "AML.T0048",
    };
}

pub fn formatOcsfJsonAlloc(
    allocator: std.mem.Allocator,
    ev: StoredEvent,
) ![]u8 {
    const meta = classifyEventMeta(ev.kind);
    var iso_buf: [20]u8 = undefined;
    const iso = formatUtcIso8601(ev.ts, &iso_buf);
    const ms: i64 = ev.ts *| 1000;

    const e_title = try common.escapeJsonAlloc(allocator, meta.finding_title);
    defer allocator.free(e_title);
    const e_kind = try common.escapeJsonAlloc(allocator, ev.kind);
    defer allocator.free(e_kind);
    const e_tier = try common.escapeJsonAlloc(allocator, ev.source_tier);
    defer allocator.free(e_tier);
    const e_vm = try common.escapeJsonAlloc(allocator, ev.vm_name);
    defer allocator.free(e_vm);
    const e_snap = try common.escapeJsonAlloc(allocator, ev.snapshot);
    defer allocator.free(e_snap);
    const e_det = try common.escapeJsonAlloc(allocator, ev.detail);
    defer allocator.free(e_det);
    const e_prev = try common.escapeJsonAlloc(allocator, &ev.prev_hash);
    defer allocator.free(e_prev);
    const e_hash = try common.escapeJsonAlloc(allocator, &ev.hash);
    defer allocator.free(e_hash);

    return try allocator.print(
        "{{\"class_uid\":2004,\"class_name\":\"Detection Finding\"," ++
            "\"category_uid\":2,\"category_name\":\"Findings\"," ++
            "\"activity_id\":1,\"activity_name\":\"Create\"," ++
            "\"type_uid\":200401,\"status_id\":{d},\"status\":\"{s}\"," ++
            "\"severity_id\":{d},\"severity\":\"{s}\"," ++
            "\"time\":{d},\"time_dt\":\"{s}\"," ++
            "\"metadata\":{{\"version\":\"1.3.0\"," ++
            "\"product\":{{\"name\":\"Diosix\"," ++
            "\"vendor_name\":\"Diosix\",\"feature\":{{\"name\":\"Tripwire\"" ++
            "}}}}}},\"finding_info\":{{\"uid\":\"diosix-tw-{d}\"," ++
            "\"title\":\"{s}\",\"types\":[\"{s}\"]," ++
            "\"analytic\":{{\"name\":\"diosix-tripwire\"," ++
            "\"type\":\"Behavioral\"}}," ++
            "\"attacks\":[{{\"technique\":{{\"uid\":\"{s}\"}}," ++
            "\"tactic\":{{\"name\":\"{s}\"}}}}," ++
            "{{\"framework\":\"MITRE ATLAS\"," ++
            "\"technique\":{{\"uid\":\"{s}\"}}}}]}}," ++
            "\"actor\":{{\"user\":{{\"name\":\"{s}\"," ++
            "\"uid\":\"cid:{d}\"}}}}," ++
            "\"device\":{{\"name\":\"{s}\",\"uid\":\"cid:{d}\"}}," ++
            "\"unmapped\":{{\"source_tier\":\"{s}\",\"child_cid\":{d}," ++
            "\"contained\":{s},\"snapshot\":\"{s}\",\"detail\":\"{s}\"," ++
            "\"prev_hash\":\"{s}\",\"hash\":\"{s}\"}}}}",
        .{
            if (ev.contained) @as(u8, 2) else @as(u8, 1),
            if (ev.contained) "In Progress" else "New",
            meta.ocsf_severity_id,
            meta.ocsf_severity,
            ms,
            iso,
            ev.seq,
            e_title,
            e_kind,
            meta.mitre_attack_id,
            meta.mitre_attack_tactic,
            meta.mitre_atlas_id,
            e_vm,
            ev.child_cid,
            e_vm,
            ev.child_cid,
            e_tier,
            ev.child_cid,
            if (ev.contained) "true" else "false",
            e_snap,
            e_det,
            e_prev,
            e_hash,
        },
    );
}

fn appendSdEscaped(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    val: []const u8,
) !void {
    for (val) |c| {
        if (c < 0x20 or c == 0x7f) {
            try out.append(allocator, ' ');
        } else if (c == '\\' or c == '"' or c == ']') {
            try out.append(allocator, '\\');
            try out.append(allocator, c);
        } else {
            try out.append(allocator, c);
        }
    }
}

fn appendSanitizedMsg(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    val: []const u8,
) !void {
    for (val) |c| {
        try out.append(allocator, if (c < 0x20 or c == 0x7f) ' ' else c);
    }
}

pub fn formatSyslogRfc5424Alloc(
    allocator: std.mem.Allocator,
    ev: StoredEvent,
) ![]u8 {
    const meta = classifyEventMeta(ev.kind);
    // Facility 10 (security/authorization) => 10 * 8 = 80 + severity.
    const pri: u16 = 80 + @as(u16, meta.syslog_severity);
    var iso_buf: [20]u8 = undefined;
    const iso = formatUtcIso8601(ev.ts, &iso_buf);

    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);

    const hdr = try allocator.print(
        "<{d}>1 {s} diosix tripwire - TW{d} [diosix@59321 ",
        .{ pri, iso, ev.seq },
    );
    defer allocator.free(hdr);
    try out.appendSlice(allocator, hdr);

    const p1 = try allocator.print(
        "seq=\"{d}\" cid=\"{d}\" contained=\"{s}\" ",
        .{ ev.seq, ev.child_cid, if (ev.contained) "true" else "false" },
    );
    defer allocator.free(p1);
    try out.appendSlice(allocator, p1);

    const pairs = [_][2][]const u8{
        .{ "kind", ev.kind },
        .{ "tier", ev.source_tier },
        .{ "vm", ev.vm_name },
        .{ "attack", meta.mitre_attack_id },
        .{ "atlas", meta.mitre_atlas_id },
        .{ "hash", &ev.hash },
    };
    for (pairs, 0..) |kv, idx| {
        if (idx > 0) try out.append(allocator, ' ');
        try out.appendSlice(allocator, kv[0]);
        try out.appendSlice(allocator, "=\"");
        try appendSdEscaped(allocator, &out, kv[1]);
        try out.append(allocator, '"');
    }
    try out.appendSlice(allocator, "] ");
    try appendSanitizedMsg(allocator, &out, ev.detail);
    return try out.toOwnedSlice(allocator);
}

fn appendCefHeaderVal(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    val: []const u8,
) !void {
    for (val) |c| {
        if (c < 0x20 or c == 0x7f) {
            try out.append(allocator, ' ');
        } else if (c == '\\' or c == '|') {
            try out.append(allocator, '\\');
            try out.append(allocator, c);
        } else {
            try out.append(allocator, c);
        }
    }
}

fn appendCefExtVal(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    val: []const u8,
) !void {
    for (val) |c| {
        if (c < 0x20 or c == 0x7f) {
            try out.append(allocator, ' ');
        } else if (c == '\\' or c == '=') {
            try out.append(allocator, '\\');
            try out.append(allocator, c);
        } else {
            try out.append(allocator, c);
        }
    }
}

pub fn formatCefAlloc(
    allocator: std.mem.Allocator,
    ev: StoredEvent,
) ![]u8 {
    const meta = classifyEventMeta(ev.kind);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, "CEF:0|Diosix|Diosix Hypervisor|1.0|");
    try appendCefHeaderVal(allocator, &out, ev.kind);
    try out.append(allocator, '|');
    try appendCefHeaderVal(allocator, &out, meta.finding_title);
    try out.append(allocator, '|');

    const ms: i64 = ev.ts *| 1000;
    const mid = try allocator.print(
        "{d}|rt={d} cn1Label=Seq cn1={d} cn2Label=ChildCid cn2={d} " ++
            "cs1Label=SourceTier cs1=",
        .{ meta.cef_severity, ms, ev.seq, ev.child_cid },
    );
    defer allocator.free(mid);
    try out.appendSlice(allocator, mid);
    try appendCefExtVal(allocator, &out, ev.source_tier);

    try out.appendSlice(allocator, " suser=");
    try appendCefExtVal(allocator, &out, ev.vm_name);
    try out.appendSlice(allocator, " cs2Label=MitreAttack cs2=");
    try appendCefExtVal(allocator, &out, meta.mitre_attack_id);
    try out.appendSlice(allocator, " cs3Label=MitreAtlas cs3=");
    try appendCefExtVal(allocator, &out, meta.mitre_atlas_id);
    try out.appendSlice(allocator, " outcome=");
    try out.appendSlice(
        allocator,
        if (ev.contained) "contained" else "observed",
    );
    try out.appendSlice(allocator, " msg=");
    try appendCefExtVal(allocator, &out, ev.detail);
    return try out.toOwnedSlice(allocator);
}

pub fn formatWebhookBatchAlloc(
    allocator: std.mem.Allocator,
    events: []const StoredEvent,
) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);

    const hdr = try allocator.print(
        "{{\"schema\":\"diosix.tripwire.siem.v1\",\"exported_ts\":{d}," ++
            "\"count\":{d},\"events\":[",
        .{ common.nowUnixSec(), events.len },
    );
    defer allocator.free(hdr);
    try out.appendSlice(allocator, hdr);

    for (events, 0..) |ev, i| {
        if (i > 0) try out.append(allocator, ',');
        const item = try formatOcsfJsonAlloc(allocator, ev);
        defer allocator.free(item);
        try out.appendSlice(allocator, item);
    }
    try out.appendSlice(allocator, "]}");
    return try out.toOwnedSlice(allocator);
}

test "siem format emits valid OCSF RFC5424 CEF and webhook JSON" {
    const a = std.testing.allocator;
    const ev = StoredEvent{
        .seq = 7,
        .ts = 1796472000,
        .source_tier = "mmode",
        .kind = "east_west_lateral_scan",
        .child_cid = 4,
        .vm_name = "worker-4",
        .contained = true,
        .snapshot = "/var/lib/diosix/snapshots/tw.arch",
        .detail = "probes=3]=\"test\"",
        .prev_hash = @splat('0'),
        .hash = @splat('a'),
    };

    const ocsf = try formatOcsfJsonAlloc(a, ev);
    defer a.free(ocsf);
    var parsed = try std.json.parseFromSlice(std.json.Value, a, ocsf, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqual(@as(i64, 2004), obj.get("class_uid").?.integer);
    try std.testing.expectEqual(
        @as(i64, 200401),
        obj.get("type_uid").?.integer,
    );
    try std.testing.expectEqualStrings(
        "mmode",
        obj.get("unmapped").?.object.get("source_tier").?.string,
    );

    const sysl = try formatSyslogRfc5424Alloc(a, ev);
    defer a.free(sysl);
    try std.testing.expect(std.mem.startsWith(u8, sysl, "<83>1 2026-"));
    try std.testing.expect(std.mem.indexOf(u8, sysl, "[diosix@59321 ") != null);

    const cef = try formatCefAlloc(a, ev);
    defer a.free(cef);
    try std.testing.expect(
        std.mem.startsWith(u8, cef, "CEF:0|Diosix|Diosix Hypervisor|1.0|"),
    );
    try std.testing.expect(std.mem.indexOf(u8, cef, "msg=probes\\=3") != null);

    const batch = try formatWebhookBatchAlloc(a, &.{ev});
    defer a.free(batch);
    var bp = try std.json.parseFromSlice(std.json.Value, a, batch, .{});
    defer bp.deinit();
    try std.testing.expectEqual(
        @as(i64, 1),
        bp.value.object.get("count").?.integer,
    );
    std.testing.refAllDecls(@This());
}
