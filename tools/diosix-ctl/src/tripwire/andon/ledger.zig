// HMAC-SHA384 Authenticated Tripwire Audit Ledger (/var/lib/diosix/tripwire).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const canary = @import("../canary.zig");
pub const rot = @import("ledger_rotate.zig");

pub const SHA384_HEX_LEN = rot.SHA384_HEX_LEN;
pub const HMAC384_HEX_LEN = rot.HMAC384_HEX_LEN;
pub const GENESIS_HASH = rot.GENESIS_HASH;
pub const StoredEvent = rot.StoredEvent;
const MAX_LEDGER_BYTES = rot.MAX_LEDGER_BYTES;
const ROTATE_THRESHOLD_BYTES = rot.ROTATE_THRESHOLD_BYTES;
const MAX_DETAIL_LEN: usize = 256;

pub const SourceTier = enum {
    mmode,
    parent_bridge,
    service_vm,
    guest_self,
};

pub const TripwireKind = enum {
    canary_token_used,
    canary_prompt_exfil,
    parent_secret_exfil,
    imds_probe,
    decoy_endpoint_hit,
    offensive_pkg_recon,
    llm_escape_recon,
    sbi_privilege_violation,
    stage2_guard_fault,
    l2_frame_spoof,
    upward_port_probe,
    guest_fim_tamper,
    guest_unexpected_port,
    guest_canary_tamper,
    east_west_lateral_scan,
    egress_volume_spike,
    missing_agent_heartbeat,
    decoy_vm_interaction,
    dns_canary_hit,
    dns_secret_exfil,
    dns_tunneling_detected,
    dns_policy_violation,
};

pub const LedgerLoadResult = struct {
    events: std.ArrayList(StoredEvent) = .empty,
    chain_valid: bool = true,
    head_hash: [SHA384_HEX_LEN]u8 = GENESIS_HASH,
    head_seq: u64 = 0,
    raw_bytes: usize = 0,
    recovered_from_prev: bool = false,

    pub fn deinit(self: *LedgerLoadResult, allocator: std.mem.Allocator) void {
        for (self.events.items) |ev| {
            allocator.free(ev.source_tier);
            allocator.free(ev.kind);
            allocator.free(ev.vm_name);
            allocator.free(ev.snapshot);
            allocator.free(ev.detail);
        }
        self.events.deinit(allocator);
    }
};

const JsonLedgerRow = struct {
    seq: u64,
    ts: i64,
    source_tier: []const u8,
    kind: []const u8,
    child_cid: usize,
    vm_name: []const u8,
    contained: bool,
    snapshot: []const u8 = "",
    detail: []const u8 = "",
    prev_hash: []const u8,
    hash: []const u8,
    mac: []const u8 = "",
};

/// Computes length-prefixed SHA-384 canonical hash to block delimiter shifts.
fn computeEventHash(
    allocator: std.mem.Allocator,
    seq: u64,
    ts: i64,
    source_tier: []const u8,
    kind: []const u8,
    child_cid: usize,
    vm_name: []const u8,
    contained: bool,
    snapshot: []const u8,
    detail: []const u8,
    prev_hash: *const [SHA384_HEX_LEN]u8,
    out_hash: *[SHA384_HEX_LEN]u8,
) !void {
    const c_flag: []const u8 = if (contained) "1" else "0";
    const canon = try allocator.print(
        "{d}:{d}:{d}:{s}:{d}:{s}:{d}:{d}:{s}:{s}:{d}:{s}:{d}:{s}:{s}",
        .{
            seq,
            ts,
            source_tier.len,
            source_tier,
            kind.len,
            kind,
            child_cid,
            vm_name.len,
            vm_name,
            c_flag,
            snapshot.len,
            snapshot,
            detail.len,
            detail,
            prev_hash.*,
        },
    );
    defer allocator.free(canon);
    _ = common.sha384Hex(canon, out_hash);
}

pub fn loadAndVerifyEventsUnlocked(
    allocator: std.mem.Allocator,
    events_path: []const u8,
) !LedgerLoadResult {
    var res = LedgerLoadResult{};
    errdefer res.deinit(allocator);
    const raw = common.readBinaryFile(events_path, MAX_LEDGER_BYTES) catch |e| {
        if (e == error.FileNotFound) {
            const rec = rot.recoverAnchorFromPrevArchive(
                allocator,
                events_path,
            ) catch {
                res.chain_valid = false;
                return res;
            };
            if (rec) |r| {
                res.head_seq = r.seq;
                res.head_hash = r.hash;
                res.recovered_from_prev = true;
            }
            return res;
        }
        return e;
    };
    defer common.unmapBinaryFile(raw);
    res.raw_bytes = raw.len;

    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    const has_sec = rot.loadLedgerSecret(events_path, &sec);

    var expected_seq: u64 = 1;
    var expected_prev = GENESIS_HASH;
    var at_first_line = true;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0) continue;
        if (at_first_line) {
            at_first_line = false;
            if (std.mem.startsWith(u8, line, "#")) {
                var a_seq: u64 = 0;
                var a_hash: [SHA384_HEX_LEN]u8 = undefined;
                var a_mac: [HMAC384_HEX_LEN]u8 = undefined;
                if (!has_sec or
                    !rot.parseAnchorLine(line, &a_seq, &a_hash, &a_mac) or
                    !rot.verifyAnchorLineMac(&sec, a_seq, &a_hash, &a_mac) or
                    !rot.verifyPrevArchiveMatchesAnchor(
                        allocator,
                        events_path,
                        a_seq,
                        &a_hash,
                        &sec,
                    ))
                {
                    res.chain_valid = false;
                    return res;
                }
                res.head_seq = a_seq;
                res.head_hash = a_hash;
                expected_prev = a_hash;
                expected_seq = a_seq + 1;
                continue;
            }
        }
        const parsed = std.json.parseFromSlice(
            JsonLedgerRow,
            allocator,
            line,
            .{ .ignore_unknown_fields = true },
        ) catch {
            res.chain_valid = false;
            return res;
        };
        defer parsed.deinit();
        const r = parsed.value;
        if (r.seq != expected_seq or
            r.prev_hash.len != SHA384_HEX_LEN or
            r.hash.len != SHA384_HEX_LEN or
            !std.mem.eql(u8, r.prev_hash, &expected_prev))
        {
            res.chain_valid = false;
            return res;
        }
        var calc: [SHA384_HEX_LEN]u8 = undefined;
        try computeEventHash(
            allocator,
            r.seq,
            r.ts,
            r.source_tier,
            r.kind,
            r.child_cid,
            r.vm_name,
            r.contained,
            r.snapshot,
            r.detail,
            &expected_prev,
            &calc,
        );
        if (!std.mem.eql(u8, r.hash, &calc)) {
            res.chain_valid = false;
            return res;
        }
        // DSX-046: Every row must authenticate via keyed HMAC-SHA384.
        if (!has_sec or r.mac.len != HMAC384_HEX_LEN) {
            res.chain_valid = false;
            return res;
        }
        var exp_mac: [HMAC384_HEX_LEN]u8 = undefined;
        defer std.crypto.secureZero(u8, &exp_mac);
        rot.computeRowMacHex(&sec, r.seq, &calc, &exp_mac);
        const act_mac: [HMAC384_HEX_LEN]u8 = r.mac[0..HMAC384_HEX_LEN].*;
        if (!std.crypto.timing_safe.eql(
            [HMAC384_HEX_LEN]u8,
            exp_mac,
            act_mac,
        )) {
            res.chain_valid = false;
            return res;
        }

        const st_d = try allocator.dupe(u8, r.source_tier);
        errdefer allocator.free(st_d);
        const kn_d = try allocator.dupe(u8, r.kind);
        errdefer allocator.free(kn_d);
        const vm_d = try allocator.dupe(u8, r.vm_name);
        errdefer allocator.free(vm_d);
        const sn_d = try allocator.dupe(u8, r.snapshot);
        errdefer allocator.free(sn_d);
        const dt_d = try allocator.dupe(u8, r.detail);
        errdefer allocator.free(dt_d);

        try res.events.append(allocator, .{
            .seq = r.seq,
            .ts = r.ts,
            .source_tier = st_d,
            .kind = kn_d,
            .child_cid = r.child_cid,
            .vm_name = vm_d,
            .contained = r.contained,
            .snapshot = sn_d,
            .detail = dt_d,
            .prev_hash = expected_prev,
            .hash = calc,
        });
        res.head_seq = r.seq;
        expected_prev = calc;
        expected_seq += 1;
    }
    res.head_hash = expected_prev;
    return res;
}

pub fn loadAndVerifyEventsAtPath(
    allocator: std.mem.Allocator,
    events_path: []const u8,
) !LedgerLoadResult {
    var lk_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const lk_path: []const u8 = if (std.mem.eql(
        u8,
        events_path,
        sysconfig.TRIPWIRE_EVENTS_PATH,
    ))
        sysconfig.TRIPWIRE_LOCK_PATH
    else
        (std.fmt.bufPrint(&lk_buf, "{s}.lock", .{events_path}) catch
            return error.PathTooLong);

    var lk_opt = common.FileLock.acquireShared(lk_path) catch |e| blk: {
        if (e == error.FileNotFound) break :blk null;
        return e;
    };
    defer if (lk_opt) |*lk| lk.release();
    return loadAndVerifyEventsUnlocked(allocator, events_path);
}

pub fn appendEventAtPath(
    allocator: std.mem.Allocator,
    events_path: []const u8,
    lock_path: []const u8,
    ts: i64,
    tier: SourceTier,
    kind: TripwireKind,
    child_cid: usize,
    vm_name: []const u8,
    contained: bool,
    snapshot_path: []const u8,
    detail: []const u8,
) !u64 {
    common.ensurePrivateParentDir(events_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    try rot.ensureLedgerSecret(events_path, &sec);

    var ledger = try loadAndVerifyEventsUnlocked(allocator, events_path);
    defer ledger.deinit(allocator);
    if (!ledger.chain_valid) return error.CorruptLedger;

    var eff_detail = detail;
    if (!contained) {
        switch (rot.checkNonJailRateLimit(
            events_path,
            child_cid,
            @tagName(kind),
        )) {
            .allow => {},
            .overflow_summary => {
                eff_detail = "rate_limit_overflow:non_jail_events_suppressed";
            },
            .drop => return error.RateLimited,
        }
    }

    const next_seq = ledger.head_seq + 1;
    const prev_h = ledger.head_hash;
    var safe_det_buf: [MAX_DETAIL_LEN]u8 = undefined;
    const safe_det = common.sanitizeJsonStr(&safe_det_buf, eff_detail);

    var new_hash: [SHA384_HEX_LEN]u8 = undefined;
    try computeEventHash(
        allocator,
        next_seq,
        ts,
        @tagName(tier),
        @tagName(kind),
        child_cid,
        vm_name,
        contained,
        snapshot_path,
        safe_det,
        &prev_h,
        &new_hash,
    );
    var row_mac: [HMAC384_HEX_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &row_mac);
    rot.computeRowMacHex(&sec, next_seq, &new_hash, &row_mac);

    const v_esc = try common.escapeJsonAlloc(allocator, vm_name);
    defer allocator.free(v_esc);
    const s_esc = try common.escapeJsonAlloc(allocator, snapshot_path);
    defer allocator.free(s_esc);
    const d_esc = try common.escapeJsonAlloc(allocator, safe_det);
    defer allocator.free(d_esc);
    const line = try allocator.print(
        "{{\"seq\":{d},\"ts\":{d},\"source_tier\":\"{s}\"," ++
            "\"kind\":\"{s}\",\"child_cid\":{d},\"vm_name\":\"{s}\"," ++
            "\"contained\":{},\"snapshot\":\"{s}\",\"detail\":\"{s}\"," ++
            "\"prev_hash\":\"{s}\",\"hash\":\"{s}\",\"mac\":\"{s}\"}}",
        .{
            next_seq,
            ts,
            @tagName(tier),
            @tagName(kind),
            child_cid,
            v_esc,
            contained,
            s_esc,
            d_esc,
            prev_h,
            new_hash,
            row_mac,
        },
    );
    defer allocator.free(line);

    if (ledger.recovered_from_prev) {
        try rot.writeAnchorFileLocked(
            events_path,
            &sec,
            ledger.head_seq,
            &ledger.head_hash,
        );
    } else if (ledger.raw_bytes >= ROTATE_THRESHOLD_BYTES and
        ledger.head_seq > 0)
    {
        try rot.rotateLedgerSegmentLocked(
            events_path,
            ledger.head_seq,
            &ledger.head_hash,
        );
    }

    var pz_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(events_path, &pz_buf) orelse
        return error.PathTooLong;
    try common.appendFileLine(pz.ptr, line);
    return next_seq;
}

test "tripwire/andon/ledger: HMAC anchors, crash recovery & .1..8 chain" {
    _ = rot;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const ev_p = "/tmp/dsx-ledger-unit.jsonl";
    const ev_key = "/tmp/dsx-ledger-unit.jsonl.key";
    const lk_p = "/tmp/dsx-ledger-unit.lock";
    const ev_lk = "/tmp/dsx-ledger-unit.jsonl.lock";
    const ev_r1 = "/tmp/dsx-ledger-unit.jsonl.1";
    const ev_r2 = "/tmp/dsx-ledger-unit.jsonl.2";
    const all = [_][*:0]const u8{ ev_p, ev_key, lk_p, ev_lk, ev_r1, ev_r2 };
    for (all) |p| _ = linux.unlink(p);
    defer for (all) |p| {
        _ = linux.unlink(p);
    };

    const add = struct {
        fn run(a: std.mem.Allocator, ts: i64, cid: u64, det: []const u8) !u64 {
            return appendEventAtPath(
                a,
                ev_p,
                lk_p,
                ts,
                .parent_bridge,
                .imds_probe,
                cid,
                "w",
                true,
                "",
                det,
            );
        }
    }.run;

    _ = try add(t.allocator, 1000, 2, "detA");
    var l1 = try loadAndVerifyEventsAtPath(t.allocator, ev_p);
    defer l1.deinit(t.allocator);
    try t.expect(l1.chain_valid);

    try rot.rotateLedgerSegmentLocked(ev_p, l1.head_seq, &l1.head_hash);
    try t.expectEqual(@as(u64, 2), try add(t.allocator, 1001, 3, "c2.bad"));
    var l2 = try loadAndVerifyEventsAtPath(t.allocator, ev_p);
    defer l2.deinit(t.allocator);
    try t.expect(l2.chain_valid);
    try rot.rotateLedgerSegmentLocked(ev_p, l2.head_seq, &l2.head_hash);
    try t.expect(common.fileExistsPath(ev_r1) and common.fileExistsPath(ev_r2));

    // GAP-084: crash after rename(events.jsonl -> .1) recovers .1 anchor.
    _ = linux.unlink(ev_p);
    var rec_l = try loadAndVerifyEventsAtPath(t.allocator, ev_p);
    defer rec_l.deinit(t.allocator);
    try t.expect(rec_l.chain_valid and rec_l.recovered_from_prev);
    try t.expectEqual(@as(u64, 2), rec_l.head_seq);
    try t.expectEqual(@as(u64, 3), try add(t.allocator, 1002, 3, "ok"));
    // GAP-086: tampering .2 archive breaks chain verification across .1..8.
    try common.writePrivateFile(ev_r2, "{\"seq\":1,\"hash\":\"bad\"}\n");
    var bad_arc = try loadAndVerifyEventsAtPath(t.allocator, ev_p);
    defer bad_arc.deinit(t.allocator);
    try t.expect(!bad_arc.chain_valid);
    _ = linux.unlink(ev_r2);

    // DSX-046: Forged # anchor line MUST fail chain verification.
    const fh: [SHA384_HEX_LEN]u8 = @splat('f');
    const fm: [HMAC384_HEX_LEN]u8 = @splat('0');
    try common.writePrivateFile(
        ev_p,
        "# anchor seq=99 hash=" ++ &fh ++ " mac=" ++ &fm ++ "\n",
    );
    var bad = try loadAndVerifyEventsAtPath(t.allocator, ev_p);
    defer bad.deinit(t.allocator);
    try t.expect(!bad.chain_valid);
}
