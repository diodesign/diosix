// Formal verification proofs for board topic/body hygiene, rate limit, & log.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const common = ctl.common;
const board = ctl.board;
const bpol = board.store.policy;
const bprov = board.provenance;
const bsrv = board.server;
const bstore = board.store;
const vis = board.visibility;

pub const panic = ziguard.panic;

pub export fn proof_board_topic_and_body_sanitization() void {
    var tbuf: [3]u8 = undefined;
    const topic = ziguard.anySlice(&tbuf);
    const tok = bpol.isValidTopic(topic);
    var bad_t = topic.len == 0 or topic[0] == '.' or topic[0] == '-';
    for (topic) |c| {
        const ok = std.ascii.isAlphanumeric(c) or
            c == '.' or c == '_' or c == '-';
        if (!ok) bad_t = true;
    }
    ziguard.assert(
        tok == !bad_t,
        "INV-BRD-002: isValidTopic allows safe non-dot/dash [A-Za-z0-9._-]",
    );

    const p_pick = ziguard.anyRange(u8, 0, 5);
    const p_topic: []const u8 = switch (p_pick) {
        0 => "task",
        1 => "charter",
        2 => "contract",
        3 => "ops",
        4 => "alert",
        else => "general",
    };
    ziguard.assert(
        bpol.isParentOnlyTopic(p_topic) == (p_pick <= 2),
        "INV-BRD-002: isParentOnlyTopic restricts task/charter/contract",
    );

    var bbuf: [3]u8 = undefined;
    const body = ziguard.anySlice(&bbuf);
    const unsafe = bpol.hasUnsafeBodyControlChars(body);
    var exp_unsafe = false;
    for (body, 0..) |c, i| {
        if (c == 0x7f) exp_unsafe = true;
        if (c < 0x20 and c != '\n' and c != '\r' and c != '\t') {
            exp_unsafe = true;
        }
        if (c == 0xc2 and i + 1 < body.len and
            body[i + 1] >= 0x80 and body[i + 1] <= 0x9f)
        {
            exp_unsafe = true;
        }
    }
    ziguard.assert(
        unsafe == exp_unsafe,
        "INV-BRD-002: hasUnsafeBodyControlChars catches C0, DEL, & UTF-8 C1",
    );

    ziguard.cover(tok and !unsafe);
    ziguard.cover(!tok and topic.len > 0 and topic[0] == '.');
    ziguard.cover(unsafe and body.len >= 2 and body[0] == 0xc2);
    ziguard.cover(unsafe and body.len >= 1 and body[0] == 0x1b);
    ziguard.cover(!unsafe and body.len >= 1 and body[0] == '\n');
}

pub export fn proof_board_provenance_and_query() void {
    const r_pick = ziguard.anyRange(u8, 0, 5);
    const r_ok = switch (r_pick) {
        0 => bprov.isValidInputRef("#12"),
        1 => bprov.isValidInputRef("#"),
        2 => bprov.isValidInputRef("#1a"),
        3 => bprov.isValidInputRef("0123abcd"),
        4 => bprov.isValidInputRef("0123abc"),
        else => bprov.isValidInputRef("0123abcg"),
    };
    ziguard.assert(
        r_ok == (r_pick == 0 or r_pick == 3),
        "INV-BRD-003: isValidInputRef enforces #<digits+> or >=8 hex chars",
    );

    var sbuf: [4]u8 = undefined;
    const raw_ref = ziguard.anySlice(&sbuf);
    const sym_ok = bprov.isValidInputRef(raw_ref);
    var exp_sym = false;
    if (raw_ref.len >= 2 and raw_ref[0] == '#') {
        exp_sym = true;
        for (raw_ref[1..]) |c| {
            if (!std.ascii.isDigit(c)) exp_sym = false;
        }
    }
    ziguard.assert(
        sym_ok == exp_sym,
        "INV-BRD-003: short (<8B) input ref valid iff #<digits+>",
    );

    const q_pick = ziguard.anyRange(u8, 0, 3);
    const q_val = switch (q_pick) {
        0 => bsrv.extractQueryParam("topic=ops&since=7", "topic"),
        1 => bsrv.extractQueryParam("topic=ops&since=7", "since"),
        2 => bsrv.extractQueryParam("mytopic=ops", "topic"),
        else => bsrv.extractQueryParam("topic=ops", "since"),
    };
    switch (q_pick) {
        0 => ziguard.assert(
            q_val != null and std.mem.eql(u8, q_val.?, "ops"),
            "INV-BRD-003: extractQueryParam returns exact first key value",
        ),
        1 => ziguard.assert(
            q_val != null and std.mem.eql(u8, q_val.?, "7"),
            "INV-BRD-003: extractQueryParam returns exact second key value",
        ),
        else => ziguard.assert(
            q_val == null,
            "INV-BRD-003: extractQueryParam fails closed on absent/prefix key",
        ),
    }

    ziguard.cover(r_pick == 0 and sym_ok);
    ziguard.cover(r_pick == 3 and !sym_ok);
    ziguard.cover(q_pick == 0);
    ziguard.cover(q_pick == 1);
    ziguard.cover(q_pick == 2);
}

pub export fn proof_board_rate_limit() void {
    bpol.resetRateLimiterForTest();
    const cid = ziguard.anyRange(usize, 0, 3);
    const t_pick = ziguard.anyRange(u8, 0, 2);
    const ts1: i64 = switch (t_pick) {
        0 => -61,
        1 => 0,
        else => 120,
    };
    const ts2: i64 = ts1 + bpol.RATE_WINDOW_SEC;

    const ok1 = bpol.checkCidRateLimit(cid, ts1);
    const ok2 = bpol.checkCidRateLimit(cid, ts1 + 1);
    const ok3 = bpol.checkCidRateLimit(cid, ts2);
    ziguard.assert(
        ok1 and ok2 and ok3,
        "INV-BRD-004: rate limiter handles insert, same-window, & rollover",
    );

    ziguard.cover(cid == 0 and t_pick == 0);
    ziguard.cover(cid == 1 and t_pick == 1);
    ziguard.cover(cid == 2 and t_pick == 0);
    ziguard.cover(cid == 3 and t_pick == 2);
}

pub export fn proof_board_compaction_and_window() void {
    const cid = ziguard.anyRange(usize, 0, 3);
    const z_hash: [vis.SHA256_HEX_LEN]u8 = @splat('0');
    const ents = [_]vis.BoardEntry{
        .{
            .seq = 1,
            .ts = 100,
            .author_cid = 2,
            .target_cid = 0,
            .topic = "ops",
            .prev_hash = z_hash,
            .hash = z_hash,
            .body = "hi",
        },
        .{
            .seq = 2,
            .ts = 200,
            .author_cid = 2,
            .target_cid = 0,
            .topic = "ops",
            .prev_hash = z_hash,
            .hash = z_hash,
            .body = "ok",
        },
    };
    const file_bytes = ziguard.any(usize);
    const new_len = ziguard.any(usize);
    const max_ents = ziguard.anyRange(usize, 1, 8);
    const cmp_bytes = ziguard.anyRange(usize, 1024, 65536);

    const drop_empty = bstore.computeCompactDropCount(
        &.{},
        file_bytes,
        new_len,
        max_ents,
        cmp_bytes,
    );
    ziguard.assert(
        drop_empty == 0,
        "INV-BRD-004: empty store always computes 0 compaction drops",
    );

    const drop = bstore.computeCompactDropCount(
        &ents,
        file_bytes,
        new_len,
        max_ents,
        cmp_bytes,
    );
    ziguard.assert(
        drop <= ents.len,
        "INV-BRD-004: compaction drop count never exceeds entry slice len",
    );
    const by_bytes = file_bytes +| new_len +| 1 >= cmp_bytes;
    if (by_bytes) {
        ziguard.assert(
            drop >= 1,
            "INV-BRD-004: byte threshold trigger drops at least 1 entry",
        );
    }

    const now_ts = ziguard.any(i64);
    ziguard.assert(
        bstore.checkPersistedChildWindow(&ents, cid, now_ts),
        "INV-BRD-004: persisted child window safe for all i64 timestamps",
    );

    ziguard.cover(cid == 0 and by_bytes);
    ziguard.cover(cid == 1 and !by_bytes and drop == 0);
    ziguard.cover(cid == 2 and file_bytes > std.math.maxInt(usize) - 64);
    ziguard.cover(now_ts == std.math.minInt(i64));
}
