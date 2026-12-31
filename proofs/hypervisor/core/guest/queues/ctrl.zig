// Formal verification proofs for bounded M-mode control RPC ring buffer
// (`hypervisor/core/guest/queues/ctrl.zig`, INV-QUE-004..007).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const hal = hv.hal;
const ctrl = hv.queues_ctrl;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const CAP: usize = 4;
const MAX_LEN: usize = 2;
const PER_SENDER: usize = 2;
const CQ = ctrl.CtrlQueueCap(CAP, MAX_LEN, PER_SENDER);
const OVERSIZE: [MAX_LEN + 1]u8 = @splat(0x5a);

fn checkRingInv(head: usize, tail: usize, count: usize) bool {
    return count <= CAP and head < CAP and tail < CAP and
        head == (tail + count) % CAP;
}

fn slotIsZeroed(q: *const CQ, idx: usize) bool {
    const base = idx * MAX_LEN;
    return q.src_cids[idx] == 0 and q.lens[idx] == 0 and
        q.data[base] == 0 and q.data[base + 1] == 0;
}

/// Full-queue slot-hygiene invariant: every trailing byte `[lens[i]..MAX_LEN]`
/// of every active slot and every byte of every inactive slot must be zero.
fn checkSlotHygiene(q: *const CQ) bool {
    for (0..CAP) |i| {
        const idx = (q.tail + i) % CAP;
        const base = idx * MAX_LEN;
        if (i < q.count) {
            const ln: usize = q.lens[idx];
            if (ln == 0 or ln > MAX_LEN) return false;
            inline for (0..MAX_LEN) |k| {
                if (k >= ln and q.data[base + k] != 0) return false;
            }
        } else {
            if (!slotIsZeroed(q, idx)) return false;
        }
    }
    return true;
}

fn slotMatches(
    q: *const CQ,
    logical_i: usize,
    exp_cid: u64,
    exp_len: u16,
    exp_b0: u8,
    exp_b1: u8,
) bool {
    const idx = (q.tail + logical_i) % CAP;
    const base = idx * MAX_LEN;
    if (q.src_cids[idx] != exp_cid or q.lens[idx] != exp_len) return false;
    if (q.data[base] != exp_b0) return false;
    const want_b1: u8 = if (exp_len >= 2) exp_b1 else 0;
    return q.data[base + 1] == want_b1;
}

fn pickCid(sel: u8) u64 {
    return switch (sel) {
        0 => sbi.CID_PARENT,
        1 => 2,
        2 => 3,
        else => 4,
    };
}

const InitState = struct {
    tail: usize,
    cnt: usize,
    cids: [CAP]u64,
    lens: [CAP]u16,
    b0: [CAP]u8,
    b1: [CAP]u8,
};

fn slotMatchesInit(
    q: *const CQ,
    logical_i: usize,
    init: InitState,
    src_i: usize,
) bool {
    return slotMatches(
        q,
        logical_i,
        init.cids[src_i],
        init.lens[src_i],
        init.b0[src_i],
        init.b1[src_i],
    );
}

fn initSymbolicQueue(q: *CQ, fixed_tail: ?usize) InitState {
    q.* = .{};
    q.data = @splat(0);
    const init_tail = fixed_tail orelse ziguard.anyRange(usize, 0, CAP - 1);
    const init_cnt = ziguard.anyRange(usize, 0, CAP);
    q.tail = init_tail;
    q.count = init_cnt;
    q.head = (init_tail + init_cnt) % CAP;

    var cids: [CAP]u64 = @splat(0);
    var lens: [CAP]u16 = @splat(0);
    var b0: [CAP]u8 = @splat(0);
    var b1: [CAP]u8 = @splat(0);

    for (0..CAP) |i| {
        const sc = pickCid(ziguard.anyRange(u8, 0, 3));
        const ln = ziguard.anyRange(u16, 1, MAX_LEN);
        const x0 = ziguard.any(u8);
        const x1 = ziguard.any(u8);
        cids[i] = sc;
        lens[i] = ln;
        b0[i] = x0;
        b1[i] = x1;
        if (i < init_cnt) {
            const idx = (init_tail + i) % CAP;
            const base = idx * MAX_LEN;
            q.src_cids[idx] = sc;
            q.lens[idx] = ln;
            q.data[base] = x0;
            if (ln >= 2) q.data[base + 1] = x1;
        }
    }
    return .{
        .tail = init_tail,
        .cnt = init_cnt,
        .cids = cids,
        .lens = lens,
        .b0 = b0,
        .b1 = b1,
    };
}

pub export fn proof_ctrl_queue_push_fairness_and_backpressure() void {
    hal.proof.initHavoc();

    var q: CQ = undefined;
    const init = initSymbolicQueue(&q, null);

    // 1. Empty and >MAX_LEN pushes fail closed without mutating queue state.
    const empty_ok = q.push(2, &[_]u8{});
    const over_ok = q.push(2, &OVERSIZE);
    ziguard.assert(
        !empty_ok and !over_ok and q.getCount() == init.cnt and
            q.tail == init.tail and checkRingInv(q.head, q.tail, q.count) and
            checkSlotHygiene(&q),
        "INV-QUE-004: CtrlQueue rejects empty and oversize payloads",
    );

    // 2. Push one symbolic message from arbitrary sender (parent or child).
    const src_cid = pickCid(ziguard.anyRange(u8, 0, 3));
    const plen = ziguard.anyRange(usize, 1, MAX_LEN);
    var payload = [MAX_LEN]u8{ ziguard.any(u8), ziguard.any(u8) };

    var same_before: usize = 0;
    var oldest_same: ?usize = null;
    for (0..init.cnt) |i| {
        if (init.cids[i] == src_cid) {
            if (oldest_same == null) oldest_same = i;
            same_before += 1;
        }
    }

    const ok = q.push(src_cid, payload[0..plen]);
    ziguard.assert(
        checkRingInv(q.head, q.tail, q.count) and checkSlotHygiene(&q),
        "INV-QUE-004: CtrlQueue push preserves ring bounds & slot hygiene",
    );

    const new_len: u16 = @intCast(plen);
    if (same_before >= PER_SENDER) {
        const drop_i = oldest_same.?;
        ziguard.assert(
            ok and q.count == init.cnt,
            "INV-QUE-005: per-sender fairness keeps exact queue count",
        );
        for (0..CAP) |i| {
            if (i + 1 < init.cnt) {
                const src_i = if (i < drop_i) i else i + 1;
                ziguard.assert(
                    slotMatchesInit(&q, i, init, src_i),
                    "INV-QUE-005: per-sender fairness evicts oldest-same FIFO",
                );
            }
        }
        ziguard.assert(
            slotMatches(
                &q,
                init.cnt - 1,
                src_cid,
                new_len,
                payload[0],
                payload[1],
            ),
            "INV-QUE-005: per-sender fairness appends new payload at tail",
        );
    } else if (init.cnt >= CAP) {
        if (src_cid == sbi.CID_PARENT) {
            ziguard.assert(
                ok and q.count == CAP and q.tail == (init.tail + 1) % CAP,
                "INV-QUE-005: parent priority evicts oldest on full queue",
            );
            for (0..CAP - 1) |i| {
                ziguard.assert(
                    slotMatchesInit(&q, i, init, i + 1),
                    "INV-QUE-005: parent eviction preserves remaining FIFO",
                );
            }
            ziguard.assert(
                slotMatches(
                    &q,
                    CAP - 1,
                    sbi.CID_PARENT,
                    new_len,
                    payload[0],
                    payload[1],
                ),
                "INV-QUE-005: parent priority writes payload & zeros tail",
            );
        } else {
            ziguard.assert(
                !ok and q.count == CAP and q.tail == init.tail,
                "INV-QUE-005: full queue applies fail-closed backpressure",
            );
            for (0..CAP) |i| {
                ziguard.assert(
                    slotMatchesInit(&q, i, init, i),
                    "INV-QUE-005: backpressure leaves all entries intact",
                );
            }
        }
    } else {
        ziguard.assert(
            ok and q.count == init.cnt + 1,
            "INV-QUE-004: push appends unspoofable src_cid and payload",
        );
        for (0..CAP) |i| {
            if (i < init.cnt) {
                ziguard.assert(
                    slotMatchesInit(&q, i, init, i),
                    "INV-QUE-004: push preserves all prior FIFO entries",
                );
            }
        }
        ziguard.assert(
            slotMatches(&q, init.cnt, src_cid, new_len, payload[0], payload[1]),
            "INV-QUE-004: push writes exact multi-byte payload at head",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(init.cnt == 0 and ok);
    ziguard.cover(same_before >= PER_SENDER and init.cnt > PER_SENDER);
    ziguard.cover(same_before < PER_SENDER and init.cnt == CAP and
        src_cid != sbi.CID_PARENT and !ok);
    ziguard.cover(same_before < PER_SENDER and init.cnt == CAP and
        src_cid == sbi.CID_PARENT and ok and plen == 1 and init.lens[0] == 2);
}

fn assertPopPayload(
    buf: *const [MAX_LEN]u8,
    exp_n: usize,
    init: InitState,
    mi: usize,
) void {
    if (exp_n >= 1) ziguard.assert(
        buf[0] == init.b0[mi],
        "INV-QUE-006: pop conserves payload byte 0",
    );
    if (exp_n >= 2) ziguard.assert(
        buf[1] == init.b1[mi],
        "INV-QUE-006: pop conserves payload byte 1",
    );
}

fn assertRemainingFifo(q: *const CQ, init: InitState, mi: usize) void {
    for (0..CAP) |i| if (i < q.count) ziguard.assert(
        slotMatchesInit(q, i, init, if (i < mi) i else i + 1),
        "INV-QUE-006: pop preserves remaining FIFO order & bytes",
    );
}

const OrigSnap = struct {
    head: usize,
    tail: usize,
    count: usize,
    cids: [CAP]u64,
    lens: [CAP]u16,
    data: [CAP * MAX_LEN]u8,
};

fn snapQueue(q: *const CQ) OrigSnap {
    return .{
        .head = q.head,
        .tail = q.tail,
        .count = q.count,
        .cids = q.src_cids,
        .lens = q.lens,
        .data = q.data,
    };
}

fn queueUnchanged(q: *const CQ, o: *const OrigSnap) bool {
    if (q.head != o.head or q.tail != o.tail or q.count != o.count) {
        return false;
    }
    inline for (0..CAP) |i| {
        if (q.src_cids[i] != o.cids[i] or q.lens[i] != o.lens[i]) return false;
    }
    inline for (0..CAP * MAX_LEN) |i| {
        if (q.data[i] != o.data[i]) return false;
    }
    return true;
}

const MockGuestSink = struct {
    pub const Ctx = struct {
        fail: bool,
        out: *[MAX_LEN]u8,
        written: *usize,
    };
    pub const Err = error{Fault};
    pub fn write(c: Ctx, bytes: []const u8) Err!void {
        if (c.fail) return error.Fault;
        for (0..bytes.len) |k| c.out[k] = bytes[k];
        c.written.* = bytes.len;
    }
};

pub export fn proof_ctrl_queue_pop_atomicity_and_zeroization() void {
    hal.proof.initHavoc();

    // Start at tail = 3 so every non-empty state exercises wraparound 3 -> 0.
    var q: CQ = undefined;
    const init = initSymbolicQueue(&q, 3);
    const orig = snapQueue(&q);

    const filter_sel = ziguard.anyRange(u8, 0, 4);
    const filter_cid: usize = switch (filter_sel) {
        0 => 0,
        1 => 2,
        2 => 3,
        3 => 4,
        else => 9,
    };
    var first_match: ?usize = null;
    for (0..init.cnt) |i| {
        if (filter_cid == 0 or init.cids[i] == filter_cid) {
            first_match = i;
            break;
        }
    }

    const use_with = ziguard.any(bool);
    if (use_with) {
        var sink_buf: [MAX_LEN]u8 = @splat(0);
        var sink_written: usize = 0;
        const max_len = ziguard.anyRange(usize, 0, MAX_LEN);
        const fault = ziguard.any(bool);
        const with_res = q.popFilteredWith(
            filter_cid,
            max_len,
            MockGuestSink,
            .{ .fail = fault, .out = &sink_buf, .written = &sink_written },
        );
        ziguard.assert(
            checkRingInv(q.head, q.tail, q.count) and checkSlotHygiene(&q),
            "INV-QUE-006: popFilteredWith preserves ring & slot hygiene",
        );
        if (max_len == 0 or first_match == null) {
            const n = with_res catch unreachable;
            ziguard.assert(
                n == 0 and queueUnchanged(&q, &orig),
                "INV-QUE-006: empty/miss/zero-len popFilteredWith leaves ring",
            );
        } else if (fault) {
            ziguard.assert(
                (if (with_res) |_| false else |e| e == error.Fault) and
                    queueUnchanged(&q, &orig),
                "INV-QUE-006: copy fault preserves full queue state & payloads",
            );
        } else {
            const n = with_res catch unreachable;
            const mi = first_match.?;
            const exp_n: usize = @min(max_len, @as(usize, init.lens[mi]));
            ziguard.assert(
                n == exp_n and sink_written == exp_n and
                    q.count == init.cnt - 1 and slotIsZeroed(&q, q.head),
                "INV-QUE-006: popFilteredWith copies bytes & zeroes slot",
            );
            assertPopPayload(&sink_buf, exp_n, init, mi);
            assertRemainingFifo(&q, init, mi);
        }
        ziguard.cover(first_match != null and max_len == MAX_LEN and fault);
        ziguard.cover(first_match != null and max_len == MAX_LEN and !fault and
            init.lens[first_match.?] == MAX_LEN);
    } else {
        var out_buf: [MAX_LEN]u8 = @splat(0);
        const out_len = ziguard.anyRange(usize, 0, MAX_LEN);
        const pop_res = q.popFiltered(filter_cid, out_buf[0..out_len]);
        ziguard.assert(
            checkRingInv(q.head, q.tail, q.count) and checkSlotHygiene(&q),
            "INV-QUE-006: popFiltered preserves ring & full slot hygiene",
        );
        if (first_match) |mi| {
            const exp_n: usize = @min(out_len, @as(usize, init.lens[mi]));
            ziguard.assert(
                pop_res != null and pop_res.?.len == exp_n and
                    pop_res.?.src_cid == init.cids[mi] and
                    q.count == init.cnt - 1 and slotIsZeroed(&q, q.head),
                "INV-QUE-007: popFiltered returns exact src_cid & zeroes slot",
            );
            assertPopPayload(&out_buf, exp_n, init, mi);
            assertRemainingFifo(&q, init, mi);
        } else {
            ziguard.assert(
                pop_res == null and queueUnchanged(&q, &orig),
                "INV-QUE-006: popFiltered miss does not mutate queue",
            );
        }
        ziguard.cover(pop_res != null and pop_res.?.len == MAX_LEN);
        ziguard.cover(pop_res == null and filter_cid != 0);
    }

    hal.proof.assertQuiescent();
}

pub export fn proof_ctrl_queue_purge_and_clear_zeroization() void {
    hal.proof.initHavoc();

    // Start at tail = 3 so every non-empty state exercises wraparound 3 -> 0.
    var q: CQ = undefined;
    const init = initSymbolicQueue(&q, 3);

    // 1. purgeCid(0) is a no-op (never purges parent).
    q.purgeCid(0);
    ziguard.assert(
        q.count == init.cnt and checkRingInv(q.head, q.tail, q.count) and
            checkSlotHygiene(&q),
        "INV-QUE-007: purgeCid(0) never purges parent or mutates queue",
    );

    // 2. purgeCid(cid != 0) removes all matching entries & conserves survivors.
    const purge_c = ziguard.anyRange(usize, 2, 4);
    q.purgeCid(purge_c);
    const cnt_after_purge = q.count;
    var exp_kept: usize = 0;
    var exp_src: [CAP]usize = @splat(0);
    for (0..CAP) |i| {
        if (i < init.cnt and init.cids[i] != purge_c) {
            exp_src[exp_kept] = i;
            exp_kept += 1;
        }
    }
    ziguard.assert(
        cnt_after_purge == exp_kept and
            checkRingInv(q.head, q.tail, q.count) and checkSlotHygiene(&q),
        "INV-QUE-007: purgeCid conserves surviving count & full slot hygiene",
    );
    for (0..CAP) |k| {
        if (k < exp_kept) {
            ziguard.assert(
                slotMatchesInit(&q, k, init, exp_src[k]) and
                    q.src_cids[(q.tail + k) % CAP] != purge_c,
                "INV-QUE-007: purgeCid conserves exact surviving FIFO & bytes",
            );
        }
    }

    // 3. clear zeroes every slot and fails closed on subsequent pop.
    q.clear();
    var out_buf: [MAX_LEN]u8 = @splat(0);
    ziguard.assert(
        q.head == 0 and q.tail == 0 and q.count == 0 and
            checkSlotHygiene(&q) and q.popFiltered(0, &out_buf) == null,
        "INV-QUE-007: clear resets queue to empty & zeroes all slot bytes",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(cnt_after_purge < init.cnt and cnt_after_purge > 0);
    ziguard.cover(cnt_after_purge == 0 and init.cnt > 0);
    ziguard.cover(cnt_after_purge == init.cnt and init.cnt > 0);
}
