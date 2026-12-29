// Formal verification proofs for Guest event, packet, and console ring buffers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const hal = hv.hal;
const queues = hv.queues;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const OVERSIZE_PACKET: [queues.MAX_PACKET_LEN + 1]u8 = @splat(0);
var g_pq: queues.PacketQueueCap(4) = .{};

fn checkRingInv(head: usize, tail: usize, count: usize, cap: usize) bool {
    return count <= cap and head < cap and tail < cap and
        head == (tail + count) % cap;
}

pub export fn proof_event_queue_bounds_and_fifo_conservation() void {
    hal.proof.initHavoc();

    const Q = queues.EventQueueCap(4);
    var q = Q{};

    // Inductive arbitrary valid ring state over all tail in [0, 3] and
    // occupancy in [0, 4].
    const init_tail = ziguard.anyRange(usize, 0, 3);
    const init_cnt = ziguard.anyRange(usize, 0, 4);
    q.tail = init_tail;
    q.count = init_cnt;
    q.head = (init_tail + init_cnt) % 4;

    var orig: [4]sbi.Event = undefined;
    for (0..4) |i| {
        orig[i] = .{
            .cid = ziguard.anyRange(u64, 1, 4),
            .event_type = ziguard.any(u32),
            .exit_code = ziguard.any(u32),
        };
        if (i < init_cnt) {
            q.events[(init_tail + i) % 4] = orig[i];
        }
    }

    // 1. Push one symbolic event: exercises growth, wraparound, and eviction.
    const ev_new = sbi.Event{
        .cid = ziguard.anyRange(u64, 1, 4),
        .event_type = ziguard.any(u32),
        .exit_code = ziguard.any(u32),
    };
    q.push(ev_new);
    const evicted = (init_cnt == 4);
    const post_cnt: usize = @min(init_cnt + 1, 4);
    ziguard.assert(
        q.count == post_cnt and checkRingInv(q.head, q.tail, q.count, 4),
        "INV-QUE-001: EventQueue push preserves ring bounds and count",
    );

    const exp_head = if (init_cnt == 0)
        ev_new
    else if (evicted)
        orig[1]
    else
        orig[0];
    const peek0 = q.peekFiltered(0);
    ziguard.assert(
        peek0 != null and peek0.?.cid == exp_head.cid and
            peek0.?.event_type == exp_head.event_type and
            q.getCount() == post_cnt,
        "INV-QUE-001: wraparound evicts oldest and preserves FIFO head",
    );

    // 2. Filtered pop removes first matching CID or returns null on miss.
    const filter_cid = ziguard.anyRange(usize, 0, 5);
    var first_match: ?usize = null;
    for (0..post_cnt) |i| {
        const slot = (q.tail + i) % 4;
        if (filter_cid == 0 or q.events[slot].cid == filter_cid) {
            first_match = i;
            break;
        }
    }
    const exp_pop = if (first_match) |mi|
        q.events[(q.tail + mi) % 4]
    else
        null;
    const popped = q.popFiltered(filter_cid);
    if (exp_pop) |ep| {
        ziguard.assert(
            popped != null and popped.?.cid == ep.cid and
                popped.?.event_type == ep.event_type and
                q.count == post_cnt - 1 and
                checkRingInv(q.head, q.tail, q.count, 4),
            "INV-QUE-001: popFiltered removes first match and preserves ring",
        );
    } else {
        ziguard.assert(
            popped == null and q.count == post_cnt and
                checkRingInv(q.head, q.tail, q.count, 4),
            "INV-QUE-001: popFiltered miss returns null without mutating ring",
        );
    }

    // 3. purgeCid removes all matching CIDs and leaves remaining items intact.
    const purge_c = ziguard.anyRange(usize, 1, 4);
    const cnt_before_purge = q.count;
    q.purgeCid(purge_c);
    const cnt_after_purge = q.count;
    ziguard.assert(
        cnt_after_purge <= cnt_before_purge and
            checkRingInv(q.head, q.tail, q.count, 4) and
            q.peekFiltered(purge_c) == null,
        "INV-QUE-001: purgeCid removes all matching CIDs and keeps ring valid",
    );
    for (0..q.count) |i| {
        ziguard.assert(
            q.events[(q.tail + i) % 4].cid != purge_c,
            "INV-QUE-001: surviving events never carry purged CID",
        );
    }

    q.clear();
    ziguard.assert(
        q.head == 0 and q.tail == 0 and q.count == 0 and q.pop() == null,
        "INV-QUE-001: clear resets head, tail, and count to zero",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(init_cnt == 0);
    ziguard.cover(evicted and first_match != null and first_match.? >= 1);
    ziguard.cover(first_match == null and filter_cid != 0);
    ziguard.cover(cnt_after_purge < cnt_before_purge);
}

pub export fn proof_packet_queue_bounds_and_payload_conservation() void {
    hal.proof.initHavoc();

    // Start at tail = 3 so every non-empty state exercises ring wraparound
    // across index 3 -> 0 for all occupancies init_cnt in [0, 4].
    const init_tail: usize = 3;
    const init_cnt = ziguard.anyRange(usize, 0, 4);
    g_pq.tail = init_tail;
    g_pq.count = init_cnt;
    g_pq.head = (init_tail + init_cnt) % 4;
    g_pq.lock = .{ .lock_value = std.atomic.Value(u32).init(0) };

    const orig_b0 = ziguard.any(u8);
    const orig_b1 = ziguard.any(u8);
    const orig_len = ziguard.anyRange(usize, 1, 2);
    if (init_cnt == 4) {
        g_pq.lens[0] = @intCast(orig_len);
        g_pq.data[0] = orig_b0;
        g_pq.data[1] = orig_b1;
    } else if (init_cnt > 0) {
        const base3 = 3 * queues.MAX_PACKET_LEN;
        g_pq.lens[3] = @intCast(orig_len);
        g_pq.data[base3] = orig_b0;
        g_pq.data[base3 + 1] = orig_b1;
    }

    // 1. Reject empty and >MAX_PACKET_LEN pushes without mutating ring state.
    const empty_ok = g_pq.push(&[_]u8{});
    const over_ok = g_pq.push(&OVERSIZE_PACKET);
    ziguard.assert(
        !empty_ok and !over_ok and g_pq.getCount() == init_cnt and
            g_pq.tail == init_tail and
            checkRingInv(g_pq.head, g_pq.tail, g_pq.count, 4),
        "INV-QUE-002: PacketQueue rejects empty and >MAX_PACKET_LEN pushes",
    );

    // 2. Push one symbolic 1..2 byte packet (tests wraparound & eviction).
    var in_pkt = [2]u8{ ziguard.any(u8), ziguard.any(u8) };
    const in_len = ziguard.anyRange(usize, 1, 2);
    const push_ok = g_pq.push(in_pkt[0..in_len]);
    const evicted = (init_cnt == 4);
    const post_cnt: usize = @min(init_cnt + 1, 4);
    const exp_tail: usize = if (evicted) 0 else 3;
    ziguard.assert(
        push_ok and g_pq.count == post_cnt and g_pq.tail == exp_tail and
            checkRingInv(g_pq.head, g_pq.tail, g_pq.count, 4),
        "INV-QUE-002: PacketQueue push bounds count & ring indices",
    );

    // 3. Pop oldest surviving packet into symbolic-sized output buffer.
    var out_buf: [3]u8 = @splat(0);
    const out_len = ziguard.anyRange(usize, 0, 3);
    const got = g_pq.pop(out_buf[0..out_len]);
    ziguard.assert(
        got != null and g_pq.count == post_cnt - 1 and
            checkRingInv(g_pq.head, g_pq.tail, g_pq.count, 4),
        "INV-QUE-002: PacketQueue pop decrements count and preserves ring",
    );
    if (init_cnt == 0) {
        const exp_c: usize = @min(out_len, in_len);
        ziguard.assert(
            got.? == exp_c,
            "INV-QUE-002: pop clamps copy to @min(out.len, pkt.len)",
        );
        if (exp_c >= 1) {
            ziguard.assert(
                out_buf[0] == in_pkt[0],
                "INV-QUE-002: popped byte 0 matches pushed payload",
            );
        }
        if (exp_c >= 2) {
            ziguard.assert(
                out_buf[1] == in_pkt[1],
                "INV-QUE-002: popped byte 1 matches pushed payload",
            );
        }
    } else {
        const exp_c: usize = @min(out_len, orig_len);
        ziguard.assert(
            got.? == exp_c,
            "INV-QUE-002: pop returns oldest surviving packet length",
        );
        if (exp_c >= 1) {
            ziguard.assert(
                out_buf[0] == orig_b0,
                "INV-QUE-002: pop preserves oldest surviving FIFO byte 0",
            );
        }
        if (exp_c >= 2) {
            ziguard.assert(
                out_buf[1] == orig_b1,
                "INV-QUE-002: pop preserves oldest surviving FIFO byte 1",
            );
        }
    }

    g_pq.clear();
    ziguard.assert(
        g_pq.head == 0 and g_pq.tail == 0 and g_pq.count == 0 and
            g_pq.pop(&out_buf) == null,
        "INV-QUE-002: clear resets PacketQueue to empty",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(init_cnt == 0 and out_len < in_len);
    ziguard.cover(init_cnt == 0 and out_len >= in_len and in_len == 2);
    ziguard.cover(init_cnt == 2 and out_len >= orig_len);
    ziguard.cover(evicted and out_len >= orig_len);
}

pub export fn proof_console_ring_bounds_and_byte_conservation() void {
    hal.proof.initHavoc();

    const CR = queues.ConsoleRing(16);
    var cr = CR{};

    // Inductive arbitrary valid ring state over all tail in [0, 15] and
    // occupancy in [0, 16] (covers every wraparound boundary).
    const init_tail = ziguard.anyRange(usize, 0, 15);
    const init_cnt = ziguard.anyRange(usize, 0, 16);
    cr.tail = init_tail;
    cr.count = init_cnt;
    cr.head = (init_tail + init_cnt) % 16;

    // Seed up to 5 oldest visible slots with symbolic bytes and remember them.
    var orig_head_bytes: [5]u8 = undefined;
    for (0..5) |i| {
        const b = ziguard.any(u8);
        orig_head_bytes[i] = b;
        if (i < init_cnt) {
            cr.data[(init_tail + i) % 16] = b;
        }
    }

    // Push a symbolic slice of 0..5 bytes (exercises no-op, wraparound, and
    // oldest-byte eviction when init_cnt + la > 16).
    var in_a: [5]u8 = undefined;
    for (0..5) |i| in_a[i] = ziguard.any(u8);
    const la = ziguard.anyRange(usize, 0, 5);

    const wa = cr.pushSlice(in_a[0..la]);
    const total = init_cnt + la;
    const evicted = if (total > 16) total - 16 else 0;
    const kept: usize = @min(total, 16);
    const exp_tail = (init_tail + evicted) % 16;
    ziguard.assert(
        wa == la and cr.count == kept and cr.tail == exp_tail and
            checkRingInv(cr.head, cr.tail, cr.count, 16),
        "INV-QUE-003: pushSlice preserves ring bounds, eviction, and count",
    );

    // Verify pushed bytes sit at the newest `la` slots of the ring.
    for (0..la) |i| {
        const slot = (cr.head + 16 - la + i) % 16;
        ziguard.assert(
            cr.data[slot] == in_a[i],
            "INV-QUE-003: pushed bytes conserved at newest ring slots",
        );
    }

    // Pop a symbolic chunk of 0..5 bytes and then 1 single byte via popByte.
    var out_buf: [5]u8 = @splat(0);
    const p1 = ziguard.anyRange(usize, 0, 5);
    const n1 = cr.popSlice(out_buf[0..p1]);
    const exp_n1: usize = @min(p1, kept);
    ziguard.assert(
        n1 == exp_n1 and cr.count == kept - exp_n1 and
            checkRingInv(cr.head, cr.tail, cr.count, 16),
        "INV-QUE-003: popSlice returns @min(out.len, count) & updates ring",
    );

    // Every popped byte matches either the surviving original ring prefix or
    // the newly pushed slice when init_cnt == 0..4.
    for (0..exp_n1) |i| {
        const stream_idx = evicted + i;
        if (stream_idx < init_cnt) {
            if (stream_idx < 5) {
                ziguard.assert(
                    out_buf[i] == orig_head_bytes[stream_idx],
                    "INV-QUE-003: popSlice conserves oldest surviving bytes",
                );
            }
        } else {
            ziguard.assert(
                out_buf[i] == in_a[stream_idx - init_cnt],
                "INV-QUE-003: popSlice conserves newly pushed bytes in FIFO",
            );
        }
    }

    const rem_before_byte = cr.getCount();
    const single = cr.popByte();
    if (rem_before_byte == 0) {
        ziguard.assert(
            single == null and cr.count == 0,
            "INV-QUE-003: popByte returns null when ring is empty",
        );
    } else {
        ziguard.assert(
            single != null and cr.count == rem_before_byte - 1 and
                checkRingInv(cr.head, cr.tail, cr.count, 16),
            "INV-QUE-003: popByte pops 1 byte and preserves ring invariant",
        );
    }

    cr.clear();
    ziguard.assert(
        cr.head == 0 and cr.tail == 0 and cr.count == 0,
        "INV-QUE-003: clear resets ConsoleRing to empty",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(init_cnt == 0 and la == 0);
    ziguard.cover(init_cnt == 0 and la > 0 and p1 >= la);
    ziguard.cover(init_cnt == 15 and la >= 3 and evicted > 0);
    ziguard.cover(init_tail == 14 and la >= 3 and p1 >= 2);
    ziguard.cover(rem_before_byte == 0);
    ziguard.cover(rem_before_byte > 0);
}
