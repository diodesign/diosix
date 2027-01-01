// Formal verification proofs for M-mode doubly linked list invariants and
// total u64 ordering (`hypervisor/core/dsa.zig`, INV-DSA-001..002).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const dsa = hv.dsa;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const List = dsa.LinkedList(u8);
const Node = List.Node;
const POOL_N: usize = 3;

fn assertListMatchesShadow(
    list: *const List,
    ptrs: [POOL_N]*Node,
    shadow: *const [POOL_N]usize,
    len: usize,
    in_list: *const [POOL_N]bool,
) void {
    ziguard.assert(
        list.count() == len,
        "INV-DSA-001: count() matches exact number of live nodes",
    );

    if (len == 0) {
        ziguard.assert(
            list.start == null and list.end == null,
            "INV-DSA-001: empty list has null start and null end",
        );
    } else {
        ziguard.assert(
            list.start == ptrs[shadow[0]] and
                list.end == ptrs[shadow[len - 1]],
            "INV-DSA-001: start and end match shadow endpoints",
        );
        ziguard.assert(
            list.start.?.previous == null and list.end.?.next == null,
            "INV-DSA-001: list boundary pointers terminate cleanly",
        );

        var cur: ?*const Node = list.start;
        inline for (0..POOL_N) |i| {
            if (i < len) {
                const expected = ptrs[shadow[i]];
                ziguard.assert(
                    cur == expected,
                    "INV-DSA-001: forward traversal matches exact shadow order",
                );
                if (comptime (i + 1 < POOL_N)) {
                    if (i + 1 < len) {
                        const next_exp = ptrs[shadow[i + 1]];
                        ziguard.assert(
                            cur.?.next == next_exp and next_exp.previous == cur,
                            "INV-DSA-001: adjacent links are symmetric",
                        );
                    } else {
                        ziguard.assert(
                            cur.?.next == null,
                            "INV-DSA-001: tail next pointer is null",
                        );
                    }
                } else {
                    ziguard.assert(
                        cur.?.next == null,
                        "INV-DSA-001: tail next pointer is null",
                    );
                }
                cur = cur.?.next;
            }
        }
        ziguard.assert(
            cur == null,
            "INV-DSA-001: forward traversal terminates after len hops",
        );

        var bcur: ?*const Node = list.end;
        inline for (0..POOL_N) |step_i| {
            if (step_i < len) {
                const bi = len - 1 - step_i;
                ziguard.assert(
                    bcur == ptrs[shadow[bi]],
                    "INV-DSA-001: backward traversal matches reverse shadow",
                );
                bcur = bcur.?.previous;
            }
        }
        ziguard.assert(
            bcur == null,
            "INV-DSA-001: backward traversal terminates after len hops",
        );
    }

    inline for (0..POOL_N) |i| {
        if (!in_list[i]) {
            ziguard.assert(
                ptrs[i].next == null and ptrs[i].previous == null,
                "INV-DSA-001: detached nodes have null next/previous links",
            );
        }
    }
}

fn firstFree(in_list: *const [POOL_N]bool) ?usize {
    if (!in_list[0]) return 0;
    if (!in_list[1]) return 1;
    if (!in_list[2]) return 2;
    return null;
}

const Op = enum(u3) {
    push_start,
    push_end,
    pop_start,
    pop_end,
    insert_after,
    remove_node,
};

pub export fn proof_dsa_linked_list_seq() void {
    var list: List = undefined;
    list.init();

    var n0: Node = .{ .contents = 1 };
    var n1: Node = .{ .contents = 2 };
    var n2: Node = .{ .contents = 3 };
    const ptrs = [POOL_N]*Node{ &n0, &n1, &n2 };

    var shadow: [POOL_N]usize = @splat(0);
    var len: usize = 0;
    var in_list: [POOL_N]bool = @splat(false);

    // Symbolically seed 0, 1, or 2 initial nodes so 2 unconstrained ops cover
    // every 0..3 node transition (empty pop, middle insert/remove, detached).
    const pre_len = ziguard.anyRange(u2, 0, 2);
    if (pre_len >= 1) {
        list.pushEnd(ptrs[0]);
        shadow[0] = 0;
        in_list[0] = true;
        len = 1;
    }
    if (pre_len >= 2) {
        list.pushEnd(ptrs[1]);
        shadow[1] = 1;
        in_list[1] = true;
        len = 2;
    }

    var hit_empty_pop = false;
    var hit_mid_insert = false;
    var hit_mid_remove = false;
    var hit_detached_remove = false;
    var hit_full = false;

    inline for (0..2) |_| {
        const op: Op = @fromBackingInt(@intCast(ziguard.anyRange(u3, 0, 5)));

        switch (op) {
            .push_start => {
                if (firstFree(&in_list)) |idx| {
                    list.pushStart(ptrs[idx]);
                    if (len >= 2) shadow[2] = shadow[1];
                    if (len >= 1) shadow[1] = shadow[0];
                    shadow[0] = idx;
                    len += 1;
                    in_list[idx] = true;
                }
            },
            .push_end => {
                if (firstFree(&in_list)) |idx| {
                    list.pushEnd(ptrs[idx]);
                    shadow[len] = idx;
                    len += 1;
                    in_list[idx] = true;
                }
            },
            .pop_start => {
                const got = list.popStart();
                if (len == 0) {
                    hit_empty_pop = true;
                    ziguard.assert(
                        got == null,
                        "INV-DSA-001: popStart on empty returns null",
                    );
                } else {
                    const exp = shadow[0];
                    ziguard.assert(
                        got == ptrs[exp],
                        "INV-DSA-001: popStart returns exact head node",
                    );
                    in_list[exp] = false;
                    shadow[0] = shadow[1];
                    shadow[1] = shadow[2];
                    len -= 1;
                }
            },
            .pop_end => {
                const got = list.popEnd();
                if (len == 0) {
                    hit_empty_pop = true;
                    ziguard.assert(
                        got == null,
                        "INV-DSA-001: popEnd on empty returns null",
                    );
                } else {
                    const exp = shadow[len - 1];
                    ziguard.assert(
                        got == ptrs[exp],
                        "INV-DSA-001: popEnd returns exact tail node",
                    );
                    in_list[exp] = false;
                    len -= 1;
                }
            },
            .insert_after => {
                if (firstFree(&in_list)) |idx| {
                    const use_null = ziguard.any(bool);
                    if (use_null or len == 0) {
                        list.insert(null, ptrs[idx]);
                        if (len >= 2) shadow[2] = shadow[1];
                        if (len >= 1) shadow[1] = shadow[0];
                        shadow[0] = idx;
                        len += 1;
                        in_list[idx] = true;
                    } else {
                        const pos = ziguard.anyRange(usize, 0, len - 1);
                        const after_idx = shadow[pos];
                        list.insert(ptrs[after_idx], ptrs[idx]);
                        if (pos + 1 < len) hit_mid_insert = true;
                        if (pos == 0) {
                            if (len >= 2) shadow[2] = shadow[1];
                            shadow[1] = idx;
                        } else {
                            shadow[2] = idx;
                        }
                        len += 1;
                        in_list[idx] = true;
                    }
                }
            },
            .remove_node => {
                const try_detached = ziguard.any(bool);
                if (try_detached) {
                    if (firstFree(&in_list)) |free_idx| {
                        hit_detached_remove = true;
                        list.remove(ptrs[free_idx]);
                    }
                } else if (len > 0) {
                    const pos = ziguard.anyRange(usize, 0, len - 1);
                    const target_idx = shadow[pos];
                    if (pos > 0 and pos + 1 < len) hit_mid_remove = true;
                    list.remove(ptrs[target_idx]);
                    in_list[target_idx] = false;
                    if (pos == 0) {
                        shadow[0] = shadow[1];
                        shadow[1] = shadow[2];
                    } else if (pos == 1) {
                        shadow[1] = shadow[2];
                    }
                    len -= 1;
                }
            },
        }

        if (len == POOL_N) hit_full = true;
    }

    assertListMatchesShadow(&list, ptrs, &shadow, len, &in_list);

    ziguard.cover(hit_empty_pop);
    ziguard.cover(hit_mid_insert);
    ziguard.cover(hit_mid_remove);
    ziguard.cover(hit_detached_remove);
    ziguard.cover(hit_full);
}

pub export fn proof_dsa_compare_u64_order() void {
    const a = ziguard.any(u64);
    const b = ziguard.any(u64);
    const c = ziguard.any(u64);

    const ab = dsa.compareU64(a, b);
    const ba = dsa.compareU64(b, a);
    const aa = dsa.compareU64(a, a);
    const bc = dsa.compareU64(b, c);
    const ac = dsa.compareU64(a, c);

    // Exact trichotomy & reflexivity.
    ziguard.assert(
        aa == 0 and (ab == -1 or ab == 0 or ab == 1),
        "INV-DSA-002: compareU64 is reflexive and returns {-1, 0, 1}",
    );
    ziguard.assert(
        (ab == -1) == (a < b) and
            (ab == 0) == (a == b) and
            (ab == 1) == (a > b),
        "INV-DSA-002: compareU64 agrees with unsigned 64-bit ordering",
    );

    // Antisymmetry.
    ziguard.assert(
        ab == -ba,
        "INV-DSA-002: compareU64 is antisymmetric",
    );

    // Transitivity.
    if (ab <= 0 and bc <= 0) {
        ziguard.assert(
            ac <= 0,
            "INV-DSA-002: compareU64 is transitive for <= relations",
        );
        if (ab < 0 or bc < 0) {
            ziguard.assert(
                ac < 0,
                "INV-DSA-002: compareU64 is strictly transitive",
            );
        }
    }

    ziguard.cover(ab == -1);
    ziguard.cover(ab == 0);
    ziguard.cover(ab == 1);
    ziguard.cover(a == 0 and b == std.math.maxInt(u64));
}
