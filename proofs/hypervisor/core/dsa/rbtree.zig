// Formal proofs for intrusive Red-Black Tree invariants (INV-SCH-001).
//
// Proves `RedBlackTree.{insert,remove,findNext}` over 4-6 stack nodes:
// BST ordering, red-red absence, global black-height invariance, parent-link
// symmetry, cached `leftmost` / `findMin` coherence, and in-order `findNext`
// traversal across all `insertFixup` and `removeFixup` rotation/recolor cases.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const rbtree = hv.rbtree;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

fn cmpU4(a: u4, b: u4) i8 {
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
}

const Tree = rbtree.RedBlackTree(u4, cmpU4);
const Node = Tree.Node;

/// Linear O(N) verifier over distinct stack node pointers `ptrs[0..N]` with
/// membership mask `live[0..N]`: checks root black, parent-child symmetry,
/// local BST ordering, red-red absence, acyclicity, and exact global
/// black-height invariance across every NIL child slot.
fn assertRbInvariants(
    comptime N: usize,
    tree: *const Tree,
    ptrs: [N]*Node,
    live: [N]bool,
    expected_count: usize,
) void {
    if (expected_count == 0) {
        ziguard.assert(
            tree.root == null and tree.findMin() == null,
            "INV-SCH-001: empty RB tree has null root and null leftmost",
        );
        return;
    }

    const root = tree.root;
    ziguard.assert(
        root != null and root.?.color == .black and root.?.parent == null,
        "INV-SCH-001: non-empty RB tree root is black with null parent",
    );

    var ref_bh: ?u8 = null;
    var root_seen = false;
    var min_seen = false;

    inline for (0..N) |i| {
        if (live[i]) {
            const cur = ptrs[i];
            if (root == cur) root_seen = true;
            if (tree.findMin() == cur) {
                min_seen = true;
                ziguard.assert(
                    cur.left == null,
                    "INV-SCH-001: cached leftmost has no left child",
                );
            }
            if (cur.left) |l| {
                ziguard.assert(
                    l.parent == cur and l.contents <= cur.contents,
                    "INV-SCH-001: left child links back and obeys BST order",
                );
            }
            if (cur.right) |r| {
                ziguard.assert(
                    r.parent == cur and r.contents >= cur.contents,
                    "INV-SCH-001: right child links back and obeys BST order",
                );
            }
            if (cur != root) {
                ziguard.assert(
                    cur.parent != null and
                        (cur.parent.?.left == cur or
                            cur.parent.?.right == cur),
                    "INV-SCH-001: non-root node is linked from its parent",
                );
            }
            if (cur.color == .red) {
                ziguard.assert(
                    cur.left == null or cur.left.?.color == .black,
                    "INV-SCH-001: red node never has red left child",
                );
                ziguard.assert(
                    cur.right == null or cur.right.?.color == .black,
                    "INV-SCH-001: red node never has red right child",
                );
            }

            // Walk upward to root (at most N hops) to prove acyclicity and
            // black-height invariance for every node with a NIL child slot.
            var walk: ?*Node = cur;
            var bh: u8 = 0;
            var reached_root = false;
            inline for (0..N) |_| {
                if (walk) |w| {
                    if (w.color == .black) bh += 1;
                    if (w == root) {
                        reached_root = true;
                        walk = null;
                    } else {
                        walk = w.parent;
                    }
                }
            }
            ziguard.assert(
                reached_root,
                "INV-SCH-001: every live node reaches root without cycles",
            );
            if (cur.left == null or cur.right == null) {
                if (ref_bh) |rbh| {
                    ziguard.assert(
                        bh == rbh,
                        "INV-SCH-001: all NIL paths share equal black-height",
                    );
                } else {
                    ref_bh = bh;
                }
            }
        }
    }

    ziguard.assert(
        root_seen and min_seen,
        "INV-SCH-001: root and leftmost belong to live node set",
    );
}

fn assertFindNextInOrder(
    comptime N: usize,
    tree: *const Tree,
    expected_count: usize,
) void {
    var it = tree.findMin();
    var prev: ?u4 = null;
    var seen: usize = 0;
    inline for (0..N) |_| {
        if (it) |cur| {
            if (prev) |p| {
                ziguard.assert(
                    p <= cur.contents,
                    "INV-SCH-001: findNext visits keys in BST order",
                );
            }
            prev = cur.contents;
            seen += 1;
            it = tree.findNext(cur);
        }
    }
    ziguard.assert(
        it == null and seen == expected_count,
        "INV-SCH-001: findNext visits every live node exactly once",
    );
}

fn verifyRemoveIdx(
    comptime N: usize,
    comptime keys: [N]u4,
    comptime idx: usize,
    was_root_out: *bool,
    was_min_out: *bool,
) void {
    var tree: Tree = .{};
    tree.init();
    var n0: Node = .{ .contents = keys[0] };
    var n1: Node = .{ .contents = keys[1] };
    var n2: Node = .{ .contents = keys[2] };
    var n3: Node = .{ .contents = keys[3] };
    var n4: Node = .{ .contents = if (N > 4) keys[4] else 0 };
    var n5: Node = .{ .contents = if (N > 5) keys[5] else 0 };
    const all_ptrs = [6]*Node{ &n0, &n1, &n2, &n3, &n4, &n5 };
    const ptrs: [N]*Node = all_ptrs[0..N].*;

    inline for (0..N) |i| {
        tree.insert(ptrs[i]);
    }

    was_root_out.* = (tree.root == ptrs[idx]);
    was_min_out.* = (tree.findMin() == ptrs[idx]);
    tree.remove(ptrs[idx]);

    ziguard.assert(
        ptrs[idx].parent == null and ptrs[idx].left == null and
            ptrs[idx].right == null,
        "INV-SCH-001: removed node links are detached to null",
    );

    var live: [N]bool = @splat(true);
    live[idx] = false;
    assertRbInvariants(N, &tree, ptrs, live, N - 1);
    assertFindNextInOrder(N, &tree, N - 1);
}

fn verifyRemoveShape(
    comptime N: usize,
    comptime keys: [N]u4,
    v: usize,
    was_root_out: *bool,
    was_min_out: *bool,
) void {
    switch (v) {
        0 => verifyRemoveIdx(N, keys, 0, was_root_out, was_min_out),
        1 => verifyRemoveIdx(N, keys, 1, was_root_out, was_min_out),
        2 => verifyRemoveIdx(N, keys, 2, was_root_out, was_min_out),
        3 => verifyRemoveIdx(N, keys, 3, was_root_out, was_min_out),
        4 => if (N > 4) verifyRemoveIdx(
            N,
            keys,
            4,
            was_root_out,
            was_min_out,
        ),
        5 => if (N > 5) verifyRemoveIdx(
            N,
            keys,
            5,
            was_root_out,
            was_min_out,
        ),
        else => unreachable,
    }
}

pub export fn proof_rbtree_insert_all_symbolic_4nodes() void {
    var tree: Tree = .{};
    tree.init();

    var n0: Node = .{ .contents = ziguard.any(u4) };
    var n1: Node = .{ .contents = ziguard.any(u4) };
    var n2: Node = .{ .contents = ziguard.any(u4) };
    var n3: Node = .{ .contents = ziguard.any(u4) };
    tree.insert(&n0);
    tree.insert(&n1);
    tree.insert(&n2);
    tree.insert(&n3);

    const ptrs = [4]*Node{ &n0, &n1, &n2, &n3 };
    assertRbInvariants(4, &tree, ptrs, .{ true, true, true, true }, 4);
    assertFindNextInOrder(4, &tree, 4);

    ziguard.cover(n0.contents < n1.contents and
        n1.contents < n2.contents and n2.contents < n3.contents);
    ziguard.cover(n0.contents > n1.contents and
        n1.contents > n2.contents and n2.contents > n3.contents);
    ziguard.cover(n0.contents == n1.contents);
}

pub export fn proof_rbtree_insert_fixup_5nodes() void {
    var tree: Tree = .{};
    tree.init();

    // Balanced 3-node base: 6(B) with red children 3(R) and 10(R).
    var n0: Node = .{ .contents = 6 };
    var n1: Node = .{ .contents = 3 };
    var n2: Node = .{ .contents = 10 };
    tree.insert(&n0);
    tree.insert(&n1);
    tree.insert(&n2);

    // 4th insert (symbolic) triggers red-uncle recolor on every branch.
    const k3 = ziguard.any(u4);
    var n3: Node = .{ .contents = k3 };
    tree.insert(&n3);

    // 5th insert (symbolic) triggers LL/LR/RL/RR rotations, duplicates, min.
    const k4 = ziguard.any(u4);
    var n4: Node = .{ .contents = k4 };
    tree.insert(&n4);

    const ptrs = [5]*Node{ &n0, &n1, &n2, &n3, &n4 };
    assertRbInvariants(5, &tree, ptrs, .{ true, true, true, true, true }, 5);
    assertFindNextInOrder(5, &tree, 5);

    ziguard.cover(k3 < 3 and k4 < k3);
    ziguard.cover(k3 < 3 and k4 > k3 and k4 < 3);
    ziguard.cover(k3 > 10 and k4 > k3);
    ziguard.cover(k3 > 10 and k4 < k3 and k4 > 10);
    ziguard.cover(k3 == 6 or k4 == 6);
}

pub export fn proof_rbtree_remove_all_cases_5nodes() void {
    const shape = ziguard.any(u2);
    var was_root = false;
    var was_min = false;
    var v_chosen: usize = 0;

    if (shape == 0) {
        v_chosen = ziguard.anyRange(usize, 0, 4);
        verifyRemoveShape(
            5,
            .{ 6, 3, 10, 1, 4 },
            v_chosen,
            &was_root,
            &was_min,
        );
    } else if (shape == 1) {
        v_chosen = ziguard.anyRange(usize, 0, 4);
        verifyRemoveShape(
            5,
            .{ 6, 3, 10, 8, 12 },
            v_chosen,
            &was_root,
            &was_min,
        );
    } else if (shape == 2) {
        v_chosen = ziguard.anyRange(usize, 0, 3);
        verifyRemoveShape(4, .{ 6, 3, 10, 8 }, v_chosen, &was_root, &was_min);
    } else {
        v_chosen = ziguard.anyRange(usize, 0, 3);
        verifyRemoveShape(4, .{ 6, 3, 10, 4 }, v_chosen, &was_root, &was_min);
    }

    ziguard.cover(shape == 0 and was_root);
    ziguard.cover(shape == 1 and was_root);
    ziguard.cover(shape == 2 and was_min);
    ziguard.cover(shape == 3 and v_chosen == 2);
}

pub export fn proof_rbtree_remove_red_sibling_6nodes() void {
    const mirror = ziguard.any(bool);
    const v = ziguard.anyRange(usize, 0, 5);
    var was_root = false;
    var was_min = false;

    if (mirror) {
        verifyRemoveShape(6, .{ 10, 12, 6, 8, 4, 2 }, v, &was_root, &was_min);
    } else {
        verifyRemoveShape(6, .{ 4, 2, 8, 6, 10, 12 }, v, &was_root, &was_min);
    }

    // v == 1 is black leaf 2 (left-side red sibling 8) or 12 (right-side 6).
    ziguard.cover(!mirror and v == 1);
    ziguard.cover(mirror and v == 1);
    ziguard.cover(was_root);
}
