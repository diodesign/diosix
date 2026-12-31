// Iterative post-order subtree termination cascade for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../../guest.zig");

/// Transitions a guest to `.dying` once under `lifecycle_lock`, recording
/// `exit_code`. Returns `false` if already `.dying`.
pub fn tryBeginTerminate(
    state_ptr: *guest_mod.GuestLifecycleState,
    exit_code_ptr: *usize,
    exit_code: usize,
) bool {
    if (!guest_mod.canBeginTerminate(
        @atomicLoad(guest_mod.GuestLifecycleState, state_ptr, .acquire),
    )) {
        return false;
    }
    @atomicStore(guest_mod.GuestLifecycleState, state_ptr, .dying, .seq_cst);
    exit_code_ptr.* = exit_code;
    return true;
}

fn isOnStack(comptime T: type, stack: []const T, node: T) bool {
    for (stack) |s| {
        if (s == node) return true;
    }
    return false;
}

/// Iterative post-order subtree termination cascade guaranteeing:
/// 1. `state = .dying` before cascading children or releasing resources.
/// 2. Descendant resources release before parent resources within `stack_cap`,
///    and `root` ALWAYS stops last even on overflow.
/// 3. Bounded M-mode stack usage (zero recursion, zero heap allocation),
///    cycle-safe idempotence (never auto-reaping `root`, any live stack frame,
///    or any queued overflow node), and ref-owning intrusive overflow draining
///    without parent-pointer UAF when an anomalous tree exceeds `stack_cap`.
pub fn terminateSubtreeCascade(
    comptime Ops: type,
    comptime stack_cap: usize,
    root: Ops.NodePtr,
    exit_code: usize,
) void {
    comptime std.debug.assert(stack_cap >= 2);
    if (!Ops.beginTerminate(root, exit_code)) return;
    var stack: [stack_cap]Ops.NodePtr = undefined;
    stack[0] = root;
    var sp: usize = 1;
    var ov_head: ?Ops.NodePtr = null;
    var ov_tail: ?Ops.NodePtr = null;
    while (sp > 0) {
        const cur = stack[sp - 1];
        if (Ops.popNextChild(cur)) |child| {
            if (Ops.beginTerminate(child, exit_code)) {
                if (sp < stack_cap) {
                    stack[sp] = child;
                    sp += 1;
                    continue;
                }
                Ops.detachOverflowParent(cur, child);
                Ops.pushOverflow(&ov_head, &ov_tail, child);
                continue;
            }
            if (child != root and
                !isOnStack(Ops.NodePtr, stack[0..sp], child) and
                !Ops.isInOverflow(child))
            {
                Ops.maybeAutoReap(child);
            }
            Ops.releaseChildRef(child);
            continue;
        }
        if (sp == 1) {
            if (Ops.popOverflow(&ov_head, &ov_tail)) |ov| {
                stack[1] = ov;
                sp = 2;
                continue;
            }
        }
        sp -= 1;
        Ops.stopAndReleaseResources(cur, exit_code);
        if (sp > 0) {
            if (cur != root and
                !isOnStack(Ops.NodePtr, stack[0..sp], cur) and
                !Ops.isInOverflow(cur))
            {
                Ops.maybeAutoReap(cur);
            }
            Ops.releaseChildRef(cur);
        }
    }
}

test "lineage/cascade declarations" {
    std.testing.refAllDecls(@This());
}
