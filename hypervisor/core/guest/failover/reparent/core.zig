// Pure generic child-reparenting and multi-child rollback kernels (DSX-007).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

/// Saturating descendant count for a reparented child (`1 + child's subtree`),
/// preventing integer overflow panic on extreme counter values.
pub fn computeChildDescendantTransfer(child_used_descendants: usize) usize {
    return 1 +| child_used_descendants;
}

/// Generic single-child reparent step with rollback on handle exhaustion
/// (DSX-007): skips dying children, preserves static CID or allocates on
/// `standby`, rolls back on error, transfers quotas, and records commit.
pub fn reparentChildStepWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    child: Ops.Child,
    prev_cid: usize,
) Ops.Err!bool {
    if (!Ops.isChildValidLocked(ctx, child)) {
        Ops.discardSkippedNode(ctx, child);
        return false;
    }
    const new_cid = Ops.allocCidOnStandbyLocked(
        ctx,
        child,
        prev_cid,
    ) catch |e| {
        Ops.rollbackChildToOldRoot(ctx, child, prev_cid);
        return e;
    };
    const tr = Ops.commitChildToStandbyLocked(ctx, child, prev_cid, new_cid);
    Ops.debitOldRootLocked(ctx, tr);
    Ops.finishReparentedChild(ctx, child, prev_cid, new_cid, tr);
    return true;
}

/// Multi-child reparenting loop with atomic all-or-nothing rollback (DSX-007):
/// if any child fails, rolls back both it and every prior committed child.
pub fn reparentChildrenLoopWith(comptime Ops: type, ctx: Ops.Ctx) Ops.Err!void {
    while (Ops.popNextTransferableChild(ctx)) |it| {
        _ = reparentChildStepWith(Ops, ctx, it.child, it.prev_cid) catch |e| {
            while (Ops.popCommittedForRollback(ctx)) |prev| {
                Ops.rollbackCommittedChild(ctx, prev);
            }
            Ops.releaseCurrentChild(ctx, it.child);
            return e;
        };
        Ops.releaseCurrentChild(ctx, it.child);
    }
    Ops.finalizeAllCommitted(ctx);
}

test "failover/reparent/core declarations" {
    std.testing.refAllDecls(@This());
}
