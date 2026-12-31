// Two-column relative-CID and virtual-core lookup tables for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const vcore = @import("../../vcore.zig");
const sbi = @import("interface").sbi;

pub const STATIC_CHILD_HANDLES: usize = 32;
pub const DYNAMIC_CHILD_BUCKETS: usize = 32;
pub const MAX_CHILD_HANDLES: usize = 4096;
pub const STATIC_VCORES: usize = 32;
pub const VCORE_HASH_BUCKETS: usize = 32;

/// Two-column child CID allocator (static ring + dynamic chained hash table).
pub fn allocChildInTable(
    comptime NodePtr: type,
    comptime static_cap: usize,
    comptime dyn_buckets: usize,
    comptime max_handles: usize,
    comptime Ops: type,
    static_slots: *[static_cap]?NodePtr,
    dyn_buckets_arr: *[dyn_buckets]?NodePtr,
    next_static: *usize,
    next_dynamic: *usize,
    failover_reparenting: bool,
    allow_during_failover: bool,
    child: NodePtr,
) error{QuotaExceeded}!usize {
    if (!allow_during_failover and failover_reparenting) {
        return error.QuotaExceeded;
    }
    var ns = next_static.* % static_cap;
    for (0..static_cap) |_| {
        const idx = ns;
        ns = (idx + 1) % static_cap;
        if (static_slots[idx] == null) {
            next_static.* = ns;
            static_slots[idx] = child;
            Ops.setNext(child, null);
            const cid = idx + sbi.CID_FIRST_CHILD;
            Ops.setCid(child, cid);
            return cid;
        }
    }
    next_static.* = ns;

    const dyn_count = max_handles - static_cap;
    var nd = if (next_dynamic.* < static_cap or next_dynamic.* >= max_handles)
        static_cap
    else
        next_dynamic.*;
    for (0..dyn_count) |_| {
        const handle_idx = nd;
        nd += 1;
        if (nd >= max_handles) nd = static_cap;

        const cand_cid = handle_idx + sbi.CID_FIRST_CHILD;
        const bucket = handle_idx % dyn_buckets;
        var in_use = false;
        var curr = dyn_buckets_arr[bucket];
        while (curr) |c| {
            if (Ops.getCid(c) == cand_cid) {
                in_use = true;
                break;
            }
            curr = Ops.getNext(c);
        }
        if (!in_use) {
            next_dynamic.* = nd;
            Ops.setNext(child, dyn_buckets_arr[bucket]);
            dyn_buckets_arr[bucket] = child;
            Ops.setCid(child, cand_cid);
            return cand_cid;
        }
    }
    next_dynamic.* = nd;
    return error.QuotaExceeded;
}

/// Removes `child` from the two-column child CID table iff pointer identity
/// matches, preserving sibling chains in the same hash bucket.
pub fn freeChildInTable(
    comptime NodePtr: type,
    comptime static_cap: usize,
    comptime dyn_buckets: usize,
    comptime max_handles: usize,
    comptime Ops: type,
    static_slots: *[static_cap]?NodePtr,
    dyn_buckets_arr: *[dyn_buckets]?NodePtr,
    child: NodePtr,
) void {
    const cid = Ops.getCid(child);
    if (cid < sbi.CID_FIRST_CHILD) return;
    const handle_idx = cid - sbi.CID_FIRST_CHILD;
    if (handle_idx < static_cap) {
        if (static_slots[handle_idx] == child) static_slots[handle_idx] = null;
        return;
    }
    if (handle_idx >= max_handles) return;
    const bucket = handle_idx % dyn_buckets;
    var curr = dyn_buckets_arr[bucket];
    var prev: ?NodePtr = null;
    while (curr) |c| {
        if (c == child) {
            if (prev) |p| {
                Ops.setNext(p, Ops.getNext(c));
            } else {
                dyn_buckets_arr[bucket] = Ops.getNext(c);
            }
            Ops.setNext(c, null);
            return;
        }
        prev = c;
        curr = Ops.getNext(c);
    }
}

/// Looks up a child CID across Column 1 (static) and Column 2 (dynamic hash).
pub fn lookupChildInTable(
    comptime NodePtr: type,
    comptime static_cap: usize,
    comptime dyn_buckets: usize,
    comptime max_handles: usize,
    comptime Ops: type,
    static_slots: *const [static_cap]?NodePtr,
    dyn_buckets_arr: *const [dyn_buckets]?NodePtr,
    cid: usize,
) ?NodePtr {
    if (cid < sbi.CID_FIRST_CHILD) return null;
    const handle_idx = cid - sbi.CID_FIRST_CHILD;
    if (handle_idx < static_cap) return static_slots[handle_idx];
    if (handle_idx >= max_handles) return null;
    const bucket = handle_idx % dyn_buckets;
    var curr = dyn_buckets_arr[bucket];
    while (curr) |c| {
        if (Ops.getCid(c) == cid) return c;
        curr = Ops.getNext(c);
    }
    return null;
}

/// Inserts a virtual core into the static direct array or dynamic hash bucket.
pub fn registerVcoreInTable(
    comptime VcPtr: type,
    comptime static_cap: usize,
    comptime buckets: usize,
    comptime Ops: type,
    static_slots: *[static_cap]?VcPtr,
    dyn_buckets_arr: *[buckets]?VcPtr,
    vid: vcore.VirtualCoreID,
    vc: VcPtr,
) void {
    if (vid < static_cap) {
        Ops.storeStatic(&static_slots[vid], vc);
    } else {
        const bucket = vid % buckets;
        Ops.setNext(vc, dyn_buckets_arr[bucket]);
        dyn_buckets_arr[bucket] = vc;
    }
}

/// Finds a virtual core by ID across the static direct array or dynamic bucket.
pub fn findVcoreInTable(
    comptime VcPtr: type,
    comptime static_cap: usize,
    comptime buckets: usize,
    comptime Ops: type,
    static_slots: *const [static_cap]?VcPtr,
    dyn_buckets_arr: *const [buckets]?VcPtr,
    vid: vcore.VirtualCoreID,
) ?VcPtr {
    if (vid < static_cap) return Ops.loadStatic(&static_slots[vid]);
    const bucket = vid % buckets;
    var curr = dyn_buckets_arr[bucket];
    while (curr) |c| {
        if (Ops.getId(c) == vid) return c;
        curr = Ops.getNext(c);
    }
    return null;
}

/// Comptime-bound two-column child CID table operations.
pub fn ChildTable(
    comptime NodePtr: type,
    comptime static_cap: usize,
    comptime dyn_buckets: usize,
    comptime max_handles: usize,
    comptime Ops: type,
) type {
    return struct {
        pub fn alloc(
            static_slots: *[static_cap]?NodePtr,
            dyn_buckets_arr: *[dyn_buckets]?NodePtr,
            next_static: *usize,
            next_dynamic: *usize,
            failover_reparenting: bool,
            allow_during_failover: bool,
            child: NodePtr,
        ) error{QuotaExceeded}!usize {
            return allocChildInTable(
                NodePtr,
                static_cap,
                dyn_buckets,
                max_handles,
                Ops,
                static_slots,
                dyn_buckets_arr,
                next_static,
                next_dynamic,
                failover_reparenting,
                allow_during_failover,
                child,
            );
        }
        pub fn free(
            static_slots: *[static_cap]?NodePtr,
            dyn_buckets_arr: *[dyn_buckets]?NodePtr,
            child: NodePtr,
        ) void {
            freeChildInTable(
                NodePtr,
                static_cap,
                dyn_buckets,
                max_handles,
                Ops,
                static_slots,
                dyn_buckets_arr,
                child,
            );
        }
        pub fn lookup(
            static_slots: *const [static_cap]?NodePtr,
            dyn_buckets_arr: *const [dyn_buckets]?NodePtr,
            cid: usize,
        ) ?NodePtr {
            return lookupChildInTable(
                NodePtr,
                static_cap,
                dyn_buckets,
                max_handles,
                Ops,
                static_slots,
                dyn_buckets_arr,
                cid,
            );
        }
    };
}

/// Comptime-bound two-column virtual-core lookup table operations.
pub fn VcoreTable(
    comptime VcPtr: type,
    comptime static_cap: usize,
    comptime buckets: usize,
    comptime Ops: type,
) type {
    return struct {
        pub fn register(
            static_slots: *[static_cap]?VcPtr,
            dyn_buckets_arr: *[buckets]?VcPtr,
            vid: vcore.VirtualCoreID,
            vc: VcPtr,
        ) void {
            registerVcoreInTable(
                VcPtr,
                static_cap,
                buckets,
                Ops,
                static_slots,
                dyn_buckets_arr,
                vid,
                vc,
            );
        }
        pub fn find(
            static_slots: *const [static_cap]?VcPtr,
            dyn_buckets_arr: *const [buckets]?VcPtr,
            vid: vcore.VirtualCoreID,
        ) ?VcPtr {
            return findVcoreInTable(
                VcPtr,
                static_cap,
                buckets,
                Ops,
                static_slots,
                dyn_buckets_arr,
                vid,
            );
        }
    };
}

test "lineage/table declarations" {
    std.testing.refAllDecls(@This());
}
