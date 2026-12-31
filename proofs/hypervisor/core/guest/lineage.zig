// Formal verification proofs for Guest parent-child lineage, two-column CID
// and vCore tables, depth/fanout bounds, and termination cascade ordering
// (`hypervisor/core/guest/lineage.zig`, `lineage/table.zig`, &
// `lineage/cascade.zig`, INV-GST-007..010).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;
const lineage = hv.guest_lineage;
const table = hv.guest_lineage_table;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

// 1 static slot + 3 dynamic slots in 1 shared bucket so head/middle/tail
// linked-list unlinks are all reachable in CBMC.
const SMALL_STATIC: usize = 1;
const SMALL_BUCKETS: usize = 1;
const SMALL_MAX: usize = 4;
const CHILD_SLOTS: usize = SMALL_MAX + 1;

const MockChild = struct {
    cid: usize = 0,
    next: ?u8 = null,
};

var mock_children: [CHILD_SLOTS + 1]MockChild = undefined;

const MockChildOps = struct {
    pub fn getCid(idx: u8) usize {
        return mock_children[idx].cid;
    }
    pub fn setCid(idx: u8, cid: usize) void {
        mock_children[idx].cid = cid;
    }
    pub fn getNext(idx: u8) ?u8 {
        return mock_children[idx].next;
    }
    pub fn setNext(idx: u8, next: ?u8) void {
        mock_children[idx].next = next;
    }
};

const SmallChildTable = table.ChildTable(
    u8,
    SMALL_STATIC,
    SMALL_BUCKETS,
    SMALL_MAX,
    MockChildOps,
);

pub export fn proof_lineage_cid_table_uniqueness_and_exhaustion() void {
    var static_slots: [SMALL_STATIC]?u8 = @splat(null);
    var dyn_buckets: [SMALL_BUCKETS]?u8 = @splat(null);
    var next_static: usize = 0;
    var next_dynamic: usize = SMALL_STATIC;
    mock_children = @splat(.{});

    // Failover reparenting blocks non-failover allocation without mutation.
    const blocked = SmallChildTable.alloc(
        &static_slots,
        &dyn_buckets,
        &next_static,
        &next_dynamic,
        true,
        false,
        0,
    );
    ziguard.assert(
        if (blocked) |_| false else |e| e == error.QuotaExceeded,
        "INV-GST-007: failover reparenting blocks non-failover CID alloc",
    );

    // CBMC-chosen multi-step sequence of alloc / free / lookup / corrupt_free /
    // impostor_free covering head, middle, & tail dynamic-bucket unlinks.
    const Op = enum(u8) { alloc, free, lookup, corrupt_free, impostor_free };
    var owner_cid: [CHILD_SLOTS]?usize = @splat(null);
    var live_count: usize = 0;
    var saw_full_oom = false;
    var saw_double_free = false;
    var saw_dyn_unlink = false;
    var saw_corrupt_free = false;

    for (0..5) |_| {
        const op = ziguard.any(Op);
        switch (op) {
            .alloc => {
                const slot = ziguard.anyRange(u8, 0, CHILD_SLOTS - 1);
                if (owner_cid[slot] == null) {
                    const fo = ziguard.any(bool);
                    const res = SmallChildTable.alloc(
                        &static_slots,
                        &dyn_buckets,
                        &next_static,
                        &next_dynamic,
                        fo,
                        fo,
                        slot,
                    );
                    if (live_count == SMALL_MAX) {
                        saw_full_oom = true;
                        ziguard.assert(
                            if (res) |_| false else |e| e ==
                                error.QuotaExceeded,
                            "INV-GST-007: full table fails with QuotaExceeded",
                        );
                    } else {
                        const cid = res catch unreachable;
                        ziguard.assert(
                            cid >= guest.CID_FIRST_CHILD and
                                cid < guest.CID_FIRST_CHILD + SMALL_MAX and
                                mock_children[slot].cid == cid,
                            "INV-GST-007: alloc stamps in-range CID on child",
                        );
                        inline for (0..CHILD_SLOTS) |j| {
                            if (owner_cid[j]) |other| {
                                ziguard.assert(
                                    other != cid,
                                    "INV-GST-007: allocated CID never aliases",
                                );
                            }
                        }
                        owner_cid[slot] = cid;
                        live_count += 1;
                    }
                }
            },
            .free => {
                const slot = ziguard.anyRange(u8, 0, CHILD_SLOTS - 1);
                const was_live = owner_cid[slot] != null;
                if (!was_live) {
                    saw_double_free = true;
                } else if (owner_cid[slot].? >=
                    guest.CID_FIRST_CHILD + SMALL_STATIC)
                {
                    saw_dyn_unlink = true;
                }
                const old_cid = owner_cid[slot];
                SmallChildTable.free(&static_slots, &dyn_buckets, slot);
                if (was_live) {
                    owner_cid[slot] = null;
                    live_count -= 1;
                    ziguard.assert(
                        SmallChildTable.lookup(
                            &static_slots,
                            &dyn_buckets,
                            old_cid.?,
                        ) == null,
                        "INV-GST-007: freed CID immediately unresolvable",
                    );
                }
            },
            .lookup => {
                const probe = ziguard.anyRange(
                    usize,
                    0,
                    guest.CID_FIRST_CHILD + SMALL_MAX + 1,
                );
                const got = SmallChildTable.lookup(
                    &static_slots,
                    &dyn_buckets,
                    probe,
                );
                var expected: ?u8 = null;
                inline for (0..CHILD_SLOTS) |j| {
                    if (owner_cid[j]) |c| {
                        if (c == probe) expected = @intCast(j);
                    }
                }
                ziguard.assert(
                    got == expected,
                    "INV-GST-007: lookup matches shadow model for every CID",
                );
            },
            .corrupt_free => {
                saw_corrupt_free = true;
                const imp: u8 = CHILD_SLOTS;
                const bad_kind = ziguard.anyRange(u8, 0, 2);
                mock_children[imp] = .{
                    .cid = switch (bad_kind) {
                        0 => 0,
                        1 => 1,
                        else => guest.CID_FIRST_CHILD + SMALL_MAX,
                    },
                };
                SmallChildTable.free(&static_slots, &dyn_buckets, imp);
            },
            .impostor_free => {
                const imp: u8 = CHILD_SLOTS;
                const target = ziguard.anyRange(u8, 0, CHILD_SLOTS - 1);
                if (owner_cid[target]) |c| {
                    mock_children[imp] = .{ .cid = c };
                    SmallChildTable.free(&static_slots, &dyn_buckets, imp);
                }
            },
        }
    }
    // End-to-end bijection check across all live slots after sequence.
    inline for (0..CHILD_SLOTS) |j| {
        if (owner_cid[j]) |c| {
            ziguard.assert(
                SmallChildTable.lookup(&static_slots, &dyn_buckets, c) ==
                    @as(u8, @intCast(j)),
                "INV-GST-007: every live child remains resolvable",
            );
        }
    }

    ziguard.cover(saw_full_oom);
    ziguard.cover(saw_double_free);
    ziguard.cover(saw_dyn_unlink and live_count >= 2);
    ziguard.cover(saw_corrupt_free);
}

const MockVc = struct {
    id: u32,
    next: ?*MockVc = null,
};

const MockVcOps = struct {
    pub fn getId(v: *MockVc) u32 {
        return v.id;
    }
    pub fn getNext(v: *MockVc) ?*MockVc {
        return v.next;
    }
    pub fn setNext(v: *MockVc, next: ?*MockVc) void {
        v.next = next;
    }
    pub fn storeStatic(slot: *?*MockVc, v: *MockVc) void {
        slot.* = v;
    }
    pub fn loadStatic(slot: *const ?*MockVc) ?*MockVc {
        return slot.*;
    }
};

const SmallVcTable = table.VcoreTable(*MockVc, 2, 2, MockVcOps);

pub export fn proof_lineage_vcore_table_and_child_policy() void {
    // 1. Symbolic multi-step vCore register & lookup across static & colliding
    //    dynamic buckets (no hardcoded IDs).
    var vc_static: [2]?*MockVc = @splat(null);
    var vc_dyn: [2]?*MockVc = @splat(null);
    const id0 = ziguard.anyRange(u32, 0, 11);
    const id1 = ziguard.anyRange(u32, 0, 11);
    const id2 = ziguard.anyRange(u32, 0, 11);
    const probe = ziguard.anyRange(u32, 0, 11);

    var v0 = MockVc{ .id = id0 };
    var v1 = MockVc{ .id = id1 };
    var v2 = MockVc{ .id = id2 };

    SmallVcTable.register(&vc_static, &vc_dyn, id0, &v0);
    ziguard.assert(
        SmallVcTable.find(&vc_static, &vc_dyn, id0) == &v0,
        "INV-GST-008: first symbolic vCore ID resolves immediately",
    );
    if (id1 != id0) {
        SmallVcTable.register(&vc_static, &vc_dyn, id1, &v1);
        ziguard.assert(
            SmallVcTable.find(&vc_static, &vc_dyn, id0) == &v0 and
                SmallVcTable.find(&vc_static, &vc_dyn, id1) == &v1,
            "INV-GST-008: second distinct vCore ID preserves first",
        );
    }
    if (id2 != id0 and id2 != id1) {
        SmallVcTable.register(&vc_static, &vc_dyn, id2, &v2);
        ziguard.assert(
            SmallVcTable.find(&vc_static, &vc_dyn, id0) == &v0 and
                (id1 == id0 or
                    SmallVcTable.find(&vc_static, &vc_dyn, id1) == &v1) and
                SmallVcTable.find(&vc_static, &vc_dyn, id2) == &v2,
            "INV-GST-008: third distinct vCore ID resolves across collisions",
        );
    }
    const found_probe = SmallVcTable.find(&vc_static, &vc_dyn, probe);
    if (probe != id0 and probe != id1 and probe != id2) {
        ziguard.assert(
            found_probe == null,
            "INV-GST-008: unregistered symbolic vCore ID returns null",
        );
    }

    // 2. Active-root check precedence.
    const a: *const guest.Guest = @ptrFromInt(0x1000);
    const b: *const guest.Guest = @ptrFromInt(0x2000);
    const has_p = ziguard.any(bool);
    const root_choice = ziguard.anyRange(u8, 0, 2);
    const glob: ?*const guest.Guest = switch (root_choice) {
        0 => null,
        1 => a,
        else => b,
    };
    const is_root = lineage.isActiveRootWith(glob, a, has_p);
    const exp_root = switch (root_choice) {
        0 => !has_p,
        1 => true,
        else => false,
    };
    ziguard.assert(
        is_root == exp_root,
        "INV-GST-008: isActiveRootWith honors global_root over has_parent",
    );

    // 3. Child architecture, vCPU normalization, RAM range, depth, fanout.
    const arch = ziguard.any(guest.TargetArch);
    const base_res = lineage.resolveChildArchBaseGpa(arch);
    switch (arch) {
        .riscv64, .riscv32 => ziguard.assert(
            (base_res catch unreachable) == guest.CHILD_RV_BASE_GPA,
            "INV-GST-009: RV64/RV32 children use CHILD_RV_BASE_GPA",
        ),
        .x86_64, .aarch64 => {
            const bad_arch = if (base_res) |_|
                false
            else |e|
                e == error.UnsupportedGuestArchitecture;
            ziguard.assert(
                bad_arch,
                "INV-GST-009: unsupported guest architectures fail closed",
            );
        },
    }

    const vc_req = ziguard.any(usize);
    const vc_norm = lineage.normalizeChildVcpus(vc_req);
    ziguard.assert(
        vc_norm >= 1 and (vc_req == 0 or vc_norm == vc_req),
        "INV-GST-009: normalizeChildVcpus guarantees >= 1 vCPU",
    );

    const max_ram = ziguard.any(usize);
    const range_sz = lineage.computeChildRangeSize(max_ram);
    if (max_ram <= std.math.maxInt(usize) / 4096) {
        ziguard.assert(
            range_sz == max_ram * 4096,
            "INV-GST-009: computeChildRangeSize is exact when in-bounds",
        );
    } else {
        ziguard.assert(
            range_sz == std.math.maxInt(usize),
            "INV-GST-009: computeChildRangeSize saturates on overflow",
        );
    }

    const p_depth = ziguard.any(usize);
    const max_d = ziguard.any(usize);
    const d_res = lineage.computeChildInheritedDepth(p_depth, max_d);
    const cap_d: usize = @min(max_d, 256);
    if (p_depth < cap_d) {
        const nd = d_res catch unreachable;
        ziguard.assert(
            nd == p_depth + 1 and nd <= cap_d,
            "INV-GST-009: inherited depth increments strictly within cap",
        );
    } else {
        ziguard.assert(
            if (d_res) |_| false else |e| e == error.QuotaExceeded,
            "INV-GST-009: depth >= min(max_child_depth, 256) fails closed",
        );
    }

    const p_desc = ziguard.any(usize);
    const c_desc = lineage.computeChildMaxDescendants(p_desc);
    ziguard.assert(
        c_desc == (if (p_desc == 0) 0 else p_desc - 1) and c_desc <= p_desc,
        "INV-GST-009: child max_descendants saturates without underflow",
    );

    ziguard.cover(id0 < 2 and id1 >= 2 and id2 >= 2 and (id1 % 2 == id2 % 2));
    ziguard.cover(found_probe == null);
    ziguard.cover(arch == .riscv64);
    ziguard.cover(arch == .x86_64);
    ziguard.cover(vc_req == 0);
    ziguard.cover(max_ram > std.math.maxInt(usize) / 4096);
    ziguard.cover(p_depth < cap_d);
    ziguard.cover(p_depth == 256);
}
