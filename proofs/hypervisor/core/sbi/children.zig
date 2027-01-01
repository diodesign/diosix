// Formal verification proofs for `DIOSIX.LIST_CHILDREN` (FID 38)
// (`hypervisor/core/sbi/children.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const physmem = hv.physmem;
const children = hv.sbi_children;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MAX_NODES: usize = 5;
const PROOF_MAX_BATCH: usize = 4;

const MockNode = struct {
    valid: bool = false,
    snap: children.ChildSummaryInput = .{},
};

const MockState = struct {
    containment_ok: bool = true,
    in_args: iface.ListChildrenArgs = .{},
    expected_args_gpa: usize = 0,
    fail_read: bool = false,
    fail_copy: bool = false,
    fail_write: bool = false,
    node_count: usize = 0,
    nodes: [MAX_NODES]MockNode = @splat(.{}),

    lock_depth: i8 = 0,
    lock_calls: u8 = 0,
    zero_calls: u8 = 0,
    copy_calls: u8 = 0,
    copy_gpa: usize = 0,
    copy_len: usize = 0,
    wrote_args: bool = false,
    out_args: iface.ListChildrenArgs = .{},
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var st: MockState = .{};

const MockChildrenOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;
    pub const LockToken = u8;
    pub const ChildNode = usize;

    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn enforceDiosixCall(g: u8, fid: usize, _: usize, _: usize) bool {
        ziguard.assert(
            g == 1 and fid == iface.DIOSIX.LIST_CHILDREN,
            "INV-CHD-001: containment checked for LIST_CHILDREN",
        );
        return st.containment_ok;
    }
    pub fn readListChildrenArgs(
        g: u8,
        gpa: usize,
    ) anyerror!iface.ListChildrenArgs {
        ziguard.assert(
            g == 1 and gpa == st.expected_args_gpa,
            "INV-CHD-001: read args from exact gpa",
        );
        if (st.fail_read) return error.Fault;
        return st.in_args;
    }
    pub fn writeListChildrenArgs(
        g: u8,
        gpa: usize,
        args: iface.ListChildrenArgs,
    ) anyerror!void {
        ziguard.assert(
            g == 1 and gpa == st.expected_args_gpa and st.lock_depth == 0,
            "INV-CHD-001: write args unlocked at exact gpa",
        );
        if (st.fail_write) return error.Fault;
        st.wrote_args = true;
        st.out_args = args;
    }
    pub fn copyToGuest(g: u8, gpa: usize, data: []const u8) anyerror!void {
        ziguard.assert(
            g == 1 and st.lock_depth == 0,
            "INV-CHD-002: copyToGuest runs unlocked",
        );
        st.copy_calls += 1;
        st.copy_gpa = gpa;
        st.copy_len = data.len;
        if (st.fail_copy) return error.Fault;
    }
    pub fn zeroBytes(buf: []u8) void {
        @memset(buf, 0);
        st.zero_calls += 1;
    }
    pub fn lockTree(g: u8) u8 {
        ziguard.assert(
            g == 1 and st.lock_depth == 0,
            "INV-CHD-002: single tree_lock acquisition",
        );
        st.lock_depth += 1;
        st.lock_calls += 1;
        return 1;
    }
    pub fn unlockTree(g: u8, tok: u8) void {
        ziguard.assert(
            g == 1 and tok == 1 and st.lock_depth == 1,
            "INV-CHD-002: balanced tree_lock unlock",
        );
        st.lock_depth -= 1;
    }
    pub fn firstChild(g: u8) ?usize {
        ziguard.assert(
            g == 1 and st.lock_depth == 1,
            "INV-CHD-002: iterate children under lock",
        );
        return if (st.node_count > 0) 0 else null;
    }
    pub fn nextChild(idx: usize) ?usize {
        ziguard.assert(st.lock_depth == 1, "INV-CHD-002: nextChild locked");
        return if (idx + 1 < st.node_count) idx + 1 else null;
    }
    pub fn isChildValid(idx: usize) bool {
        ziguard.assert(st.lock_depth == 1, "INV-CHD-002: valid check locked");
        return st.nodes[idx].valid;
    }
    pub fn snapshotChild(idx: usize) children.ChildSummaryInput {
        ziguard.assert(
            st.lock_depth == 1 and st.nodes[idx].valid,
            "INV-CHD-002: snapshot only valid children under lock",
        );
        return st.nodes[idx].snap;
    }
};

pub export fn proof_list_children_pagination_bounds_and_flags() void {
    // Part A: `computeEffectiveRamPages` and `buildChildSummary` exact spec.
    const rsz = ziguard.any(usize);
    const uram = ziguard.any(usize);
    const mram = ziguard.any(usize);
    const max_u = std.math.maxInt(usize);
    const exp_ram: usize = if (rsz > 0)
        rsz / physmem.PageSize
    else if (uram > 0 and uram != max_u)
        uram
    else if (mram > 0 and mram != max_u)
        mram
    else
        sbi.DEFAULT_CHILD_RAM_BYTES / physmem.PageSize;
    ziguard.assert(
        children.computeEffectiveRamPages(rsz, uram, mram) == exp_ram,
        "INV-CHD-003: RAM precedence matches specification",
    );

    const b_tr = ziguard.any(bool);
    const b_st = ziguard.any(bool);
    const b_sb = ziguard.any(bool);
    const b_cf = ziguard.any(bool);
    const b_ni = ziguard.any(bool);
    const b_nr = ziguard.any(bool);
    const b_dm = ziguard.any(bool);
    const snap = children.ChildSummaryInput{
        .cid = ziguard.any(u64),
        .vcpus = ziguard.any(u64),
        .range_size = rsz,
        .used_ram = uram,
        .max_ram = mram,
        .upstream_cid = ziguard.any(u64),
        .pcpu_quota_pct = ziguard.any(u32),
        .assigned_ipv4 = ziguard.any(u32),
        .target_arch = ziguard.any(u8),
        .containment_mode = ziguard.any(u8),
        .is_trusted = b_tr,
        .is_steward = b_st,
        .is_standby_root = b_sb,
        .is_confidential = b_cf,
        .is_net_isolated = b_ni,
        .is_net_router = b_nr,
        .is_dma_trusted = b_dm,
    };
    const sum = children.buildChildSummary(snap);
    const F = iface.ChildSummaryFlags;
    const exp_flags: u32 =
        (if (b_tr) F.TRUSTED else 0) |
        (if (b_st) F.STEWARD else 0) |
        (if (b_sb) F.STANDBY_ROOT else 0) |
        (if (b_cf) F.CONFIDENTIAL else 0) |
        (if (b_ni) F.NET_ISOLATED else 0) |
        (if (b_nr) F.NET_ROUTER else 0) |
        (if (b_dm) F.DMA_TRUSTED else 0);
    ziguard.assert(
        sum.flags == exp_flags and sum.cid == snap.cid and
            sum.vcpus == snap.vcpus and sum.ram_pages == exp_ram and
            sum.upstream_cid == snap.upstream_cid and
            sum.pcpu_quota_pct == snap.pcpu_quota_pct and
            sum.assigned_ipv4 == snap.assigned_ipv4 and
            sum.target_arch == snap.target_arch and
            sum.containment_mode == snap.containment_mode and
            sum._reserved[0] == 0 and sum._reserved[1] == 0,
        "INV-CHD-003: ChildSummary packs all fields and zeros reserved bytes",
    );

    // Part B: `handleListChildrenWith` symbolic pagination, overflow & lock.
    const args_gpa = ziguard.any(usize);
    const entries_ptr = ziguard.any(u64);
    const max_entries = ziguard.anyRange(u32, 0, 8);
    const start_index = ziguard.anyRange(u32, 0, 6);
    const c_ok = ziguard.any(bool);
    const f_read = ziguard.any(bool);
    const f_copy = ziguard.any(bool);
    const f_write = ziguard.any(bool);
    const n_cnt = ziguard.anyRange(usize, 0, MAX_NODES);

    var nodes: [MAX_NODES]MockNode = @splat(.{});
    var exp_total: usize = 0;
    for (0..MAX_NODES) |i| {
        const v = (i < n_cnt) and ziguard.any(bool);
        nodes[i] = .{
            .valid = v,
            .snap = .{ .cid = @as(u64, i) + 2, .vcpus = 1 },
        };
        if (v) exp_total += 1;
    }

    st = .{
        .containment_ok = c_ok,
        .in_args = .{
            .entries_ptr = entries_ptr,
            .max_entries = max_entries,
            .start_index = start_index,
        },
        .expected_args_gpa = args_gpa,
        .fail_read = f_read,
        .fail_copy = f_copy,
        .fail_write = f_write,
        .node_count = n_cnt,
        .nodes = nodes,
    };

    children.handleListChildrenWith(
        MockChildrenOps,
        PROOF_MAX_BATCH,
        1,
        1,
        1,
        args_gpa,
    );

    ziguard.assert(
        st.replied and st.lock_depth == 0 and
            (st.lock_calls == 0 or st.zero_calls == 1),
        "INV-CHD-001: LIST_CHILDREN balances tree_lock and zeroizes summaries",
    );

    const batch_cap: usize = @min(@as(usize, max_entries), PROOF_MAX_BATCH);
    const dst_opt = std.math.cast(usize, entries_ptr);
    const cap_bytes = batch_cap * @sizeOf(iface.ChildSummary);
    const bad_entries = batch_cap > 0 and
        (dst_opt == null or dst_opt.? == 0 or
            (std.math.add(usize, dst_opt.?, cap_bytes) == error.Overflow));

    const avail_from_start: usize = exp_total -| @as(usize, start_index);
    const exp_ret: usize = @min(avail_from_start, batch_cap);

    if (!c_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.lock_calls == 0 and
                st.copy_calls == 0,
            "INV-CHD-004: jailed LIST_CHILDREN denied before reading args",
        );
    } else if (f_read) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.lock_calls == 0,
            "INV-CHD-004: read fault returns INVALID_ADDRESS",
        );
    } else if (bad_entries) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.lock_calls == 0,
            "INV-CHD-004: null/overflow entries_ptr rejected before lock",
        );
    } else if (exp_ret > 0 and f_copy) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                st.copy_calls == 1 and st.copy_gpa == dst_opt.? and
                st.copy_len == exp_ret * @sizeOf(iface.ChildSummary) and
                !st.wrote_args,
            "INV-CHD-004: copy fault aborts before writing args",
        );
    } else if (f_write) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS,
            "INV-CHD-004: write args fault returns INVALID_ADDRESS",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.reply_val == exp_ret and
                st.wrote_args and st.out_args.returned_count == exp_ret and
                st.out_args.total_count == exp_total and
                st.copy_calls == (if (exp_ret > 0) @as(u8, 1) else 0),
            "INV-CHD-004: pagination returns exact returned and total counts",
        );
    }

    ziguard.cover(c_ok and !f_read and bad_entries);
    ziguard.cover(c_ok and !f_read and !bad_entries and !f_copy and !f_write and
        exp_ret > 0 and start_index > 0);
    ziguard.cover(c_ok and !f_read and !bad_entries and !f_write and
        exp_ret == 0 and exp_total > 0);
}
