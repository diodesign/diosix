// Formal verification proof for `MAP_CHILD_MEM`
// (`hypervisor/core/sbi/ipc/child_mem.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sv39x4 = hv.sv39x4;
const sbi = hv.sbi;
const guest = hv.guest;
const child_mem = hv.sbi_child_mem;
const aperture = hv.child_mem_aperture;
const gate = hv.child_mem_gate;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE: usize = 0x1000;
const ChunkErr = enum(u8) { none, failed, denied, invalid_param };

const MockState = struct {
    containment_ok: bool = true,
    fail_read: bool = false,
    expected_a0: usize = 0,
    margs: iface.MapChildMemArgs = std.mem.zeroes(iface.MapChildMemArgs),
    p_ram: aperture.RamWindow = std.mem.zeroes(aperture.RamWindow),
    c_ram: aperture.RamWindow = std.mem.zeroes(aperture.RamWindow),
    child_exists: bool = false,
    direct_child: bool = false,
    sealing_pre: bool = false,
    conf_locking_pre: bool = false,
    conf_locked_pre: bool = false,
    protected_role: bool = false,
    sealing_post: bool = false,
    conf_locking_post: bool = false,
    conf_locked_post: bool = false,
    fail_zero_page: bool = false,
    fail_alloc_bits: bool = false,
    both_h_paging: bool = true,
    megapage_ok: bool = false,
    split_two_chunks: bool = false,
    chunk0_err: ChunkErr = .none,
    chunk1_err: ChunkErr = .none,

    gate_st: gate.Gate = .{},
    active_foreign_maps: usize = 0,
    child_mapped_pages: usize = 0,
    live_parent_bytes: usize = 0,
    bits_storage: [2]u64 = @splat(0),

    refs: i8 = 0,
    live_allocs: i8 = 0,
    block_checks: u8 = 0,
    read_stage: u8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
    violations: u8 = 0,
    chunks_run: u8 = 0,
    rollback_calls: u8 = 0,
    rollback_parent_bytes: usize = 0,
    fallback_failed: bool = false,
    flushed: u8 = 0,
    saw_megapage: bool = false,
    saw_ro_batch: bool = false,
    saw_fallback: bool = false,
};

var st: MockState = .{};

fn specOverlapsOwnRam(ram: aperture.RamWindow, s: usize, e: usize) bool {
    if (ram.range_size == 0) return false;
    const raw_end = ram.base_gpa +| ram.range_size;
    const own_end: usize = if (ram.base_hpa != 0)
        raw_end
    else
        @min(raw_end, sbi.DIOSIX_CHILD_MEM_BASE);
    return s < own_end and e > ram.base_gpa;
}

fn specParentAperture(ram: aperture.RamWindow, p: usize, sz: usize) bool {
    if (sz == 0 or sz > sbi.MAX_FOREIGN_MAP_SIZE_BYTES or
        (sz % PAGE_SIZE) != 0 or (p % PAGE_SIZE) != 0) return false;
    const pe = std.math.add(usize, p, sz) catch return false;
    const ae = sbi.DIOSIX_CHILD_MEM_BASE + sbi.DIOSIX_CHILD_MEM_MAX_SIZE;
    return pe <= sv39x4.MAX_GPA and p >= sbi.DIOSIX_CHILD_MEM_BASE and
        pe <= ae and !specOverlapsOwnRam(ram, p, pe);
}

fn specChildRange(ram: aperture.RamWindow, c: usize, sz: usize) bool {
    if (sz == 0 or (sz % PAGE_SIZE) != 0 or (c % PAGE_SIZE) != 0) return false;
    const ce = std.math.add(usize, c, sz) catch return false;
    const re = std.math.add(usize, ram.base_gpa, ram.range_size) catch
        ram.base_gpa;
    return ce <= sv39x4.MAX_GPA and c >= ram.base_gpa and ce <= re;
}

fn specMapFlags(flags: u64) bool {
    const F = iface.MapChildMemFlags;
    return (flags & ~F.VALID_MASK) == 0 and
        !((flags & F.READ_ONLY_NO_ALLOC) != 0 and (flags & F.WRITE) != 0);
}

fn checkCurCoords(p: u8, c: u8, cur_p: usize, cur_c: usize) void {
    ziguard.assert(
        p == 1 and c == 2 and
            cur_p == st.margs.parent_gpa + st.live_parent_bytes and
            cur_c == st.margs.child_gpa + st.live_parent_bytes,
        "INV-CMM-004: forwarded cur_p/cur_c match exact progress offset",
    );
}

const MockOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn ramWindow(g: u8) aperture.RamWindow {
        return if (g == 1) st.p_ram else st.c_ram;
    }
    pub fn gateRef(g: u8) gate.GateRef {
        ziguard.assert(g == 1, "INV-CMM-001: gate owned by parent");
        return st.gate_st.ref();
    }
    pub fn serviceLocalStage2Shootdown() void {}
    pub fn enforceMapContainment(g: u8) bool {
        ziguard.assert(g == 1, "INV-CMM-001: containment checked on parent");
        return st.containment_ok;
    }
    pub fn readMapArgs(g: u8, a0: usize) !iface.MapChildMemArgs {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-CMM-001: MapChildMemArgs read on parent at exact a0",
        );
        if (st.fail_read) return error.Fault;
        return st.margs;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid == st.margs.child_id,
            "INV-CMM-001: acquireGuestByCid forwards exact child_id",
        );
        if (!st.child_exists) return null;
        st.refs += 1;
        return 2;
    }
    pub fn releaseRef(c: u8) void {
        ziguard.assert(c == 2 and st.refs == 1, "INV-CMM-001: balanced ref");
        st.refs -= 1;
    }
    pub fn isDirectChild(p: u8, c: u8) bool {
        ziguard.assert(p == 1 and c == 2 and st.refs == 1, "INV-CMM-001: ref");
        return st.direct_child;
    }
    pub fn isSealingInProgress() bool {
        st.read_stage = 1;
        return if (st.block_checks == 0) st.sealing_pre else st.sealing_post;
    }
    pub fn loadConfidentialLocking(c: u8) bool {
        ziguard.assert(
            c == 2 and st.read_stage == 1,
            "INV-CMM-002: RVWMO reverse-barrier order (sealing -> locking)",
        );
        st.read_stage = 2;
        return if (st.block_checks == 0)
            st.conf_locking_pre
        else
            st.conf_locking_post;
    }
    pub fn isChildConfidentialLocked(c: u8) bool {
        ziguard.assert(
            c == 2 and st.read_stage == 2,
            "INV-CMM-002: RVWMO reverse-barrier order (barriers -> locked)",
        );
        st.read_stage = 3;
        return if (st.block_checks == 0)
            st.conf_locked_pre
        else
            st.conf_locked_post;
    }
    pub fn isProtectedRole(c: u8) bool {
        ziguard.assert(c == 2 and st.read_stage == 3, "INV-CMM-002: order");
        st.read_stage = 0;
        st.block_checks += 1;
        return st.protected_role;
    }
    pub fn recordViolation(g: u8, fid: usize, cid: usize) void {
        ziguard.assert(
            g == 1 and fid == iface.DIOSIX.MAP_CHILD_MEM and
                cid == st.margs.child_id,
            "INV-CMM-001: violation forwards MAP_CHILD_MEM & exact cid",
        );
        st.violations += 1;
    }
    pub fn getSharedZeroPage() !usize {
        if (st.fail_zero_page) return error.OutOfMemory;
        return 0x8000_2000;
    }
    pub fn bothHPaging(p: u8, c: u8) bool {
        ziguard.assert(p == 1 and c == 2, "INV-CMM-003: bothHPaging args");
        return st.both_h_paging;
    }
    pub fn allocBits(g: u8, words: usize) ![]u64 {
        ziguard.assert(g == 1 and words > 0, "INV-CMM-003: allocBits");
        if (st.fail_alloc_bits) return error.OutOfMemory;
        st.live_allocs += 1;
        return st.bits_storage[0..@min(words, st.bits_storage.len)];
    }
    pub fn freeBits(g: u8, _: []u64) void {
        ziguard.assert(g == 1 and st.live_allocs == 1, "INV-CMM-003: freeBits");
        st.live_allocs -= 1;
    }
    fn evalErr(e: ChunkErr) anyerror!void {
        return switch (e) {
            .none => {},
            .failed => error.Failed,
            .denied => error.AccessDenied,
            .invalid_param => error.InvalidParam,
        };
    }
    fn chunkN(rem: usize) usize {
        return if (st.chunks_run == 0 and st.split_two_chunks and rem > 1)
            1
        else
            rem;
    }
    pub fn mapBatch4kReadOnlyNoAlloc(
        p: u8,
        c: u8,
        cur_p: usize,
        cur_c: usize,
        rem_pages: usize,
        parent_rwx: u64,
        zero_hpa: usize,
    ) !usize {
        checkCurCoords(p, c, cur_p, cur_c);
        ziguard.assert(
            rem_pages == (st.margs.size - st.live_parent_bytes) / PAGE_SIZE and
                zero_hpa == 0x8000_2000 and
                parent_rwx == sv39x4.PTEFlags.leaf_ro_user,
            "INV-CMM-004: RO_NO_ALLOC enforces exact RO PTE & rem_pages",
        );
        st.saw_ro_batch = true;
        const e = if (st.chunks_run == 0) st.chunk0_err else st.chunk1_err;
        st.chunks_run += 1;
        try evalErr(e);
        const n = chunkN(rem_pages);
        st.live_parent_bytes += n * PAGE_SIZE;
        return n;
    }
    pub fn tryMapMegapageChunk(
        p: u8,
        c: u8,
        cur_p: usize,
        cur_c: usize,
        parent_rwx: u64,
        child_rwx: u64,
        page_idx: usize,
        _: []u64,
    ) bool {
        checkCurCoords(p, c, cur_p, cur_c);
        ziguard.assert(
            (cur_p % sv39x4.MEGAPAGE_SIZE) == 0 and
                (cur_c % sv39x4.MEGAPAGE_SIZE) == 0 and
                parent_rwx == sv39x4.PTEFlags.leaf_rw_user and
                child_rwx == sv39x4.PTEFlags.leaf_rwx_user and
                page_idx == st.live_parent_bytes / PAGE_SIZE,
            "INV-CMM-004: megapage chunk forwards aligned GPAs/RWX/page_idx",
        );
        if (!st.megapage_ok or st.chunks_run > 0) return false;
        st.saw_megapage = true;
        st.chunks_run += 1;
        st.live_parent_bytes += sv39x4.MEGAPAGE_SIZE;
        return true;
    }
    pub fn mapBatch4kSlice(
        p: u8,
        c: u8,
        cur_p: usize,
        cur_c: usize,
        rem_pages: usize,
        parent_rwx: u64,
        child_rwx: u64,
        page_idx: usize,
        _: []u64,
    ) !usize {
        checkCurCoords(p, c, cur_p, cur_c);
        ziguard.assert(
            rem_pages == (st.margs.size - st.live_parent_bytes) / PAGE_SIZE and
                parent_rwx == sv39x4.PTEFlags.leaf_rw_user and
                child_rwx == sv39x4.PTEFlags.leaf_rwx_user and
                page_idx == st.live_parent_bytes / PAGE_SIZE,
            "INV-CMM-004: mapBatch4kSlice forwards exact RWX/rem/page_idx",
        );
        const e = if (st.chunks_run == 0) st.chunk0_err else st.chunk1_err;
        st.chunks_run += 1;
        try evalErr(e);
        const n = chunkN(rem_pages);
        st.live_parent_bytes += n * PAGE_SIZE;
        return n;
    }
    pub fn mapFallbackSinglePage(
        p: u8,
        c: u8,
        cur_p: usize,
        cur_c: usize,
        p_rwx: u64,
        c_rwx: u64,
        ro: bool,
        zero_hpa: usize,
        page_idx: usize,
        _: []u64,
    ) ?isize {
        checkCurCoords(p, c, cur_p, cur_c);
        const exp_ro =
            (st.margs.flags & iface.MapChildMemFlags.READ_ONLY_NO_ALLOC) != 0;
        const exp_p_rwx = if (exp_ro)
            sv39x4.PTEFlags.leaf_ro_user
        else
            sv39x4.PTEFlags.leaf_rw_user;
        const exp_zero: usize = if (exp_ro) 0x8000_2000 else 0;
        ziguard.assert(
            ro == exp_ro and p_rwx == exp_p_rwx and
                c_rwx == sv39x4.PTEFlags.leaf_rwx_user and
                zero_hpa == exp_zero and
                page_idx == st.live_parent_bytes / PAGE_SIZE,
            "INV-CMM-004: fallback forwards exact RWX/ro/zero_hpa/page_idx",
        );
        st.saw_fallback = true;
        const e = if (st.chunks_run == 0) st.chunk0_err else st.chunk1_err;
        st.chunks_run += 1;
        if (e == .none) {
            st.live_parent_bytes += PAGE_SIZE;
            return null;
        }
        st.fallback_failed = true;
        return switch (e) {
            .none => unreachable,
            .failed => sbi.SBI_ERR_FAILED,
            .denied => sbi.SBI_ERR_DENIED,
            .invalid_param => sbi.SBI_ERR_INVALID_PARAM,
        };
    }
    pub fn rollbackChildMap(
        p: u8,
        c: u8,
        p_gpa: usize,
        mapped: usize,
        c_gpa: usize,
        child_limit_pages: usize,
        _: []const u64,
    ) void {
        const exp_limit = (st.live_parent_bytes / PAGE_SIZE) +
            @as(usize, @intFromBool(st.fallback_failed));
        ziguard.assert(
            p == 1 and c == 2 and p_gpa == st.margs.parent_gpa and
                c_gpa == st.margs.child_gpa and
                mapped == st.live_parent_bytes and
                child_limit_pages == exp_limit,
            "INV-CMM-005: rollback unmaps exact GPAs, bytes, and limit pages",
        );
        st.rollback_calls += 1;
        st.rollback_parent_bytes = mapped;
        st.live_parent_bytes = 0;
    }
    pub fn flushMappedVmids(p: u8, c: u8) void {
        ziguard.assert(p == 1 and c == 2, "INV-CMM-005: flush args");
        st.flushed += 1;
    }
    pub fn addActiveForeignMaps(_: u8, n: usize) void {
        st.active_foreign_maps +|= n;
    }
    pub fn addChildForeignMappedPages(_: u8, n: usize) void {
        st.child_mapped_pages +|= n;
    }
};

fn anyWindow() aperture.RamWindow {
    return .{
        .base_gpa = ziguard.any(usize),
        .range_size = ziguard.any(usize),
        .base_hpa = ziguard.any(usize),
    };
}

pub export fn proof_child_mem_map_unmap_and_revoke() void {
    var args_use = iface.MapChildMemArgs{
        .child_id = ziguard.any(u64),
        .child_gpa = ziguard.any(u64),
        .parent_gpa = ziguard.any(u64),
        .size = ziguard.any(u64),
        .flags = ziguard.any(u64),
    };
    const m_a0 = ziguard.any(usize);
    const p_ram = anyWindow();
    const c_ram = anyWindow();
    const both_h = ziguard.any(bool);
    if (!both_h and args_use.size > 2 * PAGE_SIZE) {
        args_use.size = 2 * PAGE_SIZE;
    }
    st = .{
        .containment_ok = ziguard.any(bool),
        .fail_read = ziguard.any(bool),
        .expected_a0 = m_a0,
        .margs = args_use,
        .p_ram = p_ram,
        .c_ram = c_ram,
        .child_exists = ziguard.any(bool),
        .direct_child = ziguard.any(bool),
        .sealing_pre = ziguard.any(bool),
        .conf_locking_pre = ziguard.any(bool),
        .conf_locked_pre = ziguard.any(bool),
        .protected_role = ziguard.any(bool),
        .sealing_post = ziguard.any(bool),
        .conf_locking_post = ziguard.any(bool),
        .conf_locked_post = ziguard.any(bool),
        .fail_zero_page = ziguard.any(bool),
        .fail_alloc_bits = ziguard.any(bool),
        .both_h_paging = both_h,
        .megapage_ok = ziguard.any(bool),
        .split_two_chunks = ziguard.any(bool),
        .chunk0_err = ziguard.any(ChunkErr),
        .chunk1_err = ziguard.any(ChunkErr),
    };
    child_mem.handleMapChildMemWith(MockOps, 1, 1, 1, m_a0);
    ziguard.assert(
        st.refs == 0 and st.live_allocs == 0 and st.replied and
            st.gate_st.ref().inFlightCount() == 0 and
            !st.gate_st.ref().revokePending(),
        "INV-CMM-001: MAP_CHILD_MEM balances refs, allocs, and Dekker gate",
    );
    const pre_blk = gate.isBlocked(
        st.conf_locked_pre,
        st.conf_locking_pre,
        st.protected_role,
        st.sealing_pre,
    );
    const post_blk = gate.isBlocked(
        st.conf_locked_post,
        st.conf_locking_post,
        st.protected_role,
        st.sealing_post,
    );
    const ap_ok = specParentAperture(p_ram, args_use.parent_gpa, args_use.size);
    const ch_ok = specChildRange(c_ram, args_use.child_gpa, args_use.size);
    const fl_ok = specMapFlags(args_use.flags);
    if (st.reply_err != sbi.SBI_SUCCESS) {
        ziguard.assert(
            st.live_parent_bytes == 0 and st.active_foreign_maps == 0 and
                st.child_mapped_pages == 0 and st.flushed == 0,
            "INV-CMM-005: failed MAP_CHILD_MEM leaves zero live bytes/counts",
        );
    } else {
        const np = args_use.size / PAGE_SIZE;
        ziguard.assert(
            !pre_blk and !post_blk and st.containment_ok and !st.fail_read and
                st.child_exists and st.direct_child and ap_ok and ch_ok and
                fl_ok and args_use.child_id >= guest.CID_FIRST_CHILD and
                st.reply_val == args_use.size and st.flushed == 1 and
                st.active_foreign_maps == np and st.child_mapped_pages == np and
                st.live_parent_bytes == args_use.size,
            "INV-CMM-005: MAP_CHILD_MEM enforces aperture/range/flags/gates",
        );
    }
    ziguard.cover(st.reply_err == sbi.SBI_SUCCESS and st.saw_ro_batch);
    ziguard.cover(st.reply_err == sbi.SBI_SUCCESS and st.saw_megapage);
    ziguard.cover(st.reply_err == sbi.SBI_SUCCESS and st.saw_fallback);
    ziguard.cover(st.fallback_failed and st.rollback_calls == 1);
    ziguard.cover(st.rollback_calls == 1 and st.rollback_parent_bytes > 0 and
        st.reply_err == sbi.SBI_ERR_DENIED and post_blk);
}
