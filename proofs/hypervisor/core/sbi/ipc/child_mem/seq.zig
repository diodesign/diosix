// Multi-step foreign-map map/unmap/revoke lifecycle proof
// (`hypervisor/core/sbi/ipc/child_mem.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const child_mem = hv.sbi_child_mem;
const aperture = hv.child_mem_aperture;
const gate = hv.child_mem_gate;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const SeqState = struct {
    p_ram: aperture.RamWindow = .{
        .base_gpa = 0x8000_0000,
        .range_size = 0x4000_0000,
        .base_hpa = 0x8000_0000,
    },
    c_ram: aperture.RamWindow = .{
        .base_gpa = 0xe000_0000,
        .range_size = 0x0010_0000,
        .base_hpa = 0,
    },
    margs: iface.MapChildMemArgs = .{
        .child_id = 0,
        .child_gpa = 0,
        .parent_gpa = 0,
        .size = 0,
        .flags = 0,
    },
    uargs: iface.UnmapChildMemArgs = .{ .parent_gpa = 0, .size = 0 },
    sealing: bool = false,
    conf_locking: bool = false,
    conf_locked: bool = false,
    protected_role: bool = false,
    fail_map: bool = false,
    fail_unmap: bool = false,
    gate_st: gate.Gate = .{},
    active_foreign_maps: usize = 0,
    child_mapped_pages: usize = 0,
    live_parent_bytes: usize = 0,
    call_mapped_bytes: usize = 0,
    bits_storage: [1]u64 = .{0},
    refs: i8 = 0,
    live_allocs: i8 = 0,
    rollback_calls: u8 = 0,
    reply_err: isize = 0,
};

var st: SeqState = .{};

const SeqOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, _: usize) void {
        st.reply_err = err;
    }
    pub fn ramWindow(g: u8) aperture.RamWindow {
        return if (g == 1) st.p_ram else st.c_ram;
    }
    pub fn gateRef(_: u8) gate.GateRef {
        return st.gate_st.ref();
    }
    pub fn serviceLocalStage2Shootdown() void {}
    pub fn enforceMapContainment(_: u8) bool {
        return true;
    }
    pub fn readMapArgs(_: u8, _: usize) !iface.MapChildMemArgs {
        return st.margs;
    }
    pub fn readUnmapArgs(_: u8, _: usize) !iface.UnmapChildMemArgs {
        return st.uargs;
    }
    pub fn acquireGuestByCid(_: u8, _: usize) ?u8 {
        st.refs += 1;
        return 2;
    }
    pub fn releaseRef(_: u8) void {
        st.refs -= 1;
    }
    pub fn isDirectChild(_: u8, _: u8) bool {
        return true;
    }
    pub fn isSealingInProgress() bool {
        return st.sealing;
    }
    pub fn loadConfidentialLocking(_: u8) bool {
        return st.conf_locking;
    }
    pub fn isChildConfidentialLocked(_: u8) bool {
        return st.conf_locked;
    }
    pub fn isProtectedRole(_: u8) bool {
        return st.protected_role;
    }
    pub fn recordViolation(_: u8, _: usize, _: usize) void {}
    pub fn getSharedZeroPage() !usize {
        return 0x8000_2000;
    }
    pub fn bothHPaging(_: u8, _: u8) bool {
        return true;
    }
    pub fn allocBits(_: u8, _: usize) ![]u64 {
        st.live_allocs += 1;
        return &st.bits_storage;
    }
    pub fn freeBits(_: u8, _: []u64) void {
        st.live_allocs -= 1;
    }
    pub fn mapBatch4kReadOnlyNoAlloc(
        _: u8,
        _: u8,
        _: usize,
        _: usize,
        rem: usize,
        _: u64,
        _: usize,
    ) anyerror!usize {
        if (st.fail_map) return error.Failed;
        st.live_parent_bytes += rem * aperture.PAGE_SIZE;
        st.call_mapped_bytes += rem * aperture.PAGE_SIZE;
        return rem;
    }
    pub fn tryMapMegapageChunk(
        _: u8,
        _: u8,
        _: usize,
        _: usize,
        _: u64,
        _: u64,
        _: usize,
        _: []u64,
    ) bool {
        return false;
    }
    pub fn mapBatch4kSlice(
        _: u8,
        _: u8,
        _: usize,
        _: usize,
        rem: usize,
        _: u64,
        _: u64,
        _: usize,
        _: []u64,
    ) anyerror!usize {
        if (st.fail_map) return error.Failed;
        st.live_parent_bytes += rem * aperture.PAGE_SIZE;
        st.call_mapped_bytes += rem * aperture.PAGE_SIZE;
        return rem;
    }
    pub fn mapFallbackSinglePage(
        _: u8,
        _: u8,
        _: usize,
        _: usize,
        _: u64,
        _: u64,
        _: bool,
        _: usize,
        _: usize,
        _: []u64,
    ) ?isize {
        return sbi.SBI_ERR_FAILED;
    }
    pub fn rollbackChildMap(
        _: u8,
        _: u8,
        _: usize,
        mapped: usize,
        _: usize,
        _: usize,
        _: []const u64,
    ) void {
        ziguard.assert(
            mapped == st.call_mapped_bytes,
            "INV-CMM-010: multi-step rollback unmaps exact current-call bytes",
        );
        st.rollback_calls += 1;
        st.live_parent_bytes -= mapped;
        st.call_mapped_bytes = 0;
    }
    pub fn flushMappedVmids(_: u8, _: u8) void {}
    pub fn loadActiveForeignMaps(_: u8) usize {
        return st.active_foreign_maps;
    }
    pub fn storeActiveForeignMaps(_: u8, v: usize) void {
        st.active_foreign_maps = v;
    }
    pub fn addActiveForeignMaps(_: u8, n: usize) void {
        st.active_foreign_maps +|= n;
    }
    pub fn subActiveForeignMapsSaturating(_: u8, n: usize) void {
        st.active_foreign_maps -|= n;
    }
    pub fn loadChildForeignMappedPages(_: u8) usize {
        return st.child_mapped_pages;
    }
    pub fn storeChildForeignMappedPages(_: u8, v: usize) void {
        st.child_mapped_pages = v;
    }
    pub fn addChildForeignMappedPages(_: u8, n: usize) void {
        st.child_mapped_pages +|= n;
    }
    pub fn unmapParentAperture(_: u8, _: usize, _: usize) void {
        st.live_parent_bytes = 0;
    }
    pub fn zeroAllChildrenForeignMappedPages(_: u8) void {
        st.child_mapped_pages = 0;
    }
    pub fn unmapForGuestChecked(_: u8, _: usize, sz: usize) !void {
        if (st.fail_unmap) return error.OutOfMemory;
        st.live_parent_bytes -|= sz;
    }
};

const StepOp = enum(u8) {
    map_rw,
    map_ro,
    unmap,
    seal_and_revoke,
    start_conf_and_revoke,
};

pub export fn proof_child_mem_multi_step_lifecycle() void {
    var locked_permanently = false;
    const is_prot = ziguard.any(bool);
    st = .{ .protected_role = is_prot };
    var saw_mapped = false;
    var saw_unmap = false;
    var saw_fail_rollback = false;
    var saw_revoked = false;
    var saw_blocked_after_revoke = false;

    for (0..4) |_| {
        const op = ziguard.any(StepOp);
        const sz = ziguard.anyRange(usize, 1, 2) * aperture.PAGE_SIZE;
        st.call_mapped_bytes = 0;
        st.fail_map = ziguard.any(bool);

        switch (op) {
            .map_rw, .map_ro => {
                st.margs = .{
                    .child_id = guest.CID_FIRST_CHILD,
                    .child_gpa = st.c_ram.base_gpa,
                    .parent_gpa = aperture.DIOSIX_CHILD_MEM_BASE,
                    .size = sz,
                    .flags = if (op == .map_ro)
                        iface.MapChildMemFlags.READ_ONLY_NO_ALLOC
                    else
                        iface.MapChildMemFlags.WRITE,
                };
                child_mem.handleMapChildMemWith(SeqOps, 1, 1, 1, 0x8000_0000);
                if (st.reply_err == sbi.SBI_SUCCESS) saw_mapped = true;
                if (st.fail_map and st.rollback_calls > 0) {
                    saw_fail_rollback = true;
                }
                if (locked_permanently) {
                    ziguard.assert(
                        st.reply_err == sbi.SBI_ERR_DENIED,
                        "INV-CMM-010: locked child denies all future maps",
                    );
                    saw_blocked_after_revoke = true;
                }
            },
            .unmap => {
                st.uargs = .{
                    .parent_gpa = aperture.DIOSIX_CHILD_MEM_BASE,
                    .size = sz,
                };
                st.fail_unmap = ziguard.any(bool);
                child_mem.handleUnmapChildMemWith(SeqOps, 1, 1, 1, 0x8000_0000);
                if (st.reply_err == sbi.SBI_SUCCESS) saw_unmap = true;
            },
            .seal_and_revoke => {
                st.sealing = true;
                child_mem.revokeParentForeignMapsWith(SeqOps, 1, null);
                if (is_prot) {
                    st.conf_locked = true;
                    locked_permanently = true;
                    saw_revoked = true;
                }
                st.sealing = false;
            },
            .start_conf_and_revoke => {
                st.conf_locking = true;
                child_mem.revokeParentForeignMapsWith(SeqOps, 1, 2);
                st.conf_locked = true;
                locked_permanently = true;
                saw_revoked = true;
            },
        }
        ziguard.assert(
            st.refs == 0 and st.live_allocs == 0 and
                st.gate_st.ref().inFlightCount() == 0 and
                !st.gate_st.ref().revokePending(),
            "INV-CMM-010: multi-step resource and Dekker invariants",
        );
        if (locked_permanently) {
            ziguard.assert(
                st.live_parent_bytes == 0 and st.active_foreign_maps == 0 and
                    st.child_mapped_pages == 0,
                "INV-CMM-010: zero live foreign maps after seal/conf revoke",
            );
        }
    }
    ziguard.cover(saw_mapped and saw_revoked and saw_blocked_after_revoke);
    ziguard.cover(saw_mapped and saw_unmap);
    ziguard.cover(saw_fail_rollback);
}
