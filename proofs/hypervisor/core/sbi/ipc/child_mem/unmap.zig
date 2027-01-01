// Formal verification proof for `UNMAP_CHILD_MEM` and
// `revokeParentForeignMaps` (`hypervisor/core/sbi/ipc/child_mem.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sv39x4 = hv.sv39x4;
const sbi = hv.sbi;
const child_mem = hv.sbi_child_mem;
const aperture = hv.child_mem_aperture;
const gate = hv.child_mem_gate;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE: usize = 0x1000;

const MockState = struct {
    fail_read: bool = false,
    expected_a0: usize = 0,
    fail_unmap: bool = false,
    uargs: iface.UnmapChildMemArgs = .{ .parent_gpa = 0, .size = 0 },
    p_ram: aperture.RamWindow = std.mem.zeroes(aperture.RamWindow),
    gate_st: gate.Gate = .{},
    active_foreign_maps: usize = 0,
    child_mapped_pages: usize = 0,
    sibling_mapped_pages: usize = 0,
    live_parent_bytes: usize = 0,
    replied: bool = false,
    reply_err: isize = 0,
    unmap_aperture_calls: u8 = 0,
    unmap_aperture_base: usize = 0,
    unmap_aperture_size: usize = 0,
    zero_all_children_calls: u8 = 0,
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

const MockOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, _: usize) void {
        st.replied = true;
        st.reply_err = err;
    }
    pub fn ramWindow(g: u8) aperture.RamWindow {
        ziguard.assert(g == 1, "INV-CMM-006: ramWindow on parent");
        return st.p_ram;
    }
    pub fn gateRef(g: u8) gate.GateRef {
        ziguard.assert(g == 1, "INV-CMM-006: gate owned by parent");
        return st.gate_st.ref();
    }
    pub fn serviceLocalStage2Shootdown() void {}
    pub fn readUnmapArgs(g: u8, a0: usize) !iface.UnmapChildMemArgs {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-CMM-006: UnmapChildMemArgs read on parent at exact a0",
        );
        if (st.fail_read) return error.Fault;
        return st.uargs;
    }
    pub fn unmapForGuestChecked(g: u8, p_gpa: usize, sz: usize) !void {
        ziguard.assert(
            g == 1 and p_gpa == st.uargs.parent_gpa and sz == st.uargs.size,
            "INV-CMM-006: unmapForGuestChecked forwards exact p_gpa & size",
        );
        if (st.fail_unmap) return error.OutOfMemory;
        st.live_parent_bytes -|= sz;
    }
    pub fn loadActiveForeignMaps(_: u8) usize {
        return st.active_foreign_maps;
    }
    pub fn storeActiveForeignMaps(_: u8, v: usize) void {
        st.active_foreign_maps = v;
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
    pub fn unmapParentAperture(_: u8, base: usize, sz: usize) void {
        st.unmap_aperture_calls += 1;
        st.unmap_aperture_base = base;
        st.unmap_aperture_size = sz;
        st.live_parent_bytes = 0;
    }
    pub fn zeroAllChildrenForeignMappedPages(_: u8) void {
        st.zero_all_children_calls += 1;
        st.child_mapped_pages = 0;
        st.sibling_mapped_pages = 0;
    }
};

pub export fn proof_child_mem_unmap_and_revoke() void {
    const p_ram = aperture.RamWindow{
        .base_gpa = ziguard.any(usize),
        .range_size = ziguard.any(usize),
        .base_hpa = ziguard.any(usize),
    };
    const init_act = ziguard.any(usize);
    const u_a0 = ziguard.any(usize);
    const uargs = iface.UnmapChildMemArgs{
        .parent_gpa = ziguard.any(u64),
        .size = ziguard.any(u64),
    };
    const u_read_fail = ziguard.any(bool);
    const u_unmap_fail = ziguard.any(bool);
    st = .{
        .fail_read = u_read_fail,
        .expected_a0 = u_a0,
        .fail_unmap = u_unmap_fail,
        .uargs = uargs,
        .p_ram = p_ram,
        .active_foreign_maps = init_act,
    };
    child_mem.handleUnmapChildMemWith(MockOps, 1, 1, 1, u_a0);
    ziguard.assert(
        st.replied and st.gate_st.ref().inFlightCount() == 0,
        "INV-CMM-006: UNMAP_CHILD_MEM balances gate and replies",
    );
    const u_ok = !u_read_fail and !u_unmap_fail and
        specParentAperture(p_ram, uargs.parent_gpa, uargs.size);
    ziguard.assert(
        (st.reply_err == sbi.SBI_SUCCESS) == u_ok and
            st.active_foreign_maps == (if (u_ok)
                (init_act -| (uargs.size / PAGE_SIZE))
            else
                init_act),
        "INV-CMM-006: UNMAP_CHILD_MEM enforces independent aperture spec",
    );

    const has_t = ziguard.any(bool);
    const r_act = ziguard.any(usize);
    const r_ch = ziguard.any(usize);
    st = .{
        .active_foreign_maps = r_act,
        .child_mapped_pages = r_ch,
        .sibling_mapped_pages = ziguard.any(usize),
        .live_parent_bytes = if (r_act > 0 or r_ch > 0) PAGE_SIZE else 0,
    };
    child_mem.revokeParentForeignMapsWith(
        MockOps,
        1,
        if (has_t) @as(?u8, 2) else null,
    );
    const sweep = r_act > 0 or (if (has_t) r_ch > 0 else true);
    ziguard.assert(
        !st.gate_st.ref().revokePending() and
            st.active_foreign_maps == 0 and st.child_mapped_pages == 0 and
            st.unmap_aperture_calls == (if (sweep) @as(u8, 1) else 0),
        "INV-CMM-006: revoke releases barrier and sweeps iff maps may exist",
    );
    if (sweep) {
        ziguard.assert(
            st.unmap_aperture_base == sbi.DIOSIX_CHILD_MEM_BASE and
                st.unmap_aperture_size == sbi.DIOSIX_CHILD_MEM_MAX_SIZE and
                st.sibling_mapped_pages == 0 and st.live_parent_bytes == 0 and
                st.zero_all_children_calls == 1,
            "INV-CMM-006: revoke sweeps full 256 MiB aperture and all children",
        );
    }
    ziguard.cover(u_ok);
    ziguard.cover(sweep and has_t);
    ziguard.cover(!sweep and has_t);
    ziguard.cover(!has_t);
}
