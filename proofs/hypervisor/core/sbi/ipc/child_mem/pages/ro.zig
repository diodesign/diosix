// Formal verification proofs for RO-no-alloc batch, fallback mapping,
// coalesced rollback, and VMID TLB flush (`pages.zig` & `pages/batch.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const sv39x4 = hv.sv39x4;
const sbi = hv.sbi;
const pages = hv.sbi_child_mem_pages;
const batch = pages.batch;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE: usize = 0x1000;
const RAM_BASE: usize = 0x8000_0000;
const BELOW_RAM_HPA: usize = 0x4000_0000;
const HV_HPA: usize = 0x8020_0000;
const UART_HPA: usize = 0x8040_0000;
const MMIO_HPA: usize = 0x9000_0000;
const POOL_SLOTS: usize = 6;
const ZERO_HPA: usize = RAM_BASE + 5 * PAGE_SIZE;

const HpaKind = enum(u8) { ram, zero, below_ram, mmio, hv, uart };

fn kindToHpa(k: HpaKind, slot: usize) usize {
    return switch (k) {
        .ram => RAM_BASE + slot * PAGE_SIZE,
        .zero => 0,
        .below_ram => BELOW_RAM_HPA,
        .mmio => MMIO_HPA,
        .hv => HV_HPA,
        .uart => UART_HPA,
    };
}

fn kindSafeFor(k: HpaKind, trusted: bool) bool {
    return switch (k) {
        .ram => true,
        .zero, .hv, .uart => false,
        .below_ram, .mmio => trusted,
    };
}

const MockState = struct {
    p_trusted: bool = false,
    c_trusted: bool = false,
    p_locked: bool = false,
    c_locked: bool = false,
    parent_l0: [4]sv39x4.PTE = @splat(0),
    child_l0: [4]sv39x4.PTE = @splat(0),
    walk_mode: u8 = 0,
    l1_leaf: sv39x4.PTE = 0,
    refs: [POOL_SLOTS]i16 = @splat(1),
    alloc_hpa: usize = RAM_BASE + 2 * PAGE_SIZE,
    alloc_calls: u8 = 0,
    quota_used: i16 = 0,
    quota_max: i16 = 16,
    fb_ro: bool = false,
    fb_trans_mode: u8 = 0,
    fb_trans_hpa: usize = RAM_BASE,
    fb_exp_p_hpa: usize = RAM_BASE,
    fb_exp_p_rwx: u64 = sv39x4.PTEFlags.leaf_ro_user,
    fb_child_map_fail: bool = false,
    fb_parent_map_fail: bool = false,
    fb_parent_mapped: u8 = 0,
    has_h: bool = true,
    g_vmid: u16 = 1,
    c_vmid: u16 = 2,
    vmid_max: u16 = 16,
    sfence_cnt: u8 = 0,
    hfence_all_cnt: u8 = 0,
    hfence_vmid_cnt: u8 = 0,
    hfence_vmids: [2]u16 = @splat(0),
    unmap_parent_bytes: usize = 0,
    unmap_child_mask: u8 = 0,
    unmap_child_runs: u8 = 0,
    tlb_inv_cnt: u8 = 0,
};

var ps: MockState = .{};

fn hpaSlot(hpa: usize) ?usize {
    if (hpa < RAM_BASE) return null;
    const off = hpa - RAM_BASE;
    if ((off % PAGE_SIZE) != 0) return null;
    const idx = off / PAGE_SIZE;
    return if (idx < POOL_SLOTS) idx else null;
}

fn countSlotPtes(table: []const sv39x4.PTE, slot: usize) i16 {
    const hpa = RAM_BASE + slot * PAGE_SIZE;
    var n: i16 = 0;
    for (table) |pte| {
        if ((pte & sv39x4.PTEFlags.valid) != 0 and
            sv39x4.pteToHpa(pte) == hpa) n += 1;
    }
    return n;
}

const MockOps = struct {
    pub const GuestPtr = u8;
    pub const PtPtr = u8;
    pub const PtConstPtr = u8;
    pub const LockState = u8;

    pub fn lockSpace(g: u8) u8 {
        if (g == 1) {
            ziguard.assert(!ps.p_locked and !ps.c_locked, "INV-PGS-005: p_lk");
            ps.p_locked = true;
            return 1;
        }
        ziguard.assert(
            g == 2 and ps.p_locked and !ps.c_locked,
            "INV-PGS-005: child lock",
        );
        ps.c_locked = true;
        return 2;
    }
    pub fn unlockSpace(g: u8, s: u8) void {
        if (g == 2) {
            ziguard.assert(s == 2 and ps.c_locked, "INV-PGS-005: c_unlk");
            ps.c_locked = false;
        } else {
            ziguard.assert(
                g == 1 and s == 1 and ps.p_locked and !ps.c_locked,
                "INV-PGS-005: parent unlock",
            );
            ps.p_locked = false;
        }
    }
    pub fn paging(g: u8) ?u8 {
        return g;
    }
    pub fn ensureLevel0Table(pt: u8, _: usize) ![*]sv39x4.PTE {
        return if (pt == 1) &ps.parent_l0 else &ps.child_l0;
    }
    pub fn isStaticRootHpa(_: u8, _: usize) bool {
        return false;
    }
    pub fn lookupChildL1(pt: u8, _: usize) batch.ChildL1Walk {
        ziguard.assert(pt == 2, "INV-PGS-005: lookupChildL1 on child");
        return switch (ps.walk_mode) {
            1 => .{ .child_l0 = &ps.child_l0 },
            2 => .{ .l1_leaf = ps.l1_leaf },
            else => .{},
        };
    }
    pub fn isTrusted(g: u8) bool {
        return if (g == 1) ps.p_trusted else ps.c_trusted;
    }
    pub fn getRamBase() usize {
        return RAM_BASE;
    }
    pub fn isManagedRamPage(hpa: usize) bool {
        return hpaSlot(hpa) != null;
    }
    pub fn isHypervisorMemory(hpa: usize, _: usize) bool {
        return hpa >= HV_HPA and hpa < HV_HPA + sv39x4.MEGAPAGE_SIZE;
    }
    pub fn isHostUart(hpa: usize, _: usize) bool {
        return hpa >= UART_HPA and hpa < UART_HPA + sv39x4.MEGAPAGE_SIZE;
    }
    pub fn isMmio(hpa: usize, _: usize) bool {
        return hpa >= MMIO_HPA and hpa < MMIO_HPA + sv39x4.MEGAPAGE_SIZE;
    }
    pub fn tryReserveRamQuota(c: u8, n: usize) bool {
        ziguard.assert(c == 2, "INV-PGS-005: quota on child");
        const ni: i16 = @intCast(@min(n, 1024));
        if (ps.quota_used + ni > ps.quota_max) return false;
        ps.quota_used += ni;
        return true;
    }
    pub fn releaseQuota(c: u8, n: usize) void {
        ziguard.assert(c == 2, "INV-PGS-006: quota release on child");
        const ni: i16 = @intCast(@min(n, 1024));
        ziguard.assert(ps.quota_used >= ni, "INV-PGS-006: no quota underflow");
        ps.quota_used -= ni;
    }
    pub fn allocPage() !usize {
        ps.alloc_calls += 1;
        if (hpaSlot(ps.alloc_hpa)) |s| ps.refs[s] += 1;
        return ps.alloc_hpa;
    }
    pub fn freePage(hpa: usize) void {
        if (hpaSlot(hpa)) |s| {
            ziguard.assert(ps.refs[s] > 0, "INV-PGS-005: no free underflow");
            ps.refs[s] -= 1;
        }
    }
    pub fn incrementPageRef(hpa: usize) void {
        if (hpaSlot(hpa)) |s| ps.refs[s] += 1;
    }
    pub fn decrementPageRef(hpa: usize) void {
        if (hpaSlot(hpa)) |s| {
            ziguard.assert(ps.refs[s] > 0, "INV-PGS-005: no decRef underflow");
            ps.refs[s] -= 1;
        }
    }
    pub fn translateGPA(g: u8, gpa: usize) !usize {
        ziguard.assert(g == 2 and gpa == 0xe000_0000, "INV-PGS-005: trans gpa");
        return switch (ps.fb_trans_mode) {
            0 => ps.fb_trans_hpa,
            1 => error.TranslationFailed,
            else => error.AccessDenied,
        };
    }
    pub fn translateGPAWritable(g: u8, gpa: usize) !usize {
        ziguard.assert(g == 2 and gpa == 0xe000_0000, "INV-PGS-005: transW");
        return switch (ps.fb_trans_mode) {
            0 => ps.fb_trans_hpa,
            1 => error.TranslationFailed,
            else => error.AccessDenied,
        };
    }
    pub fn mapGuestPage(g: u8, gpa: usize, hpa: usize, rwx: u64) !void {
        if (g == 2) {
            ziguard.assert(
                !ps.fb_ro and gpa == 0xe000_0000 and hpa == ps.alloc_hpa and
                    rwx == sv39x4.PTEFlags.leaf_rwx_user,
                "INV-PGS-005: child mapGuestPage forwards exact gpa/hpa/rwx",
            );
            if (ps.fb_child_map_fail) return error.OutOfMemory;
            return;
        }
        ziguard.assert(
            g == 1 and gpa == 0x2_0000_0000 and hpa == ps.fb_exp_p_hpa and
                rwx == ps.fb_exp_p_rwx and
                (!ps.fb_ro or (rwx & sv39x4.PTEFlags.write) == 0),
            "INV-PGS-005: parent mapGuestPage forwards exact gpa/hpa/RO rwx",
        );
        if (ps.fb_parent_map_fail) return error.OutOfMemory;
        ps.fb_parent_mapped += 1;
    }
    pub fn hasHExtension() bool {
        return ps.has_h;
    }
    pub fn vmid(g: u8) u16 {
        return if (g == 1) ps.g_vmid else ps.c_vmid;
    }
    pub fn getHgatpVmidMax() u16 {
        return ps.vmid_max;
    }
    pub fn sfenceVma() void {
        ps.sfence_cnt += 1;
    }
    pub fn hfenceGvma() void {
        ps.hfence_all_cnt += 1;
    }
    pub fn hfenceGvmaVmid(v: u16) void {
        if (ps.hfence_vmid_cnt < 2) ps.hfence_vmids[ps.hfence_vmid_cnt] = v;
        ps.hfence_vmid_cnt += 1;
    }
    pub fn unmapGuest(g: u8, gpa: usize, size: usize) void {
        if (g == 1) {
            ps.unmap_parent_bytes += size;
            return;
        }
        ziguard.assert(
            g == 2 and size > 0 and (size % PAGE_SIZE) == 0,
            "INV-PGS-006: aligned rollback",
        );
        const start = (gpa - RAM_BASE) / PAGE_SIZE;
        const count = size / PAGE_SIZE;
        ps.unmap_child_runs += 1;
        for (0..count) |k| {
            const bit: u8 = @as(u8, 1) << @intCast(start + k);
            ziguard.assert(
                (ps.unmap_child_mask & bit) == 0,
                "INV-PGS-006: no double unmap",
            );
            ps.unmap_child_mask |= bit;
        }
    }
    pub fn invalidateRemoteStage2Tlbs() void {
        ps.tlb_inv_cnt += 1;
    }
};

pub export fn proof_pages_ro_fallback_and_rollback() void {
    // Part A: `mapBatch4kReadOnlyNoAllocWith` across all HPA safety classes
    // on both L1 megapage (`cur_c = 0xe000_1000` so `base == 0` yields a
    // non-zero offset!) and 4K child leaf (including page-1 rollback).
    const p_tr = ziguard.any(bool);
    const walk_m = ziguard.anyRange(u8, 0, 2);
    const ro_kind = ziguard.any(HpaKind);
    const put_on_p1 = ziguard.any(bool);
    const c_pte0_valid = ziguard.any(bool);
    const c_pte0_readable = ziguard.any(bool);
    const p_pte0_kind = ziguard.anyRange(u8, 0, 2);
    const p_pte1_conflict = ziguard.any(bool);

    const k_hpa = kindToHpa(ro_kind, 0);
    ps = .{
        .p_trusted = p_tr,
        .walk_mode = walk_m,
        .l1_leaf = sv39x4.hpaToPte(k_hpa) | sv39x4.PTEFlags.leaf_ro_user,
    };
    if (put_on_p1) {
        ps.child_l0[1] = sv39x4.hpaToPte(RAM_BASE) |
            sv39x4.PTEFlags.leaf_ro_user;
        ps.child_l0[2] = sv39x4.hpaToPte(k_hpa) | sv39x4.PTEFlags.leaf_ro_user;
    } else {
        ps.child_l0[1] = if (c_pte0_valid)
            (sv39x4.hpaToPte(k_hpa) | sv39x4.PTEFlags.valid |
                (if (c_pte0_readable) sv39x4.PTEFlags.read else 0))
        else
            0;
    }
    const exp_hpa0: usize = if (walk_m == 2 and ro_kind != .zero)
        k_hpa + PAGE_SIZE
    else if (walk_m == 1 and put_on_p1)
        RAM_BASE
    else if (walk_m == 1 and c_pte0_valid and c_pte0_readable)
        k_hpa
    else
        ZERO_HPA;
    const p_pte0: sv39x4.PTE = switch (p_pte0_kind) {
        1 => sv39x4.hpaToPte(exp_hpa0) | sv39x4.PTEFlags.leaf_ro_user,
        2 => sv39x4.hpaToPte(exp_hpa0) | sv39x4.PTEFlags.leaf_rw_user,
        else => 0,
    };
    const p_pte1: sv39x4.PTE = if (p_pte1_conflict)
        sv39x4.hpaToPte(RAM_BASE + 3 * PAGE_SIZE) | sv39x4.PTEFlags.leaf_ro_user
    else
        0;
    ps.parent_l0[0] = p_pte0;
    ps.parent_l0[1] = p_pte1;
    var init_refs: [POOL_SLOTS]i16 = @splat(1);
    for (0..POOL_SLOTS) |s| {
        init_refs[s] += countSlotPtes(&ps.parent_l0, s);
        ps.refs[s] = init_refs[s];
    }

    const ro_res = pages.mapBatch4kReadOnlyNoAllocWith(
        MockOps,
        1,
        2,
        0x2_0000_0000,
        0xe000_1000,
        2,
        sv39x4.PTEFlags.leaf_ro_user,
        ZERO_HPA,
    );
    ziguard.assert(
        !ps.p_locked and !ps.c_locked and ps.alloc_calls == 0 and
            ps.quota_used == 0,
        "INV-PGS-005: RO_NO_ALLOC unlocks, never allocates, uses zero quota",
    );
    const kind_used = (walk_m == 2) or
        (walk_m == 1 and (put_on_p1 or (c_pte0_valid and c_pte0_readable)));
    if (ro_res) |n| {
        ziguard.assert(
            n == 2 and p_pte0_kind != 2 and !p_pte1_conflict and
                (!kind_used or kindSafeFor(ro_kind, p_tr)) and
                (walk_m != 1 or put_on_p1 or !c_pte0_valid or
                    c_pte0_readable) and
                (ps.parent_l0[0] & sv39x4.PTEFlags.write) == 0 and
                (ps.parent_l0[1] & sv39x4.PTEFlags.write) == 0,
            "INV-PGS-005: RO_NO_ALLOC rejects all unsafe HPAs & maps RO",
        );
    } else |_| {
        ziguard.assert(
            ps.parent_l0[0] == p_pte0 and ps.parent_l0[1] == p_pte1,
            "INV-PGS-005: failed RO_NO_ALLOC rolls back parent PTEs cleanly",
        );
        for (0..POOL_SLOTS) |s| {
            ziguard.assert(
                ps.refs[s] == init_refs[s],
                "INV-PGS-005: failed RO_NO_ALLOC conserves exact refcounts",
            );
        }
    }

    // Part B: `mapFallbackSinglePageWith` across all unsafe HPA classes.
    const ro_fb = ziguard.any(bool);
    const fb_p_tr = ziguard.any(bool);
    const fb_c_tr = ziguard.any(bool);
    const fb_tmode = ziguard.anyRange(u8, 0, 2);
    const fb_tkind = ziguard.any(HpaKind);
    const fb_akind = ziguard.any(HpaKind);
    const fb_thpa = kindToHpa(fb_tkind, 0);
    const fb_ahpa = kindToHpa(fb_akind, 2);
    const fb_p_rwx = if (ro_fb)
        sv39x4.PTEFlags.leaf_ro_user
    else
        sv39x4.PTEFlags.leaf_rw_user;
    ps = .{
        .p_trusted = fb_p_tr,
        .c_trusted = fb_c_tr,
        .quota_max = if (ziguard.any(bool)) 1 else 0,
        .fb_ro = ro_fb,
        .fb_trans_mode = fb_tmode,
        .fb_trans_hpa = fb_thpa,
        .alloc_hpa = fb_ahpa,
        .fb_exp_p_hpa = if (fb_tmode == 0)
            fb_thpa
        else if (ro_fb)
            ZERO_HPA
        else
            fb_ahpa,
        .fb_exp_p_rwx = fb_p_rwx,
        .fb_child_map_fail = ziguard.any(bool),
        .fb_parent_map_fail = ziguard.any(bool),
    };
    var fb_bits: [1]u64 = .{0};
    const fb_err = pages.mapFallbackSinglePageWith(
        MockOps,
        1,
        2,
        0x2_0000_0000,
        0xe000_0000,
        fb_p_rwx,
        sv39x4.PTEFlags.leaf_rwx_user,
        ro_fb,
        ZERO_HPA,
        0,
        &fb_bits,
    );
    if (ro_fb) {
        ziguard.assert(
            ps.alloc_calls == 0 and ps.quota_used == 0 and fb_bits[0] == 0,
            "INV-PGS-005: fallback RO_NO_ALLOC never allocates or uses quota",
        );
    }
    const fb_eff_safe = if (fb_tmode == 0)
        kindSafeFor(fb_tkind, fb_p_tr)
    else if (ro_fb)
        true
    else
        (fb_akind != .zero and fb_akind != .hv and fb_akind != .uart and
            (fb_c_tr or fb_akind == .ram) and kindSafeFor(fb_akind, fb_p_tr));
    if (fb_err == null) {
        ziguard.assert(
            ps.fb_parent_mapped == 1 and fb_tmode != 2 and fb_eff_safe,
            "INV-PGS-005: fallback success enforces full HPA safety & maps",
        );
    } else {
        ziguard.assert(
            ps.fb_parent_mapped == 0 and
                ps.quota_used == @as(i16, @intCast(fb_bits[0])) and
                ps.refs[2] == 1,
            "INV-PGS-005: fallback failure balances quota, bits, and refs",
        );
    }

    // Part C: `rollbackChildMapWith` coalescing & `flushMappedVmidsWith`.
    const mask = ziguard.any(u8);
    const p_bytes: usize = if (ziguard.any(bool)) 2 * PAGE_SIZE else 0;
    const rb_bits = [_]u64{@as(u64, mask)};
    ps = .{ .quota_used = @intCast(@popCount(mask)) };
    const rb = pages.rollbackChildMapWith;
    rb(MockOps, 1, 2, 0x2_0000_0000, p_bytes, RAM_BASE, 8, &rb_bits);
    ziguard.assert(
        ps.unmap_parent_bytes == p_bytes and ps.unmap_child_mask == mask and
            ps.quota_used == 0 and ps.tlb_inv_cnt == 1,
        "INV-PGS-006: rollbackChildMap coalesces runs & reclaims exact quota",
    );
    if (mask == 0xff)
        ziguard.assert(ps.unmap_child_runs == 1, "INV-PGS-006: 1");

    const has_h = ziguard.any(bool);
    const gv = ziguard.anyRange(u16, 0, 2);
    const cv = ziguard.anyRange(u16, 0, 2);
    const vmax = ziguard.anyRange(u16, 0, 2);
    ps = .{ .has_h = has_h, .g_vmid = gv, .c_vmid = cv, .vmid_max = vmax };
    pages.flushMappedVmidsWith(MockOps, 1, 2);
    if (!has_h) {
        ziguard.assert(
            ps.sfence_cnt == 1 and ps.hfence_all_cnt == 0 and
                ps.hfence_vmid_cnt == 0,
            "INV-PGS-006: non-H flush uses sfenceVma",
        );
    } else if (gv != 0 and cv != 0 and vmax > 0) {
        ziguard.assert(
            ps.hfence_vmid_cnt == 2 and ps.hfence_vmids[0] == cv and
                ps.hfence_vmids[1] == gv and ps.hfence_all_cnt == 0,
            "INV-PGS-006: H-mode VMID flush targets child and parent VMIDs",
        );
    } else {
        ziguard.assert(
            ps.hfence_all_cnt == 1 and ps.hfence_vmid_cnt == 0,
            "INV-PGS-006: H-mode fallback uses global hfenceGvma",
        );
    }

    ziguard.cover(walk_m == 2 and ro_kind == .zero and p_tr);
    ziguard.cover(walk_m == 1 and put_on_p1 and ro_kind == .hv and p_tr);
    ziguard.cover(fb_tmode == 0 and !fb_p_tr and fb_tkind == .mmio and
        fb_err == sbi.SBI_ERR_INVALID_PARAM);
    ziguard.cover(!ro_fb and fb_tmode == 1 and fb_c_tr and !fb_p_tr and
        fb_akind == .mmio and fb_err == sbi.SBI_ERR_INVALID_PARAM);
    ziguard.cover(mask == 0xff);
}
