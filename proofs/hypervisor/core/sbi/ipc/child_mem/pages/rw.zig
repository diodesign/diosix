// Formal verification proofs for Stage-2 RW 4 KiB batch and 2 MiB megapage
// mirroring (`child_mem/pages.zig` & `pages/batch.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const sv39x4 = hv.sv39x4;
const pages = hv.sbi_child_mem_pages;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE: usize = 0x1000;
const RAM_BASE: usize = 0x8000_0000;
const BELOW_RAM_HPA: usize = 0x4000_0000;
const HV_HPA: usize = 0x8020_0000;
const UART_HPA: usize = 0x8040_0000;
const MMIO_HPA: usize = 0x9000_0000;
const POOL_SLOTS: usize = 6;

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
    refs: [POOL_SLOTS]i16 = @splat(1),
    next_alloc: usize = 2,
    alloc_fail_at: u8 = 0xff,
    alloc_bad_at: u8 = 0xff,
    alloc_bad_kind: HpaKind = .ram,
    alloc_calls: u8 = 0,
    quota_used: i16 = 0,
    quota_max: i16 = 16,
    mp_mode: bool = false,
    mp_slots_empty: bool = true,
    mp_alloc_ok: bool = true,
    mp_install_ok: bool = true,
    mp_hpa: usize = 0,
    mp_is_hv: bool = false,
    mp_is_uart: bool = false,
    mp_is_mmio: bool = false,
    mp_block_released: u8 = 0,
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
            ziguard.assert(
                !ps.p_locked and !ps.c_locked,
                "INV-PGS-001: parent lock acquired before child lock",
            );
            ps.p_locked = true;
            return 1;
        }
        ziguard.assert(
            g == 2 and ps.p_locked and !ps.c_locked,
            "INV-PGS-001: child lock acquired only while parent locked",
        );
        ps.c_locked = true;
        return 2;
    }
    pub fn unlockSpace(g: u8, s: u8) void {
        if (g == 2) {
            ziguard.assert(s == 2 and ps.c_locked, "INV-PGS-001: child unlock");
            ps.c_locked = false;
        } else {
            ziguard.assert(
                g == 1 and s == 1 and ps.p_locked and !ps.c_locked,
                "INV-PGS-001: parent unlock after child unlock",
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
        if (ps.mp_mode) return hpa == ps.mp_hpa and ps.mp_is_hv;
        return hpa == HV_HPA;
    }
    pub fn isHostUart(hpa: usize, _: usize) bool {
        if (ps.mp_mode) return hpa == ps.mp_hpa and ps.mp_is_uart;
        return hpa == UART_HPA;
    }
    pub fn isMmio(hpa: usize, _: usize) bool {
        if (ps.mp_mode) return hpa == ps.mp_hpa and ps.mp_is_mmio;
        return hpa == MMIO_HPA;
    }
    pub fn tryReserveRamQuota(c: u8, n: usize) bool {
        ziguard.assert(c == 2, "INV-PGS-003: quota on child");
        const ni: i16 = @intCast(@min(n, 1024));
        if (ps.quota_used + ni > ps.quota_max) return false;
        ps.quota_used += ni;
        return true;
    }
    pub fn releaseQuota(c: u8, n: usize) void {
        ziguard.assert(c == 2, "INV-PGS-003: quota release on child");
        const ni: i16 = @intCast(@min(n, 1024));
        ziguard.assert(ps.quota_used >= ni, "INV-PGS-003: no quota underflow");
        ps.quota_used -= ni;
    }
    pub fn allocPage() !usize {
        const cur = ps.alloc_calls;
        ps.alloc_calls += 1;
        if (cur == ps.alloc_fail_at) return error.OutOfMemory;
        if (cur == ps.alloc_bad_at and ps.alloc_bad_kind != .ram) {
            return kindToHpa(ps.alloc_bad_kind, 0);
        }
        const slot = ps.next_alloc;
        ps.next_alloc += 1;
        ziguard.assert(slot < POOL_SLOTS, "INV-PGS-003: mock pool bound");
        ps.refs[slot] += 1;
        return RAM_BASE + slot * PAGE_SIZE;
    }
    pub fn freePage(hpa: usize) void {
        if (hpaSlot(hpa)) |s| {
            ziguard.assert(ps.refs[s] > 0, "INV-PGS-003: no free underflow");
            ps.refs[s] -= 1;
        }
    }
    pub fn incrementPageRef(hpa: usize) void {
        if (hpaSlot(hpa)) |s| ps.refs[s] += 1;
    }
    pub fn decrementPageRef(hpa: usize) void {
        if (hpaSlot(hpa)) |s| {
            ziguard.assert(ps.refs[s] > 0, "INV-PGS-003: no decRef underflow");
            ps.refs[s] -= 1;
        }
    }
    pub fn areMirrorMegapageSlotsEmpty(p: u8, c: u8, _: usize, _: usize) bool {
        ziguard.assert(p == 1 and c == 2, "INV-PGS-004: megapage check");
        return ps.mp_slots_empty;
    }
    pub fn allocContiguousPages(n: usize) !usize {
        ziguard.assert(n == sv39x4.MEGAPAGE_PAGES, "INV-PGS-004: 512 pages");
        if (!ps.mp_alloc_ok) return error.OutOfMemory;
        return ps.mp_hpa;
    }
    pub fn releaseBlockPages(hpa: usize, n: usize) void {
        ziguard.assert(
            hpa == ps.mp_hpa and n == sv39x4.MEGAPAGE_PAGES,
            "INV-PGS-004: release exact megapage block",
        );
        ps.mp_block_released += 1;
    }
    pub fn installMirrorMegapageLocked(
        p: u8,
        c: u8,
        _: usize,
        _: usize,
        block_hpa: usize,
        _: u64,
        _: u64,
    ) bool {
        ziguard.assert(
            p == 1 and c == 2 and ps.p_locked and ps.c_locked and
                block_hpa == ps.mp_hpa,
            "INV-PGS-004: megapage installed under parent->child locks",
        );
        return ps.mp_install_ok;
    }
};

pub export fn proof_pages_rw_batch_and_megapage() void {
    const hpa = ziguard.any(usize);
    const tr = ziguard.any(bool);
    const rbase = ziguard.any(usize);
    const is_hv = ziguard.any(bool);
    const is_uart = ziguard.any(bool);
    const is_mmio = ziguard.any(bool);
    const safe = pages.isSafeForeignHpa(
        hpa,
        tr,
        rbase,
        is_hv,
        is_uart,
        is_mmio,
    );
    const spec_safe = hpa != 0 and !is_hv and !is_uart and
        (tr or (hpa >= rbase and !is_mmio));
    ziguard.assert(
        safe == spec_safe,
        "INV-PGS-001: isSafeForeignHpa blocks null/HV/UART/untrusted-MMIO",
    );

    const cp = ziguard.any(usize);
    const cc = ziguard.any(usize);
    const rp = ziguard.any(usize);
    const b = pages.computeL0BatchCount(cp, cc, rp);
    const pv0 = (cp >> sv39x4.VPN0_SHIFT) & sv39x4.VPN_MASK;
    const cv0 = (cc >> sv39x4.VPN0_SHIFT) & sv39x4.VPN_MASK;
    ziguard.assert(
        b <= rp and pv0 + b <= sv39x4.LEVEL_ENTRIES and
            cv0 + b <= sv39x4.LEVEL_ENTRIES and
            (b == rp or pv0 + b == sv39x4.LEVEL_ENTRIES or
                cv0 + b == sv39x4.LEVEL_ENTRIES),
        "INV-PGS-001: L0 batch is maximal without crossing L0 boundary",
    );

    const mp_hpa = ziguard.any(usize);
    const mp_pt = ziguard.any(bool);
    const mp_ct = ziguard.any(bool);
    const mp_empty = ziguard.any(bool);
    const mp_qmax: i16 = if (ziguard.any(bool)) 512 else 100;
    const mp_aok = ziguard.any(bool);
    const mp_iok = ziguard.any(bool);
    const mp_hv = ziguard.any(bool);
    const mp_uart = ziguard.any(bool);
    const mp_mmio = ziguard.any(bool);
    ps = .{
        .p_trusted = mp_pt,
        .c_trusted = mp_ct,
        .quota_max = mp_qmax,
        .mp_mode = true,
        .mp_slots_empty = mp_empty,
        .mp_alloc_ok = mp_aok,
        .mp_install_ok = mp_iok,
        .mp_hpa = mp_hpa,
        .mp_is_hv = mp_hv,
        .mp_is_uart = mp_uart,
        .mp_is_mmio = mp_mmio,
    };
    var mp_bits: [8]u64 = @splat(0);
    const mp_ok = pages.tryMapMegapageChunkWith(
        MockOps,
        1,
        2,
        0x2_0000_0000,
        0xe000_0000,
        sv39x4.PTEFlags.leaf_rw_user,
        sv39x4.PTEFlags.leaf_rwx_user,
        0,
        &mp_bits,
    );
    ziguard.assert(
        !ps.p_locked and !ps.c_locked,
        "INV-PGS-004: megapage unlocks parent & child on every exit",
    );
    const mp_safe = (mp_hpa % sv39x4.MEGAPAGE_SIZE) == 0 and
        pages.isSafeForeignHpa(
            mp_hpa,
            mp_pt and mp_ct,
            RAM_BASE,
            mp_hv,
            mp_uart,
            mp_mmio,
        );
    const exp_mp = mp_empty and mp_qmax >= 512 and mp_aok and mp_safe and
        mp_iok;
    ziguard.assert(
        mp_ok == exp_mp,
        "INV-PGS-004: megapage succeeds iff slots/quota/alloc/safety ok",
    );
    ziguard.assert(
        ps.quota_used == (if (mp_ok) @as(i16, 512) else 0),
        "INV-PGS-004: megapage quota strictly balanced",
    );
    if (mp_empty and mp_qmax >= 512 and mp_aok) {
        ziguard.assert(
            ps.mp_block_released == 1,
            "INV-PGS-004: allocated megapage block ref always released",
        );
    }

    const p_tr = ziguard.any(bool);
    const c_tr = ziguard.any(bool);
    const pre_c0_kind = ziguard.anyRange(u8, 0, 3);
    const c0_hpa_kind = ziguard.any(HpaKind);
    const pre_p0_kind = ziguard.anyRange(u8, 0, 3);
    const pre_p1_conflict = ziguard.any(bool);
    const alloc_bad_at = ziguard.anyRange(u8, 0, 2);
    const alloc_bad_kind = ziguard.any(HpaKind);
    const c0_hpa = kindToHpa(c0_hpa_kind, 0);
    const c_pte0: sv39x4.PTE = switch (pre_c0_kind) {
        1 => sv39x4.hpaToPte(c0_hpa) | sv39x4.PTEFlags.leaf_rwx_user,
        2 => sv39x4.hpaToPte(RAM_BASE) | sv39x4.PTEFlags.leaf_ro_user,
        3 => sv39x4.hpaToPte(RAM_BASE) | sv39x4.PTEFlags.leaf_rw_user |
            sv39x4.PTEFlags.cow,
        else => 0,
    };
    const p_pte0: sv39x4.PTE = switch (pre_p0_kind) {
        1 => sv39x4.hpaToPte(c0_hpa) | sv39x4.PTEFlags.leaf_rw_user,
        2 => sv39x4.hpaToPte(c0_hpa) | sv39x4.PTEFlags.leaf_ro_user,
        3 => sv39x4.hpaToPte(RAM_BASE + PAGE_SIZE) |
            sv39x4.PTEFlags.leaf_rw_user,
        else => 0,
    };
    const p_pte1: sv39x4.PTE = if (pre_p1_conflict)
        sv39x4.hpaToPte(RAM_BASE + PAGE_SIZE) | sv39x4.PTEFlags.leaf_rw_user
    else
        0;

    ps = .{
        .p_trusted = p_tr,
        .c_trusted = c_tr,
        .quota_max = ziguard.anyRange(i16, 0, 3),
        .alloc_fail_at = ziguard.anyRange(u8, 0, 3),
        .alloc_bad_at = alloc_bad_at,
        .alloc_bad_kind = alloc_bad_kind,
    };
    ps.child_l0[0] = c_pte0;
    ps.parent_l0[0] = p_pte0;
    ps.parent_l0[1] = p_pte1;
    var init_refs: [POOL_SLOTS]i16 = @splat(1);
    for (0..POOL_SLOTS) |s| {
        init_refs[s] += countSlotPtes(&ps.parent_l0, s) +
            countSlotPtes(&ps.child_l0, s);
        ps.refs[s] = init_refs[s];
    }
    var abits: [1]u64 = .{0};
    const res = pages.mapBatch4kSliceWith(
        MockOps,
        1,
        2,
        0x2_0000_0000,
        0xe000_0000,
        2,
        sv39x4.PTEFlags.leaf_rw_user,
        sv39x4.PTEFlags.leaf_rwx_user,
        0,
        &abits,
    );

    ziguard.assert(
        !ps.p_locked and !ps.c_locked,
        "INV-PGS-002: mapBatch4kSlice unlocks both spaces on every exit",
    );
    const bad_alloc_used = alloc_bad_at < ps.alloc_calls;
    const bad_alloc_ok = alloc_bad_kind != .zero and alloc_bad_kind != .hv and
        alloc_bad_kind != .uart and (c_tr or alloc_bad_kind == .ram) and
        kindSafeFor(alloc_bad_kind, p_tr);
    if (res) |mapped| {
        ziguard.assert(mapped == 2, "INV-PGS-002: full batch mapped");
        ziguard.assert(
            pre_c0_kind != 2 and pre_c0_kind != 3 and pre_p0_kind != 2 and
                pre_p0_kind != 3 and !pre_p1_conflict and
                (pre_c0_kind != 1 or kindSafeFor(c0_hpa_kind, p_tr)) and
                (!bad_alloc_used or bad_alloc_ok),
            "INV-PGS-002: unsafe pre-existing or allocated HPA never succeeds",
        );
        ziguard.assert(
            (ps.parent_l0[0] & sv39x4.PTEFlags.write) != 0 and
                (ps.parent_l0[1] & sv39x4.PTEFlags.write) != 0,
            "INV-PGS-002: mapped parent PTEs are writable",
        );
    } else |err| {
        if (pre_c0_kind == 1 and c0_hpa_kind == .zero) {
            ziguard.assert(
                err == error.Failed,
                "INV-PGS-002: null child L0 leaf fails closed with Failed",
            );
        }
        ziguard.assert(
            ps.parent_l0[0] == p_pte0 and ps.parent_l0[1] == p_pte1 and
                ps.child_l0[0] == c_pte0 and ps.child_l0[1] == 0,
            "INV-PGS-002: failed RW batch preserves all pre-existing PTEs",
        );
        ziguard.assert(
            ps.quota_used == 0 and abits[0] == 0,
            "INV-PGS-002: failed RW batch leaks zero quota and clears bits",
        );
        for (0..POOL_SLOTS) |s| {
            ziguard.assert(
                ps.refs[s] == init_refs[s],
                "INV-PGS-002: failed RW batch conserves exact page refcounts",
            );
        }
    }

    ziguard.cover(res != error.Failed and res != error.AccessDenied and
        res != error.InvalidParam and res != error.OutOfMemory);
    ziguard.cover(pre_c0_kind == 1 and c0_hpa_kind == .zero);
    ziguard.cover(pre_c0_kind == 1 and !p_tr and c0_hpa_kind == .mmio);
    ziguard.cover(c_tr and !p_tr and pre_c0_kind == 0 and alloc_bad_at == 0 and
        alloc_bad_kind == .mmio and res == error.InvalidParam);
    ziguard.cover(pre_p0_kind == 1 and pre_p1_conflict and
        ps.parent_l0[0] == p_pte0);
}
