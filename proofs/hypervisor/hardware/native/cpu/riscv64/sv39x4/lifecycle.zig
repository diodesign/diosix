// Formal proofs for Sv39x4 leak-free / UAF-free deinit teardown and symbolic
// platform memory-map shielding.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const common = @import("models").sv39x4.Platform(hv);
const hal = hv.hal;
const physmem = hv.physmem;
const window = hv.physmem_window;
const riscv = hv.riscv;
const sv39x4 = hv.sv39x4;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SHIFT = sv39x4.PAGE_SHIFT;
const PAGE_SIZE = window.PAGE_SIZE;

pub export fn proof_deinit_leak_and_uaf_free() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const add_second = ziguard.any(bool);
    const add_mega = ziguard.any(bool);

    // Map a real 4 KiB RAM leaf through mapPage (allocates L1 + L0 + 1 ref).
    pt.mapPage(
        0x1000,
        common.PROOF_RAM_BASE,
        sv39x4.PTEFlags.leaf_rw_user,
        false,
    ) catch unreachable;
    // Optionally seed a second 4 KiB leaf in the same L0 table (+1 ref).
    if (add_second) {
        const l1_hpa = sv39x4.pteToHpa(
            window.PhysMem.default.readRootPte(pt.root_phys, 0),
        );
        const l0_hpa = sv39x4.pteToHpa(
            window.PhysMem.default.readTablePte(l1_hpa, 0),
        );
        window.proof.seedTablePte(
            l0_hpa,
            2,
            sv39x4.hpaToPte(common.PROOF_RAM_BASE + PAGE_SIZE) |
                sv39x4.PTEFlags.leaf_ro_user,
        );
        window.proof.arena.leaf_ref_bumps += 1;
    }
    // Optionally map a real 2 MiB RAM megapage in a separate L2 slot (+512).
    if (add_mega) {
        pt.mapMegapage(
            0x4000_0000,
            0x8040_0000,
            sv39x4.PTEFlags.leaf_rw_user,
            false,
        ) catch unreachable;
    }

    pt.deinit();
    ziguard.assert(
        pt.root_phys == 0,
        "INV-MMU-005: deinit clears root_phys to prevent dangling root",
    );
    inline for (0..window.proof.MAX_ROOT_FRAMES) |i| {
        ziguard.assert(
            !window.proof.arena.root_live[i],
            "INV-MMU-005: deinit frees every allocated root table frame",
        );
    }
    inline for (0..window.proof.MAX_PAGE_FRAMES) |j| {
        ziguard.assert(
            !window.proof.arena.page_live[j],
            "INV-MMU-005: deinit frees every allocated intermediate table",
        );
    }
    ziguard.assert(
        window.proof.arena.leaf_ref_drops == window.proof.arena.leaf_ref_bumps,
        "INV-MMU-005: deinit balances every leaf refcount bump with a drop",
    );

    // Repeated deinit must be idempotent with zero UAF / double-free.
    pt.deinit();
    ziguard.assert(
        window.proof.arena.leaf_ref_drops == window.proof.arena.leaf_ref_bumps,
        "INV-MMU-005: repeated deinit is idempotent with zero double-free",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(!add_second and !add_mega);
    ziguard.cover(add_second and !add_mega);
    ziguard.cover(!add_second and add_mega);
    ziguard.cover(add_second and add_mega);
}

pub export fn proof_map_page_symbolic_platform() void {
    hal.proof.initHavoc();
    window.proof.reset();

    // Symbolic 16 MiB-aligned platform bases spanning 0..16 GiB (1,024 base
    // positions covering QEMU, FU740, JH7110, TH1520, and arbitrary SoC maps),
    // with 4 KiB page-granular HPA probing across the full 16 GiB space.
    const blk_shift: u6 = 24;
    const ram_base = @as(usize, ziguard.any(u10)) << blk_shift;
    const ram_size: usize = 0x0100_0000; // 16 MiB bank
    const hv_base = @as(usize, ziguard.any(u10)) << blk_shift;
    const hv_size: usize = 0x20_0000; // 2 MiB carveout
    const uart_base = @as(usize, ziguard.any(u10)) << blk_shift;
    const plic_base = @as(usize, ziguard.any(u10)) << blk_shift;
    const deny_base = @as(usize, ziguard.any(u10)) << blk_shift;

    physmem.phys_mem_state = .{
        .has_h_extension = true,
        .region_count = 1,
        .ram_base = ram_base,
        .ram_size = ram_size,
        .hv_region = .{ .base = hv_base, .size = hv_size },
    };
    physmem.phys_mem_state.regions[0] = .{ .base = ram_base, .size = ram_size };
    riscv.uart_base = uart_base;
    riscv.uart_size = PAGE_SIZE;
    riscv.clint_base = null;
    riscv.test_device_base = null;
    riscv.iommu_base = null;
    riscv.plic_base = plic_base;
    riscv.plic_size = common.PROOF_PLIC_SIZE;
    sv39x4.fault.resetHostPlicContextMap();
    sv39x4.fault.setHostMmioDenylist(&.{.{
        .base = deny_base,
        .size = PAGE_SIZE,
    }});

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const gpa: usize = 0x4000_0000;
    const hpa = (@as(usize, ziguard.any(u10)) << blk_shift) |
        (@as(usize, ziguard.any(u12)) << PAGE_SHIFT);
    const is_trusted = ziguard.any(bool);

    const res = pt.mapPage(gpa, hpa, sv39x4.PTEFlags.leaf_rw_user, is_trusted);
    const ok = if (res) |_| true else |_| false;
    const plic_m0 = plic_base + sv39x4.fault.PLIC_CONTEXT_BASE;
    const plic_s1 = plic_m0 + sv39x4.fault.PLIC_CONTEXT_STRIDE;

    if (res) |_| {
        ziguard.assert(
            !(hpa >= hv_base and hpa < hv_base + hv_size),
            "INV-MMU-006: symbolic HV carveout is never mapped",
        );
        ziguard.assert(
            hpa != uart_base and hpa != deny_base and hpa != plic_m0,
            "INV-MMU-006: symbolic critical MMIO is never mapped",
        );
        if (!is_trusted) {
            ziguard.assert(
                hpa >= ram_base and hpa + PAGE_SIZE <= ram_base + ram_size,
                "INV-MMU-006: symbolic untrusted mapPage stays in RAM",
            );
        }
        const pte = pt.walkRead(gpa) catch unreachable;
        ziguard.assert(
            (pte & sv39x4.PTEFlags.valid) != 0 and sv39x4.pteToHpa(pte) == hpa,
            "INV-MMU-006: symbolic mapPage installs exact HPA",
        );
    } else |err| {
        ziguard.assert(
            err == error.AccessDenied,
            "INV-MMU-006: symbolic platform shield returns AccessDenied",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(ok and !is_trusted and ram_base != common.PROOF_RAM_BASE);
    ziguard.cover(!ok and is_trusted and hpa == uart_base and
        uart_base > ram_base);
    ziguard.cover(!ok and is_trusted and hpa == hv_base);
    ziguard.cover(!ok and is_trusted and hpa == plic_m0);
    ziguard.cover(ok and is_trusted and hpa == plic_s1);
    ziguard.cover(!ok and is_trusted and hpa == deny_base);
}

pub export fn proof_hal_and_byte_window_coherence() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    // Verify HAL CSR write shadows, fence counter, and MSTATUS.MIE coherence.
    const mscr = ziguard.any(usize);
    const mcnt = ziguard.any(usize);
    const hcnt = ziguard.any(usize);
    const hst0 = ziguard.any(usize);
    const mst_in = ziguard.any(usize);
    const prev_mie = hal.proof.state.mie;
    hal.writeMscratch(mscr);
    hal.writeMcounteren(mcnt);
    hal.writeHcounteren(hcnt);
    hal.writeHstateen0(hst0);
    hal.fence();
    hal.writeMstatus(mst_in);

    const riscv_isa = @import("interface").riscv;
    const mst_rd = hal.readMstatus();
    const want_mie = (mst_in & riscv_isa.MSTATUS.MIE) != 0;
    ziguard.assert(
        hal.proof.state.mscratch == mscr and
            hal.proof.state.mcounteren == mcnt and
            hal.proof.state.hcounteren == hcnt and
            hal.proof.state.hstateen0 == hst0 and
            hal.proof.state.fence_count == 1 and
            hal.proof.state.mie == want_mie and
            ((mst_rd & riscv_isa.MSTATUS.MIE) != 0) == want_mie,
        "INV-HAL-001: HAL shadows, fence count, and MSTATUS.MIE stay coherent",
    );
    // Restore original MIE before quiescence assertion.
    const restore_val = if (prev_mie)
        (mst_in | riscv_isa.MSTATUS.MIE)
    else
        (mst_in & ~@as(usize, riscv_isa.MSTATUS.MIE));
    hal.writeMstatus(restore_val);

    // Verify bounded PhysMem byte-window read/write round-trip & bounds.
    const base_hpa = common.PROOF_RAM_BASE + 0x2000;
    const wlen = ziguard.anyRange(usize, 4, 16);
    _ = window.proof.registerByteWindow(base_hpa, wlen);
    const off = ziguard.anyRange(usize, 0, wlen - 2);
    const b0 = ziguard.any(u8);
    const b1 = ziguard.any(u8);

    const dst = window.PhysMem.default.byteSlice(base_hpa + off, 2);
    dst[0] = b0;
    dst[1] = b1;
    const src = window.PhysMem.default.byteSliceConst(base_hpa + off, 2);
    ziguard.assert(
        src[0] == b0 and src[1] == b1,
        "INV-MMU-004: PhysMem byte window reflects prior writes coherently",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(want_mie and b0 != b1);
    ziguard.cover(!want_mie and off > 0);
}
