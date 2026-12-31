// Formal verification proofs for physical PLIC external IRQ delegation,
// claim, EOI forwarding, and teardown reclamation
// (`hypervisor/core/passthrough/plic.zig`, INV-PLC-005..008).
//
// Proves `hasActiveDelegatedIrqs`, `resetForTest`,
// `parsePlicInterruptsExtended`, `resolveMContextForHart`, `getTestPlicBase`,
// `validateDelegateIrqRequest`, `reserveDelegatedIrqSlot`,
// `rollbackDelegatedIrqSlot`, `commitDelegatedIrqSlot`,
// `releaseDelegatedIrqForGuest`, `claimNextExternalIrq`,
// `notifyGuestPlicWriteForId`, and `releaseGuestIrqs`, plus
// `plic/fdt.zig`'s `parseFromDeviceTree`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const sbi_iface = @import("interface").sbi;
const common = @import("models").sv39x4.Platform(hv);
const hal = hv.hal;
const dt = hv.dt;
const pcore = hv.pcore;
const sv39x4 = hv.sv39x4;
const sbi_core = hv.sbi;
const plic = hv.passthrough_plic;
const window = hv.physmem_window;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE: usize = window.PAGE_SIZE;
const VIRT_PLIC_EOI_GPA: u32 = 0x0c20_1004;

fn writeBeU32(buf: []u8, off: usize, v: u32) void {
    buf[off + 0] = @truncate(v >> 24);
    buf[off + 1] = @truncate(v >> 16);
    buf[off + 2] = @truncate(v >> 8);
    buf[off + 3] = @truncate(v);
}

pub export fn proof_plic_fdt_parse_and_context_resolve() void {
    hal.proof.initHavoc();
    common.setupProofPlatform(null);
    plic.resetForTest();

    ziguard.assert(
        plic.getTestPlicBase() == null and
            plic.getPlicBase() == common.PROOF_PLIC_BASE,
        "INV-PLC-006: getPlicBase resolves riscv.plic_base in proof mode",
    );

    const h = ziguard.any(usize);
    const fb = plic.resolveMContextForHart(h);
    ziguard.assert(
        fb == std.math.cast(u32, h *| 2),
        "INV-PLC-006: default resolveMContextForHart matches 2 * hart_id",
    );

    // Asymmetric FU740-style DT: hart 0 M-only (ctx 0), hart 1 M (1) + S (2).
    var reg0: [4]u8 = undefined;
    var ph0: [4]u8 = undefined;
    var reg1: [4]u8 = undefined;
    var ph1: [4]u8 = undefined;
    var ext: [24]u8 = undefined;
    writeBeU32(&reg0, 0, 0);
    writeBeU32(&ph0, 0, 10);
    writeBeU32(&reg1, 0, 1);
    writeBeU32(&ph1, 0, 11);
    writeBeU32(&ext, 0, 10);
    writeBeU32(&ext, 4, 11);
    writeBeU32(&ext, 8, 11);
    writeBeU32(&ext, 12, 11);
    writeBeU32(&ext, 16, 11);
    writeBeU32(&ext, 20, 9);

    var p_c0 = [_]dt.PropertyEntry{
        .{ .name = @constCast("reg"), .value = .{ .data = &reg0 } },
    };
    var p_ic0 = [_]dt.PropertyEntry{
        .{ .name = @constCast("phandle"), .value = .{ .data = &ph0 } },
    };
    var p_c1 = [_]dt.PropertyEntry{
        .{ .name = @constCast("reg"), .value = .{ .data = &reg1 } },
    };
    var p_ic1 = [_]dt.PropertyEntry{
        .{ .name = @constCast("phandle"), .value = .{ .data = &ph1 } },
    };
    var p_plic = [_]dt.PropertyEntry{
        .{
            .name = @constCast("interrupts-extended"),
            .value = .{ .data = &ext },
        },
    };
    // Sorted per DeviceTree.comparePaths ('/' < other bytes).
    var nodes = [_]dt.DeviceTreeNode{
        .{
            .path = @constCast("/cpus/cpu@0"),
            .props = &p_c0,
            .prop_count = 1,
        },
        .{
            .path = @constCast("/cpus/cpu@0/interrupt-controller"),
            .props = &p_ic0,
            .prop_count = 1,
        },
        .{
            .path = @constCast("/cpus/cpu@1"),
            .props = &p_c1,
            .prop_count = 1,
        },
        .{
            .path = @constCast("/cpus/cpu@1/interrupt-controller"),
            .props = &p_ic1,
            .prop_count = 1,
        },
        .{
            .path = @constCast("/plic"),
            .props = &p_plic,
            .prop_count = 1,
        },
    };
    var tree = dt.DeviceTree{
        .nodes = &nodes,
        .node_count = 5,
        .node_capacity = 5,
        .boot_cpu_id = 0,
        .reserved_memory = &.{},
        .reserved_count = 0,
        .reserved_capacity = 0,
        .allocator = undefined,
    };

    plic.parsePlicInterruptsExtended(&tree, "/plic");

    ziguard.assert(
        plic.resolveMContextForHart(0) == 0 and
            plic.resolveMContextForHart(1) == 1 and
            plic.resolveMContextForHart(2) == null,
        "INV-PLC-006: parsePlicInterruptsExtended installs exact M-contexts",
    );
    ziguard.assert(
        sv39x4.fault.isHostPlicMModeContext(
            common.PROOF_PLIC_BASE + 0x20_0000,
            PAGE_SIZE,
        ) and !sv39x4.fault.isHostPlicMModeContext(
            common.PROOF_PLIC_BASE + 0x20_2000,
            PAGE_SIZE,
        ),
        "INV-PLC-006: FDT S-context map protects M-contexts in Stage-2 policy",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(fb != null);
    ziguard.cover(fb == null);
}

pub export fn proof_plic_delegate_auth_bounds_and_exclusivity() void {
    hal.proof.initHavoc();
    common.setupProofPlatform(null);
    plic.resetForTest();
    pcore.online_core_count.store(1, .release);

    // 1. Symbolic validation of flags, child_id, phys_irq, and virt_irq bounds.
    const flags = ziguard.any(u64);
    const child_id = ziguard.any(u64);
    const phys_irq = ziguard.any(u32);
    const virt_irq = ziguard.any(u32);
    const v_err = plic.validateDelegateIrqRequest(
        flags,
        child_id,
        phys_irq,
        virt_irq,
    );
    const F = sbi_iface.IrqPassFlags;
    if ((flags & ~F.VALID_MASK) != 0) {
        ziguard.assert(
            v_err == sbi_core.SBI_ERR_INVALID_PARAM,
            "INV-PLC-007: unknown delegate flags fail with INVALID_PARAM",
        );
    } else if (child_id < 2) {
        ziguard.assert(
            v_err == sbi_core.SBI_ERR_DENIED,
            "INV-PLC-007: child_id < CID_FIRST_CHILD fails with DENIED",
        );
    } else if (phys_irq == 0 or phys_irq >= plic.PLIC_MAX_PHYS_IRQS) {
        ziguard.assert(
            v_err == sbi_core.SBI_ERR_INVALID_PARAM,
            "INV-PLC-007: out-of-range phys_irq fails with INVALID_PARAM",
        );
    } else if ((flags & F.RELEASE) == 0) {
        const eff_v = if (virt_irq == 0) phys_irq else virt_irq;
        const ok_v = eff_v >= plic.MIN_DELEGATABLE_VIRT_IRQ and
            eff_v < plic.PLIC_MAX_VIRT_IRQS;
        ziguard.assert(
            (v_err == sbi_core.SBI_SUCCESS) == ok_v,
            "INV-PLC-007: delegate virt_irq must lie in [16, 128)",
        );
    } else {
        ziguard.assert(
            v_err == sbi_core.SBI_SUCCESS,
            "INV-PLC-007: valid RELEASE request passes argument validation",
        );
    }

    // 2. Invalid/dying guest fails closed; uncommitted reservation never
    // inflates active_count across concurrent commit/release/rollback.
    const r_deny = plic.reserveDelegatedIrqSlot(2, null, false, 32, 32);
    ziguard.assert(
        r_deny.err == sbi_core.SBI_ERR_DENIED and
            !plic.hasActiveDelegatedIrqs(),
        "INV-PLC-007: invalid/dying guest reserve fails closed",
    );
    const r_tmp = plic.reserveDelegatedIrqSlot(2, null, true, 32, 32);
    ziguard.assert(
        r_tmp.err == sbi_core.SBI_SUCCESS and !plic.hasActiveDelegatedIrqs(),
        "INV-PLC-007: reserved uncommitted slot does not bump active_count",
    );
    const r_other = plic.reserveDelegatedIrqSlot(3, null, true, 33, 33);
    const c_other = plic.commitDelegatedIrqSlot(
        r_other.slot_idx,
        3,
        null,
        true,
        33,
        0,
    );
    ziguard.assert(
        r_other.err == sbi_core.SBI_SUCCESS and
            c_other == sbi_core.SBI_SUCCESS and
            plic.hasActiveDelegatedIrqs(),
        "INV-PLC-007: concurrent commit succeeds alongside open reservation",
    );
    ziguard.assert(
        plic.releaseDelegatedIrqForGuest(3, 33) and
            !plic.hasActiveDelegatedIrqs(),
        "INV-PLC-007: release drops active_count to 0 despite open reserve",
    );
    const fail_commit_dying = ziguard.any(bool);
    if (fail_commit_dying) {
        const c_deny = plic.commitDelegatedIrqSlot(
            r_tmp.slot_idx,
            2,
            null,
            false,
            32,
            0,
        );
        ziguard.assert(
            c_deny == sbi_core.SBI_ERR_DENIED and
                !plic.hasActiveDelegatedIrqs(),
            "INV-PLC-007: dying guest commit fails closed & frees slot",
        );
    } else {
        plic.rollbackDelegatedIrqSlot(r_tmp.slot_idx, 2, 32);
        ziguard.assert(
            !plic.hasActiveDelegatedIrqs(),
            "INV-PLC-007: rollback leaves active_count at zero",
        );
    }

    // 3. Reserve -> commit programs physical PLIC & enforces exclusivity.
    const r1 = plic.reserveDelegatedIrqSlot(2, null, true, 32, 32);
    ziguard.assert(
        r1.err == sbi_core.SBI_SUCCESS,
        "INV-PLC-007: re-reserving freed phys_irq succeeds",
    );
    const c1 = plic.commitDelegatedIrqSlot(r1.slot_idx, 2, null, true, 32, 0);
    ziguard.assert(
        c1 == sbi_core.SBI_SUCCESS and plic.hasActiveDelegatedIrqs(),
        "INV-PLC-007: commit activates delegated IRQ & bumps active_count",
    );
    // Verify hardware PLIC programming: priority >= 1, M-enable set, S cleared.
    const prio = plic.proof_mmio.readShadow(32 * 4);
    const m_en = plic.proof_mmio.readShadow(0x2000 + 4);
    const s_en = plic.proof_mmio.readShadow(0x2000 + 0x80 + 4);
    ziguard.assert(
        prio >= 1 and (m_en & 1) == 1 and (s_en & 1) == 0,
        "INV-PLC-007: delegation enables M-ctx & disables S-ctx on PLIC",
    );

    // Cross-guest phys_irq & same-guest virt_irq collisions both fail closed.
    const dup_phys = plic.reserveDelegatedIrqSlot(3, null, true, 32, 33);
    const dup_virt = plic.reserveDelegatedIrqSlot(2, null, true, 33, 32);
    ziguard.assert(
        dup_phys.err == sbi_core.SBI_ERR_ALREADY_AVAILABLE and
            dup_virt.err == sbi_core.SBI_ERR_ALREADY_AVAILABLE,
        "INV-PLC-007: duplicate phys_irq and per-guest virt_irq are rejected",
    );

    // Explicit RELEASE disables M-enable, drops active_count, allows reuse.
    const rel_ok = plic.releaseDelegatedIrqForGuest(2, 32);
    ziguard.assert(
        rel_ok and !plic.hasActiveDelegatedIrqs() and
            (plic.proof_mmio.readShadow(0x2000 + 4) & 1) == 0,
        "INV-PLC-007: releaseDelegatedIrqForGuest disables M-ctx & frees slot",
    );
    const r2 = plic.reserveDelegatedIrqSlot(3, null, true, 32, 32);
    const c2 = plic.commitDelegatedIrqSlot(r2.slot_idx, 3, null, true, 32, 0);
    ziguard.assert(
        r2.err == sbi_core.SBI_SUCCESS and c2 == sbi_core.SBI_SUCCESS and
            plic.hasActiveDelegatedIrqs(),
        "INV-PLC-007: released phys_irq can be delegated to another guest",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(v_err == sbi_core.SBI_SUCCESS and (flags & F.RELEASE) == 0);
    ziguard.cover(v_err == sbi_core.SBI_SUCCESS and (flags & F.RELEASE) != 0);
    ziguard.cover(v_err == sbi_core.SBI_ERR_DENIED);
    ziguard.cover(v_err == sbi_core.SBI_ERR_INVALID_PARAM);
    ziguard.cover(fail_commit_dying);
    ziguard.cover(!fail_commit_dying);
}

pub export fn proof_plic_claim_inject_eoi_and_release() void {
    hal.proof.initHavoc();
    common.setupProofPlatform(null);
    plic.resetForTest();
    pcore.online_core_count.store(1, .release);

    const base = plic.getPlicBase().?;
    // Delegate phys_irq 32 -> guest 2 and phys_irq 34 -> guest 3 on m_ctx 0.
    const r1 = plic.reserveDelegatedIrqSlot(2, null, true, 32, 32);
    const c1 = plic.commitDelegatedIrqSlot(r1.slot_idx, 2, null, true, 32, 0);
    const r2 = plic.reserveDelegatedIrqSlot(3, null, true, 34, 34);
    const c2 = plic.commitDelegatedIrqSlot(r2.slot_idx, 3, null, true, 34, 0);
    ziguard.assert(
        c1 == sbi_core.SBI_SUCCESS and c2 == sbi_core.SBI_SUCCESS,
        "INV-PLC-008: delegating distinct IRQs to two guests succeeds",
    );

    const spurious = ziguard.any(bool);
    var did_eoi = false;
    if (spurious) {
        plic.proof_mmio.setPendingClaim(0, 33);
        const cl = plic.claimNextExternalIrq(base, 0);
        ziguard.assert(
            cl.phys_irq == 33 and !cl.matched and
                plic.proof_mmio.state.complete_count == 1 and
                plic.proof_mmio.state.last_completed_irq == 33,
            "INV-PLC-008: unmatched IRQ is auto-completed without delivery",
        );
    } else {
        plic.proof_mmio.setPendingClaim(0, 32);
        const cl = plic.claimNextExternalIrq(base, 0);
        ziguard.assert(
            cl.phys_irq == 32 and cl.matched and cl.guest_id == 2 and
                cl.virt_irq == 32 and plic.proof_mmio.state.complete_count == 0,
            "INV-PLC-008: delegated IRQ claims for owning guest & awaits EOI",
        );

        // Wrong-guest, host-passthrough, and non-EOI writes must NOT complete.
        plic.notifyGuestPlicWriteForId(3, false, VIRT_PLIC_EOI_GPA, 32);
        plic.notifyGuestPlicWriteForId(2, true, VIRT_PLIC_EOI_GPA, 32);
        plic.notifyGuestPlicWriteForId(2, false, 0x0c00_0004, 32);
        ziguard.assert(
            plic.proof_mmio.state.complete_count == 0,
            "INV-PLC-008: foreign/passthrough/non-EOI writes never complete",
        );

        did_eoi = ziguard.any(bool);
        if (did_eoi) {
            plic.notifyGuestPlicWriteForId(2, false, VIRT_PLIC_EOI_GPA, 32);
            ziguard.assert(
                plic.proof_mmio.state.complete_count == 1 and
                    plic.proof_mmio.state.last_completed_irq == 32,
                "INV-PLC-008: matching guest EOI forwards physical completion",
            );
            plic.releaseGuestIrqs(2);
        } else {
            // Teardown while IRQ 32 is in_flight MUST auto-complete it!
            plic.releaseGuestIrqs(2);
            ziguard.assert(
                plic.proof_mmio.state.complete_count == 1 and
                    plic.proof_mmio.state.last_completed_irq == 32,
                "INV-PLC-008: releaseGuestIrqs completes in-flight IRQ",
            );
        }
        // Guest 3's IRQ 34 remains active after releasing guest 2.
        ziguard.assert(
            plic.hasActiveDelegatedIrqs(),
            "INV-PLC-008: releaseGuestIrqs preserves other guests' IRQs",
        );
        plic.releaseGuestIrqs(3);
        ziguard.assert(
            !plic.hasActiveDelegatedIrqs(),
            "INV-PLC-008: releasing all guests drops active_count to zero",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(spurious);
    ziguard.cover(!spurious and did_eoi);
    ziguard.cover(!spurious and !did_eoi);
}
