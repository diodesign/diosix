// Formal verification proofs for VM launch policies, quotas, & passthrough.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const api = ctl.api;
const common = ctl.common;
const net = ctl.net;
const run_policy = ctl.vm.run_policy;
const run_opts = run_policy.run_opts;
const quota = ctl.vm.quota;
const bootargs = ctl.loader.fdt_patch.bootargs;
const passthrough = ctl.vm.vm_run.vm_passthrough;

pub const panic = ziguard.panic;

pub export fn proof_vm_run_flags_and_quotas() void {
    const trusted = ziguard.any(bool);
    const is_steward = ziguard.any(bool);
    const is_standby_root = ziguard.any(bool);
    const is_confidential = ziguard.any(bool);
    const is_leaf = ziguard.any(bool);
    const dma_trusted = ziguard.any(bool);
    const delegate_stake = ziguard.any(bool);

    const has_depth = ziguard.any(bool);
    const depth_val = ziguard.any(usize);
    const has_children = ziguard.any(bool);
    const children_val = ziguard.any(usize);

    const opts = run_opts.ParsedRunOptions{
        .trusted = trusted,
        .is_steward = is_steward,
        .is_standby_root = is_standby_root,
        .is_confidential = is_confidential,
        .is_leaf = is_leaf,
        .dma_trusted = dma_trusted,
        .delegate_stake = delegate_stake,
        .max_depth = if (has_depth) depth_val else null,
        .max_children = if (has_children) children_val else null,
    };

    const mode_pick = ziguard.anyRange(u8, 0, 3);
    const eff_mode: net.NetMode = switch (mode_pick) {
        0 => .none,
        1 => .local,
        2 => .wan,
        else => .router,
    };
    const up_cid = ziguard.any(usize);

    const flags = run_policy.buildRunFlags(opts, eff_mode, up_cid);
    ziguard.assert(
        ((flags & api.RunFlags.TRUSTED) != 0) == trusted,
        "INV-VML-001: TRUSTED bit matches opts.trusted",
    );
    ziguard.assert(
        ((flags & api.RunFlags.STEWARD) != 0) == is_steward,
        "INV-VML-001: STEWARD bit matches opts.is_steward",
    );
    ziguard.assert(
        ((flags & api.RunFlags.STANDBY_ROOT) != 0) == is_standby_root,
        "INV-VML-001: STANDBY_ROOT bit matches opts.is_standby_root",
    );
    ziguard.assert(
        ((flags & api.RunFlags.CONFIDENTIAL) != 0) == is_confidential,
        "INV-VML-001: CONFIDENTIAL bit matches opts.is_confidential",
    );
    ziguard.assert(
        ((flags & api.RunFlags.LEAF_NO_CHILDREN) != 0) == is_leaf,
        "INV-VML-001: LEAF_NO_CHILDREN bit matches opts.is_leaf",
    );
    ziguard.assert(
        ((flags & api.RunFlags.DMA_TRUSTED) != 0) == dma_trusted,
        "INV-VML-001: DMA_TRUSTED bit matches opts.dma_trusted",
    );
    ziguard.assert(
        ((flags & api.RunFlags.DELEGATE_STAKE) != 0) ==
            (delegate_stake or is_steward),
        "INV-VML-001: DELEGATE_STAKE set iff delegate_stake or steward",
    );
    ziguard.assert(
        ((flags & api.RunFlags.NET_ISOLATED) != 0) == (eff_mode == .none),
        "INV-VML-001: NET_ISOLATED set iff eff_net_mode is .none",
    );
    const enc_up = (flags >> api.RunFlags.NET_UPSTREAM_SHIFT) &
        api.RunFlags.NET_UPSTREAM_MASK;
    ziguard.assert(
        enc_up == (up_cid & api.RunFlags.NET_UPSTREAM_MASK),
        "INV-VML-001: upstream CID encoded in shift window cleanly",
    );

    const dq = run_policy.computeDepthQuota(opts);
    const cq = run_policy.computeDescendantQuota(opts);
    if (is_leaf) {
        ziguard.assert(
            dq == api.QUOTA_ZERO_SENTINEL and cq == api.QUOTA_ZERO_SENTINEL,
            "INV-VML-001: leaf VMs always receive QUOTA_ZERO_SENTINEL",
        );
    } else {
        if (has_depth) {
            const exp_d: u64 = if (depth_val == 0)
                api.QUOTA_ZERO_SENTINEL
            else
                @intCast(depth_val);
            ziguard.assert(
                dq == exp_d,
                "INV-VML-001: explicit depth 0 maps to QUOTA_ZERO_SENTINEL",
            );
        } else {
            ziguard.assert(dq == 0, "INV-VML-001: unset depth quota is 0");
        }
        if (has_children) {
            const exp_c: u64 = if (children_val == 0)
                api.QUOTA_ZERO_SENTINEL
            else
                @intCast(children_val);
            ziguard.assert(
                cq == exp_c,
                "INV-VML-001: explicit max_children 0 maps to zero sentinel",
            );
        } else {
            ziguard.assert(cq == 0, "INV-VML-001: unset child quota is 0");
        }
    }

    const target_cid = ziguard.any(usize);
    const pcpu_pct = ziguard.any(usize);
    if (quota.resolvePcpuQuotaArg(target_cid, pcpu_pct)) |res| {
        if (pcpu_pct == 0) {
            ziguard.assert(res == 0, "INV-VML-001: zero pCPU pct passes 0");
        } else if (target_cid == common.CID_SELF) {
            ziguard.assert(
                res == pcpu_pct and res <= 100,
                "INV-VML-001: self pCPU quota bounded to 1..100",
            );
        } else {
            ziguard.assert(
                target_cid != common.CID_PARENT and
                    res == pcpu_pct and
                    res <= api.MAX_CHILD_PCPU_QUOTA_PCT,
                "INV-VML-001: child pCPU quota bounded by M-mode 90% cap",
            );
        }
    } else |err| {
        ziguard.assert(pcpu_pct > 0, "INV-VML-001: zero pCPU never errors");
        if (target_cid == common.CID_PARENT) {
            ziguard.assert(
                err == error.InvalidTargetCid,
                "INV-VML-001: parent CID rejected with InvalidTargetCid",
            );
        } else if (target_cid == common.CID_SELF) {
            ziguard.assert(
                pcpu_pct > 100 and err == error.PcpuQuotaOutOfRange,
                "INV-VML-001: self pCPU > 100 fails PcpuQuotaOutOfRange",
            );
        } else {
            ziguard.assert(
                pcpu_pct > api.MAX_CHILD_PCPU_QUOTA_PCT and
                    err == error.ChildPcpuExceedsCeiling,
                "INV-VML-001: child pCPU > 90 fails ChildPcpuExceedsCeiling",
            );
        }
    }

    ziguard.cover(is_leaf and eff_mode == .none and up_cid == 0);
    ziguard.cover(!is_leaf and is_steward and !delegate_stake and up_cid == 5);
    ziguard.cover(target_cid == common.CID_PARENT and pcpu_pct == 50);
    ziguard.cover(target_cid == common.CID_SELF and pcpu_pct == 100);
    ziguard.cover(target_cid >= 2 and pcpu_pct == 91);
}

pub export fn proof_vm_bootargs_validators() void {
    var hbuf: [3]u8 = undefined;
    const hname = ziguard.anySlice(&hbuf);
    const h_ok = bootargs.isValidRfc1123Hostname(hname);
    var bad_h = false;
    for (hname) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '-') bad_h = true;
    }
    const edge_dash = hname.len > 0 and
        (hname[0] == '-' or hname[hname.len - 1] == '-');
    ziguard.assert(
        h_ok == (hname.len > 0 and !bad_h and !edge_dash),
        "INV-VML-002: RFC-1123 hostname exact [A-Za-z0-9-] & no edge dash",
    );

    var cbuf: [3]u8 = undefined;
    const cid_s = ziguard.anySlice(&cbuf);
    const c_ok = bootargs.isValidCloneId(cid_s);
    var bad_hex = false;
    for (cid_s) |c| {
        if (!std.ascii.isHex(c)) bad_hex = true;
    }
    ziguard.assert(
        c_ok == (cid_s.len > 0 and !bad_hex),
        "INV-VML-002: clone ID valid iff non-empty ASCII hex",
    );

    const bits = ziguard.any(usize);
    const seed: [bootargs.ENTROPY_SEED_BYTES]u8 = @splat(0x5a);
    const pool = bootargs.buildRandPoolInfo(seed, bits);
    ziguard.assert(
        pool.buf_size == bootargs.ENTROPY_SEED_BYTES and
            pool.entropy_count >= 0 and
            pool.entropy_count <= bootargs.MAX_CREDIT_BITS,
        "INV-VML-002: RandPoolInfo caps credited entropy at MAX_CREDIT_BITS",
    );
    if (bits <= @as(usize, @intCast(bootargs.MAX_CREDIT_BITS))) {
        ziguard.assert(
            @as(usize, @intCast(pool.entropy_count)) == bits,
            "INV-VML-002: credited bits below cap preserved exactly",
        );
    } else {
        ziguard.assert(
            pool.entropy_count == bootargs.MAX_CREDIT_BITS,
            "INV-VML-002: credited bits above cap clamped to 512",
        );
    }

    ziguard.cover(h_ok and c_ok);
    ziguard.cover(!h_ok and edge_dash);
    ziguard.cover(!h_ok and bad_h);
    ziguard.cover(!c_ok and bad_hex);
    ziguard.cover(bits > @as(usize, @intCast(bootargs.MAX_CREDIT_BITS)));
}

pub export fn proof_vm_passthrough_specs() void {
    const m_pick = ziguard.anyRange(u8, 0, 6);
    const m_res = switch (m_pick) {
        0 => passthrough.parseMmioSpec("0x1000:0x1000"),
        1 => passthrough.parseMmioSpec("0x1000:0x1000:ro"),
        2 => passthrough.parseMmioSpec("0x1000:0x1000:rw"),
        3 => passthrough.parseMmioSpec("0x1001:0x1000"),
        4 => passthrough.parseMmioSpec("0x1000:0x0"),
        5 => passthrough.parseMmioSpec("0x1000:0x1000:x"),
        else => passthrough.parseMmioSpec("0xfffffffffffff000:0x2000"),
    };
    if (m_res) |spec| {
        ziguard.assert(
            m_pick <= 2,
            "INV-VML-003: invalid/unaligned/overflow MMIO specs rejected",
        );
        ziguard.assert(
            (spec.host_pa & 0xfff) == 0 and
                (spec.size & 0xfff) == 0 and
                spec.size > 0 and
                spec.size <= api.MAX_CHILD_MMIO_SIZE_BYTES,
            "INV-VML-003: accepted MMIO spec is page-aligned and bounded",
        );
        ziguard.assert(
            spec.read_only == (m_pick == 1),
            "INV-VML-003: read_only bit matches explicit :ro mode",
        );
    } else |_| {
        ziguard.assert(
            m_pick >= 3,
            "INV-VML-003: valid aligned MMIO specs always parse cleanly",
        );
    }

    const q_pick = ziguard.anyRange(u8, 0, 6);
    const q_res = switch (q_pick) {
        0 => passthrough.parseIrqSpec("32"),
        1 => passthrough.parseIrqSpec("150:48"),
        2 => passthrough.parseIrqSpec("0"),
        3 => passthrough.parseIrqSpec("5"),
        4 => passthrough.parseIrqSpec("150"),
        5 => passthrough.parseIrqSpec("1024:32"),
        else => passthrough.parseIrqSpec("32:128"),
    };
    if (q_res) |irq| {
        ziguard.assert(
            q_pick <= 1,
            "INV-VML-003: out-of-range phys/virt IRQs always rejected",
        );
        ziguard.assert(
            irq.phys_irq > 0 and irq.phys_irq < 1024,
            "INV-VML-003: accepted physical IRQ within PLIC range 1..1023",
        );
        if (q_pick == 0) {
            ziguard.assert(
                irq.phys_irq == 32 and irq.virt_irq == 0,
                "INV-VML-003: direct IRQ keeps virt_irq=0 when in 16..127",
            );
        } else {
            ziguard.assert(
                irq.phys_irq == 150 and irq.virt_irq == 48,
                "INV-VML-003: remapped IRQ preserves exact phys:virt pair",
            );
        }
    } else |_| {
        ziguard.assert(
            q_pick >= 2,
            "INV-VML-003: valid PLIC IRQ specs always parse cleanly",
        );
    }

    ziguard.cover(m_pick == 0 and q_pick == 0);
    ziguard.cover(m_pick == 1 and q_pick == 1);
    ziguard.cover(m_pick == 3 and q_pick == 4);
    ziguard.cover(m_pick == 6 and q_pick == 6);
}
