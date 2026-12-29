// Formal verification proofs for SBI snapshot confidentiality & sanitization.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const arch = @import("interface").riscv;
const snap_abi = @import("interface").sbi.snapshot;
const policy = @import("hv").snapshot_policy;

pub const panic = ziguard.panic;

pub export fn proof_snapshot_confidentiality_and_csr_sanitization() void {
    // 1. GAP-001 fail-closed confidentiality & governance snapshot gate.
    const flags = policy.ChildSecurityFlags{
        .is_confidential = ziguard.any(bool),
        .is_steward = ziguard.any(bool),
        .is_standby_root = ziguard.any(bool),
        .is_dma_trusted = ziguard.any(bool),
    };
    const forbidden = policy.isSnapshotForbidden(flags);
    const any_protected = flags.is_confidential or flags.is_steward or
        flags.is_standby_root or flags.is_dma_trusted;
    ziguard.assert(
        forbidden == any_protected,
        "INV-SNP-001: GAP-001 forbids snapshot iff any protected flag is set",
    );

    // 2. Guest mstatus privilege clamping & FP/Vector isolation over all u64.
    const raw_ms = ziguard.any(u64);
    const fp_ok = ziguard.any(bool);
    const vec_ok = ziguard.any(bool);
    const ms = policy.sanitizeMstatus(raw_ms, fp_ok, vec_ok);

    const mpp = ms & arch.MSTATUS.MPP_MASK;
    ziguard.assert(
        mpp == arch.MSTATUS.MPP_USER or mpp == arch.MSTATUS.MPP_SUPERVISOR,
        "INV-SNP-002: sanitizeMstatus clamps MPP to U or S (never M/reserved)",
    );
    ziguard.assert(
        (mpp == arch.MSTATUS.MPP_USER) ==
            ((raw_ms & arch.MSTATUS.MPP_MASK) == arch.MSTATUS.MPP_USER),
        "INV-SNP-002: sanitizeMstatus preserves U-mode and clamps all others",
    );
    const mandatory: u64 = arch.MSTATUS.MPIE | arch.MSTATUS.MPV |
        arch.MSTATUS.TW;
    ziguard.assert(
        (ms & mandatory) == mandatory,
        "INV-SNP-002: sanitizeMstatus enforces MPIE, MPV, and TW",
    );
    const trans_mask: u64 = arch.MSTATUS.SUM | arch.MSTATUS.MXR;
    ziguard.assert(
        (ms & trans_mask) == (raw_ms & trans_mask),
        "INV-SNP-002: sanitizeMstatus preserves SUM and MXR translation bits",
    );
    ziguard.assert(
        (ms & arch.MSTATUS.FS_MASK) ==
            (if (fp_ok) @as(u64, arch.MSTATUS.FS_DIRTY) else 0),
        "INV-SNP-002: sanitizeMstatus enables FS_DIRTY iff host supports FP",
    );
    ziguard.assert(
        (ms & arch.MSTATUS.VS_MASK) ==
            (if (vec_ok) @as(u64, arch.MSTATUS.VS_DIRTY) else 0),
        "INV-SNP-002: sanitizeMstatus enables VS_DIRTY iff host supports RVV",
    );
    const allowed_ms: u64 = arch.MSTATUS.MPP_MASK | trans_mask | mandatory |
        arch.MSTATUS.FS_MASK | arch.MSTATUS.VS_MASK;
    ziguard.assert(
        (ms & ~allowed_ms) == 0,
        "INV-SNP-002: sanitizeMstatus clears MIE, MPRV, TVM, TSR, and unknown",
    );
    ziguard.assert(
        policy.sanitizeMstatus(ms, fp_ok, vec_ok) == ms,
        "INV-SNP-002: sanitizeMstatus is idempotent",
    );

    // 3. Guest hstatus virtualization enforcement over all u64.
    const raw_hs = ziguard.any(u64);
    const hs = policy.sanitizeHstatus(raw_hs);
    const keep_hs: u64 = arch.HSTATUS.SPVP | arch.HSTATUS.GVA;
    ziguard.assert(
        (hs & arch.HSTATUS.SPV) != 0,
        "INV-SNP-003: sanitizeHstatus always forces SPV=1",
    );
    ziguard.assert(
        (hs & keep_hs) == (raw_hs & keep_hs),
        "INV-SNP-003: sanitizeHstatus preserves SPVP and GVA",
    );
    ziguard.assert(
        (hs & ~(keep_hs | arch.HSTATUS.SPV)) == 0,
        "INV-SNP-003: sanitizeHstatus strips HU, VGEIN, VTVM, VTW, and VTSR",
    );
    ziguard.assert(
        policy.sanitizeHstatus(hs) == hs,
        "INV-SNP-003: sanitizeHstatus is idempotent",
    );

    ziguard.cover(!forbidden);
    ziguard.cover(flags.is_confidential and !flags.is_steward);
    ziguard.cover(flags.is_dma_trusted and !flags.is_confidential);
    ziguard.cover((raw_ms & arch.MSTATUS.MPP_MASK) == arch.MSTATUS.MPP_MACHINE);
    ziguard.cover((raw_ms & arch.MSTATUS.MPP_MASK) == arch.MSTATUS.MPP_USER);
    ziguard.cover(fp_ok and !vec_ok);
    ziguard.cover(!fp_ok and vec_ok);
    ziguard.cover((raw_hs & (arch.HSTATUS.HU | arch.HSTATUS.VTW)) != 0);
}

fn anyVirtQueue() snap_abi.SnapshotVirtQueue {
    return .{
        .desc_gpa = ziguard.any(u64),
        .driver_gpa = ziguard.any(u64),
        .device_gpa = ziguard.any(u64),
        .num = ziguard.any(u16),
        .last_avail_idx = ziguard.any(u16),
        .last_used_idx = ziguard.any(u16),
        .ready = ziguard.any(u8),
    };
}

fn queueSpecOk(max_q: u16, q: snap_abi.SnapshotVirtQueue) bool {
    if (q.num != 0 and (q.num > max_q or !std.math.isPowerOfTwo(q.num))) {
        return false;
    }
    if (q.ready != 0) {
        if (q.num == 0 or q.num > max_q or !std.math.isPowerOfTwo(q.num)) {
            return false;
        }
        if (q.desc_gpa == 0 or q.driver_gpa == 0 or q.device_gpa == 0) {
            return false;
        }
    }
    return true;
}

pub export fn proof_snapshot_validate_devices_bounds() void {
    const net_max = ziguard.any(u16);
    const blk_max = ziguard.any(u16);
    const vsock_max = ziguard.any(u16);
    const ram_base = ziguard.any(u64);
    const ram_size = ziguard.any(u64);

    var net = snap_abi.SnapshotVirtioNet{};
    net.queues[0] = anyVirtQueue();
    net.queues[1] = anyVirtQueue();

    var blk = snap_abi.SnapshotVirtioBlk{};
    blk.queue = anyVirtQueue();
    blk.backing_gpa = ziguard.any(u64);
    blk.capacity_bytes = ziguard.any(u64);

    var vsock = snap_abi.SnapshotVirtioVsock{};
    vsock.queues[0] = anyVirtQueue();
    vsock.queues[1] = anyVirtQueue();
    vsock.queues[2] = anyVirtQueue();

    const ok = policy.validateDeviceState(
        net_max,
        blk_max,
        vsock_max,
        ram_base,
        ram_size,
        &net,
        &blk,
        &vsock,
    );

    const q_ok = queueSpecOk(net_max, net.queues[0]) and
        queueSpecOk(net_max, net.queues[1]) and
        queueSpecOk(blk_max, blk.queue) and
        queueSpecOk(vsock_max, vsock.queues[0]) and
        queueSpecOk(vsock_max, vsock.queues[1]) and
        queueSpecOk(vsock_max, vsock.queues[2]);

    const ram_end_opt = std.math.add(u64, ram_base, ram_size) catch null;
    const blk_ok = if (blk.capacity_bytes > 0) blk_check: {
        if (ram_size == 0) break :blk_check false;
        const ram_end = ram_end_opt orelse break :blk_check false;
        const blk_end = std.math.add(
            u64,
            blk.backing_gpa,
            blk.capacity_bytes,
        ) catch break :blk_check false;
        break :blk_check blk.backing_gpa >= ram_base and blk_end <= ram_end;
    } else if (blk.backing_gpa != 0) blk_zero: {
        if (ram_size == 0) break :blk_zero false;
        const ram_end = ram_end_opt orelse break :blk_zero false;
        break :blk_zero blk.backing_gpa >= ram_base and
            blk.backing_gpa < ram_end;
    } else true;

    ziguard.assert(
        ok == (q_ok and blk_ok),
        "INV-SNP-004: validateDeviceState enforces queue & blk RAM bounds",
    );
    ziguard.assert(
        policy.validateVirtQueue(net_max, net.queues[0]) ==
            queueSpecOk(net_max, net.queues[0]),
        "INV-SNP-004: validateVirtQueue enforces power-of-2 & non-zero GPAs",
    );

    ziguard.cover(ok and blk.capacity_bytes > 0 and net.queues[0].ready != 0);
    ziguard.cover(ok and blk.capacity_bytes == 0 and blk.backing_gpa == 0);
    ziguard.cover(!ok and net.queues[0].num == 48);
    ziguard.cover(!ok and net.queues[0].ready != 0 and
        net.queues[0].desc_gpa == 0);
    ziguard.cover(!ok and blk.capacity_bytes > 0 and
        (std.math.add(u64, blk.backing_gpa, blk.capacity_bytes) ==
            error.Overflow));
    ziguard.cover(!ok and blk.capacity_bytes == 0 and blk.backing_gpa != 0 and
        ram_size == 0);
}
