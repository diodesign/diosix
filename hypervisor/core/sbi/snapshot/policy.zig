// Pure SBI snapshot confidentiality gate, CSR sanitizers, and device checks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const arch = @import("interface").riscv;
const snap_abi = @import("interface").sbi.snapshot;

pub const ChildSecurityFlags = struct {
    is_confidential: bool = false,
    is_steward: bool = false,
    is_standby_root: bool = false,
    is_dma_trusted: bool = false,
};

/// GAP-001 fail-closed confidentiality & governance snapshot gate: forbids
/// pause/save/restore/resume on confidential, steward, standby-root, or
/// DMA-trusted children.
pub fn isSnapshotForbidden(flags: ChildSecurityFlags) bool {
    return flags.is_confidential or
        flags.is_steward or
        flags.is_standby_root or
        flags.is_dma_trusted;
}

/// Sanitizes restored guest `mstatus`: clamps `MPP` to User or Supervisor
/// (never Machine or reserved), preserves only `SUM | MXR`, forces
/// `MPIE | MPV | TW`, and enables `FS_DIRTY` / `VS_DIRTY` strictly when
/// host FP / Vector context switching is active.
pub fn sanitizeMstatus(
    saved_mstatus: u64,
    host_supports_fp: bool,
    host_supports_vec: bool,
) u64 {
    const mpp_raw = saved_mstatus & arch.MSTATUS.MPP_MASK;
    const mpp: u64 = if (mpp_raw == arch.MSTATUS.MPP_USER)
        arch.MSTATUS.MPP_USER
    else
        arch.MSTATUS.MPP_SUPERVISOR;
    const safe_trans = saved_mstatus & (arch.MSTATUS.SUM | arch.MSTATUS.MXR);
    var out: u64 = mpp | safe_trans | arch.MSTATUS.MPIE |
        arch.MSTATUS.MPV | arch.MSTATUS.TW;
    if (host_supports_fp) out |= arch.MSTATUS.FS_DIRTY;
    if (host_supports_vec) out |= arch.MSTATUS.VS_DIRTY;
    return out;
}

/// Sanitizes restored guest `hstatus`: forces `SPV` (virtualized mode) and
/// preserves only `SPVP | GVA`, stripping all hypervisor control bits.
pub fn sanitizeHstatus(saved_hstatus: u64) u64 {
    const safe_bits = saved_hstatus & (arch.HSTATUS.SPVP | arch.HSTATUS.GVA);
    return arch.HSTATUS.SPV | safe_bits;
}

/// Validates a single VirtQueue descriptor ring geometry against `max_q`.
pub fn validateVirtQueue(max_q: u16, src: snap_abi.SnapshotVirtQueue) bool {
    if (src.num != 0 and
        (src.num > max_q or !std.math.isPowerOfTwo(src.num)))
    {
        return false;
    }
    if (src.ready != 0) {
        if (src.num == 0 or src.num > max_q or
            !std.math.isPowerOfTwo(src.num)) return false;
        if (src.desc_gpa == 0 or src.driver_gpa == 0 or src.device_gpa == 0) {
            return false;
        }
    }
    return true;
}

/// Pure validation of snapshot VirtIO queues and VirtIO-blk backing GPA span
/// against guest RAM `[ram_base, ram_base + ram_size)`.
pub fn validateDeviceState(
    net_max_q: u16,
    blk_max_q: u16,
    vsock_max_q: u16,
    ram_base: u64,
    ram_size: u64,
    net: *const snap_abi.SnapshotVirtioNet,
    blk: *const snap_abi.SnapshotVirtioBlk,
    vsock: *const snap_abi.SnapshotVirtioVsock,
) bool {
    for (0..2) |i| {
        if (!validateVirtQueue(net_max_q, net.queues[i])) return false;
    }
    if (!validateVirtQueue(blk_max_q, blk.queue)) return false;

    if (blk.capacity_bytes > 0) {
        if (ram_size == 0) return false;
        const blk_end = std.math.add(
            u64,
            blk.backing_gpa,
            blk.capacity_bytes,
        ) catch return false;
        const ram_end = std.math.add(u64, ram_base, ram_size) catch
            return false;
        if (blk.backing_gpa < ram_base or blk_end > ram_end) {
            return false;
        }
    } else if (blk.backing_gpa != 0) {
        if (ram_size == 0) return false;
        const ram_end = std.math.add(u64, ram_base, ram_size) catch
            return false;
        if (blk.backing_gpa < ram_base or blk.backing_gpa >= ram_end) {
            return false;
        }
    }

    for (0..3) |i| {
        if (!validateVirtQueue(vsock_max_q, vsock.queues[i])) return false;
    }
    return true;
}

test "snapshot/policy: GAP-001 gate, CSR sanitizers, and device checks" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expect(!isSnapshotForbidden(.{}));
    try t.expect(isSnapshotForbidden(.{ .is_confidential = true }));
    try t.expect(isSnapshotForbidden(.{ .is_steward = true }));
    try t.expect(isSnapshotForbidden(.{ .is_standby_root = true }));
    try t.expect(isSnapshotForbidden(.{ .is_dma_trusted = true }));

    const ms = sanitizeMstatus(std.math.maxInt(u64), false, false);
    try t.expectEqual(
        @as(u64, arch.MSTATUS.MPP_SUPERVISOR),
        ms & arch.MSTATUS.MPP_MASK,
    );
    try t.expectEqual(@as(u64, 0), ms & arch.MSTATUS.FS_MASK);
    try t.expectEqual(@as(u64, 0), ms & arch.MSTATUS.VS_MASK);
    try t.expectEqual(@as(u64, 0), ms & arch.MSTATUS.MIE);
    try t.expect((ms & arch.MSTATUS.TW) != 0);
    try t.expect((ms & arch.MSTATUS.MPV) != 0);

    const hs = sanitizeHstatus(std.math.maxInt(u64));
    try t.expectEqual(
        @as(u64, arch.HSTATUS.SPV | arch.HSTATUS.SPVP | arch.HSTATUS.GVA),
        hs,
    );

    const net = snap_abi.SnapshotVirtioNet{};
    var blk = snap_abi.SnapshotVirtioBlk{};
    const vsock = snap_abi.SnapshotVirtioVsock{};
    try t.expect(validateDeviceState(
        64,
        64,
        64,
        0x8000_0000,
        0x1000_0000,
        &net,
        &blk,
        &vsock,
    ));
    blk.backing_gpa = 0x8000_0000;
    blk.capacity_bytes = 0x1000_0001;
    try t.expect(!validateDeviceState(
        64,
        64,
        64,
        0x8000_0000,
        0x1000_0000,
        &net,
        &blk,
        &vsock,
    ));
}
