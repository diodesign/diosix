// Formal verification proofs for snapshot restore policy, headroom, & .mem.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const common = ctl.common;
const net = ctl.net;
const snap_io = ctl.storage.snapshot.snap_io;
const snap_mem = ctl.storage.snapshot.snap_mem;
const snap_restore = ctl.storage.snapshot.restore;

pub const panic = ziguard.panic;

fn modeRank(m: net.NetMode) u8 {
    return switch (m) {
        .none => 0,
        .local => 1,
        .wan => 2,
        .router => 2,
    };
}

pub export fn proof_snapshot_restore_policy_and_headroom() void {
    const p_pick = ziguard.anyRange(u8, 0, 3);
    const c_pick = ziguard.anyRange(u8, 0, 3);
    const p_mode: net.NetMode = switch (p_pick) {
        0 => .none,
        1 => .local,
        2 => .wan,
        else => .router,
    };
    const c_mode: net.NetMode = switch (c_pick) {
        0 => .none,
        1 => .local,
        2 => .wan,
        else => .router,
    };

    const clamped = snap_restore.reattenuateNetMode(p_mode, c_mode);
    ziguard.assert(
        net.policy.isModeWithinSelfCeiling(p_mode, clamped),
        "INV-STG-004: restored net mode always stays within parent ceiling I1",
    );
    ziguard.assert(
        modeRank(clamped) <= modeRank(c_mode),
        "INV-STG-004: reattenuateNetMode never upgrades child network mode",
    );

    const up_cid = ziguard.any(usize);
    const rtr_alive = ziguard.any(bool);
    const route = snap_io.validateRestoreRoute(clamped, up_cid, rtr_alive);
    if (clamped == .none) {
        ziguard.assert(
            route.mode == .none and route.upstream_cid == 0,
            "INV-STG-004: air-gapped child clears upstream_cid to 0",
        );
    } else if (up_cid >= common.CID_FIRST_CHILD) {
        if (rtr_alive) {
            ziguard.assert(
                route.mode == clamped and route.upstream_cid == up_cid,
                "INV-STG-004: live router upstream preserved on restore",
            );
        } else {
            ziguard.assert(
                route.mode == .none and route.upstream_cid == 0,
                "INV-STG-004: dead router upstream fails closed to .none",
            );
        }
    } else {
        ziguard.assert(
            route.mode == clamped and route.upstream_cid == 0,
            "INV-STG-004: direct-parent route keeps clamped mode & upstream 0",
        );
    }

    const avail = ziguard.any(u64);
    const pending = ziguard.any(u64);
    const ok_space = snap_io.hasEnoughDiskHeadroom(avail, pending);
    const needed_128: u128 = @as(u128, pending) +
        @as(u128, snap_io.MIN_FREE_DISK_RESERVE_BYTES);
    ziguard.assert(
        ok_space == (@as(u128, avail) >= needed_128),
        "INV-STG-004: disk headroom exact in u128 with zero u64 wraparound",
    );

    ziguard.cover(p_mode == .local and c_mode == .wan);
    ziguard.cover(clamped != .none and up_cid >= 2 and !rtr_alive);
    ziguard.cover(clamped != .none and up_cid >= 2 and rtr_alive);
    ziguard.cover(ok_space);
    ziguard.cover(!ok_space and pending > std.math.maxInt(u64) - 1024);
}

pub export fn proof_snapshot_mem_validation() void {
    const base_gpa = ziguard.any(usize);
    const ram_mb = ziguard.any(usize);

    if (snap_mem.validateSnapshotMemBytes(
        snap_mem.SNAP_MEM_MAGIC,
        base_gpa,
        ram_mb,
    )) |res| {
        const eff_mb = if (ram_mb > 0) ram_mb else 256;
        const eff_base = if (base_gpa > 0)
            base_gpa
        else
            snap_mem.GUEST_BASE_GPA;
        ziguard.assert(
            res.eff_base == eff_base and
                (res.eff_base & (snap_mem.PAGE_BYTES - 1)) == 0 and
                res.total_bytes == eff_mb * 1024 * 1024 and
                res.total_bytes <= snap_mem.MAX_SNAPSHOT_RAM_BYTES and
                @as(u128, res.eff_base) + @as(u128, res.total_bytes) <=
                    @as(u128, std.math.maxInt(usize)),
            "INV-STG-005: validated snapshot base/RAM aligned & overflow-free",
        );
    } else |_| {
        const eff_mb: u128 = if (ram_mb > 0) ram_mb else 256;
        const total_128: u128 = eff_mb * (1024 * 1024);
        const eff_base: usize =
            if (base_gpa > 0) base_gpa else snap_mem.GUEST_BASE_GPA;
        const bad = total_128 > snap_mem.MAX_SNAPSHOT_RAM_BYTES or
            (eff_base & (snap_mem.PAGE_BYTES - 1)) != 0 or
            @as(u128, eff_base) + total_128 >
                @as(u128, std.math.maxInt(usize));
        ziguard.assert(
            bad,
            "INV-STG-005: empty valid-magic snapshot fails iff base/RAM bad",
        );
    }

    // Exercise record header parsing with symbolic offset, length, & magic
    // on a compact 20B buffer (header + 12B record header, missing page body).
    const rec_hdr_total =
        snap_mem.SNAP_MEM_MAGIC.len + snap_mem.SNAP_RECORD_HDR_LEN;
    var rec_buf: [rec_hdr_total]u8 = @splat(0);
    const bad_magic = ziguard.any(bool);
    if (!bad_magic) {
        @memmove(
            rec_buf[0..snap_mem.SNAP_MEM_MAGIC.len],
            snap_mem.SNAP_MEM_MAGIC,
        );
    }
    const rec_off = ziguard.any(u64);
    const rec_len = ziguard.any(u32);
    std.mem.writeInt(
        u64,
        rec_buf[snap_mem.SNAP_MEM_MAGIC.len..][0..8],
        rec_off,
        .little,
    );
    std.mem.writeInt(
        u32,
        rec_buf[snap_mem.SNAP_MEM_MAGIC.len + 8 ..][0..4],
        rec_len,
        .little,
    );

    if (snap_mem.validateSnapshotMemBytes(
        &rec_buf,
        snap_mem.GUEST_BASE_GPA,
        16,
    )) |_| {
        ziguard.assert(
            false,
            "INV-STG-005: truncated/bad-len/OOB sparse record always fails",
        );
    } else |err| {
        ziguard.assert(
            err == error.InvalidSnapshot,
            "INV-STG-005: malformed sparse record returns InvalidSnapshot",
        );
    }

    ziguard.cover(base_gpa == snap_mem.GUEST_BASE_GPA and ram_mb == 16);
    ziguard.cover((base_gpa & 0xfff) != 0);
    ziguard.cover(!bad_magic and rec_len == snap_mem.PAGE_BYTES and
        rec_off == 0);
    ziguard.cover(!bad_magic and rec_len == 0xffff_ffff);
    ziguard.cover(bad_magic);
}

pub export fn proof_snapshot_filename_parsing() void {
    const f_pick = ziguard.anyRange(u8, 0, 3);
    const is_for = switch (f_pick) {
        0 => snap_io.isForensicMemPath("/s/w_forensic-c2.snap.mem"),
        1 => snap_io.isForensicMemPath("/s/forensic-vm_s1.snap.mem"),
        2 => snap_io.isForensicMemPath("/s/web_forensic-c.snap.mem"),
        else => snap_io.isForensicMemPath("/s/web_forensic-c2a.snap.mem"),
    };
    ziguard.assert(
        is_for == (f_pick == 0),
        "INV-STG-005: isForensicMemPath matches only <vm>_forensic-c<N>",
    );

    const s_pick = ziguard.anyRange(u8, 0, 3);
    const has_sfx = switch (s_pick) {
        0 => snap_io.hasSnapSuffix("web_s1.snap", "s1"),
        1 => snap_io.hasSnapSuffix("a_b_s1.snap", "s1"),
        2 => snap_io.hasSnapSuffix("s1.snap", "s1"),
        else => snap_io.hasSnapSuffix("web_xs1.snap", "s1"),
    };
    ziguard.assert(
        has_sfx == (s_pick <= 1),
        "INV-STG-005: hasSnapSuffix enforces exact _<snap_id>.snap boundary",
    );

    const vm_name = switch (s_pick) {
        0 => snap_io.extractTargetVmFromSnapFilename("web_s1.snap"),
        1 => snap_io.extractTargetVmFromSnapFilename("a_b_s1.snap"),
        2 => snap_io.extractTargetVmFromSnapFilename("s1.snap"),
        else => snap_io.extractTargetVmFromSnapFilename("web_xs1.bak"),
    };
    switch (s_pick) {
        0 => ziguard.assert(
            std.mem.eql(u8, vm_name, "web"),
            "INV-STG-005: simple <vm>_<id>.snap extracts exact VM name",
        ),
        1 => ziguard.assert(
            std.mem.eql(u8, vm_name, "a_b"),
            "INV-STG-005: underscore VM name preserved by last-underscore",
        ),
        else => ziguard.assert(
            std.mem.eql(u8, vm_name, "guest"),
            "INV-STG-005: missing separator or .snap suffix returns guest",
        ),
    }

    ziguard.cover(f_pick == 0 and s_pick == 0);
    ziguard.cover(f_pick == 1 and s_pick == 1);
    ziguard.cover(f_pick == 2 and s_pick == 2);
    ziguard.cover(f_pick == 3 and s_pick == 3);
}
