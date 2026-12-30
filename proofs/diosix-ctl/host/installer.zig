// Formal verification proofs for host installer sizing, validation, & GPT plan.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const host = ctl.host;
const installer = ctl.installer;

pub const panic = ziguard.panic;

const MIB_BYTES: u64 = 1024 * 1024;
const DEFAULT_DATA_PART_MB: u64 = 512;
const MAX_INSTALL_IMAGE_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;

pub export fn proof_installer_sizing() void {
    const boot_mb = ziguard.any(usize);
    const state_mb = ziguard.any(usize);
    const total = installer.apply.checkedInstallTotalBytes(boot_mb, state_mb);

    const max_mb: u64 = MAX_INSTALL_IMAGE_BYTES / MIB_BYTES;
    if (total) |bytes| {
        ziguard.assert(
            bytes >= DEFAULT_DATA_PART_MB * MIB_BYTES and
                bytes <= MAX_INSTALL_IMAGE_BYTES,
            "INV-HST-007: total install image stays within [512MiB, 16TiB]",
        );
        ziguard.assert(
            (bytes % MIB_BYTES) == 0,
            "INV-HST-007: total install image size is exact MiB multiple",
        );
        const total_mb = bytes / MIB_BYTES;
        ziguard.assert(
            total_mb <= max_mb and
                @as(u64, boot_mb) <= total_mb and
                @as(u64, state_mb) <= total_mb - @as(u64, boot_mb) and
                total_mb == @as(u64, boot_mb) + @as(u64, state_mb) +
                    DEFAULT_DATA_PART_MB,
            "INV-HST-007: checkedInstallTotalBytes matches exact MiB sum",
        );
    } else {
        const b64: u128 = @as(u128, boot_mb);
        const s64: u128 = @as(u128, state_mb);
        ziguard.assert(
            b64 + s64 + DEFAULT_DATA_PART_MB > max_mb,
            "INV-HST-007: null returned iff MiB sum exceeds 16TiB cap",
        );
    }

    const m_pick = ziguard.anyRange(u8, 0, 4);
    const m_str: []const u8 = switch (m_pick) {
        0 => "basic",
        1 => "guided",
        2 => "expert",
        3 => "declarative",
        else => "other",
    };
    const mode = installer.InstallMode.fromStr(m_str);
    switch (m_pick) {
        0, 1 => ziguard.assert(
            mode != null and mode.? == .basic,
            "INV-HST-009: basic/guided aliases map to InstallMode.basic",
        ),
        2, 3 => ziguard.assert(
            mode != null and mode.? == .expert,
            "INV-HST-009: expert/declarative map to InstallMode.expert",
        ),
        else => ziguard.assert(
            mode == null,
            "INV-HST-009: unrecognized install mode fails closed to null",
        ),
    }

    ziguard.cover(total != null and boot_mb == 256 and state_mb == 512);
    ziguard.cover(total == null and boot_mb > max_mb);
    ziguard.cover(m_pick == 0);
    ziguard.cover(m_pick == 2);
    ziguard.cover(m_pick == 4);
}

pub export fn proof_installer_partitions() void {
    const d_pick = ziguard.anyRange(u8, 0, 4);
    const dev: []const u8 = switch (d_pick) {
        0 => "/dev/nvme0",
        1 => "/dev/mmcblk0",
        2 => "/dev/loop0",
        3 => "/dev/vda",
        else => "/dev/sda",
    };
    const sep = installer.apply.partitionSeparator(dev);
    if (d_pick <= 2) {
        ziguard.assert(
            sep.len == 1 and sep[0] == 'p',
            "INV-HST-009: nvme/mmcblk/loop devices require 'p' separator",
        );
    } else {
        ziguard.assert(
            sep.len == 0,
            "INV-HST-009: virtio/scsi block devices use empty separator",
        );
    }

    ziguard.cover(d_pick == 0);
    ziguard.cover(d_pick == 1);
    ziguard.cover(d_pick == 3);
}

pub export fn proof_installer_hostname() void {
    var hbuf: [3]u8 = undefined;
    const hname = ziguard.anySlice(&hbuf);
    const h_ok = installer.isValidHostname(hname);
    var has_bad_hch = false;
    for (hname) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '.';
        if (!ok) has_bad_hch = true;
    }
    if (h_ok) {
        ziguard.assert(
            hname.len > 0 and !has_bad_hch,
            "INV-HST-008: valid hostname is non-empty RFC-1123 charset",
        );
        ziguard.assert(
            hname[0] != '-' and hname[0] != '.' and
                hname[hname.len - 1] != '-' and hname[hname.len - 1] != '.',
            "INV-HST-008: valid hostname has no leading/trailing dash or dot",
        );
    }

    ziguard.cover(h_ok);
    ziguard.cover(!h_ok and has_bad_hch);
    ziguard.cover(!h_ok and hname.len > 0 and hname[0] == '-');
}

pub export fn proof_installer_plan_validation() void {
    const disk_pick = ziguard.anyRange(u8, 0, 5);
    const disk: []const u8 = switch (disk_pick) {
        0 => "/dev/nvme0",
        1 => "/var/lib/diosix/d",
        2 => "/tmp/a",
        3 => "/dev/../e",
        4 => "/dev/a;b",
        else => "vda",
    };
    const ed_pick = ziguard.anyRange(u8, 0, 3);
    const ed: []const u8 = switch (ed_pick) {
        0 => "core",
        1 => "swarm",
        2 => "personal",
        else => "other",
    };
    const img_pick = ziguard.anyRange(u8, 0, 3);
    const pimg: []const u8 = switch (img_pick) {
        0 => "",
        1 => "/a/b.img",
        2 => "/a/../b",
        else => "bad\"q",
    };
    const kf_pick = ziguard.anyRange(u8, 0, 2);
    const kf: []const u8 = switch (kf_pick) {
        0 => "",
        1 => "/a/k.env",
        else => "/a/../k",
    };

    const plan = installer.InstallPlan{
        .target_disk = disk,
        .hostname = "node-1",
        .edition = ed,
        .personal_image = pimg,
        .llm_key_file = kf,
    };
    const res = host.validateHostInstallPlan(&plan);
    const disk_valid = disk_pick == 0 or disk_pick == 1;
    const ed_valid = ed_pick <= 2;
    const img_valid = img_pick <= 1;
    const kf_valid = kf_pick <= 1;
    const all_valid = disk_valid and ed_valid and img_valid and kf_valid;

    if (res) |_| {
        ziguard.assert(
            all_valid,
            "INV-HST-008: validateHostInstallPlan accepts iff all checks pass",
        );
    } else |err| {
        ziguard.assert(
            !all_valid,
            "INV-HST-008: valid install plan never fails validation",
        );
        if (!disk_valid) {
            ziguard.assert(
                err == error.InvalidTargetDisk,
                "INV-HST-008: unsafe disk path fails InvalidTargetDisk",
            );
        } else if (!ed_valid) {
            ziguard.assert(
                err == error.InvalidEdition,
                "INV-HST-008: unknown edition fails InvalidEdition",
            );
        } else if (!img_valid) {
            ziguard.assert(
                err == error.InvalidPersonalImage,
                "INV-HST-008: unsafe personal_image fails InvalidPersonalImage",
            );
        } else {
            ziguard.assert(
                err == error.InvalidLlmKeyFile,
                "INV-HST-008: unsafe llm_key_file fails InvalidLlmKeyFile",
            );
        }
    }

    ziguard.cover(all_valid and disk_pick == 0);
    ziguard.cover(disk_pick == 2);
    ziguard.cover(disk_valid and ed_valid and img_pick == 2);
    ziguard.cover(disk_valid and ed_valid and img_valid and kf_pick == 2);
}
