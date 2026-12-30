// Formal verification proofs for virtual disks, seed validation, & catalog.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const disk = ctl.storage.disk;
const seed = ctl.storage.seed;
const catalog = ctl.catalog;

pub const panic = ziguard.panic;

fn hasDotDot(s: []const u8) bool {
    if (s.len < 2) return false;
    var i: usize = 0;
    while (i + 1 < s.len) : (i += 1) {
        if (s[i] == '.' and s[i + 1] == '.') return true;
    }
    return false;
}

pub export fn proof_storage_disk_size_and_label() void {
    const size_mb = ziguard.any(usize);
    const bytes_opt = disk.checkedDiskSizeBytes(size_mb);
    const max_mb: u64 = disk.MAX_VIRTUAL_DISK_BYTES / disk.MIB_BYTES;
    if (bytes_opt) |bytes| {
        ziguard.assert(
            size_mb > 0 and
                @as(u64, size_mb) <= max_mb and
                bytes == @as(u64, size_mb) * disk.MIB_BYTES and
                bytes <= disk.MAX_VIRTUAL_DISK_BYTES,
            "INV-STG-001: checkedDiskSizeBytes exact MiB multiple <= 16TiB",
        );
    } else {
        ziguard.assert(
            size_mb == 0 or @as(u64, size_mb) > max_mb,
            "INV-STG-001: checkedDiskSizeBytes null iff 0 or > 16TiB",
        );
    }

    const s_pick = ziguard.anyRange(u8, 0, 7);
    const parsed = switch (s_pick) {
        0 => disk.parseDiskSizeMb("1GiB"),
        1 => disk.parseDiskSizeMb("512M"),
        2 => disk.parseDiskSizeMb("2048K"),
        3 => disk.parseDiskSizeMb("0M"),
        4 => disk.parseDiskSizeMb("512K"),
        5 => disk.parseDiskSizeMb("100T"),
        6 => disk.parseDiskSizeMb(""),
        else => disk.parseDiskSizeMb("99999999999999999999G"),
    };
    switch (s_pick) {
        0 => ziguard.assert(
            parsed != null and parsed.? == 1024,
            "INV-STG-001: 1GiB parses to 1024 MiB",
        ),
        1 => ziguard.assert(
            parsed != null and parsed.? == 512,
            "INV-STG-001: 512M parses to 512 MiB",
        ),
        2 => ziguard.assert(
            parsed != null and parsed.? == 2,
            "INV-STG-001: 2048K parses to 2 MiB",
        ),
        else => ziguard.assert(
            parsed == null,
            "INV-STG-001: zero, sub-MiB, unknown unit, & overflow return null",
        ),
    }

    var lbuf: [3]u8 = undefined;
    const raw_lbl = ziguard.anySlice(&lbuf);
    var out_lbl: [disk.EXT4_LABEL_MAX + 1]u8 = undefined;
    const lbl = disk.ext4LabelZ(raw_lbl, &out_lbl);
    ziguard.assert(
        lbl.len > 0 and lbl.len <= disk.EXT4_LABEL_MAX and
            out_lbl[lbl.len] == 0,
        "INV-STG-001: ext4LabelZ is non-empty, <=16B, and NUL-terminated",
    );
    if (raw_lbl.len == 0) {
        ziguard.assert(
            std.mem.eql(u8, lbl, "diosix-data"),
            "INV-STG-001: empty label defaults to diosix-data",
        );
    } else {
        ziguard.assert(
            lbl.len == raw_lbl.len,
            "INV-STG-001: short non-empty label preserves exact length",
        );
    }

    ziguard.cover(bytes_opt != null and s_pick == 0 and raw_lbl.len == 0);
    ziguard.cover(bytes_opt == null and size_mb > max_mb and s_pick == 4);
    ziguard.cover(s_pick == 5 and raw_lbl.len > 0);
    ziguard.cover(s_pick == 7);
}

pub export fn proof_storage_seed_validation() void {
    var hbuf: [3]u8 = undefined;
    const hname = ziguard.anySlice(&hbuf);
    const h_ok = seed.isValidSeedHostname(hname);
    var bad_ch = false;
    for (hname) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '.';
        if (!ok) bad_ch = true;
    }
    const edge_dash = hname.len > 0 and
        (hname[0] == '-' or hname[hname.len - 1] == '-');
    ziguard.assert(
        h_ok == (hname.len > 0 and !bad_ch and !edge_dash),
        "INV-STG-002: seed hostname blocks YAML/newline injection & bad chars",
    );

    const m_pick = ziguard.anyRange(u8, 0, 5);
    const is_media = switch (m_pick) {
        0 => catalog.isInstallerMediaFormat("iso9660", "a.bin"),
        1 => catalog.isInstallerMediaFormat("raw", "a.bin"),
        2 => catalog.isInstallerMediaFormat("", "a.iso"),
        3 => catalog.isInstallerMediaFormat("", "a.img"),
        4 => catalog.isInstallerMediaFormat("elf", "a.elf"),
        else => catalog.isInstallerMediaFormat("", "a.bin"),
    };
    ziguard.assert(
        is_media == (m_pick <= 3),
        "INV-STG-002: isInstallerMediaFormat routes iso9660/raw/.iso/.img",
    );

    // Reject malformed short digest lengths fail-closed before hex scan.
    ziguard.assert(
        !catalog.isValidDigestHex(hname),
        "INV-STG-002: short non-64/96 strings never pass digest validation",
    );

    ziguard.cover(h_ok and m_pick == 0);
    ziguard.cover(!h_ok and bad_ch and m_pick == 2);
    ziguard.cover(!h_ok and edge_dash and m_pick == 4);
    ziguard.cover(m_pick == 5);
}

pub export fn proof_storage_catalog_url_and_name() void {
    var nbuf: [3]u8 = undefined;
    const name = ziguard.anySlice(&nbuf);
    const n_ok = catalog.isValidImageName(name);
    var bad_n = false;
    for (name) |c| {
        const ok = std.ascii.isAlphanumeric(c) or
            c == '.' or c == '_' or c == '-';
        if (!ok) bad_n = true;
    }
    const lead_bad = name.len > 0 and (name[0] == '.' or name[0] == '-');
    const dd = hasDotDot(name);
    ziguard.assert(
        n_ok == (name.len > 0 and !lead_bad and !dd and !bad_n),
        "INV-STG-003: isValidImageName blocks traversal, leading ./-, & meta",
    );

    const u_pick = ziguard.anyRange(u8, 0, 7);
    const u_ok = switch (u_pick) {
        0 => catalog.isValidUrl("https://a.org/13/a.iso"),
        1 => catalog.isValidUrl("file:///boot/Image"),
        2 => catalog.isValidUrl("http://a.org/a.iso"),
        3 => catalog.isValidUrl("https://a.org/HEAD/latest/a"),
        4 => catalog.isValidUrl("https://a.org/current/a"),
        5 => catalog.isValidUrl("file:///boot/../etc/p"),
        6 => catalog.isValidUrl("https://a.org/a;id"),
        else => catalog.isValidUrl("https://a.org/a\"x"),
    };
    ziguard.assert(
        u_ok == (u_pick <= 1),
        "INV-STG-003: catalog URL rejects http, rolling paths, .., & meta",
    );

    const fname = switch (u_pick) {
        0 => catalog.extractSafeFilename("https://a.org/13/a.iso"),
        1 => catalog.extractSafeFilename("file:///boot/Image"),
        6 => catalog.extractSafeFilename("https://a.org/a;id"),
        7 => catalog.extractSafeFilename("https://a.org/a\"x"),
        else => catalog.extractSafeFilename("https://a.org/a.iso"),
    };
    if (u_pick <= 1) {
        ziguard.assert(
            fname != null,
            "INV-STG-003: safe URL yields valid extracted image filename",
        );
    } else if (u_pick >= 6) {
        ziguard.assert(
            fname == null,
            "INV-STG-003: shell-meta basename rejected by extractSafeFilename",
        );
    }

    ziguard.cover(n_ok and u_pick == 0);
    ziguard.cover(!n_ok and dd and u_pick == 3);
    ziguard.cover(!n_ok and lead_bad and u_pick == 5);
    ziguard.cover(u_pick == 2);
    ziguard.cover(u_pick == 6);
}
