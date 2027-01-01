// Formal verification proofs for reproducible build metadata PII redaction
// and C-string integrity (`hypervisor/core/metadata.zig`, INV-META-001).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const ziguard = @import("ziguard");
const hv = @import("hv");
const meta = hv.metadata;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

fn cstrEql(ptr: [*:0]const u8, expected: []const u8) bool {
    for (expected, 0..) |ch, i| {
        if (ptr[i] != ch) return false;
    }
    return ptr[expected.len] == 0;
}

pub export fn proof_metadata_reproducible_redaction() void {
    const mode_raw = ziguard.any(u2);
    const mode: std.builtin.OptimizeMode = switch (mode_raw) {
        0 => .debug,
        1 => .safe,
        2 => .fast,
        3 => .small,
    };

    var user_buf: [5]u8 = undefined;
    var host_buf: [5]u8 = undefined;
    for (0..4) |i| {
        user_buf[i] = ziguard.any(u8);
        host_buf[i] = ziguard.any(u8);
    }
    user_buf[4] = 0;
    host_buf[4] = 0;

    const user_ptr: [*:0]const u8 = @ptrCast(&user_buf);
    const host_ptr: [*:0]const u8 = @ptrCast(&host_buf);

    const repro = meta.isReproducibleMode(mode);
    const sel_user = meta.selectBuildUser(mode, user_ptr);
    const sel_host = meta.selectBuildHostname(mode, host_ptr);

    ziguard.assert(
        repro == (mode != .debug),
        "INV-META-001: all non-debug OptimizeModes enforce reproducible mode",
    );

    if (mode == .debug) {
        ziguard.assert(
            sel_user == user_ptr and sel_host == host_ptr,
            "INV-META-001: debug mode forwards raw build user and hostname",
        );
    } else {
        ziguard.assert(
            sel_user != user_ptr and cstrEql(sel_user, "release"),
            "INV-META-001: non-debug modes redact build_user to \"release\"",
        );
        ziguard.assert(
            sel_host != host_ptr and cstrEql(sel_host, "reproducible"),
            "INV-META-001: non-debug modes redact build_hostname",
        );
    }

    // Verify actual exported linker symbols match the active build mode.
    if (builtin.mode == .debug) {
        ziguard.assert(
            cstrEql(meta.build_user, "dev-user") and
                cstrEql(meta.build_hostname, "dev-host"),
            "INV-META-001: exported symbols forward raw identity in Debug",
        );
    } else {
        ziguard.assert(
            cstrEql(meta.build_user, "release") and
                cstrEql(meta.build_hostname, "reproducible"),
            "INV-META-001: exported symbols redact identity in Release builds",
        );
    }

    // Verify embedded-NUL validator across arbitrary symbolic slices.
    const slen = ziguard.anyRange(usize, 0, 4);
    const slice = user_buf[0..slen];
    var expected_valid = true;
    for (0..slen) |i| {
        if (slice[i] == 0) expected_valid = false;
    }
    const got_valid = meta.isValidMetadataSlice(slice);
    ziguard.assert(
        got_valid == expected_valid,
        "INV-META-001: isValidMetadataSlice detects embedded NULs exactly",
    );

    ziguard.cover(mode == .debug);
    ziguard.cover(mode == .safe);
    ziguard.cover(mode == .fast);
    ziguard.cover(mode == .small);
    ziguard.cover(got_valid and slen > 0);
    ziguard.cover(!got_valid);
}
