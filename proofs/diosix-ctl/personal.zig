// Formal verification proofs for Diosix Personal desktop config & passthrough.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const personal = ctl.personal;
const config = personal.config;
const launch = personal.launch;

pub const panic = ziguard.panic;

fn hasDotDot(s: []const u8) bool {
    if (s.len < 2) return false;
    var i: usize = 0;
    while (i + 1 < s.len) : (i += 1) {
        if (s[i] == '.' and s[i + 1] == '.') return true;
    }
    return false;
}

pub export fn proof_personal_unbind_symbolic() void {
    var sbuf: [4]u8 = undefined;
    const spec = ziguard.anySlice(&sbuf);
    const parsed = launch.parsePlatformUnbindSpec(spec);

    var has_slash_or_ctrl = false;
    for (spec) |c| {
        if (c == '/' or c == '\\' or c <= 0x20 or c >= 0x7f) {
            has_slash_or_ctrl = true;
        }
    }
    const dd = hasDotDot(spec);

    if (parsed) |p| {
        ziguard.assert(
            p.drv.len > 0 and p.dev.len > 0,
            "INV-PRS-001: parsed unbind spec has non-empty driver and device",
        );
        ziguard.assert(
            p.drv.len + 1 + p.dev.len == spec.len and
                spec[p.drv.len] == ':',
            "INV-PRS-001: parsed unbind spec splits exactly at ':' separator",
        );
        ziguard.assert(
            p.drv[0] != '.' and p.dev[0] != '.',
            "INV-PRS-001: unbind driver and device reject leading dot",
        );
        ziguard.assert(
            !has_slash_or_ctrl and !dd,
            "INV-PRS-001: DSX-049 unbind spec rejects slash, ctrl, and '..'",
        );
    }

    ziguard.cover(parsed != null);
    ziguard.cover(parsed == null and dd);
    ziguard.cover(parsed == null and has_slash_or_ctrl);
}

pub export fn proof_personal_dma_policy() void {
    var cfg = config.PersonalConfig{
        .strings = undefined,
        .default_profile = "desktop",
        .auto_start = false,
        .desktop = .{ .dma_trusted = ziguard.any(bool) },
        .profile_count = 2,
    };
    const gpu_dma = ziguard.any(bool);
    const work_dma = ziguard.any(bool);
    cfg.profiles[0] = .{ .name = "gpu", .dma_trusted = gpu_dma };
    cfg.profiles[1] = .{ .name = "work", .dma_trusted = work_dma };

    const def_pick = ziguard.anyRange(u8, 0, 2);
    cfg.default_profile = switch (def_pick) {
        0 => "desktop",
        1 => "gpu",
        else => "work",
    };
    const act_pick = ziguard.anyRange(u8, 0, 3);
    const active_name: []const u8 = switch (act_pick) {
        0 => "",
        1 => "gpu",
        2 => "work",
        else => "unknown",
    };
    const eff = personal.resolveEffectiveDmaTrusted(&cfg, active_name);
    const expected = switch (act_pick) {
        0 => switch (def_pick) {
            0 => cfg.desktop.dma_trusted,
            1 => gpu_dma,
            else => work_dma,
        },
        1 => gpu_dma,
        2 => work_dma,
        else => cfg.desktop.dma_trusted,
    };
    ziguard.assert(
        eff == expected,
        "INV-PRS-003: dma_trusted follows exact active/default/desktop order",
    );
    if (!cfg.desktop.dma_trusted and !gpu_dma and !work_dma) {
        ziguard.assert(
            !eff,
            "INV-PRS-003: dma_trusted never escalates when all profiles false",
        );
    }

    const q_pick = ziguard.anyRange(u8, 0, 2);
    const q: ?[]const u8 = switch (q_pick) {
        0 => null,
        1 => "gpu",
        else => "missing",
    };
    const found = cfg.findProfile(q);
    if (q_pick == 2) {
        ziguard.assert(
            found == null,
            "INV-PRS-004: unknown explicit profile name fails closed to null",
        );
    } else {
        ziguard.assert(
            found != null,
            "INV-PRS-004: null and known profile name resolve cleanly",
        );
    }

    ziguard.cover(act_pick == 0 and def_pick == 1 and eff);
    ziguard.cover(act_pick == 3 and !eff);
    ziguard.cover(q_pick == 2);
}

pub export fn proof_personal_profile_injection() void {
    var cfg = config.PersonalConfig{
        .strings = undefined,
        .profile_count = 0,
    };

    const inj_pick = ziguard.anyRange(u8, 0, 4);
    const inj: []const u8 = switch (inj_pick) {
        0 => "e]\n[d",
        1 => "e][d",
        2 => "-dma",
        3 => "../e",
        else => "a/b",
    };
    if (cfg.upsertProfile(inj)) |_| {
        ziguard.assert(
            false,
            "INV-PRS-005: DSX-089 rejects TOML brackets, flags, and traversal",
        );
    } else |err| {
        ziguard.assert(
            err == error.InvalidProfileName and cfg.profile_count == 0,
            "INV-PRS-005: invalid profile names return InvalidProfileName",
        );
    }

    ziguard.cover(inj_pick == 0);
    ziguard.cover(inj_pick == 1);
    ziguard.cover(inj_pick == 2);
    ziguard.cover(inj_pick == 3);
}

pub export fn proof_personal_profile_capacity() void {
    var cfg = config.PersonalConfig{
        .strings = undefined,
        .profile_count = config.MAX_PROFILES,
    };
    for (&cfg.profiles) |*p| p.* = .{ .name = "s" };
    cfg.profiles[0] = .{ .name = "g" };

    const pick = ziguard.anyRange(u8, 0, 2);
    const name: []const u8 = switch (pick) {
        0 => "",
        1 => "g",
        else => "x",
    };
    if (cfg.upsertProfile(name)) |prof| {
        ziguard.assert(
            pick <= 1,
            "INV-PRS-005: full profile table never inserts a new profile",
        );
        if (pick == 1) {
            ziguard.assert(
                prof == &cfg.profiles[0],
                "INV-PRS-005: existing profile lookup returns slot in-place",
            );
        } else {
            ziguard.assert(
                prof == &cfg.desktop,
                "INV-PRS-005: empty name returns default desktop slot",
            );
        }
    } else |err| {
        ziguard.assert(
            pick == 2 and err == error.TooManyProfiles and
                cfg.profile_count == config.MAX_PROFILES,
            "INV-PRS-005: full table rejects new valid name TooManyProfiles",
        );
    }

    ziguard.cover(pick == 0);
    ziguard.cover(pick == 1);
    ziguard.cover(pick == 2);
}
