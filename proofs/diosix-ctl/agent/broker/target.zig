// Formal verification proofs for broker target names and inspection tokens.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const target = ctl.agent.broker.target;
const inspect = ctl.agent.broker.inspect;

pub const panic = ziguard.panic;

pub export fn proof_vm_target_name_safety() void {
    var buf: [3]u8 = undefined;
    const name = ziguard.anySlice(&buf);
    const ok = target.isSafeVmTargetName(name);

    var all_digits = name.len > 0;
    var has_unsafe_byte = false;
    for (name) |c| {
        if (!std.ascii.isDigit(c)) all_digits = false;
        if (c <= 0x20 or c >= 0x7f or c == '/' or c == '\\') {
            has_unsafe_byte = true;
        }
    }

    if (ok) {
        ziguard.assert(
            name.len > 0,
            "INV-BRK-001: safe VM target name is non-empty",
        );
        ziguard.assert(
            name[0] != '-',
            "INV-BRK-001: safe VM target name rejects leading dash",
        );
        ziguard.assert(
            !all_digits,
            "INV-BRK-001: safe VM target name rejects all-digit CID aliases",
        );
        ziguard.assert(
            !has_unsafe_byte,
            "INV-BRK-001: safe VM target name rejects control/space/slash",
        );
    }

    ziguard.cover(ok);
    ziguard.cover(!ok and all_digits);
    ziguard.cover(!ok and name.len > 0 and name[0] == '-');
    ziguard.cover(!ok and has_unsafe_byte);
}

pub export fn proof_vm_target_name_reserved_and_overlong() void {
    const pick = ziguard.anyRange(u8, 0, 5);
    var overlong: [64]u8 = @splat('a');
    overlong[0] = ziguard.anyRange(u8, 'a', 'z');
    const bad: []const u8 = switch (pick) {
        0 => "",
        1 => "root",
        2 => "parent",
        3 => "self",
        4 => "current",
        else => &overlong,
    };
    ziguard.assert(
        !target.isSafeVmTargetName(bad),
        "INV-BRK-001: empty, reserved aliases, and >63B names always rejected",
    );
    ziguard.cover(pick == 0);
    ziguard.cover(pick == 2);
    ziguard.cover(pick == 4);
    ziguard.cover(pick == 5);
}

pub export fn proof_inspect_arg_token_safety() void {
    var buf: [6]u8 = undefined;
    const tok = ziguard.anySlice(&buf);
    const argv = [_][]const u8{ "info", tok };
    const cls = inspect.classify(&argv);

    var has_ctrl_or_slash = false;
    for (tok) |c| {
        if (c < 0x20 or c >= 0x7f or c == '/') has_ctrl_or_slash = true;
    }

    if (cls != null) {
        ziguard.assert(
            tok.len > 0,
            "INV-BRK-001: accepted inspect arg token is non-empty",
        );
        ziguard.assert(
            !has_ctrl_or_slash,
            "INV-BRK-001: accepted inspect arg rejects control bytes and /",
        );
    }

    ziguard.cover(cls != null);
    ziguard.cover(cls != null and tok.len > 0 and tok[0] != '-');
    ziguard.cover(cls == null and has_ctrl_or_slash);
    ziguard.cover(cls == null and tok.len == 0);
}

pub export fn proof_inspect_forbidden_flags_and_overlong() void {
    const pick = ziguard.anyRange(u8, 0, 11);
    const overlong: [129]u8 = @splat('a');
    const bad: []const u8 = switch (pick) {
        0 => "--file",
        1 => "-f",
        2 => "--refresh",
        3 => "--init",
        4 => "--periodic",
        5 => "--scan",
        6 => "--self-act",
        7 => "--self-jail",
        8 => "--stdin",
        9 => "--out",
        10 => "--key",
        else => &overlong,
    };
    ziguard.assert(
        !inspect.isSafeInspectArgs(&.{ "info", bad }),
        "INV-BRK-001: forbidden flags and >128B tokens always rejected",
    );
    ziguard.cover(pick == 0);
    ziguard.cover(pick == 10);
    ziguard.cover(pick == 11);
}

pub export fn proof_inspect_board_never_elevates() void {
    const sub_pick = ziguard.anyRange(u8, 0, 1);
    const sub: []const u8 = if (sub_pick == 0) "status" else "list";
    var buf: [6]u8 = undefined;
    const tok = ziguard.anySlice(&buf);
    const cls = inspect.classify(&.{ "board", sub, tok });
    if (cls) |c| {
        ziguard.assert(
            c == .unprivileged,
            "INV-BRK-001: board inspect command never elevates to root",
        );
    }

    ziguard.cover(sub_pick == 0 and cls != null);
    ziguard.cover(sub_pick == 1 and cls != null);
    ziguard.cover(cls == null);
}
