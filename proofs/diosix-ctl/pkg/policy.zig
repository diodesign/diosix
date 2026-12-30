// Formal verification proofs for APK package names, segments, & parent ceiling.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const pkg_pol = ctl.pkg.policy;
const pkg_idx = ctl.pkg.index;
const pkg_inst = ctl.pkg.install;

pub const panic = ziguard.panic;

pub export fn proof_pkg_name_and_segment_safety() void {
    var nbuf: [4]u8 = undefined;
    const name = ziguard.anySlice(&nbuf);
    const n_ok = pkg_pol.isValidPkgName(name);
    var has_dd = false;
    var bad_ch = false;
    for (name, 0..) |c, i| {
        if (i + 1 < name.len and c == '.' and name[i + 1] == '.') {
            has_dd = true;
        }
        const ok = std.ascii.isAlphanumeric(c) or
            c == '.' or c == '_' or c == '+' or c == '-';
        if (!ok) bad_ch = true;
    }
    const is_wild = name.len == 1 and name[0] == '*';
    const is_none = name.len == 4 and name[0] == 'n' and name[1] == 'o' and
        name[2] == 'n' and name[3] == 'e';
    const exp_n = name.len > 0 and name[0] != '-' and name[0] != '.' and
        !is_wild and !is_none and !has_dd and !bad_ch;
    ziguard.assert(
        n_ok == exp_n,
        "INV-PKG-001: isValidPkgName matches exact safe-name grammar",
    );

    const inst_pick = ziguard.anyRange(u8, 0, 4);
    const inst_ok = switch (inst_pick) {
        0 => pkg_inst.isValidInstallPkgName("curl"),
        1 => pkg_inst.isValidInstallPkgName("foo.apk"),
        2 => pkg_inst.isValidInstallPkgName("-flag"),
        3 => pkg_inst.isValidInstallPkgName("*"),
        else => pkg_inst.isValidInstallPkgName("none"),
    };
    ziguard.assert(
        inst_ok == (inst_pick == 0),
        "INV-PKG-001: isValidInstallPkgName blocks .apk, flags, *, and none",
    );

    var sbuf: [4]u8 = undefined;
    const seg = ziguard.anySlice(&sbuf);
    const s_ok = pkg_idx.isSafeRepoSegment(seg);
    var s_dd = false;
    var s_bad = false;
    for (seg, 0..) |c, i| {
        if (i + 1 < seg.len and c == '.' and seg[i + 1] == '.') s_dd = true;
        if (c == '/' or c == '\\' or c <= 0x20 or c >= 0x7f) s_bad = true;
    }
    const is_dot = seg.len == 1 and seg[0] == '.';
    const exp_s = seg.len > 0 and !is_dot and !s_dd and !s_bad;
    ziguard.assert(
        s_ok == exp_s,
        "INV-PKG-001: isSafeRepoSegment rejects traversal, slashes, & ctl",
    );

    ziguard.cover(n_ok and s_ok);
    ziguard.cover(!n_ok and has_dd);
    ziguard.cover(!n_ok and is_none);
    ziguard.cover(!s_ok and seg.len > 0 and seg[0] == '/');
    ziguard.cover(inst_pick == 1 and !inst_ok);
}

pub export fn proof_pkg_parent_ceiling_monotonic() void {
    const p_all = ziguard.any(bool);
    const p_al_has_a = ziguard.any(bool);
    const p_dn_has_b = ziguard.any(bool);
    const r_all = ziguard.any(bool);
    const r_al_is_b = ziguard.any(bool);
    const r_al_nonempty = ziguard.any(bool);
    const r_dn_has_b = ziguard.any(bool);

    var p_al_arr = [_][]const u8{"a"};
    var p_dn_arr = [_][]const u8{"b"};
    var r_dn_arr = [_][]const u8{"b"};
    var r_al_arr = [_][]const u8{if (r_al_is_b) "b" else "a"};

    const self_pol = pkg_pol.PkgPolicy{
        .allow_all = p_all,
        .allow = std.ArrayList([]const u8).fromOwnedSlice(
            p_al_arr[0..@intFromBool(p_al_has_a)],
        ),
        .deny = std.ArrayList([]const u8).fromOwnedSlice(
            p_dn_arr[0..@intFromBool(p_dn_has_b)],
        ),
    };
    const r_al = r_al_arr[0..@intFromBool(r_al_nonempty)];
    const r_dn = r_dn_arr[0..@intFromBool(r_dn_has_b)];

    const ok = pkg_pol.isWithinParentCeiling(&self_pol, r_all, r_al, r_dn);

    const deny_propagated = !p_dn_has_b or r_dn_has_b;
    const no_allow_denied = !(r_al_nonempty and r_al_is_b and p_dn_has_b);
    const in_parent_allow = !r_al_nonempty or (!r_al_is_b and p_al_has_a);
    const allow_subset = p_all or (!r_all and in_parent_allow);
    const expected = deny_propagated and no_allow_denied and allow_subset;

    ziguard.assert(
        ok == expected,
        "INV-PKG-002: parent ceiling enforces deny propagation & allow subset",
    );

    ziguard.cover(ok and p_all and p_dn_has_b and r_dn_has_b);
    ziguard.cover(!ok and p_dn_has_b and !r_dn_has_b);
    ziguard.cover(!ok and p_all and p_dn_has_b and r_al_nonempty and r_al_is_b);
    ziguard.cover(!ok and !p_all and r_all);
    ziguard.cover(ok and !p_all and r_al_nonempty and !r_al_is_b);
    ziguard.cover(!ok and !p_all and r_al_nonempty and r_al_is_b);
}
