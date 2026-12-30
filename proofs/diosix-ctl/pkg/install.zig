// Formal verification proof for deny-first APK install policy precedence.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const pkg_pol = ctl.pkg.policy;
const pkg_inst = ctl.pkg.install;

pub const panic = ziguard.panic;

pub export fn proof_pkg_install_deny_first_precedence() void {
    const allow_all = ziguard.any(bool);
    const in_allow = ziguard.any(bool);
    const in_deny = ziguard.any(bool);
    const name_pick = ziguard.anyRange(u8, 0, 2);

    var al_buf = [_][]const u8{"pkg"};
    var dn_buf = [_][]const u8{"pkg"};
    const al_s: [][]const u8 = al_buf[0..@intFromBool(in_allow)];
    const dn_s: [][]const u8 = dn_buf[0..@intFromBool(in_deny)];

    const mp = pkg_pol.PkgPolicy{
        .allow_all = allow_all,
        .allow = std.ArrayList([]const u8).fromOwnedSlice(al_s),
        .deny = std.ArrayList([]const u8).fromOwnedSlice(dn_s),
    };

    const res = switch (name_pick) {
        0 => pkg_inst.evaluateInstallPolicy(
            undefined,
            &mp,
            null,
            null,
            null,
            "pkg",
        ),
        1 => pkg_inst.evaluateInstallPolicy(
            undefined,
            &mp,
            null,
            null,
            null,
            "pkg.apk",
        ),
        else => pkg_inst.evaluateInstallPolicy(
            undefined,
            &mp,
            null,
            null,
            null,
            "-x",
        ),
    };

    var ok = false;
    var err_inv = false;
    var err_man = false;
    var err_ch = false;

    if (res) |_| {
        ok = true;
        ziguard.assert(
            name_pick == 0 and !in_deny and !allow_all and in_allow,
            "INV-PKG-003: without Charter only allowed non-denied pkg passes",
        );
    } else |err| {
        err_inv = err == error.InvalidPkgName;
        err_man = err == error.PkgDeniedByManifest;
        err_ch = err == error.PkgDeniedByCharter;
        if (name_pick != 0) {
            ziguard.assert(
                err_inv,
                "INV-PKG-003: invalid name always fails InvalidPkgName",
            );
        } else if (in_deny) {
            ziguard.assert(
                err_man,
                "INV-PKG-003: manifest deny beats allow_all unconditionally",
            );
        } else if (!allow_all and !in_allow) {
            ziguard.assert(
                err_man,
                "INV-PKG-003: absent from restricted allow fails manifest",
            );
        } else {
            ziguard.assert(
                err_ch,
                "INV-PKG-003: allow_all without Charter fails closed",
            );
        }
    }

    const csv_pick = ziguard.anyRange(u8, 0, 3);
    const csv_hit = switch (csv_pick) {
        0 => pkg_inst.csvContainsExplicitPkg("a,pkg,b", "pkg"),
        1 => pkg_inst.csvContainsExplicitPkg("*", "pkg"),
        2 => pkg_inst.csvContainsExplicitPkg("none", "none"),
        else => pkg_inst.csvContainsExplicitPkg("a,b", "pkg"),
    };
    ziguard.assert(
        csv_hit == (csv_pick == 0),
        "INV-PKG-003: Charter CSV matcher never treats * or none as a match",
    );

    const argv = pkg_inst.buildApkAddArgv("pkg");
    ziguard.assert(
        std.mem.eql(u8, std.mem.span(argv[0].?), "/sbin/apk") and
            std.mem.eql(u8, std.mem.span(argv[3].?), "--"),
        "INV-PKG-003: apk add argv pins /sbin/apk and -- flag terminator",
    );

    ziguard.cover(ok);
    ziguard.cover(err_inv);
    ziguard.cover(err_man and in_deny and allow_all);
    ziguard.cover(err_ch);
    ziguard.cover(csv_pick == 0);
    ziguard.cover(csv_pick == 1);
}
