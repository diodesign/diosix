// Formal verification proofs for APK repo paths, filenames, routes, & curl.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const pkg_idx = ctl.pkg.index;
const pkg_pol = ctl.pkg.policy;
const pkg_repo = ctl.pkg.repo_mod;
const profile = ctl.pkg.mission.profile;

pub const panic = ziguard.panic;

pub export fn proof_pkg_repo_tuple_and_filename() void {
    const t_pick = ziguard.anyRange(u8, 0, 4);
    const t_ok = switch (t_pick) {
        0 => pkg_repo.isAllowedRepoTuple("v3.24", "main", "riscv64"),
        1 => pkg_repo.isAllowedRepoTuple("v3.24", "community", "riscv64"),
        2 => pkg_repo.isAllowedRepoTuple("v3.19", "main", "riscv64"),
        3 => pkg_repo.isAllowedRepoTuple("v3.24", "testing", "riscv64"),
        else => pkg_repo.isAllowedRepoTuple("v3.24", "main", "x86_64"),
    };
    ziguard.assert(
        t_ok == (t_pick <= 1),
        "INV-PKG-004: repo tuple allowlist pins v3.24 main|community riscv64",
    );

    const f_pick = ziguard.anyRange(u8, 0, 4);
    const fname = switch (f_pick) {
        0 => pkg_idx.parseApkFilenamePkgName("a-1-r0.apk"),
        1 => pkg_idx.parseApkFilenamePkgName("a-b-1-r9.apk"),
        2 => pkg_idx.parseApkFilenamePkgName("..a-1-r0.apk"),
        3 => pkg_idx.parseApkFilenamePkgName("a-1-rx.apk"),
        else => pkg_idx.parseApkFilenamePkgName("a-r0.apk"),
    };
    switch (f_pick) {
        0 => ziguard.assert(
            fname != null and std.mem.eql(u8, fname.?, "a"),
            "INV-PKG-004: valid APK filename extracts exact package stem",
        ),
        1 => ziguard.assert(
            fname != null and std.mem.eql(u8, fname.?, "a-b"),
            "INV-PKG-004: hyphenated APK filename extracts full package stem",
        ),
        else => ziguard.assert(
            fname == null,
            "INV-PKG-004: malformed/traversal APK filenames return null",
        ),
    }

    var cbuf: [4]u8 = undefined;
    const tok = ziguard.anySlice(&cbuf);
    const stripped = pkg_idx.stripVersionConstraint(tok);
    ziguard.assert(
        stripped.len <= tok.len,
        "INV-PKG-004: stripVersionConstraint never exceeds input slice",
    );
    for (stripped) |c| {
        ziguard.assert(
            c != '=' and c != '<' and c != '>' and c != '~',
            "INV-PKG-004: stripped pkg token contains no version operator",
        );
    }

    ziguard.cover(t_pick == 0 and f_pick == 0);
    ziguard.cover(t_pick == 1 and f_pick == 1);
    ziguard.cover(t_pick == 4 and f_pick == 2);
    ziguard.cover(stripped.len < tok.len);
}

fn cstrEq(comptime lit: [:0]const u8, ptr: ?[*:0]const u8) bool {
    const p = ptr orelse return false;
    inline for (0..lit.len + 1) |i| {
        if (p[i] != lit[i]) return false;
    }
    return true;
}

pub export fn proof_pkg_curl_and_pull_bounds() void {
    const https_only = ziguard.any(bool);
    const argv = pkg_repo.buildBoundedApkCurlArgv(
        "/usr/bin/curl",
        "/tmp/p",
        "https://dl-cdn.alpinelinux.org/a",
        https_only,
    );
    const proto_ok = if (https_only)
        cstrEq("=https", argv[3]) and cstrEq("=https", argv[5])
    else
        cstrEq("=http,https", argv[3]) and cstrEq("=http,https", argv[5]);
    ziguard.assert(
        cstrEq("--proto", argv[2]) and
            cstrEq("--proto-redir", argv[4]) and
            proto_ok and
            cstrEq("--max-redirs", argv[6]) and
            cstrEq("0", argv[7]) and
            cstrEq("--max-filesize", argv[8]) and
            cstrEq("67108864", argv[9]) and
            cstrEq("--", argv[20]),
        "INV-PKG-005: curl argv enforces proto, 0 redirs, 64MiB cap, & --",
    );

    const m_pick = ziguard.anyRange(u8, 0, 2);
    const is_leaf = switch (m_pick) {
        0 => pkg_pol.isLeafManifest("# diosix-leaf: true"),
        1 => pkg_pol.isLeafManifest("# diosix-leaf: false"),
        else => pkg_pol.isLeafManifest("[vm]"),
    };
    ziguard.assert(
        is_leaf == (m_pick == 0),
        "INV-PKG-005: isLeafManifest triggers strictly on diosix-leaf: true",
    );

    ziguard.cover(https_only and m_pick == 0);
    ziguard.cover(!https_only and m_pick == 1);
    ziguard.cover(m_pick == 2);
}

pub export fn proof_pkg_mission_routes() void {
    const r_pick = ziguard.anyRange(u8, 0, 4);
    const prop_ok = switch (r_pick) {
        0 => profile.isStewardPropagableRel("swarm.toml"),
        1 => profile.isStewardPropagableRel("prompts/units/db.md"),
        2 => profile.isStewardPropagableRel("startup/units/db.sh"),
        3 => profile.isStewardPropagableRel("INSTRUCTIONS.md"),
        else => profile.isStewardPropagableRel("prompts/units/../x.md"),
    };
    ziguard.assert(
        prop_ok == (r_pick <= 2),
        "INV-PKG-005: steward bundle propagation blocks private & traversal",
    );

    const m_pick = ziguard.anyRange(u8, 0, 3);
    const m_route = switch (m_pick) {
        0 => profile.parseMissionRoute("/v1/mission/manifest.json"),
        1 => profile.parseMissionRoute("/v1/mission/skills/ops/SKILL.md"),
        2 => profile.parseMissionRoute("/v1/mission/skills/../bad/SKILL.md"),
        else => profile.parseMissionRoute("/v1/other"),
    };
    ziguard.assert(
        (m_route != null) == (m_pick <= 1),
        "INV-PKG-005: parseMissionRoute allows only safe mission/skill paths",
    );

    ziguard.cover(r_pick == 0 and m_pick == 0);
    ziguard.cover(r_pick == 2 and m_pick == 1);
    ziguard.cover(r_pick == 3 and m_pick == 2);
    ziguard.cover(r_pick == 4 and m_pick == 3);
}
