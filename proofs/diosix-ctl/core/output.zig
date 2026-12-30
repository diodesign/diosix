// Formal verification proofs for CLI output sanitization, TOML, & registry.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const common = ctl.common;
const registry = ctl.registry;

pub const panic = ziguard.panic;

pub export fn proof_core_output_sanitize() void {
    var raw_buf: [3]u8 = undefined;
    const raw = ziguard.anySlice(&raw_buf);
    var out_buf: [2]u8 = @splat(0);
    const san = common.sanitizeJsonStr(&out_buf, raw);

    ziguard.assert(
        san.len <= out_buf.len and san.len <= raw.len,
        "INV-CTL-007: sanitizeJsonStr never exceeds output or input bounds",
    );
    for (san) |c| {
        ziguard.assert(
            c >= 0x20 and c < 0x7f and c != '"' and c != '\\',
            "INV-CTL-007: sanitized JSON contains no ctrl, DEL, quote, slash",
        );
    }

    var zbuf: [3]u8 = @splat(0xff);
    const pz = common.toPathZ(raw, &zbuf);
    var has_bad_path_ch = false;
    for (raw) |c| {
        if (c < 0x20 or c == 0x7f) has_bad_path_ch = true;
    }
    if (pz) |z| {
        ziguard.assert(
            raw.len > 0 and raw.len < zbuf.len and !has_bad_path_ch,
            "INV-CTL-008: toPathZ accepts only valid non-empty bounded paths",
        );
        ziguard.assert(
            z.len == raw.len and zbuf[z.len] == 0,
            "INV-CTL-008: toPathZ writes NUL terminator at exact path end",
        );
    } else {
        ziguard.assert(
            raw.len == 0 or raw.len >= zbuf.len or has_bad_path_ch,
            "INV-CTL-008: toPathZ rejects iff empty, overlong, or ctrl/DEL",
        );
    }

    var hbuf: [4]u8 = undefined;
    const hex = common.bytesToHex(raw, &hbuf);
    const exp_n: usize = @min(raw.len, hbuf.len / 2);
    ziguard.assert(
        hex.len == exp_n * 2,
        "INV-CTL-010: bytesToHex output length equals 2 * min(in, out/2)",
    );
    for (hex) |hc| {
        const is_lower_hex = (hc >= '0' and hc <= '9') or
            (hc >= 'a' and hc <= 'f');
        ziguard.assert(
            is_lower_hex,
            "INV-CTL-010: bytesToHex emits only lowercase hexadecimal digits",
        );
    }

    ziguard.cover(pz != null);
    ziguard.cover(pz == null and has_bad_path_ch);
    ziguard.cover(san.len < raw.len);
    ziguard.cover(hex.len == 4);
}

pub export fn proof_core_output_toml() void {
    const t_pick = ziguard.anyRange(u8, 0, 3);
    const t_in: []const u8 = switch (t_pick) {
        0 => "\"a#b\" #c",
        1 => "'a#b' #c",
        2 => "val # c",
        else => " # c",
    };
    const uq = common.unquoteToml(t_in);
    switch (t_pick) {
        0, 1 => ziguard.assert(
            std.mem.eql(u8, uq, "a#b"),
            "INV-CTL-009: unquoteToml preserves '#' inside quotes",
        ),
        2 => ziguard.assert(
            std.mem.eql(u8, uq, "val"),
            "INV-CTL-009: unquoteToml strips trailing comments",
        ),
        else => ziguard.assert(
            uq.len == 0,
            "INV-CTL-009: comment-only line unquotes to empty",
        ),
    }

    ziguard.cover(t_pick == 0);
    ziguard.cover(t_pick == 1);
    ziguard.cover(t_pick == 2);
    ziguard.cover(t_pick == 3);
}

pub export fn proof_core_output_json() void {
    const j_pick = ziguard.anyRange(u8, 0, 2);
    const j_raw: []const u8 = switch (j_pick) {
        0 => "x{\"a\":\"}\"}y",
        1 => "p{\"k\":1}s",
        else => "none",
    };
    const j_out = common.extractJsonObject(j_raw);
    switch (j_pick) {
        0 => ziguard.assert(
            std.mem.eql(u8, j_out, "{\"a\":\"}\"}"),
            "INV-CTL-013: extractJsonObject ignores '}' inside JSON strings",
        ),
        1 => ziguard.assert(
            std.mem.eql(u8, j_out, "{\"k\":1}"),
            "INV-CTL-013: extractJsonObject strips prefix and suffix noise",
        ),
        else => ziguard.assert(
            std.mem.eql(u8, j_out, j_raw),
            "INV-CTL-013: extractJsonObject returns input when no '{' exists",
        ),
    }

    ziguard.cover(j_pick == 0);
    ziguard.cover(j_pick == 1);
    ziguard.cover(j_pick == 2);
}

pub export fn proof_core_output_match() void {
    const t_cid = ziguard.any(usize);
    const e_cid = ziguard.any(usize);
    const name_pick = ziguard.anyRange(u8, 0, 2);
    const t_str: []const u8 = switch (name_pick) {
        0 => "",
        1 => "web",
        else => "db",
    };
    const e_name: []const u8 = if (ziguard.any(bool)) "web" else "";
    const matched = registry.matchTarget(t_str, t_cid, e_cid, e_name);
    if (t_cid > 0 and e_cid == t_cid) {
        ziguard.assert(
            matched,
            "INV-CTL-011: positive matching CID always matches target",
        );
    } else {
        const name_eq = t_str.len > 0 and e_name.len > 0 and
            std.mem.eql(u8, t_str, e_name);
        ziguard.assert(
            matched == name_eq,
            "INV-CTL-011: non-matching CID falls back to exact non-empty name",
        );
    }

    const conf = ziguard.any(bool);
    const stew = ziguard.any(bool);
    const stby = ziguard.any(bool);
    const trusted = ziguard.any(bool);
    const entry = registry.GuestRegistryEntry{
        .confidential = conf,
        .steward = stew,
        .standby_root = stby,
        .trust = if (trusted) "trusted" else "untrusted",
    };
    ziguard.assert(
        registry.isProtectedGuestEntry(entry) ==
            (conf or stew or stby or trusted),
        "INV-CTL-011: isProtectedGuestEntry equals exact security union",
    );

    var dst: [4]u8 = @splat(0);
    var dst_len: usize = 0;
    var val_buf: [5]u8 = undefined;
    const val = ziguard.anySlice(&val_buf);
    common.setFixedBuf(&dst, &dst_len, val);
    ziguard.assert(
        dst_len == @min(val.len, dst.len) and dst_len <= dst.len,
        "INV-CTL-013: setFixedBuf clamps copied length to buffer capacity",
    );

    ziguard.cover(matched and t_cid > 0 and e_cid == t_cid);
    ziguard.cover(matched and t_cid == 0);
    ziguard.cover(val.len > dst.len);
    ziguard.cover(!matched and !conf and !stew and !stby and !trusted);
}

pub export fn proof_core_output_disk_match() void {
    const d_pick = ziguard.anyRange(u8, 0, 4);
    const a: []const u8 = switch (d_pick) {
        0 => "/d/a.i",
        1 => "/d/u-a.i",
        2 => "/a/x",
        3 => "",
        else => "/a/x",
    };
    const b: []const u8 = switch (d_pick) {
        0, 1 => "a.i",
        2 => "/b/x",
        3 => "",
        else => "/a/x",
    };
    const dm = registry.diskPathsMatch(a, b);
    switch (d_pick) {
        0, 4 => ziguard.assert(
            dm,
            "INV-CTL-012: exact path and basename match succeed",
        ),
        else => ziguard.assert(
            !dm,
            "INV-CTL-012: GAP-056 rejects suffix, cross-dir, & empty matches",
        ),
    }

    ziguard.cover(d_pick == 0);
    ziguard.cover(d_pick == 1);
    ziguard.cover(d_pick == 2);
    ziguard.cover(d_pick == 4);
}
