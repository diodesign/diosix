// Formal verification proofs for core CLI parsers, identifiers, & subnets.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const common = ctl.common;
const sysconfig = ctl.sysconfig;

pub const panic = ziguard.panic;

fn hasDotDot(s: []const u8) bool {
    if (s.len < 2) return false;
    var i: usize = 0;
    while (i + 1 < s.len) : (i += 1) {
        if (s[i] == '.' and s[i + 1] == '.') return true;
    }
    return false;
}

pub export fn proof_core_parse_vm_id() void {
    var buf: [3]u8 = undefined;
    const name = ziguard.anySlice(&buf);
    const vm_id = common.isValidVmIdentifier(name);

    var has_bad = false;
    for (name) |c| {
        const ok = std.ascii.isAlphanumeric(c) or
            c == '-' or c == '_' or c == '.';
        if (!ok) has_bad = true;
    }
    const dd = hasDotDot(name);
    const is_dot = name.len == 1 and name[0] == '.';

    if (vm_id) {
        ziguard.assert(
            name.len > 0 and name[0] != '-' and !has_bad and !dd and !is_dot,
            "INV-CTL-001: isValidVmIdentifier rejects empty, dash, .., & meta",
        );
    }

    ziguard.cover(vm_id);
    ziguard.cover(!vm_id and dd);
    ziguard.cover(!vm_id and name.len > 0 and name[0] == '-');
    ziguard.cover(!vm_id and has_bad);
}

pub export fn proof_core_parse_safe_id() void {
    var buf: [3]u8 = undefined;
    const name = ziguard.anySlice(&buf);
    const safe_id = common.isSafeIdentifier(name);

    var has_ctrl_or_slash = false;
    for (name) |c| {
        if (c == '/' or c == '\\' or c <= 0x20 or c >= 0x7f) {
            has_ctrl_or_slash = true;
        }
    }
    const dd = hasDotDot(name);
    const is_dot = name.len == 1 and name[0] == '.';

    if (safe_id) {
        ziguard.assert(
            name.len > 0 and !has_ctrl_or_slash and !dd and !is_dot,
            "INV-CTL-001: isSafeIdentifier rejects empty, ctrl, slash, and ..",
        );
    }

    ziguard.cover(safe_id);
    ziguard.cover(!safe_id and dd);
    ziguard.cover(!safe_id and has_ctrl_or_slash);
}

pub export fn proof_core_parse_storage_path() void {
    const allow_tmp = ziguard.any(bool);
    const p_pick = ziguard.anyRange(u8, 0, 5);
    const path: []const u8 = switch (p_pick) {
        0 => "/d/a",
        1 => "/d-e/a",
        2 => "/tmp/a",
        3 => "/tmp-e/a",
        4 => "/d/../e",
        else => "/d/a\x00b",
    };
    const path_ok = common.isSafeStoragePathWithTmp(path, "/d", allow_tmp);
    switch (p_pick) {
        0 => ziguard.assert(
            path_ok,
            "INV-CTL-002: canonical disk path under prefix is accepted",
        ),
        2 => ziguard.assert(
            path_ok == allow_tmp,
            "INV-CTL-002: /tmp path accepted iff allow_tmp is true",
        ),
        else => ziguard.assert(
            !path_ok,
            "INV-CTL-002: prefix confusion, .., and NUL paths always rejected",
        ),
    }

    ziguard.cover(p_pick == 0);
    ziguard.cover(p_pick == 1);
    ziguard.cover(p_pick == 2 and allow_tmp);
    ziguard.cover(p_pick == 2 and !allow_tmp);
    ziguard.cover(p_pick == 4);
}

pub export fn proof_core_parse_ipv4() void {
    const a = ziguard.anyRange(u8, 0, 9);
    const b = ziguard.anyRange(u8, 0, 9);
    const c = ziguard.anyRange(u8, 0, 9);
    const d = ziguard.anyRange(u8, 0, 9);
    const valid_s = [_]u8{
        '0' + a,
        '.',
        '0' + b,
        '.',
        '0' + c,
        '.',
        '0' + d,
    };
    const ip = common.parseIpv4(&valid_s);
    const expected: u32 = @as(u32, a) |
        (@as(u32, b) << 8) |
        (@as(u32, c) << 16) |
        (@as(u32, d) << 24);
    ziguard.assert(
        ip != null and ip.? == expected,
        "INV-CTL-003: parseIpv4 decodes dotted-quad in network byte order",
    );

    const bad_ip_pick = ziguard.anyRange(u8, 0, 5);
    const bad_ip: []const u8 = switch (bad_ip_pick) {
        0 => "",
        1 => "256.0.0.1",
        2 => "10.0.3",
        3 => "1.2.3.4.5",
        4 => "1..3.1",
        else => "1.0.3.a",
    };
    ziguard.assert(
        common.parseIpv4(bad_ip) == null,
        "INV-CTL-003: parseIpv4 rejects empty, >255, wrong-arity, & non-digit",
    );

    ziguard.cover(a == 0 and bad_ip_pick == 1);
    ziguard.cover(a == 9 and bad_ip_pick == 3);
    ziguard.cover(bad_ip_pick == 5);
}

pub export fn proof_core_parse_subnet() void {
    const ch0 = ziguard.any(u8);
    const ch2 = ziguard.any(u8);
    const ch4 = ziguard.any(u8);
    const ch5 = ziguard.any(u8);
    const sym_pfx = [_]u8{ ch0, '.', ch2, '.', ch4, ch5 };
    const sym_ok = sysconfig.parser.isValidSubnetPrefix(&sym_pfx);
    const all_digits = (ch0 >= '0' and ch0 <= '9') and
        (ch2 >= '0' and ch2 <= '9') and
        (ch4 >= '0' and ch4 <= '9');
    ziguard.assert(
        sym_ok == (all_digits and ch5 == '.'),
        "INV-CTL-004: 6B subnet_prefix valid iff 3 ASCII digits + dot",
    );

    ziguard.cover(sym_ok);
    ziguard.cover(!sym_ok and ch5 == ';');
    ziguard.cover(!sym_ok and ch0 == ';');
    ziguard.cover(!sym_ok and all_digits and ch5 == '1');
}

pub export fn proof_core_parse_cid() void {
    const cid_pick = ziguard.anyRange(u8, 0, 6);
    const cid_s: []const u8 = switch (cid_pick) {
        0 => "self",
        1 => "root",
        2 => "current",
        3 => "parent",
        4 => "0",
        5 => "42",
        else => "bad",
    };
    if (common.parseCid(cid_s)) |cid| {
        switch (cid_pick) {
            0, 1, 2 => ziguard.assert(
                cid == common.CID_SELF,
                "INV-CTL-006: self/root/current map to CID_SELF",
            ),
            3, 4 => ziguard.assert(
                cid == common.CID_PARENT,
                "INV-CTL-006: parent/0 map to CID_PARENT",
            ),
            5 => ziguard.assert(
                cid == 42,
                "INV-CTL-006: decimal CID string parses to exact integer",
            ),
            else => ziguard.assert(
                false,
                "INV-CTL-006: invalid CID string never succeeds",
            ),
        }
    } else |_| {
        ziguard.assert(
            cid_pick == 6,
            "INV-CTL-006: valid CID aliases and integers never error",
        );
    }

    ziguard.cover(cid_pick == 0);
    ziguard.cover(cid_pick == 3);
    ziguard.cover(cid_pick == 5);
    ziguard.cover(cid_pick == 6);
}

pub export fn proof_core_parse_memsize() void {
    const pick = ziguard.anyRange(u8, 0, 6);
    const raw: []const u8 = switch (pick) {
        0 => "0",
        1 => "0M",
        2 => "1K",
        3 => "2048K",
        4 => "512M",
        5 => "4G",
        else => "100T",
    };
    const parsed = common.parseMemorySizeMbStrict(raw);
    switch (pick) {
        0, 1, 6 => ziguard.assert(
            parsed == null,
            "INV-CTL-005: zero and unknown units return null",
        ),
        2 => ziguard.assert(
            parsed != null and parsed.? == 1,
            "INV-CTL-005: sub-MiB KiB input clamps up to 1 MiB minimum",
        ),
        3 => ziguard.assert(
            parsed != null and parsed.? == 2,
            "INV-CTL-005: KiB divides cleanly by 1024",
        ),
        4 => ziguard.assert(
            parsed != null and parsed.? == 512,
            "INV-CTL-005: MiB value preserved exactly",
        ),
        else => ziguard.assert(
            parsed != null and parsed.? == 4096,
            "INV-CTL-005: GiB multiplies by 1024 without overflow",
        ),
    }

    ziguard.cover(pick == 0);
    ziguard.cover(pick == 2);
    ziguard.cover(pick == 5);
    ziguard.cover(pick == 6);
}
