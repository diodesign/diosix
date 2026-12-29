// Formal verification proofs for guest DTB serial-node & ISA extension filters.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const filter = @import("hv").dtb_filter;

pub const panic = ziguard.panic;

pub export fn proof_dtb_isa_token_and_drop_policy() void {
    var tok_buf: [4]u8 = undefined;
    for (0..4) |i| tok_buf[i] = ziguard.any(u8);
    const len = ziguard.anyRange(usize, 0, 4);
    const tok = tok_buf[0..len];

    const strip_v = ziguard.any(bool);
    const strip_d = ziguard.any(bool);
    const strip_f = ziguard.any(bool);

    // 1. Exact matchIsaToken specification for single-letter "v".
    const mv = filter.matchIsaToken(tok, "v");
    const exp_mv = len >= 1 and (tok[0] == 'v' or tok[0] == 'V') and
        (len == 1 or std.ascii.isDigit(tok[1]));
    ziguard.assert(
        mv == exp_mv,
        "INV-DTB-001: matchIsaToken matches exact or versioned token only",
    );

    // 2. shouldDropIsaExt totality, no-op when no strips, and monotonicity.
    const drop = filter.shouldDropIsaExt(tok, strip_v, strip_d, strip_f);
    if (!strip_v and !strip_d and !strip_f) {
        ziguard.assert(
            !drop,
            "INV-DTB-002: shouldDropIsaExt keeps all tokens when strip=false",
        );
    }
    if (drop) {
        ziguard.assert(
            filter.shouldDropIsaExt(tok, true, true, true),
            "INV-DTB-002: enabling more strip flags preserves drop decision",
        );
    }
    if (strip_v and (mv or (len >= 2 and
        (tok[0] == 'z' or tok[0] == 'Z') and
        (tok[1] == 'v' or tok[1] == 'V'))))
    {
        ziguard.assert(
            drop,
            "INV-DTB-002: strip_v always drops v and zv* vector extensions",
        );
    }

    // 3. Mandatory vector/FP drops & safe base extension preservation.
    if (strip_v) {
        ziguard.assert(
            filter.shouldDropIsaExt("v", true, strip_d, strip_f) and
                filter.shouldDropIsaExt("V1p0", true, strip_d, strip_f) and
                filter.shouldDropIsaExt("zvl512b", true, strip_d, strip_f) and
                filter.shouldDropIsaExt("zve64x", true, strip_d, strip_f),
            "INV-DTB-002: strip_v drops v, versioned V, zvl*, and zve*",
        );
    }
    if (strip_d) {
        ziguard.assert(
            filter.shouldDropIsaExt("d", strip_v, true, strip_f) and
                filter.shouldDropIsaExt("zcd", strip_v, true, strip_f) and
                filter.shouldDropIsaExt("zve64d", strip_v, true, strip_f),
            "INV-DTB-002: strip_d drops d, zcd, and zve64d",
        );
    }
    if (strip_f) {
        ziguard.assert(
            filter.shouldDropIsaExt("f", strip_v, strip_d, true) and
                filter.shouldDropIsaExt("zcf", strip_v, strip_d, true) and
                filter.shouldDropIsaExt("zfhmin", strip_v, strip_d, true) and
                filter.shouldDropIsaExt("zve32f", strip_v, strip_d, true),
            "INV-DTB-002: strip_f drops f, zcf, zfhmin, and zve32f",
        );
    }
    ziguard.assert(
        !filter.shouldDropIsaExt("i", strip_v, strip_d, strip_f) and
            !filter.shouldDropIsaExt("zicsr", strip_v, strip_d, strip_f) and
            !filter.shouldDropIsaExt("svpbmt", strip_v, strip_d, strip_f),
        "INV-DTB-002: base/privileged extensions never stripped by FP/V rules",
    );

    ziguard.cover(mv and len == 1);
    ziguard.cover(mv and len >= 2);
    ziguard.cover(drop and strip_v and !strip_d and !strip_f);
    ziguard.cover(drop and !strip_v and strip_d and !strip_f);
    ziguard.cover(drop and !strip_v and !strip_d and strip_f);
    ziguard.cover(!drop and strip_v and strip_d and strip_f and len > 0);
}

pub export fn proof_dtb_host_serial_node_detection() void {
    // 1. Symbolic short path without compatible property: exact basename rule.
    var p_buf: [8]u8 = undefined;
    for (0..8) |i| p_buf[i] = ziguard.any(u8);
    const plen = ziguard.anyRange(usize, 0, 8);
    const path = p_buf[0..plen];

    const detected = filter.isHostSerialNode(path, null);
    var last_slash: ?usize = null;
    for (0..plen) |i| {
        if (path[i] == '/') last_slash = i;
    }
    const base = if (last_slash) |s| path[s + 1 ..] else path;
    const exp_path = (base.len >= 7 and
        std.mem.eql(u8, base[0..7], "serial@")) or
        (base.len >= 5 and std.mem.eql(u8, base[0..5], "uart@"));
    ziguard.assert(
        detected == exp_path,
        "INV-DTB-003: path-only serial check matches serial@/uart@ basename",
    );

    // 2. Compatible-string signatures always scrubbed on non-serial path.
    const sig_idx = ziguard.anyRange(u8, 0, 5);
    const compat_hit = switch (sig_idx) {
        0 => filter.isHostSerialNode("/soc/dev@0", "ns16550"),
        1 => filter.isHostSerialNode("/soc/dev@0", "16550"),
        2 => filter.isHostSerialNode("/soc/dev@0", "sifive,uart"),
        3 => filter.isHostSerialNode("/soc/dev@0", "snps,dw-apb-uart"),
        4 => filter.isHostSerialNode("/soc/dev@0", "mrvl,pxa-uart"),
        else => filter.isHostSerialNode("/soc/dev@0", "arm,pl011"),
    };
    ziguard.assert(
        compat_hit,
        "INV-DTB-003: every host UART compatible signature is scrubbed",
    );

    // 3. Benign non-serial devices never falsely scrubbed.
    ziguard.assert(
        !filter.isHostSerialNode("/soc/plic@0", "plic0") and
            !filter.isHostSerialNode("/soc/virtio@0", "virtio"),
        "INV-DTB-003: non-serial PLIC and VirtIO nodes are preserved",
    );

    ziguard.cover(detected and base.len >= 7);
    ziguard.cover(detected and base.len >= 5 and base.len < 7);
    ziguard.cover(!detected and last_slash != null);
    ziguard.cover(!detected and plen == 0);
}

fn findUnderscore(s: []const u8, start: usize) usize {
    var i = start;
    while (i < s.len) : (i += 1) {
        if (s[i] == '_') return i;
    }
    return s.len;
}

pub export fn proof_dtb_filter_rv64_isa_string_bounds() void {
    var isa_buf: [7]u8 = .{ 'r', 'v', '6', '4', 0, 0, 0 };
    for (4..7) |i| isa_buf[i] = ziguard.any(u8);
    const len = ziguard.anyRange(usize, 0, 7);
    const out_cap = ziguard.anyRange(usize, 0, 7);
    const strip_v = ziguard.any(bool);
    const strip_d = ziguard.any(bool);
    const strip_f = ziguard.any(bool);

    var out_buf: [7]u8 = @splat(0);
    const n = filter.filterRv64IsaString(
        isa_buf[0..len],
        out_buf[0..out_cap],
        strip_v,
        strip_d,
        strip_f,
    );

    if (out_cap < len) {
        ziguard.assert(
            n == 0,
            "INV-DTB-004: undersized output buffer fails closed with len 0",
        );
    } else {
        ziguard.assert(
            n <= len and n <= out_cap,
            "INV-DTB-004: filtered ISA string never exceeds input length",
        );
        const isa = isa_buf[0..len];
        const out = out_buf[0..n];
        const prefix_end: usize = @min(len, 4);
        ziguard.assert(
            n >= prefix_end,
            "INV-DTB-004: filtered ISA always preserves leading prefix length",
        );
        for (0..prefix_end) |i| {
            ziguard.assert(
                out[i] == isa[i],
                "INV-DTB-004: filtered ISA preserves leading rv64 prefix",
            );
        }

        // Single-letter region never retains stripped extension letters.
        const out_split = findUnderscore(out, 0);
        for (prefix_end..out_split) |i| {
            const lc = std.ascii.toLower(out[i]);
            if (strip_v) {
                ziguard.assert(
                    lc != 'v',
                    "INV-DTB-004: strip_v removes single-letter v from ISA",
                );
            }
            if (strip_d) {
                ziguard.assert(
                    lc != 'd',
                    "INV-DTB-004: strip_d removes single-letter d from ISA",
                );
            }
            if (strip_f) {
                ziguard.assert(
                    lc != 'f',
                    "INV-DTB-004: strip_f removes single-letter f from ISA",
                );
            }
        }

        // Multi-letter region emits no empty tokens or stripped single-letter
        // or zv* extensions.
        if (out_split < n) {
            var pos = out_split + 1;
            while (pos <= n) {
                const end = findUnderscore(out, pos);
                const ext = out[pos..end];
                ziguard.assert(
                    ext.len > 0,
                    "INV-DTB-004: filtered ISA emits no empty _ extensions",
                );
                if (strip_v and ext.len >= 2) {
                    const is_zv = std.ascii.toLower(ext[0]) == 'z' and
                        std.ascii.toLower(ext[1]) == 'v';
                    ziguard.assert(
                        !is_zv,
                        "INV-DTB-004: strip_v removes _zv* vector extensions",
                    );
                }
                if (ext.len == 1) {
                    const lc = std.ascii.toLower(ext[0]);
                    ziguard.assert(
                        !(strip_v and lc == 'v') and
                            !(strip_d and lc == 'd') and
                            !(strip_f and lc == 'f'),
                        "INV-DTB-004: stripped single-letter _ext is dropped",
                    );
                }
                if (end >= n) break;
                pos = end + 1;
            }
        }
    }

    ziguard.cover(out_cap < len);
    ziguard.cover(out_cap >= len and n < len and strip_v);
    ziguard.cover(out_cap >= len and n < len and strip_d);
    ziguard.cover(out_cap >= len and n == len and len == 7);
    ziguard.cover(out_cap >= len and n > 4 and
        findUnderscore(out_buf[0..n], 0) < n);
}
