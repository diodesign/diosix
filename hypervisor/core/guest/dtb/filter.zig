// Pure DTB serial-node detection and RISC-V ISA extension filter helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

const SERIAL_COMPAT_SIGS = [_][]const u8{
    "ns16550",
    "16550",
    "sifive,uart",
    "snps,dw-apb-uart",
    "mrvl,pxa-uart",
    "arm,pl011",
};

const DROP_D_TOKENS = [_][]const u8{ "d", "zcd", "zve64d" };

const DROP_ZF_TOKENS = [_][]const u8{ "zfa", "zfh", "zfhmin", "zfbfmin" };

const DROP_ZVF_TOKENS = [_][]const u8{ "zvfh", "zvfhmin", "zve32f", "zve64f" };

fn containsSubstr(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    const limit = haystack.len - needle.len + 1;
    for (0..limit) |off| {
        var matched = true;
        for (0..needle.len) |j| {
            if (haystack[off + j] != needle[j]) {
                matched = false;
                break;
            }
        }
        if (matched) return true;
    }
    return false;
}

/// Returns true iff a DTB node path or `compatible` string identifies a host
/// physical serial/UART controller that must be scrubbed from guest DTBs.
pub fn isHostSerialNode(path: []const u8, compat_text: ?[]const u8) bool {
    var base_start: usize = 0;
    for (0..path.len) |i| {
        if (path[i] == '/') base_start = i + 1;
    }
    const base_name = path[base_start..];
    if (startsWithBytes(base_name, "serial@") or
        startsWithBytes(base_name, "uart@"))
    {
        return true;
    }
    const text = compat_text orelse return false;
    for (SERIAL_COMPAT_SIGS) |sig| {
        if (containsSubstr(text, sig)) return true;
    }
    return false;
}

fn startsWithBytes(s: []const u8, prefix: []const u8) bool {
    if (s.len < prefix.len) return false;
    for (0..prefix.len) |i| {
        if (s[i] != prefix[i]) return false;
    }
    return true;
}

pub fn startsWithIgnoreCase(s: []const u8, prefix: []const u8) bool {
    if (s.len < prefix.len) return false;
    for (0..prefix.len) |i| {
        if (std.ascii.toLower(s[i]) != std.ascii.toLower(prefix[i])) {
            return false;
        }
    }
    return true;
}

/// Matches an exact RISC-V ISA token `name` (case-insensitive) optionally
/// followed by a version digit (e.g., `v1p0`).
pub fn matchIsaToken(ext: []const u8, name: []const u8) bool {
    if (!startsWithIgnoreCase(ext, name)) return false;
    if (ext.len == name.len) return true;
    return std.ascii.isDigit(ext[name.len]);
}

/// Returns true if a RISC-V ISA extension token must be stripped when host
/// vector (`strip_v`), double-precision FP (`strip_d`), or single-precision
/// FP (`strip_f`) state is unavailable to guests (DSX-032).
pub fn shouldDropIsaExt(
    ext: []const u8,
    strip_v: bool,
    strip_d: bool,
    strip_f: bool,
) bool {
    if (strip_v) {
        if (matchIsaToken(ext, "v") or startsWithIgnoreCase(ext, "zv")) {
            return true;
        }
    }
    if (strip_d) {
        for (DROP_D_TOKENS) |tok| {
            if (matchIsaToken(ext, tok)) return true;
        }
    }
    if (strip_f and ext.len > 0) {
        const c0 = std.ascii.toLower(ext[0]);
        if (c0 == 'f' and matchIsaToken(ext, "f")) return true;
        if (c0 == 'z' and ext.len >= 2) {
            const c1 = std.ascii.toLower(ext[1]);
            if (c1 == 'c' and matchIsaToken(ext, "zcf")) return true;
            if (c1 == 'f') {
                for (DROP_ZF_TOKENS) |tok| {
                    if (matchIsaToken(ext, tok)) return true;
                }
            } else if (c1 == 'v') {
                for (DROP_ZVF_TOKENS) |tok| {
                    if (matchIsaToken(ext, tok)) return true;
                }
            }
        }
    }
    return false;
}

fn findScalar(s: []const u8, start: usize, target: u8) usize {
    var i = start;
    while (i < s.len) : (i += 1) {
        if (s[i] == target) return i;
    }
    return s.len;
}

/// Filters unsupported RV64 ISA extensions from `isa` into `out`, preserving
/// the leading `rv64` prefix and returning the filtered byte length (`<=
/// isa.len`). Returns 0 if `out.len < isa.len`.
pub fn filterRv64IsaString(
    isa: []const u8,
    out: []u8,
    strip_v: bool,
    strip_d: bool,
    strip_f: bool,
) usize {
    if (out.len < isa.len) return 0;
    var n: usize = 0;
    const split = findScalar(isa, 0, '_');
    const prefix_end: usize = @min(split, 4); // Preserve "rv64".
    for (isa[0..prefix_end]) |b| {
        out[n] = b;
        n += 1;
    }
    var skipping_ver = false;
    var saw_ver_digit = false;
    for (isa[prefix_end..split]) |ch| {
        const lc = std.ascii.toLower(ch);
        if (skipping_ver) {
            if (std.ascii.isDigit(ch)) {
                saw_ver_digit = true;
                continue;
            }
            if (saw_ver_digit and lc == 'p') continue;
            skipping_ver = false;
            saw_ver_digit = false;
        }
        if ((strip_v and lc == 'v') or
            (strip_d and lc == 'd') or
            (strip_f and lc == 'f'))
        {
            skipping_ver = true;
            saw_ver_digit = false;
            continue;
        }
        out[n] = ch;
        n += 1;
    }
    if (split < isa.len) {
        var pos = split + 1;
        while (pos < isa.len) {
            const end = findScalar(isa, pos, '_');
            const ext = isa[pos..end];
            pos = if (end < isa.len) end + 1 else isa.len;
            if (ext.len == 0) continue;
            if (shouldDropIsaExt(ext, strip_v, strip_d, strip_f)) {
                continue;
            }
            out[n] = '_';
            n += 1;
            for (ext) |b| {
                out[n] = b;
                n += 1;
            }
        }
    }
    return n;
}

test "dtb/filter: serial detection, ISA tokens, and RV64 ISA filter" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expect(isHostSerialNode("/soc/serial@10000000", null));
    try t.expect(isHostSerialNode("/soc/uart@10010000", null));
    try t.expect(isHostSerialNode("/soc/console@0", "snps,dw-apb-uart"));
    try t.expect(!isHostSerialNode("/soc/virtio@10001000", "virtio,mmio"));
    try t.expect(!isHostSerialNode("/soc/plic@c000000", null));

    try t.expect(matchIsaToken("v", "v"));
    try t.expect(matchIsaToken("V1p0", "v"));
    try t.expect(!matchIsaToken("svpbmt", "v"));
    try t.expect(shouldDropIsaExt("zvl512b", true, false, false));
    try t.expect(shouldDropIsaExt("zve64d", false, true, false));
    try t.expect(shouldDropIsaExt("zfhmin", false, false, true));
    try t.expect(!shouldDropIsaExt("zicntr", true, true, true));

    var buf: [64]u8 = undefined;
    const n1 = filterRv64IsaString(
        "rv64imafdcv1p0_zvl256b_svpbmt",
        &buf,
        true,
        false,
        false,
    );
    try t.expectEqualStrings("rv64imafdc_svpbmt", buf[0..n1]);

    const n2 = filterRv64IsaString(
        "rv64imafdc_zcd_zcf_zicsr",
        &buf,
        true,
        true,
        true,
    );
    try t.expectEqualStrings("rv64imac_zicsr", buf[0..n2]);
}
