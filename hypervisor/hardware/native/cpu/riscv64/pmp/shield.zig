// Pure H-mode defense-in-depth PMP shield builder.
//
// Constructs the ordered deny-before-allow PMP region list that blocks guest
// access to M-mode private DRAM, host UART, and CLINT before permitting
// Stage-2-checked physical memory access (`INV-PMP-001`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const encode = @import("encode.zig");

pub const Span = struct {
    base: usize,
    size: usize,
};

inline fn pushDenySpan(
    span: Span,
    out: *[encode.MAX_REGIONS]encode.Region,
    count: *usize,
    fail_closed: *bool,
) void {
    if (span.size == 0) return;
    if (!encode.isEncodableTorSpan(span.base, span.size)) {
        fail_closed.* = true;
    }
    if (count.* + 1 >= encode.MAX_REGIONS) {
        fail_closed.* = true;
        return;
    }
    out[count.*] = .{
        .base = span.base,
        .size = span.size,
        .flags = encode.PMPAccess.none,
    };
    count.* += 1;
}

/// Builds the ordered H-mode PMP shield regions in `out`, placing every M-mode
/// private DRAM span, host UART, and CLINT deny entry strictly before the
/// trailing full-space RWX entry. Fails closed (omits the trailing RWX entry)
/// if any deny span is unencodable or spans exceed `MAX_REGIONS - 1`. Returns
/// the populated region count.
pub fn buildHModeShield(
    priv: []const Span,
    uart: ?Span,
    clint: ?Span,
    out: *[encode.MAX_REGIONS]encode.Region,
) usize {
    var count: usize = 0;
    var fail_closed = false;
    for (priv) |reg| pushDenySpan(reg, out, &count, &fail_closed);
    if (uart) |u_reg| pushDenySpan(u_reg, out, &count, &fail_closed);
    if (clint) |c_reg| pushDenySpan(c_reg, out, &count, &fail_closed);

    if (fail_closed) return count;
    out[count] = .{
        .base = 0,
        .size = std.math.maxInt(usize),
        .flags = encode.PMPAccess.rwx,
    };
    return count + 1;
}

test "pmp/shield: orders HV, UART, and CLINT denies before RWX catch-all" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    const priv = [_]Span{.{ .base = 0x8000_0000, .size = 0x22_0000 }};
    const uart = Span{ .base = 0x1000_0000, .size = 0x1000 };
    const clint = Span{ .base = 0x0200_0000, .size = 0x1_0000 };

    var regs: [encode.MAX_REGIONS]encode.Region = undefined;
    const cnt = buildHModeShield(&priv, uart, clint, &regs);
    try t.expectEqual(@as(usize, 4), cnt);

    const enc = encode.encode(regs[0..cnt], false);
    try t.expect(encode.satisfiesEncodedInvariant(&enc, false));
    const none = encode.PMPAccess.none;
    const rwx = encode.PMPAccess.rwx;
    try t.expectEqual(none, encode.evalAccess(&enc, 0x8000_0000));
    try t.expectEqual(none, encode.evalAccess(&enc, 0x1000_0000));
    try t.expectEqual(none, encode.evalAccess(&enc, 0x0200_4000));
    try t.expectEqual(rwx, encode.evalAccess(&enc, 0x8022_0000));

    // Unaligned, out-of-range, and overflowing deny spans fail closed.
    const bad_clint = Span{ .base = 0x0200_0001, .size = 0x1_0000 };
    const bad_cnt = buildHModeShield(&priv, uart, bad_clint, &regs);
    const bad_enc = encode.encode(regs[0..bad_cnt], false);
    try t.expectEqual(none, encode.evalAccess(&bad_enc, 0x8022_0000));

    const oob_clint = Span{ .base = encode.MAX_PMP_TOR_TOP, .size = 0x1000 };
    const oob_cnt = buildHModeShield(&priv, uart, oob_clint, &regs);
    const oob_enc = encode.encode(regs[0..oob_cnt], false);
    try t.expectEqual(none, encode.evalAccess(&oob_enc, 0x8022_0000));

    var many: [encode.MAX_REGIONS]Span = undefined;
    for (&many, 0..) |*s, i| {
        s.* = .{ .base = 0x1000_0000 + i * 0x1000, .size = 0x1000 };
    }
    const ov_cnt = buildHModeShield(&many, null, null, &regs);
    const ov_enc = encode.encode(regs[0..ov_cnt], false);
    try t.expectEqual(@as(usize, encode.MAX_REGIONS - 1), ov_cnt);
    try t.expectEqual(none, encode.evalAccess(&ov_enc, 0x8022_0000));
}
