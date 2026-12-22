// DNS QNAME Entropy, ARPA PTR & Domain-Structure Tunneling Heuristics.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const packet = @import("../packet.zig");

pub const ArpaKind = enum { none, ip4, ip6 };

pub const SplitDomain = struct {
    sub_alnum_len: usize,
    sub_alnum_ent: f32,
    high_ent_labels: usize,
    single_label_tunnel: bool,
    base_hash: u64,
    sub_hash: u64,
};

pub fn shannonEntropy(s: []const u8) f32 {
    if (s.len == 0) return 0.0;
    var counts: [256]u32 = @splat(0);
    for (s) |b| counts[b] += 1;
    const flen: f32 = @floatFromInt(s.len);
    var ent: f32 = 0.0;
    for (counts) |c| {
        if (c == 0) continue;
        const p: f32 = @as(f32, @floatFromInt(c)) / flen;
        ent -= p * @log2(p);
    }
    return ent;
}

fn isPureAlnum(lbl: []const u8) bool {
    for (lbl) |c| {
        if (!std.ascii.isAlphanumeric(c)) return false;
    }
    return true;
}

fn stripDashes(lbl: []const u8, out: *[64]u8) []const u8 {
    var n: usize = 0;
    for (lbl) |c| {
        if (std.ascii.isAlphanumeric(c) and n < out.len) {
            out[n] = std.ascii.toLower(c);
            n += 1;
        }
    }
    return out[0..n];
}

fn isExemptPrefixLabel(lbl: []const u8) bool {
    // DSX-042: exact equality only; `_acme-challenge<payload>` is NOT exempt.
    return std.ascii.eqlIgnoreCase(lbl, "_acme-challenge") or
        std.ascii.eqlIgnoreCase(lbl, "_domainkey") or
        std.ascii.eqlIgnoreCase(lbl, "_dmarc");
}

fn isBenignKebabName(lbl: []const u8) bool {
    // DSX-042: cap length, hyphen count & require 2..12 alpha-only segments.
    if (lbl.len > 44) return false;
    var dashes: usize = 0;
    var seg_len: usize = 0;
    for (lbl) |c| {
        if (!std.ascii.isAlphabetic(c) and c != '-') return false;
        if (c == '-') {
            if (seg_len < 2 or seg_len > 12) return false;
            dashes += 1;
            if (dashes > 5) return false;
            seg_len = 0;
        } else {
            seg_len += 1;
        }
    }
    return dashes >= 2 and seg_len >= 2 and seg_len <= 12;
}

const TWO_LEVEL_SUFFIXES = [_][]const u8{
    "co.uk", "org.uk", "ac.uk",  "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.kr",  "com.br", "com.cn", "com.in", "co.nz",  "co.za",
};

fn baseDomainLabelCount(labels: []const []const u8) usize {
    if (labels.len <= 2) return labels.len;
    var sb: [32]u8 = undefined;
    const s = std.fmt.bufPrint(&sb, "{s}.{s}", .{
        labels[labels.len - 2],
        labels[labels.len - 1],
    }) catch return 2;
    for (TWO_LEVEL_SUFFIXES) |sfx| {
        if (std.ascii.eqlIgnoreCase(s, sfx)) return 3;
    }
    return 2;
}

fn isDigitsMax3(s: []const u8) bool {
    if (s.len == 0 or s.len > 3) return false;
    for (s) |c| if (!std.ascii.isDigit(c)) return false;
    const v = std.fmt.parseInt(u16, s, 10) catch return false;
    return v <= 255;
}

pub fn classifyArpaPtr(qname_raw: []const u8, qtype: u16) ArpaKind {
    if (qtype != @backingInt(packet.QType.ptr)) return .none;
    const qn = std.mem.trim(u8, qname_raw, ".");
    if (std.ascii.endsWithIgnoreCase(qn, ".in-addr.arpa")) {
        const pfx = qn[0 .. qn.len - ".in-addr.arpa".len];
        if (pfx.len == 0) return .none;
        var it = std.mem.splitScalar(u8, pfx, '.');
        var cnt: usize = 0;
        while (it.next()) |lbl| {
            if (!isDigitsMax3(lbl)) return .none;
            cnt += 1;
        }
        return if (cnt <= 4) .ip4 else .none;
    }
    if (std.ascii.endsWithIgnoreCase(qn, ".ip6.arpa")) {
        const pfx = qn[0 .. qn.len - ".ip6.arpa".len];
        if (pfx.len == 0) return .none;
        var it = std.mem.splitScalar(u8, pfx, '.');
        var cnt: usize = 0;
        while (it.next()) |lbl| {
            if (lbl.len != 1 or !std.ascii.isHex(lbl[0])) return .none;
            cnt += 1;
        }
        return if (cnt <= 32) .ip6 else .none;
    }
    return .none;
}

/// Flags 128-bit data-carrying `.ip6.arpa` reverse lookups (DSX-042).
pub fn isHighEntropyIp6Arpa(qname_raw: []const u8) bool {
    const qn = std.mem.trim(u8, qname_raw, ".");
    if (!std.ascii.endsWithIgnoreCase(qn, ".ip6.arpa")) return false;
    const pfx = qn[0 .. qn.len - ".ip6.arpa".len];
    var nibs: [32]u8 = undefined;
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, pfx, '.');
    while (it.next()) |lbl| {
        if (lbl.len == 1 and n < nibs.len) {
            nibs[n] = std.ascii.toLower(lbl[0]);
            n += 1;
        }
    }
    return n >= 24 and shannonEntropy(nibs[0..n]) >= 3.20;
}

fn hashLowerSlice(h: *std.hash.Fnv1a_64, s: []const u8) void {
    for (s) |c| {
        const lc = [1]u8{std.ascii.toLower(c)};
        h.update(&lc);
    }
}

pub fn analyzeDomainStructure(
    qname_raw: []const u8,
    max_label_len: usize,
) SplitDomain {
    const trimmed = std.mem.trim(u8, qname_raw, ".");
    var labels: [128][]const u8 = undefined;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, trimmed, '.');
    while (it.next()) |lbl| {
        if (lbl.len == 0) continue;
        if (count < labels.len) {
            labels[count] = lbl;
            count += 1;
        }
    }
    if (count <= 1) {
        var lh = std.hash.Fnv1a_64.init();
        hashLowerSlice(&lh, trimmed);
        const bh = if (trimmed.len > 0) blk: {
            const v = lh.final();
            break :blk if (v == 0) 1 else v;
        } else 0;
        return .{
            .sub_alnum_len = 0,
            .sub_alnum_ent = 0.0,
            .high_ent_labels = 0,
            .single_label_tunnel = false,
            .base_hash = bh,
            .sub_hash = 0,
        };
    }

    const base_n = baseDomainLabelCount(labels[0..count]);
    const sub_n = if (count > base_n) count - base_n else 1;
    var sub_alnum_buf: [256]u8 = undefined;
    var sub_alnum_len: usize = 0;
    var high_labels: usize = 0;
    var single_tunnel = false;
    var clean_buf: [64]u8 = undefined;

    for (labels[0..sub_n]) |lbl| {
        if (isExemptPrefixLabel(lbl)) continue;
        const clean = stripDashes(lbl, &clean_buf);
        const take = @min(clean.len, sub_alnum_buf.len - sub_alnum_len);
        const dst = sub_alnum_buf[sub_alnum_len .. sub_alnum_len + take];
        @memcpy(dst, clean[0..take]);
        sub_alnum_len += take;

        if (count == base_n + 1 and isBenignKebabName(lbl)) continue;
        const e = shannonEntropy(clean);
        const eff_thr: f32 = if (count == base_n) 3.60 else 3.45;
        if (clean.len >= 16 and e >= 3.5) {
            high_labels += 1;
            if (lbl.len >= max_label_len) single_tunnel = true;
        }
        if ((isPureAlnum(lbl) or count > base_n) and
            clean.len >= 32 and e >= eff_thr)
        {
            if (lbl.len >= max_label_len or clean.len >= 32) {
                single_tunnel = true;
            }
        }
    }

    var base_hasher = std.hash.Fnv1a_64.init();
    for (labels[count - base_n .. count], 0..) |bl, bi| {
        if (bi > 0) base_hasher.update(".");
        hashLowerSlice(&base_hasher, bl);
    }
    const bh_raw = base_hasher.final();
    const base_hash: u64 = if (bh_raw == 0) 1 else bh_raw;
    var sub_hash: u64 = 0;
    if (count > base_n) {
        var sh = std.hash.Fnv1a_64.init();
        for (labels[0 .. count - base_n], 0..) |sl, si| {
            if (si > 0) sh.update(".");
            hashLowerSlice(&sh, sl);
        }
        const sh_raw = sh.final();
        sub_hash = if (sh_raw == 0) 1 else sh_raw;
    }

    return .{
        .sub_alnum_len = sub_alnum_len,
        .sub_alnum_ent = shannonEntropy(sub_alnum_buf[0..sub_alnum_len]),
        .high_ent_labels = high_labels,
        .single_label_tunnel = single_tunnel,
        .base_hash = base_hash,
        .sub_hash = sub_hash,
    };
}

test "dns/inspect/heuristics: exact _acme-challenge, kebab & 2-label hash" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isExemptPrefixLabel("_acme-challenge"));
    try t.expect(!isExemptPrefixLabel("_acme-challenge1234"));
    try t.expect(isBenignKebabName("my-very-long-hyphenated-service-name"));
    try t.expect(
        !isBenignKebabName(
            "aa-bb-cc-dd-ee-ff-gg-hh-ii-jj-kk-ll-mm-nn-oo-pp-qq-rr",
        ),
    );
    const s1 = analyzeDomainStructure("Payload01.COM.", 36);
    const s2 = analyzeDomainStructure("payload01.com", 36);
    try t.expectEqual(@as(u64, 0), s1.sub_hash);
    try t.expect(s1.base_hash != 0);
    try t.expectEqual(s1.base_hash, s2.base_hash);
}
