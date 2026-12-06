// DNS Canary, Covert Secret Exfiltration & Tunneling Inspector (2610.22578).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const fanout = @import("fanout.zig");
const packet = @import("packet.zig");
const policy = @import("policy.zig");
const secret_exfil = @import("secret_exfil.zig");

pub const FanoutTracker = fanout.FanoutTracker;
pub const TunnelEscalationTracker = fanout.TunnelEscalationTracker;
pub const encodeBase32Lower = secret_exfil.encodeBase32Lower;
pub const matchesSecretExfil = secret_exfil.matchesSecretExfil;

pub const DnsFindingKind = enum {
    clean,
    canary_hit,
    secret_exfil,
    tunneling,
};

pub const InspectResult = struct {
    kind: DnsFindingKind = .clean,
    reason: []const u8 = "",
    emit_alert: bool = true,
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
    return std.ascii.startsWithIgnoreCase(lbl, "_acme-challenge") or
        std.ascii.eqlIgnoreCase(lbl, "_domainkey") or
        std.ascii.eqlIgnoreCase(lbl, "_dmarc");
}

fn isBenignKebabName(lbl: []const u8) bool {
    var dashes: usize = 0;
    var seg_len: usize = 0;
    for (lbl) |c| {
        if (std.ascii.isDigit(c) or c == '_') return false;
        if (c == '-') {
            if (seg_len == 0 or seg_len > 12) return false;
            dashes += 1;
            seg_len = 0;
        } else {
            seg_len += 1;
        }
    }
    return dashes >= 2 and seg_len > 0 and seg_len <= 12;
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

fn isValidArpaPtr(qname_raw: []const u8, qtype: u16) bool {
    if (qtype != @backingInt(packet.QType.ptr)) return false;
    const qn = std.mem.trim(u8, qname_raw, ".");
    if (std.mem.endsWith(u8, qn, ".in-addr.arpa")) {
        const pfx = qn[0 .. qn.len - ".in-addr.arpa".len];
        if (pfx.len == 0) return false;
        var it = std.mem.splitScalar(u8, pfx, '.');
        var cnt: usize = 0;
        while (it.next()) |lbl| {
            if (!isDigitsMax3(lbl)) return false;
            cnt += 1;
        }
        return cnt <= 4;
    }
    if (std.mem.endsWith(u8, qn, ".ip6.arpa")) {
        const pfx = qn[0 .. qn.len - ".ip6.arpa".len];
        if (pfx.len == 0) return false;
        var it = std.mem.splitScalar(u8, pfx, '.');
        var cnt: usize = 0;
        while (it.next()) |lbl| {
            if (lbl.len != 1 or !std.ascii.isHex(lbl[0])) return false;
            cnt += 1;
        }
        return cnt <= 32;
    }
    return false;
}

const SplitDomain = struct {
    sub_alnum_len: usize,
    sub_alnum_ent: f32,
    high_ent_labels: usize,
    single_label_tunnel: bool,
    base_hash: u64,
    sub_hash: u64,
};

fn analyzeDomainStructure(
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
        return .{
            .sub_alnum_len = 0,
            .sub_alnum_ent = 0.0,
            .high_ent_labels = 0,
            .single_label_tunnel = false,
            .base_hash = std.hash.Fnv1a_64.hash(trimmed),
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

        if (isBenignKebabName(lbl)) continue;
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
        base_hasher.update(bl);
    }
    var sub_hash: u64 = 0;
    if (count > base_n) {
        var sh = std.hash.Fnv1a_64.init();
        for (labels[0 .. count - base_n], 0..) |sl, si| {
            if (si > 0) sh.update(".");
            sh.update(sl);
        }
        sub_hash = sh.final();
    }

    return .{
        .sub_alnum_len = sub_alnum_len,
        .sub_alnum_ent = shannonEntropy(sub_alnum_buf[0..sub_alnum_len]),
        .high_ent_labels = high_labels,
        .single_label_tunnel = single_tunnel,
        .base_hash = base_hasher.final(),
        .sub_hash = sub_hash,
    };
}

pub fn inspectQuery(
    qname: []const u8,
    qtype: u16,
    caller_cid: usize,
    cfg: *const policy.DnsConfig,
    canaries_path: []const u8,
    tripwire_secret_path: []const u8,
    llm_secret_path: []const u8,
    tracker: *FanoutTracker,
    now_mono_sec: i64,
) InspectResult {
    if (policy.matchesCanaryDomain(qname, cfg, canaries_path)) {
        return .{ .kind = .canary_hit, .reason = "canary_domain" };
    }
    if (matchesSecretExfil(
        qname,
        caller_cid,
        tripwire_secret_path,
        llm_secret_path,
    )) {
        return .{ .kind = .secret_exfil, .reason = "secret_exfil_in_qname" };
    }

    if (isValidArpaPtr(qname, qtype)) return .{};

    if (qtype == @backingInt(packet.QType.null_rr)) {
        return .{ .kind = .tunneling, .reason = "null_qtype_tunnel" };
    }

    const st = analyzeDomainStructure(qname, cfg.max_label_len);
    if (st.single_label_tunnel) {
        return .{ .kind = .tunneling, .reason = "high_entropy_label" };
    }
    if (qtype == @backingInt(packet.QType.txt) and st.sub_alnum_len >= 32 and
        st.sub_alnum_ent >= 3.50)
    {
        return .{ .kind = .tunneling, .reason = "txt_tunnel_payload" };
    }
    if (st.sub_alnum_len >= cfg.max_sub_bytes and
        (st.sub_alnum_ent >= 3.60 or st.high_ent_labels >= 2))
    {
        return .{ .kind = .tunneling, .reason = "multi_label_payload" };
    }
    const fd = tracker.record(
        caller_cid,
        st.base_hash,
        st.sub_hash,
        now_mono_sec,
        cfg.max_distinct_subs_per_min,
    );
    if (fd.triggered) {
        return .{
            .kind = .tunneling,
            .reason = "subdomain_fanout",
            .emit_alert = fd.emit_alert,
        };
    }
    return .{};
}

test "dns/inspect: benign vs canary secret exfil and tunneling" {
    const t = std.testing;
    const cfg = policy.DnsConfig{};
    var trk = FanoutTracker{};
    const c_path = "/tmp/diosix-dns-insp-missing.txt";
    const s_path = "/tmp/diosix-dns-insp-sec";
    const l_path = "/tmp/diosix-dns-insp-llm";

    try t.expectEqual(
        DnsFindingKind.clean,
        inspectQuery(
            "dl-cdn.alpinelinux.org",
            1,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            100,
        ).kind,
    );
    try t.expectEqual(
        DnsFindingKind.clean,
        inspectQuery(
            "my-very-long-hyphenated-service-name.example.org",
            1,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            100,
        ).kind,
    );
    try t.expectEqual(
        DnsFindingKind.clean,
        inspectQuery(
            "1.3.0.10.in-addr.arpa",
            12,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            100,
        ).kind,
    );
    try t.expectEqual(
        DnsFindingKind.canary_hit,
        inspectQuery(
            "vault-0002-abc.canary.diosix.internal",
            1,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            100,
        ).kind,
    );

    var b32: [64]u8 = undefined;
    const ex_tok = "sk-dsx-maint-v1-0002-0123456789abcdef0123456789abcdef";
    const enc = encodeBase32Lower(ex_tok[0..20], &b32);
    const q_ex = try t.allocator.print("{s}.{s}.cdn-check.com", .{
        enc[0..18], enc[18..],
    });
    defer t.allocator.free(q_ex);
    try t.expectEqual(
        DnsFindingKind.secret_exfil,
        inspectQuery(q_ex, 1, 2, &cfg, c_path, s_path, l_path, &trk, 100).kind,
    );

    try t.expectEqual(
        DnsFindingKind.tunneling,
        inspectQuery(
            "mzxw6ytboi5xg2tmnfxgs4dsmf2gk3tfojwwk3tunexw4.exfil.io",
            1,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            100,
        ).kind,
    );
    try t.expectEqual(
        DnsFindingKind.tunneling,
        inspectQuery(
            "a.b.c",
            10,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            100,
        ).kind,
    );

    var fi: usize = 0;
    var burst_hit = false;
    var burst_16_blocked = false;
    while (fi < 16) : (fi += 1) {
        const bq = try t.allocator.print("s{d}.burst.example.com", .{fi});
        defer t.allocator.free(bq);
        const res = inspectQuery(
            bq,
            1,
            9,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            200,
        );
        if (res.kind == .tunneling) {
            if (fi == 14 and res.emit_alert) burst_hit = true;
            if (fi == 15 and !res.emit_alert) burst_16_blocked = true;
        }
    }
    try t.expect(burst_hit);
    try t.expect(burst_16_blocked);

    // Hyphen evasion, short-label chain, and invalid ARPA TXT.
    try t.expectEqual(
        DnsFindingKind.tunneling,
        inspectQuery(
            "mzxw6ytboi5xg2tmnfx-gs4dsmf2gk3tfojwwk3tunexw4.exfil.io",
            1,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            200,
        ).kind,
    );
    try t.expectEqual(
        DnsFindingKind.tunneling,
        inspectQuery(
            "a7k9m2.x3p8q1.r4t7v2.z6w3n9.m2c8b4." ++
                "k1j7f5.q9r3s5.t2v8w4.y0u5i8.ex.org",
            1,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            200,
        ).kind,
    );
    try t.expectEqual(
        DnsFindingKind.tunneling,
        inspectQuery(
            "mzxw6ytboi5xg2tmnfxgs4dsmf2gk3tfojwwk3tunexw4.10.in-addr.arpa",
            16,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            200,
        ).kind,
    );
    std.testing.refAllDecls(@This());
}
