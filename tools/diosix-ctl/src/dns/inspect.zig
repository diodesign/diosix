// DNS Canary, Covert Secret Exfiltration & Tunneling Inspector (2610.22578).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const fanout = @import("fanout.zig");
const packet = @import("packet.zig");
const policy = @import("policy.zig");
const secret_exfil = @import("secret_exfil.zig");
pub const heuristics = @import("inspect/heuristics.zig");

pub const FanoutTracker = fanout.FanoutTracker;
pub const TunnelEscalationTracker = fanout.TunnelEscalationTracker;
pub const encodeBase32Lower = secret_exfil.encodeBase32Lower;
pub const matchesSecretExfil = secret_exfil.matchesSecretExfil;
pub const shannonEntropy = heuristics.shannonEntropy;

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

/// Stateless QNAME tunneling re-verification for parent router reports
/// (`DSX-090`). Checks high-entropy labels, low-alphabet multi-label payloads,
/// and high-entropy `.ip6.arpa` PTR names without mutating fanout state.
pub fn isTunnelingQname(qname: []const u8, cfg: *const policy.DnsConfig) bool {
    if (heuristics.isHighEntropyIp6Arpa(qname)) return true;
    const st = heuristics.analyzeDomainStructure(qname, cfg.max_label_len);
    if (st.single_label_tunnel) return true;
    return st.sub_alnum_len >= cfg.max_sub_bytes and
        (st.sub_alnum_ent >= 3.00 or st.high_ent_labels >= 2);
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

    const arpa = heuristics.classifyArpaPtr(qname, qtype);
    if (arpa != .none) {
        if (arpa == .ip6 and heuristics.isHighEntropyIp6Arpa(qname)) {
            return .{ .kind = .tunneling, .reason = "ip6_arpa_ptr_exfil" };
        }
        const qh = std.hash.Fnv1a_64.hash(qname);
        const pd = tracker.recordPtr(
            caller_cid,
            qh,
            now_mono_sec,
            arpa == .ip6,
        );
        if (pd.triggered) {
            return .{
                .kind = .tunneling,
                .reason = "ptr_fanout_exfil",
                .emit_alert = pd.emit_alert,
            };
        }
        return .{};
    }

    if (qtype == @backingInt(packet.QType.null_rr)) {
        return .{ .kind = .tunneling, .reason = "null_qtype_tunnel" };
    }

    const st = heuristics.analyzeDomainStructure(qname, cfg.max_label_len);
    if (st.single_label_tunnel) {
        return .{ .kind = .tunneling, .reason = "high_entropy_label" };
    }
    if (qtype == @backingInt(packet.QType.txt) and st.sub_alnum_len >= 32 and
        st.sub_alnum_ent >= 3.50)
    {
        return .{ .kind = .tunneling, .reason = "txt_tunnel_payload" };
    }
    if (st.sub_alnum_len >= cfg.max_sub_bytes and
        (st.sub_alnum_ent >= 3.00 or st.high_ent_labels >= 2))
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
    _ = heuristics;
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
        inspectQuery("a.b.c", 10, 2, &cfg, c_path, s_path, l_path, &trk, 100)
            .kind,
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

    // Hyphen evasion, short-label chain, invalid ARPA TXT, and DSX-042 cases.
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
    try t.expectEqual(
        DnsFindingKind.tunneling,
        inspectQuery(
            "_acme-challenge9x7k2m4p8q1r5t3v6w0z2b4c8d1f5g.exfil.io",
            1,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            210,
        ).kind,
    );
    try t.expectEqual(
        DnsFindingKind.tunneling,
        inspectQuery(
            "a.1.b.2.c.3.d.4.e.5.f.6.0.7.8.9." ++
                "f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.0.ip6.arpa",
            12,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            210,
        ).kind,
    );
    try t.expectEqual(
        DnsFindingKind.tunneling,
        inspectQuery(
            "aa-bb-cc-dd-ee-ff-gg-hh-ii-jj-kk-ll-mm-nn-oo-pp-qq-rr.exfil.io",
            1,
            2,
            &cfg,
            c_path,
            s_path,
            l_path,
            &trk,
            210,
        ).kind,
    );
    std.testing.refAllDecls(@This());
}
