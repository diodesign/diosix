// CNSA 2.0 / PQC Pure Posture Parsers & Readiness Evaluator (DSX-085).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");
pub const keys = @import("keys.zig");

pub const hasLineStartingWith = keys.hasLineStartingWith;
pub const isValidExactHex = keys.isValidExactHex;
pub const checkDropbearBinaryPqcOnly = keys.checkDropbearBinaryPqcOnly;
pub const KeyInventory = keys.KeyInventory;

pub const OpenSslAudit = struct {
    transition_ok: bool = false,
    strict_cnsa_2_0: bool = false,
    tls_hybrid_x25519mlkem768_fallback: bool = false,
    tls_sigalg_p256_fallback: bool = false,
};

pub const PqcPosture = struct {
    ssh_binary_found: bool = false,
    ssh_kex_pqc_only: bool = false,
    ssh_kex_level5_mlkem1024: bool = false,
    ssh_auth_mldsa87: bool = false,
    ssh_host_key_p384: bool = false,
    ssh_mgmt_key_p384: bool = false,
    tls_pqc_enforced: bool = false,
    tls_cnsa_2_0_strict: bool = false,
    tls_hybrid_x25519mlkem768_fallback: bool = false,
    tls_sigalg_p256_fallback: bool = false,
    mission_pqc_abi: bool = false,
    mission_sealed: bool = false,
    swarm_mldsa87_present: bool = false,
    swarm_mlkem1024_present: bool = false,
    cnsa_enrolled_keys: usize = 0,
    classical_residual_keys: usize = 0,
    cnsa_2_0_transition_ready: bool = false,
    cnsa_2_0_ready: bool = false,
};

pub fn auditCiphersuites(val: []const u8) bool {
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, val, ':');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) continue;
        if (!std.mem.eql(u8, tok, "TLS_AES_256_GCM_SHA384")) return false;
        count += 1;
    }
    return count > 0;
}

pub const GroupAuditResult = struct {
    trans: bool = false,
    strict: bool = false,
    x25519_fallback: bool = false,
};

pub const TlsGroupClass = enum {
    secp384_mlkem1024,
    mlkem1024,
    x25519_mlkem768,
    unsupported,
};

pub fn classifyTlsGroup(tok: []const u8) TlsGroupClass {
    const GroupName = enum {
        SecP384r1MLKEM1024,
        MLKEM1024,
        X25519MLKEM768,
    };
    const parsed = std.meta.stringToEnum(GroupName, tok) orelse
        return .unsupported;
    return switch (parsed) {
        .SecP384r1MLKEM1024 => .secp384_mlkem1024,
        .MLKEM1024 => .mlkem1024,
        .X25519MLKEM768 => .x25519_mlkem768,
    };
}

pub fn auditGroups(val: []const u8) GroupAuditResult {
    var first_is_level5 = false;
    var first_is_secp384_mlkem1024 = false;
    var seen_any = false;
    var has_level5 = false;
    var has_level3 = false;
    var it = std.mem.splitScalar(u8, val, ':');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) continue;
        const cls = classifyTlsGroup(tok);
        const is_secp = cls == .secp384_mlkem1024;
        const is_l5 = is_secp or cls == .mlkem1024;
        if (!seen_any) {
            seen_any = true;
            first_is_level5 = is_l5;
            first_is_secp384_mlkem1024 = is_secp;
        }
        switch (cls) {
            .secp384_mlkem1024, .mlkem1024 => has_level5 = true,
            .x25519_mlkem768 => has_level3 = true,
            .unsupported => return .{},
        }
    }
    const trans = has_level5 and first_is_level5 and
        (!has_level3 or first_is_secp384_mlkem1024);
    return .{
        .trans = trans,
        .strict = trans and !has_level3,
        .x25519_fallback = trans and has_level3,
    };
}

pub const SigAuditResult = struct {
    trans: bool = false,
    strict: bool = false,
    p256_fallback: bool = false,
};

pub const TlsSigClass = enum {
    mldsa87,
    cnsa_transition,
    p256_fallback,
    unsupported,
};

pub fn classifyTlsSigAlg(tok: []const u8) TlsSigClass {
    const SigName = enum {
        mldsa87,
        ecdsa_secp384r1_sha384,
        ecdsa_secp521r1_sha512,
        rsa_pss_rsae_sha384,
        rsa_pss_rsae_sha512,
        ecdsa_secp256r1_sha256,
    };
    const parsed = std.meta.stringToEnum(SigName, tok) orelse
        return .unsupported;
    return switch (parsed) {
        .mldsa87 => .mldsa87,
        .ecdsa_secp384r1_sha384,
        .ecdsa_secp521r1_sha512,
        .rsa_pss_rsae_sha384,
        .rsa_pss_rsae_sha512,
        => .cnsa_transition,
        .ecdsa_secp256r1_sha256 => .p256_fallback,
    };
}

pub fn auditSignatureAlgorithms(val: []const u8) SigAuditResult {
    var seen_any = false;
    var first_is_mldsa87 = false;
    var has_mldsa87 = false;
    var has_transition_sig = false;
    var has_p256_fallback = false;
    var it = std.mem.splitScalar(u8, val, ':');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) continue;
        const cls = classifyTlsSigAlg(tok);
        if (!seen_any) {
            seen_any = true;
            first_is_mldsa87 = cls == .mldsa87;
        }
        switch (cls) {
            .mldsa87 => has_mldsa87 = true,
            .cnsa_transition => has_transition_sig = true,
            .p256_fallback => {
                has_transition_sig = true;
                has_p256_fallback = true;
            },
            .unsupported => return .{},
        }
    }
    const trans = has_mldsa87 and (!has_p256_fallback or first_is_mldsa87);
    return .{
        .trans = trans,
        .strict = trans and !has_transition_sig,
        .p256_fallback = trans and has_p256_fallback,
    };
}

const LogicalLineIter = struct {
    it: std.mem.SplitIterator(u8, .scalar),
    buf: [2048]u8 = undefined,
    overflowed: bool = false,

    fn init(conf: []const u8) LogicalLineIter {
        return .{ .it = std.mem.splitScalar(u8, conf, '\n') };
    }

    fn next(self: *LogicalLineIter) ?[]const u8 {
        var len: usize = 0;
        while (self.it.next()) |raw| {
            const no_cmt = if (std.mem.indexOfScalar(u8, raw, '#')) |c|
                raw[0..c]
            else
                raw;
            var part = common.trimWhitespace(no_cmt);
            const cont = part.len > 0 and part[part.len - 1] == '\\';
            if (cont) part = part[0 .. part.len - 1];
            if (len + part.len > self.buf.len) {
                self.overflowed = true;
                return null;
            }
            @memcpy(self.buf[len .. len + part.len], part);
            len += part.len;
            if (cont) continue;
            const line = common.trimWhitespace(self.buf[0..len]);
            len = 0;
            if (line.len > 0) return line;
        }
        if (len > 0) {
            const line = common.trimWhitespace(self.buf[0..len]);
            if (line.len > 0) return line;
        }
        return null;
    }
};

fn findSectionValue(
    conf: []const u8,
    want_sect: []const u8,
    want_key: []const u8,
    out_buf: *[64]u8,
    overflowed: *bool,
) ?[]const u8 {
    var cur_sect_buf: [64]u8 = undefined;
    var cur_sect: []const u8 = "";
    var found_len: usize = 0;
    var li = LogicalLineIter.init(conf);
    while (li.next()) |line| {
        if (line[0] == '[' and line[line.len - 1] == ']') {
            const sn = common.trimWhitespace(line[1 .. line.len - 1]);
            cur_sect = if (sn.len <= cur_sect_buf.len) blk: {
                @memcpy(cur_sect_buf[0..sn.len], sn);
                break :blk cur_sect_buf[0..sn.len];
            } else "[";
            continue;
        }
        if (!std.mem.eql(u8, cur_sect, want_sect)) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = common.trimWhitespace(line[0..eq]);
        if (!std.mem.eql(u8, key, want_key)) continue;
        const val = common.trimWhitespace(line[eq + 1 ..]);
        if (val.len == 0 or val.len > out_buf.len) return null;
        @memcpy(out_buf[0..val.len], val);
        found_len = val.len;
    }
    if (li.overflowed) {
        overflowed.* = true;
        return null;
    }
    return if (found_len > 0) out_buf[0..found_len] else null;
}

/// Parses an OpenSSL configuration file (handling `\` line continuations),
/// verifies the full `openssl_conf -> ssl_conf -> system_default` activation
/// chain, and fails closed on `>2048B` lines or missing target section.
pub fn auditOpenSslConfPqc(conf: []const u8) OpenSslAudit {
    var ovf = false;
    var init_buf: [64]u8 = undefined;
    var ssl_buf: [64]u8 = undefined;
    var def_buf: [64]u8 = undefined;
    const init_sect = findSectionValue(
        conf,
        "",
        "openssl_conf",
        &init_buf,
        &ovf,
    ) orelse return .{};
    const ssl_sect = findSectionValue(
        conf,
        init_sect,
        "ssl_conf",
        &ssl_buf,
        &ovf,
    ) orelse return .{};
    const target_sect = findSectionValue(
        conf,
        ssl_sect,
        "system_default",
        &def_buf,
        &ovf,
    ) orelse return .{};
    if (ovf) return .{};

    var has_tls13 = false;
    var ciphers_ok = false;
    var grp_trans = false;
    var grp_strict = false;
    var grp_x25519_fb = false;
    var sig_trans = false;
    var sig_strict = false;
    var sig_p256_fb = false;
    var bad_chacha_prio = false;
    var in_target_sect = false;
    var saw_target_sect = false;

    var li = LogicalLineIter.init(conf);
    while (li.next()) |line| {
        if (line[0] == '[' and line[line.len - 1] == ']') {
            const sname = common.trimWhitespace(line[1 .. line.len - 1]);
            in_target_sect = std.mem.eql(u8, sname, target_sect);
            if (in_target_sect) saw_target_sect = true;
            continue;
        }
        if (!in_target_sect) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = common.trimWhitespace(line[0..eq]);
        const val = common.trimWhitespace(line[eq + 1 ..]);
        if (std.mem.eql(u8, key, "MinProtocol")) {
            has_tls13 = std.mem.eql(u8, val, "TLSv1.3");
        } else if (std.mem.eql(u8, key, "Ciphersuites")) {
            ciphers_ok = auditCiphersuites(val);
        } else if (std.mem.eql(u8, key, "Groups")) {
            const gr = auditGroups(val);
            grp_trans = gr.trans;
            grp_strict = gr.strict;
            grp_x25519_fb = gr.x25519_fallback;
        } else if (std.mem.eql(u8, key, "SignatureAlgorithms")) {
            const sr = auditSignatureAlgorithms(val);
            sig_trans = sr.trans;
            sig_strict = sr.strict;
            sig_p256_fb = sr.p256_fallback;
        } else if (std.mem.eql(u8, key, "Options")) {
            if (std.mem.indexOf(u8, val, "PrioritizeChaCha") != null) {
                bad_chacha_prio = true;
            }
        }
    }
    if (li.overflowed or !saw_target_sect) return .{};

    const trans = has_tls13 and ciphers_ok and grp_trans and
        sig_trans and !bad_chacha_prio;
    return .{
        .transition_ok = trans,
        .strict_cnsa_2_0 = trans and grp_strict and sig_strict,
        .tls_hybrid_x25519mlkem768_fallback = trans and grp_x25519_fb,
        .tls_sigalg_p256_fallback = trans and sig_p256_fb,
    };
}

pub fn checkOpenSslConfPqc(conf: []const u8) bool {
    return auditOpenSslConfPqc(conf).transition_ok;
}

/// Computes `cnsa_2_0_transition_ready` and strict `cnsa_2_0_ready` honestly.
pub fn evaluateReadiness(out: *PqcPosture) void {
    out.cnsa_2_0_transition_ready =
        out.mission_pqc_abi and
        out.mission_sealed and
        out.tls_pqc_enforced and
        out.ssh_kex_pqc_only and
        out.ssh_host_key_p384 and
        out.ssh_mgmt_key_p384 and
        out.swarm_mldsa87_present and
        out.swarm_mlkem1024_present and
        out.classical_residual_keys == 0;
    out.cnsa_2_0_ready =
        out.cnsa_2_0_transition_ready and
        out.tls_cnsa_2_0_strict and
        out.ssh_kex_level5_mlkem1024 and
        out.ssh_auth_mldsa87;
}

test "host/pqc/audit: DSX-085, GAP-050 & GAP-111 TLS transition checks" {
    _ = keys;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const hdr = "openssl_conf=i\n[i]\nssl_conf=s\n[s]\nsystem_default=d\n[d]\n";
    const da = auditOpenSslConfPqc(hdr ++
        "MinProtocol=TLSv1.3\nCiphersuites=TLS_AES_256_GCM_SHA384\n" ++
        "Groups=SecP384r1MLKEM1024:MLKEM1024\n" ++
        "SignatureAlgorithms=mldsa87:ecdsa_secp384r1_sha384:\\\n" ++
        "ecdsa_secp521r1_sha512:rsa_pss_rsae_sha384\n");
    try t.expect(da.transition_ok and !da.strict_cnsa_2_0);
    const strict_cnf = hdr ++
        "MinProtocol=TLSv1.3\nCiphersuites=TLS_AES_256_GCM_SHA384\n" ++
        "Groups=SecP384r1MLKEM1024:MLKEM1024\nSignatureAlgorithms=mldsa87\n";
    const sa = auditOpenSslConfPqc(strict_cnf);
    try t.expect(sa.transition_ok and sa.strict_cnsa_2_0 and
        !sa.tls_hybrid_x25519mlkem768_fallback);

    // GAP-111: SecP384r1MLKEM1024 preferred + X25519MLKEM768 & P-256 sig
    // transition fallbacks pass transition (not strict); reversed order or
    // classical groups / RSA-SHA256 fail closed.
    const hybrid_tr = auditOpenSslConfPqc(hdr ++
        "MinProtocol=TLSv1.3\nCiphersuites=TLS_AES_256_GCM_SHA384\n" ++
        "Groups=SecP384r1MLKEM1024:MLKEM1024:X25519MLKEM768\n" ++
        "SignatureAlgorithms=mldsa87:ecdsa_secp384r1_sha384:" ++
        "ecdsa_secp256r1_sha256\n");
    try t.expect(hybrid_tr.transition_ok and !hybrid_tr.strict_cnsa_2_0 and
        hybrid_tr.tls_hybrid_x25519mlkem768_fallback and
        hybrid_tr.tls_sigalg_p256_fallback);
    try t.expect(!checkOpenSslConfPqc(hdr ++
        "MinProtocol=TLSv1.3\nCiphersuites=TLS_AES_256_GCM_SHA384\n" ++
        "Groups=SecP384r1MLKEM1024:MLKEM1024\n" ++
        "SignatureAlgorithms=ecdsa_secp256r1_sha256:mldsa87\n"));
    try t.expect(!checkOpenSslConfPqc(hdr ++
        "MinProtocol=TLSv1.3\nCiphersuites=TLS_AES_256_GCM_SHA384\n" ++
        "Groups=SecP384r1MLKEM1024:MLKEM1024\n" ++
        "SignatureAlgorithms=mldsa87:rsa_pss_rsae_sha256\n"));
    for ([_][]const u8{
        "X25519MLKEM768:SecP384r1MLKEM1024",
        "X25519MLKEM768",
        "SecP384r1MLKEM1024:X25519",
        "SecP384r1MLKEM1024:P-256",
    }) |bad_g| {
        const c = try t.allocator.print(
            "{s}MinProtocol=TLSv1.3\nCiphersuites=TLS_AES_256_GCM_SHA384\n" ++
                "Groups={s}\nSignatureAlgorithms=mldsa87\n",
            .{ hdr, bad_g },
        );
        defer t.allocator.free(c);
        try t.expect(!checkOpenSslConfPqc(c));
    }

    // GAP-050: missing activation chain, sectionless, >2048B line fail closed.
    const body = "MinProtocol=TLSv1.3\nCiphersuites=TLS_AES_256_GCM_SHA384\n" ++
        "Groups=MLKEM1024\nSignatureAlgorithms=mldsa87\n";
    try t.expect(!checkOpenSslConfPqc(body));
    try t.expect(!checkOpenSslConfPqc("[d]\n" ++ body));
    const long_pad: [2100]u8 = @splat('A');
    const overlong = try t.allocator.print("{s}{s}\n", .{
        strict_cnf,
        &long_pad,
    });
    defer t.allocator.free(overlong);
    try t.expect(!checkOpenSslConfPqc(overlong));
    try t.expect(!checkOpenSslConfPqc(hdr ++
        "MinProtocol=TLSv1.3\nCiphersuites=TLS_AES_128_GCM_SHA256\n" ++
        "Groups=MLKEM1024\nSignatureAlgorithms=mldsa87\n"));
    try t.expect(!checkOpenSslConfPqc(hdr ++
        "MinProtocol=TLSv1.3\nCiphersuites=TLS_AES_256_GCM_SHA384\n" ++
        "Groups=MLKEM1024\nSignatureAlgorithms=mldsa87:mldsa65\n"));

    var p = PqcPosture{
        .mission_pqc_abi = true,
        .mission_sealed = true,
        .tls_pqc_enforced = true,
        .tls_cnsa_2_0_strict = true,
        .ssh_kex_pqc_only = true,
        .ssh_host_key_p384 = true,
        .ssh_mgmt_key_p384 = true,
        .swarm_mldsa87_present = false,
        .swarm_mlkem1024_present = true,
    };
    evaluateReadiness(&p);
    try t.expect(!p.cnsa_2_0_transition_ready and !p.cnsa_2_0_ready);
    p.swarm_mldsa87_present = true;
    evaluateReadiness(&p);
    try t.expect(p.cnsa_2_0_transition_ready and !p.cnsa_2_0_ready);
}
