// CNSA 2.0 / PQC Pure Posture Parsers & Readiness Evaluator (DSX-085).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");

pub const OpenSslAudit = struct {
    transition_ok: bool = false,
    strict_cnsa_2_0: bool = false,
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
    mission_pqc_abi: bool = false,
    mission_sealed: bool = false,
    swarm_mldsa87_present: bool = false,
    swarm_mlkem1024_present: bool = false,
    cnsa_enrolled_keys: usize = 0,
    classical_residual_keys: usize = 0,
    cnsa_2_0_transition_ready: bool = false,
    cnsa_2_0_ready: bool = false,
};

pub fn hasLineStartingWith(content: []const u8, prefix: []const u8) bool {
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (std.mem.startsWith(u8, line, prefix)) return true;
    }
    return false;
}

pub fn checkDropbearBinaryPqcOnly(bin: []const u8) bool {
    if (std.mem.indexOf(u8, bin, "mlkem768x25519-sha256\x00") == null) {
        return false;
    }
    const forbidden = [_][]const u8{
        "sntrup761x25519-sha512@openssh.com\x00",
        "curve25519-sha256\x00",
        "ecdh-sha2-nistp256\x00",
        "ecdh-sha2-nistp384\x00",
        "ecdh-sha2-nistp521\x00",
        "diffie-hellman-group1-sha1\x00",
        "diffie-hellman-group14-sha1\x00",
        "diffie-hellman-group14-sha256\x00",
        "diffie-hellman-group16-sha512\x00",
        "aes128-ctr\x00",
        "aes128-cbc\x00",
        "aes128-gcm@openssh.com\x00",
        "chacha20-poly1305@openssh.com\x00",
        "aes256-cbc\x00",
        "3des-cbc\x00",
        "hmac-sha1\x00",
        "hmac-sha1-96\x00",
        "hmac-sha2-256\x00",
        "ssh-ed25519\x00",
        "sk-ssh-ed25519@openssh.com\x00",
        "ecdsa-sha2-nistp256\x00",
        "sk-ecdsa-sha2-nistp256@openssh.com\x00",
        "streamlocal-forward@openssh.com\x00",
        "ssh-rsa\x00",
        "rsa-sha2-256\x00",
        "rsa-sha2-512\x00",
        "ssh-dss\x00",
    };
    for (forbidden) |algo| {
        if (std.mem.indexOf(u8, bin, algo) != null) return false;
    }
    return true;
}

fn auditCiphersuites(val: []const u8) bool {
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

fn auditGroups(val: []const u8) struct { trans: bool, strict: bool } {
    var has_level5 = false;
    var has_level3 = false;
    var it = std.mem.splitScalar(u8, val, ':');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) continue;
        if (std.mem.eql(u8, tok, "SecP384r1MLKEM1024") or
            std.mem.eql(u8, tok, "MLKEM1024"))
        {
            has_level5 = true;
        } else if (std.mem.eql(u8, tok, "X25519MLKEM768")) {
            has_level3 = true;
        } else {
            return .{ .trans = false, .strict = false };
        }
    }
    return .{
        .trans = has_level5,
        .strict = has_level5 and !has_level3,
    };
}

fn auditSignatureAlgorithms(
    val: []const u8,
) struct { trans: bool, strict: bool } {
    var has_mldsa87 = false;
    var has_transition_sig = false;
    var it = std.mem.splitScalar(u8, val, ':');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) continue;
        if (std.mem.eql(u8, tok, "mldsa87")) {
            has_mldsa87 = true;
        } else if (std.mem.eql(u8, tok, "ecdsa_secp384r1_sha384") or
            std.mem.eql(u8, tok, "ecdsa_secp521r1_sha512") or
            std.mem.eql(u8, tok, "rsa_pss_rsae_sha384") or
            std.mem.eql(u8, tok, "rsa_pss_rsae_sha512"))
        {
            has_transition_sig = true;
        } else {
            return .{ .trans = false, .strict = false };
        }
    }
    return .{
        .trans = has_mldsa87,
        .strict = has_mldsa87 and !has_transition_sig,
    };
}

/// Parses an OpenSSL configuration file (handling `\` line continuations) and
/// audits `[system_default_sect]` strictly against CNSA 2.0 rules (DSX-085).
pub fn auditOpenSslConfPqc(conf: []const u8) OpenSslAudit {
    var has_tls13 = false;
    var ciphers_ok = false;
    var grp_trans = false;
    var grp_strict = false;
    var sig_trans = false;
    var sig_strict = false;
    var bad_chacha_prio = false;
    var in_target_sect = true;
    var saw_any_sect = false;

    var logical_buf: [2048]u8 = undefined;
    var logical_len: usize = 0;

    var it = std.mem.splitScalar(u8, conf, '\n');
    while (it.next()) |raw| {
        const no_cmt = if (std.mem.indexOfScalar(u8, raw, '#')) |c|
            raw[0..c]
        else
            raw;
        var part = common.trimWhitespace(no_cmt);
        const cont = part.len > 0 and part[part.len - 1] == '\\';
        if (cont) part = part[0 .. part.len - 1];
        if (logical_len + part.len > logical_buf.len) {
            logical_len = 0;
            continue;
        }
        @memcpy(logical_buf[logical_len .. logical_len + part.len], part);
        logical_len += part.len;
        if (cont) continue;

        const line = common.trimWhitespace(logical_buf[0..logical_len]);
        logical_len = 0;
        if (line.len == 0) continue;
        if (line[0] == '[' and line[line.len - 1] == ']') {
            saw_any_sect = true;
            const sname = common.trimWhitespace(line[1 .. line.len - 1]);
            in_target_sect = std.mem.eql(u8, sname, "system_default_sect");
            continue;
        }
        if (saw_any_sect and !in_target_sect) continue;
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
        } else if (std.mem.eql(u8, key, "SignatureAlgorithms")) {
            const sr = auditSignatureAlgorithms(val);
            sig_trans = sr.trans;
            sig_strict = sr.strict;
        } else if (std.mem.eql(u8, key, "Options")) {
            if (std.mem.indexOf(u8, val, "PrioritizeChaCha") != null) {
                bad_chacha_prio = true;
            }
        }
    }

    const trans = has_tls13 and ciphers_ok and grp_trans and
        sig_trans and !bad_chacha_prio;
    return .{
        .transition_ok = trans,
        .strict_cnsa_2_0 = trans and grp_strict and sig_strict,
    };
}

pub fn checkOpenSslConfPqc(conf: []const u8) bool {
    return auditOpenSslConfPqc(conf).transition_ok;
}

pub fn countKeyInventory(
    content: []const u8,
    cnsa_cnt: *usize,
    classical_cnt: *usize,
) void {
    var it = std.mem.splitScalar(u8, content, '\n');
    while (it.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (line.len == 0 or line[0] == '#') continue;
        var tok = std.mem.tokenizeAny(u8, line, " \t");
        const kt = tok.next() orelse continue;
        if (std.mem.eql(u8, kt, "ssh-mldsa87@diosix.org") or
            std.mem.eql(u8, kt, "ecdsa-sha2-nistp384") or
            std.mem.eql(u8, kt, "ecdsa-sha2-nistp521"))
        {
            cnsa_cnt.* += 1;
        } else if (std.mem.startsWith(u8, kt, "ssh-") or
            std.mem.startsWith(u8, kt, "sk-") or
            std.mem.startsWith(u8, kt, "ecdsa-"))
        {
            classical_cnt.* += 1;
        }
    }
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

test "host/pqc/audit: DSX-085 strict token audit rejects downgrades" {
    const t = std.testing;
    const diosix_cnf =
        "[system_default_sect]\n" ++
        "MinProtocol = TLSv1.3\n" ++
        "Ciphersuites = TLS_AES_256_GCM_SHA384\n" ++
        "Groups = SecP384r1MLKEM1024:MLKEM1024\n" ++
        "SignatureAlgorithms = mldsa87:ecdsa_secp384r1_sha384:\\\n" ++
        "ecdsa_secp521r1_sha512:rsa_pss_rsae_sha384\n";
    const da = auditOpenSslConfPqc(diosix_cnf);
    try t.expect(da.transition_ok);
    try t.expect(!da.strict_cnsa_2_0);

    const strict_cnf =
        "[system_default_sect]\n" ++
        "MinProtocol = TLSv1.3\n" ++
        "Ciphersuites = TLS_AES_256_GCM_SHA384\n" ++
        "Groups = SecP384r1MLKEM1024:MLKEM1024\n" ++
        "SignatureAlgorithms = mldsa87\n";
    const sa = auditOpenSslConfPqc(strict_cnf);
    try t.expect(sa.transition_ok and sa.strict_cnsa_2_0);

    try t.expect(!checkOpenSslConfPqc(
        "[system_default_sect]\nMinProtocol = TLSv1.3\n" ++
            "Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256\n" ++
            "Groups = SecP384r1MLKEM1024:MLKEM1024\n" ++
            "SignatureAlgorithms = mldsa87\n",
    ));
    try t.expect(!checkOpenSslConfPqc(
        "[system_default_sect]\nMinProtocol = TLSv1.3\n" ++
            "Ciphersuites = TLS_AES_256_GCM_SHA384\n" ++
            "Groups = SecP384r1MLKEM1024:MLKEM1024\n" ++
            "SignatureAlgorithms = mldsa87:mldsa65:ecdsa_secp256r1_sha256\n",
    ));

    try t.expect(checkDropbearBinaryPqcOnly("x\x00mlkem768x25519-sha256\x00"));
    try t.expect(!checkDropbearBinaryPqcOnly(
        "mlkem768x25519-sha256\x00aes128-gcm@openssh.com\x00",
    ));
    try t.expect(!checkDropbearBinaryPqcOnly(
        "mlkem768x25519-sha256\x00hmac-sha2-256\x00",
    ));
    try t.expect(!checkDropbearBinaryPqcOnly(
        "mlkem768x25519-sha256\x00ssh-ed25519\x00",
    ));
    try t.expect(!checkDropbearBinaryPqcOnly(
        "mlkem768x25519-sha256\x00streamlocal-forward@openssh.com\x00",
    ));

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
    try t.expect(!p.cnsa_2_0_transition_ready);
    try t.expect(!p.cnsa_2_0_ready);
    p.swarm_mldsa87_present = true;
    evaluateReadiness(&p);
    try t.expect(p.cnsa_2_0_transition_ready);
    try t.expect(!p.cnsa_2_0_ready);
}
