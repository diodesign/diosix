// Formal verification proofs for CNSA 2.0 / PQC posture & TLS policy audits.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const pqc = ctl.host.pqc;
const audit = pqc.audit;
const keys = audit.keys;

pub const panic = ziguard.panic;

pub export fn proof_pqc_readiness() void {
    var p = audit.PqcPosture{
        .ssh_binary_found = ziguard.any(bool),
        .ssh_kex_pqc_only = ziguard.any(bool),
        .ssh_kex_level5_mlkem1024 = ziguard.any(bool),
        .ssh_auth_mldsa87 = ziguard.any(bool),
        .ssh_host_key_p384 = ziguard.any(bool),
        .ssh_mgmt_key_p384 = ziguard.any(bool),
        .tls_pqc_enforced = ziguard.any(bool),
        .tls_cnsa_2_0_strict = ziguard.any(bool),
        .tls_hybrid_x25519mlkem768_fallback = ziguard.any(bool),
        .tls_sigalg_p256_fallback = ziguard.any(bool),
        .mission_pqc_abi = ziguard.any(bool),
        .mission_sealed = ziguard.any(bool),
        .swarm_mldsa87_present = ziguard.any(bool),
        .swarm_mlkem1024_present = ziguard.any(bool),
        .cnsa_enrolled_keys = ziguard.any(usize),
        .classical_residual_keys = ziguard.any(usize),
    };
    audit.evaluateReadiness(&p);

    if (p.cnsa_2_0_ready) {
        ziguard.assert(
            p.cnsa_2_0_transition_ready,
            "INV-HST-001: strict CNSA 2.0 readiness implies transition ready",
        );
        ziguard.assert(
            p.tls_cnsa_2_0_strict and
                p.ssh_kex_level5_mlkem1024 and
                p.ssh_auth_mldsa87,
            "INV-HST-001: strict readiness requires Level-5 TLS & SSH PQC",
        );
    }
    if (p.cnsa_2_0_transition_ready) {
        ziguard.assert(
            p.classical_residual_keys == 0,
            "INV-HST-001: residual classical keys block transition readiness",
        );
        ziguard.assert(
            p.mission_pqc_abi and p.mission_sealed and p.tls_pqc_enforced and
                p.ssh_kex_pqc_only and p.ssh_host_key_p384 and
                p.ssh_mgmt_key_p384 and p.swarm_mldsa87_present and
                p.swarm_mlkem1024_present,
            "INV-HST-001: transition readiness requires all 8 PQC controls",
        );
    }

    ziguard.cover(p.cnsa_2_0_ready);
    ziguard.cover(p.cnsa_2_0_transition_ready and !p.cnsa_2_0_ready);
    ziguard.cover(!p.cnsa_2_0_transition_ready and
        p.classical_residual_keys > 0);
}

pub export fn proof_pqc_keys_and_hex() void {
    var hbuf: [3]u8 = undefined;
    const hraw = ziguard.anySlice(&hbuf);
    const exp_len = ziguard.anyRange(usize, 0, 3);
    const hex_ok = keys.isValidExactHex(hraw, exp_len);
    if (hex_ok) {
        const trimmed = ctl.common.trimWhitespace(hraw);
        ziguard.assert(
            trimmed.len == exp_len,
            "INV-HST-002: isValidExactHex matches exact trimmed byte length",
        );
        for (trimmed) |c| {
            ziguard.assert(
                std.ascii.isHex(c),
                "INV-HST-002: isValidExactHex accepts only ASCII hex digits",
            );
        }
    }

    const kt_pick = ziguard.anyRange(u8, 0, 5);
    const kt: []const u8 = switch (kt_pick) {
        0 => "ssh-mldsa87@diosix.org",
        1 => "ecdsa-sha2-nistp384",
        2 => "ecdsa-sha2-nistp521",
        3 => "ssh-ed25519",
        4 => "ecdsa-sha2-nistp256",
        else => "no-port-forwarding",
    };
    const is_cnsa = keys.isCnsaKeyType(kt);
    const is_cls = keys.isClassicalKeyType(kt);
    switch (kt_pick) {
        0, 1, 2 => ziguard.assert(
            is_cnsa,
            "INV-HST-003: ML-DSA-87 and NIST P-384/P-521 classify as CNSA",
        ),
        3, 4 => ziguard.assert(
            !is_cnsa and is_cls,
            "INV-HST-003: Ed25519 and P-256 classify as classical residual",
        ),
        else => ziguard.assert(
            !is_cnsa and !is_cls,
            "INV-HST-003: OpenSSH option prefix classifies as non-key token",
        ),
    }

    ziguard.cover(hex_ok and exp_len == 3);
    ziguard.cover(!hex_ok and hraw.len == exp_len and exp_len > 0);
    ziguard.cover(kt_pick == 0);
    ziguard.cover(kt_pick == 3);
}

pub export fn proof_pqc_tls_groups() void {
    const g_pick = ziguard.anyRange(u8, 0, 5);
    const g_val: []const u8 = switch (g_pick) {
        0 => "SecP384r1MLKEM1024",
        1 => "MLKEM1024",
        2 => "X25519MLKEM768",
        3 => "X25519",
        4 => "P-256",
        else => "",
    };
    const cls = audit.classifyTlsGroup(g_val);
    switch (g_pick) {
        0 => ziguard.assert(
            cls == .secp384_mlkem1024,
            "INV-HST-004: SecP384r1MLKEM1024 classifies as Level-5 hybrid",
        ),
        1 => ziguard.assert(
            cls == .mlkem1024,
            "INV-HST-004: MLKEM1024 classifies as pure Level-5 ML-KEM",
        ),
        2 => ziguard.assert(
            cls == .x25519_mlkem768,
            "INV-HST-004: X25519MLKEM768 classifies as Level-3 fallback",
        ),
        else => ziguard.assert(
            cls == .unsupported,
            "INV-HST-004: classical X25519, P-256, & empty fail closed",
        ),
    }

    ziguard.cover(g_pick == 0);
    ziguard.cover(g_pick == 1);
    ziguard.cover(g_pick == 2);
    ziguard.cover(g_pick == 3);
}

pub export fn proof_pqc_tls_sigalgs() void {
    const s_pick = ziguard.anyRange(u8, 0, 6);
    const s_val: []const u8 = switch (s_pick) {
        0 => "mldsa87",
        1 => "ecdsa_secp384r1_sha384",
        2 => "rsa_pss_rsae_sha384",
        3 => "ecdsa_secp256r1_sha256",
        4 => "rsa_pss_rsae_sha256",
        5 => "mldsa65",
        else => "",
    };
    const cls = audit.classifyTlsSigAlg(s_val);
    switch (s_pick) {
        0 => ziguard.assert(
            cls == .mldsa87,
            "INV-HST-005: mldsa87 classifies as strict CNSA 2.0 signature",
        ),
        1, 2 => ziguard.assert(
            cls == .cnsa_transition,
            "INV-HST-005: SHA-384 ECDSA/RSA classify as CNSA transition",
        ),
        3 => ziguard.assert(
            cls == .p256_fallback,
            "INV-HST-005: P-256 SHA-256 classifies as explicit fallback",
        ),
        else => ziguard.assert(
            cls == .unsupported,
            "INV-HST-005: RSA-SHA256, mldsa65, and empty fail closed",
        ),
    }

    ziguard.cover(s_pick == 0);
    ziguard.cover(s_pick == 1);
    ziguard.cover(s_pick == 3);
    ziguard.cover(s_pick == 5);
}
