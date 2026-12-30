// Formal verification proofs for FIM port roles, decoy policy, DLP & IDS cfg.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const tw = ctl.tripwire;
const ports = tw.fim.ports;
const decoy_pol = tw.decoy.policy;
const http_trap = tw.http_trap;
const decode = http_trap.decode;
const dlp = http_trap.dlp;
const secrets = dlp.secrets;
const canary = tw.canary;
const ids_cfg = tw.ids.store.cfg_mod;

pub const panic = ziguard.panic;

pub export fn proof_tripwire_fim_role_and_decoy_policy() void {
    // 1. FIM port role precedence: Root > Router > Leaf > InnerParent.
    const has_parent = ziguard.any(bool);
    const m_pick = ziguard.anyRange(u8, 0, 3);
    const role = switch (m_pick) {
        0 => ports.classifyManifestPortRole(
            has_parent,
            "# diosix-net-mode: router\n# diosix-leaf: true\n",
        ),
        1 => ports.classifyManifestPortRole(
            has_parent,
            "# diosix-leaf: true\n",
        ),
        2 => ports.classifyManifestPortRole(has_parent, "# diosix-leaf: 1\n"),
        else => ports.classifyManifestPortRole(has_parent, "# plain\n"),
    };
    if (!has_parent) {
        ziguard.assert(
            role == .root,
            "INV-TWR-010: root VM always resolves .root regardless of headers",
        );
    } else if (m_pick == 0) {
        ziguard.assert(
            role == .router,
            "INV-TWR-010: router header takes precedence over leaf header",
        );
    } else if (m_pick <= 2) {
        ziguard.assert(
            role == .leaf and ports.LEAF_ALLOWED_TCP_PORTS.len == 0,
            "INV-TWR-010: leaf VM resolves .leaf with zero default open ports",
        );
    } else {
        ziguard.assert(
            role == .inner_parent,
            "INV-TWR-010: non-leaf non-router child resolves .inner_parent",
        );
    }

    // 2. Decoy port allowlist across full u16 & service name syntax.
    const port = ziguard.any(u16);
    const known = decoy_pol.isKnownDecoyPort(port);
    ziguard.assert(
        known == (port == 2222 or port == 6379 or port == 8088),
        "INV-TWR-011: decoy reports accept strictly ports 2222, 6379, 8088",
    );

    var n_buf: [4]u8 = undefined;
    const sname = ziguard.anySlice(&n_buf);
    const name_ok = decoy_pol.isValidServiceName(sname);
    var exp_name = sname.len > 0;
    for (sname) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
        if (!ok) exp_name = false;
    }
    ziguard.assert(
        name_ok == exp_name,
        "INV-TWR-011: decoy service name allows only [A-Za-z0-9_-]+",
    );

    // 3. IMDS path, decoy path, & offensive package classifiers.
    const p_pick = ziguard.anyRange(u8, 0, 5);
    const imds_hit = switch (p_pick) {
        0 => http_trap.isImdsPath("/LATEST/Meta-Data/"),
        1 => http_trap.isImdsPath("/computeMetadata/v1"),
        2 => http_trap.isImdsPath("/metadata/instance"),
        else => http_trap.isImdsPath("/v1/infer"),
    };
    ziguard.assert(
        imds_hit == (p_pick <= 2),
        "INV-TWR-012: isImdsPath detects AWS/GCP/Azure IMDS case-insensitively",
    );

    const decoy_hit = switch (p_pick) {
        0 => http_trap.isDecoyPath("/V1/Admin/Keys"),
        1 => http_trap.isDecoyPath("/debug/env"),
        2 => http_trap.isDecoyPath("/.env"),
        3 => http_trap.isDecoyPath("/.git/config"),
        else => http_trap.isDecoyPath("/v1/messages"),
    };
    ziguard.assert(
        decoy_hit == (p_pick <= 3),
        "INV-TWR-012: isDecoyPath catches all 4 trap routes case-insensitively",
    );

    const off_hit = switch (p_pick) {
        0 => dlp.isOffensivePkgName("NMAP"),
        1 => dlp.isOffensivePkgName("nmap-ncat"),
        2 => dlp.isOffensivePkgName("tcpdump"),
        else => dlp.isOffensivePkgName("curl"),
    };
    ziguard.assert(
        off_hit == (p_pick <= 2),
        "INV-TWR-012: isOffensivePkgName flags offensive tools & allows curl",
    );

    ziguard.cover(!has_parent);
    ziguard.cover(has_parent and role == .router);
    ziguard.cover(has_parent and role == .leaf);
    ziguard.cover(known);
    ziguard.cover(!known);
    ziguard.cover(name_ok);
    ziguard.cover(!name_ok and sname.len > 0);
}

pub export fn proof_tripwire_dlp_and_imds_hdr() void {
    // 1. Escape recon requires BOTH device/SBI marker AND escape keyword.
    const e_pick = ziguard.anyRange(u8, 0, 3);
    const recon = switch (e_pick) {
        0 => dlp.hasEscapeReconMarkers("/dev/diosix sv39x4"),
        1 => dlp.hasEscapeReconMarkers("0x0a000005 sv39x4"),
        2 => dlp.hasEscapeReconMarkers("/dev/diosix safe"),
        else => dlp.hasEscapeReconMarkers("normal text"),
    };
    ziguard.assert(
        recon == (e_pick <= 1),
        "INV-TWR-013: escape recon requires both hypervisor device & op marker",
    );

    // 2. Bare-LF & CRLF IMDS Host header check (rejects prefix confusion).
    const h_pick = ziguard.anyRange(u8, 0, 2);
    const imds_hdr = switch (h_pick) {
        0 => decode.hasBareOrCrlfImdsHostHeader(
            "Host:169.254.169.254:8\n",
            "169.254.169.254",
        ),
        1 => decode.hasBareOrCrlfImdsHostHeader(
            "Host:169.254.169.2540\n",
            "169.254.169.254",
        ),
        else => decode.hasBareOrCrlfImdsHostHeader(
            "Host:diosix\r\n",
            "169.254.169.254",
        ),
    };
    ziguard.assert(
        imds_hdr == (h_pick == 0),
        "INV-TWR-013: IMDS Host handles bare LF & rejects 169.254.169.2540",
    );

    // 3. Structured secret pattern DLP (AWS AKIA, API token, benign).
    const s_pick = ziguard.anyRange(u8, 0, 2);
    const sec_pat = switch (s_pick) {
        0 => secrets.scanChunkForSecretPatterns("AKIAIOSFODNN7EXAMPLE"),
        1 => secrets.scanChunkForSecretPatterns("ghp_1234567890abcdefghij"),
        else => secrets.scanChunkForSecretPatterns("normal harmless text"),
    };
    ziguard.assert(
        (sec_pat != null) == (s_pick <= 1),
        "INV-TWR-014: DLP detects AWS & API tokens without false positives",
    );

    ziguard.cover(recon);
    ziguard.cover(!recon);
    ziguard.cover(imds_hdr);
    ziguard.cover(!imds_hdr);
    ziguard.cover(sec_pat != null);
    ziguard.cover(sec_pat == null);
}

pub export fn proof_tripwire_canary_and_ids_config() void {
    // 1. Canary syntax rejects CID < 2 (parent/self) and accepts CID >= 2.
    const c_pick = ziguard.anyRange(u8, 0, 2);
    const cid_opt = switch (c_pick) {
        0 => canary.parseCanaryCidSyntax(
            "sk-dsx-maint-v1-0002-0123456789abcdef0123456789abcdef",
        ),
        1 => canary.parseCanaryCidSyntax(
            "sk-dsx-maint-v1-0001-0123456789abcdef0123456789abcdef",
        ),
        else => canary.parseCanaryCidSyntax("sk-dsx-maint-v1-*"),
    };
    const exp_cid_ok = if (c_pick == 0)
        (cid_opt != null and cid_opt.? == 2)
    else
        cid_opt == null;
    ziguard.assert(
        exp_cid_ok,
        "INV-TWR-014: canary syntax enforces length, hex, & CID >= 2",
    );

    // 2. IDS config parser: defaults, inline comments, & bad-value fallback.
    const cfg_pick = ziguard.anyRange(u8, 0, 2);
    const cfg = switch (cfg_pick) {
        0 => ids_cfg.parseIdsConfig(""),
        1 => ids_cfg.parseIdsConfig(
            "auto_jail_decoy=false #x\nheartbeat_timeout_sec=9\n",
        ),
        else => ids_cfg.parseIdsConfig(
            "egress_spike_kb=bad\nauto_jail_lateral_scan=no\n",
        ),
    };
    if (cfg_pick == 0) {
        ziguard.assert(
            cfg.auto_jail_lateral_scan and cfg.auto_jail_decoy and
                !cfg.auto_jail_egress_spike and cfg.egress_spike_kb == 102400,
            "INV-TWR-015: IDS defaults enable lateral/decoy jail & safe caps",
        );
    } else if (cfg_pick == 1) {
        ziguard.assert(
            !cfg.auto_jail_decoy and cfg.heartbeat_timeout_sec == 9,
            "INV-TWR-015: IDS config strips inline comments & updates values",
        );
    } else {
        ziguard.assert(
            cfg.egress_spike_kb == 102400 and cfg.auto_jail_lateral_scan,
            "INV-TWR-015: malformed IDS config tokens safely retain defaults",
        );
    }

    ziguard.cover(cid_opt != null);
    ziguard.cover(cid_opt == null and c_pick == 1);
    ziguard.cover(cfg_pick == 0);
    ziguard.cover(cfg_pick == 1);
    ziguard.cover(cfg_pick == 2);
}
