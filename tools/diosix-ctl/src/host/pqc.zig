// CNSA 2.0 / Post-Quantum Cryptography Live Posture Audit (`dsx host pqc`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const envelope = @import("../swarm/envelope.zig");
const sysconfig = @import("../sysconfig.zig");
pub const audit = @import("pqc/audit.zig");

pub const OpenSslAudit = audit.OpenSslAudit;
pub const PqcPosture = audit.PqcPosture;
pub const hasLineStartingWith = audit.hasLineStartingWith;
pub const checkDropbearBinaryPqcOnly = audit.checkDropbearBinaryPqcOnly;
pub const auditOpenSslConfPqc = audit.auditOpenSslConfPqc;
pub const checkOpenSslConfPqc = audit.checkOpenSslConfPqc;
pub const evaluateReadiness = audit.evaluateReadiness;

const DROPBEAR_PID_PATHS = [_][]const u8{
    "/var/run/dropbear.pid",
    "/run/dropbear.pid",
};

const DROPBEAR_BIN_PATHS = [_][]const u8{
    "/usr/local/sbin/dropbear",
    "/usr/sbin/dropbear",
    "/sbin/dropbear",
    "/usr/local/bin/dropbearmulti",
    "/usr/bin/dropbearmulti",
};

const MAX_PASSKEYS_AUDIT_BYTES: usize = 256 * 1024;
const DROPBEAR_HOST_KEY_PUB = "/etc/dropbear/dropbear_ecdsa_host_key.pub";
const DROPBEAR_PERSIST_HOST_PUB =
    "/var/lib/diosix/keys/dropbear_ecdsa_host_key.pub";
const WEAK_HOST_KEY_PATHS = [_][*:0]const u8{
    "/etc/dropbear/dropbear_ed25519_host_key",
    "/etc/dropbear/dropbear_rsa_host_key",
    "/etc/dropbear/dropbear_dss_host_key",
    "/var/lib/diosix/keys/dropbear_ed25519_host_key",
    "/var/lib/diosix/keys/dropbear_rsa_host_key",
    "/var/lib/diosix/keys/dropbear_dss_host_key",
};
const MGMT_PUBKEY_PATHS = [_][]const u8{
    "/var/lib/diosix/keys/id_management.pub",
    "/etc/diosix/keys/id_management.pub",
};
const OPENSSL_CNF_PATH = "/etc/ssl/openssl.cnf";

fn hasAnyWeakHostKey() bool {
    for (WEAK_HOST_KEY_PATHS) |wp| {
        if (common.fileExistsPath(wp)) return true;
    }
    return false;
}

fn checkAnyPubkeyP384(paths: []const []const u8) bool {
    for (paths) |p| {
        if (common.readBinaryFile(p, 4096)) |raw| {
            defer common.unmapBinaryFile(raw);
            if (hasLineStartingWith(raw, "ecdsa-sha2-nistp384 ")) return true;
        } else |_| {}
    }
    return false;
}

const LiveDropbearProbe = union(enum) {
    not_running,
    unreadable,
    live_exe: []const u8,
};

fn probeRunningDropbearExe(buf: *[common.MAX_PATH_LEN]u8) LiveDropbearProbe {
    for (DROPBEAR_PID_PATHS) |pp| {
        const raw = common.readBinaryFile(pp, 64) catch continue;
        defer common.unmapBinaryFile(raw);
        const pid_s = common.trimWhitespace(raw);
        if (pid_s.len == 0 or pid_s.len > 16) return .unreadable;
        for (pid_s) |c| {
            if (!std.ascii.isDigit(c)) return .unreadable;
        }
        var exe_buf: [64]u8 = undefined;
        var exe_z_buf: [64]u8 = undefined;
        const exe_s = std.fmt.bufPrint(
            &exe_buf,
            "/proc/{s}/exe",
            .{pid_s},
        ) catch return .unreadable;
        const exe_z = common.toPathZ(exe_s, &exe_z_buf) orelse
            return .unreadable;
        const rl_res = linux.readlink(exe_z.ptr, buf, buf.len);
        const rl_s: isize = @bitCast(rl_res);
        if (rl_s <= 0) return .unreadable;
        const path = buf[0..@intCast(rl_s)];
        if (std.mem.endsWith(u8, path, " (deleted)")) return .unreadable;
        return .{ .live_exe = path };
    }
    return .not_running;
}

pub fn gatherPqcPosture(client: *api.DiosixClient) PqcPosture {
    var out = PqcPosture{};
    const abi_ok = api.CHARTER_HASH_LEN == 48 and
        api.MISSION_PUBKEY_LEN == 2592 and
        api.MISSION_SIG_LEN == 4627;

    var exe_path_buf: [common.MAX_PATH_LEN]u8 = undefined;
    switch (probeRunningDropbearExe(&exe_path_buf)) {
        .live_exe => |live_bp| {
            if (common.readBinaryFile(live_bp, 4 * 1024 * 1024)) |bin| {
                defer common.unmapBinaryFile(bin);
                out.ssh_binary_found = true;
                out.ssh_kex_pqc_only = checkDropbearBinaryPqcOnly(bin);
            } else |_| {}
        },
        // GAP-050: fail closed on deleted/unreadable live /proc/<pid>/exe.
        .unreadable => {},
        .not_running => {
            for (DROPBEAR_BIN_PATHS) |bp| {
                if (common.readBinaryFile(bp, 4 * 1024 * 1024)) |bin| {
                    defer common.unmapBinaryFile(bin);
                    out.ssh_binary_found = true;
                    out.ssh_kex_pqc_only = checkDropbearBinaryPqcOnly(bin);
                    break;
                } else |_| {}
            }
        },
    }

    const host_pub_paths = [_][]const u8{
        DROPBEAR_HOST_KEY_PUB,
        DROPBEAR_PERSIST_HOST_PUB,
    };
    out.ssh_host_key_p384 = checkAnyPubkeyP384(&host_pub_paths) and
        !hasAnyWeakHostKey();
    out.ssh_mgmt_key_p384 = checkAnyPubkeyP384(&MGMT_PUBKEY_PATHS);

    if (common.readBinaryFile(OPENSSL_CNF_PATH, 32 * 1024)) |cnf| {
        defer common.unmapBinaryFile(cnf);
        const oa = auditOpenSslConfPqc(cnf);
        out.tls_pqc_enforced = oa.transition_ok;
        out.tls_cnsa_2_0_strict = oa.strict_cnsa_2_0;
        out.tls_hybrid_x25519mlkem768_fallback =
            oa.tls_hybrid_x25519mlkem768_fallback;
        out.tls_sigalg_p256_fallback = oa.tls_sigalg_p256_fallback;
    } else |_| {}

    if (client.dev_fd != null and abi_ok) {
        if (client.getMission(null)) |m| {
            out.mission_pqc_abi = true;
            out.mission_sealed = m.is_sealed != 0 and m.has_pubkey != 0;
        } else |_| {}
    }

    if (common.readBinaryFile(sysconfig.NODE_PUBKEY_PATH, 16 * 1024)) |pk| {
        defer common.unmapBinaryFile(pk);
        out.swarm_mldsa87_present = audit.isValidExactHex(
            pk,
            api.MISSION_PUBKEY_LEN * 2,
        );
    } else |_| {}

    if (common.readBinaryFile(
        sysconfig.SWARM_KEM_PUBKEY_PATH,
        16 * 1024,
    )) |kpk| {
        defer common.unmapBinaryFile(kpk);
        out.swarm_mlkem1024_present = audit.isValidExactHex(
            kpk,
            envelope.KEM_PUBKEY_HEX_LEN,
        );
    } else |_| {}

    const key_files = [_][]const u8{
        sysconfig.AUTHORIZED_PASSKEYS_PATH,
        sysconfig.ROOT_AUTHORIZED_KEYS_PATH,
    };
    var inv = audit.KeyInventory{};
    for (key_files) |kf| {
        if (common.readBinaryFile(kf, MAX_PASSKEYS_AUDIT_BYTES)) |raw| {
            defer common.unmapBinaryFile(raw);
            inv.ingest(raw);
        } else |_| {}
    }
    out.cnsa_enrolled_keys = inv.cnsa;
    out.classical_residual_keys = inv.classical;

    evaluateReadiness(&out);
    return out;
}

pub fn cmdHostPqc(client: *api.DiosixClient, json_mode: bool) !void {
    const p = gatherPqcPosture(client);
    const tls_fb_poam_json: []const u8 =
        if (p.tls_hybrid_x25519mlkem768_fallback and
        p.tls_sigalg_p256_fallback)
            ",\"tls_group_level3_x25519mlkem768_fallback\"" ++
                ",\"tls_sigalg_p256_transition_fallback\""
        else if (p.tls_hybrid_x25519mlkem768_fallback)
            ",\"tls_group_level3_x25519mlkem768_fallback\""
        else if (p.tls_sigalg_p256_fallback)
            ",\"tls_sigalg_p256_transition_fallback\""
        else
            "";
    const tls_mode_str: []const u8 = if (p.tls_cnsa_2_0_strict)
        "strict CNSA 2.0 Level-5"
    else if (p.tls_hybrid_x25519mlkem768_fallback and
        p.tls_sigalg_p256_fallback)
        "hybrid transition (X25519MLKEM768 + P-256 sig fallback)"
    else if (p.tls_hybrid_x25519mlkem768_fallback)
        "hybrid transition (X25519MLKEM768 fallback)"
    else if (p.tls_pqc_enforced)
        "CNSA 2.0 Level-5 KEX (CNSA 1.0 sig fallback)"
    else
        "non-compliant";
    if (json_mode) {
        const kex_str: []const u8 = if (p.ssh_kex_pqc_only)
            "mlkem768x25519-sha256"
        else
            "unverified";
        common.printFmt(
            "{{\"cnsa_2_0_ready\":{},\"cnsa_2_0_transition_ready\":{}," ++
                "\"ssh_kex\":\"{s}\"," ++
                "\"ssh_kex_pqc_only\":{},\"ssh_host_key_p384\":{}," ++
                "\"ssh_mgmt_key_p384\":{},\"tls_pqc_enforced\":{}," ++
                "\"tls_cnsa_2_0_strict\":{}," ++
                "\"tls_hybrid_transition_fallback\":{}," ++
                "\"tls_sigalg_p256_fallback\":{}," ++
                "\"tls_posture\":\"{s}\"," ++
                "\"mission_alg\":\"ML-DSA-87+SHA-384\"," ++
                "\"mission_pqc_abi\":{},\"mission_sealed\":{}," ++
                "\"swarm_alg\":\"ML-DSA-87+ML-KEM-1024+AES-256-GCM\"," ++
                "\"swarm_mldsa87_present\":{}," ++
                "\"swarm_mlkem1024_present\":{}," ++
                "\"cnsa_enrolled_keys\":{d}," ++
                "\"classical_residual_keys\":{d}," ++
                "\"poam_gaps\":[\"ssh_kex_level3_mlkem768x25519\"," ++
                "\"ietf_ssh_auth_pending_mldsa87\"," ++
                "\"linux_kernel_monolithic_no_mod_sig\"{s}]}}\n",
            .{
                p.cnsa_2_0_ready,
                p.cnsa_2_0_transition_ready,
                kex_str,
                p.ssh_kex_pqc_only,
                p.ssh_host_key_p384,
                p.ssh_mgmt_key_p384,
                p.tls_pqc_enforced,
                p.tls_cnsa_2_0_strict,
                p.tls_hybrid_x25519mlkem768_fallback,
                p.tls_sigalg_p256_fallback,
                tls_mode_str,
                p.mission_pqc_abi,
                p.mission_sealed,
                p.swarm_mldsa87_present,
                p.swarm_mlkem1024_present,
                p.cnsa_enrolled_keys,
                p.classical_residual_keys,
                tls_fb_poam_json,
            },
        );
        return;
    }

    const tls_fb_poam_txt: []const u8 =
        if (p.tls_hybrid_x25519mlkem768_fallback and
        p.tls_sigalg_p256_fallback)
            ",\n                         " ++
                "tls_group_level3_x25519mlkem768_fallback,\n" ++
                "                         " ++
                "tls_sigalg_p256_transition_fallback (POA&M temporary)"
        else if (p.tls_hybrid_x25519mlkem768_fallback)
            ",\n                         " ++
                "tls_group_level3_x25519mlkem768_fallback (POA&M temporary)"
        else if (p.tls_sigalg_p256_fallback)
            ",\n                         " ++
                "tls_sigalg_p256_transition_fallback (POA&M temporary)"
        else
            "";
    common.printFmt(
        \\=== Diosix NSA CNSA 2.0 / PQC Posture ===
        \\  CNSA 2.0 strict      : {}
        \\  CNSA 2.0 transition  : {}
        \\  SSH KEX PQC-only     : {} (mlkem768x25519-sha256, Level-3 gap)
        \\  SSH keys (CNSA 1.0)  : host_p384={} mgmt_p384={}
        \\  TLS 1.3 + RFC 10024  : enforced={} strict_cnsa2={} ({s})
        \\  M-mode root of trust : {} (ML-DSA-87 + SHA-384, sealed={})
        \\  Swarm :8486 mesh     : ML-DSA-87 + ML-KEM-1024 + AES-256-GCM
        \\    Node keys on disk  : mldsa87={} mlkem1024={}
        \\  Action 6 inventory   : cnsa={d} classical_residual={d}
        \\  Action 6 POA&M gaps  : ssh_kex_level3_mlkem768x25519,
        \\                         ietf_ssh_auth_pending_mldsa87,
        \\                         linux_kernel_monolithic_no_mod_sig{s}
        \\
    , .{
        p.cnsa_2_0_ready,
        p.cnsa_2_0_transition_ready,
        p.ssh_kex_pqc_only,
        p.ssh_host_key_p384,
        p.ssh_mgmt_key_p384,
        p.tls_pqc_enforced,
        p.tls_cnsa_2_0_strict,
        tls_mode_str,
        p.mission_pqc_abi,
        p.mission_sealed,
        p.swarm_mldsa87_present,
        p.swarm_mlkem1024_present,
        p.cnsa_enrolled_keys,
        p.classical_residual_keys,
        tls_fb_poam_txt,
    });
}

test "host/pqc: wire submodule tests & verify mission_pqc_abi fail-closed" {
    _ = audit;
    std.testing.refAllDecls(@This());
    var cli = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const p = gatherPqcPosture(&cli);
    try std.testing.expect(!p.mission_pqc_abi);
    try std.testing.expect(!p.cnsa_2_0_transition_ready);
}
