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
const audit = @import("pqc/audit.zig");

pub const OpenSslAudit = audit.OpenSslAudit;
pub const PqcPosture = audit.PqcPosture;
pub const hasLineStartingWith = audit.hasLineStartingWith;
pub const checkDropbearBinaryPqcOnly = audit.checkDropbearBinaryPqcOnly;
pub const auditOpenSslConfPqc = audit.auditOpenSslConfPqc;
pub const checkOpenSslConfPqc = audit.checkOpenSslConfPqc;
pub const countKeyInventory = audit.countKeyInventory;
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
const MGMT_PUBKEY_PATHS = [_][]const u8{
    "/var/lib/diosix/keys/id_management.pub",
    "/etc/diosix/keys/id_management.pub",
};
const OPENSSL_CNF_PATH = "/etc/ssl/openssl.cnf";

fn checkAnyPubkeyP384(paths: []const []const u8) bool {
    for (paths) |p| {
        if (common.readBinaryFile(p, 4096)) |raw| {
            defer common.unmapBinaryFile(raw);
            if (hasLineStartingWith(raw, "ecdsa-sha2-nistp384 ")) return true;
        } else |_| {}
    }
    return false;
}

fn readRunningDropbearExePath(buf: *[common.MAX_PATH_LEN]u8) ?[]const u8 {
    for (DROPBEAR_PID_PATHS) |pp| {
        const raw = common.readBinaryFile(pp, 64) catch continue;
        defer common.unmapBinaryFile(raw);
        const pid_s = common.trimWhitespace(raw);
        if (pid_s.len == 0 or pid_s.len > 16) continue;
        var valid = true;
        for (pid_s) |c| {
            if (!std.ascii.isDigit(c)) {
                valid = false;
                break;
            }
        }
        if (!valid) continue;
        var exe_buf: [64]u8 = undefined;
        var exe_z_buf: [64]u8 = undefined;
        const exe_s = std.fmt.bufPrint(
            &exe_buf,
            "/proc/{s}/exe",
            .{pid_s},
        ) catch continue;
        const exe_z = common.toPathZ(exe_s, &exe_z_buf) orelse continue;
        const rl_res = linux.readlink(exe_z.ptr, buf, buf.len);
        const rl_s: isize = @bitCast(rl_res);
        if (rl_s > 0) return buf[0..@intCast(rl_s)];
    }
    return null;
}

pub fn gatherPqcPosture(client: *api.DiosixClient) PqcPosture {
    var out = PqcPosture{};
    out.mission_pqc_abi =
        api.CHARTER_HASH_LEN == 48 and
        api.MISSION_PUBKEY_LEN == 2592 and
        api.MISSION_SIG_LEN == 4627;

    var exe_path_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (readRunningDropbearExePath(&exe_path_buf)) |live_bp| {
        if (common.readBinaryFile(live_bp, 4 * 1024 * 1024)) |bin| {
            defer common.unmapBinaryFile(bin);
            out.ssh_binary_found = true;
            out.ssh_kex_pqc_only = checkDropbearBinaryPqcOnly(bin);
        } else |_| {}
    }
    if (!out.ssh_binary_found) {
        for (DROPBEAR_BIN_PATHS) |bp| {
            if (common.readBinaryFile(bp, 4 * 1024 * 1024)) |bin| {
                defer common.unmapBinaryFile(bin);
                out.ssh_binary_found = true;
                out.ssh_kex_pqc_only = checkDropbearBinaryPqcOnly(bin);
                break;
            } else |_| {}
        }
    }

    const host_pub_paths = [_][]const u8{
        DROPBEAR_HOST_KEY_PUB,
        DROPBEAR_PERSIST_HOST_PUB,
    };
    out.ssh_host_key_p384 = checkAnyPubkeyP384(&host_pub_paths);
    out.ssh_mgmt_key_p384 = checkAnyPubkeyP384(&MGMT_PUBKEY_PATHS);

    if (common.readBinaryFile(OPENSSL_CNF_PATH, 32 * 1024)) |cnf| {
        defer common.unmapBinaryFile(cnf);
        const oa = auditOpenSslConfPqc(cnf);
        out.tls_pqc_enforced = oa.transition_ok;
        out.tls_cnsa_2_0_strict = oa.strict_cnsa_2_0;
    } else |_| {}

    if (client.dev_fd != null) {
        if (client.getMission(null)) |m| {
            out.mission_sealed = m.is_sealed != 0 and m.has_pubkey != 0;
        } else |_| {
            out.mission_pqc_abi = false;
        }
    }

    if (common.readBinaryFile(sysconfig.NODE_PUBKEY_PATH, 16 * 1024)) |pk| {
        defer common.unmapBinaryFile(pk);
        out.swarm_mldsa87_present =
            common.trimWhitespace(pk).len == api.MISSION_PUBKEY_LEN * 2;
    } else |_| {}

    if (common.readBinaryFile(
        sysconfig.SWARM_KEM_PUBKEY_PATH,
        16 * 1024,
    )) |kpk| {
        defer common.unmapBinaryFile(kpk);
        out.swarm_mlkem1024_present =
            common.trimWhitespace(kpk).len == envelope.KEM_PUBKEY_HEX_LEN;
    } else |_| {}

    const key_files = [_][]const u8{
        sysconfig.AUTHORIZED_PASSKEYS_PATH,
        sysconfig.ROOT_AUTHORIZED_KEYS_PATH,
    };
    for (key_files) |kf| {
        if (common.readBinaryFile(kf, MAX_PASSKEYS_AUDIT_BYTES)) |raw| {
            defer common.unmapBinaryFile(raw);
            countKeyInventory(
                raw,
                &out.cnsa_enrolled_keys,
                &out.classical_residual_keys,
            );
        } else |_| {}
    }

    evaluateReadiness(&out);
    return out;
}

pub fn cmdHostPqc(client: *api.DiosixClient, json_mode: bool) !void {
    const p = gatherPqcPosture(client);
    if (json_mode) {
        common.printFmt(
            "{{\"cnsa_2_0_ready\":{},\"cnsa_2_0_transition_ready\":{}," ++
                "\"ssh_kex\":\"mlkem768x25519-sha256\"," ++
                "\"ssh_kex_pqc_only\":{},\"ssh_host_key_p384\":{}," ++
                "\"ssh_mgmt_key_p384\":{},\"tls_pqc_enforced\":{}," ++
                "\"tls_cnsa_2_0_strict\":{}," ++
                "\"mission_alg\":\"ML-DSA-87+SHA-384\"," ++
                "\"mission_pqc_abi\":{},\"mission_sealed\":{}," ++
                "\"swarm_alg\":\"ML-DSA-87+ML-KEM-1024+AES-256-GCM\"," ++
                "\"swarm_mldsa87_present\":{}," ++
                "\"swarm_mlkem1024_present\":{}," ++
                "\"cnsa_enrolled_keys\":{d}," ++
                "\"classical_residual_keys\":{d}," ++
                "\"poam_gaps\":[\"ssh_kex_level3_mlkem768x25519\"," ++
                "\"ietf_ssh_auth_pending_mldsa87\"," ++
                "\"linux_kernel_monolithic_no_mod_sig\"]}}\n",
            .{
                p.cnsa_2_0_ready,
                p.cnsa_2_0_transition_ready,
                p.ssh_kex_pqc_only,
                p.ssh_host_key_p384,
                p.ssh_mgmt_key_p384,
                p.tls_pqc_enforced,
                p.tls_cnsa_2_0_strict,
                p.mission_pqc_abi,
                p.mission_sealed,
                p.swarm_mldsa87_present,
                p.swarm_mlkem1024_present,
                p.cnsa_enrolled_keys,
                p.classical_residual_keys,
            },
        );
        return;
    }

    common.printFmt(
        \\=== Diosix NSA CNSA 2.0 / PQC Posture ===
        \\  CNSA 2.0 strict      : {}
        \\  CNSA 2.0 transition  : {}
        \\  SSH KEX PQC-only     : {} (mlkem768x25519-sha256, Level-3 gap)
        \\  SSH keys (CNSA 1.0)  : host_p384={} mgmt_p384={}
        \\  TLS 1.3 + RFC 10024  : enforced={} strict_cnsa2={}
        \\  M-mode root of trust : {} (ML-DSA-87 + SHA-384, sealed={})
        \\  Swarm :8486 mesh     : ML-DSA-87 + ML-KEM-1024 + AES-256-GCM
        \\    Node keys on disk  : mldsa87={} mlkem1024={}
        \\  Action 6 inventory   : cnsa={d} classical_residual={d}
        \\  Action 6 POA&M gaps  : ssh_kex_level3_mlkem768x25519,
        \\                         ietf_ssh_auth_pending_mldsa87
        \\
    , .{
        p.cnsa_2_0_ready,
        p.cnsa_2_0_transition_ready,
        p.ssh_kex_pqc_only,
        p.ssh_host_key_p384,
        p.ssh_mgmt_key_p384,
        p.tls_pqc_enforced,
        p.tls_cnsa_2_0_strict,
        p.mission_pqc_abi,
        p.mission_sealed,
        p.swarm_mldsa87_present,
        p.swarm_mlkem1024_present,
        p.cnsa_enrolled_keys,
        p.classical_residual_keys,
    });
}

test "host/pqc: wire submodule tests" {
    _ = audit;
    std.testing.refAllDecls(@This());
}
