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

pub const PqcPosture = struct {
    ssh_binary_found: bool = false,
    ssh_kex_pqc_only: bool = false,
    ssh_host_key_p384: bool = false,
    ssh_mgmt_key_p384: bool = false,
    tls_pqc_enforced: bool = false,
    mission_pqc_abi: bool = false,
    mission_sealed: bool = false,
    swarm_mldsa87_present: bool = false,
    swarm_mlkem1024_present: bool = false,
    cnsa_enrolled_keys: usize = 0,
    classical_residual_keys: usize = 0,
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
        "aes256-cbc\x00",
        "3des-cbc\x00",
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

fn hasPqcOnlyGroups(val: []const u8) bool {
    var has_1024 = false;
    var has_x25519_kem = false;
    var has_mlkem = false;
    var it = std.mem.splitScalar(u8, val, ':');
    while (it.next()) |raw_tok| {
        const tok = common.trimWhitespace(raw_tok);
        if (tok.len == 0) continue;
        if (std.mem.eql(u8, tok, "SecP384r1MLKEM1024")) {
            has_1024 = true;
        } else if (std.mem.eql(u8, tok, "X25519MLKEM768")) {
            has_x25519_kem = true;
        } else if (std.mem.eql(u8, tok, "MLKEM1024")) {
            has_mlkem = true;
        } else if (std.ascii.eqlIgnoreCase(tok, "secp256r1") or
            std.ascii.eqlIgnoreCase(tok, "secp384r1") or
            std.ascii.eqlIgnoreCase(tok, "secp521r1") or
            std.ascii.eqlIgnoreCase(tok, "prime256v1") or
            std.ascii.eqlIgnoreCase(tok, "x25519") or
            std.ascii.eqlIgnoreCase(tok, "x448") or
            std.mem.startsWith(u8, tok, "ffdhe"))
        {
            return false;
        }
    }
    return has_1024 and has_x25519_kem and has_mlkem;
}

pub fn checkOpenSslConfPqc(conf: []const u8) bool {
    var has_tls13 = false;
    var has_aes256_first = false;
    var has_groups = false;
    var has_sigs = false;
    var bad_chacha_prio = false;
    var in_target_sect = true;
    var saw_any_sect = false;

    var it = std.mem.splitScalar(u8, conf, '\n');
    while (it.next()) |raw| {
        const no_cmt = if (std.mem.indexOfScalar(u8, raw, '#')) |c|
            raw[0..c]
        else
            raw;
        const line = common.trimWhitespace(no_cmt);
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
            has_aes256_first = std.mem.startsWith(
                u8,
                val,
                "TLS_AES_256_GCM_SHA384",
            );
        } else if (std.mem.eql(u8, key, "Groups")) {
            has_groups = hasPqcOnlyGroups(val);
        } else if (std.mem.eql(u8, key, "SignatureAlgorithms")) {
            has_sigs = std.mem.indexOf(u8, val, "mldsa87") != null or
                std.mem.indexOf(u8, val, "mldsa65") != null;
        } else if (std.mem.eql(u8, key, "Options")) {
            if (std.mem.indexOf(u8, val, "PrioritizeChaCha") != null) {
                bad_chacha_prio = true;
            }
        }
    }
    return has_tls13 and has_aes256_first and has_groups and
        has_sigs and !bad_chacha_prio;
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
        out.tls_pqc_enforced = checkOpenSslConfPqc(cnf);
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

    out.cnsa_2_0_ready =
        out.mission_pqc_abi and
        out.mission_sealed and
        out.tls_pqc_enforced and
        out.ssh_kex_pqc_only and
        out.ssh_host_key_p384 and
        out.ssh_mgmt_key_p384 and
        out.classical_residual_keys == 0;
    return out;
}

pub fn cmdHostPqc(client: *api.DiosixClient, json_mode: bool) !void {
    const p = gatherPqcPosture(client);
    if (json_mode) {
        common.printFmt(
            "{{\"cnsa_2_0_ready\":{},\"ssh_kex\":\"mlkem768x25519-sha256\"," ++
                "\"ssh_kex_pqc_only\":{},\"ssh_host_key_p384\":{}," ++
                "\"ssh_mgmt_key_p384\":{},\"tls_pqc_enforced\":{}," ++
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
                p.ssh_kex_pqc_only,
                p.ssh_host_key_p384,
                p.ssh_mgmt_key_p384,
                p.tls_pqc_enforced,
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
        \\  CNSA 2.0 ready       : {}
        \\  SSH KEX PQC-only     : {} (mlkem768x25519-sha256)
        \\  SSH keys (CNSA 1.0)  : host_p384={} mgmt_p384={}
        \\  TLS 1.3 + RFC 10024  : {} (SecP384r1MLKEM1024/X25519MLKEM768)
        \\  M-mode root of trust : {} (ML-DSA-87 + SHA-384, sealed={})
        \\  Swarm :8486 mesh     : ML-DSA-87 + ML-KEM-1024 + AES-256-GCM
        \\    Node keys on disk  : mldsa87={} mlkem1024={}
        \\  Action 6 inventory   : cnsa={d} classical_residual={d}
        \\  Action 6 POA&M gaps  : ssh_kex_level3_mlkem768x25519,
        \\                         ietf_ssh_auth_pending_mldsa87
        \\
    , .{
        p.cnsa_2_0_ready,
        p.ssh_kex_pqc_only,
        p.ssh_host_key_p384,
        p.ssh_mgmt_key_p384,
        p.tls_pqc_enforced,
        p.mission_pqc_abi,
        p.mission_sealed,
        p.swarm_mldsa87_present,
        p.swarm_mlkem1024_present,
        p.cnsa_enrolled_keys,
        p.classical_residual_keys,
    });
}

test "host/pqc: OpenSSL, Dropbear, and Action 6 key posture parsers" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const good_cnf =
        "[system_default_sect]\n" ++
        "MinProtocol = TLSv1.3\n" ++
        "Ciphersuites = TLS_AES_256_GCM_SHA384:" ++
        "TLS_CHACHA20_POLY1305_SHA256\n" ++
        "Groups = SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024\n" ++
        "SignatureAlgorithms = mldsa87:ecdsa_secp384r1_sha384\n";
    try t.expect(checkOpenSslConfPqc(good_cnf));
    const webpki_cnf =
        "[system_default_sect]\n" ++
        "MinProtocol = TLSv1.3\n" ++
        "Ciphersuites = TLS_AES_256_GCM_SHA384:" ++
        "TLS_CHACHA20_POLY1305_SHA256\n" ++
        "Groups = SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024\n" ++
        "SignatureAlgorithms = mldsa87:mldsa65:ecdsa_secp384r1_sha384:\\\n" ++
        "ecdsa_secp256r1_sha256:ed25519:rsa_pss_rsae_sha384:" ++
        "rsa_pss_rsae_sha256\n";
    try t.expect(checkOpenSslConfPqc(webpki_cnf));
    try t.expect(!checkOpenSslConfPqc("MinProtocol = TLSv1.2\n"));
    try t.expect(!checkOpenSslConfPqc(
        "[other_sect]\nMinProtocol = TLSv1.3\n" ++
            "Ciphersuites = TLS_AES_256_GCM_SHA384\n" ++
            "Groups = SecP384r1MLKEM1024:X25519MLKEM768:MLKEM1024\n" ++
            "SignatureAlgorithms = mldsa87\n",
    ));
    try t.expect(!checkOpenSslConfPqc(
        "[system_default_sect]\nMinProtocol = TLSv1.3\n" ++
            "Ciphersuites = TLS_AES_256_GCM_SHA384\n" ++
            "Groups = SecP384r1MLKEM1024:X25519MLKEM768:" ++
            "MLKEM1024:secp384r1\n" ++
            "SignatureAlgorithms = mldsa87\n",
    ));

    const good_bin = "foo\x00mlkem768x25519-sha256\x00";
    try t.expect(checkDropbearBinaryPqcOnly(good_bin));
    try t.expect(!checkDropbearBinaryPqcOnly(
        "mlkem768x25519-sha256\x00curve25519-sha256\x00",
    ));
    try t.expect(!checkDropbearBinaryPqcOnly(
        "mlkem768x25519-sha256\x00ecdh-sha2-nistp256\x00",
    ));
    try t.expect(!checkDropbearBinaryPqcOnly(
        "mlkem768x25519-sha256\x00aes128-ctr\x00",
    ));

    var cnsa: usize = 0;
    var cls: usize = 0;
    countKeyInventory(
        "ssh-mldsa87@diosix.org AAAA op\n" ++
            "ecdsa-sha2-nistp384 BBBB host\n" ++
            "ssh-ed25519 CCCC dev\n",
        &cnsa,
        &cls,
    );
    try t.expectEqual(@as(usize, 2), cnsa);
    try t.expectEqual(@as(usize, 1), cls);
}
