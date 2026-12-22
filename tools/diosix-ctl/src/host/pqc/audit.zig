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

pub fn isValidExactHex(raw: []const u8, expected_len: usize) bool {
    const s = common.trimWhitespace(raw);
    if (s.len != expected_len) return false;
    for (s) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

pub fn checkDropbearBinaryPqcOnly(bin: []const u8) bool {
    if (std.mem.indexOf(u8, bin, "mlkem768x25519-sha256\x00") == null) {
        return false;
    }
    if (std.mem.indexOf(u8, bin, "aes256-gcm@openssh.com\x00") == null) {
        return false;
    }
    const forbidden =
        "sntrup761x25519-sha512@openssh.com\x00\n" ++
        "curve25519-sha256\x00\necdh-sha2-nistp256\x00\n" ++
        "ecdh-sha2-nistp384\x00\necdh-sha2-nistp521\x00\n" ++
        "diffie-hellman-group1-sha1\x00\n" ++
        "diffie-hellman-group14-sha1\x00\n" ++
        "diffie-hellman-group14-sha256\x00\n" ++
        "diffie-hellman-group16-sha512\x00\n" ++
        "diffie-hellman-group18-sha512\x00\n" ++
        "aes128-ctr\x00\naes128-cbc\x00\naes128-gcm@openssh.com\x00\n" ++
        "chacha20-poly1305@openssh.com\x00\naes256-cbc\x00\n" ++
        "3des-cbc\x00\nhmac-sha1\x00\nhmac-sha1-96\x00\n" ++
        "hmac-sha2-256\x00\nssh-ed25519\x00\n" ++
        "sk-ssh-ed25519@openssh.com\x00\necdsa-sha2-nistp256\x00\n" ++
        "sk-ecdsa-sha2-nistp256@openssh.com\x00\n" ++
        "streamlocal-forward@openssh.com\x00\ntcpip-forward\x00\n" ++
        "direct-tcpip\x00\nauth-agent-req@openssh.com\x00\n" ++
        "x11-req\x00\nzlib@openssh.com\x00\nssh-rsa\x00\n" ++
        "rsa-sha2-256\x00\nrsa-sha2-512\x00\nssh-dss\x00";
    var fit = std.mem.splitScalar(u8, forbidden, '\n');
    while (fit.next()) |algo| {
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
    var sig_trans = false;
    var sig_strict = false;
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
    if (li.overflowed or !saw_target_sect) return .{};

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

fn isCnsaKeyType(kt: []const u8) bool {
    return std.mem.eql(u8, kt, "ssh-mldsa87@diosix.org") or
        std.mem.eql(u8, kt, "ecdsa-sha2-nistp384") or
        std.mem.eql(u8, kt, "ecdsa-sha2-nistp521");
}

fn isClassicalKeyType(kt: []const u8) bool {
    return std.mem.startsWith(u8, kt, "ssh-") or
        std.mem.startsWith(u8, kt, "sk-") or
        std.mem.startsWith(u8, kt, "ecdsa-");
}

fn nextOpenSshToken(line: []const u8, pos: *usize) ?[]const u8 {
    while (pos.* < line.len and
        (line[pos.*] == ' ' or line[pos.*] == '\t')) : (pos.* += 1)
    {}
    if (pos.* >= line.len) return null;
    const start = pos.*;
    var in_quote = false;
    while (pos.* < line.len) : (pos.* += 1) {
        const c = line[pos.*];
        if (in_quote) {
            if (c == '\\' and pos.* + 1 < line.len) {
                pos.* += 1;
            } else if (c == '"') {
                in_quote = false;
            }
        } else {
            if (c == '"') {
                in_quote = true;
            } else if (c == ' ' or c == '\t') {
                break;
            }
        }
    }
    return line[start..pos.*];
}

pub const KeyInventory = struct {
    seen: [256][16]u8 = undefined,
    seen_len: usize = 0,
    cnsa: usize = 0,
    classical: usize = 0,

    fn markSeen(self: *KeyInventory, kt: []const u8, blob: []const u8) bool {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(kt);
        h.update(" ");
        h.update(blob);
        var dig: [32]u8 = undefined;
        h.final(&dig);
        const fp = dig[0..16].*;
        for (self.seen[0..self.seen_len]) |prev| {
            if (std.mem.eql(u8, &prev, &fp)) return false;
        }
        if (self.seen_len < self.seen.len) {
            self.seen[self.seen_len] = fp;
            self.seen_len += 1;
        }
        return true;
    }

    pub fn ingest(self: *KeyInventory, content: []const u8) void {
        var it = std.mem.splitScalar(u8, content, '\n');
        while (it.next()) |raw| {
            const line = common.trimWhitespace(raw);
            if (line.len == 0 or line[0] == '#') continue;
            var pos: usize = 0;
            const first = nextOpenSshToken(line, &pos) orelse continue;
            const kt = if (isCnsaKeyType(first) or isClassicalKeyType(first))
                first
            else
                nextOpenSshToken(line, &pos) orelse continue;
            const blob = nextOpenSshToken(line, &pos) orelse "";
            if (isCnsaKeyType(kt)) {
                if (self.markSeen(kt, blob)) self.cnsa += 1;
            } else if (isClassicalKeyType(kt)) {
                if (self.markSeen(kt, blob)) self.classical += 1;
            }
        }
    }
};

pub fn countKeyInventory(
    content: []const u8,
    cnsa_cnt: *usize,
    classical_cnt: *usize,
) void {
    var inv = KeyInventory{};
    inv.ingest(content);
    cnsa_cnt.* += inv.cnsa;
    classical_cnt.* += inv.classical;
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

test "host/pqc/audit: DSX-085 & GAP-050 strict activation, Dropbear & keys" {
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
    try t.expect(sa.transition_ok and sa.strict_cnsa_2_0);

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

    const ok_db = "x\x00mlkem768x25519-sha256\x00aes256-gcm@openssh.com\x00";
    try t.expect(checkDropbearBinaryPqcOnly(ok_db));
    try t.expect(!checkDropbearBinaryPqcOnly("mlkem768x25519-sha256\x00"));
    for ([_][]const u8{
        "aes128-gcm@openssh.com\x00",
        "hmac-sha2-256\x00",
        "ssh-ed25519\x00",
        "tcpip-forward\x00",
        "streamlocal-forward@openssh.com\x00",
        "diffie-hellman-group18-sha512\x00",
        "zlib@openssh.com\x00",
    }) |bad| {
        var buf: [128]u8 = undefined;
        const s = std.fmt.bufPrint(&buf, "{s}{s}", .{ ok_db, bad }) catch
            unreachable;
        try t.expect(!checkDropbearBinaryPqcOnly(s));
    }

    var inv = KeyInventory{};
    inv.ingest(
        "no-port-forwarding,command=\"/bin/a b\" ssh-ed25519 AAAABBB c1\n" ++
            "ecdsa-sha2-nistp384 AAAACCC c2\n",
    );
    inv.ingest("ecdsa-sha2-nistp384 AAAACCC c2-dup\n");
    try t.expect(inv.cnsa == 1 and inv.classical == 1);
    try t.expect(isValidExactHex("0123abcd", 8));
    try t.expect(!isValidExactHex("0123abzz", 8));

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
