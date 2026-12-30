// Dropbear Binary Inspection & Authorized Key Inventory Helpers (DSX-085).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");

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

pub fn isCnsaKeyType(kt: []const u8) bool {
    return std.mem.eql(u8, kt, "ssh-mldsa87@diosix.org") or
        std.mem.eql(u8, kt, "ecdsa-sha2-nistp384") or
        std.mem.eql(u8, kt, "ecdsa-sha2-nistp521");
}

pub fn isClassicalKeyType(kt: []const u8) bool {
    return std.mem.startsWith(u8, kt, "ssh-") or
        std.mem.startsWith(u8, kt, "sk-") or
        std.mem.startsWith(u8, kt, "ecdsa-");
}

pub fn nextOpenSshToken(line: []const u8, pos: *usize) ?[]const u8 {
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

test "host/pqc/keys: Dropbear binary checks & OpenSSH option key inventory" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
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
}
