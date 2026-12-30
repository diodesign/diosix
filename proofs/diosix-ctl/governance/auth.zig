// Formal verification proofs for passkey wire/ECDSA, TPM2, & manifest policy.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const passkey = ctl.passkey;
const ecdsa = passkey.ecdsa;
const tpm2 = ctl.governance.auth.hardware.tpm2;
const manifest = ctl.manifest;

pub const panic = ziguard.panic;

pub export fn proof_passkey_wire_and_comment() void {
    var wbuf: [10]u8 = undefined;
    const blob = ziguard.anySlice(&wbuf);
    var off = ziguard.any(usize);
    const start_off = off;
    if (passkey.readWireField(blob, &off)) |fld| {
        ziguard.assert(
            start_off <= blob.len and blob.len - start_off >= 4 and
                off == start_off + 4 + fld.len and off <= blob.len,
            "INV-GOV-006: readWireField bounds-checked with exact offset step",
        );
    }

    const k_pick = ziguard.anyRange(u8, 0, 6);
    const kt: []const u8 = switch (k_pick) {
        0 => "ssh-mldsa87@diosix.org",
        1 => "ecdsa-sha2-nistp384",
        2 => "sk-ssh-ed25519@openssh.com",
        3 => "sk-ecdsa-sha2-nistp256@openssh.com",
        4 => "ssh-ed25519",
        5 => "ecdsa-sha2-nistp256",
        else => "ssh-rsa",
    };
    const kind = passkey.classifyKeyType(kt);
    ziguard.assert(
        (kind != null) == (k_pick <= 5),
        "INV-GOV-006: classifyKeyType rejects ssh-rsa & unknown key types",
    );
    if (kind) |k| {
        const entry = passkey.PasskeyEntry{
            .kind = k,
            .key_type = kt,
            .base64_blob = "",
            .comment = "",
            .ed25519_pubkey = null,
            .fingerprint_hex = @splat('0'),
        };
        ziguard.assert(
            entry.isCnsaCompliant() == (k_pick <= 1),
            "INV-GOV-006: isCnsaCompliant true iff ML-DSA-87 or ECDSA P-384",
        );
    }

    var cbuf: [3]u8 = undefined;
    const cmt = ziguard.anySlice(&cbuf);
    const c_ok = passkey.isValidComment(cmt);
    var bad_c = false;
    for (cmt) |ch| {
        if ((ch < 0x20 and ch != '\t') or ch >= 0x7f) bad_c = true;
        switch (ch) {
            ';', '|', '&', '`', '$', '<', '>', '\\', '"' => bad_c = true,
            else => {},
        }
    }
    ziguard.assert(
        c_ok == !bad_c,
        "INV-GOV-006: isValidComment blocks shell metachars & control bytes",
    );

    var hbuf: [4]u8 = undefined;
    const hstr = ziguard.anySlice(&hbuf);
    var out_b: [2]u8 = undefined;
    const dec = passkey.hexToBytes(hstr, &out_b);
    if (dec) |bytes| {
        ziguard.assert(
            hstr.len % 2 == 0 and bytes.len == hstr.len / 2,
            "INV-GOV-006: hexToBytes outputs exact half-length byte slice",
        );
    } else {
        var odd_or_bad = (hstr.len % 2 != 0);
        for (hstr) |ch| {
            if (!std.ascii.isHex(ch)) odd_or_bad = true;
        }
        ziguard.assert(
            odd_or_bad,
            "INV-GOV-006: hexToBytes fails iff odd length or non-hex byte",
        );
    }

    ziguard.cover(off > start_off and off <= blob.len);
    ziguard.cover(start_off > std.math.maxInt(usize) - 4);
    ziguard.cover(k_pick == 0 and c_ok);
    ziguard.cover(k_pick == 6 and !c_ok);
    ziguard.cover(dec != null and hstr.len == 4);
}

pub export fn proof_passkey_ecdsa_der_and_low_s() void {
    var dbuf: [10]u8 = undefined;
    const der = ziguard.anySlice(&dbuf);
    const d_ok = ecdsa.isStrictDerSequence(der);
    if (d_ok) {
        ziguard.assert(
            der.len >= 8 and der[0] == 0x30 and der[1] < 128 and
                2 + @as(usize, der[1]) == der.len and der[2] == 0x02,
            "INV-GOV-007: strict short DER seq checks 0x30, exact len, 0x02",
        );
    }

    const zeros: [32]u8 = @splat(0);
    ziguard.assert(
        !ecdsa.isLowS(&zeros, &ecdsa.P256_HALF_N),
        "INV-GOV-007: all-zero ECDSA s scalar is always rejected",
    );
    ziguard.assert(
        ecdsa.isLowS(&ecdsa.P256_HALF_N, &ecdsa.P256_HALF_N),
        "INV-GOV-007: exact P256_HALF_N boundary is accepted as low-S",
    );

    const b0 = ziguard.any(u8);
    var s: [32]u8 = @splat(0x01);
    s[0] = b0;
    const lt_order = std.mem.order(u8, &s, &ecdsa.P256_ORDER) == .lt;
    if (lt_order) {
        const flipped = ecdsa.subtractOrder256(s);
        const twice = ecdsa.subtractOrder256(flipped);
        ziguard.assert(
            std.mem.eql(u8, &twice, &s),
            "INV-GOV-007: P-256 order subtraction is an exact involution",
        );
        if (!ecdsa.isLowS(&s, &ecdsa.P256_HALF_N)) {
            ziguard.assert(
                ecdsa.isLowS(&flipped, &ecdsa.P256_HALF_N),
                "INV-GOV-007: high-S normalization yields canonical low-S",
            );
        }
    }

    ziguard.cover(d_ok);
    ziguard.cover(!d_ok and der.len >= 8 and der[0] == 0x30);
    ziguard.cover(lt_order and ecdsa.isLowS(&s, &ecdsa.P256_HALF_N));
    ziguard.cover(lt_order and !ecdsa.isLowS(&s, &ecdsa.P256_HALF_N));
}

pub export fn proof_tpm2_marshal_and_parsers() void {
    const req_bytes = ziguard.any(u16);
    const gr_cmd = tpm2.buildTpm2GetRandomCmd(req_bytes);
    ziguard.assert(
        std.mem.readInt(u16, gr_cmd[0..2], .big) == tpm2.TPM_ST_NO_SESSIONS and
            std.mem.readInt(u32, gr_cmd[2..6], .big) ==
                tpm2.TPM_CMD_GET_RANDOM_LEN and
            std.mem.readInt(u32, gr_cmd[6..10], .big) ==
                tpm2.TPM_CC_GET_RANDOM and
            std.mem.readInt(u16, gr_cmd[10..12], .big) == req_bytes,
        "INV-GOV-008: TPM2_GetRandom command encodes exact big-endian header",
    );

    const h_arg = ziguard.any(u32);
    const fl_cmd = tpm2.buildFlushContextCmd(h_arg);
    ziguard.assert(
        std.mem.readInt(u16, fl_cmd[0..2], .big) == tpm2.TPM_ST_NO_SESSIONS and
            std.mem.readInt(u32, fl_cmd[2..6], .big) == 14 and
            std.mem.readInt(u32, fl_cmd[6..10], .big) ==
                tpm2.TPM_CC_FLUSH_CONTEXT and
            std.mem.readInt(u32, fl_cmd[10..14], .big) == h_arg,
        "INV-GOV-008: TPM2_FlushContext command encodes exact header & handle",
    );

    var rbuf: [24]u8 = undefined;
    const resp = ziguard.anySlice(&rbuf);
    if (tpm2.parseTpm2GetRandomResp(resp)) |rnd| {
        const total = std.mem.readInt(u32, resp[2..6], .big);
        ziguard.assert(
            resp.len >= 12 and total <= resp.len and 12 + rnd.len <= total and
                std.mem.readInt(u16, resp[0..2], .big) ==
                    tpm2.TPM_ST_NO_SESSIONS and
                std.mem.readInt(u32, resp[6..10], .big) == tpm2.TPM_RC_SUCCESS,
            "INV-GOV-008: parseTpm2GetRandomResp enforces tag, RC, & bounds",
        );
    }
    if (tpm2.parseHandleResp(resp)) |_| {
        ziguard.assert(
            resp.len >= 14 and
                std.mem.readInt(u16, resp[0..2], .big) ==
                    tpm2.TPM_ST_SESSIONS and
                std.mem.readInt(u32, resp[6..10], .big) == tpm2.TPM_RC_SUCCESS,
            "INV-GOV-008: parseHandleResp enforces session tag, RC, & bounds",
        );
    }
    if (tpm2.parseCreateSealedResp(resp)) |sp| {
        ziguard.assert(
            resp.len >= 18 and sp.priv.len > 0 and sp.pub_blob.len > 0 and
                std.mem.readInt(u32, resp[6..10], .big) == tpm2.TPM_RC_SUCCESS,
            "INV-GOV-008: parseCreateSealedResp enforces non-empty priv/pub",
        );
    }
    if (tpm2.parseUnsealResp(resp)) |sec| {
        ziguard.assert(
            resp.len >= 16 and 16 + sec.len <= resp.len and
                std.mem.readInt(u32, resp[6..10], .big) == tpm2.TPM_RC_SUCCESS,
            "INV-GOV-008: parseUnsealResp enforces param bounds without wrap",
        );
    }

    var tbuf: [4]u8 = undefined;
    const rnd_s = ziguard.anySlice(&tbuf);
    const usable = tpm2.isUsableTpmRandom(rnd_s);
    ziguard.assert(
        usable == (rnd_s.len > 0 and !std.mem.allEqual(u8, rnd_s, rnd_s[0])),
        "INV-GOV-008: isUsableTpmRandom rejects empty & stuck constant RNG",
    );

    ziguard.cover(tpm2.parseTpm2GetRandomResp(resp) != null);
    ziguard.cover(tpm2.parseCreateSealedResp(resp) != null);
    ziguard.cover(tpm2.parseUnsealResp(resp) != null);
    ziguard.cover(usable);
    ziguard.cover(!usable and rnd_s.len == 4);
}

pub export fn proof_manifest_pattern_and_headers() void {
    const m_pick = ziguard.anyRange(u8, 0, 4);
    const m_ok = switch (m_pick) {
        0 => manifest.matchPattern("*", "net.http"),
        1 => manifest.matchPattern("net.*", "net.http"),
        2 => manifest.matchPattern("net.*", "network"),
        3 => manifest.matchPattern("net.http", "net.http"),
        else => manifest.matchPattern("net.http", "net.https"),
    };
    ziguard.assert(
        m_ok == (m_pick == 0 or m_pick == 1 or m_pick == 3),
        "INV-GOV-009: matchPattern enforces dot-boundary wildcard matching",
    );

    var hbuf: [4]u8 = undefined;
    const hval = ziguard.anySlice(&hbuf);
    const h_ok = manifest.headers.isValidHeaderValue(hval);
    var has_ctl = false;
    for (hval) |ch| {
        if (ch < 0x20 or ch == 0x7f) has_ctl = true;
    }
    ziguard.assert(
        h_ok == !has_ctl,
        "INV-GOV-009: isValidHeaderValue rejects CR/LF/NUL/DEL injection",
    );

    var lbuf: [3]u8 = undefined;
    const src = ziguard.anySlice(&lbuf);
    var lex = manifest.ManifestLexer.init(src);
    const p0 = lex.cursor;
    const t0 = lex.next();
    var saw_tok = false;
    if (t0.tag == .eof) {
        ziguard.assert(
            lex.cursor == src.len,
            "INV-GOV-009: ManifestLexer reaches EOF at exact source len",
        );
    } else {
        saw_tok = true;
        ziguard.assert(
            lex.cursor > p0 and lex.cursor <= src.len,
            "INV-GOV-009: ManifestLexer makes strictly monotonic progress",
        );
        const p1 = lex.cursor;
        const t1 = lex.next();
        if (t1.tag == .eof) {
            ziguard.assert(
                lex.cursor == src.len,
                "INV-GOV-009: ManifestLexer second step EOF at exact len",
            );
        } else {
            ziguard.assert(
                lex.cursor > p1 and lex.cursor <= src.len,
                "INV-GOV-009: ManifestLexer second step strictly monotonic",
            );
        }
    }

    ziguard.cover(m_pick == 1 and h_ok);
    ziguard.cover(m_pick == 2 and !h_ok);
    ziguard.cover(saw_tok);
    ziguard.cover(src.len == 0);
}
