// Diosix Charter Keygen, ML-DSA-87 Signing, and Signature Verification CLI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const charter = @import("../charter.zig");
const common = @import("../common.zig");
const passkey = @import("../passkey.zig");
const sysconfig = @import("../sysconfig.zig");
const amend = @import("amend.zig");
const bundle = @import("bundle.zig");
const crypto = @import("crypto.zig");
const ops = @import("ops.zig");

const KeygenOption = enum {
    @"--priv",
    @"-p",
    @"--pub",
    @"--json",
    @"-j",
};

const SignOption = enum {
    @"--file",
    @"-f",
    @"--bundle",
    @"-b",
    @"--key",
    @"-k",
    @"--rotate-from",
    @"--out",
    @"-o",
    @"--json",
    @"-j",
};

const VerifyOption = enum {
    @"--file",
    @"-f",
    @"--bundle",
    @"-b",
    @"--against",
    @"--pubkey",
    @"--json",
    @"-j",
};

pub fn cmdCharterKeygen(
    args: []const [*:0]const u8,
    arg_start: usize,
    json_mode: bool,
) void {
    var priv_path: []const u8 = sysconfig.PRINCIPAL_PRIVKEY_PATH;
    var pub_path: []const u8 = sysconfig.PRINCIPAL_PUBKEY_PATH;
    var json_f = json_mode;
    var i: usize = arg_start;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(KeygenOption, s) orelse continue;
        switch (opt) {
            .@"--priv", .@"-p" => if (i + 1 < args.len) {
                i += 1;
                priv_path = std.mem.span(args[i]);
            },
            .@"--pub" => if (i + 1 < args.len) {
                i += 1;
                pub_path = std.mem.span(args[i]);
            },
            .@"--json", .@"-j" => json_f = true,
        }
    }
    const pk = crypto.generatePrincipalKeypair(priv_path, pub_path) catch |e| {
        common.printApiError("Generate Principal ML-DSA-87 keypair", e);
        ops.failExit();
        return;
    };
    var pk_hex: [crypto.PUBKEY_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&pk, &pk_hex);
    if (json_f) {
        const alloc = std.heap.page_allocator;
        const priv_esc = common.escapeJsonAlloc(alloc, priv_path) catch
            return ops.failExit();
        defer alloc.free(priv_esc);
        const pub_esc = common.escapeJsonAlloc(alloc, pub_path) catch
            return ops.failExit();
        defer alloc.free(pub_esc);
        common.printFmt(
            "{{\"status\":\"generated\",\"priv\":\"{s}\"," ++
                "\"pub\":\"{s}\",\"pubkey_hex\":\"{s}\"}}\n",
            .{ priv_esc, pub_esc, &pk_hex },
        );
    } else {
        common.printFmt(
            "✓ Generated Principal ML-DSA-87 keypair:\n" ++
                "  Private seed : {s} (mode 0600)\n" ++
                "  Public key   : {s} ({s})\n",
            .{ priv_path, pub_path, &pk_hex },
        );
    }
}

fn parseOverridePubkey(raw: []const u8) ?[api.MISSION_PUBKEY_LEN]u8 {
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len != api.MISSION_PUBKEY_LEN * 2) return null;
    var pk: [api.MISSION_PUBKEY_LEN]u8 = undefined;
    const dec = passkey.hexToBytes(trimmed, &pk) orelse return null;
    if (dec.len != api.MISSION_PUBKEY_LEN) return null;
    return pk;
}

pub fn cmdCharterSign(
    args: []const [*:0]const u8,
    arg_start: usize,
    default_file: []const u8,
    json_mode: bool,
) void {
    const alloc = std.heap.page_allocator;
    var file_path = default_file;
    var bundle_dir: ?[]const u8 = null;
    var key_path: []const u8 = sysconfig.PRINCIPAL_PRIVKEY_PATH;
    var rotate_path: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;
    var json_f = json_mode;
    var i: usize = arg_start;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(SignOption, s) orelse continue;
        switch (opt) {
            .@"--file", .@"-f" => if (i + 1 < args.len) {
                i += 1;
                file_path = std.mem.span(args[i]);
            },
            .@"--bundle", .@"-b" => if (i + 1 < args.len) {
                i += 1;
                bundle_dir = std.mem.span(args[i]);
            },
            .@"--key", .@"-k" => if (i + 1 < args.len) {
                i += 1;
                key_path = std.mem.span(args[i]);
            },
            .@"--rotate-from" => if (i + 1 < args.len) {
                i += 1;
                rotate_path = std.mem.span(args[i]);
            },
            .@"--out", .@"-o" => if (i + 1 < args.len) {
                i += 1;
                out_path = std.mem.span(args[i]);
            },
            .@"--json", .@"-j" => json_f = true,
        }
    }

    if (bundle_dir) |bdir| {
        const parsed = bundle.signBundleDir(
            alloc,
            bdir,
            key_path,
            rotate_path,
        ) catch |e| {
            common.printApiError("Sign mission bundle", e);
            ops.failExit();
            return;
        };
        if (json_f) {
            const b_esc = common.escapeJsonAlloc(alloc, bdir) catch
                return ops.failExit();
            defer alloc.free(b_esc);
            common.printFmt(
                "{{\"status\":\"signed\",\"bundle\":true," ++
                    "\"dir\":\"{s}\",\"version\":{d},\"sha384\":\"{s}\"," ++
                    "\"files\":{d}}}\n",
                .{
                    b_esc,
                    parsed.version,
                    &parsed.sha384_hex,
                    parsed.bundle_file_count + 1,
                },
            );
        } else {
            common.printFmt(
                "✓ Signed mission bundle '{s}' v{d} ({d} files, " ++
                    "SHA-384: {s}).\n",
                .{
                    parsed.id(),
                    parsed.version,
                    parsed.bundle_file_count + 1,
                    &parsed.sha384_hex,
                },
            );
        }
        return;
    }

    const content = common.readBinaryFile(
        file_path,
        common.MAX_MANIFEST_SIZE,
    ) catch |e| {
        common.printApiError("Read Charter TOML", e);
        ops.failExit();
        return;
    };
    defer common.unmapBinaryFile(content);

    const key_raw = common.readBinaryFile(key_path, 4096) catch |e| {
        common.printApiError("Read Principal private seed", e);
        ops.failExit();
        return;
    };
    defer common.zeroAndUnmapBinaryFile(key_raw);

    const old_raw = if (rotate_path) |rp|
        common.readBinaryFile(rp, 4096) catch |e| {
            common.printApiError("Read previous Principal seed", e);
            ops.failExit();
            return;
        }
    else
        null;
    defer if (old_raw) |oraw| common.zeroAndUnmapBinaryFile(oraw);

    const signed = crypto.signCharterContent(
        alloc,
        content,
        key_raw,
        old_raw,
    ) catch |e| {
        common.printApiError("Sign Charter TOML", e);
        ops.failExit();
        return;
    };
    defer alloc.free(signed);

    const dest = out_path orelse file_path;
    common.writeFile(dest, signed) catch |e| {
        common.printApiError("Write signed Charter TOML", e);
        ops.failExit();
        return;
    };
    const parsed = alloc.create(charter.ParsedCharter) catch
        return ops.failExit();
    defer alloc.destroy(parsed);
    charter.parseCharterTomlInto(signed, parsed) catch {
        common.printStr("Error: Signed Charter TOML failed parse check.\n");
        ops.failExit();
        return;
    };
    if (json_f) {
        const dest_esc = common.escapeJsonAlloc(alloc, dest) catch
            return ops.failExit();
        defer alloc.free(dest_esc);
        common.printFmt(
            "{{\"status\":\"signed\",\"file\":\"{s}\"," ++
                "\"version\":{d},\"sha384\":\"{s}\"}}\n",
            .{ dest_esc, parsed.version, &parsed.sha384_hex },
        );
    } else {
        common.printFmt(
            "✓ Signed Charter '{s}' v{d} -> {s} (SHA-384: {s}).\n",
            .{ parsed.id(), parsed.version, dest, &parsed.sha384_hex },
        );
    }
}

pub fn cmdCharterVerify(
    args: []const [*:0]const u8,
    arg_start: usize,
    default_file: []const u8,
    json_mode: bool,
) void {
    const alloc = std.heap.page_allocator;
    var file_path = default_file;
    var bundle_dir: ?[]const u8 = null;
    var against_path: ?[]const u8 = null;
    var pub_override: ?[api.MISSION_PUBKEY_LEN]u8 = null;
    var json_f = json_mode;
    var i: usize = arg_start;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(VerifyOption, s) orelse continue;
        switch (opt) {
            .@"--file", .@"-f" => if (i + 1 < args.len) {
                i += 1;
                file_path = std.mem.span(args[i]);
            },
            .@"--bundle", .@"-b" => if (i + 1 < args.len) {
                i += 1;
                bundle_dir = std.mem.span(args[i]);
            },
            .@"--against" => if (i + 1 < args.len) {
                i += 1;
                against_path = std.mem.span(args[i]);
            },
            .@"--pubkey" => {
                if (i + 1 >= args.len) {
                    common.printStr(
                        "Error: --pubkey requires hex public key.\n",
                    );
                    ops.failExit();
                    return;
                }
                i += 1;
                pub_override = parseOverridePubkey(
                    std.mem.span(args[i]),
                ) orelse {
                    common.printStr(
                        "Error: Malformed ML-DSA-87 --pubkey hex.\n",
                    );
                    ops.failExit();
                    return;
                };
            },
            .@"--json", .@"-j" => json_f = true,
        }
    }
    const pk_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 = if (pub_override) |*pk|
        pk
    else
        null;
    if (bundle_dir) |bdir| {
        var b = bundle.readBundleDirectoryOnce(alloc, bdir) catch |e| {
            common.printApiError("Read mission bundle", e);
            ops.failExit();
            return;
        };
        defer b.deinit(alloc);
        const vp = bundle.verifyBundleInMemory(&b, pk_ptr) catch |e| {
            if (json_f) {
                common.printFmt(
                    "{{\"signature_valid\":false,\"allowed\":false," ++
                        "\"bundle\":true,\"reason\":\"{s}\"}}\n",
                    .{@errorName(e)},
                );
            } else {
                common.printFmt(
                    "✗ Verify bundle: {s}\n",
                    .{@errorName(e)},
                );
            }
            ops.failExit();
            return;
        };
        if (json_f) {
            common.printFmt(
                "{{\"signature_valid\":true,\"allowed\":true," ++
                    "\"bundle\":true,\"version\":{d},\"sha384\":\"{s}\"," ++
                    "\"files\":{d}}}\n",
                .{ vp.version, &vp.sha384_hex, b.files.items.len + 1 },
            );
        } else {
            common.printFmt(
                "✓ Verify bundle v{d}: valid ML-DSA-87 & SHA-384 ({d} files)\n",
                .{ vp.version, b.files.items.len + 1 },
            );
        }
        return;
    }
    const content = common.readBinaryFile(
        file_path,
        common.MAX_MANIFEST_SIZE,
    ) catch |e| {
        common.printApiError("Read Charter TOML", e);
        ops.failExit();
        return;
    };
    defer common.unmapBinaryFile(content);
    const parsed = alloc.create(charter.ParsedCharter) catch
        return ops.failExit();
    defer alloc.destroy(parsed);
    charter.parseCharterTomlInto(content, parsed) catch {
        common.printStr("Error: Invalid Charter TOML.\n");
        ops.failExit();
        return;
    };
    const sig_ok = crypto.verifyCharterSignature(parsed, pk_ptr);
    var res = amend.AmendmentCheckResult{
        .allowed = sig_ok,
        .reason = if (sig_ok)
            "Valid ML-DSA-87 signature"
        else
            "Invalid signature",
    };
    if (against_path) |ap| {
        const cur_raw = common.readBinaryFile(
            ap,
            common.MAX_MANIFEST_SIZE,
        ) catch |e| {
            common.printApiError("Read baseline Charter TOML", e);
            ops.failExit();
            return;
        };
        defer common.unmapBinaryFile(cur_raw);
        const cur = alloc.create(charter.ParsedCharter) catch
            return ops.failExit();
        defer alloc.destroy(cur);
        charter.parseCharterTomlInto(cur_raw, cur) catch {
            common.printStr("Error: Invalid baseline Charter TOML.\n");
            ops.failExit();
            return;
        };
        if (sig_ok) {
            res = amend.verifyCharterAmendment(cur, parsed);
        }
    }
    if (json_f) {
        const s_val = if (res.allowed) "true" else "false";
        const r_esc = common.escapeJsonAlloc(alloc, res.reason) catch
            return ops.failExit();
        defer alloc.free(r_esc);
        common.printFmt(
            "{{\"signature_valid\":{},\"allowed\":{s}," ++
                "\"version\":{d},\"sha384\":\"{s}\",\"reason\":\"{s}\"}}\n",
            .{
                sig_ok,
                s_val,
                parsed.version,
                &parsed.sha384_hex,
                r_esc,
            },
        );
    } else {
        const mark = if (res.allowed) "✓" else "✗";
        common.printFmt("{s} Verify v{d}: {s}\n", .{
            mark,
            parsed.version,
            res.reason,
        });
    }
    if (!sig_ok or !res.allowed) ops.failExit();
}

test "charter/sign: option enums and pubkey strict validation" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        SignOption.@"--rotate-from",
        std.meta.stringToEnum(SignOption, "--rotate-from").?,
    );
    try std.testing.expectEqual(
        VerifyOption.@"--against",
        std.meta.stringToEnum(VerifyOption, "--against").?,
    );
    try std.testing.expect(parseOverridePubkey("abcd") == null);
    try std.testing.expect(parseOverridePubkey("") == null);
    var good_hex: [api.MISSION_PUBKEY_LEN * 2]u8 = @splat('a');
    try std.testing.expect(parseOverridePubkey(&good_hex) != null);
    good_hex[0] = 'z';
    try std.testing.expect(parseOverridePubkey(&good_hex) == null);
}
