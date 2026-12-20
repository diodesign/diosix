// CLI Subcommands for Swarm Peer Enrollment & Allowlisting (`enroll-peer`,
// `allow-peer`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const enroll = @import("../enroll.zig");
const envelope = @import("../envelope.zig");

const EnrollOption = enum {
    @"--node-pub",
    @"--kem-pub",
    @"--key",
    @"-k",
    @"--out",
    @"-o",
    @"--json",
    @"-j",
};

pub fn cmdEnrollPeer(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var node_pub_arg: ?[]const u8 = null;
    var kem_pub_arg: ?[]const u8 = null;
    var key_path: []const u8 = sysconfig.PRINCIPAL_PRIVKEY_PATH;
    var out_path: []const u8 = sysconfig.SWARM_ENROLL_SIG_PATH;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(EnrollOption, s) orelse continue;
        switch (opt) {
            .@"--node-pub" => if (i + 1 < args.len) {
                i += 1;
                node_pub_arg = std.mem.span(args[i]);
            },
            .@"--kem-pub" => if (i + 1 < args.len) {
                i += 1;
                kem_pub_arg = std.mem.span(args[i]);
            },
            .@"--key", .@"-k" => if (i + 1 < args.len) {
                i += 1;
                key_path = std.mem.span(args[i]);
            },
            .@"--out", .@"-o" => if (i + 1 < args.len) {
                i += 1;
                out_path = std.mem.span(args[i]);
            },
            .@"--json", .@"-j" => {},
        }
    }
    const np_arg = node_pub_arg orelse {
        common.printStr(
            "Usage: dsx swarm enroll-peer --node-pub <hex|file> " ++
                "--kem-pub <hex|file> [--key PRIV] [--out SIG]\n",
        );
        return common.failExit();
    };
    const kp_arg = kem_pub_arg orelse {
        common.printStr(
            "Error: --kem-pub <hex|file> is required.\n",
        );
        return common.failExit();
    };

    const np_hex = enroll.readHexArgOrFileAlloc(
        allocator,
        np_arg,
        api.MISSION_PUBKEY_LEN * 2,
    ) catch |e| {
        common.printApiError("Read node ML-DSA-87 public key", e);
        return common.failExit();
    };
    defer allocator.free(np_hex);
    const kp_hex = enroll.readHexArgOrFileAlloc(
        allocator,
        kp_arg,
        envelope.KEM_PUBKEY_HEX_LEN,
    ) catch |e| {
        common.printApiError("Read node ML-KEM-1024 public key", e);
        return common.failExit();
    };
    defer allocator.free(kp_hex);
    const key_raw = common.readBinaryFile(key_path, 4096) catch |e| {
        common.printApiError("Read Principal private seed", e);
        return common.failExit();
    };
    defer common.zeroAndUnmapBinaryFile(key_raw);

    const sig_hex = enroll.signEnrollmentWithPrincipal(
        allocator,
        key_raw,
        np_hex,
        kp_hex,
    ) catch |e| {
        common.printApiError("Sign peer enrollment credential", e);
        return common.failExit();
    };
    defer allocator.free(sig_hex);
    const sig_line = allocator.print("{s}\n", .{sig_hex}) catch
        return common.failExit();
    defer allocator.free(sig_line);

    common.ensureParentDir(out_path);
    common.writePrivateFile(out_path, sig_line) catch |e| {
        common.printApiError("Write peer enrollment credential", e);
        return common.failExit();
    };

    if (json_f) {
        const out_e = common.escapeJsonAlloc(allocator, out_path) catch
            return common.failExit();
        defer allocator.free(out_e);
        common.printFmt(
            "{{\"status\":\"enrolled\",\"out\":\"{s}\"," ++
                "\"node_pubkey\":\"{s}\",\"enroll_sig\":\"{s}\"}}\n",
            .{ out_e, np_hex, sig_hex },
        );
    } else {
        common.printFmt("✓ Signed swarm enrollment -> {s}\n", .{out_path});
    }
}

pub fn cmdAllowPeer(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var key_arg: ?[]const u8 = null;
    for (args[1..]) |a| {
        const s = std.mem.span(a);
        if (!std.mem.startsWith(u8, s, "-") and key_arg == null) {
            key_arg = s;
        }
    }
    const target = key_arg orelse {
        common.printStr("Usage: dsx swarm allow-peer <pubkey_hex|file>\n");
        return common.failExit();
    };
    const pk_hex = enroll.readHexArgOrFileAlloc(
        allocator,
        target,
        api.MISSION_PUBKEY_LEN * 2,
    ) catch |e| {
        common.printApiError("Read peer ML-DSA-87 public key", e);
        return common.failExit();
    };
    defer allocator.free(pk_hex);

    enroll.allowPeerPubkeyAtPath(
        allocator,
        sysconfig.SWARM_ALLOWLIST_PATH,
        sysconfig.SWARM_LOCK_PATH,
        pk_hex,
    ) catch |e| {
        common.printApiError("Add peer public key to allowlist", e);
        return common.failExit();
    };
    if (json_f) {
        common.printFmt(
            "{{\"status\":\"allowed\",\"node_pubkey\":\"{s}\"}}\n",
            .{pk_hex},
        );
    } else {
        common.printFmt(
            "✓ Allowlisted swarm peer ({s}...).\n",
            .{pk_hex[0..@min(pk_hex.len, 16)]},
        );
    }
}

test "swarm/enroll/cmd: declarations compile" {
    std.testing.refAllDecls(@This());
}
