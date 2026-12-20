// CLI Handlers for Standby Root State Replication & Promotion (DSX-007).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const envelope = @import("../envelope.zig");
const keys = @import("../envelope/keys.zig");
const protocol = @import("../protocol.zig");
const sysconfig = @import("../../sysconfig.zig");
const failover = @import("../failover.zig");
const reg = @import("registry.zig");

const MLKem1024 = std.crypto.kem.ml_kem.MLKem1024;

pub const DEFAULT_FAILOVER_BUNDLE_PATH =
    "/var/lib/diosix/failover/standby-bundle.pqc";
pub const DEFAULT_FAILOVER_SIGNER_PUB_PATH =
    "/var/lib/diosix/failover/root.pub";
const MAX_BUNDLE_FILE_BYTES: usize = 2 * 1024 * 1024;

const SyncFlag = enum {
    @"--standby-kem",
    @"--out",
};

const PromoteFlag = enum {
    @"--bundle",
    @"--root-pub",
    @"--kem-key",
    @"--state-dir",
    @"--guests-out",
};

pub const PromoteResult = struct {
    restored_files: usize = 0,
    reconstructed_children: usize = 0,
    bundle_error: ?anyerror = null,
};

pub fn cmdFailoverSync(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var kem_arg: ?[]const u8 = null;
    var out_path: []const u8 = DEFAULT_FAILOVER_BUNDLE_PATH;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const fl = std.meta.stringToEnum(SyncFlag, s) orelse continue;
        if (i + 1 >= args.len) continue;
        i += 1;
        const val = std.mem.span(args[i]);
        switch (fl) {
            .@"--standby-kem" => kem_arg = val,
            .@"--out" => out_path = val,
        }
    }
    const kem_src = kem_arg orelse {
        common.printStr(
            "Usage: dsx swarm failover-sync " ++
                "--standby-kem <hex|file> [--out P]\n",
        );
        return common.failExit();
    };
    var kem_pk: [MLKem1024.PublicKey.encoded_length]u8 = undefined;
    if (!keys.decodeFixedHex(kem_src, &kem_pk)) {
        const raw = common.readBinaryFile(kem_src, 16 * 1024) catch |e| {
            common.printApiError("Read standby ML-KEM-1024 pubkey", e);
            return common.failExit();
        };
        defer common.unmapBinaryFile(raw);
        if (!keys.decodeFixedHex(common.trimWhitespace(raw), &kem_pk)) {
            common.printStr("Error: Invalid standby ML-KEM-1024 pubkey.\n");
            return common.failExit();
        }
    }
    const id = protocol.ensureNodeIdentity() catch |e| {
        common.printApiError("Load root node identity", e);
        return common.failExit();
    };
    var root_seed: [keys.SIGN_SEED_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &root_seed);
    keys.loadSeedHexFile(sysconfig.NODE_PRIVKEY_PATH, &root_seed) catch |e| {
        common.printApiError("Load root signing seed", e);
        return common.failExit();
    };
    const bundle = failover.sealFailoverStateBundleAlloc(
        allocator,
        sysconfig.VAR_LIB_DIOSIX_DIR,
        &kem_pk,
        &root_seed,
    ) catch |e| {
        common.printApiError("Seal Standby Root failover bundle", e);
        return common.failExit();
    };
    defer allocator.free(bundle);
    common.ensurePrivateParentDir(out_path);
    common.writePrivateFile(out_path, bundle) catch |e| {
        common.printApiError("Write failover bundle", e);
        return common.failExit();
    };
    common.ensurePrivateParentDir(DEFAULT_FAILOVER_SIGNER_PUB_PATH);
    common.writeFileWithMode(
        DEFAULT_FAILOVER_SIGNER_PUB_PATH,
        &id.pubkey_hex,
        0o644,
    ) catch {};
    if (json_f) {
        common.printFmt(
            "{{\"status\":\"synced\",\"bytes\":{d}}}\n",
            .{bundle.len},
        );
    } else {
        common.printFmt(
            "✓ Sealed Standby Root state bundle ({d} bytes).\n",
            .{bundle.len},
        );
    }
}

fn restoreFailoverBundleIfPresent(
    allocator: std.mem.Allocator,
    bundle_path: []const u8,
    root_pub_path: []const u8,
    kem_key_path: []const u8,
    target_state_dir: []const u8,
) !usize {
    const braw = common.readBinaryFile(
        bundle_path,
        MAX_BUNDLE_FILE_BYTES,
    ) catch |err| {
        if (err == error.FileNotFound) return 0;
        return err;
    };
    defer common.unmapBinaryFile(braw);

    const praw = try common.readBinaryFile(root_pub_path, 16 * 1024);
    defer common.unmapBinaryFile(praw);
    var root_pk: [api.MISSION_PUBKEY_LEN]u8 = undefined;
    if (!keys.decodeFixedHex(common.trimWhitespace(praw), &root_pk)) {
        return error.InvalidFailoverBundle;
    }

    var kem_seed: [envelope.KEM_SEED_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &kem_seed);
    try keys.loadSeedHexFile(kem_key_path, &kem_seed);

    return failover.openAndRestoreFailoverBundle(
        allocator,
        braw,
        &kem_seed,
        &root_pk,
        target_state_dir,
    );
}

/// Executes Standby Root promotion: ALWAYS reconstructs `guests.toml` from
/// M-mode even when no bundle exists or bundle verification fails, treating
/// an absent bundle cleanly while failing closed on tampered/corrupt bundles.
pub fn promoteStandbyRootState(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    bundle_path: []const u8,
    root_pub_path: []const u8,
    kem_key_path: []const u8,
    target_state_dir: []const u8,
    guests_out: []const u8,
) PromoteResult {
    var out = PromoteResult{};
    out.reconstructed_children = reg.reconstructGuestsRegistryFromMmode(
        allocator,
        client,
        guests_out,
    ) catch 0;

    if (restoreFailoverBundleIfPresent(
        allocator,
        bundle_path,
        root_pub_path,
        kem_key_path,
        target_state_dir,
    )) |n| {
        out.restored_files = n;
    } else |err| {
        out.bundle_error = err;
    }
    return out;
}

pub fn cmdFailoverPromote(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var bundle_path: []const u8 = DEFAULT_FAILOVER_BUNDLE_PATH;
    var root_pub_path: []const u8 = DEFAULT_FAILOVER_SIGNER_PUB_PATH;
    var kem_key_path: []const u8 = sysconfig.SWARM_KEM_PRIVKEY_PATH;
    var target_state_dir: []const u8 = sysconfig.VAR_LIB_DIOSIX_DIR;
    var guests_out: []const u8 = common.GUEST_REGISTRY_PATH;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const fl = std.meta.stringToEnum(PromoteFlag, s) orelse continue;
        if (i + 1 >= args.len) continue;
        i += 1;
        const val = std.mem.span(args[i]);
        switch (fl) {
            .@"--bundle" => bundle_path = val,
            .@"--root-pub" => root_pub_path = val,
            .@"--kem-key" => kem_key_path = val,
            .@"--state-dir" => target_state_dir = val,
            .@"--guests-out" => guests_out = val,
        }
    }

    const res = promoteStandbyRootState(
        allocator,
        client,
        bundle_path,
        root_pub_path,
        kem_key_path,
        target_state_dir,
        guests_out,
    );
    if (res.bundle_error) |err| {
        common.printApiError("Verify failover bundle", err);
        return common.failExit();
    }

    if (json_f) {
        common.printFmt(
            "{{\"restored_files\":{d},\"reconstructed_children\":{d}}}\n",
            .{ res.restored_files, res.reconstructed_children },
        );
    } else {
        common.printFmt(
            "✓ Standby Root promotion: restored {d} state file(s), " ++
                "rebuilt {d} child registry entry(s).\n",
            .{ res.restored_files, res.reconstructed_children },
        );
    }
}

test "swarm/failover/cmd: DSX-007 external KEM key, missing & tampered bundle" {
    const t = std.testing;
    const alloc = t.allocator;
    const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
    const unlinkTree = @import("../../charter/bundle/unlink.zig").unlinkTree;
    const base = ".zig-cache/test-dsx007-cmd";
    const src = base ++ "/src";
    const dst = base ++ "/dst";
    const kem_file = base ++ "/standby.kem";
    const pub_file = base ++ "/root.pub";
    const b_file = base ++ "/standby-bundle.pqc";
    unlinkTree(base);
    defer unlinkTree(base);

    common.ensurePrivateDir(src ++ "/keys");
    common.ensurePrivateDir(src ++ "/charter/bundle");
    common.ensurePrivateDir(dst ++ "/keys");
    try common.writePrivateFile(
        src ++ "/keys/authorized_passkeys",
        "ssh-mldsa87@diosix.org OPKEY op@host\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/swarm.toml",
        "[swarm]\nname=\"ha\"\n",
    );

    // Standby's OWN KEM key (preserved outside mounted DIOSIX_DATA).
    const stby_seed: [envelope.KEM_SEED_BYTES]u8 = @splat(0x3a);
    var stby_hex: [envelope.KEM_SEED_BYTES * 2]u8 = undefined;
    _ = common.bytesToHex(&stby_seed, &stby_hex);
    try common.writePrivateFile(kem_file, &stby_hex);
    const stby_kp = try alloc.create(MLKem1024.KeyPair);
    defer alloc.destroy(stby_kp);
    stby_kp.* = try MLKem1024.KeyPair.generateDeterministic(stby_seed);
    const stby_pk = stby_kp.public_key.toBytes();

    // Simulate DIOSIX_DATA shadowing dst/keys/swarm_mlkem1024 with Old Root's.
    const old_seed: [envelope.KEM_SEED_BYTES]u8 = @splat(0x99);
    var old_hex: [envelope.KEM_SEED_BYTES * 2]u8 = undefined;
    _ = common.bytesToHex(&old_seed, &old_hex);
    try common.writePrivateFile(dst ++ "/keys/swarm_mlkem1024", &old_hex);

    const root_seed: [MLDSA87.seed_length]u8 = @splat(0x52);
    const root_kp = try alloc.create(MLDSA87.KeyPair);
    defer alloc.destroy(root_kp);
    root_kp.* = try MLDSA87.KeyPair.generateDeterministic(root_seed);
    const root_pk = root_kp.public_key.toBytes();
    const root_pub_hex = try alloc.alloc(u8, root_pk.len * 2);
    defer alloc.free(root_pub_hex);
    _ = common.bytesToHex(&root_pk, root_pub_hex);
    try common.writeFileWithMode(pub_file, root_pub_hex, 0o644);

    var client = api.DiosixClient.init();
    defer client.deinit();

    // 1. Missing bundle succeeds cleanly (no error).
    const r_miss = promoteStandbyRootState(
        alloc,
        &client,
        b_file,
        pub_file,
        kem_file,
        dst,
        base ++ "/guests.toml",
    );
    try t.expect(r_miss.bundle_error == null);
    try t.expectEqual(@as(usize, 0), r_miss.restored_files);

    // 2. Valid bundle decrypts via preserved --kem-key despite shadowed dst.
    const b_json = try failover.sealFailoverStateBundleAlloc(
        alloc,
        src,
        &stby_pk,
        &root_seed,
    );
    defer alloc.free(b_json);
    try common.writePrivateFile(b_file, b_json);
    const r_ok = promoteStandbyRootState(
        alloc,
        &client,
        b_file,
        pub_file,
        kem_file,
        dst,
        base ++ "/guests.toml",
    );
    try t.expect(r_ok.bundle_error == null);
    try t.expectEqual(@as(usize, 2), r_ok.restored_files);

    // 3. Tampered signature fails closed with InvalidFailoverSignature.
    const bad_b = try alloc.dupe(u8, b_json);
    defer alloc.free(bad_b);
    if (std.mem.lastIndexOf(u8, bad_b, "\"signature_hex\":\"")) |si| {
        const idx = si + "\"signature_hex\":\"".len;
        bad_b[idx] = if (bad_b[idx] == 'a') 'b' else 'a';
    }
    try common.writePrivateFile(b_file, bad_b);
    const r_sig = promoteStandbyRootState(
        alloc,
        &client,
        b_file,
        pub_file,
        kem_file,
        dst,
        base ++ "/guests.toml",
    );
    try t.expectEqual(
        @as(?anyerror, error.InvalidFailoverSignature),
        r_sig.bundle_error,
    );

    // 4. Corrupt/truncated bundle fails closed.
    try common.writePrivateFile(
        b_file,
        "{\"version\":1,\"kem_ct_hex\":\"00\"}",
    );
    const r_bad = promoteStandbyRootState(
        alloc,
        &client,
        b_file,
        pub_file,
        kem_file,
        dst,
        base ++ "/guests.toml",
    );
    try t.expect(r_bad.bundle_error != null);
}
