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
pub const anchor = @import("anchor.zig");
const reg = @import("registry.zig");

const MLKem1024 = std.crypto.kem.ml_kem.MLKem1024;

pub const DEFAULT_FAILOVER_BUNDLE_PATH =
    "/var/lib/diosix/failover/standby-bundle.pqc";
pub const DEFAULT_FAILOVER_SIGNER_PUB_PATH =
    anchor.DEFAULT_FAILOVER_SIGNER_PUB_PATH;
const DEFAULT_FAILOVER_EPOCH_PATH = anchor.DEFAULT_FAILOVER_EPOCH_PATH;
const MAX_BUNDLE_FILE_BYTES: usize = 2 * 1024 * 1024;

const SyncFlag = enum {
    @"--standby-kem",
    @"--out",
    @"--json",
    @"-j",
};

const PromoteFlag = enum {
    @"--bundle",
    @"--root-pub",
    @"--kem-key",
    @"--state-dir",
    @"--guests-out",
    @"--json",
    @"-j",
};

pub const PromoteResult = struct {
    restored_files: usize = 0,
    reconstructed_children: usize = 0,
    bundle_error: ?anyerror = null,
    registry_error: ?anyerror = null,
};

/// Target promotion epoch: M-mode increments `failover_epoch` by 1 during
/// `REQUEST_ROOT_FAILOVER` before Standby Root runs `failover-promote`, so a
/// bundle sealed at M-mode epoch `E` targets epoch `E + 1`.
pub fn targetSyncEpoch(current_epoch: u64) u64 {
    return current_epoch +| 1;
}

fn failoverSyncImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) !void {
    var kem_arg: ?[]const u8 = null;
    var out_path: []const u8 = DEFAULT_FAILOVER_BUNDLE_PATH;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const fl = std.meta.stringToEnum(SyncFlag, s) orelse {
            if (std.mem.startsWith(u8, s, "-")) {
                common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                return error.InvalidArgument;
            }
            continue;
        };
        if (fl == .@"--json" or fl == .@"-j") continue;
        if (i + 1 >= args.len) {
            common.printFmt("Error: {s} requires a value.\n", .{s});
            return error.MissingArgument;
        }
        i += 1;
        const val = std.mem.span(args[i]);
        switch (fl) {
            .@"--standby-kem" => kem_arg = val,
            .@"--out" => out_path = val,
            .@"--json", .@"-j" => {},
        }
    }
    const kem_src = kem_arg orelse {
        common.printStr(
            "Usage: dsx swarm failover-sync " ++
                "--standby-kem <hex|file> [--out P]\n",
        );
        return error.MissingArgument;
    };
    var kem_pk: [MLKem1024.PublicKey.encoded_length]u8 = undefined;
    if (!keys.decodeFixedHex(kem_src, &kem_pk)) {
        const raw = common.readBinaryFile(kem_src, 16 * 1024) catch |e| {
            common.printApiError("Read standby ML-KEM-1024 pubkey", e);
            return e;
        };
        defer common.unmapBinaryFile(raw);
        if (!keys.decodeFixedHex(common.trimWhitespace(raw), &kem_pk)) {
            common.printStr("Error: Invalid standby ML-KEM-1024 pubkey.\n");
            return error.InvalidArgument;
        }
    }
    const id = protocol.ensureNodeIdentity() catch |e| {
        common.printApiError("Load root node identity", e);
        return e;
    };
    var root_seed: [keys.SIGN_SEED_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &root_seed);
    keys.loadSeedHexFile(sysconfig.NODE_PRIVKEY_PATH, &root_seed) catch |e| {
        common.printApiError("Load root signing seed", e);
        return e;
    };
    const cur_ep: u64 = if (client.getCharter()) |hv_c|
        hv_c.failover_epoch
    else |_|
        anchor.readPersistedEpoch(DEFAULT_FAILOVER_EPOCH_PATH);
    const epoch: u64 = targetSyncEpoch(cur_ep);
    const bundle = failover.sealFailoverStateBundleAlloc(
        allocator,
        sysconfig.VAR_LIB_DIOSIX_DIR,
        &kem_pk,
        &root_seed,
        epoch,
    ) catch |e| {
        common.printApiError("Seal Standby Root failover bundle", e);
        return e;
    };
    defer allocator.free(bundle);
    common.ensurePrivateParentDir(out_path);
    common.writePrivateFile(out_path, bundle) catch |e| {
        common.printApiError("Write failover bundle", e);
        return e;
    };
    // Respect `--out`: emit companion `.pub` next to the bundle for operator
    // staging into Standby's immutable `/etc/diosix/failover-root.pub`.
    const pub_out = try allocator.print("{s}.pub", .{out_path});
    defer allocator.free(pub_out);
    common.writeFileWithMode(pub_out, &id.pubkey_hex, 0o644) catch |e| {
        common.printApiError("Write failover signer pubkey", e);
        return e;
    };
    if (json_f) {
        common.printFmt(
            "{{\"status\":\"synced\",\"bytes\":{d},\"epoch\":{d}}}\n",
            .{ bundle.len, epoch },
        );
    } else {
        common.printFmt(
            "✓ Sealed Standby Root state bundle ({d} bytes, epoch {d}).\n",
            .{ bundle.len, epoch },
        );
    }
}

pub fn cmdFailoverSync(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    failoverSyncImpl(allocator, client, args, json_f) catch common.failExit();
}

fn restoreFailoverBundleIfPresent(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    bundle_path: []const u8,
    root_pub_path: []const u8,
    kem_key_path: []const u8,
    target_state_dir: []const u8,
    epoch_path: []const u8,
) !usize {
    const braw = common.readBinaryFile(
        bundle_path,
        MAX_BUNDLE_FILE_BYTES,
    ) catch |err| {
        if (err == error.FileNotFound) return 0;
        return err;
    };
    defer common.unmapBinaryFile(braw);

    var root_pk: [api.MISSION_PUBKEY_LEN]u8 = undefined;
    try anchor.loadPinnedFailoverRootPub(
        allocator,
        client,
        bundle_path,
        root_pub_path,
        target_state_dir,
        &root_pk,
    );

    var kem_seed: [envelope.KEM_SEED_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &kem_seed);
    try keys.loadSeedHexFile(kem_key_path, &kem_seed);

    const mmode_ep: u64 = if (client.getCharter()) |hv_c|
        hv_c.failover_epoch
    else |_|
        0;
    const min_ep: u64 = @max(mmode_ep, anchor.readPersistedEpoch(epoch_path));
    const res = try failover.openAndRestoreFailoverBundle(
        allocator,
        braw,
        &kem_seed,
        &root_pk,
        min_ep,
        target_state_dir,
    );
    anchor.writePersistedEpoch(epoch_path, res.failover_epoch);
    return res.restored_files;
}

/// Executes Standby Root promotion: reconstructs `guests.toml` from M-mode
/// and verifies any v2 failover bundle against a non-DIOSIX_DATA pinned key
/// and monotonic epoch floor, propagating both registry and bundle errors.
pub fn promoteStandbyRootStateAtEpochPath(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    bundle_path: []const u8,
    root_pub_path: []const u8,
    kem_key_path: []const u8,
    target_state_dir: []const u8,
    guests_out: []const u8,
    epoch_path: []const u8,
) PromoteResult {
    var out = PromoteResult{};
    if (reg.reconstructGuestsRegistryFromMmode(
        allocator,
        client,
        guests_out,
    )) |n| {
        out.reconstructed_children = n;
    } else |err| {
        out.registry_error = err;
    }

    if (restoreFailoverBundleIfPresent(
        allocator,
        client,
        bundle_path,
        root_pub_path,
        kem_key_path,
        target_state_dir,
        epoch_path,
    )) |n| {
        out.restored_files = n;
    } else |err| {
        out.bundle_error = err;
    }
    return out;
}

pub fn promoteStandbyRootState(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    bundle_path: []const u8,
    root_pub_path: []const u8,
    kem_key_path: []const u8,
    target_state_dir: []const u8,
    guests_out: []const u8,
) PromoteResult {
    return promoteStandbyRootStateAtEpochPath(
        allocator,
        client,
        bundle_path,
        root_pub_path,
        kem_key_path,
        target_state_dir,
        guests_out,
        DEFAULT_FAILOVER_EPOCH_PATH,
    );
}

fn failoverPromoteImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) !void {
    var bundle_path: []const u8 = DEFAULT_FAILOVER_BUNDLE_PATH;
    var root_pub_path: []const u8 = DEFAULT_FAILOVER_SIGNER_PUB_PATH;
    var kem_key_path: []const u8 = sysconfig.SWARM_KEM_PRIVKEY_PATH;
    var target_state_dir: []const u8 = sysconfig.VAR_LIB_DIOSIX_DIR;
    var guests_out: []const u8 = common.GUEST_REGISTRY_PATH;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const fl = std.meta.stringToEnum(PromoteFlag, s) orelse {
            if (std.mem.startsWith(u8, s, "-")) {
                common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                return error.InvalidArgument;
            }
            continue;
        };
        if (fl == .@"--json" or fl == .@"-j") continue;
        if (i + 1 >= args.len) {
            common.printFmt("Error: {s} requires a value.\n", .{s});
            return error.MissingArgument;
        }
        i += 1;
        const val = std.mem.span(args[i]);
        switch (fl) {
            .@"--bundle" => bundle_path = val,
            .@"--root-pub" => root_pub_path = val,
            .@"--kem-key" => kem_key_path = val,
            .@"--state-dir" => target_state_dir = val,
            .@"--guests-out" => guests_out = val,
            .@"--json", .@"-j" => {},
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
    if (res.registry_error) |err| {
        common.printApiError("Reconstruct guests registry from M-mode", err);
        return err;
    }
    if (res.bundle_error) |err| {
        common.printApiError("Verify failover bundle", err);
        return err;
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

pub fn cmdFailoverPromote(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    failoverPromoteImpl(allocator, client, args, json_f) catch {
        common.failExit();
    };
}

test "swarm/failover/cmd: pinned non-data anchor, epoch rollback & tamper" {
    _ = anchor;
    const t = std.testing;
    const alloc = t.allocator;
    const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
    const unlinkTree = @import("../../charter/bundle/unlink.zig").unlinkTree;
    const base = ".zig-cache/test-dsx007-cmd";
    const src = base ++ "/src";
    const dst = base ++ "/dst";
    const kem_file = base ++ "/standby.kem";
    const pub_file = base ++ "/etc/failover-root.pub";
    const coloc_pub = base ++ "/bundle/root.pub";
    const b_file = base ++ "/bundle/standby-bundle.pqc";
    const ep_file = base ++ "/etc/failover-epoch";
    unlinkTree(base);
    defer unlinkTree(base);

    common.ensurePrivateDir(src ++ "/keys");
    common.ensurePrivateDir(src ++ "/charter/bundle");
    common.ensurePrivateDir(dst ++ "/keys");
    common.ensurePrivateDir(base ++ "/etc");
    common.ensurePrivateDir(base ++ "/bundle");
    try common.writePrivateFile(
        src ++ "/keys/authorized_passkeys",
        "ssh-mldsa87@diosix.org OPKEY op@host\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/swarm.toml",
        "[swarm]\nname=\"ha\"\n",
    );

    const stby_seed: [envelope.KEM_SEED_BYTES]u8 = @splat(0x3a);
    var stby_hex: [envelope.KEM_SEED_BYTES * 2]u8 = undefined;
    _ = common.bytesToHex(&stby_seed, &stby_hex);
    try common.writePrivateFile(kem_file, &stby_hex);
    const stby_kp = try alloc.create(MLKem1024.KeyPair);
    defer alloc.destroy(stby_kp);
    stby_kp.* = try MLKem1024.KeyPair.generateDeterministic(stby_seed);
    const stby_pk = stby_kp.public_key.toBytes();

    const root_seed: [MLDSA87.seed_length]u8 = @splat(0x52);
    const root_kp = try alloc.create(MLDSA87.KeyPair);
    defer alloc.destroy(root_kp);
    root_kp.* = try MLDSA87.KeyPair.generateDeterministic(root_seed);
    const root_pk = root_kp.public_key.toBytes();
    const root_pub_hex = try alloc.alloc(u8, root_pk.len * 2);
    defer alloc.free(root_pub_hex);
    _ = common.bytesToHex(&root_pk, root_pub_hex);
    try common.writeFileWithMode(pub_file, root_pub_hex, 0o644);
    try common.writeFileWithMode(coloc_pub, root_pub_hex, 0o644);

    var client = api.DiosixClient.init();
    defer client.deinit();

    // 1. Sync at M-mode epoch E targets E+1; missing bundle succeeds cleanly.
    try t.expectEqual(@as(u64, 1), targetSyncEpoch(0));
    try t.expectEqual(@as(u64, 2), targetSyncEpoch(1));
    const r_miss = promoteStandbyRootStateAtEpochPath(
        alloc,
        &client,
        b_file,
        pub_file,
        kem_file,
        dst,
        base ++ "/guests.toml",
        ep_file,
    );
    try t.expect(r_miss.bundle_error == null);

    // 2. Bundle sealed for epoch 0 -> target 1 promotes at epoch 1; co-located
    //    root.pub is rejected; epoch 1 -> target 2 advances floor & rejects 1.
    const b_ep2 = try failover.sealFailoverStateBundleAlloc(
        alloc,
        src,
        &stby_pk,
        &root_seed,
        targetSyncEpoch(1),
    );
    defer alloc.free(b_ep2);
    try common.writePrivateFile(b_file, b_ep2);
    const r_coloc = promoteStandbyRootStateAtEpochPath(
        alloc,
        &client,
        b_file,
        coloc_pub,
        kem_file,
        dst,
        base ++ "/guests.toml",
        ep_file,
    );
    try t.expectEqual(
        @as(?anyerror, error.UntrustedRootPubPath),
        r_coloc.bundle_error,
    );

    // 3. Valid v2 bundle with separate pinned pubkey succeeds & advances epoch.
    const r_ok = promoteStandbyRootStateAtEpochPath(
        alloc,
        &client,
        b_file,
        pub_file,
        kem_file,
        dst,
        base ++ "/guests.toml",
        ep_file,
    );
    try t.expect(r_ok.bundle_error == null);
    try t.expectEqual(@as(usize, 2), r_ok.restored_files);

    // 4. Replaying older epoch 1 bundle after epoch 2 is rejected.
    const b_ep1 = try failover.sealFailoverStateBundleAlloc(
        alloc,
        src,
        &stby_pk,
        &root_seed,
        1,
    );
    defer alloc.free(b_ep1);
    try common.writePrivateFile(b_file, b_ep1);
    const r_old = promoteStandbyRootStateAtEpochPath(
        alloc,
        &client,
        b_file,
        pub_file,
        kem_file,
        dst,
        base ++ "/guests.toml",
        ep_file,
    );
    try t.expectEqual(
        @as(?anyerror, error.StaleFailoverEpoch),
        r_old.bundle_error,
    );
}
