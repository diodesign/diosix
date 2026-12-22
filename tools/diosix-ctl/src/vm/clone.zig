// Snapshot-Initialized VM Cloning (--init-from), Entropy Reseeding & Watch.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const manifest = @import("../manifest.zig");
const snapshot = @import("../snapshot.zig");
const snap_auth = @import("../snapshot/auth.zig");
const snap_mem = @import("../snapshot/memory.zig");
const snap_restore = @import("../snapshot/restore.zig");
const bootargs = @import("bootargs.zig");
const watch = @import("clone/watch.zig");

pub const ENTROPY_SEED_BYTES = bootargs.ENTROPY_SEED_BYTES;
pub const RNDADDENTROPY = bootargs.RNDADDENTROPY;
pub const RNDRESEEDCRNG = bootargs.RNDRESEEDCRNG;
pub const CLONE_ID_PREFIX = bootargs.CLONE_ID_PREFIX;
pub const CLONE_SEED_PREFIX = bootargs.CLONE_SEED_PREFIX;
pub const RandPoolInfo = bootargs.RandPoolInfo;
pub const SIOCGIFFLAGS = watch.SIOCGIFFLAGS;
pub const SIOCSIFFLAGS = watch.SIOCSIFFLAGS;
pub const IFF_UP = watch.IFF_UP;

const WATCH_POLL_NS: isize = 20_000_000;

const ReseedOption = enum {
    @"--watch",
    @"--strict",
    @"--validate-hostname",
    @"--validate-ipv4",
};

fn stampCloneIdentityManifest(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    child_cid: usize,
) !void {
    var rnd: [16]u8 = @splat(0);
    try common.generateEntropyBytes(&rnd);
    const clone_hex = try allocator.print("{x}", .{rnd});
    defer allocator.free(clone_hex);
    var seed: [ENTROPY_SEED_BYTES]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &seed);
    try common.generateEntropyBytes(&seed);
    const seed_hex = try allocator.print("{x}", .{seed});
    defer {
        std.crypto.secureZero(u8, seed_hex);
        allocator.free(seed_hex);
    }
    // GAP-052: fail closed on PermissionDenied so clones never start unstamped.
    try manifest.upsertManifestHeaders(allocator, client, child_cid, &.{
        .{ .prefix = CLONE_ID_PREFIX, .value = clone_hex },
        .{ .prefix = CLONE_SEED_PREFIX, .value = seed_hex },
    });
}

const InitFromOpts = struct {
    child_cid: usize,
    snap_z: []const u8,
    final_ip: []const u8,
    target_ram_bytes: usize,
    fallback_entry_gpa: u64 = 0,
    fallback_dtb_gpa: u64 = 0,
    expected_pubkey: ?*const [api.MISSION_PUBKEY_LEN]u8 = null,
};

/// Loads saved RAM pages and architectural state from `snap_id` into
/// `child_cid`, verifying ML-DSA-87 + SHA-384 snapshot authenticity first
/// (`DSX-048`), re-applying Invariant I1 net/pkg attenuation, and activating.
pub fn applyInitFromSnapshot(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    child_cid: usize,
    snap_id: []const u8,
    final_ip: []const u8,
    target_ram_bytes: usize,
    fallback_entry_gpa: u64,
    fallback_dtb_gpa: u64,
) !usize {
    const sys_cfg = common.loadRuntimeSystemConfig();
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const snap_z = snapshot.findMatchingSnapshotPathZ(
        sys_cfg.snapshotsDir(),
        null,
        snap_id,
        &z_buf,
    ) orelse return error.SnapshotNotFound;
    return applyInitFromSnapshotPath(allocator, client, .{
        .child_cid = child_cid,
        .snap_z = snap_z,
        .final_ip = final_ip,
        .target_ram_bytes = target_ram_bytes,
        .fallback_entry_gpa = fallback_entry_gpa,
        .fallback_dtb_gpa = fallback_dtb_gpa,
    });
}

fn applyInitFromSnapshotPath(
    a: std.mem.Allocator,
    c: *api.DiosixClient,
    o: InitFromOpts,
) !usize {
    const raw_s = try snap_auth.readRegularFileNoFollowMapped(
        o.snap_z,
        common.MAX_MANIFEST_SIZE,
    );
    defer common.zeroAndUnmapBinaryFile(raw_s);
    const meta = snap_mem.parseSnapMetadata(raw_s);
    // DSX-048: single-read O_NOFOLLOW ML-DSA-87 + SHA-384 verification.
    var pl = try snap_auth.verifyAndLoadSnapshotAtPath(
        a,
        o.snap_z,
        raw_s,
        &meta,
        o.expected_pubkey,
    );
    defer pl.deinit();
    const ram_mb = o.target_ram_bytes / (1024 * 1024);
    if (meta.ram_mb > ram_mb) return error.InvalidRamSize;

    const cid = o.child_cid;
    try c.snapshotOp(cid, .pause, null);
    const pgs = if (pl.mem_data) |mb|
        try snap_mem.restoreChildRamPagesFromBytes(
            c,
            cid,
            mb,
            meta.base_gpa,
            ram_mb,
        )
    else
        0;
    try snap_restore.reattenuateChildCapabilities(a, c, cid, o.final_ip);
    try stampCloneIdentityManifest(a, c, cid);
    if (pl.arch_data) |raw| {
        if (raw.len != @sizeOf(api.SnapshotArchState)) {
            return error.InvalidSnapshot;
        }
        const st = try a.create(api.SnapshotArchState);
        defer {
            std.crypto.secureZero(u8, std.mem.asBytes(st));
            a.destroy(st);
        }
        @memcpy(std.mem.asBytes(st), raw);
        try c.snapshotOp(cid, .restore_arch, std.mem.asBytes(st));
    } else {
        _ = try c.startGuest(cid, o.fallback_entry_gpa, o.fallback_dtb_gpa);
    }
    return pgs;
}

fn gatherAndApplyReseed(
    client: *api.DiosixClient,
    manifest_opt: ?[]const u8,
    strict: bool,
) !void {
    const allocator = std.heap.page_allocator;
    var owned_m: ?[]u8 = null;
    defer if (owned_m) |m| {
        std.crypto.secureZero(u8, m);
        allocator.free(m);
    };
    var mraw: []const u8 = manifest_opt orelse &.{};
    if (manifest_opt == null and client.dev_fd != null) {
        if (allocator.alloc(u8, common.MAX_MANIFEST_SIZE)) |buf| {
            owned_m = buf;
            if (client.getManifest(common.CID_SELF, buf)) |n| {
                mraw = buf[0..n];
            } else |_| {}
        } else |_| {}
    }

    var p_seed: [ENTROPY_SEED_BYTES]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &p_seed);
    var p_len: usize = 0;
    if (bootargs.extractManifestHeader(mraw, CLONE_SEED_PREFIX)) |hex| {
        p_len = bootargs.decodeHexSeed(hex, &p_seed) orelse 0;
    }
    const cid = bootargs.extractManifestHeader(mraw, CLONE_ID_PREFIX) orelse "";
    var hw_buf: [ENTROPY_SEED_BYTES]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &hw_buf);
    var tpm_buf: [32]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &tpm_buf);
    var dtb_buf: [128]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &dtb_buf);
    const hw = bootargs.readHardwareEntropySources(&hw_buf, &tpm_buf, &dtb_buf);

    var salt: [32]u8 = @splat(0);
    var ts_m: linux.timespec = .{ .sec = 0, .nsec = 0 };
    var ts_r: linux.timespec = .{ .sec = 0, .nsec = 0 };
    _ = linux.clock_gettime(.MONOTONIC, &ts_m);
    _ = linux.clock_gettime(.REALTIME, &ts_r);
    const ts_v = [4]i64{ ts_m.sec, ts_m.nsec, ts_r.sec, ts_r.nsec };
    for (ts_v, 0..) |v, idx| {
        std.mem.writeInt(i64, salt[idx * 8 ..][0..8], v, .little);
    }

    var res = bootargs.mixEntropySources(.{
        .parent_seed = p_seed[0..p_len],
        .hwrng = hw_buf[0..hw.hwrng],
        .tpm = tpm_buf[0..hw.tpm],
        .dtb_seed = dtb_buf[0..hw.dtb],
        .clone_id = cid,
        .salt = &salt,
    });
    defer std.crypto.secureZero(u8, std.mem.asBytes(&res.pool));
    if (res.independent_sources == 0) {
        if (strict) return error.NoIndependentEntropy;
        common.printStr(
            "Warning: no independent entropy source; crediting 0 bits.\n",
        );
    }
    try bootargs.applyKernelEntropyReseed(&res.pool);
}

fn runFastCloneWatch(
    client: *api.DiosixClient,
    prev_clone_id: []const u8,
) !void {
    const allocator = std.heap.page_allocator;
    const mbuf = try allocator.alloc(u8, common.MAX_MANIFEST_SIZE);
    defer {
        std.crypto.secureZero(u8, mbuf);
        allocator.free(mbuf);
    }
    const req: linux.timespec = .{ .sec = 0, .nsec = WATCH_POLL_NS };
    while (true) {
        const info = client.getInfo(common.CID_SELF) catch
            return error.DeviceNotFound;
        if (info.has_parent == 0) {
            watch.quarantineInterfaces(true);
            common.printStr("promote\n");
            return;
        }
        if (client.getManifest(common.CID_SELF, mbuf)) |mlen| {
            const mraw = mbuf[0..mlen];
            if (bootargs.extractManifestHeader(mraw, CLONE_ID_PREFIX)) |cid| {
                if (bootargs.isValidCloneId(cid) and
                    !std.mem.eql(u8, cid, prev_clone_id))
                {
                    watch.quarantineInterfaces(false);
                    watch.signalCloneDaemons();
                    gatherAndApplyReseed(client, mraw, false) catch {};
                    common.printFmt("rekey {s}\n", .{cid});
                    return;
                }
            }
        } else |_| {}
        _ = linux.nanosleep(&req, null);
    }
}

fn validateArgOrExit(ok: bool, err: anyerror) !void {
    if (ok) return;
    if (!builtin.is_test) std.process.exit(1);
    return err;
}

pub fn cmdReseedEntropy(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    var watch_id: ?[]const u8 = null;
    var strict = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(ReseedOption, span) orelse {
            if (std.mem.startsWith(u8, span, "-")) {
                common.printFmt("Error: Unknown option '{s}'.\n", .{span});
                return common.failExit();
            }
            continue;
        };
        const next_s: []const u8 = if (i + 1 < args.len)
            std.mem.span(args[i + 1])
        else
            "";
        switch (opt) {
            .@"--strict" => strict = true,
            .@"--watch" => {
                if (i + 1 < args.len) i += 1;
                watch_id = next_s;
            },
            .@"--validate-hostname" => return validateArgOrExit(
                bootargs.isValidRfc1123Hostname(next_s),
                error.InvalidHostname,
            ),
            .@"--validate-ipv4" => return validateArgOrExit(
                bootargs.isValidIpv4(next_s),
                error.InvalidIpv4,
            ),
        }
    }
    if (watch_id) |prev_id| {
        runFastCloneWatch(client, prev_id) catch
            if (!builtin.is_test) std.process.exit(1);
        return;
    }
    gatherAndApplyReseed(client, null, strict) catch |err| {
        common.printFmt("Error: entropy reseed failed ({s}).\n", .{
            @errorName(err),
        });
        if (!builtin.is_test) std.process.exit(1);
    };
}

test "vm/clone: ABI, entropy & DSX-048 --init-from auth" {
    std.testing.refAllDecls(@This());
    _ = bootargs;
    _ = watch;
    const t = std.testing;
    const a = t.allocator;
    try t.expect(RNDADDENTROPY == 0x4008_5203 and
        RNDRESEEDCRNG == 0x0000_5207 and
        @offsetOf(RandPoolInfo, "entropy_count") == 0 and
        @offsetOf(RandPoolInfo, "buf_size") == 4 and
        @offsetOf(RandPoolInfo, "buf") == 8 and
        @sizeOf(RandPoolInfo) == 72);

    const e_mix = bootargs.mixEntropySources(.{ .clone_id = "abcd1234" });
    try t.expect(e_mix.independent_sources == 0 and
        e_mix.pool.entropy_count == 0);
    var s1: [64]u8 = @splat(0x11);
    var s2: [64]u8 = @splat(0x22);
    s1[0] = 0x01;
    s2[0] = 0x02;
    const m1 = bootargs.mixEntropySources(.{ .parent_seed = &s1 });
    const m2 = bootargs.mixEntropySources(.{ .parent_seed = &s2 });
    const z: [64]u8 = @splat(0);
    const mz = bootargs.mixEntropySources(.{ .parent_seed = &z });
    try t.expect(m1.independent_sources == 1 and
        m1.pool.entropy_count == 512 and mz.pool.entropy_count == 0 and
        !std.mem.eql(u8, &m1.pool.buf, &m2.pool.buf));
    const sample =
        "# diosix-clone-id: deadbeef01020304\n# diosix-clone-seed: " ++
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n";
    const cid_h = bootargs.extractManifestHeader(sample, CLONE_ID_PREFIX).?;
    try t.expectEqualStrings("deadbeef01020304", cid_h);
    var dec: [64]u8 = @splat(0);
    const sh = bootargs.extractManifestHeader(sample, CLONE_SEED_PREFIX).?;
    try t.expectEqual(@as(usize, 32), bootargs.decodeHexSeed(sh, &dec).?);
    const z_hex = "00000000000000000000000000000000";
    try t.expect(bootargs.decodeHexSeed(z_hex, &dec) == null);

    // DSX-048: `--init-from` fails closed on unsigned and tampered snapshots.
    const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
    const sp = ".zig-cache/test-init-from-auth/vm.snap";
    common.ensurePrivateDir(".zig-cache/test-init-from-auth");
    defer for ([_][*:0]const u8{ sp, sp ++ ".mem", sp ++ ".arch" }) |p| {
        _ = linux.unlink(p);
    };
    try common.writePrivateFile(sp ++ ".mem", "DSXMEM01");
    try common.writePrivateFile(sp ++ ".arch", "ARCHDATA");
    const seed: [MLDSA87.seed_length]u8 = @splat(0x2a);
    const kp = try a.create(MLDSA87.KeyPair);
    defer a.destroy(kp);
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed);
    const pk = kp.public_key.toBytes();
    const m = snap_mem.SavedVmMeta{ .cid = 2, .vcpus = 1, .ram_mb = 128 };
    const au = try snap_auth.formatHostSignedAuthSectionAlloc(a, sp, &m, &seed);
    defer a.free(au);
    const full = try a.print("[snapshot]\ncid=2\nram_mb=128\n{s}", .{au});
    defer a.free(full);
    try common.writePrivateFile(sp, full);
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const o = InitFromOpts{
        .child_cid = 2,
        .snap_z = sp,
        .final_ip = "",
        .target_ram_bytes = 256 * 1024 * 1024,
        .expected_pubkey = &pk,
    };
    const f = applyInitFromSnapshotPath;
    try t.expectError(error.DeviceNotFound, f(a, &cl, o));
    // Missing `.arch` when signed != "none" and symlink `.snap` fail closed.
    _ = linux.unlink(sp ++ ".arch");
    try t.expectError(error.SnapshotTampered, f(a, &cl, o));
    try common.writePrivateFile(sp ++ ".arch", "ARCHDATA");
    const sym_p = ".zig-cache/test-init-from-auth/sym.snap";
    _ = linux.unlink(sym_p);
    defer _ = linux.unlink(sym_p);
    _ = linux.symlink(sp, sym_p);
    var so = o;
    so.snap_z = sym_p;
    try t.expectError(error.SymlinkBlocked, f(a, &cl, so));
    try common.writePrivateFile(sp ++ ".mem", "TAMPERED");
    try t.expectError(error.SnapshotTampered, f(a, &cl, o));
    try common.writePrivateFile(sp, "[snapshot]\ncid=2\nram_mb=128\n");
    try t.expectError(error.SnapshotAuthenticationFailed, f(a, &cl, o));
    const ep: isize = -@as(isize, @backingInt(linux.E.PERM));
    var dcl = api.DiosixClient{ .dev_fd = null, .open_err = ep };
    try t.expectError(
        error.PermissionDenied,
        stampCloneIdentityManifest(a, &dcl, 2),
    );
}
