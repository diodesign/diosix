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
const net_http = @import("../net/http.zig");
const snapshot = @import("../snapshot.zig");
const sysconfig = @import("../sysconfig.zig");
const snap_auth = @import("../snapshot/auth.zig");
const snap_mem = @import("../snapshot/memory.zig");
const snap_restore = @import("../snapshot/restore.zig");
const bootargs = @import("bootargs.zig");

const WATCHDOG_PID_PATH = if (@hasDecl(sysconfig, "WATCHDOG_PID_PATH"))
    sysconfig.WATCHDOG_PID_PATH
else
    @import("../tripwire/watchdog.zig").WATCHDOG_PID_PATH;

pub const ENTROPY_SEED_BYTES = bootargs.ENTROPY_SEED_BYTES;
pub const RNDADDENTROPY = bootargs.RNDADDENTROPY;
pub const RNDRESEEDCRNG = bootargs.RNDRESEEDCRNG;
pub const CLONE_ID_PREFIX = bootargs.CLONE_ID_PREFIX;
pub const CLONE_SEED_PREFIX = bootargs.CLONE_SEED_PREFIX;
pub const RandPoolInfo = bootargs.RandPoolInfo;

// Linux uapi/linux/sockios.h & uapi/linux/if.h constants for NIC quarantine.
pub const SIOCGIFFLAGS: u32 = 0x8913;
pub const SIOCSIFFLAGS: u32 = 0x8914;
pub const IFF_UP: i16 = 0x0001;

const SYS_CLASS_NET_PATH = "/sys/class/net";
const WATCH_POLL_NS: isize = 20_000_000;

const ReseedOption = enum {
    @"--watch",
    @"--strict",
    @"--validate-hostname",
    @"--validate-ipv4",
};

const IfreqFlags = extern struct {
    name: [16]u8 = @splat(0),
    flags: i16 = 0,
    pad: [22]u8 = @splat(0),
};

const CLONE_DAEMON_PIDS = [_][]const u8{
    "/var/run/dropbear.pid",      sysconfig.SWARM_PID_PATH,
    sysconfig.AGENT_PID_PATH,     sysconfig.LLM_PROXY_PID_PATH,
    sysconfig.BOARD_PID_PATH,     sysconfig.DNS_PID_PATH,
    sysconfig.PKG_PROXY_PID_PATH, sysconfig.DECOY_PID_PATH,
    sysconfig.KV_PID_PATH,        sysconfig.VSOCK_CTRL_PID_PATH,
    WATCHDOG_PID_PATH,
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
    manifest.upsertManifestHeaders(allocator, client, child_cid, &.{
        .{ .prefix = CLONE_ID_PREFIX, .value = clone_hex },
        .{ .prefix = CLONE_SEED_PREFIX, .value = seed_hex },
    }) catch |err| if (err != error.PermissionDenied) return err;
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
    const raw_s = try common.readBinaryFile(o.snap_z, common.MAX_MANIFEST_SIZE);
    defer common.unmapBinaryFile(raw_s);
    const meta = snap_mem.parseSnapMetadata(raw_s);
    // DSX-048: verify ML-DSA-87 signature & SHA-384 digests fail-closed first.
    const pk_ov = o.expected_pubkey;
    try snap_auth.verifySnapshotAtPath(a, o.snap_z, raw_s, &meta, pk_ov);
    const ram_mb = o.target_ram_bytes / (1024 * 1024);
    if (meta.ram_mb > ram_mb) return error.InvalidRamSize;

    const cid = o.child_cid;
    try c.snapshotOp(cid, .pause, null);
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const mem_p = std.fmt.bufPrint(&pbuf, "{s}.mem", .{o.snap_z}) catch
        return error.PathTooLong;
    const bgpa = meta.base_gpa;
    const pgs = try snap_mem.restoreChildRamPages(c, cid, mem_p, bgpa, ram_mb);
    try snap_restore.reattenuateChildCapabilities(a, c, cid, o.final_ip);
    try stampCloneIdentityManifest(a, c, cid);

    const arch_p = std.fmt.bufPrint(&pbuf, "{s}.arch", .{o.snap_z}) catch
        return error.PathTooLong;
    if (common.readBinaryFile(arch_p, common.MAX_MANIFEST_SIZE)) |raw| {
        defer common.unmapBinaryFile(raw);
        if (raw.len != @sizeOf(api.SnapshotArchState)) {
            return error.InvalidSnapshot;
        }
        const st = try a.create(api.SnapshotArchState);
        defer a.destroy(st);
        @memcpy(std.mem.asBytes(st), raw);
        try c.snapshotOp(cid, .restore_arch, std.mem.asBytes(st));
    } else |err| switch (err) {
        error.FileNotFound => _ = try c.startGuest(
            cid,
            o.fallback_entry_gpa,
            o.fallback_dtb_gpa,
        ),
        else => return err,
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

fn isChildMacIf(if_name: []const u8) bool {
    var path_buf: [64]u8 = undefined;
    const p = std.fmt.bufPrint(&path_buf, "/sys/class/net/{s}/address", .{
        if_name,
    }) catch return false;
    const raw = common.readBinaryFile(p, 64) catch return false;
    defer common.unmapBinaryFile(raw);
    return std.mem.startsWith(u8, common.trimAscii(raw), "02:00:00:00:");
}

fn quarantineInterfaces(only_child_mac: bool) void {
    const stype = linux.SOCK.DGRAM | linux.SOCK.CLOEXEC;
    const s_rc: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (s_rc < 0) return;
    const sock: i32 = @intCast(s_rc);
    defer _ = linux.close(sock);
    var dr = common.DirReader.open(SYS_CLASS_NET_PATH) orelse return;
    defer dr.close();
    while (dr.nextName()) |ifn| {
        if (std.mem.eql(u8, ifn, ".") or std.mem.eql(u8, ifn, "..") or
            std.mem.eql(u8, ifn, "lo") or ifn.len >= 16) continue;
        if (only_child_mac and !isChildMacIf(ifn)) continue;
        var ifr: IfreqFlags = .{};
        @memcpy(ifr.name[0..ifn.len], ifn);
        const rc: isize = @bitCast(
            linux.ioctl(sock, SIOCGIFFLAGS, @intFromPtr(&ifr)),
        );
        if (rc < 0) continue;
        if ((ifr.flags & IFF_UP) != 0) {
            ifr.flags &= ~IFF_UP;
            _ = linux.ioctl(sock, SIOCSIFFLAGS, @intFromPtr(&ifr));
        }
    }
}

const PidTarget = struct { pid: i32, starttime: ?u64 = null };

fn parsePidFileContent(raw: []const u8) ?PidTarget {
    var tok = std.mem.tokenizeAny(u8, common.trimWhitespace(raw), " \t\r\n");
    const pid = std.fmt.parseInt(i32, tok.next() orelse return null, 10) catch
        return null;
    if (pid <= 1) return null;
    if (tok.next()) |st_s| {
        const st = std.fmt.parseInt(u64, st_s, 10) catch return null;
        return if (st == 0) null else .{ .pid = pid, .starttime = st };
    }
    return .{ .pid = pid, .starttime = null };
}

fn resolveSignalTargetPid(pid_path: []const u8) ?i32 {
    const raw = common.readBinaryFile(pid_path, 128) catch return null;
    defer common.unmapBinaryFile(raw);
    const target = parsePidFileContent(raw) orelse return null;
    if (target.starttime) |exp| {
        const st = net_http.peer.pid_mod.readProcStat(target.pid) orelse
            return null;
        if (st.state == 'Z' or st.state == 'X' or st.state == 'x' or
            st.starttime != exp) return null;
    }
    return target.pid;
}

fn signalCloneDaemons() void {
    const self_pid = linux.getpid();
    const ppid = linux.getppid();
    for (CLONE_DAEMON_PIDS) |pid_path| {
        const pid = resolveSignalTargetPid(pid_path) orelse continue;
        if (pid <= 1 or pid == self_pid or pid == ppid) continue;
        _ = linux.kill(pid, linux.SIG.TERM);
    }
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
            quarantineInterfaces(true);
            common.printStr("promote\n");
            return;
        }
        if (client.getManifest(common.CID_SELF, mbuf)) |mlen| {
            const mraw = mbuf[0..mlen];
            if (bootargs.extractManifestHeader(mraw, CLONE_ID_PREFIX)) |cid| {
                if (bootargs.isValidCloneId(cid) and
                    !std.mem.eql(u8, cid, prev_clone_id))
                {
                    quarantineInterfaces(false);
                    signalCloneDaemons();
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
        const opt = std.meta.stringToEnum(
            ReseedOption,
            std.mem.span(args[i]),
        ) orelse continue;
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
        runFastCloneWatch(client, prev_id) catch {
            if (!builtin.is_test) std.process.exit(1);
        };
        return;
    }
    gatherAndApplyReseed(client, null, strict) catch |err| {
        common.printFmt("Error: entropy reseed failed ({s}).\n", .{
            @errorName(err),
        });
        if (!builtin.is_test) std.process.exit(1);
    };
}

test "vm/clone: ABI, entropy, DSX-117 PID & DSX-048 --init-from auth" {
    std.testing.refAllDecls(@This());
    _ = bootargs;
    const t = std.testing;
    const alloc = t.allocator;
    try t.expectEqual(@as(u32, 0x4008_5203), RNDADDENTROPY);
    try t.expectEqual(@as(u32, 0x0000_5207), RNDRESEEDCRNG);
    try t.expectEqual(@as(usize, 0), @offsetOf(RandPoolInfo, "entropy_count"));
    try t.expectEqual(@as(usize, 4), @offsetOf(RandPoolInfo, "buf_size"));
    try t.expectEqual(@as(usize, 8), @offsetOf(RandPoolInfo, "buf"));
    try t.expectEqual(@as(usize, 72), @sizeOf(RandPoolInfo));
    try t.expectEqual(@as(usize, 40), @sizeOf(IfreqFlags));

    const e_mix = bootargs.mixEntropySources(.{ .clone_id = "abcd1234" });
    try t.expectEqual(@as(usize, 0), e_mix.independent_sources);
    try t.expectEqual(@as(i32, 0), e_mix.pool.entropy_count);
    var s1: [64]u8 = @splat(0x11);
    var s2: [64]u8 = @splat(0x22);
    s1[0] = 0x01;
    s2[0] = 0x02;
    const m1 = bootargs.mixEntropySources(.{ .parent_seed = &s1 });
    const m2 = bootargs.mixEntropySources(.{ .parent_seed = &s2 });
    try t.expectEqual(@as(usize, 1), m1.independent_sources);
    try t.expectEqual(@as(i32, 512), m1.pool.entropy_count);
    try t.expect(!std.mem.eql(u8, &m1.pool.buf, &m2.pool.buf));
    const z: [64]u8 = @splat(0);
    const zm = bootargs.mixEntropySources(.{ .parent_seed = &z });
    try t.expectEqual(@as(i32, 0), zm.pool.entropy_count);
    const sample =
        "# diosix-clone-id: deadbeef01020304\n" ++
        "# diosix-clone-seed: 000102030405060708090a0b0c0d0e0f" ++
        "101112131415161718191a1b1c1d1e1f\n";
    const cid_h = bootargs.extractManifestHeader(sample, CLONE_ID_PREFIX).?;
    try t.expectEqualStrings("deadbeef01020304", cid_h);
    var dec: [64]u8 = @splat(0);
    const sh = bootargs.extractManifestHeader(sample, CLONE_SEED_PREFIX).?;
    try t.expectEqual(@as(usize, 32), bootargs.decodeHexSeed(sh, &dec).?);
    const z_hex = "00000000000000000000000000000000";
    try t.expect(bootargs.decodeHexSeed(z_hex, &dec) == null);

    // DSX-117: PID parser handles `<pid> <starttime>` & includes watchdog.pid.
    const pt = parsePidFileContent("1234 9876543\n").?;
    try t.expectEqual(@as(i32, 1234), pt.pid);
    try t.expectEqual(@as(?u64, 9876543), pt.starttime);
    try t.expectEqual(@as(?u64, null), parsePidFileContent("42\n").?.starttime);
    try t.expect(parsePidFileContent("1 999\n") == null);
    try t.expect(parsePidFileContent("1234 bad\n") == null);
    const pid_f = ".zig-cache/test-clone-pid.pid";
    defer _ = linux.unlink(pid_f);
    const me = linux.getpid();
    net_http.writePidFile(pid_f, me);
    try t.expectEqual(@as(?i32, me), resolveSignalTargetPid(pid_f));
    var bp: [48]u8 = undefined;
    const bad_s = try std.fmt.bufPrint(&bp, "{d} 1\n", .{me});
    try common.writePrivateFile(pid_f, bad_s);
    try t.expectEqual(@as(?i32, null), resolveSignalTargetPid(pid_f));
    var has_wd = false;
    for (CLONE_DAEMON_PIDS) |p| {
        if (std.mem.eql(u8, p, WATCHDOG_PID_PATH)) has_wd = true;
    }
    try t.expect(has_wd);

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
    const kp = try alloc.create(MLDSA87.KeyPair);
    defer alloc.destroy(kp);
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed);
    const pk = kp.public_key.toBytes();
    const m = snap_mem.SavedVmMeta{ .cid = 2, .vcpus = 1, .ram_mb = 128 };
    const a = alloc;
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
    const r1 = applyInitFromSnapshotPath(a, &cl, o);
    try t.expectError(error.DeviceNotFound, r1);
    try common.writePrivateFile(sp ++ ".mem", "TAMPERED");
    const r2 = applyInitFromSnapshotPath(a, &cl, o);
    try t.expectError(error.SnapshotTampered, r2);
    try common.writePrivateFile(sp, "[snapshot]\ncid=2\nram_mb=128\n");
    const r3 = applyInitFromSnapshotPath(a, &cl, o);
    try t.expectError(error.SnapshotAuthenticationFailed, r3);
}
