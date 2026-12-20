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
const sysconfig = @import("../sysconfig.zig");
const snap_mem = @import("../snapshot/memory.zig");
const snap_restore = @import("../snapshot/restore.zig");
const bootargs = @import("bootargs.zig");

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

const SYS_CLASS_NET_PATH: [*:0]const u8 = "/sys/class/net";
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
    "/var/run/dropbear.pid",
    sysconfig.SWARM_PID_PATH,
    sysconfig.AGENT_PID_PATH,
    sysconfig.LLM_PROXY_PID_PATH,
    sysconfig.BOARD_PID_PATH,
    sysconfig.DNS_PID_PATH,
    sysconfig.PKG_PROXY_PID_PATH,
    sysconfig.DECOY_PID_PATH,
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
    }) catch |err| {
        if (err != error.PermissionDenied) return err;
    };
}

/// Loads saved RAM pages and architectural state from `snap_id` into
/// `child_cid`, re-applies Invariant I1 net and package attenuation against
/// the current parent, and activates the cloned guest.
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

    const snap_raw = try common.readBinaryFile(
        snap_z,
        common.MAX_MANIFEST_SIZE,
    );
    defer common.unmapBinaryFile(snap_raw);
    const meta = snap_mem.parseSnapMetadata(snap_raw);
    const target_ram_mb = target_ram_bytes / (1024 * 1024);
    if (meta.ram_mb > target_ram_mb) return error.InvalidRamSize;

    try client.snapshotOp(child_cid, .pause, null);
    var mem_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const mem_path = std.fmt.bufPrint(&mem_buf, "{s}.mem", .{snap_z}) catch
        return error.PathTooLong;
    const pages = try snap_mem.restoreChildRamPages(
        client,
        child_cid,
        mem_path,
        meta.base_gpa,
        target_ram_mb,
    );
    try snap_restore.reattenuateChildCapabilities(
        allocator,
        client,
        child_cid,
        final_ip,
    );
    try stampCloneIdentityManifest(allocator, client, child_cid);

    var arch_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const arch_path =
        std.fmt.bufPrint(&arch_buf, "{s}.arch", .{snap_z}) catch
            return error.PathTooLong;
    if (common.readBinaryFile(arch_path, common.MAX_MANIFEST_SIZE)) |raw| {
        defer common.unmapBinaryFile(raw);
        if (raw.len != @sizeOf(api.SnapshotArchState)) {
            return error.InvalidSnapshot;
        }
        const arch_st = try allocator.create(api.SnapshotArchState);
        defer allocator.destroy(arch_st);
        @memcpy(std.mem.asBytes(arch_st), raw);
        try client.snapshotOp(
            child_cid,
            .restore_arch,
            std.mem.asBytes(arch_st),
        );
    } else |err| switch (err) {
        error.FileNotFound => {
            _ = try client.startGuest(
                child_cid,
                fallback_entry_gpa,
                fallback_dtb_gpa,
            );
        },
        else => return err,
    }
    return pages;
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
    const hw = bootargs.readHardwareEntropySources(
        &hw_buf,
        &tpm_buf,
        &dtb_buf,
    );

    var salt: [32]u8 = @splat(0);
    var ts_m: linux.timespec = .{ .sec = 0, .nsec = 0 };
    var ts_r: linux.timespec = .{ .sec = 0, .nsec = 0 };
    _ = linux.clock_gettime(.MONOTONIC, &ts_m);
    _ = linux.clock_gettime(.REALTIME, &ts_r);
    std.mem.writeInt(i64, salt[0..8], ts_m.sec, .little);
    std.mem.writeInt(i64, salt[8..16], ts_m.nsec, .little);
    std.mem.writeInt(i64, salt[16..24], ts_r.sec, .little);
    std.mem.writeInt(i64, salt[24..32], ts_r.nsec, .little);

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
    const p = std.fmt.bufPrint(
        &path_buf,
        "/sys/class/net/{s}/address",
        .{if_name},
    ) catch return false;
    const raw = common.readBinaryFile(p, 64) catch return false;
    defer common.unmapBinaryFile(raw);
    return std.mem.startsWith(u8, common.trimAscii(raw), "02:00:00:00:");
}

fn quarantineInterfaces(only_child_mac: bool) void {
    const s_rc: isize = @bitCast(linux.socket(
        linux.AF.INET,
        linux.SOCK.DGRAM | linux.SOCK.CLOEXEC,
        0,
    ));
    if (s_rc < 0) return;
    const sock: i32 = @intCast(s_rc);
    defer _ = linux.close(sock);

    const d_rc: isize = @bitCast(linux.open(
        SYS_CLASS_NET_PATH,
        .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true },
        0,
    ));
    if (d_rc < 0) return;
    const dir_fd: i32 = @intCast(d_rc);
    defer _ = linux.close(dir_fd);

    var dent_buf: [2048]u8 = undefined;
    const base_ptr: [*]const u8 = &dent_buf;
    while (true) {
        const n_rc: isize = @bitCast(
            linux.getdents64(dir_fd, &dent_buf, dent_buf.len),
        );
        if (n_rc <= 0) break;
        const n: usize = @intCast(n_rc);
        var pos: usize = 0;
        while (pos + @sizeOf(common.LinuxDirent64) <= n) {
            const d: *align(1) const common.LinuxDirent64 = @ptrCast(
                base_ptr + pos,
            );
            if (d.d_reclen == 0 or pos + d.d_reclen > n) break;
            const nptr: [*:0]const u8 = @ptrCast(
                base_ptr + pos + @offsetOf(common.LinuxDirent64, "d_name"),
            );
            const ifn = std.mem.span(nptr);
            pos += d.d_reclen;
            if (std.mem.eql(u8, ifn, ".") or std.mem.eql(u8, ifn, "..") or
                std.mem.eql(u8, ifn, "lo") or ifn.len >= 16) continue;
            if (only_child_mac and !isChildMacIf(ifn)) continue;
            var ifr: IfreqFlags = .{};
            @memcpy(ifr.name[0..ifn.len], ifn);
            if (@as(isize, @bitCast(
                linux.ioctl(sock, SIOCGIFFLAGS, @intFromPtr(&ifr)),
            )) < 0) continue;
            if ((ifr.flags & IFF_UP) != 0) {
                ifr.flags &= ~IFF_UP;
                _ = linux.ioctl(sock, SIOCSIFFLAGS, @intFromPtr(&ifr));
            }
        }
    }
}

fn signalCloneDaemons() void {
    const self_pid = linux.getpid();
    const ppid = linux.getppid();
    for (CLONE_DAEMON_PIDS) |pid_path| {
        const raw = common.readBinaryFile(pid_path, 32) catch continue;
        defer common.unmapBinaryFile(raw);
        const pid = std.fmt.parseInt(i32, common.trimWhitespace(raw), 10) catch
            continue;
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

pub fn cmdReseedEntropy(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    var watch_id: ?[]const u8 = null;
    var strict = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.span(args[i]);
        if (std.meta.stringToEnum(ReseedOption, arg)) |opt| {
            switch (opt) {
                .@"--strict" => strict = true,
                .@"--watch" => {
                    watch_id = if (i + 1 < args.len) blk: {
                        i += 1;
                        break :blk std.mem.span(args[i]);
                    } else "";
                },
                .@"--validate-hostname" => {
                    const h = if (i + 1 < args.len)
                        std.mem.span(args[i + 1])
                    else
                        "";
                    if (!bootargs.isValidRfc1123Hostname(h)) {
                        if (!builtin.is_test) std.process.exit(1);
                        return error.InvalidHostname;
                    }
                    return;
                },
                .@"--validate-ipv4" => {
                    const ip = if (i + 1 < args.len)
                        std.mem.span(args[i + 1])
                    else
                        "";
                    if (!bootargs.isValidIpv4(ip)) {
                        if (!builtin.is_test) std.process.exit(1);
                        return error.InvalidIpv4;
                    }
                    return;
                },
            }
        }
    }
    if (watch_id) |prev_id| {
        runFastCloneWatch(client, prev_id) catch {
            if (!builtin.is_test) std.process.exit(1);
        };
        return;
    }
    gatherAndApplyReseed(client, null, strict) catch |err| {
        common.printFmt(
            "Error: entropy reseed failed ({s}).\n",
            .{@errorName(err)},
        );
        if (!builtin.is_test) std.process.exit(1);
    };
}

test "vm/clone: ioctl ABI, RandPoolInfo layout, and entropy conditioning" {
    std.testing.refAllDecls(@This());
    _ = bootargs;
    const t = std.testing;
    try t.expectEqual(@as(u32, 0x4008_5203), RNDADDENTROPY);
    try t.expectEqual(@as(u32, 0x0000_5207), RNDRESEEDCRNG);
    try t.expectEqual(@as(usize, 0), @offsetOf(RandPoolInfo, "entropy_count"));
    try t.expectEqual(@as(usize, 4), @offsetOf(RandPoolInfo, "buf_size"));
    try t.expectEqual(@as(usize, 8), @offsetOf(RandPoolInfo, "buf"));
    try t.expectEqual(@as(usize, 72), @sizeOf(RandPoolInfo));
    try t.expectEqual(@as(usize, 40), @sizeOf(IfreqFlags));

    const empty_mix = bootargs.mixEntropySources(.{ .clone_id = "abcd1234" });
    try t.expectEqual(@as(usize, 0), empty_mix.independent_sources);
    try t.expectEqual(@as(i32, 0), empty_mix.pool.entropy_count);

    var s1: [64]u8 = undefined;
    var s2: [64]u8 = undefined;
    for (0..64) |idx| {
        s1[idx] = @intCast(idx + 1);
        s2[idx] = @intCast(idx + 2);
    }
    const m1 = bootargs.mixEntropySources(.{
        .parent_seed = &s1,
        .clone_id = "c1",
    });
    const m2 = bootargs.mixEntropySources(.{
        .parent_seed = &s2,
        .clone_id = "c1",
    });
    try t.expectEqual(@as(usize, 1), m1.independent_sources);
    try t.expectEqual(@as(i32, 512), m1.pool.entropy_count);
    try t.expect(!std.mem.eql(u8, &m1.pool.buf, &m2.pool.buf));

    const zeros: [64]u8 = @splat(0);
    const z_mix = bootargs.mixEntropySources(.{ .parent_seed = &zeros });
    try t.expectEqual(@as(i32, 0), z_mix.pool.entropy_count);
    const sample =
        "# diosix-clone-id: deadbeef01020304\n" ++
        "# diosix-clone-seed: 000102030405060708090a0b0c0d0e0f" ++
        "101112131415161718191a1b1c1d1e1f\n";
    try t.expectEqualStrings(
        "deadbeef01020304",
        bootargs.extractManifestHeader(sample, CLONE_ID_PREFIX).?,
    );
    var dec: [64]u8 = @splat(0);
    try t.expectEqual(
        @as(usize, 32),
        bootargs.decodeHexSeed(
            bootargs.extractManifestHeader(sample, CLONE_SEED_PREFIX).?,
            &dec,
        ).?,
    );
    try t.expect(
        bootargs.decodeHexSeed(
            "00000000000000000000000000000000",
            &dec,
        ) == null,
    );
}
