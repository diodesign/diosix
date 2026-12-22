// Child VM Kernel Command-Line & DNS Autoconfiguration Formatting.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
const auth_hw = @import("../auth/hardware.zig");

const Sha512 = std.crypto.hash.sha2.Sha512;

pub const ENTROPY_SEED_BYTES: usize = 64;
pub const MAX_CREDIT_BITS: i32 = ENTROPY_SEED_BYTES * 8;
pub const MIN_SEED_BYTES: usize = 16;

// Linux uapi/linux/random.h ioctl numbers (identical on riscv64 & x86_64).
pub const RNDADDENTROPY: u32 = 0x4008_5203;
pub const RNDRESEEDCRNG: u32 = 0x0000_5207;

pub const CLONE_ID_PREFIX = "# diosix-clone-id:";
pub const CLONE_SEED_PREFIX = "# diosix-clone-seed:";
const DEV_HWRNG_PATH: [*:0]const u8 = "/dev/hwrng";
const DTB_RNG_SEED_PATH = "/sys/firmware/devicetree/base/chosen/rng-seed";
const RESEED_DOMAIN_SEP = "diosix-entropy-reseed-v1";

/// Matches Linux `struct rand_pool_info` (`entropy_count, buf_size, buf[]`).
pub const RandPoolInfo = extern struct {
    entropy_count: i32,
    buf_size: i32,
    buf: [ENTROPY_SEED_BYTES]u8,
};

pub const EntropyInputs = struct {
    parent_seed: []const u8 = &.{},
    hwrng: []const u8 = &.{},
    tpm: []const u8 = &.{},
    dtb_seed: []const u8 = &.{},
    clone_id: []const u8 = &.{},
    salt: []const u8 = &.{},
};

pub const ConditionedEntropy = struct {
    pool: RandPoolInfo,
    independent_sources: usize,
};

pub const SHIM_DEFAULT_MODULES =
    "loop,squashfs,sd-mod,isofs,virtio_mmio,virtio_blk,virtio_net";
pub const DEFAULT_ELF_CONSOLE = "console=tty0 console=hvc0 earlycon=sbi";
pub const ELF_BOOTARGS_TAIL =
    "lpj=50000 rcupdate.rcu_cpu_stall_suppress=1 " ++
    "unaligned_scalar_speed=fast ipv6.disable=1";
pub const MAX_HOSTNAME_LEN: usize = 63;
pub const MAX_CLONE_ID_LEN: usize = 64;

/// Strict RFC 1123 single-label hostname validator: `[a-zA-Z0-9-]{1,63}`,
/// with no leading/trailing hyphen and zero shell metacharacters.
pub fn isValidRfc1123Hostname(name: []const u8) bool {
    if (name.len == 0 or name.len > MAX_HOSTNAME_LEN) return false;
    if (name[0] == '-' or name[name.len - 1] == '-') return false;
    for (name) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '-') return false;
    }
    return true;
}

/// Strict dotted-quad IPv4 validator: four decimal octets `0..255` with no
/// leading zeros (except `"0"`), trailing garbage, or shell characters.
pub fn isValidIpv4(ip: []const u8) bool {
    if (ip.len < 7 or ip.len > 15) return false;
    var parts: usize = 0;
    var iter = std.mem.splitScalar(u8, ip, '.');
    while (iter.next()) |oct| {
        parts += 1;
        if (parts > 4 or oct.len == 0 or oct.len > 3) return false;
        if (oct.len > 1 and oct[0] == '0') return false;
        var val: u16 = 0;
        for (oct) |c| {
            if (!std.ascii.isDigit(c)) return false;
            val = val * 10 + (c - '0');
        }
        if (val > 255) return false;
    }
    return parts == 4;
}

/// Strict hex clone-id validator: `[0-9a-fA-F]{1,64}`.
pub fn isValidCloneId(id: []const u8) bool {
    if (id.len == 0 or id.len > MAX_CLONE_ID_LEN) return false;
    for (id) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

pub fn extractManifestHeader(
    manifest_raw: []const u8,
    prefix: []const u8,
) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, manifest_raw, '\n');
    while (lines.next()) |line| {
        const clean = std.mem.trimEnd(u8, line, "\r");
        if (std.mem.startsWith(u8, clean, prefix)) {
            const val = common.trimAscii(clean[prefix.len..]);
            if (val.len == 0) return null;
            for (val) |c| {
                if (c < 0x20 or c >= 0x7f) return null;
            }
            return val;
        }
    }
    return null;
}

pub fn decodeHexSeed(hex: []const u8, out: []u8) ?usize {
    if (hex.len < MIN_SEED_BYTES * 2 or (hex.len % 2) != 0) return null;
    const byte_len: usize = @min(hex.len / 2, out.len);
    for (0..byte_len) |i| {
        const hi = std.fmt.charToDigit(hex[i * 2], 16) catch return null;
        const lo = std.fmt.charToDigit(hex[i * 2 + 1], 16) catch return null;
        out[i] = (hi << 4) | lo;
    }
    if (std.mem.allEqual(u8, out[0..byte_len], out[0])) {
        std.crypto.secureZero(u8, out[0..byte_len]);
        return null;
    }
    return byte_len;
}

fn addEntropySource(
    hasher: *Sha512,
    tag: []const u8,
    bytes: []const u8,
    credited_bits: *usize,
    sources: *usize,
) void {
    if (bytes.len < MIN_SEED_BYTES) return;
    if (std.mem.allEqual(u8, bytes, bytes[0])) return;
    hasher.update(tag);
    hasher.update(bytes);
    credited_bits.* +|= bytes.len * 8;
    sources.* += 1;
}

pub fn buildRandPoolInfo(
    conditioned: [ENTROPY_SEED_BYTES]u8,
    credited_bits: usize,
) RandPoolInfo {
    const capped: usize = @min(credited_bits, @as(usize, MAX_CREDIT_BITS));
    return .{
        .entropy_count = @intCast(capped),
        .buf_size = ENTROPY_SEED_BYTES,
        .buf = conditioned,
    };
}

/// Conditions independent entropy sources via SHA-512 into a 64-byte payload.
/// Non-independent inputs (`clone_id`, `salt`) never increase credited bits.
pub fn mixEntropySources(in: EntropyInputs) ConditionedEntropy {
    var hasher = Sha512.init(.{});
    defer std.crypto.secureZero(u8, std.mem.asBytes(&hasher));
    hasher.update(RESEED_DOMAIN_SEP);

    var credited_bits: usize = 0;
    var sources: usize = 0;
    addEntropySource(&hasher, "p:", in.parent_seed, &credited_bits, &sources);
    addEntropySource(&hasher, "h:", in.hwrng, &credited_bits, &sources);
    addEntropySource(&hasher, "t:", in.tpm, &credited_bits, &sources);
    addEntropySource(&hasher, "d:", in.dtb_seed, &credited_bits, &sources);
    if (in.clone_id.len > 0) {
        hasher.update("cid:");
        hasher.update(in.clone_id);
    }
    if (in.salt.len > 0) {
        hasher.update("salt:");
        hasher.update(in.salt);
    }

    var digest: [ENTROPY_SEED_BYTES]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &digest);
    hasher.final(&digest);
    return .{
        .pool = buildRandPoolInfo(digest, credited_bits),
        .independent_sources = sources,
    };
}

pub fn readHardwareEntropySources(
    hwrng_out: *[ENTROPY_SEED_BYTES]u8,
    tpm_out: *[32]u8,
    dtb_out: *[128]u8,
) struct { hwrng: usize, tpm: usize, dtb: usize } {
    if (builtin.is_test) return .{ .hwrng = 0, .tpm = 0, .dtb = 0 };
    var hw_len: usize = 0;
    const hfd_rc: isize = @bitCast(linux.open(
        DEV_HWRNG_PATH,
        .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true },
        0,
    ));
    if (hfd_rc >= 0) {
        const hfd: i32 = @intCast(hfd_rc);
        defer _ = linux.close(hfd);
        const r_rc: isize = @bitCast(
            linux.read(hfd, hwrng_out.ptr, hwrng_out.len),
        );
        if (r_rc > 0) hw_len = @intCast(r_rc);
    }

    var tpm_len: usize = 0;
    const cmd = auth_hw.buildTpm2GetRandomCmd(tpm_out.len);
    for ([_][*:0]const u8{
        sysconfig.DEV_TPMRM0_PATH,
        sysconfig.DEV_TPM0_PATH,
    }) |dev| {
        const fd_rc: isize = @bitCast(linux.open(
            dev,
            .{ .ACCMODE = .RDWR, .CLOEXEC = true },
            0,
        ));
        if (fd_rc < 0) continue;
        const fd: i32 = @intCast(fd_rc);
        defer _ = linux.close(fd);
        if (@as(isize, @bitCast(linux.write(fd, &cmd, cmd.len))) !=
            @as(isize, cmd.len)) continue;
        var resp: [auth_hw.TPM_RESP_BUF_LEN]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &resp);
        const r_rc: isize = @bitCast(linux.read(fd, &resp, resp.len));
        if (r_rc < @as(isize, auth_hw.TPM_RESP_MIN_LEN)) continue;
        if (auth_hw.parseTpm2GetRandomResp(resp[0..@intCast(r_rc)])) |rnd| {
            if (rnd.len == tpm_out.len and auth_hw.isUsableTpmRandom(rnd)) {
                @memcpy(tpm_out, rnd);
                tpm_len = tpm_out.len;
                break;
            }
        }
    }

    var dtb_len: usize = 0;
    if (common.readBinaryFile(DTB_RNG_SEED_PATH, dtb_out.len)) |raw| {
        defer common.zeroAndUnmapBinaryFile(raw);
        dtb_len = @min(raw.len, dtb_out.len);
        @memcpy(dtb_out[0..dtb_len], raw[0..dtb_len]);
    } else |_| {}
    return .{ .hwrng = hw_len, .tpm = tpm_len, .dtb = dtb_len };
}

/// Credits `pool` into the Linux CSPRNG via `RNDADDENTROPY` + `RNDRESEEDCRNG`.
pub fn applyKernelEntropyReseed(pool: *RandPoolInfo) !void {
    const fd_rc: isize = @bitCast(linux.open(
        sysconfig.DEV_URANDOM_PATH,
        .{ .ACCMODE = .RDWR, .CLOEXEC = true },
        0,
    ));
    if (fd_rc < 0) return error.CannotOpenRandomDevice;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    if (@as(isize, @bitCast(
        linux.ioctl(fd, RNDADDENTROPY, @intFromPtr(pool)),
    )) < 0) return error.RndAddEntropyFailed;
    if (@as(isize, @bitCast(linux.ioctl(fd, RNDRESEEDCRNG, 0))) < 0) {
        return error.RndReseedCrngFailed;
    }
}

pub const BootargsOptions = struct {
    vcpus: usize = 1,
    is_shim_boot: bool = false,
    propagate_dev_mode: bool = false,
    custom_cmdline: ?[]const u8 = null,
    ip_autoconfig: ?[]const u8 = null,
};

fn isRfc1918Ipv4(ip: []const u8) bool {
    if (std.mem.startsWith(u8, ip, "10.")) return true;
    if (std.mem.startsWith(u8, ip, "192.168.")) return true;
    if (std.mem.startsWith(u8, ip, "172.")) {
        const rest = ip[4..];
        const dot = std.mem.indexOfScalar(u8, rest, '.') orelse return false;
        const oct2 = std.fmt.parseInt(u8, rest[0..dot], 10) catch return false;
        return oct2 >= 16 and oct2 <= 31;
    }
    return false;
}

/// Extracts up to two `:dns` suffixes (preferring local-subnet forwarders
/// before public resolvers) from `/etc/resolv.conf` content.
pub fn formatDnsSuffixFromResolv(
    allocator: std.mem.Allocator,
    resolv_content: []const u8,
) ![]u8 {
    var primary: ?[]const u8 = null;
    var secondary: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, resolv_content, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (!std.mem.startsWith(u8, line, "nameserver")) continue;
        const ip = std.mem.trim(u8, line["nameserver".len..], " \t");
        if (ip.len == 0 or std.mem.startsWith(u8, ip, "127.") or
            std.mem.indexOfScalar(u8, ip, ':') != null)
        {
            continue;
        }
        const is_local = isRfc1918Ipv4(ip);
        if (is_local and (primary == null or
            !std.mem.startsWith(u8, primary.?, "10.")))
        {
            if (primary) |prev| {
                if (!std.mem.eql(u8, prev, ip)) {
                    secondary = prev;
                }
            }
            primary = ip;
        } else if (primary == null) {
            primary = ip;
        } else if (secondary == null and !std.mem.eql(u8, primary.?, ip)) {
            secondary = ip;
        }
    }
    if (primary) |p| {
        if (secondary) |s| {
            return std.fmt.allocPrint(allocator, ":{s}:{s}", .{ p, s });
        }
        return std.fmt.allocPrint(allocator, ":{s}", .{p});
    }
    return allocator.dupe(u8, "");
}

/// Strips any `ipv6.disable=*` overrides from untrusted `--cmdline` so guest
/// kernels cannot re-enable IPv6 via `--cmdline ipv6.disable=0` (`DSX-041`).
fn stripIpv6DisableTokensAlloc(
    allocator: std.mem.Allocator,
    raw: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var it = std.mem.tokenizeAny(u8, raw, " \t\r\n");
    while (it.next()) |tok| {
        if (std.ascii.startsWithIgnoreCase(tok, "ipv6.disable=")) continue;
        if (out.items.len > 0) try out.append(allocator, ' ');
        try out.appendSlice(allocator, tok);
    }
    return out.toOwnedSlice(allocator);
}

pub fn formatBootargs(
    allocator: std.mem.Allocator,
    opts: BootargsOptions,
) ![]u8 {
    const base_vcpus: usize = @max(@as(usize, 1), opts.vcpus);
    const default_console = if (opts.is_shim_boot)
        "console=tty0 console=ttyS0,115200 earlycon=sbi"
    else
        DEFAULT_ELF_CONSOLE;

    if (opts.custom_cmdline) |custom| {
        const sanitized = try stripIpv6DisableTokensAlloc(allocator, custom);
        defer allocator.free(sanitized);
        if (sanitized.len > 0) {
            const has_con = std.mem.indexOf(u8, sanitized, "console=") != null;
            const has_cpus = std.mem.indexOf(u8, sanitized, "maxcpus=") != null;
            const add_rfs = !opts.is_shim_boot and
                std.mem.indexOf(u8, sanitized, "root=") == null and
                std.mem.indexOf(u8, sanitized, "rootfstype=") == null;
            const add_cma = !opts.is_shim_boot and
                std.mem.indexOf(u8, sanitized, "cma=") == null;
            const add_no4 = !opts.is_shim_boot and
                std.mem.indexOf(u8, sanitized, "no4lvl") == null;
            const add_dev = opts.propagate_dev_mode and !opts.is_shim_boot and
                std.mem.indexOf(u8, sanitized, "diosix.mode=") == null;
            const add_mods = opts.is_shim_boot and
                std.mem.indexOf(u8, sanitized, "modules=") == null;
            const add_ip = opts.is_shim_boot and opts.ip_autoconfig != null and
                opts.ip_autoconfig.?.len > 0 and
                std.mem.indexOf(u8, sanitized, "ip=") == null;
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            // GAP-052: prepend ipv6.disable=1 before any user `--` separator.
            try out.appendSlice(allocator, "ipv6.disable=1");
            if (!has_con) try out.print(allocator, " {s}", .{default_console});
            if (!has_cpus) try out.print(allocator, " maxcpus={d}", .{
                base_vcpus,
            });
            if (add_rfs) try out.appendSlice(allocator, " rootfstype=ramfs");
            if (add_cma) try out.appendSlice(allocator, " cma=0M");
            if (add_no4) try out.appendSlice(allocator, " no4lvl");
            if (add_mods) try out.print(allocator, " modules={s}", .{
                SHIM_DEFAULT_MODULES,
            });
            if (add_ip) try out.print(allocator, " ip={s}", .{
                opts.ip_autoconfig.?,
            });
            if (add_dev) try out.appendSlice(allocator, " diosix.mode=dev");
            try out.print(allocator, " {s}", .{sanitized});
            return out.toOwnedSlice(allocator);
        }
    }

    if (opts.is_shim_boot) {
        const ip_s = opts.ip_autoconfig orelse "";
        const pfx: []const u8 = if (ip_s.len > 0) " ip=" else "";
        return std.fmt.allocPrint(
            allocator,
            "{s} maxcpus={d} modules={s} ipv6.disable=1{s}{s}",
            .{ default_console, base_vcpus, SHIM_DEFAULT_MODULES, pfx, ip_s },
        );
    }
    const dev_sfx: []const u8 = if (opts.propagate_dev_mode)
        " diosix.mode=dev"
    else
        "";
    return std.fmt.allocPrint(
        allocator,
        "{s} rootfstype=ramfs cma=0M no4lvl maxcpus={d} " ++
            ELF_BOOTARGS_TAIL ++ "{s}",
        .{ default_console, base_vcpus, dev_sfx },
    );
}

test "vm/bootargs: DNS suffix extraction and shim vs ELF bootargs" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const merged = try formatBootargs(alloc, .{
        .vcpus = 2,
        .custom_cmdline = "root=/dev/vda rw",
    });
    defer alloc.free(merged);
    try t.expect(std.mem.indexOf(u8, merged, "root=/dev/vda rw") != null and
        std.mem.indexOf(u8, merged, "console=hvc0") != null and
        std.mem.indexOf(u8, merged, "ipv6.disable=1") != null);

    const dns = try formatDnsSuffixFromResolv(
        alloc,
        "nameserver 1.1.1.1\nnameserver 8.8.8.8\nnameserver 10.0.2.3\n",
    );
    defer alloc.free(dns);
    try t.expectEqualStrings(":10.0.2.3:1.1.1.1", dns);

    const ip_cfg = "10.0.3.2::10.0.3.1:255.255.255.0:w:eth0:off:1.1.1.1";
    const sa = try formatBootargs(alloc, .{
        .vcpus = 2,
        .is_shim_boot = true,
        .ip_autoconfig = ip_cfg,
    });
    defer alloc.free(sa);
    try t.expect(std.mem.indexOf(u8, sa, "console=ttyS0,115200") != null and
        std.mem.indexOf(u8, sa, "ip=10.0.3.2::10.0.3.1") != null and
        std.mem.indexOf(u8, sa, "ipv6.disable=1") != null);

    const max63: [63]u8 = @splat('a');
    const over64: [64]u8 = @splat('a');
    try t.expect(isValidRfc1123Hostname("clone-vm") and
        isValidRfc1123Hostname("a") and isValidRfc1123Hostname(&max63));
    for ([_][]const u8{
        &over64, "", "-flag", "--v", "t-", "a;b", "$(x)", "a.b", "a_b", "a b",
    }) |bad| try t.expect(!isValidRfc1123Hostname(bad));
    try t.expect(isValidIpv4("10.0.3.2") and isValidIpv4("255.255.255.255"));
    for ([_][]const u8{
        "", "10.0.3", "10.0.3.256", "010.0.3.2", "10..3.2", "10.0.3.2;id",
    }) |bad| try t.expect(!isValidIpv4(bad));
    try t.expect(isValidCloneId("deadbeef01020304") and
        !isValidCloneId("") and !isValidCloneId("dead;reboot"));
    try t.expect(isRfc1918Ipv4("172.16.0.1") and
        isRfc1918Ipv4("172.31.255.1") and !isRfc1918Ipv4("172.32.0.1") and
        !isRfc1918Ipv4("172.15.0.1"));

    // DSX-041 & GAP-052: ipv6.disable=1 before `--`, maxcpus & shim preserved.
    const locked = try formatBootargs(alloc, .{
        .vcpus = 2,
        .custom_cmdline = "console=ttyS0 root=/dev/vda ipv6.disable=0 -- x",
    });
    defer alloc.free(locked);
    try t.expect(std.mem.indexOf(u8, locked, "ipv6.disable=0") == null and
        std.mem.indexOf(u8, locked, "ipv6.disable=1").? <
            std.mem.indexOf(u8, locked, " -- ").? and
        std.mem.indexOf(u8, locked, "maxcpus=2") != null);
    const shim_c = try formatBootargs(alloc, .{
        .vcpus = 2,
        .is_shim_boot = true,
        .ip_autoconfig = ip_cfg,
        .custom_cmdline = "quiet",
    });
    defer alloc.free(shim_c);
    try t.expect(std.mem.indexOf(u8, shim_c, "modules=") != null and
        std.mem.indexOf(u8, shim_c, "ip=10.0.3.2") != null);
    const dev_elf = try formatBootargs(alloc, .{
        .vcpus = 1,
        .propagate_dev_mode = true,
        .custom_cmdline = "diosix.decoy=1",
    });
    defer alloc.free(dev_elf);
    try t.expect(std.mem.indexOf(u8, dev_elf, "rootfstype=ramfs") != null and
        std.mem.indexOf(u8, dev_elf, "cma=0M no4lvl") != null and
        std.mem.indexOf(u8, dev_elf, "diosix.mode=dev") != null);
}
