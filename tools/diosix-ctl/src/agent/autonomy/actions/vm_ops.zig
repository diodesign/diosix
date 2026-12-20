// Bounded Steward VM Spawn, Stop & Quarantine Hold Actions.
//
// Enforces pinned/verified local catalog images in `/var/lib/diosix/images/`
// (rejecting `/tmp/`, `/var/lib/diosix/agent/`, plaintext `http://` downloads,
// `--net wan`, `sudoer`/`root`, and `leaf=false` on LLM-initiated spawns,
// DSX-017).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../../api.zig");
const cfg_mod = @import("../../config.zig");
const charter = @import("../../../charter.zig");
const charter_ops = @import("../../../charter/ops.zig");
const common = @import("../../../common.zig");
const pkg_policy = @import("../../../pkg/policy.zig");
const skills = @import("../../skills.zig");
const sysconfig = @import("../../../sysconfig.zig");
const actions = @import("../actions.zig");
const capture = @import("../capture.zig");
const exec = @import("../exec.zig");
const prompt_mod = @import("../prompt.zig");

const resolveDoasPrefix = prompt_mod.resolveDoasPrefix;
const resolveDsxBin = sysconfig.resolveDsxBin;
const isSafeChildName = actions.isSafeChildName;
const isSafeBudgetToken = actions.isSafeBudgetToken;
const failRes = actions.failRes;
const okBoolRes = actions.okBoolRes;

const DEFAULT_IMAGE_BASENAME = "diosix-node.elf";

pub const ValidatedSpawnSpec = struct {
    image_basename: []const u8,
    ram: []const u8,
    net: []const u8,
};

/// Validates an autonomous LLM `spawn_vm` request strictly (DSX-017):
/// - `leaf` MUST be `true` and `delegate_stake` MUST be `false`.
/// - `mode` MUST be `""` or `"non-sudoer"` (rejects `sudoer`/`root`/`off`).
/// - `net` MUST be `""`, `"local"`, or `"none"` (rejects `wan`/`router`).
/// - `image` MUST be empty, a safe `.elf` basename, or the exact canonical
///   `/var/lib/diosix/images/<basename>.elf` path (rejects `/tmp/`,
///   `/var/lib/diosix/agent/`, `http://`, `https://`, `..`).
pub fn validateAutonomousSpawnSpec(
    a: actions.TaskActionJson,
) !ValidatedSpawnSpec {
    if (!isSafeChildName(a.name)) return error.InvalidVmName;
    if (!a.leaf) return error.NonLeafSpawnDenied;
    if (a.delegate_stake) return error.DelegateStakeDenied;
    if (a.ram_quota.len > 0 and !isSafeChildName(a.ram_quota)) {
        return error.InvalidRamQuota;
    }
    if (a.packages.len > 0 and
        !pkg_policy.isValidPkgListCsv(a.packages, false))
    {
        return error.InvalidPackages;
    }
    if (a.mode.len > 0 and !std.mem.eql(u8, a.mode, "non-sudoer")) {
        return error.PrivilegedModeDenied;
    }
    const net_mode: []const u8 = if (a.net.len == 0)
        "local"
    else if (std.mem.eql(u8, a.net, "local") or
        std.mem.eql(u8, a.net, "none"))
        a.net
    else
        return error.UnsafeNetModeDenied;

    const img_base = try extractAllowedCatalogImageBasename(a.image);
    const ram = if (a.ram.len > 0 and isSafeChildName(a.ram))
        a.ram
    else
        "192M";
    return .{ .image_basename = img_base, .ram = ram, .net = net_mode };
}

pub fn extractAllowedCatalogImageBasename(req_img: []const u8) ![]const u8 {
    if (req_img.len == 0) return DEFAULT_IMAGE_BASENAME;
    if (std.mem.startsWith(u8, req_img, "http://") or
        std.mem.startsWith(u8, req_img, "https://"))
    {
        return error.RemoteImageUrlDenied;
    }
    if (req_img[0] == '-' or std.mem.indexOf(u8, req_img, "..") != null) {
        return error.InvalidImagePath;
    }
    const img_pfx = sysconfig.DEFAULT_IMAGES_DIR ++ "/";
    const base = if (std.mem.startsWith(u8, req_img, img_pfx))
        req_img[img_pfx.len..]
    else if (std.mem.indexOfScalar(u8, req_img, '/') != null)
        return error.UnconfinedImagePath
    else
        req_img;
    if (!common.isSafeIdentifier(base) or !std.mem.endsWith(u8, base, ".elf")) {
        return error.InvalidImagePath;
    }
    return base;
}

/// Verifies that an image file under `images_dir` is a root-owned, non-group/
/// non-world-writable regular file (no symlinks) and, when `expected_sha384`
/// is provided, matches its SHA-384 digest cleanly.
pub fn verifyCatalogImageFile(
    images_dir: []const u8,
    basename: []const u8,
    expected_sha384_opt: ?[]const u8,
    require_root_owner: bool,
) !void {
    const dfd = try skills.openDirNoFollow(linux.AT.FDCWD, images_dir);
    defer _ = linux.close(dfd);
    var bbuf: [256]u8 = undefined;
    const bz = common.toPathZ(basename, &bbuf) orelse return error.PathTooLong;
    const rc = linux.openat(
        dfd,
        bz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const fd_s: isize = @bitCast(rc);
    if (fd_s < 0) {
        return if (linux.errno(rc) == .LOOP)
            error.SymlinkBlocked
        else
            error.ImageNotFound;
    }
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true },
        &st,
    ));
    if (sx < 0 or !st.mask.TYPE or !st.mask.MODE or !st.mask.UID) {
        return error.StatFailed;
    }
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) return error.NotRegularFile;
    if ((st.mode & 0o022) != 0) return error.InsecureImagePermissions;
    if (require_root_owner and st.uid != 0) return error.UntrustedImageOwner;
    if (st.size == 0 or st.size > common.MAX_ELF_FILE_SIZE) {
        return error.InvalidImageSize;
    }

    if (expected_sha384_opt) |exp_hex| {
        if (exp_hex.len != 96) return error.InvalidExpectedDigest;
        var hasher = std.crypto.hash.sha2.Sha384.init(.{});
        var chunk: [8192]u8 = undefined;
        while (true) {
            const rr: isize = @bitCast(linux.read(fd, &chunk, chunk.len));
            if (rr == -@as(isize, @backingInt(linux.E.INTR))) continue;
            if (rr < 0) return error.ReadFailed;
            if (rr == 0) break;
            hasher.update(chunk[0..@intCast(rr)]);
        }
        var digest: [48]u8 = undefined;
        hasher.final(&digest);
        var got_hex: [96]u8 = undefined;
        _ = common.bytesToHex(&digest, &got_hex);
        if (!std.ascii.eqlIgnoreCase(&got_hex, exp_hex)) {
            return error.ImageDigestMismatch;
        }
    }
}

fn findPinnedCharterImageDigestAlloc(
    allocator: std.mem.Allocator,
    basename: []const u8,
) ?[]u8 {
    const active = allocator.create(charter.ParsedCharter) catch return null;
    defer allocator.destroy(active);
    if (!charter_ops.loadActiveCharterFileInto(active)) return null;
    const key = allocator.print("images/{s}", .{basename}) catch return null;
    defer allocator.free(key);
    for (active.bundle_files[0..active.bundle_file_count]) |*entry| {
        if (std.mem.eql(u8, entry.path(), key)) {
            return allocator.dupe(u8, entry.hex()) catch null;
        }
    }
    return null;
}

pub fn runSpawnVm(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    a: actions.TaskActionJson,
) capture.ActionResult {
    _ = client;
    const spec = validateAutonomousSpawnSpec(a) catch |e| {
        return failRes(allocator, @errorName(e));
    };
    const pinned_hex = findPinnedCharterImageDigestAlloc(
        allocator,
        spec.image_basename,
    );
    defer if (pinned_hex) |h| allocator.free(h);
    verifyCatalogImageFile(
        sysconfig.DEFAULT_IMAGES_DIR,
        spec.image_basename,
        pinned_hex,
        !builtin.is_test,
    ) catch |e| {
        return failRes(allocator, @errorName(e));
    };

    const dsx_bin = resolveDsxBin();
    const img_z = allocator.printSentinel(
        "{s}/{s}",
        .{ sysconfig.DEFAULT_IMAGES_DIR, spec.image_basename },
        0,
    ) catch return failRes(allocator, "oom");
    defer allocator.free(img_z);
    const name_z = allocator.printSentinel("{s}", .{a.name}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(name_z);
    const ram_z = allocator.printSentinel("{s}", .{spec.ram}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(ram_z);
    const net_z = allocator.printSentinel("{s}", .{spec.net}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(net_z);
    const rq_z: ?[:0]u8 = if (a.ram_quota.len > 0)
        allocator.printSentinel("{s}", .{a.ram_quota}, 0) catch null
    else
        null;
    defer if (rq_z) |v| allocator.free(v);
    const vc_z: ?[:0]u8 = if (a.vcpus > 0 and a.vcpus <= 16)
        allocator.printSentinel("{d}", .{a.vcpus}, 0) catch null
    else
        null;
    defer if (vc_z) |v| allocator.free(v);
    const pkg_z: ?[:0]u8 = if (a.packages.len > 0)
        allocator.printSentinel("{s}", .{a.packages}, 0) catch null
    else
        null;
    defer if (pkg_z) |v| allocator.free(v);
    const tok_z: ?[:0]u8 = if (isSafeBudgetToken(a.tokens))
        allocator.printSentinel("{s}", .{a.tokens}, 0) catch null
    else
        null;
    defer if (tok_z) |v| allocator.free(v);
    const usd_z: ?[:0]u8 = if (isSafeBudgetToken(a.budget_usd))
        allocator.printSentinel("{s}", .{a.budget_usd}, 0) catch null
    else
        null;
    defer if (usd_z) |v| allocator.free(v);
    const tier_z: ?[:0]u8 = if (cfg_mod.parseThinkingLevel(a.max_thinking)) |l|
        allocator.printSentinel("{s}", .{@tagName(l)}, 0) catch null
    else
        null;
    defer if (tier_z) |v| allocator.free(v);

    var argv: [36:null]?[*:0]const u8 = @splat(null);
    var argc: usize = 0;
    if (resolveDoasPrefix()) |dp| {
        argv[argc] = dp;
        argc += 1;
    }
    const base_args = [_][*:0]const u8{
        dsx_bin.ptr,  "run",     img_z.ptr, "--name",       name_z.ptr,
        "--ram",      ram_z.ptr, "--leaf",  "--pcpu",       "10",
        "--no-stake", "--net",   net_z.ptr, "--agent-mode", "non-sudoer",
    };
    for (base_args) |ba| {
        argv[argc] = ba;
        argc += 1;
    }
    if (rq_z) |v| {
        argv[argc] = "--ram-quota";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (vc_z) |v| {
        argv[argc] = "--vcpus";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (pkg_z) |v| {
        argv[argc] = "--packages";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (tok_z) |v| {
        argv[argc] = "--tokens";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (usd_z) |v| {
        argv[argc] = "--budget-usd";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (tier_z) |v| {
        argv[argc] = "--max-thinking";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    return capture.spawnCapturedSubprocess(allocator, &argv, true);
}

pub fn runStopVm(
    allocator: std.mem.Allocator,
    a: actions.TaskActionJson,
) capture.ActionResult {
    const tgt = if (a.target.len > 0) a.target else a.name;
    if (!isSafeChildName(tgt)) return failRes(allocator, "invalid target");
    const reg_raw = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch |err| switch (err) {
        error.FileNotFound => return okBoolRes(allocator, true),
        else => return failRes(allocator, "registry read failed"),
    };
    defer common.unmapBinaryFile(reg_raw);
    const allowed = exec.isStopTargetPermitted(reg_raw, tgt) orelse
        return okBoolRes(allocator, true);
    if (!allowed) return failRes(allocator, "stop target denied");
    const dsx_bin = resolveDsxBin();
    const tgt_z = allocator.printSentinel("{s}", .{tgt}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(tgt_z);
    if (resolveDoasPrefix()) |dp| {
        const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
            dp, dsx_bin.ptr, "stop", tgt_z.ptr, null,
        };
        return capture.spawnCapturedSubprocess(allocator, argv, true);
    }
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        dsx_bin.ptr, "stop", tgt_z.ptr, null,
    };
    return capture.spawnCapturedSubprocess(allocator, argv, true);
}

pub fn isValidHoldMode(mode_s: []const u8) bool {
    return std.mem.eql(u8, mode_s, "jail") or
        std.mem.eql(u8, mode_s, "restricted");
}

pub fn isHoldPermittedForRegistry(
    reg_raw: []const u8,
    tgt: []const u8,
    mode_s: []const u8,
) bool {
    if (!isSafeChildName(tgt) or !isValidHoldMode(mode_s)) return false;
    const allowed = exec.isStopTargetPermitted(reg_raw, tgt) orelse
        return false;
    return allowed;
}

pub fn runHoldVm(
    allocator: std.mem.Allocator,
    a: actions.TaskActionJson,
) capture.ActionResult {
    const tgt = if (a.target.len > 0) a.target else a.name;
    if (!isSafeChildName(tgt)) return failRes(allocator, "invalid hold target");
    const mode_s = if (a.mode.len > 0) a.mode else "jail";
    if (!isValidHoldMode(mode_s)) {
        return failRes(allocator, "invalid hold mode");
    }

    const reg_raw = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return failRes(allocator, "registry missing");
    defer common.unmapBinaryFile(reg_raw);
    if (!isHoldPermittedForRegistry(reg_raw, tgt, mode_s)) {
        return failRes(allocator, "hold target denied");
    }

    const dsx_bin = resolveDsxBin();
    const tgt_z = allocator.printSentinel("{s}", .{tgt}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(tgt_z);
    const mode_z = allocator.printSentinel("{s}", .{mode_s}, 0) catch
        return failRes(allocator, "oom");
    defer allocator.free(mode_z);
    var argv: [8:null]?[*:0]const u8 = @splat(null);
    var argc: usize = 0;
    if (resolveDoasPrefix()) |dp| {
        argv[argc] = dp;
        argc += 1;
    }
    argv[argc] = dsx_bin.ptr;
    argv[argc + 1] = "agent";
    argv[argc + 2] = "hold";
    argv[argc + 3] = tgt_z.ptr;
    argv[argc + 4] = "--mode";
    argv[argc + 5] = mode_z.ptr;
    argv[argc + 6] = "--json";
    return capture.spawnCapturedSubprocess(allocator, &argv, true);
}

test "agent/autonomy/actions/vm_ops: DSX-017 spawn & image verification" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    // DSX-017: reject arbitrary ELF paths, agent-writable staging, HTTP URLs,
    // wan, sudoer/root, non-leaf, and delegate_stake.
    try t.expectError(
        error.UnconfinedImagePath,
        validateAutonomousSpawnSpec(.{ .name = "w1", .image = "/tmp/x.elf" }),
    );
    try t.expectError(
        error.UnconfinedImagePath,
        validateAutonomousSpawnSpec(.{
            .name = "w1",
            .image = "/var/lib/diosix/agent/diosix-node.elf",
        }),
    );
    try t.expectError(
        error.RemoteImageUrlDenied,
        validateAutonomousSpawnSpec(.{
            .name = "w1",
            .image = "http://10.0.3.1:8080/v1/images/diosix-node.elf",
        }),
    );
    try t.expectError(
        error.UnsafeNetModeDenied,
        validateAutonomousSpawnSpec(.{ .name = "w1", .net = "wan" }),
    );
    try t.expectError(
        error.PrivilegedModeDenied,
        validateAutonomousSpawnSpec(.{ .name = "w1", .mode = "sudoer" }),
    );
    try t.expectError(
        error.PrivilegedModeDenied,
        validateAutonomousSpawnSpec(.{ .name = "w1", .mode = "root" }),
    );
    try t.expectError(
        error.NonLeafSpawnDenied,
        validateAutonomousSpawnSpec(.{ .name = "w1", .leaf = false }),
    );
    try t.expectError(
        error.DelegateStakeDenied,
        validateAutonomousSpawnSpec(.{ .name = "w1", .delegate_stake = true }),
    );

    const ok_s = try validateAutonomousSpawnSpec(.{
        .name = "kv-1",
        .image = "diosix-node.elf",
        .leaf = true,
        .mode = "non-sudoer",
        .net = "local",
    });
    try t.expectEqualStrings("diosix-node.elf", ok_s.image_basename);
    try t.expectEqualStrings("local", ok_s.net);

    // Verify SHA-384 digest + symlink rejection on catalog image.
    const td = ".zig-cache/test-vmops-img";
    common.ensureDirRecursive(td);
    defer @import("../../../charter/bundle/reader.zig").unlinkTree(td);
    const payload = "\x7fELF-test-kernel";
    try common.writeFileWithMode(td ++ "/ok.elf", payload, 0o644);
    var hex: [96]u8 = undefined;
    _ = common.sha384Hex(payload, &hex);
    try verifyCatalogImageFile(td, "ok.elf", &hex, false);
    hex[0] = if (hex[0] == '0') '1' else '0';
    try t.expectError(
        error.ImageDigestMismatch,
        verifyCatalogImageFile(td, "ok.elf", &hex, false),
    );
    _ = linux.symlink(td ++ "/ok.elf", td ++ "/sym.elf");
    try t.expectError(
        error.SymlinkBlocked,
        verifyCatalogImageFile(td, "sym.elf", null, false),
    );

    const reg =
        \\[[guest]]
        \\cid = 2
        \\name = "edge-web"
        \\status = "running"
        \\confidential = false
        \\[[guest]]
        \\cid = 3
        \\name = "vault"
        \\status = "running"
        \\confidential = true
    ;
    try t.expect(isHoldPermittedForRegistry(reg, "edge-web", "jail"));
    try t.expect(!isHoldPermittedForRegistry(reg, "vault", "jail"));
}
