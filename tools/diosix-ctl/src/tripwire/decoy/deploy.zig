// Router-Chained Decoy VM Provisioning (`dsx tripwire decoy deploy`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const capture = @import("../../agent/autonomy/capture.zig");
const common = @import("../../common.zig");
const registry = @import("../../registry.zig");
const sysconfig = @import("../../sysconfig.zig");
const policy = @import("policy.zig");

const DECOY_LOCK_PATH = policy.DECOY_LOCK_PATH;

pub fn isSafeDecoyImage(s: []const u8) bool {
    if (s.len == 0 or s.len > 128 or s[0] == '-') return false;
    if (std.mem.indexOf(u8, s, "..") != null) return false;
    for (s) |c| {
        if (c <= 0x20 or c >= 0x7f) return false;
    }
    return true;
}

pub fn cmdDeployDecoy(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_out: bool,
) void {
    cmdDeployDecoyImpl(allocator, args, json_out) catch common.failExit();
}

fn cmdDeployDecoyImpl(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_out: bool,
) !void {
    const DeployFlag = enum {
        @"--name",
        @"--ram",
        @"--image",
        @"--json",
        @"-j",
    };
    var name: []const u8 = "decoy-gw";
    var ram: []const u8 = "128M";
    var image: []const u8 = "diosix-node";
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const fl = std.meta.stringToEnum(DeployFlag, s) orelse {
            common.printFmt("tripwire decoy: unknown flag '{s}'\n", .{s});
            return error.InvalidArg;
        };
        if (fl == .@"--json" or fl == .@"-j") continue;
        if (i + 1 >= args.len) {
            common.printFmt("tripwire decoy: '{s}' requires a value\n", .{s});
            return error.InvalidArg;
        }
        i += 1;
        const v = std.mem.span(args[i]);
        switch (fl) {
            .@"--name" => name = v,
            .@"--ram" => ram = v,
            .@"--image" => image = v,
            else => {},
        }
    }
    if (!common.isSafeIdentifier(name)) {
        common.printStr("tripwire decoy: invalid decoy VM name\n");
        return error.InvalidArg;
    }
    if (!isSafeDecoyImage(image) or ram.len == 0 or ram[0] == '-' or
        common.parseMemorySizeMb(ram) == 0)
    {
        common.printStr("tripwire decoy: invalid --image or --ram argument\n");
        return error.InvalidArg;
    }

    const img_z = try allocator.printSentinel("{s}", .{image}, 0);
    defer allocator.free(img_z);
    const name_z = try allocator.printSentinel("{s}", .{name}, 0);
    defer allocator.free(name_z);
    const ram_z = try allocator.printSentinel("{s}", .{ram}, 0);
    defer allocator.free(ram_z);

    const dsx_bin = sysconfig.resolveDsxBin().ptr;
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        dsx_bin,          "run",     img_z.ptr, "--name", name_z.ptr,
        "--ram",          ram_z.ptr, "--net",   "router", "--cmdline",
        "diosix.decoy=1", null,
    };
    var res = capture.spawnCapturedSubprocess(allocator, argv, false);
    defer res.deinit(allocator);
    if (!res.ok) {
        common.printFmt("tripwire decoy deploy failed (rc={d}): {s}{s}\n", .{
            res.exit_code, res.stdout, res.stderr,
        });
        return error.DeployFailed;
    }

    var cid: usize = 0;
    var ip_buf: [32]u8 = @splat(0);
    var ip_len: usize = 0;
    if (common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |reg| {
        defer common.unmapBinaryFile(reg);
        var it = registry.GuestRegistryIter.init(reg);
        while (it.next()) |e| {
            if (std.mem.eql(u8, e.name, name) and
                !std.mem.eql(u8, e.status, "stopped"))
            {
                cid = e.cid;
                common.setFixedBuf(&ip_buf, &ip_len, e.ip);
            }
        }
    } else |_| {}

    if (cid < common.CID_FIRST_CHILD) {
        common.printFmt(
            "tripwire decoy deploy: VM '{s}' not found running in registry\n",
            .{name},
        );
        return error.DecoyRegistrationFailed;
    }

    common.ensureParentDir(DECOY_LOCK_PATH);
    var lk = common.FileLock.acquireExclusive(DECOY_LOCK_PATH) catch null;
    defer if (lk) |*l| l.release();
    try policy.registerDecoyAtPath(
        allocator,
        sysconfig.TRIPWIRE_DECOYS_PATH,
        cid,
        name,
    );
    if (ip_len == 0) {
        const fb = std.fmt.bufPrint(&ip_buf, "10.0.3.{d}", .{cid}) catch "";
        ip_len = fb.len;
    }

    const ip_s = if (ip_len > 0) ip_buf[0..ip_len] else "10.0.3.2";
    if (json_out) {
        const n_e = try common.escapeJsonAlloc(allocator, name);
        defer allocator.free(n_e);
        const i_e = try common.escapeJsonAlloc(allocator, ip_s);
        defer allocator.free(i_e);
        common.printFmt(
            "{{\"ok\":true,\"cid\":{d},\"name\":\"{s}\",\"net\":\"router\"," ++
                "\"ip\":\"{s}\",\"ports\":[2222,6379,8088]}}\n",
            .{ cid, n_e, i_e },
        );
    } else {
        common.printFmt(
            "✓ Deployed router-chained decoy VM '{s}' (CID {d}, ip={s})\n",
            .{ name, cid, ip_s },
        );
    }
}

test "tripwire/decoy/deploy: validates decoy image identifiers" {
    std.testing.refAllDecls(@This());
    try std.testing.expect(!isSafeDecoyImage("--evil"));
    try std.testing.expect(!isSafeDecoyImage("../escape"));
    try std.testing.expect(isSafeDecoyImage("diosix-node"));
}
