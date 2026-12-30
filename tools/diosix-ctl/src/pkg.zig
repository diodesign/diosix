// Diosix Hierarchical Alpine APK Package Manager & Proxy CLI (`dsx pkg`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("api.zig");
const common = @import("common.zig");
const net_http = @import("net/http.zig");
const sysconfig = @import("sysconfig.zig");
const pkg_acl = @import("pkg/acl.zig");
const pkg_index = @import("pkg/index.zig");
const pkg_policy = @import("pkg/policy.zig");
const pkg_server = @import("pkg/server.zig");
const restart_state = @import("vm/restart/state.zig");

pub const policy = pkg_policy;
pub const index = pkg_index;
pub const server = pkg_server;
pub const repo_mod = @import("pkg/repo.zig");
pub const install = @import("pkg/install.zig");
pub const mission = @import("pkg/mission.zig");
pub const verify = @import("pkg/verify.zig");
pub const resolveChildTargetCid = pkg_acl.resolveChildTargetCid;

const PkgSubcmd = enum {
    status,
    policy,
    allow,
    deny,
    sync,
    serve,
    help,
    @"--help",
    @"-h",
};

const ServeOption = enum {
    @"--port",
    @"-p",
    @"--daemon",
    @"-d",
    @"--branch",
    @"--repo",
    @"--arch",
    @"--json",
    @"-j",
};

fn countApkFiles(dir_path: []const u8) usize {
    var reader = common.DirReader.open(dir_path) orelse return 0;
    defer reader.close();
    var count: usize = 0;
    while (reader.nextName()) |dname| {
        if (std.mem.endsWith(u8, dname, ".apk")) count += 1;
    }
    return count;
}

fn printPkgUsage() void {
    const exe = common.getExeName();
    common.printFmt(
        \\Usage:
        \\  {s} pkg status [--json]              Show APK proxy & ceiling state
        \\  {s} pkg policy [<vm|cid|self>] [--json]
        \\                                      Show effective allow/deny policy
        \\  {s} pkg allow <vm|cid> <*|none|csv> Set child APK allowlist
        \\  {s} pkg deny <vm|cid> <none|csv>    Set child APK denylist
        \\  {s} pkg sync [--branch B] [--repo R] Refresh APKINDEX from upstream
        \\  {s} pkg serve [--port P] [--daemon] Run attenuating APK HTTP proxy
        \\
    , .{ exe, exe, exe, exe, exe, exe });
}

fn cmdStatus(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_flag: bool,
) void {
    const pid = net_http.isPidFileRunning(sysconfig.PKG_PROXY_PID_PATH);
    const has_parent = net_http.isHasParent(client);
    var pol = pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        common.CID_SELF,
    ) catch pkg_policy.PkgPolicy{};
    defer pol.deinit(allocator);

    const allow_s = pkg_policy.formatPolicyAllowValue(allocator, &pol) catch
        return;
    defer allocator.free(allow_s);
    const deny_s = pkg_policy.formatCsv(
        allocator,
        pol.deny.items,
        "none",
    ) catch return;
    defer allocator.free(deny_s);

    const seed_main = sysconfig.DEFAULT_APK_SEED_DIR ++ "/" ++
        sysconfig.DEFAULT_APK_BRANCH ++ "/main/riscv64";
    const seed_comm = sysconfig.DEFAULT_APK_SEED_DIR ++ "/" ++
        sysconfig.DEFAULT_APK_BRANCH ++ "/community/riscv64";
    const cache_main = sysconfig.DEFAULT_PKG_CACHE_DIR ++ "/" ++
        sysconfig.DEFAULT_APK_BRANCH ++ "/main/riscv64";
    const cache_comm = sysconfig.DEFAULT_PKG_CACHE_DIR ++ "/" ++
        sysconfig.DEFAULT_APK_BRANCH ++ "/community/riscv64";
    const seed_cnt = countApkFiles(seed_main) + countApkFiles(seed_comm);
    const cache_cnt = countApkFiles(cache_main) + countApkFiles(cache_comm);
    const upstream = if (has_parent)
        "http://diosix-parent:8080"
    else
        sysconfig.ALPINE_CDN_BASE_URL;

    if (json_flag) {
        const ae = common.escapeJsonAlloc(allocator, allow_s) catch return;
        defer allocator.free(ae);
        const de = common.escapeJsonAlloc(allocator, deny_s) catch return;
        defer allocator.free(de);
        common.printFmt(
            "{{\"running\":{},\"pid\":{d},\"port\":{d}," ++
                "\"upstream\":\"{s}\",\"seed_apks\":{d}," ++
                "\"cached_apks\":{d},\"allow\":\"{s}\",\"deny\":\"{s}\"}}\n",
            .{
                pid != null,
                pid orelse 0,
                sysconfig.DEFAULT_PKG_PORT,
                upstream,
                seed_cnt,
                cache_cnt,
                ae,
                de,
            },
        );
        return;
    }
    common.printFmt("APK proxy daemon : {s}", .{
        if (pid != null) "running" else "stopped",
    });
    if (pid) |p| common.printFmt(" (pid {d})", .{p});
    common.printFmt(
        "\nListen port      : {d}\n" ++
            "Upstream source  : {s}\n" ++
            "Seed / Cache APKs: {d} / {d}\n" ++
            "Self allow       : {s}\n" ++
            "Self deny        : {s}\n",
        .{
            sysconfig.DEFAULT_PKG_PORT,
            upstream,
            seed_cnt,
            cache_cnt,
            allow_s,
            deny_s,
        },
    );
}

fn cmdPolicy(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    initial_json: bool,
) !void {
    var target: []const u8 = "self";
    var json_flag = initial_json;
    for (args[1..]) |raw| {
        const s = std.mem.span(raw);
        if (common.isJsonFlag(s)) {
            json_flag = true;
        } else if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.PkgCliFailed;
        } else {
            target = s;
        }
    }
    const cid: usize = if (std.mem.eql(u8, target, "self") or
        std.mem.eql(u8, target, "1"))
        common.CID_SELF
    else
        resolveChildTargetCid(target) orelse {
            common.printFmt("Error: Unknown VM '{s}'.\n", .{target});
            return error.PkgCliFailed;
        };

    var pol = pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        cid,
    ) catch |err| {
        common.printApiError("Read package policy", err);
        return error.PkgCliFailed;
    };
    defer pol.deinit(allocator);
    const allow_s = try pkg_policy.formatPolicyAllowValue(allocator, &pol);
    defer allocator.free(allow_s);
    const deny_s = try pkg_policy.formatCsv(allocator, pol.deny.items, "none");
    defer allocator.free(deny_s);

    if (json_flag) {
        const ae = try common.escapeJsonAlloc(allocator, allow_s);
        defer allocator.free(ae);
        const de = try common.escapeJsonAlloc(allocator, deny_s);
        defer allocator.free(de);
        common.printFmt(
            "{{\"cid\":{d},\"allow\":\"{s}\",\"deny\":\"{s}\"}}\n",
            .{ cid, ae, de },
        );
        return;
    }
    common.printFmt("CID {d} allow: {s}\nCID {d} deny : {s}\n", .{
        cid, allow_s, cid, deny_s,
    });
}

pub fn cmdPkg(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    cmdPkgImpl(client, args) catch |err| {
        if (err == error.PkgCliFailed) return common.failExit();
        return err;
    };
}

fn cmdPkgImpl(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    if (args.len == 0) return printPkgUsage();
    const allocator = std.heap.page_allocator;
    const sub_raw = std.mem.span(args[0]);
    const sub = std.meta.stringToEnum(PkgSubcmd, sub_raw) orelse {
        common.printFmt("Error: Unknown pkg subcommand '{s}'.\n", .{sub_raw});
        printPkgUsage();
        return error.PkgCliFailed;
    };

    var json_flag = false;
    var port: u16 = sysconfig.DEFAULT_PKG_PORT;
    var daemon = false;
    var branch: []const u8 = sysconfig.DEFAULT_APK_BRANCH;
    var repo: []const u8 = sysconfig.DEFAULT_APK_REPO;
    var arch: []const u8 = "riscv64";

    if (sub == .status or sub == .sync or sub == .serve) {
        var i: usize = 1;
        while (i < args.len) : (i += 1) {
            const s = std.mem.span(args[i]);
            const opt = std.meta.stringToEnum(ServeOption, s) orelse {
                common.printFmt("Error: Unknown pkg option '{s}'.\n", .{s});
                return error.PkgCliFailed;
            };
            switch (opt) {
                .@"--json", .@"-j" => json_flag = true,
                .@"--daemon", .@"-d" => daemon = true,
                .@"--port", .@"-p" => {
                    if (i + 1 >= args.len) {
                        common.printStr("Error: '--port' requires a port.\n");
                        return error.PkgCliFailed;
                    }
                    i += 1;
                    const pv = std.fmt.parseInt(
                        u16,
                        std.mem.span(args[i]),
                        10,
                    ) catch 0;
                    if (pv == 0) {
                        common.printStr("Error: Invalid '--port' value.\n");
                        return error.PkgCliFailed;
                    }
                    port = pv;
                },
                .@"--branch", .@"--repo", .@"--arch" => {
                    if (i + 1 >= args.len) {
                        common.printFmt("Error: '{s}' requires a value.\n", .{
                            s,
                        });
                        return error.PkgCliFailed;
                    }
                    i += 1;
                    const v = std.mem.span(args[i]);
                    switch (opt) {
                        .@"--branch" => branch = v,
                        .@"--repo" => repo = v,
                        .@"--arch" => arch = v,
                        else => unreachable,
                    }
                },
            }
        }
    }

    switch (sub) {
        .status => cmdStatus(allocator, client, json_flag),
        .policy => try cmdPolicy(allocator, client, args, json_flag),
        .allow => try pkg_acl.cmdAllow(allocator, client, args),
        .deny => try pkg_acl.cmdDeny(allocator, client, args),
        .sync => {
            const rp = pkg_server.RepoPath{
                .branch = branch,
                .repo = repo,
                .arch = arch,
                .file = "APKINDEX.tar.gz",
            };
            const p = pkg_server.ensureRepoArtifact(
                allocator,
                client,
                rp,
                true,
                port,
            ) catch |err| {
                common.printApiError("Sync APKINDEX", err);
                return error.PkgCliFailed;
            };
            defer allocator.free(p);
            common.printFmt("✓ Synced APKINDEX to {s}\n", .{p});
        },
        .serve => pkg_server.runServer(client, port, daemon) catch |err| {
            common.printApiError("Start APK proxy", err);
            return error.PkgCliFailed;
        },
        .help, .@"--help", .@"-h" => printPkgUsage(),
    }
}

test "pkg: submodule declarations compile cleanly" {
    std.testing.refAllDecls(@This());
    _ = pkg_acl;
    _ = policy;
    _ = index;
    _ = server;
    const t = std.testing;
    const sp = "/tmp/diosix-test-pkg-sidecar.toml";
    _ = linux.unlink(sp);
    defer _ = linux.unlink(sp);
    try restart_state.patchSidecarAtPath(
        t.allocator,
        sp,
        .{ .pkg_allow = "curl,jq", .pkg_deny = "nmap" },
    );
    try restart_state.patchSidecarAtPath(
        t.allocator,
        sp,
        .{ .pkg_deny = "nmap,socat" },
    );
    const raw = try common.readBinaryFile(sp, 4096);
    defer common.unmapBinaryFile(raw);
    try t.expect(std.mem.indexOf(u8, raw, "pkg_allow = curl,jq\n") != null);
    try t.expect(std.mem.indexOf(u8, raw, "pkg_deny = nmap,socat\n") != null);
}
