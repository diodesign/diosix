// Diosix Hypervisor Guest Management CLI — Guest VM Restart (dsx restart).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const manifest = @import("../manifest.zig");
const vm = @import("../vm.zig");
const vm_run = @import("run.zig");
const owned = @import("owned.zig");

const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const GUEST_REGISTRY_PATH = common.GUEST_REGISTRY_PATH;
const TargetAlias = common.TargetAlias;
const OwnedStrings = owned.OwnedStrings;
const OOM_MSG = owned.OOM_MSG;

/// Argument slots for the relaunch including security, net, and LLM flags.
const MAX_RESTART_ARGS: usize = 36;

const printStr = common.printStr;
const parseCid = common.parseCid;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;
const matchTarget = common.matchTarget;

/// A guest's registry and live manifest policy fields kept across stop/run.
const SavedGuest = struct {
    cid: usize = 0,
    name: []const u8,
    image: []const u8 = "",
    vcpus: usize,
    ram: []const u8,
    disk: []const u8 = "",
    cdrom: []const u8 = "",
    ip: []const u8 = "",
    trusted: bool = false,
    confidential: bool = false,
    steward: bool = false,
    standby_root: bool = false,
    leaf: bool = false,
    net_mode: []const u8 = "",
    upstream_cid: usize = 0,
    pkg_allow: []const u8 = "",
    pkg_deny: []const u8 = "",
    llm_max_tokens: []const u8 = "",
    llm_max_cost_micros: []const u8 = "",
    llm_max_thinking: []const u8 = "",
    llm_rpm: []const u8 = "",
    llm_tpm: []const u8 = "",
    agent_mode: []const u8 = "",
};

/// An option that is only passed to the relaunch when its value is set.
const OptionalArg = struct {
    flag: [*:0]const u8,
    value: []const u8,
};

fn parseHeaderVal(line: []const u8, pfx: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, line, pfx)) return null;
    const v = common.trimWhitespace(line[pfx.len..]);
    return if (v.len > 0) v else null;
}

/// Copies registry and live manifest policy fields into `strings`.
fn captureGuest(
    strings: *OwnedStrings,
    client: *api.DiosixClient,
    entry: common.GuestRegistryEntry,
) !SavedGuest {
    var saved = SavedGuest{
        .cid = entry.cid,
        .name = try strings.dupe(entry.name),
        .image = try strings.dupe(entry.image),
        .vcpus = entry.vcpus,
        .ram = try strings.dupe(entry.ram),
        .disk = try strings.dupe(entry.disk),
        .cdrom = try strings.dupe(entry.cdrom),
        .ip = try strings.dupe(entry.ip),
        .trusted = std.mem.eql(u8, entry.trust, "trusted"),
        .confidential = entry.confidential,
        .steward = entry.steward,
        .standby_root = entry.standby_root,
        .leaf = entry.leaf,
        .net_mode = try strings.dupe(entry.net_mode),
        .upstream_cid = entry.upstream_cid,
    };

    const alloc = std.heap.page_allocator;
    const mbuf = try alloc.alloc(u8, MAX_MANIFEST_SIZE);
    defer alloc.free(mbuf);
    if (client.getManifest(entry.cid, mbuf)) |mlen| {
        var it = std.mem.splitScalar(u8, mbuf[0..mlen], '\n');
        while (it.next()) |raw| {
            const line = common.trimWhitespace(raw);
            if (parseHeaderVal(line, "# diosix-net-upstream-cid:")) |v| {
                saved.upstream_cid = std.fmt.parseInt(usize, v, 10) catch
                    saved.upstream_cid;
            } else if (parseHeaderVal(line, "# diosix-pkg-allow:")) |v| {
                saved.pkg_allow = try strings.dupe(v);
            } else if (parseHeaderVal(line, "# diosix-pkg-deny:")) |v| {
                saved.pkg_deny = try strings.dupe(v);
            } else if (parseHeaderVal(line, "# diosix-llm-max-tokens:")) |v| {
                saved.llm_max_tokens = try strings.dupe(v);
            } else if (parseHeaderVal(
                line,
                "# diosix-llm-max-cost-micros:",
            )) |v| {
                saved.llm_max_cost_micros = try strings.dupe(v);
            } else if (parseHeaderVal(
                line,
                "# diosix-llm-max-thinking:",
            )) |v| {
                saved.llm_max_thinking = try strings.dupe(v);
            } else if (parseHeaderVal(line, "# diosix-llm-rpm:")) |v| {
                saved.llm_rpm = try strings.dupe(v);
            } else if (parseHeaderVal(line, "# diosix-llm-tpm:")) |v| {
                saved.llm_tpm = try strings.dupe(v);
            } else if (parseHeaderVal(line, "# diosix-agent-mode:")) |v| {
                saved.agent_mode = try strings.dupe(v);
            } else if (parseHeaderVal(line, "# diosix-leaf:")) |v| {
                if (std.mem.eql(u8, v, "true")) saved.leaf = true;
            }
        }
    } else |_| {}
    return saved;
}

fn findNewCidByName(name: []const u8) ?usize {
    const content = readBinaryFile(
        GUEST_REGISTRY_PATH,
        MAX_MANIFEST_SIZE,
    ) catch return null;
    defer unmapBinaryFile(content);
    var iter = common.GuestRegistryIter.init(content);
    while (iter.next()) |e| {
        if (std.mem.eql(u8, e.name, name)) return e.cid;
    }
    return null;
}

pub fn cmdRestart(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    const exe_name = common.getExeName();
    const sys_cfg = common.loadRuntimeSystemConfig();
    if (args.len == 0) {
        common.printFmt("Usage: {s} restart <name|cid>\n", .{exe_name});
        return;
    }
    const target_str = std.mem.span(args[0]);
    if (std.meta.stringToEnum(TargetAlias, target_str)) |alias| {
        if (alias == .parent or alias == .@"0") {
            printStr("Error: Cannot restart parent VM (CID 0).\n");
            return;
        }
    }

    const target_cid = parseCid(target_str) catch 0;
    var strings = OwnedStrings.init(std.heap.page_allocator);
    defer strings.deinit();
    var saved: SavedGuest = .{
        .name = target_str,
        .vcpus = sys_cfg.default_vcpus,
        .ram = sys_cfg.defaultRam(),
    };
    var found = false;

    if (readBinaryFile(
        GUEST_REGISTRY_PATH,
        MAX_MANIFEST_SIZE,
    )) |content| {
        defer unmapBinaryFile(content);
        var iter = common.GuestRegistryIter.init(content);
        while (iter.next()) |entry| {
            if (matchTarget(target_str, target_cid, entry.cid, entry.name)) {
                saved = captureGuest(&strings, client, entry) catch {
                    printStr(OOM_MSG);
                    return;
                };
                found = true;
                break;
            }
        }
    } else |_| {}

    if (!found) {
        common.printFmt(
            "Error: Child VM '{s}' is not registered; refusing restart.\n",
            .{target_str},
        );
        return;
    }

    const stopped = try vm.cmdStop(client, args);
    if (!stopped) return;
    printStr("Restarting guest VM...\n");

    const img_str: [*:0]const u8 = if (saved.image.len > 0) blk: {
        const z_img = strings.dupe(saved.image) catch {
            printStr(OOM_MSG);
            return;
        };
        break :blk z_img.ptr;
    } else if (saved.disk.len > 0 or saved.cdrom.len > 0)
        "guest-shim"
    else
        "default";

    const z_name = strings.dupe(saved.name) catch {
        printStr(OOM_MSG);
        return;
    };
    const z_vcpus = strings.print("{d}", .{saved.vcpus}) catch {
        printStr(OOM_MSG);
        return;
    };
    const z_ram = strings.dupe(saved.ram) catch {
        printStr(OOM_MSG);
        return;
    };
    const up_str = if (saved.upstream_cid >= common.CID_FIRST_CHILD)
        (strings.print("{d}", .{saved.upstream_cid}) catch {
            printStr(OOM_MSG);
            return;
        })
    else
        "";

    var run_args: [MAX_RESTART_ARGS][*:0]const u8 = undefined;
    var argc: usize = 0;
    run_args[argc] = img_str;
    argc += 1;
    run_args[argc] = "--name";
    argc += 1;
    run_args[argc] = z_name.ptr;
    argc += 1;
    run_args[argc] = "--vcpus";
    argc += 1;
    run_args[argc] = z_vcpus.ptr;
    argc += 1;
    run_args[argc] = "--ram";
    argc += 1;
    run_args[argc] = z_ram.ptr;
    argc += 1;
    const optional_args = [_]OptionalArg{
        .{ .flag = "--disk", .value = saved.disk },
        .{ .flag = "--cdrom", .value = saved.cdrom },
        .{ .flag = "--ip", .value = saved.ip },
        .{ .flag = "--net", .value = saved.net_mode },
        .{ .flag = "--net-via", .value = up_str },
        .{ .flag = "--packages", .value = saved.pkg_allow },
        .{ .flag = "--tokens", .value = saved.llm_max_tokens },
        .{ .flag = "--max-thinking", .value = saved.llm_max_thinking },
        .{ .flag = "--agent-mode", .value = saved.agent_mode },
    };
    for (optional_args) |opt| {
        if (opt.value.len == 0) continue;
        const z_value = strings.dupe(opt.value) catch {
            printStr(OOM_MSG);
            return;
        };
        run_args[argc] = opt.flag;
        argc += 1;
        run_args[argc] = z_value.ptr;
        argc += 1;
    }
    run_args[argc] = if (saved.trusted) "--trusted" else "--untrusted";
    argc += 1;
    if (saved.confidential) {
        run_args[argc] = "--confidential";
        argc += 1;
    }
    if (saved.steward) {
        run_args[argc] = "--steward";
        argc += 1;
    }
    if (saved.standby_root) {
        run_args[argc] = "--standby-root";
        argc += 1;
    }
    if (saved.leaf) {
        run_args[argc] = "--leaf";
        argc += 1;
    }

    try vm_run.cmdRun(client, run_args[0..argc]);

    if (findNewCidByName(saved.name)) |new_cid| {
        var extra: [4]manifest.HeaderUpdate = undefined;
        var ecnt: usize = 0;
        if (saved.pkg_deny.len > 0) {
            extra[ecnt] = .{
                .prefix = "# diosix-pkg-deny:",
                .value = saved.pkg_deny,
            };
            ecnt += 1;
        }
        if (saved.llm_max_cost_micros.len > 0) {
            extra[ecnt] = .{
                .prefix = "# diosix-llm-max-cost-micros:",
                .value = saved.llm_max_cost_micros,
            };
            ecnt += 1;
        }
        if (saved.llm_rpm.len > 0) {
            extra[ecnt] = .{
                .prefix = "# diosix-llm-rpm:",
                .value = saved.llm_rpm,
            };
            ecnt += 1;
        }
        if (saved.llm_tpm.len > 0) {
            extra[ecnt] = .{
                .prefix = "# diosix-llm-tpm:",
                .value = saved.llm_tpm,
            };
            ecnt += 1;
        }
        if (ecnt > 0) {
            manifest.upsertManifestHeaders(
                std.heap.page_allocator,
                client,
                new_cid,
                extra[0..ecnt],
            ) catch {};
        }
    }
}

test "vm/restart: TargetAlias enum matches parent and 0" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        TargetAlias.parent,
        std.meta.stringToEnum(TargetAlias, "parent").?,
    );
}

test "vm/restart: captureGuest keeps long registry fields intact" {
    var strings = OwnedStrings.init(std.testing.allocator);
    defer strings.deinit();
    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };

    const long_disk: [common.MAX_PATH_LEN + 1]u8 = @splat('d');
    const saved = try captureGuest(&strings, &client, .{
        .cid = 2,
        .name = "a-guest-name-longer-than-the-old-64-byte-name-buffer-xxxx",
        .disk = &long_disk,
        .trust = "trusted",
        .confidential = true,
        .steward = true,
        .standby_root = true,
        .leaf = true,
        .net_mode = "none",
        .upstream_cid = 3,
    });
    try std.testing.expectEqualStrings(&long_disk, saved.disk);
    try std.testing.expectEqualStrings("256 MB", saved.ram);
    try std.testing.expect(saved.trusted);
    try std.testing.expect(saved.confidential);
    try std.testing.expect(saved.steward);
    try std.testing.expect(saved.standby_root);
    try std.testing.expectEqual(@as(usize, 3), saved.upstream_cid);
    try std.testing.expect(saved.leaf);
    try std.testing.expectEqualStrings("none", saved.net_mode);
    try std.testing.expectEqual(@as(usize, 0), saved.ip.len);
}
