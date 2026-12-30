// Diosix VM State Checkpoints & Snapshots (/var/lib/diosix/snapshots).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("api.zig");
const common = @import("common.zig");
const sysconfig = @import("sysconfig.zig");
const disk = @import("storage/disk.zig");
pub const restore = @import("snapshot/restore.zig");
pub const snap_auth = @import("snapshot/auth.zig");
pub const snap_io = @import("snapshot/io.zig");
pub const snap_mem = @import("snapshot/memory.zig");

const SNAP_EXT = snap_io.SNAP_EXT;
pub const resolveSnapshotPath = snap_io.resolveSnapshotPath;
pub const findMatchingSnapshotPathZ = snap_io.findMatchingSnapshotPathZ;
pub const extractTargetVmFromSnapFilename =
    snap_io.extractTargetVmFromSnapFilename;
const hasSnapSuffix = snap_io.hasSnapSuffix;

pub fn parseTargetAndSnapArgs(
    args: []const [*:0]const u8,
) struct { vm_target: ?[]const u8, snap_id: []const u8 } {
    const first = std.mem.span(args[1]);
    if (args.len >= 3) {
        const second = std.mem.span(args[2]);
        if (!std.mem.startsWith(u8, second, "-")) {
            return .{ .vm_target = first, .snap_id = second };
        }
    }
    return .{ .vm_target = null, .snap_id = first };
}

pub const SnapSaveArgs = struct {
    target_name: []const u8,
    snap_id: []const u8,
};

pub fn parseSnapSaveArgs(args: []const [*:0]const u8) ?SnapSaveArgs {
    if (args.len < 2) return null;
    const target_name = std.mem.span(args[1]);
    var snap_id: ?[]const u8 = null;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.mem.eql(u8, s, "--name") or std.mem.eql(u8, s, "-n")) {
            if (i + 1 >= args.len or snap_id != null) return null;
            i += 1;
            snap_id = std.mem.span(args[i]);
        } else if (std.mem.startsWith(u8, s, "-") or snap_id != null) {
            return null;
        } else {
            snap_id = s;
        }
    }
    const id = snap_id orelse "snap-1";
    if (id.len == 0 or id[0] == '-') return null;
    return .{ .target_name = target_name, .snap_id = id };
}

fn snapSave(
    client: *api.DiosixClient,
    snaps_dir: []const u8,
    args: []const [*:0]const u8,
) !void {
    const parsed = parseSnapSaveArgs(args) orelse {
        common.printStr(
            "Usage: dsx snapshot save <name|cid> [id | --name <id>]\n",
        );
        return common.failExit();
    };
    const target_name = parsed.target_name;
    const snap_id = parsed.snap_id;
    if (!common.isSafeIdentifier(target_name) or
        !common.isSafeIdentifier(snap_id))
    {
        common.printStr("Error: Invalid VM name or snapshot ID.\n");
        return common.failExit();
    }

    _ = linux.mkdir(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    // DSX-048: restrict snapshot directory to 0o700 (owner-only).
    common.ensurePrivateDir(snaps_dir);

    const allocator = std.heap.page_allocator;
    const snap_path = try allocator.print(
        "{s}/{s}_{s}.snap",
        .{ snaps_dir, target_name, snap_id },
    );
    defer allocator.free(snap_path);
    const mem_path = try allocator.print("{s}.mem", .{snap_path});
    defer allocator.free(mem_path);
    const arch_path = try allocator.print("{s}.arch", .{snap_path});
    defer allocator.free(arch_path);
    if (arch_path.len >= common.MAX_PATH_LEN) {
        disk.reportPathTooLong();
        return common.failExit();
    }

    var meta = snap_mem.queryTargetVmMeta(client, target_name);
    if (meta.cid < common.CID_FIRST_CHILD) {
        common.printFmt(
            "Error: Target VM '{s}' not found or is not a child VM.\n",
            .{target_name},
        );
        return common.failExit();
    }
    meta.target = target_name;
    meta.snap_id = snap_id;

    restore.enforceSnapshotPolicy(allocator, client, meta.cid) catch |err| {
        if (err != error.GuestJailed and err != error.GuestContained and
            err != error.AirGappedVmDenied)
        {
            common.printApiError("Check snapshot policy", err);
        }
        return common.failExit();
    };

    executeSnapSave(
        allocator,
        client,
        &meta,
        target_name,
        snap_id,
        snap_path,
        arch_path,
        mem_path,
    ) catch return common.failExit();

    common.printFmt(
        "✓ Snapshot '{s}' for VM '{s}' saved at {s} ({d} RAM pages).\n",
        .{ snap_id, target_name, snap_path, meta.saved_pages },
    );
}

fn executeSnapSave(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    meta: *snap_mem.SavedVmMeta,
    target_name: []const u8,
    snap_id: []const u8,
    snap_path: []const u8,
    arch_path: []const u8,
    mem_path: []const u8,
) !void {
    const live = !builtin.is_test and client.dev_fd != null;
    var child_paused = false;
    defer if (live and child_paused) {
        client.snapshotOp(meta.cid, .resume_guest, null) catch {};
    };
    if (live) {
        const arch_st = try allocator.create(api.SnapshotArchState);
        defer {
            std.crypto.secureZero(u8, std.mem.asBytes(arch_st));
            allocator.destroy(arch_st);
        }
        arch_st.* = .{};
        const arch_bytes = std.mem.asBytes(arch_st);
        client.snapshotOp(meta.cid, .save_arch, arch_bytes) catch |err| {
            common.printApiError("Save VM architectural state", err);
            return err;
        };
        child_paused = true;
        // DSX-048: CPU registers/secrets MUST be written mode 0o600.
        common.writePrivateFile(arch_path, arch_bytes) catch |err| {
            common.printStr("Error: Failed to write arch snapshot file.\n");
            return err;
        };
    }

    meta.saved_pages = snap_mem.dumpChildRamPages(
        client,
        meta.cid,
        meta.ram_mb,
        meta.base_gpa,
        mem_path,
    ) catch |err| {
        common.printApiError("Dump VM RAM pages", err);
        return err;
    };

    const auth_section = snap_auth.formatHostSignedAuthSectionAlloc(
        allocator,
        snap_path,
        meta,
        null,
    ) catch |err| {
        common.printApiError("Sign snapshot manifest", err);
        return err;
    };
    defer allocator.free(auth_section);

    const snap_header = try allocator.print(
        \\[snapshot]
        \\version = "1.0"
        \\target = "{s}"
        \\cid = {d}
        \\snap_id = "{s}"
        \\vcpus = {d}
        \\ram_mb = {d}
        \\base_gpa = 0x{x}
        \\pcpu_quota_pct = {d}
        \\saved_pages = {d}
        \\status = "saved"
        \\{s}
    , .{
        target_name,
        meta.cid,
        snap_id,
        meta.vcpus,
        meta.ram_mb,
        meta.base_gpa,
        meta.pcpu_quota_pct,
        meta.saved_pages,
        auth_section,
    });
    defer allocator.free(snap_header);

    // DSX-048: write signed manifest with 0o600 + O_NOFOLLOW.
    common.writePrivateFile(snap_path, snap_header) catch |err| {
        common.printStr("Error: Failed to write snapshot file.\n");
        return err;
    };
}

fn snapList(snaps_dir: []const u8, json_mode: bool) void {
    _ = linux.mkdir(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    common.ensurePrivateDir(snaps_dir);

    const allocator = std.heap.page_allocator;
    var json_out: std.ArrayList(u8) = .empty;
    defer json_out.deinit(allocator);
    var first_json = true;

    if (json_mode) {
        json_out.append(allocator, '[') catch return;
    } else {
        common.printStr(
            "Snapshot ID              Target VM   Status    Path\n",
        );
        common.printStr(
            "-------------------------------------------------------" ++
                "---------------\n",
        );
    }

    if (common.DirReader.open(snaps_dir)) |dir_val| {
        var reader = dir_val;
        defer reader.close();
        while (reader.nextName()) |dname| {
            if (std.mem.eql(u8, dname, ".") or
                std.mem.eql(u8, dname, "..") or
                !std.mem.endsWith(u8, dname, SNAP_EXT)) continue;

            const target_vm = extractTargetVmFromSnapFilename(dname);

            if (json_mode) {
                var full_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
                const full_z = disk.joinPathZ(
                    &full_z_buf,
                    snaps_dir,
                    dname,
                ) orelse continue;
                if (!first_json) {
                    json_out.append(allocator, ',') catch continue;
                }
                first_json = false;
                json_out.appendSlice(allocator, "{\"id\":\"") catch
                    continue;
                common.writeJsonEscaped(&json_out, allocator, dname) catch
                    continue;
                json_out.appendSlice(allocator, "\",\"target_vm\":\"") catch
                    continue;
                common.writeJsonEscaped(
                    &json_out,
                    allocator,
                    target_vm,
                ) catch continue;
                json_out.appendSlice(
                    allocator,
                    "\",\"status\":\"saved\",\"path\":\"",
                ) catch continue;
                common.writeJsonEscaped(&json_out, allocator, full_z) catch
                    continue;
                json_out.appendSlice(allocator, "\"}") catch continue;
            } else {
                common.printFmt(
                    "{s:<24} {s:<11} saved     {s}/{s}\n",
                    .{ dname, target_vm, snaps_dir, dname },
                );
            }
        }
    }

    if (json_mode) {
        json_out.appendSlice(allocator, "]\n") catch return;
        common.printStr(json_out.items);
    }
}

fn snapRestore(
    client: *api.DiosixClient,
    snaps_dir: []const u8,
    args: []const [*:0]const u8,
) void {
    if (args.len < 2) {
        common.printStr("Usage: dsx snapshot restore [vm] <snap_id>\n");
        return common.failExit();
    }
    const parsed = parseTargetAndSnapArgs(args);
    if (!common.isSafeIdentifier(parsed.snap_id) or
        (parsed.vm_target != null and
            !common.isSafeIdentifier(parsed.vm_target.?)))
    {
        common.printStr("Error: Invalid snapshot ID.\n");
        return common.failExit();
    }
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const snap_z = findMatchingSnapshotPathZ(
        snaps_dir,
        parsed.vm_target,
        parsed.snap_id,
        &z_buf,
    ) orelse {
        common.printFmt(
            "Error: Snapshot '{s}' not found.\n",
            .{parsed.snap_id},
        );
        return common.failExit();
    };
    restore.restoreSnapshotAtPath(client, parsed.snap_id, snap_z) catch |err| {
        common.printApiError("Restore snapshot", err);
        common.failExit();
    };
}

fn snapDelete(snaps_dir: []const u8, args: []const [*:0]const u8) void {
    if (args.len < 2) {
        common.printStr("Usage: dsx snapshot delete [vm] <snap_id>\n");
        return common.failExit();
    }
    const parsed = parseTargetAndSnapArgs(args);
    if (!common.isSafeIdentifier(parsed.snap_id) or
        (parsed.vm_target != null and
            !common.isSafeIdentifier(parsed.vm_target.?)))
    {
        common.printStr("Error: Invalid snapshot ID or path.\n");
        return common.failExit();
    }
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const z_path = findMatchingSnapshotPathZ(
        snaps_dir,
        parsed.vm_target,
        parsed.snap_id,
        &z_buf,
    ) orelse {
        common.printFmt(
            "Error: Snapshot '{s}' not found.\n",
            .{parsed.snap_id},
        );
        return common.failExit();
    };
    if (@as(isize, @bitCast(linux.unlink(z_path.ptr))) < 0) {
        common.printFmt(
            "Error: Snapshot '{s}' not found.\n",
            .{parsed.snap_id},
        );
        return common.failExit();
    }
    var mem_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (std.mem.printSentinel(&mem_z_buf, "{s}.mem", .{z_path}, 0)) |mz| {
        _ = linux.unlink(mz.ptr);
    } else |_| {}
    if (std.mem.printSentinel(&mem_z_buf, "{s}.arch", .{z_path}, 0)) |az| {
        _ = linux.unlink(az.ptr);
    } else |_| {}
    common.printFmt("✓ Snapshot '{s}' deleted.\n", .{parsed.snap_id});
}

pub fn cmdSnapshot(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    const exe_name = common.getExeName();
    const sys_cfg = common.loadRuntimeSystemConfig();
    const snaps_dir = sys_cfg.snapshotsDir();
    if (args.len == 0) {
        common.printFmt(
            \\Usage:
            \\  {s} snapshot save <name|cid> [snap_id]  Save VM checkpoint
            \\  {s} snapshot list [--json]              List saved snapshots
            \\  {s} snapshot restore [vm] <snap_id>     Restore VM from snapshot
            \\  {s} snapshot delete [vm] <snap_id>      Delete saved snapshot
            \\
        , .{ exe_name, exe_name, exe_name, exe_name });
        return;
    }

    const SnapSubcmd = enum { save, create, list, ls, restore, delete, rm };
    const subcmd = std.mem.span(args[0]);
    const parsed_subcmd = std.meta.stringToEnum(SnapSubcmd, subcmd) orelse {
        common.printFmt(
            "Unknown snapshot subcommand '{s}'. " ++
                "Use '{s} snapshot' for usage.\n",
            .{ subcmd, exe_name },
        );
        return common.failExit();
    };

    var json_mode = false;
    if (parsed_subcmd == .list or parsed_subcmd == .ls) {
        for (args[1..]) |arg| {
            const span = std.mem.span(arg);
            if (common.isJsonFlag(span)) {
                json_mode = true;
            } else if (std.mem.startsWith(u8, span, "-")) {
                common.printFmt(
                    "Error: Unknown option '{s}' for '{s} snapshot list'.\n",
                    .{ span, exe_name },
                );
                return common.failExit();
            }
        }
    } else if (parsed_subcmd == .restore or parsed_subcmd == .delete or
        parsed_subcmd == .rm)
    {
        for (args[1..]) |arg| {
            const span = std.mem.span(arg);
            if (std.mem.startsWith(u8, span, "-")) {
                common.printFmt(
                    "Error: Unknown option '{s}' for '{s} snapshot {s}'.\n",
                    .{ span, exe_name, subcmd },
                );
                return common.failExit();
            }
        }
    }

    switch (parsed_subcmd) {
        .save, .create => try snapSave(client, snaps_dir, args),
        .list, .ls => snapList(snaps_dir, json_mode),
        .restore => snapRestore(client, snaps_dir, args),
        .delete, .rm => snapDelete(snaps_dir, args),
    }
}

test "snapshot: resolveSnapshotPath rejects traversal and resolves names" {
    std.testing.refAllDecls(@This());
    _ = restore;
    _ = snap_mem;
    var buf: [common.MAX_PATH_LEN]u8 = undefined;
    try std.testing.expectEqualStrings(
        "/var/lib/diosix/snapshots/vm_snap1.snap",
        resolveSnapshotPath("vm_snap1", &buf).?,
    );
    try std.testing.expect(resolveSnapshotPath("../etc/passwd", &buf) == null);
}

test "snapshot: hasSnapSuffix & extractTargetVmFromSnapFilename" {
    const t = std.testing;
    try t.expect(hasSnapSuffix("web_snap-1.snap", "snap-1"));
    try t.expect(hasSnapSuffix("a_b_snap-1.snap", "snap-1"));
    try t.expect(!hasSnapSuffix("snap-1.snap", "snap-1"));
    try t.expect(!hasSnapSuffix("web_xsnap-1.snap", "snap-1"));
    try t.expect(!hasSnapSuffix("web_snap-1.bak", "snap-1"));
    try t.expect(!hasSnapSuffix(".snap", "snap-1"));
    try t.expectEqualStrings(
        "web_prod",
        extractTargetVmFromSnapFilename("web_prod_snap-1.snap"),
    );
    try t.expectEqualStrings(
        "guest",
        extractTargetVmFromSnapFilename("snap-1.snap"),
    );
}

test "snapshot: parseSnapSaveArgs handles positional and --name" {
    const t = std.testing;
    const a_def = [_][*:0]const u8{ "save", "vm1" };
    try t.expectEqualStrings("snap-1", parseSnapSaveArgs(&a_def).?.snap_id);
    const a_pos = [_][*:0]const u8{ "save", "vm1", "cp1" };
    try t.expectEqualStrings("cp1", parseSnapSaveArgs(&a_pos).?.snap_id);
    const a_nm = [_][*:0]const u8{ "save", "vm1", "--name", "test-snap" };
    try t.expectEqualStrings("test-snap", parseSnapSaveArgs(&a_nm).?.snap_id);
    const a_miss = [_][*:0]const u8{ "save", "vm1", "--name" };
    try t.expect(parseSnapSaveArgs(&a_miss) == null);
    const a_bad = [_][*:0]const u8{ "save", "vm1", "--unknown" };
    try t.expect(parseSnapSaveArgs(&a_bad) == null);
}
