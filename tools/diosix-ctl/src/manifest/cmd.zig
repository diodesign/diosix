// Diosix Hypervisor Guest Management CLI — Manifest & Service Resolution CLI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const manifest = @import("../manifest.zig");
const common = @import("../common.zig");
const ops = @import("cmd/ops.zig");
const stage = @import("stage.zig");

const CID_FIRST_CHILD = common.CID_FIRST_CHILD;
const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const printStr = common.printStr;
const printFmt = common.printFmt;
const parseCid = common.parseCid;
const printApiError = common.printApiError;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;
const printErr = ops.printErr;

const ManifestSubcommand = enum { show, validate, prune, set, resolve };
const ManifestResolveOption = enum { @"--manifest", @"-m" };

fn isSystemManifestText(content: []const u8) bool {
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (line.len == 0 or line[0] == '#') continue;
        if (std.mem.eql(u8, line, "[system]") or
            std.mem.startsWith(u8, line, "[domains."))
        {
            return true;
        }
    }
    return false;
}

pub fn cmdManifest(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    cmdManifestImpl(client, args) catch |err| {
        if (err == error.ManifestCliFailed) return common.failExit();
        return err;
    };
}

fn cmdManifestImpl(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    const exe_name = common.getExeName();
    if (args.len == 0) {
        printFmt(
            \\Usage: {s} manifest <subcmd> [options]
            \\  show [--file <path>] [--hv]    Display active or file manifest
            \\  validate <file.toml>           Validate manifest syntax
            \\  prune <sys.toml> --domain <d>  Attenuate manifest for child VM
            \\  resolve <service_alias>        Resolve service route
            \\  set <cid> <file.toml>          Stage manifest for child VM
            \\
        , .{exe_name});
        return;
    }
    const subcmd = std.mem.span(args[0]);
    const allocator = std.heap.page_allocator;

    const cmd = std.meta.stringToEnum(ManifestSubcommand, subcmd) orelse {
        printFmt(
            "Unknown manifest subcommand '{s}'. " ++
                "Available: show, validate, prune, resolve, set\n",
            .{subcmd},
        );
        return error.ManifestCliFailed;
    };

    switch (cmd) {
        .show => try ops.cmdManifestShow(client, exe_name, args),
        .validate => {
            if (args.len < 2) {
                printFmt(
                    "Usage: {s} manifest validate <path/to/manifest.toml>\n",
                    .{exe_name},
                );
                return error.ManifestCliFailed;
            }
            const fp = std.mem.span(args[1]);
            const content = readBinaryFile(fp, MAX_MANIFEST_SIZE) catch |err| {
                printErr("Failed to read manifest file: ", err);
                return error.ManifestCliFailed;
            };
            defer unmapBinaryFile(content);

            if (isSystemManifestText(content)) {
                const parse_fn = manifest.parseSystemManifest;
                var sys = parse_fn(allocator, content) catch |err| {
                    printErr("System manifest parse error: ", err);
                    return error.ManifestCliFailed;
                };
                defer sys.deinit();
                manifest.validateSystemManifest(&sys) catch |err| {
                    printErr("System manifest validation failed: ", err);
                    return error.ManifestCliFailed;
                };
                printStr("✓ System manifest is valid.\n");
            } else {
                const parse_fn = manifest.parseChildManifest;
                var child = parse_fn(allocator, content) catch |err| {
                    printErr("Child manifest parse error: ", err);
                    return error.ManifestCliFailed;
                };
                defer child.deinit();
                manifest.validateChildManifest(&child) catch |err| {
                    printErr("Child manifest validation failed: ", err);
                    return error.ManifestCliFailed;
                };
                printStr("✓ Child VM manifest is valid.\n");
            }
        },
        .prune => try ops.cmdManifestPrune(allocator, exe_name, args),
        .set => {
            if (args.len < 3) {
                printFmt(
                    "Usage: {s} manifest set <target_cid> <manifest.toml>\n",
                    .{exe_name},
                );
                return error.ManifestCliFailed;
            }
            const target_cid = parseCid(std.mem.span(args[1])) catch {
                printStr("Error: Invalid target CID\n");
                return error.ManifestCliFailed;
            };
            if (target_cid < CID_FIRST_CHILD) {
                printStr(
                    "Error: Manifest staging requires a child CID (>= 2).\n",
                );
                return error.ManifestCliFailed;
            }
            const fp = std.mem.span(args[2]);
            const content = readBinaryFile(fp, MAX_MANIFEST_SIZE) catch |err| {
                printErr("Failed to read manifest file: ", err);
                return error.ManifestCliFailed;
            };
            defer unmapBinaryFile(content);

            stage.validateStagedChildManifest(
                allocator,
                client,
                content,
            ) catch |err| {
                printErr("Manifest validation failed: ", err);
                return error.ManifestCliFailed;
            };

            var merged_opt: ?[]u8 = null;
            defer if (merged_opt) |m| allocator.free(m);
            if (client.dev_fd != null) {
                const ebuf = allocator.alloc(u8, MAX_MANIFEST_SIZE) catch
                    return error.ManifestCliFailed;
                defer allocator.free(ebuf);
                if (client.getManifest(target_cid, ebuf)) |elen| {
                    merged_opt = stage.preserveParentManagedHeadersAlloc(
                        allocator,
                        ebuf[0..elen],
                        content,
                    ) catch |err| {
                        printErr("Preserve parent headers failed: ", err);
                        return error.ManifestCliFailed;
                    };
                } else |_| {}
            }
            const payload = merged_opt orelse content;

            client.setManifest(target_cid, payload) catch |err| {
                printApiError("Set manifest", err);
                return error.ManifestCliFailed;
            };
            printFmt(
                "✓ Manifest successfully staged in hypervisor for CID {d}\n",
                .{target_cid},
            );
        },
        .resolve => {
            if (args.len < 2) {
                printFmt(
                    "Usage: {s} manifest resolve <service_alias> " ++
                        "[--manifest <file.toml>]\n",
                    .{exe_name},
                );
                return error.ManifestCliFailed;
            }
            const service_name = std.mem.span(args[1]);
            var m_path: ?[]const u8 = null;
            var i: usize = 2;
            while (i < args.len) : (i += 1) {
                const span = std.mem.span(args[i]);
                if (std.meta.stringToEnum(ManifestResolveOption, span) !=
                    null)
                {
                    if (i + 1 >= args.len) {
                        printStr("Error: '--manifest' requires a file path.\n");
                        return error.ManifestCliFailed;
                    }
                    i += 1;
                    m_path = std.mem.span(args[i]);
                } else if (std.mem.startsWith(u8, span, "-")) {
                    printFmt("Error: Unknown option '{s}'.\n", .{span});
                    return error.ManifestCliFailed;
                }
            }
            try ops.cmdResolveImpl(client, service_name, m_path);
        },
    }
}

pub fn cmdResolve(
    client: *api.DiosixClient,
    service_alias: []const u8,
    manifest_path: ?[]const u8,
) !void {
    ops.cmdResolveImpl(client, service_alias, manifest_path) catch |err| {
        if (err == error.ManifestCliFailed) return common.failExit();
        return err;
    };
}

test "manifest/cmd: subcommand enums & comment-insensitive [system] check" {
    _ = ops;
    _ = stage;
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        ManifestSubcommand.prune,
        std.meta.stringToEnum(ManifestSubcommand, "prune").?,
    );
    try std.testing.expect(
        std.meta.stringToEnum(ManifestSubcommand, "route") == null,
    );
    try std.testing.expect(!isSystemManifestText(
        "# [system] mentioned in comment\n[vm]\nname = \"w1\"\n",
    ));
    try std.testing.expect(!isSystemManifestText("[subtrees.legacy]\n"));
    try std.testing.expect(isSystemManifestText("[system]\nversion = \"1\"\n"));
}
