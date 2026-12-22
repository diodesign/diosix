// DNS Canary Domain Management CLI (`dsx dns canary`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
const policy = @import("policy.zig");

const CanaryFlag = enum {
    @"--list",
    @"--add",
    @"--remove",
    @"--json",
    @"-j",
};

pub const CanaryAction = union(enum) {
    list,
    add: []const u8,
    remove: []const u8,
};

pub const CanaryParseError = error{
    MissingFlagValue,
    ConflictingFlags,
    UnknownFlag,
    UnexpectedArg,
};

fn cliFail(msg: []const u8) void {
    common.printFmt("Error: {s}\n", .{msg});
    common.failExit();
}

pub fn parseCanaryArgs(
    args: []const [*:0]const u8,
) CanaryParseError!CanaryAction {
    var action: ?CanaryAction = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(CanaryFlag, s)) |fl| {
            switch (fl) {
                .@"--list" => {
                    if (action != null and action.? != .list) {
                        return error.ConflictingFlags;
                    }
                    action = .list;
                },
                .@"--add" => {
                    if (i + 1 >= args.len) return error.MissingFlagValue;
                    if (action != null) return error.ConflictingFlags;
                    i += 1;
                    action = .{ .add = std.mem.span(args[i]) };
                },
                .@"--remove" => {
                    if (i + 1 >= args.len) return error.MissingFlagValue;
                    if (action != null) return error.ConflictingFlags;
                    i += 1;
                    action = .{ .remove = std.mem.span(args[i]) };
                },
                .@"--json", .@"-j" => {},
            }
        } else if (std.mem.startsWith(u8, s, "-")) {
            return error.UnknownFlag;
        } else {
            return error.UnexpectedArg;
        }
    }
    return action orelse .list;
}

pub fn cmdCanary(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_mode: bool,
) void {
    const action = parseCanaryArgs(args) catch |err| {
        return switch (err) {
            error.MissingFlagValue => cliFail(
                "Missing domain argument for canary option.",
            ),
            error.ConflictingFlags => cliFail(
                "Specify only one of --list, --add, or --remove.",
            ),
            error.UnknownFlag => cliFail("Unknown option for 'dns canary'."),
            error.UnexpectedArg => cliFail(
                "Unexpected positional argument for 'dns canary'.",
            ),
        };
    };
    switch (action) {
        .add => |d| {
            policy.addCanaryAtPath(
                allocator,
                sysconfig.DNS_CANARIES_PATH,
                sysconfig.DNS_LOCK_PATH,
                d,
            ) catch {
                cliFail("Invalid or unwriteable canary domain.");
                return;
            };
            if (json_mode) {
                const de = common.escapeJsonAlloc(allocator, d) catch return;
                defer allocator.free(de);
                common.printFmt("{{\"ok\":true,\"added\":\"{s}\"}}\n", .{de});
            } else {
                common.printFmt("✓ Added canary domain '{s}'\n", .{d});
            }
        },
        .remove => |d| {
            const removed = policy.removeCanaryAtPath(
                allocator,
                sysconfig.DNS_CANARIES_PATH,
                sysconfig.DNS_LOCK_PATH,
                d,
            ) catch {
                cliFail("Failed to update canary domains.");
                return;
            };
            if (json_mode) {
                const de = common.escapeJsonAlloc(allocator, d) catch return;
                defer allocator.free(de);
                common.printFmt(
                    "{{\"ok\":true,\"removed\":{},\"domain\":\"{s}\"}}\n",
                    .{ removed, de },
                );
            } else {
                common.printFmt("Canary remove '{s}': {}\n", .{ d, removed });
            }
        },
        .list => {
            const list = policy.listCanariesAlloc(
                allocator,
                sysconfig.DNS_CANARIES_PATH,
            ) catch {
                cliFail("Failed to read canary domains.");
                return;
            };
            defer {
                for (list) |it| allocator.free(it);
                allocator.free(list);
            }
            if (json_mode) {
                common.printStr("{\"canaries\":[");
                for (list, 0..) |c, idx| {
                    if (idx > 0) common.printStr(",");
                    const ce = common.escapeJsonAlloc(allocator, c) catch
                        continue;
                    defer allocator.free(ce);
                    common.printFmt("\"{s}\"", .{ce});
                }
                common.printStr("]}\n");
            } else {
                for (list) |c| common.printFmt("  {s}\n", .{c});
            }
        },
    }
}

test "dns/canary: GAP-091 --list, --add, --remove & unknown flag rejection" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a_list = [_][*:0]const u8{"--list"};
    try t.expectEqual(CanaryAction.list, try parseCanaryArgs(&a_list));
    const a_list_json = [_][*:0]const u8{ "--list", "--json" };
    try t.expectEqual(CanaryAction.list, try parseCanaryArgs(&a_list_json));
    const a_add = [_][*:0]const u8{ "--add", "trap.internal" };
    const pa = try parseCanaryArgs(&a_add);
    try t.expectEqualStrings("trap.internal", pa.add);
    const a_rem = [_][*:0]const u8{ "--remove", "trap.internal" };
    const pr = try parseCanaryArgs(&a_rem);
    try t.expectEqualStrings("trap.internal", pr.remove);
    const a_unk = [_][*:0]const u8{"--bogus"};
    try t.expectError(error.UnknownFlag, parseCanaryArgs(&a_unk));
    const a_miss = [_][*:0]const u8{"--add"};
    try t.expectError(error.MissingFlagValue, parseCanaryArgs(&a_miss));
    const a_conf = [_][*:0]const u8{ "--list", "--add", "x.internal" };
    try t.expectError(error.ConflictingFlags, parseCanaryArgs(&a_conf));
}
