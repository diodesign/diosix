// Read-Only `dsx_inspect` Thin Wrapper Over `broker.inspect.classify`.
//
// `.unprivileged` commands (`board`, `agent models|skills|skill|sim`) execute
// locally as UID 1000 so `CID_SELF` redaction is preserved (DSX-044/056).
// `.needs_root` commands route via `/run/diosix/lifecycle.sock` when non-root.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const broker = @import("../../broker.zig");
const sysconfig = @import("../../../sysconfig.zig");
const capture = @import("../../autonomy/capture.zig");
const prompt_mod = @import("../../autonomy/prompt.zig");

pub const isSafeInspectArgv = broker.inspect.isSafeInspectArgs;

pub fn runDsxInspect(
    allocator: std.mem.Allocator,
    argv: []const []const u8,
) capture.ActionResult {
    const cls = broker.inspect.classify(argv) orelse {
        return capture.makeResult(
            allocator,
            false,
            1,
            "",
            "dsx_inspect subcommand denied by read-only policy",
        );
    };
    if (cls == .needs_root and !builtin.is_test and linux.geteuid() != 0) {
        if (broker.client.isSocketPresent()) {
            return broker.client.inspectDsx(allocator, argv);
        }
    }

    var owned: [broker.inspect.MAX_INSPECT_ARGS]?[:0]u8 = @splat(null);
    defer for (owned) |o| if (o) |z| allocator.free(z);
    var c_argv: [broker.inspect.MAX_INSPECT_ARGS + 4:null]?[*:0]const u8 =
        @splat(null);
    var argc: usize = 0;
    if (cls == .needs_root) {
        if (prompt_mod.resolveDoasPrefix()) |dp| {
            c_argv[argc] = dp;
            c_argv[argc + 1] = "-n";
            argc += 2;
        }
    }
    c_argv[argc] = sysconfig.resolveDsxBin().ptr;
    argc += 1;
    for (argv, 0..) |arg, idx| {
        const z = allocator.dupeSentinel(u8, arg, 0) catch
            return capture.makeResult(allocator, false, 1, "", "oom");
        owned[idx] = z;
        c_argv[argc] = z.ptr;
        argc += 1;
    }
    return capture.spawnCapturedSubprocess(allocator, &c_argv, true);
}

test "chat/tools/inspect: delegates to canonical broker.inspect allowlist" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isSafeInspectArgv(&.{ "charter", "status", "--json" }));
    try t.expect(isSafeInspectArgv(&.{ "board", "list", "--json" }));
    try t.expect(!isSafeInspectArgv(&.{
        "charter",
        "status",
        "--file",
        "/etc/shadow",
    }));
    try t.expect(!isSafeInspectArgv(&.{ "agent", "models", "--refresh" }));
}
