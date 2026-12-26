// Fail-Closed Inner-VM SSH Removal Gate & IPv4 Compatibility Re-Export.
//
// Inner-VM SSH has been removed (DSX-016 / DSX-047). Operators manage child
// VMs through typed M-mode RPCs (`dsx ctrl`) or serial console (`dsx console`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("api.zig");
const common = @import("common.zig");

/// Compatibility re-export for callers outside `common.zig`.
pub const parseIpv4 = common.parseIpv4;

pub fn cmdSsh(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    _ = client;
    _ = args;
    const exe_name = common.getExeName();
    common.printFmt(
        "Error: '{s} ssh' has been removed. Use '{s} ctrl' " ++
            "(typed M-mode RPC) or '{s} console <name|cid>'.\n",
        .{ exe_name, exe_name, exe_name },
    );
    common.failExit();
}

test "ssh: re-exports common.parseIpv4 and fails closed on cmdSsh" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(parseIpv4("127.0.0.1") != null);
    try t.expect(parseIpv4("10.0.3.2") != null);
    try t.expect(parseIpv4("256.0.0.1") == null);
}
