// Comptime wrapper for embedded GDB RSP stub.
//
// In ReleaseSafe builds (or when enable_gdb is false), the GDB stub evaluates
// to zero-byte inline no-op functions, completely eliminating all packet
// parsing, string constants, and serial hooks from production binaries.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const config = @import("config");

test {
    _ = @import("rsp.zig");
    std.testing.refAllDecls(@This());
}

pub const stub = if (config.enable_gdb and @import("builtin").mode == .debug)
    @import("rsp.zig")
else
    struct {
        pub var gdb_connected: bool = false;
        pub inline fn init() void {}
        pub inline fn setActiveVcore(vc: anytype) void {
            _ = vc;
        }
        pub inline fn clearTargetGuest(g: anytype) void {
            _ = g;
        }
        pub inline fn handleSerialByte(byte: u8) void {
            _ = byte;
        }
        pub inline fn pollSerialInput() void {}
        pub inline fn onException(context: anytype) void {
            _ = context;
        }
        pub inline fn notifyTrap(sig: u8) void {
            _ = sig;
        }
        pub inline fn sendOutputPacket(text: []const u8) void {
            _ = text;
        }
    };
