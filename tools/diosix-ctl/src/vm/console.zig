// Guest Serial Console (SBI DBCN / hvc0) CLI Attachment and Log Dumper.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const console = @import("../console.zig");

pub const DETACH_KEY_CTRL_BRACKET: u8 = 0x1d;
const CONSOLE_POLL_TIMEOUT_MS: i32 = 20;
const CONSOLE_READ_CHUNK_BYTES: usize = 1024;
const STDIN_READ_CHUNK_BYTES: usize = 64;
const RawTermiosGuard = console.RawTermiosGuard;

pub const ResolvedConsoleTarget = struct {
    cid: usize,
    name: []const u8,
};

pub fn resolveConsoleTarget(
    allocator: std.mem.Allocator,
    target_str: []const u8,
) !?ResolvedConsoleTarget {
    // GAP-056: console attaches strictly to direct child VMs (CID >= 2).
    if (std.meta.stringToEnum(common.TargetAlias, target_str) != null) {
        return null;
    }
    const resolved_cid: usize = common.parseCid(target_str) catch 0;
    if (resolved_cid == common.CID_SELF) return null;

    if (common.readBinaryFile(
        common.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |content| {
        defer common.unmapBinaryFile(content);
        var iter = common.GuestRegistryIter.init(content);
        while (iter.next()) |e| {
            if (e.cid >= common.CID_FIRST_CHILD and
                common.matchTarget(target_str, resolved_cid, e.cid, e.name))
            {
                return .{
                    .cid = e.cid,
                    .name = try allocator.dupe(u8, e.name),
                };
            }
        }
    } else |_| {}

    if (resolved_cid >= common.CID_FIRST_CHILD) {
        return .{ .cid = resolved_cid, .name = target_str };
    }
    return null;
}

pub const DetachScan = struct {
    forward_len: usize,
    should_detach: bool,
};

pub fn scanForDetachKey(input: []const u8) DetachScan {
    if (std.mem.indexOfScalar(u8, input, DETACH_KEY_CTRL_BRACKET)) |idx| {
        return .{ .forward_len = idx, .should_detach = true };
    }
    return .{ .forward_len = input.len, .should_detach = false };
}

const DumpSanitizer = struct {
    const State = enum { normal, esc, csi, osc, osc_esc, osc_c1, c1_prefix };
    state: State = .normal,

    fn isC1StringIntro(c: u8) bool {
        return c == 0x90 or c == 0x98 or c == 0x9d or c == 0x9e or c == 0x9f;
    }

    fn sanitizeChunkAlloc(
        self: *DumpSanitizer,
        allocator: std.mem.Allocator,
        raw: []const u8,
    ) ![]u8 {
        var stripped: std.ArrayList(u8) = .empty;
        defer stripped.deinit(allocator);
        for (raw) |c| {
            switch (self.state) {
                .normal => {
                    if (c == 0x1b) {
                        self.state = .esc;
                    } else if (c == 0xc2) {
                        self.state = .c1_prefix;
                    } else if (c == 0x9b) {
                        self.state = .csi;
                    } else if (isC1StringIntro(c)) {
                        self.state = .osc;
                    } else if (c == '\n') {
                        try stripped.append(allocator, '\n');
                    } else if (c == '\r') {
                        continue;
                    } else {
                        try stripped.append(allocator, c);
                    }
                },
                .c1_prefix => {
                    self.state = .normal;
                    if (c >= 0x80 and c <= 0x9f) {
                        if (c == 0x9b) {
                            self.state = .csi;
                        } else if (isC1StringIntro(c)) {
                            self.state = .osc;
                        }
                    } else {
                        try stripped.append(allocator, 0xc2);
                        try stripped.append(allocator, c);
                    }
                },
                .esc => {
                    if (c == '[') {
                        self.state = .csi;
                    } else if (c == ']' or c == 'P' or c == 'X' or
                        c == '_' or c == '^')
                    {
                        self.state = .osc;
                    } else {
                        self.state = .normal;
                    }
                },
                .csi => {
                    if (c >= 0x40 and c <= 0x7e) self.state = .normal;
                },
                .osc => {
                    if (c == 0x07 or c == 0x9c) {
                        self.state = .normal;
                    } else if (c == 0x1b) {
                        self.state = .osc_esc;
                    } else if (c == 0xc2) {
                        self.state = .osc_c1;
                    }
                },
                .osc_esc => {
                    if (c == '\\' or c == 0x07) {
                        self.state = .normal;
                    } else if (c == 0x1b) {
                        self.state = .osc_esc;
                    } else {
                        self.state = .osc;
                    }
                },
                .osc_c1 => {
                    if (c == 0x9c or c == 0x07) {
                        self.state = .normal;
                    } else if (c == 0x1b) {
                        self.state = .osc_esc;
                    } else if (c == 0xc2) {
                        self.state = .osc_c1;
                    } else {
                        self.state = .osc;
                    }
                },
            }
        }
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        var lines = std.mem.splitScalar(u8, stripped.items, '\n');
        var first = true;
        while (lines.next()) |ln| {
            if (!first) try out.append(allocator, '\n');
            first = false;
            const clean = try common.sanitizeForTtyAlloc(allocator, ln);
            defer allocator.free(clean);
            try out.appendSlice(allocator, clean);
        }
        return out.toOwnedSlice(allocator);
    }
};

fn writeAllFd(fd: i32, data: []const u8) void {
    var written: usize = 0;
    while (written < data.len) {
        const rc = linux.write(fd, data.ptr + written, data.len - written);
        const s: isize = @bitCast(rc);
        if (s < 0) {
            if (linux.errno(rc) == .INTR) continue;
            return;
        }
        if (s == 0) return;
        written += @intCast(s);
    }
}

fn drainConsoleOutput(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cid: usize,
    sanitize: bool,
) !usize {
    var total: usize = 0;
    var buf: [CONSOLE_READ_CHUNK_BYTES]u8 = undefined;
    var san = DumpSanitizer{};
    while (true) {
        const n = try client.consoleRead(cid, &buf);
        if (n == 0) break;
        if (sanitize) {
            const clean = try san.sanitizeChunkAlloc(allocator, buf[0..n]);
            defer allocator.free(clean);
            if (clean.len > 0) writeAllFd(linux.STDOUT_FILENO, clean);
        } else {
            writeAllFd(linux.STDOUT_FILENO, buf[0..n]);
        }
        total += n;
        if (n < buf.len) break;
    }
    return total;
}

pub fn cmdConsole(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    const exe_name = common.getExeName();
    if (args.len == 0) {
        common.printFmt(
            "Usage: {s} console <name|cid> [--dump]\n",
            .{exe_name},
        );
        return;
    }

    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const ConsoleOpt = enum { @"--dump", @"-d" };
    var target_arg: []const u8 = "";
    var dump_only = false;

    for (args) |arg| {
        const span = std.mem.span(arg);
        if (std.meta.stringToEnum(ConsoleOpt, span) != null) {
            dump_only = true;
        } else if (target_arg.len == 0 and !std.mem.startsWith(u8, span, "-")) {
            target_arg = span;
        } else {
            common.printFmt(
                "Error: Unknown option '{s}'. " ++
                    "Usage: {s} console <name|cid> [--dump]\n",
                .{ span, exe_name },
            );
            return common.failExit();
        }
    }

    if (target_arg.len == 0) {
        common.printFmt(
            "Error: No target VM specified. " ++
                "Usage: {s} console <name|cid> [--dump]\n",
            .{exe_name},
        );
        return common.failExit();
    }

    const target = (try resolveConsoleTarget(allocator, target_arg)) orelse {
        common.printFmt(
            "Error: Direct child guest '{s}' not found (CID must be >= 2). " ++
                "Use '{s} list' to view running guests.\n",
            .{ target_arg, exe_name },
        );
        return common.failExit();
    };

    if (dump_only) {
        _ = drainConsoleOutput(allocator, client, target.cid, true) catch |e| {
            common.printApiError("Read guest console", e);
            return common.failExit();
        };
        return;
    }

    common.printFmt(
        "Connected to guest '{s}' (CID {d}) serial console " ++
            "(press Ctrl+] to detach)...\n",
        .{ target.name, target.cid },
    );

    var term_guard = RawTermiosGuard.enter();
    defer term_guard.restore();

    var in_buf: [STDIN_READ_CHUNK_BYTES]u8 = undefined;
    while (true) {
        _ = drainConsoleOutput(allocator, client, target.cid, false) catch
            break;

        var pfds = [1]linux.pollfd{.{
            .fd = linux.STDIN_FILENO,
            .events = linux.POLL.IN,
            .revents = 0,
        }};
        const prc = linux.poll(&pfds, 1, CONSOLE_POLL_TIMEOUT_MS);
        const signed_prc: isize = @bitCast(prc);
        if (signed_prc > 0) {
            if ((pfds[0].revents & linux.POLL.IN) != 0) {
                const rrc = linux.read(
                    linux.STDIN_FILENO,
                    &in_buf,
                    in_buf.len,
                );
                const signed_rrc: isize = @bitCast(rrc);
                if (signed_rrc <= 0) break;
                const n: usize = @intCast(signed_rrc);
                const scan = scanForDetachKey(in_buf[0..n]);
                if (scan.forward_len > 0) {
                    _ = client.consoleWrite(
                        target.cid,
                        in_buf[0..scan.forward_len],
                    ) catch break;
                }
                if (scan.should_detach) {
                    common.printStr("\r\nDetached from serial console.\r\n");
                    break;
                }
            } else if ((pfds[0].revents &
                (linux.POLL.HUP | linux.POLL.ERR)) != 0)
            {
                break;
            }
        }
    }
}

test "console: scanForDetachKey and resolveConsoleTarget" {
    std.testing.refAllDecls(@This());
    const s1 = scanForDetachKey("ls -la\r");
    try std.testing.expectEqual(@as(usize, 7), s1.forward_len);
    try std.testing.expect(!s1.should_detach);

    const s2 = scanForDetachKey("abc\x1ddef");
    try std.testing.expectEqual(@as(usize, 3), s2.forward_len);
    try std.testing.expect(s2.should_detach);

    // GAP-056: console rejects CID < 2 (self/root/1/current/parent/0).
    for ([_][]const u8{ "self", "root", "1", "current", "parent", "0" }) |b| {
        try std.testing.expect(
            (try resolveConsoleTarget(std.testing.allocator, b)) == null,
        );
    }
    const res_cid = (try resolveConsoleTarget(
        std.testing.allocator,
        "2",
    )).?;
    try std.testing.expectEqual(@as(usize, 2), res_cid.cid);

    // DSX-118 & GAP-056: --dump strips ANSI CSI, OSC, C1 DCS/APC/PM & ST.
    const a = std.testing.allocator;
    var san = DumpSanitizer{};
    const p1 = try san.sanitizeChunkAlloc(
        a,
        "boot \x1b[31mred\x1b[0m\n\x1b]52;c;cHdu\x07ok\x1b]0;spo",
    );
    defer a.free(p1);
    const p2 = try san.sanitizeChunkAlloc(
        a,
        "of\x1b\x1b\\done \xc2\x9b2J!\x07",
    );
    defer a.free(p2);
    const p3 = try san.sanitizeChunkAlloc(
        a,
        "a\xc2\x90dcs\xc2\x9cb\xc2\x9fapc\x1b\\c",
    );
    defer a.free(p3);
    try std.testing.expectEqualStrings("boot red\nok", p1);
    try std.testing.expectEqualStrings("done !?", p2);
    try std.testing.expectEqualStrings("abc", p3);
    try std.testing.expect(std.mem.indexOfScalar(u8, p1, 0x1b) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, p2, 0x1b) == null);
}
