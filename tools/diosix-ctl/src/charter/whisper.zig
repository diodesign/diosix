// Whisper Mesh BFT Consensus Framing & CLI Handler.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");

const WhisperOp = enum { send, recv };
// DSX-119: `--from` removed so callers cannot spoof sender_cid on CLI.
const WhisperSendOption = enum {
    @"--to",
    @"--type",
    @"--payload",
};
const WhisperRecvOption = enum { @"--frame" };

pub const WhisperMessageType = enum {
    heartbeat,
    propose,
    ratify,
    reset_vote,
    failover_vote,

    pub fn toStr(self: WhisperMessageType) []const u8 {
        return switch (self) {
            .heartbeat => "heartbeat",
            .propose => "propose",
            .ratify => "ratify",
            .reset_vote => "reset-vote",
            .failover_vote => "failover-vote",
        };
    }

    pub fn fromStr(s: []const u8) ?WhisperMessageType {
        const WireType = enum {
            heartbeat,
            propose,
            ratify,
            @"reset-vote",
            @"failover-vote",
        };
        const parsed = std.meta.stringToEnum(WireType, s) orelse return null;
        return switch (parsed) {
            .heartbeat => .heartbeat,
            .propose => .propose,
            .ratify => .ratify,
            .@"reset-vote" => .reset_vote,
            .@"failover-vote" => .failover_vote,
        };
    }
};

/// Maximum Whisper payload carried in a frame. Payloads exceeding this limit
/// are rejected rather than silently truncated.
pub const WHISPER_PAYLOAD_MAX: usize = 128;
pub const MAX_WHISPER_FRAME_BYTES: usize = 1536;
const ASCII_PRINTABLE_MIN: u8 = 0x20;
const ASCII_DEL: u8 = 0x7f;

pub const WhisperFrame = struct {
    msg_type: WhisperMessageType,
    sender_cid: usize,
    target_cid: usize,
    payload_buf: [WHISPER_PAYLOAD_MAX]u8 = @splat(0),
    payload_len: usize = 0,

    pub fn payload(self: *const WhisperFrame) []const u8 {
        return self.payload_buf[0..self.payload_len];
    }
};

/// Format a deterministic Whisper Mesh consensus frame
/// (`whisper:v1:<type>:<sender_cid>:<target_cid>:<payload>`). The caller owns
/// the returned slice.
pub fn formatWhisperFrame(
    allocator: std.mem.Allocator,
    msg_type: WhisperMessageType,
    sender_cid: usize,
    target_cid: usize,
    payload_str: []const u8,
) ![]u8 {
    if (payload_str.len > WHISPER_PAYLOAD_MAX) return error.PayloadTooLong;
    for (payload_str) |c| {
        if (c < ASCII_PRINTABLE_MIN or c == ASCII_DEL) {
            return error.InvalidWhisperPayload;
        }
    }
    return allocator.print("whisper:v1:{s}:{d}:{d}:{s}", .{
        msg_type.toStr(),
        sender_cid,
        target_cid,
        payload_str,
    });
}

/// Parse and validate a Whisper Mesh consensus frame.
pub fn parseWhisperFrame(raw: []const u8) !WhisperFrame {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    var it = std.mem.splitScalar(u8, trimmed, ':');
    const prefix = it.next() orelse return error.InvalidWhisperFrame;
    const ver = it.next() orelse return error.InvalidWhisperFrame;
    if (!std.mem.eql(u8, prefix, "whisper") or !std.mem.eql(u8, ver, "v1")) {
        return error.InvalidWhisperFrame;
    }
    const type_str = it.next() orelse return error.InvalidWhisperFrame;
    const msg_type = WhisperMessageType.fromStr(type_str) orelse
        return error.InvalidWhisperFrame;
    const sender_str = it.next() orelse return error.InvalidWhisperFrame;
    const target_str = it.next() orelse return error.InvalidWhisperFrame;
    const payload_str = it.rest();
    if (payload_str.len > WHISPER_PAYLOAD_MAX) return error.PayloadTooLong;

    const sender_cid = try std.fmt.parseInt(usize, sender_str, 10);
    const target_cid = try std.fmt.parseInt(usize, target_str, 10);

    var frame = WhisperFrame{
        .msg_type = msg_type,
        .sender_cid = sender_cid,
        .target_cid = target_cid,
    };
    common.setFixedBuf(&frame.payload_buf, &frame.payload_len, payload_str);
    return frame;
}

/// Extracts the `[vm]` section's parent-assigned `cid` from a child VM
/// hypervisor manifest (`#` comments and other sections are skipped).
pub fn parseSelfManifestCid(manifest_raw: []const u8) ?usize {
    var in_vm = false;
    var lines = std.mem.splitScalar(u8, manifest_raw, '\n');
    while (lines.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (line.len == 0 or line[0] == '#') continue;
        if (line[0] == '[') {
            in_vm = std.mem.eql(u8, line, "[vm]");
            continue;
        }
        if (!in_vm or !std.mem.startsWith(u8, line, "cid")) continue;
        const after_key = common.trimWhitespace(line["cid".len..]);
        if (after_key.len == 0 or after_key[0] != '=') continue;
        const val_str = common.trimWhitespace(after_key[1..]);
        const cid = std.fmt.parseInt(usize, val_str, 10) catch continue;
        if (cid >= common.CID_FIRST_CHILD) return cid;
    }
    return null;
}

fn resolveDefaultSenderCid(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) usize {
    if (client.getInfo(common.CID_SELF)) |info| {
        if (info.has_parent == 0) return common.CID_SELF;
        if (allocator.alloc(u8, common.MAX_MANIFEST_SIZE)) |m_buf| {
            defer allocator.free(m_buf);
            if (client.getManifest(common.CID_SELF, m_buf)) |mlen| {
                const len: usize = @min(mlen, m_buf.len);
                if (parseSelfManifestCid(m_buf[0..len])) |mcid| return mcid;
            } else |_| {}
        } else |_| {}
        if (info.assigned_cid >= common.CID_FIRST_CHILD) {
            return info.assigned_cid;
        }
    } else |_| {}
    return common.CID_FIRST_CHILD;
}

fn whisperSendImpl(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    opt_start: usize,
    json_mode: bool,
) !void {
    var client = api.DiosixClient.init();
    defer client.deinit();
    const sender_cid: usize = resolveDefaultSenderCid(allocator, &client);
    var target_cid: usize = 3;
    var msg_type: WhisperMessageType = .heartbeat;
    var payload: []const u8 = "ok";

    var i: usize = opt_start;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.mem.eql(u8, span, "--from")) {
            common.printStr(
                "Error: '--from' is not supported; sender CID is " ++
                    "authenticated by M-mode.\n",
            );
            return error.InvalidArgument;
        }
        if (std.mem.eql(u8, span, "--json") or std.mem.eql(u8, span, "-j")) {
            continue;
        }
        const opt = std.meta.stringToEnum(WhisperSendOption, span) orelse {
            if (std.mem.startsWith(u8, span, "-")) {
                common.printFmt("Error: Unknown option '{s}'.\n", .{span});
                return error.InvalidArgument;
            }
            continue;
        };
        if (i + 1 >= args.len) {
            common.printFmt("Error: {s} requires a value.\n", .{span});
            return error.MissingArgument;
        }
        i += 1;
        const val = std.mem.span(args[i]);
        switch (opt) {
            .@"--to" => {
                target_cid = common.parseCid(val) catch {
                    common.printStr("Error: Invalid --to CID.\n");
                    return error.InvalidArgument;
                };
            },
            .@"--type" => {
                msg_type = WhisperMessageType.fromStr(val) orelse {
                    common.printStr("Error: Unknown Whisper --type.\n");
                    return error.InvalidArgument;
                };
            },
            .@"--payload" => payload = val,
        }
    }

    const frame = formatWhisperFrame(
        allocator,
        msg_type,
        sender_cid,
        target_cid,
        payload,
    ) catch |err| {
        switch (err) {
            error.InvalidWhisperPayload => common.printStr(
                "Error: Whisper payload contains control characters.\n",
            ),
            error.PayloadTooLong => common.printStr(
                "Error: Whisper payload exceeds 128-byte wire limit.\n",
            ),
            else => common.printApiError("Whisper send", err),
        }
        return err;
    };
    defer {
        std.crypto.secureZero(u8, frame);
        allocator.free(frame);
    }
    if (client.dev_fd != null) {
        _ = client.whisperSend(target_cid, frame) catch |err| {
            if (err == error.PermissionDenied) {
                common.printStr(
                    "Error: Whisper send denied by hypervisor.\n",
                );
            } else {
                common.printApiError("Whisper send", err);
            }
            return err;
        };
    }
    if (json_mode) {
        const safe_buf = try allocator.alloc(u8, frame.len);
        defer allocator.free(safe_buf);
        const safe_frame = common.sanitizeJsonStr(safe_buf, frame);
        common.printFmt(
            "{{\"status\":\"formatted\",\"frame\":\"{s}\"}}\n",
            .{safe_frame},
        );
    } else {
        const safe_tty = try common.sanitizeForTtyAlloc(allocator, frame);
        defer allocator.free(safe_tty);
        common.printFmt("✓ Whisper frame: {s}\n", .{safe_tty});
    }
}

fn whisperRecvImpl(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    opt_start: usize,
    json_mode: bool,
) !void {
    var client = api.DiosixClient.init();
    defer client.deinit();
    const rx_buf = allocator.alloc(u8, MAX_WHISPER_FRAME_BYTES) catch |err| {
        common.printStr("Error: Out of memory receiving Whisper.\n");
        return err;
    };
    defer {
        std.crypto.secureZero(u8, rx_buf);
        allocator.free(rx_buf);
    }
    var raw_frame: []const u8 = "";
    var i: usize = opt_start;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.mem.eql(u8, span, "--json") or std.mem.eql(u8, span, "-j")) {
            continue;
        }
        if (std.meta.stringToEnum(WhisperRecvOption, span) != null) {
            if (i + 1 >= args.len) {
                common.printStr("Error: --frame requires a value.\n");
                return error.MissingArgument;
            }
            i += 1;
            raw_frame = std.mem.span(args[i]);
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return error.InvalidArgument;
        }
    }
    if (raw_frame.len == 0 and client.dev_fd != null) {
        const n = client.whisperRecv(rx_buf) catch |err| {
            common.printApiError("Whisper receive", err);
            return err;
        };
        if (n > 0) raw_frame = rx_buf[0..n];
    }
    if (raw_frame.len == 0) {
        if (json_mode) {
            common.printStr("{\"status\":\"empty\"}\n");
        } else {
            common.printStr("No Whisper frames pending in M-mode queue.\n");
        }
        return;
    }
    const parsed = parseWhisperFrame(raw_frame) catch |err| {
        common.printStr("Error: Invalid Whisper frame.\n");
        return err;
    };
    if (json_mode) {
        const safe_buf = try allocator.alloc(u8, parsed.payload().len);
        defer allocator.free(safe_buf);
        const safe_payload = common.sanitizeJsonStr(safe_buf, parsed.payload());
        common.printFmt(
            "{{\"status\":\"received\",\"type\":\"{s}\"," ++
                "\"sender_cid\":{d},\"target_cid\":{d}," ++
                "\"payload\":\"{s}\"}}\n",
            .{
                parsed.msg_type.toStr(),
                parsed.sender_cid,
                parsed.target_cid,
                safe_payload,
            },
        );
    } else {
        const safe_tty = try common.sanitizeForTtyAlloc(
            allocator,
            parsed.payload(),
        );
        defer allocator.free(safe_tty);
        common.printFmt(
            "Whisper [{s}] CID {d} -> CID {d}: {s}\n",
            .{
                parsed.msg_type.toStr(),
                parsed.sender_cid,
                parsed.target_cid,
                safe_tty,
            },
        );
    }
}

/// CLI handler for `dsx charter whisper <send|recv>`.
pub fn cmdCharterWhisper(
    args: []const [*:0]const u8,
    arg_start: usize,
    json_mode: bool,
) void {
    const allocator = std.heap.page_allocator;
    var w_op: WhisperOp = .recv;
    var opt_start: usize = arg_start;
    if (arg_start < args.len) {
        const s = std.mem.span(args[arg_start]);
        if (!std.mem.startsWith(u8, s, "-")) {
            w_op = std.meta.stringToEnum(WhisperOp, s) orelse {
                common.printFmt(
                    "Error: Unknown whisper operation '{s}' " ++
                        "(expected 'send' or 'recv').\n",
                    .{s},
                );
                return common.failExit();
            };
            opt_start = arg_start + 1;
        }
    }
    const res = switch (w_op) {
        .send => whisperSendImpl(allocator, args, opt_start, json_mode),
        .recv => whisperRecvImpl(allocator, args, opt_start, json_mode),
    };
    res catch common.failExit();
}

test "charter/whisper: Whisper Mesh consensus framing roundtrip" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const raw = try formatWhisperFrame(
        testing.allocator,
        .ratify,
        2,
        3,
        "sha256:abcdef",
    );
    defer testing.allocator.free(raw);
    try testing.expectEqualStrings("whisper:v1:ratify:2:3:sha256:abcdef", raw);

    const parsed = try parseWhisperFrame(raw);
    try testing.expectEqual(WhisperMessageType.ratify, parsed.msg_type);
    try testing.expectEqual(@as(usize, 2), parsed.sender_cid);
    try testing.expectEqual(@as(usize, 3), parsed.target_cid);
    try testing.expectEqualStrings("sha256:abcdef", parsed.payload());
}

test "charter/whisper: control characters and >128B payloads are rejected" {
    const result = formatWhisperFrame(
        std.testing.allocator,
        .heartbeat,
        2,
        3,
        "bad\npayload",
    );
    try std.testing.expectError(error.InvalidWhisperPayload, result);

    const too_long: [WHISPER_PAYLOAD_MAX + 1]u8 = @splat('a');
    try std.testing.expectError(
        error.PayloadTooLong,
        formatWhisperFrame(std.testing.allocator, .heartbeat, 2, 3, &too_long),
    );
    const bad_raw = "whisper:v1:heartbeat:2:3:" ++ too_long;
    try std.testing.expectError(
        error.PayloadTooLong,
        parseWhisperFrame(bad_raw),
    );
}

test "charter/whisper: parseSelfManifestCid extracts [vm] cid only" {
    const sample =
        \\# header comment
        \\[other]
        \\cid = 99
        \\[vm]
        \\name = "steward-1"
        \\cid_extra = 77
        \\cid = 3
        \\parent_cid = 0
        \\[services]
        \\cid = 88
    ;
    try std.testing.expectEqual(@as(usize, 3), parseSelfManifestCid(sample).?);
    try std.testing.expect(
        parseSelfManifestCid("[vm]\nname = \"root\"\n") == null,
    );
    // DSX-119: `--from` spoofing flag is absent from WhisperSendOption.
    try std.testing.expect(
        std.meta.stringToEnum(WhisperSendOption, "--from") == null,
    );
}
