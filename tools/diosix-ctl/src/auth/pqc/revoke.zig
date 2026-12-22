// Locked Passkey File Append & Exact-Field Revocation (DSX-037).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");
const passkey = @import("../../passkey.zig");
const counters = @import("../../passkey/counters.zig");

pub const MAX_AUTHORIZED_PASSKEYS_BYTES: usize = 256 * 1024;

/// Appends a validated passkey line under the same exclusive `{path}.lock`
/// used by `removeBlobFromKeyFile`, preventing enroll/revoke races (DSX-037).
pub fn appendKeyLineLocked(
    allocator: std.mem.Allocator,
    path: []const u8,
    line: []const u8,
) !void {
    const lock_path = try allocator.print("{s}.lock", .{path});
    defer allocator.free(lock_path);
    common.ensurePrivateParentDir(path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &zbuf) orelse return error.PathTooLong;
    try common.appendFileLine(pz.ptr, line);
}

fn lineMatchesExactBlob(line: []const u8, blob: []const u8) bool {
    var tok = std.mem.tokenizeAny(u8, line, " \t");
    _ = tok.next() orelse return false;
    const field2 = tok.next() orelse return false;
    return std.mem.eql(u8, field2, blob);
}

pub fn removeBlobFromKeyFile(
    allocator: std.mem.Allocator,
    path: []const u8,
    blob: []const u8,
) !void {
    const lock_path = try allocator.print("{s}.lock", .{path});
    defer allocator.free(lock_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    const content = common.readBinaryFile(
        path,
        MAX_AUTHORIZED_PASSKEYS_BYTES,
    ) catch |e| {
        if (e == error.FileNotFound) return;
        return e;
    };
    defer common.unmapBinaryFile(content);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var line_it = std.mem.splitScalar(u8, content, '\n');
    while (line_it.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0) continue;
        // DSX-037: match exact base64 field 2, never substring in comment.
        if (lineMatchesExactBlob(line, blob)) continue;
        try out.appendSlice(allocator, line);
        try out.append(allocator, '\n');
    }
    try common.writePrivateFile(path, out.items);
}

pub fn cmdAuthRevoke(
    allocator: std.mem.Allocator,
    exe_name: []const u8,
    args: []const [*:0]const u8,
    entries: []const passkey.PasskeyEntry,
    auth_pk_path: []const u8,
    initial_json: bool,
) void {
    var json_mode = initial_json;
    var target_opt: ?[]const u8 = null;
    for (args[1..]) |arg| {
        const span = std.mem.span(arg);
        if (common.isJsonFlag(span)) {
            json_mode = true;
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return common.failExit();
        } else if (target_opt == null) {
            target_opt = span;
        }
    }
    const target = target_opt orelse {
        common.printFmt(
            "Usage: {s} auth revoke <id|fingerprint|label> [--json]\n",
            .{exe_name},
        );
        return common.failExit();
    };
    const target_id = std.fmt.parseInt(usize, target, 10) catch 0;
    var match_idx: ?usize = null;
    var match_count: usize = 0;
    for (entries, 0..) |entry, idx| {
        const fp_match = target.len >= 4 and
            std.mem.startsWith(u8, &entry.fingerprint_hex, target);
        const cmt_match = entry.comment.len > 0 and
            std.mem.eql(u8, entry.comment, target);
        if ((target_id > 0 and target_id == idx + 1) or
            fp_match or cmt_match)
        {
            match_idx = idx;
            match_count += 1;
        }
    }
    if (match_count > 1) {
        common.printFmt(
            "Error: Selector '{s}' matches {d} passkeys; " ++
                "use full fingerprint or ID.\n",
            .{ target, match_count },
        );
        return common.failExit();
    }
    const rev_idx = match_idx orelse {
        common.printFmt(
            "Error: Enrolled passkey '{s}' not found.\n",
            .{target},
        );
        return common.failExit();
    };
    const revoked = entries[rev_idx];
    removeBlobFromKeyFile(
        allocator,
        auth_pk_path,
        revoked.base64_blob,
    ) catch |err| {
        common.printApiError("Update authorized_passkeys", err);
        return common.failExit();
    };
    removeBlobFromKeyFile(
        allocator,
        passkey.ROOT_AUTHORIZED_KEYS_PATH,
        revoked.base64_blob,
    ) catch |err| {
        common.printApiError("Update root authorized_keys", err);
        return common.failExit();
    };
    const keys_dir = if (std.mem.lastIndexOfScalar(u8, auth_pk_path, '/')) |s|
        auth_pk_path[0..s]
    else
        common.loadRuntimeSystemConfig().keysDir();
    if (counters.countersPathAlloc(allocator, keys_dir)) |cpath| {
        defer allocator.free(cpath);
        counters.purgeCounterAtPath(
            allocator,
            cpath,
            &revoked.fingerprint_hex,
        ) catch {};
    } else |_| {}
    if (json_mode) {
        common.printFmt(
            "{{\"status\":\"revoked\",\"fingerprint\":\"{s}\"}}\n",
            .{&revoked.fingerprint_hex},
        );
    } else {
        common.printFmt(
            "✓ Revoked passkey ({s}, fingerprint {s})\n",
            .{ revoked.kind.label(), &revoked.fingerprint_hex },
        );
    }
}

test "auth/pqc/revoke: DSX-037 exact field-2 match avoids comment collision" {
    const t = std.testing;
    const alloc = t.allocator;
    const dir = ".zig-cache/test-pqc-revoke";
    const rev_f = dir ++ "/auth_keys";
    const rev_lk = rev_f ++ ".lock";
    common.ensurePrivateDir(dir);
    var z1: [common.MAX_PATH_LEN]u8 = undefined;
    var z2: [common.MAX_PATH_LEN]u8 = undefined;
    defer {
        _ = std.os.linux.unlink(common.toPathZ(rev_f, &z1).?.ptr);
        _ = std.os.linux.unlink(common.toPathZ(rev_lk, &z2).?.ptr);
    }

    try common.writePrivateFile(
        rev_f,
        "ssh-ed25519 AAAAB1 first\nssh-ed25519 AAAAB2 comment-AAAAB1-end\n",
    );
    try removeBlobFromKeyFile(alloc, rev_f, "AAAAB1");
    const after = try common.readBinaryFile(rev_f, 4096);
    defer common.unmapBinaryFile(after);
    try t.expect(std.mem.indexOf(u8, after, "AAAAB2") != null);
    try t.expect(std.mem.indexOf(u8, after, "ssh-ed25519 AAAAB1") == null);
}
