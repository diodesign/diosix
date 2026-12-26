// Alpine APKINDEX Parser and Transitive Dependency Closure Evaluator.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const policy = @import("policy.zig");

pub const TAR_BLOCK_BYTES: usize = 512;
pub const MAX_APKINDEX_BYTES: usize = 32 * 1024 * 1024;
const MAX_BFS_VISITED: usize = 4096;
const DECOMPRESS_CHUNK_BYTES: usize = 16 * 1024;

pub const TarEntry = struct {
    name: []const u8,
    data: []const u8,
};

pub fn isSafeRepoSegment(seg: []const u8) bool {
    if (seg.len == 0 or seg.len > 128) return false;
    if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) {
        return false;
    }
    if (std.mem.indexOf(u8, seg, "..") != null) return false;
    for (seg) |c| {
        if (c == '/' or c == '\\' or c <= 0x20 or c >= 0x7f) return false;
    }
    return true;
}

pub fn parseApkFilenamePkgName(filename: []const u8) ?[]const u8 {
    if (!isSafeRepoSegment(filename)) return null;
    if (!std.mem.endsWith(u8, filename, ".apk")) return null;
    const stem = filename[0 .. filename.len - 4];
    const rel_dash = std.mem.lastIndexOfScalar(u8, stem, '-') orelse
        return null;
    const rel = stem[rel_dash + 1 ..];
    if (rel.len < 2 or rel[0] != 'r') return null;
    for (rel[1..]) |c| {
        if (!std.ascii.isDigit(c)) return null;
    }
    const ver_dash = std.mem.lastIndexOfScalar(
        u8,
        stem[0..rel_dash],
        '-',
    ) orelse return null;
    if (ver_dash == 0 or rel_dash <= ver_dash + 1) return null;
    return stem[0..ver_dash];
}

pub fn stripVersionConstraint(tok: []const u8) []const u8 {
    for (tok, 0..) |c, i| {
        if (c == '=' or c == '<' or c == '>' or c == '~') return tok[0..i];
    }
    return tok;
}

/// Finds a tar entry matching `want_name` (exact) or `prefix` (when non-empty).
pub fn findTarEntryMatch(
    tar: []const u8,
    want_name: ?[]const u8,
    prefix: ?[]const u8,
) ?TarEntry {
    var off: usize = 0;
    while (off + TAR_BLOCK_BYTES <= tar.len) {
        const hdr = tar[off .. off + TAR_BLOCK_BYTES];
        if (hdr[0] == 0) break;
        const name_end = std.mem.indexOfScalar(u8, hdr[0..100], 0) orelse 100;
        const name = hdr[0..name_end];
        const sz_raw = std.mem.trim(u8, hdr[124..136], " \x00");
        const size = if (sz_raw.len > 0)
            std.fmt.parseInt(usize, sz_raw, 8) catch return null
        else
            0;
        const data_start = off + TAR_BLOCK_BYTES;
        if (size > MAX_APKINDEX_BYTES or data_start + size > tar.len) {
            return null;
        }
        const matched = if (want_name) |w|
            std.mem.eql(u8, name, w)
        else if (prefix) |p|
            std.mem.startsWith(u8, name, p)
        else
            false;
        if (matched) {
            return .{
                .name = name,
                .data = tar[data_start .. data_start + size],
            };
        }
        const aligned = std.mem.alignForward(usize, size, TAR_BLOCK_BYTES);
        off = std.math.add(usize, data_start, aligned) catch break;
    }
    return null;
}

/// Stream-decompresses one gzip member from `in_reader` with a hard byte cap
/// so gzip bombs abort immediately without exceeding `max_bytes` (DSX-019).
pub fn decompressGzipMemberBounded(
    allocator: std.mem.Allocator,
    in_reader: *std.Io.Reader,
    win_buf: []u8,
    max_bytes: usize,
) ![]u8 {
    var dec = std.compress.flate.Decompress.init(in_reader, .gzip, win_buf);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var chunk: [DECOMPRESS_CHUNK_BYTES]u8 = undefined;
    while (true) {
        const n = dec.reader.readSliceShort(&chunk) catch
            return error.InvalidGzipStream;
        if (n == 0) break;
        const next_len = std.math.add(usize, out.items.len, n) catch
            return error.ApkIndexTooLarge;
        if (next_len > max_bytes) return error.ApkIndexTooLarge;
        try out.appendSlice(allocator, chunk[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

/// Validates that `compressed` is a single well-formed gzip member with no
/// trailing unverified bytes and decompressed size `<= max_bytes` (DSX-019).
pub fn validateSingleGzipMemberBounded(
    allocator: std.mem.Allocator,
    compressed: []const u8,
    max_bytes: usize,
) !void {
    if (compressed.len < 18) return error.InvalidGzipStream;
    const win_buf = try allocator.alloc(u8, std.compress.flate.max_window_len);
    defer allocator.free(win_buf);
    var in_reader: std.Io.Reader = .fixed(compressed);
    var dec = std.compress.flate.Decompress.init(&in_reader, .gzip, win_buf);
    var chunk: [DECOMPRESS_CHUNK_BYTES]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = dec.reader.readSliceShort(&chunk) catch
            return error.InvalidGzipStream;
        if (n == 0) break;
        total = std.math.add(usize, total, n) catch
            return error.ApkIndexTooLarge;
        if (total > max_bytes) return error.ApkIndexTooLarge;
    }
    if (in_reader.seek != compressed.len) return error.TrailingUnverifiedData;
}

pub const ApkGraph = struct {
    raw: []u8,
    deps: std.StringHashMapUnmanaged([]const u8) = .empty,
    provides: std.StringHashMapUnmanaged(std.ArrayList([]const u8)) = .empty,
    provider_priority: std.StringHashMapUnmanaged(u32) = .empty,
    checksums: std.StringHashMapUnmanaged([]const u8) = .empty,

    pub fn deinit(self: *ApkGraph, allocator: std.mem.Allocator) void {
        self.deps.deinit(allocator);
        var it = self.provides.valueIterator();
        while (it.next()) |list| list.deinit(allocator);
        self.provides.deinit(allocator);
        self.provider_priority.deinit(allocator);
        var kit = self.checksums.keyIterator();
        while (kit.next()) |k| allocator.free(k.*);
        self.checksums.deinit(allocator);
        allocator.free(self.raw);
    }

    pub fn lookupChecksum(
        self: *const ApkGraph,
        filename: []const u8,
    ) ?[]const u8 {
        return self.checksums.get(filename);
    }

    pub fn parse(
        allocator: std.mem.Allocator,
        index_bytes: []const u8,
    ) !ApkGraph {
        const raw = try allocator.dupe(u8, index_bytes);
        var graph = ApkGraph{ .raw = raw };
        errdefer graph.deinit(allocator);

        var stanzas = std.mem.splitSequence(u8, raw, "\n\n");
        while (stanzas.next()) |stanza| {
            var pkg_opt: ?[]const u8 = null;
            var ver_opt: ?[]const u8 = null;
            var chk_opt: ?[]const u8 = null;
            var deps_opt: ?[]const u8 = null;
            var prov_opt: ?[]const u8 = null;
            var prio: u32 = 0;

            var lines = std.mem.splitScalar(u8, stanza, '\n');
            while (lines.next()) |line| {
                if (std.mem.startsWith(u8, line, "P:")) {
                    pkg_opt = std.mem.trim(u8, line[2..], " \r");
                } else if (std.mem.startsWith(u8, line, "V:")) {
                    ver_opt = std.mem.trim(u8, line[2..], " \r");
                } else if (std.mem.startsWith(u8, line, "C:")) {
                    chk_opt = std.mem.trim(u8, line[2..], " \r");
                } else if (std.mem.startsWith(u8, line, "D:")) {
                    deps_opt = std.mem.trim(u8, line[2..], " \r");
                } else if (std.mem.startsWith(u8, line, "p:")) {
                    prov_opt = std.mem.trim(u8, line[2..], " \r");
                } else if (std.mem.startsWith(u8, line, "k:")) {
                    const ks = std.mem.trim(u8, line[2..], " \r");
                    prio = std.fmt.parseInt(u32, ks, 10) catch 0;
                }
            }
            const pkg = pkg_opt orelse continue;
            if (pkg.len == 0) continue;
            try graph.deps.put(allocator, pkg, deps_opt orelse "");
            if (prio > 0) try graph.provider_priority.put(allocator, pkg, prio);
            if (ver_opt) |ver| if (chk_opt) |chk| {
                if (ver.len > 0 and chk.len > 0) {
                    const fname = try allocator.print(
                        "{s}-{s}.apk",
                        .{ pkg, ver },
                    );
                    const gop = graph.checksums.getOrPut(
                        allocator,
                        fname,
                    ) catch |err| {
                        allocator.free(fname);
                        return err;
                    };
                    if (gop.found_existing) allocator.free(fname);
                    gop.value_ptr.* = chk;
                }
            };
            if (prov_opt) |p_line| {
                var tok = std.mem.tokenizeScalar(u8, p_line, ' ');
                while (tok.next()) |raw_p| {
                    const sym = stripVersionConstraint(raw_p);
                    if (sym.len == 0) continue;
                    const gop = try graph.provides.getOrPut(allocator, sym);
                    if (!gop.found_existing) gop.value_ptr.* = .empty;
                    try gop.value_ptr.append(allocator, pkg);
                }
            }
        }
        return graph;
    }
};

fn enqueueIfEligible(
    allocator: std.mem.Allocator,
    visited: *std.StringHashMapUnmanaged(void),
    queue: *std.ArrayList([]const u8),
    deny: []const []const u8,
    pkg: []const u8,
) !void {
    if (pkg.len == 0 or policy.containsPkg(deny, pkg)) return;
    if (visited.count() >= MAX_BFS_VISITED) return;
    const gop = try visited.getOrPut(allocator, pkg);
    if (!gop.found_existing) try queue.append(allocator, pkg);
}

fn allowsPkg(
    allocator: std.mem.Allocator,
    graph_opt: ?*const ApkGraph,
    pol: *const policy.PkgPolicy,
    pkg_name: []const u8,
) !bool {
    if (policy.containsPkg(pol.deny.items, pkg_name)) return false;
    if (pol.allow_all) return true;
    if (policy.containsPkg(pol.allow.items, pkg_name)) return true;
    const graph = graph_opt orelse return false;

    var visited: std.StringHashMapUnmanaged(void) = .empty;
    defer visited.deinit(allocator);
    var queue: std.ArrayList([]const u8) = .empty;
    defer queue.deinit(allocator);
    for (pol.allow.items) |root| {
        try enqueueIfEligible(
            allocator,
            &visited,
            &queue,
            pol.deny.items,
            root,
        );
    }

    var head: usize = 0;
    while (head < queue.items.len) : (head += 1) {
        const cur = queue.items[head];
        if (std.mem.eql(u8, cur, pkg_name)) return true;
        const deps_line = graph.deps.get(cur) orelse continue;
        var tok = std.mem.tokenizeScalar(u8, deps_line, ' ');
        while (tok.next()) |raw_dep| {
            if (raw_dep.len == 0 or raw_dep[0] == '!' or raw_dep[0] == '/') {
                continue;
            }
            const dep = stripVersionConstraint(raw_dep);
            if (graph.deps.contains(dep)) {
                try enqueueIfEligible(
                    allocator,
                    &visited,
                    &queue,
                    pol.deny.items,
                    dep,
                );
            }
            if (graph.provides.get(dep)) |providers| {
                var max_prio: u32 = 0;
                for (providers.items) |pp| {
                    const pr = graph.provider_priority.get(pp) orelse 0;
                    if (pr > max_prio) max_prio = pr;
                }
                for (providers.items) |prov_pkg| {
                    const pr = graph.provider_priority.get(prov_pkg) orelse 0;
                    if (pr < max_prio) continue;
                    try enqueueIfEligible(
                        allocator,
                        &visited,
                        &queue,
                        pol.deny.items,
                        prov_pkg,
                    );
                }
            }
        }
    }
    return false;
}

pub fn isPackagePermitted(
    allocator: std.mem.Allocator,
    graph_opt: ?*const ApkGraph,
    self_pol: *const policy.PkgPolicy,
    child_pol: *const policy.PkgPolicy,
    pkg_name: []const u8,
) !bool {
    const parent_ok = try allowsPkg(allocator, graph_opt, self_pol, pkg_name);
    if (!parent_ok) return false;
    return allowsPkg(allocator, graph_opt, child_pol, pkg_name);
}

pub fn writeTarEntryForTest(
    out: *std.ArrayList(u8),
    alloc: std.mem.Allocator,
    name: []const u8,
    content: []const u8,
) !void {
    if (!@import("builtin").is_test) @compileError("test-only helper");
    var hdr: [TAR_BLOCK_BYTES]u8 = @splat(0);
    @memcpy(hdr[0..name.len], name);
    _ = try std.fmt.bufPrint(hdr[124..136], "{o:0>11}", .{content.len});
    try out.appendSlice(alloc, &hdr);
    try out.appendSlice(alloc, content);
    const rem = content.len % TAR_BLOCK_BYTES;
    if (rem != 0) try out.appendNTimes(alloc, 0, TAR_BLOCK_BYTES - rem);
}

pub fn gzipBytesForTest(alloc: std.mem.Allocator, data: []const u8) ![]u8 {
    if (!@import("builtin").is_test) @compileError("test-only helper");
    var aw = try std.Io.Writer.Allocating.initCapacity(alloc, 4096);
    defer aw.deinit();
    var win: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(
        &aw.writer,
        &win,
        .gzip,
        .fastest,
    );
    try comp.writer.writeAll(data);
    try comp.finish();
    return alloc.dupe(u8, aw.written());
}

test "pkg/index: filename parsing, multi-gzip APKINDEX, and dep closure" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    try t.expectEqualStrings(
        "chrony-common",
        parseApkFilenamePkgName("chrony-common-4.8-r7.apk").?,
    );
    const doas_n = parseApkFilenamePkgName("doas-6.8.2-r8.apk").?;
    try t.expectEqualStrings("doas", doas_n);
    try t.expect(parseApkFilenamePkgName("APKINDEX.tar.gz") == null);
    try t.expect(parseApkFilenamePkgName("../evil-1.0-r0.apk") == null);

    const sample_idx =
        "C:Q2abc123\nP:chrony\nV:4.8-r7\nD:chrony-common=4.8-r7 " ++
        "so:libcap.so.2\n\nP:chrony-common\nV:4.8-r7\n" ++
        "D:so:libc.musl-riscv64.so.1\n\n" ++
        "P:libcap2\nV:2.78-r0\nk:100\np:so:libcap.so.2=2.78\n\n" ++
        "P:libcap2-alt\nV:2.78-r0\nk:10\np:so:libcap.so.2=2.78\n\n" ++
        "P:doas\nV:6.8.2-r8\nD:/bin/sh so:libc.musl-riscv64.so.1\n";

    var tar0: std.ArrayList(u8) = .empty;
    defer tar0.deinit(alloc);
    try writeTarEntryForTest(&tar0, alloc, ".SIGN.RSA.test.rsa.pub", "sig");
    const gz0 = try gzipBytesForTest(alloc, tar0.items);
    defer alloc.free(gz0);
    var tar1: std.ArrayList(u8) = .empty;
    defer tar1.deinit(alloc);
    try writeTarEntryForTest(&tar1, alloc, "APKINDEX", sample_idx);
    const gz1 = try gzipBytesForTest(alloc, tar1.items);
    defer alloc.free(gz1);
    const multi_gz = try std.mem.concat(alloc, u8, &.{ gz0, gz1 });
    defer alloc.free(multi_gz);

    const win_buf = try alloc.alloc(u8, std.compress.flate.max_window_len);
    defer alloc.free(win_buf);
    var rdr: std.Io.Reader = .fixed(multi_gz);
    const s_tar = try decompressGzipMemberBounded(alloc, &rdr, win_buf, 8192);
    defer alloc.free(s_tar);
    try t.expect(findTarEntryMatch(s_tar, null, ".SIGN.") != null);
    const i_tar = try decompressGzipMemberBounded(
        alloc,
        &rdr,
        win_buf,
        MAX_APKINDEX_BYTES,
    );
    defer alloc.free(i_tar);
    const extracted = findTarEntryMatch(i_tar, "APKINDEX", null).?.data;
    try t.expectEqualStrings(sample_idx, extracted);

    var graph = try ApkGraph.parse(alloc, extracted);
    defer graph.deinit(alloc);
    try t.expectEqualStrings(
        "Q2abc123",
        graph.lookupChecksum("chrony-4.8-r7.apk").?,
    );

    var p_pol = try policy.parsePolicy(alloc, "# diosix-pkg-allow: *\n");
    defer p_pol.deinit(alloc);
    var c_pol = try policy.parsePolicy(alloc, "# diosix-pkg-allow: chrony\n");
    defer c_pol.deinit(alloc);
    const a = alloc;
    const g = &graph;
    try t.expect(try isPackagePermitted(a, g, &p_pol, &c_pol, "chrony"));
    try t.expect(try isPackagePermitted(a, g, &p_pol, &c_pol, "libcap2"));
    try t.expect(!try isPackagePermitted(a, g, &p_pol, &c_pol, "libcap2-alt"));
    try t.expect(!try isPackagePermitted(a, g, &p_pol, &c_pol, "doas"));
    var dp = try policy.parsePolicy(a, "# diosix-pkg-deny: libcap2\n");
    defer dp.deinit(a);
    try t.expect(!try isPackagePermitted(a, g, &dp, &c_pol, "libcap2"));
}

test "pkg/index: DSX-019 gzip bomb, trailing stream & OOM cleanup" {
    const t = std.testing;
    const alloc = t.allocator;
    var bomb_aw = try std.Io.Writer.Allocating.initCapacity(alloc, 4096);
    defer bomb_aw.deinit();
    var win: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(
        &bomb_aw.writer,
        &win,
        .gzip,
        .fastest,
    );
    const zeros: [64 * 1024]u8 = @splat(0);
    const cap = MAX_APKINDEX_BYTES;
    var written: usize = 0;
    while (written < cap + 1024 * 1024) : (written += zeros.len) {
        try comp.writer.writeAll(&zeros);
    }
    try comp.finish();
    const bomb = bomb_aw.written();
    try t.expect(bomb.len < 256 * 1024);

    const win_buf = try alloc.alloc(u8, std.compress.flate.max_window_len);
    defer alloc.free(win_buf);
    var bomb_rdr: std.Io.Reader = .fixed(bomb);
    try t.expectError(
        error.ApkIndexTooLarge,
        decompressGzipMemberBounded(alloc, &bomb_rdr, win_buf, cap),
    );
    try t.expectError(
        error.ApkIndexTooLarge,
        validateSingleGzipMemberBounded(alloc, bomb, cap),
    );
    const small_gz = try gzipBytesForTest(alloc, "pad");
    defer alloc.free(small_gz);
    try validateSingleGzipMemberBounded(alloc, small_gz, cap);
    const two = try std.mem.concat(alloc, u8, &.{ small_gz, small_gz });
    defer alloc.free(two);
    try t.expectError(
        error.TrailingUnverifiedData,
        validateSingleGzipMemberBounded(alloc, two, cap),
    );

    const idx = "C:Q2a\nP:a\nV:1-r0\nD:b\np:s1\n\n" ++
        "C:Q2b\nP:b\nV:2-r0\np:s1 s2\n\n";
    var ok = false;
    for (0..32) |fi| {
        var fa = t.FailingAllocator.init(alloc, .{ .fail_index = fi });
        if (ApkGraph.parse(fa.allocator(), idx)) |g| {
            var graph = g;
            graph.deinit(fa.allocator());
            ok = true;
            break;
        } else |err| try t.expectEqual(error.OutOfMemory, err);
    }
    try t.expect(ok);
}
