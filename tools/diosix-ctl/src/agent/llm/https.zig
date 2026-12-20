// Hardened HTTPS `wget` Transport with CSPRNG Temp Files & Zero Redirects.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");

const MAX_HTTP_LLM_BYTES: usize = 256 * 1024;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub fn randomHexSuffix() ![32]u8 {
    var rnd: [16]u8 = undefined;
    var off: usize = 0;
    while (off < rnd.len) {
        const rc = linux.getrandom(rnd[off..].ptr, rnd.len - off, 0);
        const s: isize = @bitCast(rc);
        if (s == E_INTR) continue;
        if (s <= 0) return error.EntropyUnavailable;
        off += @intCast(s);
    }
    var hex: [32]u8 = undefined;
    _ = common.bytesToHex(&rnd, &hex);
    return hex;
}

pub fn buildWgetConfigAlloc(
    allocator: std.mem.Allocator,
    base_header: []const u8,
    bearer_key: []const u8,
) ![]u8 {
    // DSX-096: forbid HTTP redirects and enforce TLS cert verification so
    // Authorization: Bearer headers can never leak across redirects.
    if (bearer_key.len > 0) {
        return allocator.print(
            "max_redirect = 0\ncheck_certificate = on\n" ++
                "header = {s}\nheader = Authorization: Bearer {s}\n",
            .{ base_header, bearer_key },
        );
    }
    return allocator.print(
        "max_redirect = 0\ncheck_certificate = on\nheader = {s}\n",
        .{base_header},
    );
}

pub fn httpsPostJsonViaTool(
    allocator: std.mem.Allocator,
    url: []const u8,
    bearer_key: []const u8,
    req_json: []const u8,
) ![]u8 {
    if (net_http.hasControlOrCrlf(url) or
        net_http.hasControlOrCrlf(bearer_key))
    {
        return error.InvalidHttpHeader;
    }
    const is_https = std.mem.startsWith(u8, url, "https://");
    if (bearer_key.len > 0 and !is_https) {
        return error.InsecureEndpointScheme;
    }
    common.ensurePrivateDir(sysconfig.CHARTER_SECRETS_DIR);
    const pid = linux.getpid();
    const nonce = try randomHexSuffix();
    const cfg_p = try allocator.print(
        "{s}/llm-{d}-{s}.cfg",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid, &nonce },
    );
    defer allocator.free(cfg_p);
    const req_p = try allocator.print(
        "{s}/llm-{d}-{s}.req",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid, &nonce },
    );
    defer allocator.free(req_p);
    const resp_p = try allocator.print(
        "{s}/llm-{d}-{s}.resp",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid, &nonce },
    );
    defer allocator.free(resp_p);

    var cfg_z: [common.MAX_PATH_LEN]u8 = undefined;
    var req_z: [common.MAX_PATH_LEN]u8 = undefined;
    var resp_z: [common.MAX_PATH_LEN]u8 = undefined;
    var url_z: [512]u8 = undefined;
    const cfg_zs = common.toPathZ(cfg_p, &cfg_z) orelse
        return error.PathTooLong;
    const req_zs = common.toPathZ(req_p, &req_z) orelse
        return error.PathTooLong;
    const resp_zs = common.toPathZ(resp_p, &resp_z) orelse
        return error.PathTooLong;
    const url_zs = common.toPathZ(url, &url_z) orelse return error.InvalidUrl;

    defer {
        _ = linux.unlink(cfg_zs.ptr);
        _ = linux.unlink(req_zs.ptr);
        _ = linux.unlink(resp_zs.ptr);
    }

    const cfg_body = try buildWgetConfigAlloc(
        allocator,
        "Content-Type: application/json",
        bearer_key,
    );
    defer {
        std.crypto.secureZero(u8, cfg_body);
        allocator.free(cfg_body);
    }
    try common.writePrivateFile(cfg_p, cfg_body);
    try common.writePrivateFile(req_p, req_json);

    const wget_bin = sysconfig.resolveBin(
        sysconfig.WGET_LOCAL_BIN,
        sysconfig.WGET_BIN,
    );
    const w_cfg = try allocator.printSentinel("--config={s}", .{cfg_p}, 0);
    defer allocator.free(w_cfg);
    const w_post = try allocator.printSentinel("--post-file={s}", .{req_p}, 0);
    defer allocator.free(w_post);
    var argv_buf: [16:null]?[*:0]const u8 = @splat(null);
    var n: usize = 0;
    const head = [_][*:0]const u8{
        wget_bin.ptr, "-q", "-T", "90", "-t", "1", "--max-redirect=0",
    };
    for (head) |a| {
        argv_buf[n] = a;
        n += 1;
    }
    if (is_https) {
        argv_buf[n] = "--https-only";
        n += 1;
    }
    const tail = [_][*:0]const u8{
        w_cfg.ptr, w_post.ptr, "-O", resp_zs.ptr, "--", url_zs.ptr,
    };
    for (tail) |a| {
        argv_buf[n] = a;
        n += 1;
    }
    if (common.runSubprocess(&argv_buf) != 0) return error.UpstreamLlmFailed;
    const out_raw = try common.readBinaryFile(resp_p, MAX_HTTP_LLM_BYTES);
    defer common.unmapBinaryFile(out_raw);
    return allocator.dupe(u8, out_raw);
}

test "agent/llm/https: forbids plaintext Bearer and disables redirects" {
    const t = std.testing;
    try t.expectError(
        error.InsecureEndpointScheme,
        httpsPostJsonViaTool(
            t.allocator,
            "http://example.org/v1",
            "sk-1",
            "{}",
        ),
    );
    const wcfg = try buildWgetConfigAlloc(
        t.allocator,
        "Content-Type: application/json",
        "sk-1",
    );
    defer t.allocator.free(wcfg);
    try t.expect(std.mem.indexOf(u8, wcfg, "max_redirect = 0") != null);
    try t.expect(std.mem.indexOf(u8, wcfg, "check_certificate = on") != null);
}
