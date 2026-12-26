// Unit Tests for Broker Server Framing, SO_PEERCRED & Concurrency Guarantees.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../../api.zig");
const charter_crypto = @import("../../../charter/crypto.zig");
const common = @import("../../../common.zig");
const net_http = @import("../../../net/http.zig");
const limits = @import("../limits.zig");
const ops = @import("../ops.zig");
const server = @import("../server.zig");
const types = @import("../types.zig");
const dispatch = @import("dispatch.zig");

fn roundtripRawOnState(
    allocator: std.mem.Allocator,
    state: *server.BrokerServerState,
    raw_req: []const u8,
) ![]u8 {
    var pair: [2]i32 = undefined;
    if (@as(isize, @bitCast(linux.socketpair(
        linux.AF.UNIX,
        linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
        0,
        &pair,
    ))) < 0) return error.SocketFailed;
    defer {
        _ = linux.close(pair[0]);
        _ = linux.close(pair[1]);
    }
    try net_http.writeAllFd(pair[1], raw_req);
    _ = linux.shutdown(pair[1], linux.SHUT.WR);
    server.handleClientFd(allocator, state, pair[0]);
    var rbuf: [1024]u8 = undefined;
    const n: isize = @bitCast(linux.read(pair[1], &rbuf, rbuf.len));
    if (n <= 0) return error.ReadFailed;
    return allocator.dupe(u8, rbuf[0..@intCast(n)]);
}

test "agent/broker/server: peercred, framing, vm_mu independence & hold slots" {
    const t = std.testing;
    const alloc = t.allocator;

    // 1. Server-side SO_PEERCRED allowlist.
    const okCred = server.isAllowedPeerCred;
    try t.expect(okCred(.{ .pid = 42, .uid = 0, .gid = 0 }));
    try t.expect(okCred(.{ .pid = 42, .uid = 1000, .gid = 1000 }));
    try t.expect(!okCred(.{ .pid = 42, .uid = 65534, .gid = 65534 }));
    try t.expect(!okCred(.{ .pid = 42, .uid = 1001, .gid = 1001 }));
    try t.expect(!okCred(.{ .pid = 42, .uid = 1000, .gid = 0 }));
    try t.expect(!okCred(.{ .pid = 1, .uid = 0, .gid = 0 }));
    try t.expect(!okCred(.{ .pid = 0, .uid = 0, .gid = 0 }));

    // 2. Route-aware framing checks (TE, 405, 413 before body, 400 schema).
    var st = server.BrokerServerState{ .test_allow_self_uid = true };
    const r_te = try roundtripRawOnState(
        alloc,
        &st,
        "POST /v1/lifecycle/reconcile HTTP/1.1\r\nHost: x\r\n" ++
            "Content-Type: application/json\r\n" ++
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    defer alloc.free(r_te);
    try t.expect(std.mem.indexOf(u8, r_te, "400 Bad Request") != null);

    const r_405 = try roundtripRawOnState(
        alloc,
        &st,
        "GET /v1/lifecycle/reconcile HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    defer alloc.free(r_405);
    try t.expect(std.mem.indexOf(u8, r_405, "405 Method Not Allowed") != null);

    // > 64 B on /reconcile rejected with 413 BEFORE reading body.
    const r_413 = try roundtripRawOnState(
        alloc,
        &st,
        "POST /v1/lifecycle/reconcile HTTP/1.1\r\nHost: x\r\n" ++
            "Content-Type: application/json\r\nContent-Length: 99999\r\n\r\n",
    );
    defer alloc.free(r_413);
    try t.expect(std.mem.indexOf(u8, r_413, "413 Payload Too Large") != null);

    const r_unk = try roundtripRawOnState(
        alloc,
        &st,
        "POST /v1/lifecycle/charter/deploy HTTP/1.1\r\nHost: x\r\n" ++
            "Content-Type: application/json\r\nContent-Length: 26\r\n\r\n" ++
            "{\"source\":\"staged_bundle\"}",
    );
    defer alloc.free(r_unk);
    try t.expect(std.mem.indexOf(u8, r_unk, "invalid_json_schema") != null);

    // 3. Concurrency: hold vm_mu in a background thread AND saturate all 8
    // normal slots -> hold_vm completes in < 1s via reserved slot while 9th
    // inspect gets 429 too_many_connections!
    const Hook = struct {
        fn run(
            _: *anyopaque,
            route: types.BrokerRoute,
            _: []const u8,
        ) ?types.BrokerResponse {
            if (route == .@"/v1/lifecycle/hold") {
                return .{
                    .status = 200,
                    .code = "ok",
                    .body = std.testing.allocator.dupe(
                        u8,
                        "{\"ok\":true,\"cid\":4,\"mode\":\"jail\"}\n",
                    ) catch return null,
                };
            }
            return null;
        }
    };
    var dummy: u8 = 0;
    var st2 = server.BrokerServerState{
        .test_allow_self_uid = true,
        .test_hook = Hook.run,
        .test_hook_ctx = &dummy,
    };
    const VmLocker = struct {
        st: *server.BrokerServerState,
        locked: std.atomic.Value(bool) = .init(false),
        release: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.st.vm_mu.lock();
            self.locked.store(true, .release);
            while (!self.release.load(.acquire)) {
                var ts = linux.timespec{ .sec = 0, .nsec = 5_000_000 };
                _ = linux.nanosleep(&ts, null);
            }
            self.st.vm_mu.unlock();
        }
    };
    var locker = VmLocker{ .st = &st2 };
    const th = try std.Thread.spawn(.{}, VmLocker.run, .{&locker});
    while (!locker.locked.load(.acquire)) {
        var ts = linux.timespec{ .sec = 0, .nsec = 1_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
    defer {
        locker.release.store(true, .release);
        th.join();
    }

    var k: usize = 0;
    while (k < limits.MAX_NORMAL_CONNS) : (k += 1) {
        _ = st2.pool.tryAcquireRoute(false).?;
    }
    defer {
        var r: usize = 0;
        while (r < limits.MAX_NORMAL_CONNS) : (r += 1) {
            st2.pool.releaseRoute(.normal);
        }
    }

    const r_insp_429 = try roundtripRawOnState(
        alloc,
        &st2,
        "POST /v1/lifecycle/inspect HTTP/1.1\r\nHost: x\r\n" ++
            "Content-Type: application/json\r\nContent-Length: 17\r\n\r\n" ++
            "{\"argv\":[\"list\"]}",
    );
    defer alloc.free(r_insp_429);
    try t.expect(
        std.mem.indexOf(u8, r_insp_429, "429 Too Many Requests") != null,
    );

    const hold_body = "{\"target\":\"edge-1\",\"mode\":\"jail\"}";
    const hold_req = try std.fmt.allocPrint(
        alloc,
        "POST /v1/lifecycle/hold HTTP/1.1\r\nHost: x\r\n" ++
            "Content-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}",
        .{ hold_body.len, hold_body },
    );
    defer alloc.free(hold_req);
    const t0 = common.nowMonotonicMs();
    const r_hold_ok = try roundtripRawOnState(alloc, &st2, hold_req);
    defer alloc.free(r_hold_ok);
    const elapsed = common.nowMonotonicMs() -| t0;
    try t.expect(std.mem.indexOf(u8, r_hold_ok, "200 OK") != null);
    try t.expect(elapsed < 1000);
}

test "agent/broker/ops: charter vote sig gate, role fail-closed & pid unlink" {
    const t = std.testing;
    const alloc = t.allocator;
    var pool = limits.ConnPool{};

    const r_bd = try ops.handleInspect(
        alloc,
        .{ .argv = &.{ "board", "list", "--json" } },
        &pool,
    );
    defer r_bd.deinit(alloc);
    try t.expectEqual(@as(u16, 403), r_bd.status);
    try t.expectEqualStrings("board_elevation_denied", r_bd.code);

    const r_unp = try ops.handleInspect(
        alloc,
        .{ .argv = &.{ "agent", "models", "--json" } },
        &pool,
    );
    defer r_unp.deinit(alloc);
    try t.expectEqual(@as(u16, 400), r_unp.status);
    try t.expectEqualStrings("run_unprivileged", r_unp.code);

    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const r_dep = try ops.handleCharterDeploy(alloc, &cl, .steward);
    defer r_dep.deinit(alloc);
    try t.expectEqual(@as(u16, 403), r_dep.status);

    const r_vt = try ops.handleCharterVote(
        alloc,
        &cl,
        .{ .decision = "approve", .toml = "[charter]\nversion = 1\n" },
        .root,
    );
    defer r_vt.deinit(alloc);
    try t.expectEqual(@as(u16, 403), r_vt.status);

    // Forged/wrong-key Charter votes MUST return 403 invalid_signature for
    // ALL modes (`reject`, `auto`, `approve`) before pending/board writes.
    const atk_seed: [charter_crypto.PRIV_SEED_BYTES]u8 = @splat(0x33);
    var atk_hex: [charter_crypto.PRIV_SEED_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&atk_seed, &atk_hex);
    const forged_toml = try charter_crypto.signCharterContent(
        alloc,
        "[charter]\nid = \"forged\"\nversion = 1\nprincipal_pubkey = \"\"\n",
        &atk_hex,
        null,
    );
    defer alloc.free(forged_toml);
    var real_pk: [api.MISSION_PUBKEY_LEN]u8 = @splat(0x77);
    for ([_][]const u8{ "reject", "auto", "approve" }) |dec| {
        const r_f = try ops.handleCharterVoteWithPinnedKey(
            alloc,
            &cl,
            .{ .decision = dec, .toml = forged_toml },
            .steward,
            &real_pk,
        );
        defer r_f.deinit(alloc);
        try t.expectEqual(@as(u16, 403), r_f.status);
        try t.expectEqualStrings("invalid_signature", r_f.code);
    }

    // queryNodeRole fails closed instead of assuming .root/.steward.
    try t.expectEqual(
        types.BrokerRole.leaf,
        try dispatch.queryNodeRole(alloc, &cl),
    );
    var bad_cl = api.DiosixClient{ .dev_fd = -1, .open_err = null };
    try t.expectError(
        error.RoleQueryFailed,
        dispatch.queryNodeRole(alloc, &bad_cl),
    );

    // unlinkPidFileIfSelf refuses to unlink another PID's file.
    const pid_p = ".zig-cache/test-broker-pid-guard.pid";
    defer {
        var zb: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(pid_p, &zb)) |z| _ = linux.unlink(z.ptr);
    }
    net_http.writePidFile(pid_p, linux.getpid() +% 1);
    server.unlinkPidFileIfSelf(pid_p);
    try t.expect(common.fileExistsPath(pid_p));
    net_http.writePidFile(pid_p, linux.getpid());
    server.unlinkPidFileIfSelf(pid_p);
    try t.expect(!common.fileExistsPath(pid_p));
}
