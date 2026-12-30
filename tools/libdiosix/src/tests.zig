// Host unit test entrypoint for libdiosix Zig API, governance, and C ABI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const c = @import("c_diosix");
const lib = @import("lib.zig");
const gov = @import("governance.zig");
const pt = @import("passthrough.zig");
const ct = @import("containment.zig");
const snap = @import("snapshot.zig");
const ch = @import("children.zig");
const c_abi = @import("c_abi.zig");

test "libdiosix: wire submodules" {
    _ = lib;
    _ = gov;
    _ = pt;
    _ = ct;
    _ = snap;
    _ = ch;
    _ = c_abi;
    _ = @import("tests/children.zig");
    std.testing.refAllDecls(lib);
    std.testing.refAllDecls(gov);
    std.testing.refAllDecls(pt);
    std.testing.refAllDecls(ct);
    std.testing.refAllDecls(snap);
    std.testing.refAllDecls(ch);
    std.testing.refAllDecls(c_abi);
    std.testing.refAllDecls(c_abi.handle);
    std.testing.refAllDecls(c_abi.pt);
    std.testing.refAllDecls(c_abi.ct);
    std.testing.refAllDecls(c_abi.gov);
    std.testing.refAllDecls(c_abi.snap);
    std.testing.refAllDecls(c_abi.ch);
}

comptime {
    std.debug.assert(@sizeOf(lib.GuestInfo) == 128);
    std.debug.assert(@sizeOf(c.diosix_guest_info_t) == 128);
    std.debug.assert(
        @offsetOf(lib.GuestInfo, "assigned_cid") ==
            @offsetOf(c.diosix_guest_info_t, "assigned_cid"),
    );
    std.debug.assert(@offsetOf(c.diosix_guest_info_t, "assigned_cid") == 20);
    std.debug.assert(
        @offsetOf(lib.GuestInfo, "cpu_khz_ticks") ==
            @offsetOf(c.diosix_guest_info_t, "cpu_khz_ticks"),
    );
    std.debug.assert(@offsetOf(c.diosix_guest_info_t, "cpu_khz_ticks") == 24);
    std.debug.assert(
        @offsetOf(lib.GuestInfo, "vcpus") ==
            @offsetOf(c.diosix_guest_info_t, "vcpus"),
    );
    std.debug.assert(@offsetOf(c.diosix_guest_info_t, "vcpus") == 32);
    std.debug.assert(@sizeOf(lib.MissionArgs) == 7320);
    std.debug.assert(@sizeOf(c.diosix_mission_args_t) == 7320);
    std.debug.assert(
        @offsetOf(lib.MissionArgs, "quorum_required") ==
            @offsetOf(c.diosix_mission_args_t, "quorum_required"),
    );
    std.debug.assert(
        @offsetOf(c.diosix_mission_args_t, "quorum_required") == 7284,
    );
    std.debug.assert(
        @offsetOf(lib.MissionArgs, "quorum_total") ==
            @offsetOf(c.diosix_mission_args_t, "quorum_total"),
    );
    std.debug.assert(
        @offsetOf(c.diosix_mission_args_t, "quorum_total") == 7285,
    );
    std.debug.assert(
        @offsetOf(lib.MissionArgs, "standby_replicas") ==
            @offsetOf(c.diosix_mission_args_t, "standby_replicas"),
    );
    std.debug.assert(
        @offsetOf(c.diosix_mission_args_t, "standby_replicas") == 7286,
    );
    std.debug.assert(
        @as(usize, c.DIOSIX_MISSION_SIGN_MSG_LEN) == lib.MISSION_SIGN_MSG_LEN,
    );
    std.debug.assert(
        @as(usize, c.DIOSIX_SNAPSHOT_ARCH_BYTES) ==
            @sizeOf(lib.SnapshotArchState),
    );
}

test "libdiosix: C header ABI sizes and offsets match Zig ABI" {
    try std.testing.expectEqual(@sizeOf(lib.HypervisorInfo), @sizeOf(
        c.diosix_hv_info_t,
    ));
    try std.testing.expectEqual(@sizeOf(lib.GuestInfo), @sizeOf(
        c.diosix_guest_info_t,
    ));
    try std.testing.expectEqual(@sizeOf(lib.Event), @sizeOf(c.diosix_event_t));
    try std.testing.expectEqual(@sizeOf(lib.RunArgs), @sizeOf(
        c.diosix_run_args_t,
    ));
    try std.testing.expectEqual(@sizeOf(lib.QuotaArgs), @sizeOf(
        c.diosix_quota_args_t,
    ));
    try std.testing.expectEqual(@sizeOf(lib.CharterArgs), @sizeOf(
        c.diosix_charter_args_t,
    ));
    try std.testing.expectEqual(@sizeOf(lib.MissionArgs), @sizeOf(
        c.diosix_mission_args_t,
    ));
    try std.testing.expectEqual(@sizeOf(lib.MissionVoteArgs), @sizeOf(
        c.diosix_mission_vote_args_t,
    ));
    try std.testing.expectEqual(@sizeOf(lib.ContainmentArgs), @sizeOf(
        c.diosix_containment_args_t,
    ));
    try std.testing.expectEqual(@sizeOf(lib.FlowStatsArgs), @sizeOf(
        c.diosix_flow_stats_args_t,
    ));

    try std.testing.expectEqual(
        @offsetOf(lib.HypervisorInfo, "build_desc"),
        @offsetOf(c.diosix_hv_info_t, "build_desc"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.GuestInfo, "delegated_ram_pages"),
        @offsetOf(c.diosix_guest_info_t, "delegated_ram_pages"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.GuestInfo, "runqueue_wait_khz_ticks"),
        @offsetOf(c.diosix_guest_info_t, "runqueue_wait_khz_ticks"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.GuestInfo, "throttled_windows"),
        @offsetOf(c.diosix_guest_info_t, "throttled_windows"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.GuestInfo, "stage2_faults"),
        @offsetOf(c.diosix_guest_info_t, "stage2_faults"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.GuestInfo, "mmio_traps"),
        @offsetOf(c.diosix_guest_info_t, "mmio_traps"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.MissionArgs, "voter_count"),
        @offsetOf(c.diosix_mission_args_t, "voter_count"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.MissionArgs, "version"),
        @offsetOf(c.diosix_mission_args_t, "version"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.MissionArgs, "eligible_stake_pages"),
        @offsetOf(c.diosix_mission_args_t, "eligible_stake_pages"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.CharterArgs, "ratified_mask"),
        @offsetOf(c.diosix_charter_args_t, "ratified_mask"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.MissionVoteArgs, "caller_stake_pages"),
        @offsetOf(c.diosix_mission_vote_args_t, "caller_stake_pages"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.ContainmentArgs, "security_traps"),
        @offsetOf(c.diosix_containment_args_t, "security_traps"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.ContainmentArgs, "flags"),
        @offsetOf(c.diosix_containment_args_t, "flags"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.FlowStatsArgs, "distinct_peers"),
        @offsetOf(c.diosix_flow_stats_args_t, "distinct_peers"),
    );
    try std.testing.expectEqual(
        @offsetOf(lib.FlowStatsArgs, "upward_syn_probes"),
        @offsetOf(c.diosix_flow_stats_args_t, "upward_syn_probes"),
    );
}

test "libdiosix: C ABI error guards and strerror" {
    var ctx: ?*anyopaque = null;
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.diosix_open_status(null, &ctx),
    );
    try std.testing.expectEqual(
        c_abi.ERR_NO_DEVICE,
        c_abi.diosix_open_status("/nonexistent/diosix", &ctx),
    );
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.diosix_drop_trust(null),
    );
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.diosix_wait_event(null, lib.CID_SELF, 0, null),
    );
    try std.testing.expectEqualStrings(
        "ok",
        std.mem.span(c_abi.diosix_strerror(c_abi.OK)),
    );
    try std.testing.expectEqualStrings(
        "would block",
        std.mem.span(c_abi.diosix_strerror(c_abi.ERR_WOULD_BLOCK)),
    );
    try std.testing.expectEqual(
        lib.RunFlags.DMA_TRUSTED,
        @as(u64, c.DIOSIX_RUN_FLAG_DMA_TRUSTED),
    );
    try std.testing.expectEqual(
        lib.MmioPassFlags.QUERY_RAM,
        @as(u64, c.DIOSIX_MMIO_FLAG_QUERY_RAM),
    );
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.pt.diosix_map_child_mmio(
            null,
            2,
            0x3000_0000,
            0x3000_0000,
            4096,
            0,
        ),
    );
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.pt.diosix_query_child_ram(null, 2, null, null, null),
    );
    var out_irq: u32 = 0;
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.pt.diosix_delegate_child_irq(null, 2, 32, 32, 0, &out_irq),
    );
    try std.testing.expectEqual(
        @as(usize, 1536),
        @as(usize, c.DIOSIX_MAX_WHISPER_BYTES),
    );
    try std.testing.expectEqual(
        lib.MAX_CTRL_BYTES,
        @as(usize, c.DIOSIX_MAX_CTRL_BYTES),
    );
    try std.testing.expectEqual(
        lib.MapChildMemFlags.READ,
        @as(u64, c.DIOSIX_MAP_CHILD_READ),
    );
    try std.testing.expectEqual(
        lib.MapChildMemFlags.WRITE,
        @as(u64, c.DIOSIX_MAP_CHILD_WRITE),
    );
    try std.testing.expectEqual(
        lib.MapChildMemFlags.READ_ONLY_NO_ALLOC,
        @as(u64, c.DIOSIX_MAP_CHILD_READ_ONLY_NO_ALLOC),
    );
    try std.testing.expectEqual(
        @as(u8, @backingInt(lib.CharterRatifyOp.steward_default)),
        @as(u8, c.DIOSIX_RATIFY_OP_STEWARD_DEFAULT),
    );
    try std.testing.expectEqual(
        @as(u8, @backingInt(lib.CharterRatifyOp.amend_charter)),
        @as(u8, c.DIOSIX_RATIFY_OP_AMEND_CHARTER),
    );
    try std.testing.expectEqual(
        @as(u8, @backingInt(lib.CharterRatifyOp.root_failover)),
        @as(u8, c.DIOSIX_RATIFY_OP_ROOT_FAILOVER),
    );
    try std.testing.expectEqual(
        @as(u8, @backingInt(lib.CharterRatifyOp.reset_steward)),
        @as(u8, c.DIOSIX_RATIFY_OP_RESET_STEWARD),
    );
    try std.testing.expectEqual(
        @as(u8, @backingInt(lib.CharterRatifyOp.root_terminate_steward)),
        @as(u8, c.DIOSIX_RATIFY_OP_ROOT_TERMINATE_STEWARD),
    );
    try std.testing.expectEqual(
        @as(u8, @backingInt(lib.CharterRatifyOp.root_quota_steward)),
        @as(u8, c.DIOSIX_RATIFY_OP_ROOT_QUOTA_STEWARD),
    );
    try std.testing.expectEqual(
        @as(u8, @backingInt(lib.CharterRatifyOp.root_contain_steward)),
        @as(u8, c.DIOSIX_RATIFY_OP_ROOT_CONTAIN_STEWARD),
    );
    try std.testing.expectEqual(
        @as(u8, @backingInt(lib.CharterRatifyOp.root_run_steward)),
        @as(u8, c.DIOSIX_RATIFY_OP_ROOT_RUN_STEWARD),
    );
    try std.testing.expectEqual(
        @as(u8, @backingInt(lib.CharterRatifyOp.host_shutdown)),
        @as(u8, c.DIOSIX_RATIFY_OP_HOST_SHUTDOWN),
    );
    try std.testing.expectEqual(
        @as(c_int, c.DIOSIX_ERR_BUSY),
        c_abi.mapErr(error.Busy),
    );
    try std.testing.expectEqual(
        @as(c_int, c.DIOSIX_ERR_INTERRUPTED),
        c_abi.mapErr(error.Interrupted),
    );
    try std.testing.expectEqual(
        @as(c_int, c.DIOSIX_ERR_BAD_ADDRESS),
        c_abi.mapErr(error.BadAddress),
    );
    try std.testing.expectEqual(
        @as(c_int, c.DIOSIX_ERR_ALREADY_EXISTS),
        c_abi.mapErr(error.AlreadyExists),
    );
    try std.testing.expectEqualStrings(
        "device or resource busy",
        std.mem.span(c_abi.diosix_strerror(c_abi.ERR_BUSY)),
    );
    try std.testing.expectEqualStrings(
        "already exists",
        std.mem.span(c_abi.diosix_strerror(c_abi.ERR_ALREADY_EXISTS)),
    );
    var votes: u64 = 0;
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.gov.diosix_ratify_charter(null, 2, &votes),
    );
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.gov.diosix_ratify_charter_op(
            null,
            2,
            c.DIOSIX_RATIFY_OP_AMEND_CHARTER,
            0,
            &votes,
        ),
    );
    var ctrl_buf: [16]u8 = @splat(0);
    var ctrl_len: usize = 0;
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.gov.diosix_ctrl_send(
            null,
            2,
            &ctrl_buf,
            ctrl_buf.len,
            &ctrl_len,
        ),
    );
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.gov.diosix_ctrl_recv(
            null,
            0,
            &ctrl_buf,
            ctrl_buf.len,
            &ctrl_len,
        ),
    );
    try std.testing.expectEqual(
        lib.CHARTER_HASH_LEN,
        @as(usize, c.DIOSIX_CHARTER_HASH_LEN),
    );
    try std.testing.expectEqual(
        lib.MISSION_PUBKEY_LEN,
        @as(usize, c.DIOSIX_MISSION_PUBKEY_LEN),
    );
    try std.testing.expectEqual(
        lib.MISSION_SIG_LEN,
        @as(usize, c.DIOSIX_MISSION_SIG_LEN),
    );
    try std.testing.expectEqual(
        lib.WAIT_EVENT_SECURITY_TRAP_FLAG,
        @as(u64, c.DIOSIX_WAIT_EVENT_SECURITY_TRAP_FLAG),
    );
    try std.testing.expectEqual(
        lib.ContainmentFlags.TRAP_LATERAL_SCAN,
        @as(u32, c.DIOSIX_CONTAINMENT_FLAG_TRAP_LATERAL),
    );
    try std.testing.expectEqual(
        @backingInt(lib.SecurityTrapKind.east_west_lateral_scan),
        @as(u8, c.DIOSIX_TRAP_EAST_WEST_SCAN),
    );
    try std.testing.expectEqual(
        @backingInt(lib.SnapshotOp.save_arch),
        @as(u64, c.DIOSIX_SNAPSHOT_OP_SAVE_ARCH),
    );
}

test "libdiosix: generation-tagged handles prevent stale ABA reuse" {
    var h1: ?*anyopaque = null;
    try std.testing.expectEqual(
        c_abi.OK,
        c_abi.diosix_open_status("/dev/null", &h1),
    );
    try std.testing.expect(h1 != null);
    try std.testing.expect(c_abi.diosix_fd(h1) >= 0);

    c_abi.diosix_close(h1);
    // Double close and stale handle use must fail cleanly.
    c_abi.diosix_close(h1);
    try std.testing.expectEqual(c_abi.ERR_INVALID_ARG, c_abi.diosix_fd(h1));

    // Reopen reuses the same pool slot with a new generation.
    var h2: ?*anyopaque = null;
    try std.testing.expectEqual(
        c_abi.OK,
        c_abi.diosix_open_status("/dev/null", &h2),
    );
    defer c_abi.diosix_close(h2);
    try std.testing.expect(h2 != null);
    try std.testing.expect(h2 != h1);
    // Stale handle h1 must neither borrow nor close h2!
    try std.testing.expectEqual(c_abi.ERR_INVALID_ARG, c_abi.diosix_fd(h1));
    c_abi.diosix_close(h1);
    try std.testing.expect(c_abi.diosix_fd(h2) >= 0);
}

test "libdiosix: concurrent open/close/borrow stress has no race or livelock" {
    const Shared = struct {
        handle: std.atomic.Value(usize) = .init(0),
        stop: std.atomic.Value(bool) = .init(false),
    };
    var shared: Shared = .{};

    const Worker = struct {
        fn reader(s: *Shared) void {
            while (!s.stop.load(.acquire)) {
                const raw = s.handle.load(.acquire);
                if (raw != 0) {
                    const ctx: ?*anyopaque = @ptrFromInt(raw);
                    const fd = c_abi.diosix_fd(ctx);
                    // Must either succeed with valid fd or reject cleanly.
                    std.debug.assert(fd >= 0 or fd == c_abi.ERR_INVALID_ARG);
                }
            }
        }
    };

    var threads: [3]std.Thread = undefined;
    for (&threads) |*th| {
        th.* = try std.Thread.spawn(.{}, Worker.reader, .{&shared});
    }

    for (0..400) |_| {
        var ctx: ?*anyopaque = null;
        try std.testing.expectEqual(
            c_abi.OK,
            c_abi.diosix_open_status("/dev/null", &ctx),
        );
        shared.handle.store(@intFromPtr(ctx.?), .release);
        std.atomic.spinLoopHint();
        c_abi.diosix_close(ctx);
        // Closing again after drain must be a safe no-op.
        c_abi.diosix_close(ctx);
    }

    shared.stop.store(true, .release);
    for (threads) |th| th.join();
    shared.handle.store(0, .release);

    // Verify all pool slots drained cleanly to CTX_FREE.
    var slots: [64]?*anyopaque = @splat(null);
    for (&slots) |*s| {
        try std.testing.expectEqual(
            c_abi.OK,
            c_abi.diosix_open_status("/dev/null", s),
        );
    }
    for (slots) |s| c_abi.diosix_close(s);
}

test "libdiosix: diosix_close waits on futex and wakes when borrow releases" {
    var ctx: ?*anyopaque = null;
    try std.testing.expectEqual(
        c_abi.OK,
        c_abi.diosix_open_status("/dev/null", &ctx),
    );
    const borrow = c_abi.acquireClient(ctx) orelse
        return error.TestUnexpectedResult;
    var closed = std.atomic.Value(bool).init(false);
    const Closer = struct {
        fn run(h: ?*anyopaque, done: *std.atomic.Value(bool)) void {
            c_abi.diosix_close(h);
            done.store(true, .release);
        }
    };
    const th = try std.Thread.spawn(.{}, Closer.run, .{ ctx, &closed });
    const ts = std.os.linux.timespec{ .sec = 0, .nsec = 5_000_000 };
    _ = std.os.linux.nanosleep(&ts, null);
    try std.testing.expect(!closed.load(.acquire));
    borrow.release();
    th.join();
    try std.testing.expect(closed.load(.acquire));
    try std.testing.expectEqual(c_abi.ERR_INVALID_ARG, c_abi.diosix_fd(ctx));
}
