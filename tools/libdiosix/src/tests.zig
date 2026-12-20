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
const c_abi = @import("c_abi.zig");

test "libdiosix: wire submodules" {
    _ = lib;
    _ = gov;
    _ = pt;
    _ = ct;
    _ = snap;
    _ = c_abi;
    std.testing.refAllDecls(lib);
    std.testing.refAllDecls(gov);
    std.testing.refAllDecls(pt);
    std.testing.refAllDecls(ct);
    std.testing.refAllDecls(snap);
    std.testing.refAllDecls(c_abi);
    std.testing.refAllDecls(c_abi.pt);
    std.testing.refAllDecls(c_abi.ct);
    std.testing.refAllDecls(c_abi.gov);
    std.testing.refAllDecls(c_abi.snap);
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
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.pt.diosix_delegate_child_irq(null, 2, 32, 32, 0),
    );
    try std.testing.expectEqual(
        @as(usize, 1536),
        @as(usize, c.DIOSIX_MAX_WHISPER_BYTES),
    );
    var votes: u64 = 0;
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.gov.diosix_ratify_charter(null, 2, &votes),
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
