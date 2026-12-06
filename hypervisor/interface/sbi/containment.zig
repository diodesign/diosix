// Shared SBI Subtree Containment ABI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const DIOSIX_FUNC_CONTAINMENT: usize = 35;

pub const ContainmentOp = enum(u64) {
    query = 0,
    set_mode = 1,
    query_flow = 2,
};

pub const ContainmentMode = enum(u8) {
    normal = 0,
    restricted = 1,
    jail = 2,
};

pub const WAIT_EVENT_SECURITY_TRAP_FLAG: u64 = 0x4000_0000;

pub const SecurityTrapKind = enum(u8) {
    none = 0,
    sbi_privilege_violation = 1,
    stage2_guard_fault = 2,
    l2_frame_spoof = 3,
    upward_port_probe = 4,
    east_west_lateral_scan = 5,
};

pub const ContainmentFlags = struct {
    pub const SUBTREE_INHERITED: u32 = 1 << 0;
    pub const AUTO_JAILED_ON_TRAP: u32 = 1 << 1;
    pub const TRAP_SBI_VIOLATION: u32 = 1 << 2;
    pub const TRAP_STAGE2_GUARD: u32 = 1 << 3;
    pub const TRAP_L2_SPOOF: u32 = 1 << 4;
    pub const TRAP_UPWARD_PROBE: u32 = 1 << 5;
    pub const TRAP_LATERAL_SCAN: u32 = 1 << 6;
};

pub const ContainmentArgs = extern struct {
    target_cid: u64 = 0,
    mode: u8 = 0,
    effective_mode: u8 = 0,
    security_traps: u16 = 0,
    flags: u32 = 0,
    containment_epoch: u64 = 0,
    root_heartbeat_ticks: u64 = 0,

    pub fn effectiveMode(self: ContainmentArgs) ContainmentMode {
        return std.enums.fromInt(ContainmentMode, self.effective_mode) orelse
            .jail;
    }
};

pub const FlowStatsArgs = extern struct {
    target_cid: u64 = 0,
    tx_packets: u64 = 0,
    tx_bytes: u64 = 0,
    rx_packets: u64 = 0,
    rx_bytes: u64 = 0,
    lateral_probes: u16 = 0,
    spoof_drops: u16 = 0,
    distinct_peers: u16 = 0,
    upward_syn_probes: u16 = 0,
};

comptime {
    std.debug.assert(@sizeOf(ContainmentArgs) == 32);
    std.debug.assert(@offsetOf(ContainmentArgs, "security_traps") == 10);
    std.debug.assert(@offsetOf(ContainmentArgs, "flags") == 12);
    std.debug.assert(@sizeOf(FlowStatsArgs) == 48);
    std.debug.assert(@offsetOf(FlowStatsArgs, "distinct_peers") == 44);
    std.debug.assert(@offsetOf(FlowStatsArgs, "upward_syn_probes") == 46);
}

test "sbi/containment: ABI struct size and enums" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(ContainmentArgs));
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(FlowStatsArgs));
    try std.testing.expectEqual(
        @as(usize, 10),
        @offsetOf(ContainmentArgs, "security_traps"),
    );
    try std.testing.expectEqual(
        @as(usize, 12),
        @offsetOf(ContainmentArgs, "flags"),
    );
    try std.testing.expectEqual(@as(u8, 2), @backingInt(ContainmentMode.jail));
}
