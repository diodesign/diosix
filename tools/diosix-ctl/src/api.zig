// Diosix Guest Control API wrapper re-exporting shared libdiosix.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const lib = @import("libdiosix");

pub const DEFAULT_DEVICE_PATH = lib.DEFAULT_DEVICE_PATH;
pub const CID_PARENT = lib.CID_PARENT;
pub const CID_SELF = lib.CID_SELF;
pub const CID_FIRST_CHILD = lib.CID_FIRST_CHILD;
pub const MAX_CHILD_PCPU_QUOTA_PCT = lib.MAX_CHILD_PCPU_QUOTA_PCT;
pub const DEFAULT_RETAINED_PCPU_PCT = lib.DEFAULT_RETAINED_PCPU_PCT;
pub const DEFAULT_CHILD_PCPU_QUOTA_PCT = lib.DEFAULT_CHILD_PCPU_QUOTA_PCT;
pub const MAX_GUEST_VCPUS = lib.MAX_GUEST_VCPUS;
pub const QUOTA_ZERO_SENTINEL = lib.QUOTA_ZERO_SENTINEL;

pub const TargetArch = lib.TargetArch;
pub const BUILD_COMMIT_LEN = lib.BUILD_COMMIT_LEN;
pub const HOST_CPU_ISA_LEN = lib.HOST_CPU_ISA_LEN;
pub const BUILD_DESC_LEN = lib.BUILD_DESC_LEN;
pub const HypervisorFeature = lib.HypervisorFeature;
pub const HypervisorInfo = lib.HypervisorInfo;
pub const EventType = lib.EventType;
pub const Event = lib.Event;
pub const WAIT_EVENT_FLAG_NOHANG = lib.WAIT_EVENT_FLAG_NOHANG;
pub const GuestInfo = lib.GuestInfo;
pub const RunFlags = lib.RunFlags;
pub const CharterArgs = lib.CharterArgs;
pub const CharterRatifyOp = lib.CharterRatifyOp;
pub const CHARTER_HASH_LEN = lib.CHARTER_HASH_LEN;
pub const MISSION_PUBKEY_LEN = lib.MISSION_PUBKEY_LEN;
pub const MISSION_SIG_LEN = lib.MISSION_SIG_LEN;
pub const MISSION_SIGN_MSG_LEN = lib.MISSION_SIGN_MSG_LEN;
pub const MissionFlags = lib.MissionFlags;
pub const MissionArgs = lib.MissionArgs;
pub const MissionVoteDecision = lib.MissionVoteDecision;
pub const MissionVoteArgs = lib.MissionVoteArgs;
pub const buildMissionSignMessageInto = lib.buildMissionSignMessageInto;
pub const hashMissionProposal = lib.hashMissionProposal;
pub const NetPolicyFlags = lib.NetPolicyFlags;
pub const MAX_CHILD_MMIO_SIZE_BYTES = lib.MAX_CHILD_MMIO_SIZE_BYTES;
pub const MmioPassFlags = lib.MmioPassFlags;
pub const MapChildMemFlags = lib.MapChildMemFlags;
pub const ContainmentMode = lib.ContainmentMode;
pub const ContainmentFlags = lib.ContainmentFlags;
pub const ContainmentArgs = lib.ContainmentArgs;
pub const FlowStatsArgs = lib.FlowStatsArgs;
pub const SecurityTrapKind = lib.SecurityTrapKind;
pub const WAIT_EVENT_SECURITY_TRAP_FLAG = lib.WAIT_EVENT_SECURITY_TRAP_FLAG;
pub const SnapshotArchState = lib.SnapshotArchState;

pub const DiosixClient = lib.DiosixClient;

test "api: re-exports libdiosix client and ABI" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(usize, 2592), MISSION_PUBKEY_LEN);
}
