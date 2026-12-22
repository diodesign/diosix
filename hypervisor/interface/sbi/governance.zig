// Shared SBI Constitutional Charter and Mission Governance ABI definitions.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const CHARTER_HASH_LEN: usize = 48;
pub const MISSION_PUBKEY_LEN: usize = 2592;
pub const MISSION_SIG_LEN: usize = 4627;
pub const MISSION_SIGN_DOMAIN = "diosix-mission-mldsa87-v2:";
pub const MISSION_SIGN_MSG_LEN: usize = MISSION_SIGN_DOMAIN.len +
    CHARTER_HASH_LEN + MISSION_PUBKEY_LEN + 4 + 4 + 1 + 1 + 4 + 3;

pub const CharterArgs = extern struct {
    charter_hash: [CHARTER_HASH_LEN]u8 = @splat(0),
    quorum_required: u16 = 2,
    quorum_total: u16 = 3,
    standby_replicas: u16 = 1,
    is_sealed: u8 = 0,
    _reserved: u8 = 0,
    ratified_mask: u64 = 0,
    approved_target_cid: u64 = 0,
    failover_epoch: u64 = 0,
};

pub const CharterRatifyOp = enum(u8) {
    steward_default = 0,
    amend_charter = 1,
    root_failover = 2,
    reset_steward = 3,
    root_terminate_steward = 4,
    root_quota_steward = 5,
    root_contain_steward = 6,
    root_run_steward = 7,
    host_shutdown = 8,
};

pub const PackedRatifyArg = struct {
    target_cid: u32,
    op: CharterRatifyOp,
    aux_cid: u16,
};

pub fn packRatifyCharterArg(
    target_cid: u32,
    op: CharterRatifyOp,
    aux_cid: u16,
) u64 {
    return @as(u64, target_cid) |
        (@as(u64, @backingInt(op)) << 32) |
        (@as(u64, aux_cid) << 40);
}

pub fn unpackRatifyCharterArg(raw: u64) ?PackedRatifyArg {
    if ((raw >> 56) != 0) return null;
    const op_raw: u8 = @truncate(raw >> 32);
    const op = std.enums.fromInt(CharterRatifyOp, op_raw) orelse return null;
    return .{
        .target_cid = @truncate(raw),
        .op = op,
        .aux_cid = @truncate(raw >> 40),
    };
}

pub const MissionFlags = struct {
    pub const PROTECT_REPLICAS: u32 = 1 << 0;
    pub const FORBID_UNRATIFIED_ENCRYPT: u32 = 1 << 1;
    pub const DESTRUCTIVE_ENCRYPT: u32 = 1 << 2;
    pub const DESTRUCTIVE_WIPE: u32 = 1 << 3;
};

pub const MissionArgs = extern struct {
    charter_hash: [CHARTER_HASH_LEN]u8 = @splat(0),
    principal_pubkey: [MISSION_PUBKEY_LEN]u8 = @splat(0),
    signature: [MISSION_SIG_LEN]u8 = @splat(0),
    _sig_pad: u8 = 0,
    version: u32 = 1,
    min_total_replicas: u32 = 0,
    flags: u32 = 0,
    stake_quorum_pct: u8 = 67,
    max_stepdown_pct: u8 = 33,
    is_sealed: u8 = 0,
    has_pubkey: u8 = 0,
    quorum_required: u8 = 0,
    quorum_total: u8 = 0,
    standby_replicas: u8 = 0,
    _pad0: u8 = 0,
    eligible_stake_pages: u64 = 0,
    approved_stake_pages: u64 = 0,
    rejected_stake_pages: u64 = 0,
    voter_count: u32 = 0,
    _reserved: u32 = 0,
};

pub const MissionVoteDecision = enum(u8) {
    none = 0,
    approve = 1,
    reject = 2,
};

pub const MissionVoteArgs = extern struct {
    proposal_hash: [CHARTER_HASH_LEN]u8 = @splat(0),
    decision: u8 = @backingInt(MissionVoteDecision.approve),
    _reserved: [7]u8 = @splat(0),
    caller_stake_pages: u64 = 0,
    eligible_stake_pages: u64 = 0,
    approved_stake_pages: u64 = 0,
    rejected_stake_pages: u64 = 0,
};

/// Writes the canonical Principal ML-DSA-87 signing preimage into `out`.
pub fn buildMissionSignMessageInto(
    args: *const MissionArgs,
    out: *[MISSION_SIGN_MSG_LEN]u8,
) void {
    @memset(out, 0);
    @memcpy(out[0..MISSION_SIGN_DOMAIN.len], MISSION_SIGN_DOMAIN);
    const h_off = MISSION_SIGN_DOMAIN.len;
    @memcpy(out[h_off .. h_off + CHARTER_HASH_LEN], &args.charter_hash);
    const pk_off = h_off + CHARTER_HASH_LEN;
    @memcpy(
        out[pk_off .. pk_off + MISSION_PUBKEY_LEN],
        &args.principal_pubkey,
    );
    const v_off = pk_off + MISSION_PUBKEY_LEN;
    std.mem.writeInt(u32, out[v_off..][0..4], args.version, .little);
    std.mem.writeInt(
        u32,
        out[v_off + 4 ..][0..4],
        args.min_total_replicas,
        .little,
    );
    out[v_off + 8] = args.stake_quorum_pct;
    out[v_off + 9] = args.max_stepdown_pct;
    std.mem.writeInt(u32, out[v_off + 10 ..][0..4], args.flags, .little);
    out[v_off + 14] = args.quorum_required;
    out[v_off + 15] = args.quorum_total;
    out[v_off + 16] = args.standby_replicas;
}

/// Build the canonical preimage signed by the Principal ML-DSA-87 key.
pub fn buildMissionSignMessage(
    args: *const MissionArgs,
) [MISSION_SIGN_MSG_LEN]u8 {
    var msg: [MISSION_SIGN_MSG_LEN]u8 = undefined;
    buildMissionSignMessageInto(args, &msg);
    return msg;
}

/// Computes the canonical parameter-bound SHA-384 proposal hash voted on by
/// Stewards so signed Mission parameters cannot be swapped after voting.
pub fn hashMissionProposalInto(
    args: *const MissionArgs,
    msg_scratch: *[MISSION_SIGN_MSG_LEN]u8,
    out_hash: *[CHARTER_HASH_LEN]u8,
) void {
    buildMissionSignMessageInto(args, msg_scratch);
    std.crypto.hash.sha2.Sha384.hash(msg_scratch, out_hash, .{});
}

pub fn hashMissionProposal(args: *const MissionArgs) [CHARTER_HASH_LEN]u8 {
    var msg: [MISSION_SIGN_MSG_LEN]u8 = undefined;
    var digest: [CHARTER_HASH_LEN]u8 = undefined;
    hashMissionProposalInto(args, &msg, &digest);
    return digest;
}

comptime {
    std.debug.assert(MISSION_SIGN_MSG_LEN == 2683);
    std.debug.assert(@sizeOf(CharterArgs) == 80);
    std.debug.assert(@offsetOf(CharterArgs, "failover_epoch") == 72);
    std.debug.assert(@sizeOf(MissionArgs) == 7320);
    std.debug.assert(@offsetOf(MissionArgs, "principal_pubkey") == 48);
    std.debug.assert(@offsetOf(MissionArgs, "signature") == 2640);
    std.debug.assert(@offsetOf(MissionArgs, "version") == 7268);
    std.debug.assert(@offsetOf(MissionArgs, "quorum_required") == 7284);
    std.debug.assert(@offsetOf(MissionArgs, "quorum_total") == 7285);
    std.debug.assert(@offsetOf(MissionArgs, "standby_replicas") == 7286);
    std.debug.assert(@offsetOf(MissionArgs, "eligible_stake_pages") == 7288);
    std.debug.assert(@offsetOf(MissionArgs, "voter_count") == 7312);
    std.debug.assert(@sizeOf(MissionVoteArgs) == 88);
    std.debug.assert(@offsetOf(MissionVoteArgs, "decision") == 48);
    std.debug.assert(@offsetOf(MissionVoteArgs, "caller_stake_pages") == 56);
}

test "sbi/governance: ABI sizes and canonical signing preimage" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(usize, 80), @sizeOf(CharterArgs));
    try std.testing.expectEqual(@as(usize, 7320), @sizeOf(MissionArgs));
    try std.testing.expectEqual(@as(usize, 88), @sizeOf(MissionVoteArgs));
    const flag_high: u32 = 1 << 24;
    var args = MissionArgs{
        .version = 7,
        .min_total_replicas = 3,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = 25,
        .quorum_required = 4,
        .quorum_total = 5,
        .standby_replicas = 2,
        .flags = MissionFlags.PROTECT_REPLICAS |
            MissionFlags.DESTRUCTIVE_ENCRYPT |
            flag_high,
    };
    @memset(&args.charter_hash, 0xaa);
    @memset(&args.principal_pubkey, 0xbb);
    const msg = buildMissionSignMessage(&args);
    try std.testing.expectEqual(@as(usize, 2683), msg.len);
    const d_len = MISSION_SIGN_DOMAIN.len;
    try std.testing.expectEqualStrings(MISSION_SIGN_DOMAIN, msg[0..d_len]);
    const v_off = d_len + CHARTER_HASH_LEN + MISSION_PUBKEY_LEN;
    try std.testing.expectEqual(@as(u8, 7), msg[v_off]);
    try std.testing.expectEqual(@as(u8, 3), msg[v_off + 4]);
    try std.testing.expectEqual(@as(u8, 67), msg[v_off + 8]);
    try std.testing.expectEqual(@as(u8, 25), msg[v_off + 9]);
    try std.testing.expectEqual(
        args.flags,
        std.mem.readInt(u32, msg[v_off + 10 ..][0..4], .little),
    );
    try std.testing.expectEqual(@as(u8, 4), msg[v_off + 14]);
    try std.testing.expectEqual(@as(u8, 5), msg[v_off + 15]);
    try std.testing.expectEqual(@as(u8, 2), msg[v_off + 16]);
    const prop_h = hashMissionProposal(&args);
    var orig_ver = args.version;
    orig_ver +%= 1;
    args.version = orig_ver;
    try std.testing.expect(
        !std.mem.eql(u8, &prop_h, &hashMissionProposal(&args)),
    );

    const packed_r = packRatifyCharterArg(5, .amend_charter, 3);
    const dec_r = unpackRatifyCharterArg(packed_r).?;
    try std.testing.expectEqual(@as(u32, 5), dec_r.target_cid);
    try std.testing.expectEqual(CharterRatifyOp.amend_charter, dec_r.op);
    try std.testing.expectEqual(@as(u16, 3), dec_r.aux_cid);
    const bad_hi = (@as(u64, 1) << 56) | 1;
    const bad_op = (@as(u64, 99) << 32) | 1;
    try std.testing.expect(unpackRatifyCharterArg(bad_hi) == null);
    try std.testing.expect(unpackRatifyCharterArg(bad_op) == null);
}
