// Pure Constitutional Charter quorum & sealing state machine (INV-GOV-001).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sbi = @import("interface").sbi;

pub const MAX_STEWARD_QUORUM_TOTAL: u16 = 62;
pub const MAX_STEWARD_CID_EXCL: usize =
    @as(usize, sbi.CID_FIRST_CHILD) + MAX_STEWARD_QUORUM_TOTAL;

comptime {
    std.debug.assert(MAX_STEWARD_CID_EXCL <= @bitSizeOf(u64));
    std.debug.assert(sbi.CID_FIRST_CHILD < MAX_STEWARD_CID_EXCL);
}

pub fn isZeroHash(hash: *const [sbi.CHARTER_HASH_LEN]u8) bool {
    comptime std.debug.assert(sbi.CHARTER_HASH_LEN == 48);
    var acc: u64 = 0;
    inline for (0..6) |w| {
        acc |= std.mem.readInt(u64, hash[w * 8 ..][0..8], .little);
    }
    return acc == 0;
}

pub const SealError = error{
    NotRootBeforeSeal,
    RootDeniedAfterSeal,
    NeedQuorum,
    InvalidParams,
};

/// Parameterized Charter quorum table so production runs with all 62 stewards
/// (`QuorumState = QuorumTable(62)`) while bounded relational proofs verify
/// exact quorum semantics on `QuorumTable(4)` alongside a loop-free 64-CID
/// bounds proof on production `QuorumState`.
pub fn QuorumTable(comptime max_stewards: usize) type {
    comptime {
        std.debug.assert(max_stewards >= 1);
        std.debug.assert(
            @as(usize, sbi.CID_FIRST_CHILD) + max_stewards <= @bitSizeOf(u64),
        );
    }

    return struct {
        const Self = @This();

        pub const MAX_CID_EXCL: usize =
            @as(usize, sbi.CID_FIRST_CHILD) + max_stewards;
        pub const MAX_QUORUM_TOTAL: u16 = @intCast(max_stewards);
        pub const StewardCid =
            std.math.IntFittingRange(sbi.CID_FIRST_CHILD, MAX_CID_EXCL - 1);
        pub const VALID_STEWARD_MASK: u64 = blk: {
            var mask: u64 = 0;
            for (sbi.CID_FIRST_CHILD..MAX_CID_EXCL) |cid| {
                mask |= (@as(u64, 1) << @intCast(cid));
            }
            break :blk mask;
        };

        sealed: bool = false,
        steward_sealed: bool = false,
        charter_hash: [sbi.CHARTER_HASH_LEN]u8 = @splat(0),
        quorum_required: u16 = @min(@as(u16, 2), MAX_QUORUM_TOTAL),
        quorum_total: u16 = @min(@as(u16, 3), MAX_QUORUM_TOTAL),
        standby_replicas: u16 = 1,
        ratified_mask: u64 = 0,
        vote_target_cids: [MAX_CID_EXCL]u64 = @splat(0),
        vote_ops: [MAX_CID_EXCL]u8 = @splat(0),
        vote_aux_cids: [MAX_CID_EXCL]u16 = @splat(0),
        approved_target_cid: u64 = 0,
        approved_op: u8 = 0,
        failover_epoch: u64 = 0,

        /// Total Steward CID validator guaranteeing shift & index safety.
        pub fn validateStewardCid(cid: usize) ?StewardCid {
            if (cid < sbi.CID_FIRST_CHILD or cid >= MAX_CID_EXCL) return null;
            return @intCast(cid);
        }

        /// Total quorum parameter validator (`1 <= required <= total <= max`).
        pub fn paramsValid(required: u16, total: u16) bool {
            return required >= 1 and
                required <= total and
                total <= MAX_QUORUM_TOTAL;
        }

        /// Pure executable Charter state invariant (`INV-GOV-001`).
        pub fn satisfiesQuorumInvariant(self: *const Self) bool {
            return paramsValid(self.quorum_required, self.quorum_total) and
                (self.ratified_mask & ~VALID_STEWARD_MASK) == 0;
        }

        /// Loop-free O(1) vote slot write with total CID bounds checking.
        pub fn storeVoteSlot(
            self: *Self,
            cid: usize,
            arg: sbi.PackedRatifyArg,
        ) ?StewardCid {
            const scid = validateStewardCid(cid) orelse return null;
            const idx: usize = scid;
            self.vote_target_cids[idx] = arg.target_cid;
            self.vote_ops[idx] = @backingInt(arg.op);
            self.vote_aux_cids[idx] = arg.aux_cid;
            self.ratified_mask |= (@as(u64, 1) << @as(u6, @intCast(idx)));
            return scid;
        }

        /// Loop-free O(1) single-Steward vote clear (prevents vote replay).
        pub fn clearStewardVote(self: *Self, cid: usize) void {
            const scid = validateStewardCid(cid) orelse return;
            const idx: usize = scid;
            self.ratified_mask &= ~(@as(u64, 1) << @as(u6, @intCast(idx)));
            self.vote_target_cids[idx] = 0;
            self.vote_ops[idx] = 0;
            self.vote_aux_cids[idx] = 0;
        }

        pub fn clearAllVotes(self: *Self) void {
            self.ratified_mask = 0;
            self.vote_target_cids = @splat(0);
            self.vote_ops = @splat(0);
            self.vote_aux_cids = @splat(0);
            self.approved_target_cid = 0;
            self.approved_op = 0;
        }

        pub fn countVotesForOp(
            self: *const Self,
            target_cid: u64,
            expected_op: sbi.CharterRatifyOp,
            expected_aux: u16,
        ) usize {
            const allow_default = (expected_op == .reset_steward or
                expected_op == .root_failover);
            const match_aux = (expected_op == .root_failover);
            const default_raw =
                @backingInt(sbi.CharterRatifyOp.steward_default);
            const expected_raw = @backingInt(expected_op);

            var count: usize = 0;
            for (sbi.CID_FIRST_CHILD..MAX_CID_EXCL) |cid| {
                const bit = @as(u64, 1) << @as(u6, @intCast(cid));
                const aux_ok = !match_aux or
                    self.vote_aux_cids[cid] == expected_aux;
                if ((self.ratified_mask & bit) != 0 and
                    self.vote_target_cids[cid] == target_cid and
                    aux_ok and
                    (self.vote_ops[cid] == expected_raw or
                        (allow_default and
                            self.vote_ops[cid] == default_raw)))
                {
                    count += 1;
                }
            }
            return count;
        }

        pub fn hasQuorumOp(
            self: *const Self,
            target_cid: usize,
            expected_op: sbi.CharterRatifyOp,
        ) bool {
            if (!self.sealed) return true;
            const votes = self.countVotesForOp(
                @intCast(target_cid),
                expected_op,
                0,
            );
            return votes >= self.quorum_required;
        }

        pub fn consumeQuorumOp(
            self: *Self,
            target_cid: usize,
            expected_op: sbi.CharterRatifyOp,
            expected_aux: u16,
        ) bool {
            if (!self.sealed) return true;
            const votes = self.countVotesForOp(
                @intCast(target_cid),
                expected_op,
                expected_aux,
            );
            if (votes >= self.quorum_required) {
                self.clearAllVotes();
                return true;
            }
            return false;
        }

        pub fn recordVote(
            self: *Self,
            steward_cid: usize,
            arg: sbi.PackedRatifyArg,
        ) usize {
            if (self.storeVoteSlot(steward_cid, arg) == null) return 0;
            const tally_op: sbi.CharterRatifyOp = switch (arg.op) {
                .steward_default => if (arg.target_cid == sbi.CID_SELF)
                    .root_failover
                else if (arg.target_cid >= sbi.CID_FIRST_CHILD)
                    .reset_steward
                else
                    .steward_default,
                else => arg.op,
            };
            const votes = self.countVotesForOp(
                arg.target_cid,
                tally_op,
                arg.aux_cid,
            );
            if (votes >= self.quorum_required) {
                self.approved_target_cid = arg.target_cid;
                self.approved_op = @backingInt(tally_op);
            }
            return votes;
        }

        /// Seals before seal (Root only) or amends after seal (Steward only
        /// with `.amend_charter` quorum for `CID_SELF`). Validates hash and
        /// quorum bounds before mutating any state.
        pub fn sealOrAmend(
            self: *Self,
            is_root: bool,
            is_steward: bool,
            in_args: sbi.CharterArgs,
        ) SealError!void {
            if (!paramsValid(in_args.quorum_required, in_args.quorum_total) or
                isZeroHash(&in_args.charter_hash))
            {
                return error.InvalidParams;
            }
            if (!self.sealed) {
                if (!is_root) return error.NotRootBeforeSeal;
            } else {
                if (!is_steward) return error.RootDeniedAfterSeal;
                if (!self.consumeQuorumOp(sbi.CID_SELF, .amend_charter, 0)) {
                    return error.NeedQuorum;
                }
            }
            self.sealed = true;
            self.steward_sealed = true;
            self.charter_hash = in_args.charter_hash;
            self.quorum_required = in_args.quorum_required;
            self.quorum_total = in_args.quorum_total;
            self.standby_replicas = in_args.standby_replicas;
            self.clearAllVotes();
        }

        /// Synchronizes Charter sealing and optional quorum parameters from
        /// Mission governance with total parameter & authority validation.
        pub fn syncFromMission(
            self: *Self,
            hash: [sbi.CHARTER_HASH_LEN]u8,
            has_stewards: bool,
            mission_already_sealed: bool,
            caller_is_steward: bool,
            quorum_required: u8,
            quorum_total: u8,
            standby_replicas: u8,
        ) SealError!void {
            if (isZeroHash(&hash)) return error.InvalidParams;
            const custom_q = quorum_required != 0 or quorum_total != 0;
            if (custom_q and !paramsValid(quorum_required, quorum_total)) {
                return error.InvalidParams;
            }
            if (self.sealed and !mission_already_sealed) {
                if (!caller_is_steward) return error.RootDeniedAfterSeal;
                if (!self.consumeQuorumOp(sbi.CID_SELF, .amend_charter, 0)) {
                    return error.NeedQuorum;
                }
            }
            self.sealed = true;
            self.steward_sealed = self.steward_sealed or has_stewards;
            self.charter_hash = hash;
            if (custom_q) {
                self.quorum_required = quorum_required;
                self.quorum_total = quorum_total;
                self.standby_replicas = standby_replicas;
            } else if (standby_replicas != 0) {
                self.standby_replicas = standby_replicas;
            }
            self.clearAllVotes();
        }

        pub fn incrementFailoverEpoch(self: *Self) usize {
            self.failover_epoch +|= 1;
            return @intCast(self.failover_epoch);
        }

        pub fn snapshotArgs(self: *const Self) sbi.CharterArgs {
            return .{
                .charter_hash = self.charter_hash,
                .quorum_required = self.quorum_required,
                .quorum_total = self.quorum_total,
                .standby_replicas = self.standby_replicas,
                .is_sealed = if (self.sealed) 1 else 0,
                .ratified_mask = self.ratified_mask,
                .approved_target_cid = self.approved_target_cid,
                .failover_epoch = self.failover_epoch,
            };
        }
    };
}

pub const QuorumState = QuorumTable(MAX_STEWARD_QUORUM_TOTAL);

test "charter/quorum: bounds, vote isolation, single-use, and seal totality" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    var st = QuorumState{};
    try t.expect(st.satisfiesQuorumInvariant());
    try t.expect(QuorumState.validateStewardCid(0) == null);
    try t.expect(QuorumState.validateStewardCid(1) == null);
    try t.expectEqual(
        @as(?QuorumState.StewardCid, 2),
        QuorumState.validateStewardCid(2),
    );
    try t.expectEqual(
        @as(?QuorumState.StewardCid, 63),
        QuorumState.validateStewardCid(63),
    );
    try t.expect(QuorumState.validateStewardCid(64) == null);

    var cargs = sbi.CharterArgs{ .quorum_required = 2, .quorum_total = 3 };
    try t.expectError(error.InvalidParams, st.sealOrAmend(true, false, cargs));
    @memset(&cargs.charter_hash, 0xaa);
    cargs.quorum_required = 0;
    try t.expectError(error.InvalidParams, st.sealOrAmend(true, false, cargs));
    cargs.quorum_required = 2;
    try t.expectError(
        error.NotRootBeforeSeal,
        st.sealOrAmend(false, true, cargs),
    );
    try st.sealOrAmend(true, false, cargs);
    try t.expect(st.sealed);

    // Out-of-bounds steward CID returns 0 and leaves mask intact.
    const arg = sbi.PackedRatifyArg{
        .target_cid = @intCast(sbi.CID_SELF),
        .op = .amend_charter,
        .aux_cid = 0,
    };
    try t.expectEqual(@as(usize, 0), st.recordVote(99, arg));
    try t.expectEqual(@as(usize, 1), st.recordVote(2, arg));
    try t.expectEqual(@as(usize, 1), st.recordVote(2, arg));
    try t.expectEqual(@as(usize, 2), st.recordVote(3, arg));
    try t.expectError(
        error.RootDeniedAfterSeal,
        st.sealOrAmend(true, false, cargs),
    );
    try st.sealOrAmend(false, true, cargs);
    try t.expectEqual(@as(u64, 0), st.ratified_mask);
    try t.expect(st.satisfiesQuorumInvariant());

    // Pre-seal votes must not survive across mission-driven sealing.
    var mst = QuorumState{};
    const term_arg = sbi.PackedRatifyArg{
        .target_cid = 2,
        .op = .root_terminate_steward,
        .aux_cid = 0,
    };
    try t.expectEqual(@as(usize, 1), mst.recordVote(2, term_arg));
    try t.expectEqual(@as(usize, 2), mst.recordVote(3, term_arg));
    try mst.syncFromMission(cargs.charter_hash, true, false, false, 2, 3, 1);
    try t.expect(mst.sealed);
    try t.expectEqual(@as(u64, 0), mst.ratified_mask);
    try t.expect(!mst.consumeQuorumOp(2, .root_terminate_steward, 0));
}
