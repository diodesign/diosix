// Root-Owned Pending Charter Amendment Sealer (Shared by Loop & Broker).
//
// Reads ONLY hardcoded `CHARTER_PENDING_PATH` via `openRootOwned`, verifies
// signature + M-mode stake quorum, seals in M-mode, updates `active.toml`,
// unlinks `pending.toml`, and broadcasts the sealed Charter on `board.sock`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const trusted_file = @import("../agent/broker/trusted_file.zig");
const charter = @import("../charter.zig");
const charter_ops = @import("ops.zig");
const common = @import("../common.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");

pub const SealPendingStatus = enum {
    sealed,
    quorum_pending,
    already_sealed,
    no_pending,
};

pub const SealPendingResult = struct {
    status: SealPendingStatus = .no_pending,
    sealed_version: u32 = 0,
    sha384_hex: [charter.SHA384_HEX_LEN]u8 = @splat('0'),
};

pub fn hasStakeQuorum(mmode: *const api.MissionArgs) bool {
    if (mmode.is_sealed == 0) return true;
    if (mmode.eligible_stake_pages == 0 or mmode.stake_quorum_pct == 0) {
        return false;
    }
    const lhs: u128 = @as(u128, mmode.approved_stake_pages) * 100;
    const rhs: u128 = @as(u128, mmode.eligible_stake_pages) *
        @as(u128, mmode.stake_quorum_pct);
    return lhs >= rhs;
}

/// Seals a verified pending Charter amendment at `CHARTER_PENDING_PATH` on
/// the Root VM. Fails closed on unsigned Charters, symlinked/non-root pending
/// files, failed constitutional checks, or unmet M-mode stake quorum.
pub fn sealPendingAmendmentAtPath(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    pending_path: []const u8,
    require_root: bool,
) !SealPendingResult {
    if (client.dev_fd == null) return error.DeviceUnavailable;
    const raw = trusted_file.readRootOwnedAlloc(
        allocator,
        pending_path,
        common.MAX_MANIFEST_SIZE,
        require_root,
    ) catch |err| switch (err) {
        error.FileNotFound => return .{ .status = .no_pending },
        else => return err,
    };
    defer allocator.free(raw);

    const parsed = try allocator.create(charter.ParsedCharter);
    defer allocator.destroy(parsed);
    try charter.parseCharterTomlInto(raw, parsed);
    if (!parsed.hasPrincipalPubkey()) return error.UnsignedCharter;

    const prop_hash = try parsed.proposalHash();
    const mmode = try allocator.create(api.MissionArgs);
    defer allocator.destroy(mmode);
    mmode.* = client.getMission(prop_hash) catch
        std.mem.zeroes(api.MissionArgs);
    if (mmode.is_sealed != 0 and mmode.version >= parsed.version) {
        return .{
            .status = .already_sealed,
            .sealed_version = mmode.version,
            .sha384_hex = parsed.sha384_hex,
        };
    }

    const chk = charter_ops.evaluateProposalAgainstState(client, parsed);
    if (!chk.allowed) return error.ConstitutionalViolation;

    if (!hasStakeQuorum(mmode)) {
        return .{
            .status = .quorum_pending,
            .sealed_version = mmode.version,
            .sha384_hex = parsed.sha384_hex,
        };
    }

    const m_args = try allocator.create(api.MissionArgs);
    defer allocator.destroy(m_args);
    m_args.* = try parsed.toMissionArgs(true);
    const sealed = try allocator.create(api.MissionArgs);
    defer allocator.destroy(sealed);
    try client.sealMissionInto(m_args, sealed);
    try charter_ops.saveActiveCharterFileChecked(raw);

    var pend_z: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(pending_path, &pend_z)) |pz| {
        _ = linux.unlink(pz.ptr);
    }
    const lo = ssh.parseIpv4("127.0.0.1") orelse 0;
    charter_ops.postProposalToBoard(
        allocator,
        lo,
        sysconfig.DEFAULT_BOARD_PORT,
        raw,
        parsed,
    ) catch {};

    return .{
        .status = .sealed,
        .sealed_version = sealed.version,
        .sha384_hex = parsed.sha384_hex,
    };
}

pub fn sealPendingAmendment(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) !SealPendingResult {
    return sealPendingAmendmentAtPath(
        allocator,
        client,
        sysconfig.CHARTER_PENDING_PATH,
        !builtin.is_test,
    );
}

test "charter/pending: stake quorum math & fail-closed without device" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    var m = std.mem.zeroes(api.MissionArgs);
    try t.expect(hasStakeQuorum(&m));
    m.is_sealed = 1;
    m.stake_quorum_pct = 67;
    m.eligible_stake_pages = 0;
    try t.expect(!hasStakeQuorum(&m));
    m.eligible_stake_pages = 100;
    m.approved_stake_pages = 66;
    try t.expect(!hasStakeQuorum(&m));
    m.approved_stake_pages = 67;
    try t.expect(hasStakeQuorum(&m));
    // Overflow-free u128 check: 25% of huge u64 must not saturate to true.
    m.eligible_stake_pages = 0x1000_0000_0000_0000;
    m.approved_stake_pages = 0x0400_0000_0000_0000;
    try t.expect(!hasStakeQuorum(&m));
    m.stake_quorum_pct = 0;
    try t.expect(!hasStakeQuorum(&m));

    var no_dev = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try t.expectError(
        error.DeviceUnavailable,
        sealPendingAmendmentAtPath(
            t.allocator,
            &no_dev,
            ".zig-cache/no-such-pending.toml",
            false,
        ),
    );
}
