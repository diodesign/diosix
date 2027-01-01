// Formal verification proofs for Root failover, sealed-Charter shutdown-quorum
// enforcement, Standby Root refcount balance, and non-root termination
// (`hypervisor/core/sbi.zig` `terminateOrRestartWith`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const sbi = hv.sbi;
const guest = hv.guest;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockTermState = struct {
    is_root: bool = false,
    sealed: bool = false,
    quorum_self: bool = false,
    quorum_zero: bool = false,
    has_standby: bool = false,
    promote_ok: bool = false,
    restarting: bool = false,

    quorum_self_checked: u8 = 0,
    quorum_zero_checked: u8 = 0,
    standby_refs: i8 = 0,
    failover_epochs: u8 = 0,
    passthrough_released: u8 = 0,
    host_shutdowns: u8 = 0,
    host_reboots: u8 = 0,
    terminated: u8 = 0,
    term_code: usize = 0,
    scheduled: u8 = 0,
};

var mock_term: MockTermState = .{};

const MockTermOps = struct {
    pub const GuestPtr = u8;
    pub fn isActiveRoot(g: u8) bool {
        return g == 0 and mock_term.is_root;
    }
    pub fn isCharterSealed() bool {
        return mock_term.sealed;
    }
    pub fn checkAndConsumeHostShutdown(cid: usize) bool {
        if (cid == guest.CID_SELF) {
            mock_term.quorum_self_checked += 1;
            const ok = mock_term.quorum_self;
            mock_term.quorum_self = false;
            return ok;
        }
        if (cid == 0) {
            mock_term.quorum_zero_checked += 1;
            const ok = mock_term.quorum_zero;
            mock_term.quorum_zero = false;
            return ok;
        }
        return false;
    }
    pub fn acquireStandbyRoot(g: u8) ?u8 {
        if (g == 0 and mock_term.has_standby) {
            mock_term.standby_refs += 1;
            return 1;
        }
        return null;
    }
    pub fn releaseRef(g: u8) void {
        if (g == 1) mock_term.standby_refs -= 1;
    }
    pub fn promoteStandbyRoot(old: u8, standby: u8) bool {
        ziguard.assert(
            old == 0 and standby == 1 and mock_term.standby_refs == 1,
            "INV-SBI-006: promoteStandbyRoot holds standby ref",
        );
        if (!mock_term.promote_ok) return false;
        mock_term.is_root = false;
        return true;
    }
    pub fn incrementFailoverEpoch() void {
        mock_term.failover_epochs += 1;
    }
    pub fn releaseAllPassthrough(g: u8) void {
        ziguard.assert(g == 0, "INV-SBI-006: releaseAllPassthrough on root");
        mock_term.passthrough_released += 1;
    }
    pub fn isRestarting(_: u8) bool {
        return mock_term.restarting;
    }
    pub fn hostShutdown() void {
        mock_term.host_shutdowns += 1;
    }
    pub fn hostReboot() void {
        mock_term.host_reboots += 1;
    }
    pub fn terminateWithCode(g: u8, code: usize) void {
        ziguard.assert(g == 0, "INV-SBI-006: terminate targets caller guest");
        mock_term.terminated += 1;
        mock_term.term_code = code;
    }
    pub fn schedule() void {
        mock_term.scheduled += 1;
    }
};

pub export fn proof_sbi_terminate_or_restart_quorum_and_failover() void {
    const is_root = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const q_self = ziguard.any(bool);
    const q_zero = ziguard.any(bool);
    const has_standby = ziguard.any(bool);
    const promote_ok = ziguard.any(bool);
    const restarting = ziguard.any(bool);
    const exit_code = ziguard.any(usize);

    mock_term = .{
        .is_root = is_root,
        .sealed = sealed,
        .quorum_self = q_self,
        .quorum_zero = q_zero,
        .has_standby = has_standby,
        .promote_ok = promote_ok,
        .restarting = restarting,
    };

    sbi.terminateOrRestartWith(MockTermOps, 0, exit_code);

    ziguard.assert(
        mock_term.standby_refs == 0,
        "INV-SBI-006: standby refcount strictly balanced on all exit paths",
    );

    const reset_ok = is_root and (!sealed or q_self or q_zero);
    if (!is_root) {
        ziguard.assert(
            mock_term.host_shutdowns == 0 and mock_term.host_reboots == 0 and
                mock_term.failover_epochs == 0 and
                mock_term.passthrough_released == 0 and
                mock_term.quorum_self_checked == 0 and
                mock_term.quorum_zero_checked == 0,
            "INV-SBI-006: non-root never resets host, fails over, or checks q",
        );
        if (!restarting) {
            ziguard.assert(
                mock_term.terminated == 1 and
                    mock_term.term_code == exit_code and
                    mock_term.scheduled == 1,
                "INV-SBI-006: non-root terminates with exact exit_code",
            );
        }
    } else if (!reset_ok and has_standby and promote_ok) {
        ziguard.assert(
            mock_term.failover_epochs == 1 and
                mock_term.passthrough_released == 1 and
                mock_term.host_shutdowns == 0 and
                mock_term.host_reboots == 0 and
                mock_term.terminated == 1 and
                mock_term.term_code == exit_code and
                mock_term.scheduled == 1,
            "INV-SBI-006: sealed Root fails over to Standby without host reset",
        );
    } else if (!restarting) {
        if (reset_ok) {
            if (exit_code == 0) {
                ziguard.assert(
                    mock_term.host_shutdowns == 1 and
                        mock_term.host_reboots == 0,
                    "INV-SBI-006: authorized Root exit 0 powers off host",
                );
            } else {
                ziguard.assert(
                    mock_term.host_reboots == 1 and
                        mock_term.host_shutdowns == 0,
                    "INV-SBI-006: authorized Root non-zero exit reboots host",
                );
            }
        } else {
            const exp_code: usize = if (exit_code == 0) 1 else exit_code;
            ziguard.assert(
                mock_term.host_shutdowns == 0 and
                    mock_term.host_reboots == 0 and
                    mock_term.terminated == 1 and
                    mock_term.term_code == exp_code and
                    mock_term.scheduled == 1,
                "INV-SBI-006: sealed Root without quorum never resets host",
            );
        }
    } else {
        ziguard.assert(
            mock_term.host_shutdowns == 0 and mock_term.host_reboots == 0 and
                mock_term.terminated == 0,
            "INV-SBI-006: restarting guest without failover does not reset",
        );
    }

    const sealed_no_q = is_root and sealed and !q_self and !q_zero;
    ziguard.cover(sealed_no_q and has_standby and promote_ok);
    ziguard.cover(sealed_no_q and !has_standby and exit_code == 0 and
        !restarting);
    ziguard.cover(is_root and sealed and q_self and exit_code == 0 and
        !restarting);
    ziguard.cover(is_root and !sealed and exit_code != 0 and !restarting);
    ziguard.cover(!is_root and !restarting);
}
