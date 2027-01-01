// Formal verification proofs for `DIOSIX.GET_MANIFEST` and `SET_MANIFEST`
// (`hypervisor/core/sbi/ipc.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const ipc = hv.sbi_ipc;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const SetErrKind = enum(u8) { none, too_large, oom, fault };

const MockState = struct {
    containment_ok: bool = true,
    fail_read: bool = false,
    fail_write: bool = false,
    fail_copy: bool = false,
    set_err: SetErrKind = .none,
    margs: iface.ManifestArgs = std.mem.zeroes(iface.ManifestArgs),
    target_exists: bool = false,
    target_is_self: bool = false,
    is_direct_child: bool = false,
    caller_trusted: bool = false,
    caller_has_parent: bool = false,
    is_steward: bool = false,
    is_standby: bool = false,
    is_conf: bool = false,
    vcore_started: bool = false,
    charter_sealed: bool = false,
    copy_res: guest.manifest_mod.ManifestCopyResult = .{
        .actual_len = 0,
        .copied_len = 0,
    },
    expected_a0: usize = 0,

    refs: i8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
    violations: u8 = 0,
    viol_fid: usize = 0,
    enforced_fid: usize = 0,
    copy_calls: u8 = 0,
    set_calls: u8 = 0,
    set_sync_net: bool = false,
    fwd_ptr: usize = 0,
    fwd_len: usize = 0,
    wrote_actual_len: u64 = 0,
    wrote_args: bool = false,
};

var st: MockState = .{};

const MockOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn enforceDiosixCall(g: u8, fid: usize, a1: usize, arg: usize) bool {
        ziguard.assert(
            g == 1 and fid == iface.DIOSIX.SET_MANIFEST and a1 == 0 and
                arg == 0,
            "INV-IPC-001: containment checked for SET_MANIFEST on caller",
        );
        st.enforced_fid = fid;
        return st.containment_ok;
    }
    pub fn recordViolation(g: u8, fid: usize, cid: usize) void {
        ziguard.assert(
            g == 1 and cid == st.margs.target_cid,
            "INV-IPC-001: violation forwards exact target_cid on caller",
        );
        st.violations += 1;
        st.viol_fid = fid;
    }
    pub fn readManifestArgs(g: u8, a0: usize) anyerror!iface.ManifestArgs {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-IPC-001: ManifestArgs read from caller a0",
        );
        if (st.fail_read) return error.Fault;
        return st.margs;
    }
    pub fn writeManifestArgs(
        g: u8,
        a0: usize,
        margs: iface.ManifestArgs,
    ) anyerror!void {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-IPC-001: ManifestArgs written to caller a0",
        );
        if (st.fail_write) return error.Fault;
        st.wrote_args = true;
        st.wrote_actual_len = margs.actual_len;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid == st.margs.target_cid,
            "INV-IPC-001: acquireGuestByCid forwards exact target_cid",
        );
        if (!st.target_exists) return null;
        if (st.target_is_self and cid == guest.CID_SELF) {
            st.refs += 1;
            return 1;
        }
        if (st.target_is_self) return null;
        st.refs += 1;
        return 2;
    }
    pub fn releaseRef(target: u8) void {
        ziguard.assert(
            (target == 1 or target == 2) and st.refs > 0,
            "INV-IPC-001: balanced guest ref release",
        );
        st.refs -= 1;
    }
    pub fn isDirectChild(parent: u8, child: u8) bool {
        ziguard.assert(
            parent == 1 and child == 2 and st.refs == 1,
            "INV-IPC-001: direct child checked under ref",
        );
        return st.is_direct_child;
    }
    pub fn isChildConfidentialLocked(child: u8) bool {
        ziguard.assert(
            child == 2 and st.refs == 1,
            "INV-IPC-001: confidential lock checked under ref",
        );
        return ipc.isChildConfidentialLockedFrom(
            st.is_steward,
            st.is_standby,
            st.is_conf,
            st.vcore_started,
            st.charter_sealed,
        );
    }
    pub fn isTrusted(g: u8) bool {
        ziguard.assert(g == 1, "INV-IPC-001: caller trust check");
        return st.caller_trusted;
    }
    pub fn hasParent(g: u8) bool {
        ziguard.assert(g == 1, "INV-IPC-001: caller parent check");
        return st.caller_has_parent;
    }
    pub fn copyManifestToGuest(
        target: u8,
        caller: u8,
        data_ptr: usize,
        max_len: usize,
    ) anyerror!guest.manifest_mod.ManifestCopyResult {
        ziguard.assert(
            caller == 1 and (target == 1 or target == 2) and st.refs == 1,
            "INV-IPC-002: copyManifestToGuest under ref",
        );
        st.copy_calls += 1;
        st.fwd_ptr = data_ptr;
        st.fwd_len = max_len;
        if (st.fail_copy) return error.Fault;
        return st.copy_res;
    }
    pub fn setManifestFromGuest(
        target: u8,
        caller: u8,
        data_ptr: usize,
        max_len: usize,
        sync_net_policy: bool,
    ) anyerror!void {
        ziguard.assert(
            caller == 1 and (target == 1 or target == 2) and st.refs == 1,
            "INV-IPC-002: setManifestFromGuest under ref",
        );
        st.set_calls += 1;
        st.fwd_ptr = data_ptr;
        st.fwd_len = max_len;
        st.set_sync_net = sync_net_policy;
        return switch (st.set_err) {
            .none => {},
            .too_large => error.ManifestTooLarge,
            .oom => error.OutOfMemory,
            .fault => error.TranslationFailed,
        };
    }
};

pub export fn proof_ipc_manifest_get_and_set() void {
    const a0 = ziguard.any(usize);
    const margs = iface.ManifestArgs{
        .target_cid = ziguard.any(u64),
        .data_ptr = ziguard.any(u64),
        .max_len = ziguard.any(u64),
        .actual_len = ziguard.any(u64),
    };
    const f_read = ziguard.any(bool);
    const f_write = ziguard.any(bool);
    const f_copy = ziguard.any(bool);
    const exists = ziguard.any(bool);
    const is_self = ziguard.any(bool);
    const direct = ziguard.any(bool);
    const steward = ziguard.any(bool);
    const standby = ziguard.any(bool);
    const conf = ziguard.any(bool);
    const started = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const act_len = ziguard.any(usize);
    const cpy_len = ziguard.any(usize);

    const locked_spec = ((steward or standby) and sealed) or (conf and started);
    ziguard.assert(
        ipc.isChildConfidentialLockedFrom(
            steward,
            standby,
            conf,
            started,
            sealed,
        ) == locked_spec,
        "INV-IPC-001: confidential lock spec exact",
    );

    st = .{
        .fail_read = f_read,
        .fail_write = f_write,
        .fail_copy = f_copy,
        .margs = margs,
        .target_exists = exists,
        .target_is_self = is_self,
        .is_direct_child = direct,
        .is_steward = steward,
        .is_standby = standby,
        .is_conf = conf,
        .vcore_started = started,
        .charter_sealed = sealed,
        .copy_res = .{ .actual_len = act_len, .copied_len = cpy_len },
        .expected_a0 = a0,
    };
    ipc.handleGetManifestWith(MockOps, 1, 1, 1, a0);
    ziguard.assert(
        st.refs == 0 and st.replied,
        "INV-IPC-001: GET_MANIFEST balances refs and replies",
    );

    const target_acquired = exists and (!is_self or margs.target_cid == 1);
    const self_target = is_self and margs.target_cid == 1;
    const add_ovf = (margs.max_len > 0 and margs.data_ptr != 0) and
        (std.math.add(usize, margs.data_ptr, margs.max_len) == error.Overflow);
    if (f_read) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.copy_calls == 0,
            "INV-IPC-002: faulting read returns INVALID_ADDRESS",
        );
    } else if (!target_acquired) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.copy_calls == 0,
            "INV-IPC-002: missing target returns INVALID_PARAM",
        );
    } else if (!self_target and (!direct or locked_spec)) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.copy_calls == 0 and
                st.violations == 1 and st.viol_fid == iface.DIOSIX.GET_MANIFEST,
            "INV-IPC-002: non-child or locked child GET_MANIFEST denied+traps",
        );
    } else if (add_ovf) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.copy_calls == 0,
            "INV-IPC-002: data_ptr+max_len overflow rejected before copy",
        );
    } else if (f_copy or f_write) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.copy_calls == 1,
            "INV-IPC-002: copy/write fault returns INVALID_ADDRESS",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.reply_val == cpy_len and
                st.wrote_args and st.wrote_actual_len == act_len and
                st.fwd_ptr == margs.data_ptr and st.fwd_len == margs.max_len,
            "INV-IPC-002: authorized GET_MANIFEST writes actual_len & returns",
        );
    }

    const s_cont = ziguard.any(bool);
    const s_trusted = ziguard.any(bool);
    const s_has_parent = ziguard.any(bool);
    const s_err = ziguard.any(SetErrKind);
    st = .{
        .containment_ok = s_cont,
        .fail_read = f_read,
        .set_err = s_err,
        .margs = margs,
        .target_exists = exists,
        .target_is_self = is_self,
        .is_direct_child = direct,
        .caller_trusted = s_trusted,
        .caller_has_parent = s_has_parent,
        .is_steward = steward,
        .is_standby = standby,
        .is_conf = conf,
        .vcore_started = started,
        .charter_sealed = sealed,
        .expected_a0 = a0,
    };
    ipc.handleSetManifestWith(MockOps, 1, 1, 1, a0);
    ziguard.assert(
        st.refs == 0 and st.replied,
        "INV-IPC-002: SET_MANIFEST balances refs and replies",
    );
    const can_set = if (self_target)
        (s_trusted or !s_has_parent)
    else
        (direct and !locked_spec);
    const bad_len = margs.max_len == 0 or
        margs.max_len > sbi.MAX_MANIFEST_SIZE_BYTES;
    const set_ovf = margs.data_ptr == 0 or
        (std.math.add(usize, margs.data_ptr, margs.max_len) == error.Overflow);
    if (!s_cont) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.set_calls == 0 and
                st.enforced_fid == iface.DIOSIX.SET_MANIFEST,
            "INV-IPC-002: containment denies SET_MANIFEST",
        );
    } else if (f_read) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.set_calls == 0,
            "INV-IPC-002: SET_MANIFEST read fault",
        );
    } else if (!target_acquired) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.set_calls == 0,
            "INV-IPC-002: SET_MANIFEST missing target",
        );
    } else if (!can_set) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.set_calls == 0 and
                st.violations == 1 and st.viol_fid == iface.DIOSIX.SET_MANIFEST,
            "INV-IPC-002: unauthorized SET_MANIFEST denied and traps",
        );
    } else if (bad_len) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.set_calls == 0,
            "INV-IPC-002: invalid manifest length rejected",
        );
    } else if (set_ovf) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.set_calls == 0,
            "INV-IPC-002: null or overflowing SET_MANIFEST data_ptr rejected",
        );
    } else {
        ziguard.assert(
            st.set_calls == 1 and st.set_sync_net == !self_target and
                st.fwd_ptr == margs.data_ptr and st.fwd_len == margs.max_len,
            "INV-IPC-002: DSX-072 sync_net_policy strictly false on CID_SELF",
        );
        const exp: isize = switch (s_err) {
            .none => sbi.SBI_SUCCESS,
            .too_large => sbi.SBI_ERR_INVALID_PARAM,
            .oom => sbi.SBI_ERR_FAILED,
            .fault => sbi.SBI_ERR_INVALID_ADDRESS,
        };
        ziguard.assert(
            st.reply_err == exp,
            "INV-IPC-002: SET_MANIFEST maps backend error codes accurately",
        );
    }

    ziguard.cover(st.reply_err == sbi.SBI_SUCCESS and self_target);
    ziguard.cover(st.reply_err == sbi.SBI_SUCCESS and !self_target);
    ziguard.cover(!can_set and locked_spec and target_acquired);
    ziguard.cover(s_cont and !f_read and target_acquired and can_set and
        !bad_len and margs.data_ptr == 0);
}
