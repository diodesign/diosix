// Formal verification proofs for `DIOSIX.CONSOLE_READ` and
// `DIOSIX.CONSOLE_WRITE` (`hypervisor/core/sbi/console.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const console = hv.sbi_console;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockState = struct {
    containment_ok: bool = true,
    in_args: iface.ConsoleArgs = std.mem.zeroes(iface.ConsoleArgs),
    expected_fid: usize = 0,
    expected_a0: usize = 0,
    expected_base: usize = 0,
    expected_end: usize = 0,
    fail_read_args: bool = false,
    fail_write_args: bool = false,
    fail_copy_at: u8 = 0xff,
    target_exists: bool = true,
    target_is_self: bool = false,
    target_direct: bool = true,
    target_conf: bool = false,
    target_steward: bool = false,
    target_standby: bool = false,
    charter_sealed: bool = false,
    tx_avail: usize = 0,

    refs: i8 = 0,
    violations: u8 = 0,
    copy_calls: u8 = 0,
    zero_calls: u8 = 0,
    rx_pushed: usize = 0,
    notify_calls: u8 = 0,
    wrote_args: bool = false,
    wrote_actual_len: u64 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var st: MockState = .{};

const MockConsoleOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn setResult(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn enforceDiosixCall(g: u8, fid: usize, a1: usize, arg: usize) bool {
        ziguard.assert(
            g == 1 and fid == st.expected_fid and a1 == 0 and arg == 0,
            "INV-CON-001: containment forwards exact fid on caller",
        );
        return st.containment_ok;
    }
    pub fn recordViolation(g: u8, fid: usize, cid: usize) void {
        ziguard.assert(
            g == 1 and fid == st.expected_fid and cid == st.in_args.target_cid,
            "INV-CON-001: violation forwards exact fid & cid on caller",
        );
        st.violations += 1;
    }
    pub fn isCharterSealed() bool {
        return st.charter_sealed;
    }
    pub fn readConsoleArgs(g: u8, a0: usize) anyerror!iface.ConsoleArgs {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-CON-001: readConsoleArgs at a0",
        );
        if (st.fail_read_args) return error.Fault;
        return st.in_args;
    }
    pub fn writeConsoleArgs(
        g: u8,
        a0: usize,
        cargs: iface.ConsoleArgs,
    ) anyerror!void {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-CON-001: writeConsoleArgs at a0",
        );
        if (st.fail_write_args) return error.Fault;
        st.wrote_args = true;
        st.wrote_actual_len = cargs.actual_len;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid == st.in_args.target_cid,
            "INV-CON-001: acquireGuestByCid forwards exact target_cid",
        );
        if (!st.target_exists) return null;
        st.refs += 1;
        return if (st.target_is_self) 1 else 2;
    }
    pub fn releaseRef(target: u8) void {
        ziguard.assert(
            (target == 1 or target == 2) and st.refs == 1,
            "INV-CON-001: balanced target ref",
        );
        st.refs -= 1;
    }
    pub fn isDirectChild(p: u8, c: u8) bool {
        ziguard.assert(p == 1 and st.refs == 1, "INV-CON-001: ref held");
        return c == 2 and st.target_direct;
    }
    pub fn isConfidential(_: u8) bool {
        return st.target_conf;
    }
    pub fn isSteward(_: u8) bool {
        return st.target_steward;
    }
    pub fn isStandbyRoot(_: u8) bool {
        return st.target_standby;
    }
    pub fn consoleTxCount(_: u8) usize {
        ziguard.assert(st.refs == 1, "INV-CON-002: tx count under ref");
        return st.tx_avail;
    }
    pub fn popConsoleTxSlice(_: u8, out: []u8) usize {
        ziguard.assert(st.refs == 1, "INV-CON-002: pop under ref");
        const take: usize = @min(out.len, st.tx_avail);
        if (take > 0) out[0] = 0x41;
        st.tx_avail -= take;
        return take;
    }
    pub fn pushConsoleRxSlice(_: u8, data: []const u8) void {
        ziguard.assert(st.refs == 1, "INV-CON-003: push under ref");
        st.rx_pushed += data.len;
    }
    pub fn copyToGuest(g: u8, gpa: usize, data: []const u8) anyerror!void {
        const call = st.copy_calls;
        st.copy_calls += 1;
        ziguard.assert(
            g == 1 and gpa >= st.expected_base and
                gpa + data.len <= st.expected_end,
            "INV-CON-002: copyToGuest strictly within validated span",
        );
        if (call == st.fail_copy_at) return error.Fault;
    }
    pub fn copyFromGuest(g: u8, dst: []u8, gpa: usize) anyerror!void {
        const call = st.copy_calls;
        st.copy_calls += 1;
        ziguard.assert(
            g == 1 and gpa >= st.expected_base and
                gpa + dst.len <= st.expected_end,
            "INV-CON-003: copyFromGuest strictly within validated span",
        );
        if (call == st.fail_copy_at) return error.Fault;
        if (dst.len > 0) dst[0] = 0x42;
    }
    pub fn notifyConsoleInput(_: u8) void {
        ziguard.assert(st.refs == 1, "INV-CON-003: notify under ref");
        st.notify_calls += 1;
    }
    pub fn zeroBytes(buf: []u8) void {
        @memset(buf, 0);
        st.zero_calls += 1;
    }
};

pub export fn proof_console_read_write_isolation_and_bounds() void {
    // Part A: Independent specification for `canAccessGuestConsoleFrom`.
    const is_self = ziguard.any(bool);
    const is_dir = ziguard.any(bool);
    const t_conf = ziguard.any(bool);
    const t_stew = ziguard.any(bool);
    const t_stby = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const can_acc = is_self or
        (is_dir and !t_conf and !((t_stew or t_stby) and sealed));
    ziguard.assert(
        console.canAccessGuestConsoleFrom(
            is_self,
            is_dir,
            t_conf,
            t_stew,
            t_stby,
            sealed,
        ) == can_acc,
        "INV-CON-001: console isolation predicate matches security spec",
    );

    const a0 = ziguard.any(usize);
    const data_ptr = ziguard.any(usize);
    const req_len: usize = switch (ziguard.anyRange(u8, 0, 4)) {
        0 => 0,
        1 => 100,
        2 => 300,
        3 => iface.MAX_CONSOLE_IO_BYTES,
        else => iface.MAX_CONSOLE_IO_BYTES + 1,
    };
    const c_ok = ziguard.any(bool);
    const f_rargs = ziguard.any(bool);
    const f_wargs = ziguard.any(bool);
    const t_ex = ziguard.any(bool);
    const fail_at = ziguard.anyRange(u8, 0, 3);
    const tx_init: usize = ziguard.anyRange(usize, 0, 600);
    const end_opt: ?usize = std.math.add(usize, data_ptr, req_len) catch null;

    // Part B: `handleConsoleReadWith` proof.
    st = .{
        .containment_ok = c_ok,
        .in_args = .{
            .target_cid = if (is_self) 1 else 2,
            .data_ptr = data_ptr,
            .max_len = req_len,
        },
        .expected_fid = iface.DIOSIX.CONSOLE_READ,
        .expected_a0 = a0,
        .expected_base = data_ptr,
        .expected_end = end_opt orelse 0,
        .fail_read_args = f_rargs,
        .fail_write_args = f_wargs,
        .fail_copy_at = fail_at,
        .target_exists = t_ex,
        .target_is_self = is_self,
        .target_direct = is_dir,
        .target_conf = t_conf,
        .target_steward = t_stew,
        .target_standby = t_stby,
        .charter_sealed = sealed,
        .tx_avail = tx_init,
    };
    console.handleConsoleReadWith(MockConsoleOps, 1, 1, 1, a0);
    ziguard.assert(
        st.replied and st.refs == 0 and
            (st.copy_calls == 0 or st.zero_calls == 1),
        "INV-CON-001: CONSOLE_READ balances refs, zeroizes chunk_buf",
    );

    if (!c_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.copy_calls == 0,
            "INV-CON-002: containment denies CONSOLE_READ",
        );
    } else if (f_rargs) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.copy_calls == 0,
            "INV-CON-002: read args fault returns INVALID_ADDRESS",
        );
    } else if (!t_ex) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.copy_calls == 0,
            "INV-CON-002: missing target returns INVALID_PARAM",
        );
    } else if (!can_acc) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.copy_calls == 0,
            "INV-CON-002: confidential/sealed-steward console read denied",
        );
    } else if (req_len > iface.MAX_CONSOLE_IO_BYTES) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.copy_calls == 0,
            "INV-CON-002: oversized max_len rejected",
        );
    } else if (req_len == 0) {
        ziguard.assert(
            st.copy_calls == 0 and st.tx_avail == tx_init,
            "INV-CON-002: max_len==0 peeks count without consuming",
        );
        if (!f_wargs) {
            ziguard.assert(
                st.reply_err == sbi.SBI_SUCCESS and st.reply_val == 0 and
                    st.wrote_args and st.wrote_actual_len == tx_init,
                "INV-CON-002: peek writes exact pending count",
            );
        }
    } else if (data_ptr == 0) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.copy_calls == 0,
            "INV-CON-002: null data_ptr rejected",
        );
    } else if (end_opt == null) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.copy_calls == 0,
            "INV-CON-002: overflowing data_ptr+req_len rejected",
        );
    } else {
        const max_read: usize = @min(req_len, tx_init);
        if (st.reply_err == sbi.SBI_SUCCESS) {
            ziguard.assert(
                st.reply_val == max_read and st.wrote_args and
                    st.wrote_actual_len == max_read,
                "INV-CON-002: successful read returns exact byte count",
            );
        } else {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                    st.reply_val <= max_read,
                "INV-CON-002: partial fault reports bounded prefix",
            );
        }
    }

    // Part C: `handleConsoleWriteWith` proof.
    st = .{
        .containment_ok = c_ok,
        .in_args = .{
            .target_cid = if (is_self) 1 else 2,
            .data_ptr = data_ptr,
            .max_len = req_len,
        },
        .expected_fid = iface.DIOSIX.CONSOLE_WRITE,
        .expected_a0 = a0,
        .expected_base = data_ptr,
        .expected_end = end_opt orelse 0,
        .fail_read_args = f_rargs,
        .fail_write_args = f_wargs,
        .fail_copy_at = fail_at,
        .target_exists = t_ex,
        .target_is_self = is_self,
        .target_direct = is_dir,
        .target_conf = t_conf,
        .target_steward = t_stew,
        .target_standby = t_stby,
        .charter_sealed = sealed,
    };
    console.handleConsoleWriteWith(MockConsoleOps, 1, 1, 1, a0);
    ziguard.assert(
        st.replied and st.refs == 0 and
            (st.copy_calls == 0 or st.zero_calls == 1),
        "INV-CON-003: CONSOLE_WRITE balances refs, zeroizes chunk_buf",
    );

    if (!c_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.rx_pushed == 0,
            "INV-CON-003: containment denies CONSOLE_WRITE",
        );
    } else if (f_rargs) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.rx_pushed == 0,
            "INV-CON-003: read args fault returns INVALID_ADDRESS",
        );
    } else if (!t_ex) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.rx_pushed == 0,
            "INV-CON-003: missing target returns INVALID_PARAM",
        );
    } else if (!can_acc) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.rx_pushed == 0,
            "INV-CON-003: confidential/sealed-steward console write denied",
        );
    } else if (req_len == 0 or req_len > iface.MAX_CONSOLE_IO_BYTES or
        data_ptr == 0)
    {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.rx_pushed == 0,
            "INV-CON-003: zero/oversized/null write params rejected",
        );
    } else if (end_opt == null) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.rx_pushed == 0,
            "INV-CON-003: overflowing write GPA rejected",
        );
    } else if (st.reply_err == sbi.SBI_SUCCESS) {
        ziguard.assert(
            st.reply_val == req_len and st.rx_pushed == req_len and
                st.notify_calls == 1 and st.wrote_args and
                st.wrote_actual_len == req_len,
            "INV-CON-003: full write pushes all bytes and notifies target",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                st.rx_pushed <= req_len,
            "INV-CON-003: partial write fault returns INVALID_ADDRESS",
        );
    }

    ziguard.cover(c_ok and !f_rargs and t_ex and !can_acc and t_conf);
    ziguard.cover(c_ok and !f_rargs and t_ex and can_acc and req_len == 0 and
        !f_wargs);
    ziguard.cover(c_ok and !f_rargs and t_ex and can_acc and req_len == 300 and
        data_ptr != 0 and end_opt != null and fail_at == 1);
    ziguard.cover(c_ok and !f_rargs and t_ex and can_acc and req_len == 300 and
        data_ptr != 0 and end_opt != null and fail_at == 3 and !f_wargs);
}
