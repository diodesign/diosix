// Formal verification proofs for standard RISC-V SBI Debug Console (DBCN)
// GPA validation, RV64 base_addr_hi rejection, overflow guards, and partial
// fault reporting (`hypervisor/core/sbi/standard/dbcn.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const dbcn = hv.sbi_standard_dbcn;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const DbcnState = struct {
    is_emu: bool = false,
    expected_base: usize = 0,
    expected_end: usize = 0,
    fail_on_call: u8 = 0xff,
    rx_avail: u8 = 0,

    copy_calls: u8 = 0,
    bytes_done: usize = 0,
    tx_bytes: usize = 0,
    last_tx_byte: u8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var dst: DbcnState = .{};

const MockDbcnOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;

    pub fn setResult(_: u8, _: u8, err: isize, val: usize) void {
        dst.replied = true;
        dst.reply_err = err;
        dst.reply_val = val;
    }
    pub fn isEmulated(_: u8) bool {
        return dst.is_emu;
    }
    pub fn copyFromGuest(_: u8, out: []u8, gpa: usize) anyerror!void {
        const call = dst.copy_calls;
        dst.copy_calls += 1;
        ziguard.assert(
            gpa == dst.expected_base + dst.bytes_done and
                gpa + out.len <= dst.expected_end,
            "INV-DBCN-001: copyFromGuest uses exact chunk offset within span",
        );
        if (call == dst.fail_on_call) return error.Fault;
        dst.bytes_done += out.len;
        if (out.len > 0) out[0] = 0x41;
    }
    pub fn copyToGuest(_: u8, gpa: usize, src: []const u8) anyerror!void {
        const call = dst.copy_calls;
        dst.copy_calls += 1;
        ziguard.assert(
            gpa == dst.expected_base + dst.bytes_done and
                gpa + src.len <= dst.expected_end,
            "INV-DBCN-001: copyToGuest uses exact chunk offset within span",
        );
        if (call == dst.fail_on_call) return error.Fault;
        dst.bytes_done += src.len;
    }
    pub fn pushConsoleTxSlice(_: u8, data: []const u8) void {
        dst.tx_bytes += data.len;
    }
    pub fn pushConsoleTxByte(_: u8, b: u8) void {
        dst.tx_bytes += 1;
        dst.last_tx_byte = b;
    }
    pub fn popConsoleRxByte(_: u8) ?u8 {
        if (dst.rx_avail == 0) return null;
        dst.rx_avail -= 1;
        return 0x5a;
    }
};

pub export fn proof_standard_dbcn_bounds_and_partial_faults() void {
    const func = ziguard.any(usize);
    const is_emu = ziguard.any(bool);
    const a1 = ziguard.any(usize);
    const a2 = ziguard.any(usize);
    const use_large = ziguard.any(bool);
    const a0: usize = if (use_large)
        ziguard.any(usize)
    else
        ziguard.anyRange(usize, 0, 520);
    const rx_avail = ziguard.anyRange(u8, 0, 4);
    const fail_call = ziguard.anyRange(u8, 0, 4);

    // Independent RV32 vs RV64 GPA specification (no self-oracle).
    const exp_gpa_opt: ?usize = if (is_emu)
        @truncate((@as(u64, a1) & 0xffff_ffff) |
            ((@as(u64, a2) & 0xffff_ffff) << 32))
    else if (a2 != 0)
        null
    else
        a1;
    const exp_num: usize = @min(a0, sbi.DBCN_MAX_WRITE_BYTES);
    const exp_end_opt: ?usize = if (exp_gpa_opt) |g|
        std.math.add(usize, g, exp_num) catch null
    else
        null;

    dst = .{
        .is_emu = is_emu,
        .expected_base = exp_gpa_opt orelse 0,
        .expected_end = exp_end_opt orelse 0,
        .fail_on_call = fail_call,
        .rx_avail = rx_avail,
    };

    dbcn.handleDebugConsoleWith(MockDbcnOps, 0, 0, func, a0, a1, a2);
    ziguard.assert(dst.replied, "INV-DBCN-001: DBCN always sets SBI result");

    const D = iface.DBCN;
    if (func == D.CONSOLE_WRITE_BYTE) {
        const exp_b: u8 = @truncate(a0);
        ziguard.assert(
            dst.reply_err == sbi.SBI_SUCCESS and dst.reply_val == 0 and
                dst.tx_bytes == 1 and dst.last_tx_byte == exp_b,
            "INV-DBCN-002: CONSOLE_WRITE_BYTE pushes truncated byte",
        );
    } else if (func != D.CONSOLE_WRITE and func != D.CONSOLE_READ) {
        ziguard.assert(
            dst.reply_err == sbi.SBI_ERR_NOT_SUPPORTED and
                dst.reply_val == 0 and dst.copy_calls == 0,
            "INV-DBCN-002: unknown DBCN FID returns NOT_SUPPORTED",
        );
    } else if (!is_emu and a2 != 0) {
        ziguard.assert(
            dst.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                dst.reply_val == 0 and dst.copy_calls == 0,
            "INV-DBCN-003: native RV64 rejects non-zero base_addr_hi (a2)",
        );
    } else if (exp_end_opt == null) {
        ziguard.assert(
            dst.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                dst.reply_val == 0 and dst.copy_calls == 0,
            "INV-DBCN-003: gpa + num_bytes overflow fails closed",
        );
    } else if (func == D.CONSOLE_WRITE) {
        ziguard.assert(
            dst.reply_val == dst.tx_bytes and dst.reply_val <= exp_num,
            "INV-DBCN-004: CONSOLE_WRITE reports exact bytes written <= cap",
        );
        if (dst.reply_err == sbi.SBI_SUCCESS) {
            ziguard.assert(
                dst.reply_val == exp_num,
                "INV-DBCN-004: SUCCESS reports full clamped byte count",
            );
        } else {
            ziguard.assert(
                dst.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                    dst.reply_val < exp_num,
                "INV-DBCN-004: partial fault reports INVALID_ADDRESS + prefix",
            );
        }
    } else {
        const exp_max_read: usize = @min(exp_num, @as(usize, rx_avail));
        ziguard.assert(
            dst.reply_val <= exp_max_read,
            "INV-DBCN-004: CONSOLE_READ count bounded by min(cap, rx_avail)",
        );
        if (dst.reply_err == sbi.SBI_SUCCESS) {
            ziguard.assert(
                dst.reply_val == exp_max_read,
                "INV-DBCN-004: CONSOLE_READ SUCCESS reports exact bytes read",
            );
        } else {
            ziguard.assert(
                dst.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                    dst.reply_val < exp_max_read,
                "INV-DBCN-004: CONSOLE_READ fault reports exact partial prefix",
            );
        }
    }

    ziguard.cover(!is_emu and func == D.CONSOLE_WRITE and a2 != 0);
    ziguard.cover(!is_emu and func == D.CONSOLE_WRITE and a2 == 0 and
        exp_end_opt == null);
    ziguard.cover(func == D.CONSOLE_WRITE and
        dst.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and dst.reply_val > 0);
    ziguard.cover(func == D.CONSOLE_READ and
        dst.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and dst.reply_val > 0);
    ziguard.cover(func == D.CONSOLE_WRITE_BYTE);
    ziguard.cover(func > 2);
}
