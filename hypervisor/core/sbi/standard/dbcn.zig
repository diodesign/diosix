// Standard RISC-V SBI v2.0 Debug Console (DBCN) extension handler.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../../vcore.zig");
const sbi_core = @import("../../sbi.zig");
const interface = @import("interface").sbi;

/// Resolves the guest physical address for SBI DBCN `CONSOLE_WRITE`/`READ`.
/// On RV32 emulated guests, combines 32-bit `a1` (lo) and `a2` (hi). On native
/// RV64 guests, `a2` (`base_addr_hi`, bits 64..127) must be zero.
pub fn resolveDbcnGpa(is_emulated: bool, a1: usize, a2: usize) ?usize {
    if (is_emulated) {
        return @truncate((@as(u64, a1) & sbi_core.RV32_WORD_MASK) |
            ((@as(u64, a2) & sbi_core.RV32_WORD_MASK) <<
                sbi_core.RV32_HIGH_SHIFT));
    }
    if (a2 != 0) return null;
    return a1;
}

/// Standard SBI v2.0 Debug Console (DBCN) handler parameterized over ops.
pub fn handleDebugConsoleWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    function: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    const is_emu = Ops.isEmulated(vc);
    switch (function) {
        interface.DBCN.CONSOLE_WRITE => {
            const gpa = resolveDbcnGpa(is_emu, a1, a2) orelse {
                Ops.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            const num_bytes: usize = @min(a0, sbi_core.DBCN_MAX_WRITE_BYTES);
            _ = std.math.add(usize, gpa, num_bytes) catch {
                Ops.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            var written: usize = 0;
            var buf: [sbi_core.DBCN_CHUNK_BUFFER_SIZE]u8 = undefined;
            while (written < num_bytes) {
                const chunk: usize = @min(num_bytes - written, buf.len);
                Ops.copyFromGuest(vc, buf[0..chunk], gpa + written) catch {
                    Ops.setResult(
                        vc,
                        ctx,
                        sbi_core.SBI_ERR_INVALID_ADDRESS,
                        written,
                    );
                    return;
                };
                Ops.pushConsoleTxSlice(vc, buf[0..chunk]);
                written += chunk;
            }
            Ops.setResult(vc, ctx, sbi_core.SBI_SUCCESS, written);
        },
        interface.DBCN.CONSOLE_READ => {
            const gpa = resolveDbcnGpa(is_emu, a1, a2) orelse {
                Ops.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            const num_bytes: usize = @min(a0, sbi_core.DBCN_MAX_WRITE_BYTES);
            _ = std.math.add(usize, gpa, num_bytes) catch {
                Ops.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            var read: usize = 0;
            while (read < num_bytes) : (read += 1) {
                const b = Ops.popConsoleRxByte(vc) orelse break;
                const char_byte: [1]u8 = .{b};
                Ops.copyToGuest(vc, gpa + read, &char_byte) catch {
                    Ops.setResult(
                        vc,
                        ctx,
                        sbi_core.SBI_ERR_INVALID_ADDRESS,
                        read,
                    );
                    return;
                };
            }
            Ops.setResult(vc, ctx, sbi_core.SBI_SUCCESS, read);
        },
        interface.DBCN.CONSOLE_WRITE_BYTE => {
            Ops.pushConsoleTxByte(vc, @truncate(a0));
            Ops.setResult(vc, ctx, sbi_core.SBI_SUCCESS, 0);
        },
        else => Ops.setResult(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0),
    }
}

const NativeDbcnOps = struct {
    pub const VCorePtr = *vcore.VirtualCore;
    pub const CtxPtr = *riscv.ThreadContext;
    const V = VCorePtr;

    pub const setResult = sbi_core.setResult;
    pub fn isEmulated(vc: V) bool {
        return vc.exec_path == .emulated;
    }
    pub fn copyFromGuest(vc: V, dst: []u8, gpa: usize) anyerror!void {
        return vc.getGuest().space.copyFromGuest(dst, gpa);
    }
    pub fn copyToGuest(vc: V, gpa: usize, src: []const u8) anyerror!void {
        return vc.getGuest().space.copyToGuest(gpa, src);
    }
    pub fn pushConsoleTxSlice(vc: V, data: []const u8) void {
        _ = vc.getGuest().console_tx.pushSlice(data);
    }
    pub fn pushConsoleTxByte(vc: V, b: u8) void {
        vc.getGuest().console_tx.pushByte(b);
    }
    pub fn popConsoleRxByte(vc: V) ?u8 {
        return vc.getGuest().console_rx.popByte();
    }
};

pub fn handleDebugConsole(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    function: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    handleDebugConsoleWith(NativeDbcnOps, vc, context, function, a0, a1, a2);
}

test "sbi/standard/dbcn module declarations" {
    std.testing.refAllDecls(@This());
}
