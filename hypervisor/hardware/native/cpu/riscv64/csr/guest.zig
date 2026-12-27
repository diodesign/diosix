// RISC-V Virtual Supervisor (VS-mode) and Physical Supervisor (S-mode) CSRs.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const config = @import("config");
const hal = @import("../../../../../core/hal.zig");
const riscv = @import("../mod.zig");

// ---- VS-mode (Guest Supervisor) CSRs ----
// Note: The RISC-V H-extension does not define a separate 0x20a CSR; guest
// supervisor environment configuration is held in senvcfg (0x10a).

pub inline fn readVsenvcfg() u64 {
    return readSenvcfg();
}

pub inline fn writeVsenvcfg(val: u64) void {
    writeSenvcfg(val);
}

pub inline fn readVsstatus() u64 {
    return hal.readVsstatus();
}

pub inline fn writeVsstatus(val: u64) void {
    hal.writeVsstatus(val);
}

pub inline fn readVsie() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], vsie"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeVsie(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw vsie, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readVstvec() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], vstvec"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeVstvec(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw vstvec, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readVsscratch() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], vsscratch"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeVsscratch(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw vsscratch, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readVsepc() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], vsepc"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeVsepc(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw vsepc, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readVscause() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], vscause"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeVscause(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw vscause, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readVstval() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], vstval"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeVstval(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw vstval, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readVsatp() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], vsatp"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeVsatp(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw vsatp, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readVstimecmp() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], 0x24d"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeVstimecmp(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw 0x24d, %[val]"
        :
        : [val] "r" (val),
    );
}

// ---- Physical S-mode (Supervisor) CSRs for non-H fallback ----

pub inline fn readSstatus() u64 {
    return hal.readSstatus();
}

pub inline fn writeSstatus(val: u64) void {
    hal.writeSstatus(val);
}

pub inline fn readSie() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], sie"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeSie(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw sie, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readStvec() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], stvec"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeStvec(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw stvec, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readSscratch() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], sscratch"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeSscratch(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw sscratch, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readSepc() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], sepc"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeSepc(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw sepc, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readScause() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], scause"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeScause(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw scause, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readStval() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], stval"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeStval(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw stval, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readSatp() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], satp"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeSatp(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw satp, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readStimecmp() u64 {
    if (comptime hal.backend != .native) return 0;
    return asm volatile ("csrr %[ret], 0x14d"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn writeStimecmp(val: u64) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("csrw 0x14d, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readSenvcfg() u64 {
    return hal.readSenvcfg();
}

pub inline fn writeSenvcfg(val: u64) void {
    hal.writeSenvcfg(val);
}

pub inline fn sfenceVma() void {
    hal.sfenceVma();
}

// ---- Bulk GuestState Hardware Save / Restore Helpers ----

pub fn saveVsState(gs: *riscv.GuestState) void {
    gs.vsstatus = readVsstatus();
    gs.vsie = readVsie();
    gs.vstvec = readVstvec();
    gs.vsscratch = readVsscratch();
    gs.vsepc = readVsepc();
    gs.vscause = readVscause();
    gs.vstval = readVstval();
    gs.vsatp = readVsatp();
    if (!config.legacy_cpu) {
        if (riscv.riscv_supports_sstc) gs.vstimecmp = readVstimecmp();
        if (riscv.riscv_supports_senvcfg) {
            gs.vsenvcfg = riscv.sanitizeVsenvcfg(readVsenvcfg());
        }
    }
}

pub fn restoreVsState(gs: *const riscv.GuestState) void {
    writeVsstatus(gs.vsstatus);
    writeVsie(gs.vsie);
    writeVstvec(gs.vstvec);
    writeVsscratch(gs.vsscratch);
    writeVsepc(gs.vsepc);
    writeVscause(gs.vscause);
    writeVstval(gs.vstval);
    writeVsatp(gs.vsatp);
    if (!config.legacy_cpu) {
        var henvcfg_val: usize = riscv.ENVCFG.CACHE_OPS_ALL;
        if (riscv.riscv_supports_sstc) henvcfg_val |= riscv.ENVCFG.STCE;
        riscv.writeHenvcfg(henvcfg_val);
        if (riscv.riscv_supports_sstc) writeVstimecmp(gs.vstimecmp);
        if (riscv.riscv_supports_senvcfg) {
            writeVsenvcfg(riscv.sanitizeVsenvcfg(gs.vsenvcfg));
        }
    }
}

pub fn saveSState(gs: *riscv.GuestState) void {
    gs.vsstatus = readSstatus();
    gs.vsie = readSie();
    gs.vstvec = readStvec();
    gs.vsscratch = readSscratch();
    gs.vsepc = readSepc();
    gs.vscause = readScause();
    gs.vstval = readStval();
    gs.vsatp = readSatp();
    if (!config.legacy_cpu) {
        if (riscv.riscv_supports_sstc) gs.vstimecmp = readStimecmp();
        if (riscv.riscv_supports_senvcfg) {
            gs.vsenvcfg = riscv.sanitizeVsenvcfg(readSenvcfg());
        }
    }
}

pub fn restoreSState(gs: *const riscv.GuestState) void {
    writeSstatus(gs.vsstatus);
    writeSie(gs.vsie);
    writeStvec(gs.vstvec);
    writeSscratch(gs.vsscratch);
    writeSepc(gs.vsepc);
    writeScause(gs.vscause);
    writeStval(gs.vstval);
    writeSatp(gs.vsatp);
    if (!config.legacy_cpu) {
        if (riscv.riscv_supports_sstc) writeStimecmp(gs.vstimecmp);
        if (riscv.riscv_supports_senvcfg) {
            writeSenvcfg(riscv.sanitizeVsenvcfg(gs.vsenvcfg));
        }
    }
}

test "guest CSR save/restore helpers in test mode" {
    std.testing.refAllDecls(@This());
    hal.mock.reset();
    const saved_sm = riscv.riscv_supports_smstateen;
    const saved_se = riscv.riscv_supports_senvcfg;
    defer {
        hal.mock.reset();
        riscv.riscv_supports_smstateen = saved_sm;
        riscv.riscv_supports_senvcfg = saved_se;
    }

    var gs: riscv.GuestState = std.mem.zeroes(riscv.GuestState);
    gs.vsstatus = 0xdead_beef;
    gs.vsenvcfg = 0xffff_ffff_ffff_ffff;
    // Switch senvcfg independently of Smstateen and sanitize unsafe bits.
    riscv.riscv_supports_smstateen = false;
    riscv.riscv_supports_senvcfg = true;
    restoreVsState(&gs);
    try std.testing.expectEqual(@as(u64, 0xdead_beef), hal.mock.state.vsstatus);
    if (!config.legacy_cpu) {
        try std.testing.expectEqual(
            riscv.VSENVCFG_GUEST_SAFE_MASK,
            hal.mock.state.senvcfg,
        );
    }

    var saved_vs: riscv.GuestState = std.mem.zeroes(riscv.GuestState);
    saveVsState(&saved_vs);
    try std.testing.expectEqual(@as(u64, 0xdead_beef), saved_vs.vsstatus);
    if (!config.legacy_cpu) {
        try std.testing.expectEqual(
            riscv.VSENVCFG_GUEST_SAFE_MASK,
            saved_vs.vsenvcfg,
        );
    }

    // When senvcfg is unsupported, hardware senvcfg is left untouched.
    hal.mock.state.senvcfg = 0;
    riscv.riscv_supports_senvcfg = false;
    gs.vsstatus = 0xcafe_babe;
    restoreSState(&gs);
    try std.testing.expectEqual(@as(u64, 0xcafe_babe), hal.mock.state.sstatus);
    try std.testing.expectEqual(@as(u64, 0), hal.mock.state.senvcfg);

    var saved_s: riscv.GuestState = std.mem.zeroes(riscv.GuestState);
    saveSState(&saved_s);
    try std.testing.expectEqual(@as(u64, 0xcafe_babe), saved_s.vsstatus);
}
