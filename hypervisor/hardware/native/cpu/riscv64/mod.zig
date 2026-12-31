// RISC-V architecture state, CPU context, feature auditing, and power helpers.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const alloc = @import("../../../../core/alloc.zig");
const atomic = @import("../../../../core/atomic.zig");
const hal = @import("../../../../core/hal.zig");
const dsa = @import("../../../../core/dsa.zig");
const debug = @import("../../../../core/debug.zig");
const interface = @import("interface").riscv;
const config = @import("config");

pub const csr = @import("csr.zig");
pub const guest_csr = @import("csr/guest.zig");
pub const mock = @import("mock.zig");
pub const initMockHardware = mock.initMockHardware;

pub const Register = interface.Register;
pub const PrivilegeMode = interface.PrivilegeMode;
pub const IsaExtension = interface.IsaExtension;
pub const Cause = interface.Cause;
pub const MSTATUS = interface.MSTATUS;
pub const SSTATUS = interface.SSTATUS;
pub const HSTATUS = interface.HSTATUS;
pub const HVIP = interface.HVIP;
pub const MIE = interface.MIE;
pub const MIP = interface.MIP;
pub const MCOUNTEREN = interface.MCOUNTEREN;
pub const ENVCFG = interface.ENVCFG;
pub const STATEEN = interface.STATEEN;
pub const toCause = interface.toCause;
pub const CSR = interface.CSR;
pub const Instr = interface.Instr;
pub const HEDELEG_DELEGATED = interface.HEDELEG_DELEGATED;
pub const HIDELEG_DELEGATED = interface.HIDELEG_DELEGATED;
pub const MEDELEG_DELEGATED = interface.MEDELEG_DELEGATED;
pub const MIDELEG_DELEGATED = interface.MIDELEG_DELEGATED;

// Re-export M-mode and H-extension CSR functions from csr.zig.
pub const readMcause = csr.readMcause;
pub const fence = csr.fence;
pub const flushIcache = csr.flushIcache;
pub const readMepc = csr.readMepc;
pub const writeMepc = csr.writeMepc;
pub const readMvendorid = csr.readMvendorid;
pub const readMarchid = csr.readMarchid;
pub const readMimpid = csr.readMimpid;
pub const readMtval = csr.readMtval;
pub const readMstatus = csr.readMstatus;
pub const writeMstatus = csr.writeMstatus;
pub const readMhartid = csr.readMhartid;
pub const writeMscratch = csr.writeMscratch;
pub const readMie = csr.readMie;
pub const writeMie = csr.writeMie;
pub const readMip = csr.readMip;
pub const writeMip = csr.writeMip;
pub const readMisa = csr.readMisa;
pub const hasHExtension = hal.hasHExtension;
pub const getPreviousPrivilege = csr.getPreviousPrivilege;
pub const writeMcounteren = csr.writeMcounteren;
pub const readMenvcfg = csr.readMenvcfg;
pub const writeMenvcfg = csr.writeMenvcfg;
pub const readMedeleg = csr.readMedeleg;
pub const writeMedeleg = csr.writeMedeleg;
pub const readMideleg = csr.readMideleg;
pub const writeMideleg = csr.writeMideleg;
pub const readMtval2 = csr.readMtval2;
pub const readMtinst = csr.readMtinst;
pub const readMstateen0 = csr.readMstateen0;
pub const writeMstateen0 = csr.writeMstateen0;
pub const readHstatus = csr.readHstatus;
pub const writeHstatus = csr.writeHstatus;
pub const writeHcounteren = csr.writeHcounteren;
pub const readHenvcfg = csr.readHenvcfg;
pub const writeHenvcfg = csr.writeHenvcfg;
pub const readHgatp = csr.readHgatp;
pub const writeHgatp = csr.writeHgatp;
pub const hfenceGvma = csr.hfenceGvma;
pub const hfenceGvmaVmid = csr.hfenceGvmaVmid;
pub const hfenceGvmaGpaVmid = csr.hfenceGvmaGpaVmid;
pub const readHedeleg = csr.readHedeleg;
pub const writeHedeleg = csr.writeHedeleg;
pub const readHideleg = csr.readHideleg;
pub const writeHideleg = csr.writeHideleg;
pub const readHvip = csr.readHvip;
pub const writeHvip = csr.writeHvip;
pub const readHtval = csr.readHtval;
pub const readHtinst = csr.readHtinst;
pub const writeHstateen0 = csr.writeHstateen0;
pub const hlv_w = csr.hlv_w;
pub const hlv_wu = csr.hlv_wu;
pub const hlv_hu = csr.hlv_hu;
pub const hlvx_hu = csr.hlvx_hu;
pub const hlvx_wu = csr.hlvx_wu;
pub const hlv_bu = csr.hlv_bu;
pub const hlv_d = csr.hlv_d;

// Re-export VS-mode and S-mode CSR functions from guest_csr.zig.
pub const readVsenvcfg = guest_csr.readVsenvcfg;
pub const writeVsenvcfg = guest_csr.writeVsenvcfg;
pub const readVsstatus = guest_csr.readVsstatus;
pub const writeVsstatus = guest_csr.writeVsstatus;
pub const readVsie = guest_csr.readVsie;
pub const writeVsie = guest_csr.writeVsie;
pub const readVstvec = guest_csr.readVstvec;
pub const writeVstvec = guest_csr.writeVstvec;
pub const readVsscratch = guest_csr.readVsscratch;
pub const writeVsscratch = guest_csr.writeVsscratch;
pub const readVsepc = guest_csr.readVsepc;
pub const writeVsepc = guest_csr.writeVsepc;
pub const readVscause = guest_csr.readVscause;
pub const writeVscause = guest_csr.writeVscause;
pub const readVstval = guest_csr.readVstval;
pub const writeVstval = guest_csr.writeVstval;
pub const readVsatp = guest_csr.readVsatp;
pub const writeVsatp = guest_csr.writeVsatp;
pub const readVstimecmp = guest_csr.readVstimecmp;
pub const writeVstimecmp = guest_csr.writeVstimecmp;
pub const readSstatus = guest_csr.readSstatus;
pub const writeSstatus = guest_csr.writeSstatus;
pub const readSie = guest_csr.readSie;
pub const writeSie = guest_csr.writeSie;
pub const readStvec = guest_csr.readStvec;
pub const writeStvec = guest_csr.writeStvec;
pub const readSscratch = guest_csr.readSscratch;
pub const writeSscratch = guest_csr.writeSscratch;
pub const readSepc = guest_csr.readSepc;
pub const writeSepc = guest_csr.writeSepc;
pub const readScause = guest_csr.readScause;
pub const writeScause = guest_csr.writeScause;
pub const readStval = guest_csr.readStval;
pub const writeStval = guest_csr.writeStval;
pub const readSatp = guest_csr.readSatp;
pub const writeSatp = guest_csr.writeSatp;
pub const readStimecmp = guest_csr.readStimecmp;
pub const writeStimecmp = guest_csr.writeStimecmp;
pub const readSenvcfg = guest_csr.readSenvcfg;
pub const writeSenvcfg = guest_csr.writeSenvcfg;
pub const sfenceVma = guest_csr.sfenceVma;
pub const saveVsState = guest_csr.saveVsState;
pub const restoreVsState = guest_csr.restoreVsState;
pub const saveSState = guest_csr.saveSState;
pub const restoreSState = guest_csr.restoreSState;

pub var clint_base: ?usize = null;
pub var clint_size: usize = 0x1_0000;
pub var uart_base: ?usize = null;
pub var uart_size: usize = 0x1000;
pub var uart_reg_shift: u3 = 0;
pub var uart_reg_io_width: u8 = 1;
pub var uart_is_sifive: bool = false;
pub var test_device_base: ?usize = null;
pub var test_device_size: usize = 0x1000;
pub var plic_base: ?usize = null;
pub var plic_size: usize = 0x0400_0000;
pub var iommu_base: ?usize = null;
pub var iommu_size: usize = 0x1000;

pub const CLINT = @import("../../drivers/clint.zig");

pub const SiFiveTest = struct {
    pub const DEFAULT_BASE: usize = 0x100000;
    pub const FINISHER_PASS = 0x5555;
    pub const FINISHER_RESET = 0x7777;
};

pub const STATIC_PHYS_CORES: usize = 32;
pub const MAX_PHYS_CORES: usize = STATIC_PHYS_CORES;
pub const CPU_SLAB_SHIFT = 22;
pub const CPU_SLAB_SIZE = 1 << CPU_SLAB_SHIFT;

// Timer configuration constants (10 MHz standard RISC-V timer clock).
pub const TIMER_INFINITY: u64 = 0xffffffffffffffff;
pub const TIMESLICE_TICKS: u64 = 25_000; // 2.5 ms
pub const EXT_IRQ_POLL_TICKS: u64 = 1_000; // 100 us
pub const WATCHDOG_TICKS: u64 = 100_000_000; // 10 s

// hgatp probe constants for SV39x4 (mode=8, VMID=0x3fff, dummy PPN=0x82edc).
pub const HGATP_MODE_SHIFT: u6 = 60;
pub const HGATP_VMID_SHIFT: u6 = 44;
pub const HGATP_VMID_MASK: u64 = 0x3fff << HGATP_VMID_SHIFT;
pub const HGATP_PROBE_MODE_SV39X4: u64 = 8 << HGATP_MODE_SHIFT;
pub const HGATP_PROBE_PPN: u64 = 0x82edc;
pub const HGATP_PROBE_BASE: u64 = HGATP_PROBE_MODE_SV39X4 | HGATP_PROBE_PPN;
pub const HGATP_PROBE_VAL: u64 = HGATP_PROBE_BASE | HGATP_VMID_MASK;

// Zero-sized in .native/.proof; retained in .mock for existing host tests.
pub var test_time: if (hal.backend == .mock) u64 else u0 = 0;

pub export var riscv_supports_sstc: bool = false;
pub export var riscv_supports_smstateen: bool = false;
pub export var riscv_supports_senvcfg: bool = false;
pub export var riscv_host_vlenb: usize = 0;
pub export var riscv_guest_vs_supported: bool = false;
pub export var riscv_guest_fs_supported: bool = false;

pub const VSENVCFG_GUEST_SAFE_MASK: u64 = ENVCFG.FIOM | ENVCFG.CACHE_OPS_ALL;
const ENVCFG_CBIE_RESERVED: u64 = @as(u64, 0b10) << ENVCFG.CBIE_SHIFT;

/// Masks `vsenvcfg`/`senvcfg` to guest-safe bits (`FIOM | CBIE | CBCFE | CBZE`)
/// and clears the reserved `CBIE == 0b10` encoding per RISC-V WARL rules.
pub fn sanitizeVsenvcfg(val: u64) u64 {
    var masked = val & VSENVCFG_GUEST_SAFE_MASK;
    if ((masked & ENVCFG.CBIE_MASK) == ENVCFG_CBIE_RESERVED) {
        masked &= ~@as(u64, ENVCFG.CBIE_MASK);
    }
    return masked;
}

extern fn hw_private_variables() *CpuContext;
extern fn hw_heap_base() usize;
extern fn hw_heap_size() usize;
extern fn hw_pause() void;

pub const ThreadContext = [32]u64;

pub const CpuContext = struct {
    cpu_core_id: usize,
    hardware_hart_id: usize,
    allocator: alloc.HeapAllocator,
    active_vcore: ?*anyopaque,
    run_queue_count: usize,
    blocked_queue: dsa.LinkedList(*anyopaque),
    blocked_lock: atomic.SpinLock = atomic.SpinLock.init(),
    trap_count: usize,
    last_trap_pc: usize,
    last_trap_val: usize,
    trap_loop_count: usize,
    probing_active: bool,
    probe_failed: bool,
    in_m_mode: bool,
    in_emulation_runner: bool = false,
    last_timer_val: u64,
    gstage_dirty: bool,
    is_parked: bool = false,

    pub inline fn loadActiveVcore(self: *const CpuContext) ?*anyopaque {
        return @atomicLoad(?*anyopaque, &self.active_vcore, .acquire);
    }
    pub inline fn storeActiveVcore(self: *CpuContext, v: ?*anyopaque) void {
        @atomicStore(?*anyopaque, &self.active_vcore, v, .release);
    }
    pub inline fn markGstageDirty(self: *CpuContext) void {
        @atomicStore(bool, &self.gstage_dirty, true, .release);
    }
    pub inline fn takeGstageDirty(self: *CpuContext) bool {
        return @atomicRmw(bool, &self.gstage_dirty, .Xchg, false, .acq_rel);
    }
};
pub const MachineState = extern struct {
    mepc: u64,
    mstatus: u64,
    hstatus: u64,
    hgatp: u64,
    hvip: u64,
    hedeleg: u64,
    hideleg: u64,
};
pub const GuestState = extern struct {
    vsstatus: u64,
    vsie: u64,
    vstvec: u64,
    vsscratch: u64,
    vsepc: u64,
    vscause: u64,
    vstval: u64,
    vsatp: u64,
    vstimecmp: u64,
    vsenvcfg: u64,
};
pub const NUM_FP_REGS: usize = 32;
pub const NUM_VEC_REGS: usize = 32;
pub const MAX_VLEN_BYTES: usize = 32;
pub const VTYPE_VILL_BIT: u64 = @as(u64, 1) << 63;
pub const FpState = extern struct {
    fregs: [NUM_FP_REGS]u64 = @splat(0),
    fcsr: u64 = 0,
};
pub const VectorState = extern struct {
    vregs: [NUM_VEC_REGS * MAX_VLEN_BYTES]u8 align(16) = @splat(0),
    vl: u64 = 0,
    vtype: u64 = VTYPE_VILL_BIT,
    vcsr: u64 = 0,
    vstart: u64 = 0,
};
comptime {
    const assert = std.debug.assert;
    assert(@sizeOf(ThreadContext) == 32 * @sizeOf(u64));
    assert(@sizeOf(CpuContext) <= 0x7f0);
    for (.{
        "mepc", "mstatus", "hstatus", "hgatp", "hvip", "hedeleg", "hideleg",
    }, 0..) |f, i| assert(@offsetOf(MachineState, f) == i * 8);
    for (.{
        "vsstatus", "vsie",   "vstvec", "vsscratch", "vsepc",
        "vscause",  "vstval", "vsatp",  "vstimecmp", "vsenvcfg",
    }, 0..) |f, i| assert(@offsetOf(GuestState, f) == i * 8);
    assert(@offsetOf(FpState, "fregs") == 0);
    assert(@offsetOf(FpState, "fcsr") == 256);
    assert(@offsetOf(VectorState, "vregs") == 0);
    for (.{ "vl", "vtype", "vcsr", "vstart" }, 0..) |f, i| {
        assert(@offsetOf(VectorState, f) == 1024 + i * 8);
    }
}

pub inline fn getCPUContext() *CpuContext {
    if (comptime hal.backend != .native) return &mock.test_cpu_ctx;
    return hw_private_variables();
}

pub inline fn getCPUHeapBase() usize {
    if (comptime hal.backend != .native) return @intFromPtr(&mock.test_heap);
    return hw_heap_base();
}

pub inline fn getCPUHeapSize() usize {
    if (comptime hal.backend != .native) return mock.test_heap.len;
    return hw_heap_size();
}

pub fn initCPUHeapAllocator() !void {
    const cpu_context = getCPUContext();
    const heap_base = getCPUHeapBase();
    const heap_size = getCPUHeapSize();
    debug.printf(
        "CPU Heap Init: base = 0x{x}, size = 0x{x} ({} MB)\n",
        .{ heap_base, heap_size, heap_size / 1024 / 1024 },
    );
    try cpu_context.allocator.init(heap_base, heap_size);
}

pub fn getCPUHeapAllocator() alloc.Allocator {
    return getCPUContext().allocator.allocator();
}

/// True iff an Sstc probe cleared STIP at `TIMER_INFINITY`, set STIP at `0`,
/// and did not trap.
pub fn evalSstcProbe(failed: bool, mip_clear: usize, mip_set: usize) bool {
    return !failed and (mip_clear & MIP.STIP) == 0 and
        (mip_set & MIP.STIP) != 0;
}

/// Validates an `hgatp` SV39x4 write/readback and extracts 14-bit VMID mask.
pub fn evalHgatpProbe(read_hgatp: u64) error{HardwareIncompatible}!u16 {
    if ((read_hgatp & ~HGATP_VMID_MASK) != HGATP_PROBE_BASE) {
        return error.HardwareIncompatible;
    }
    return @intCast((read_hgatp & HGATP_VMID_MASK) >> HGATP_VMID_SHIFT);
}

/// Validates that `mstatus.MPV` is writable when H-extension is present.
pub fn evalMstatusMpvProbe(
    mstatus_with_v: usize,
) error{HardwareIncompatible}!void {
    if ((mstatus_with_v & MSTATUS.MPV) == 0) return error.HardwareIncompatible;
}

pub fn auditCpuFeatures() !void {
    if (comptime hal.backend != .native) return;

    const pcpu = getCPUContext();
    if (!config.legacy_cpu) {
        // Probe Smstateen (0x30c), senvcfg (0x10a), and Sstc (0x14d).
        pcpu.probing_active = true;
        pcpu.probe_failed = false;
        _ = readMstateen0();
        riscv_supports_smstateen = !pcpu.probe_failed;

        pcpu.probing_active = true;
        pcpu.probe_failed = false;
        _ = readSenvcfg();
        riscv_supports_senvcfg = !pcpu.probe_failed;

        pcpu.probing_active = true;
        pcpu.probe_failed = false;
        const old_menvcfg = readMenvcfg();
        writeMenvcfg(old_menvcfg | ENVCFG.STCE);
        const old_stimecmp = readStimecmp();
        writeStimecmp(TIMER_INFINITY);
        const mip_clear = readMip();
        writeStimecmp(0);
        const mip_set = readMip();
        writeStimecmp(old_stimecmp);
        writeMenvcfg(old_menvcfg);

        riscv_supports_sstc = evalSstcProbe(
            pcpu.probe_failed,
            mip_clear,
            mip_set,
        );
        if (riscv_supports_sstc) {
            writeMenvcfg(old_menvcfg | ENVCFG.STCE);
            writeStimecmp(TIMER_INFINITY);
        }
        pcpu.probing_active = false;
    }
    @import("xint/fp.zig").probeHostFpAndVector();
    if (hasHExtension()) {
        const initial_hgatp = readHgatp();
        writeHgatp(HGATP_PROBE_VAL);
        const read_hgatp = readHgatp();
        writeHgatp(initial_hgatp);
        hfenceGvma();
        const vmid_max = evalHgatpProbe(read_hgatp) catch |err| {
            debug.printf(
                "CRITICAL: hgatp write failure (wrote 0x{x}, read 0x{x})\n",
                .{ HGATP_PROBE_VAL, read_hgatp },
            );
            return err;
        };
        hal.setHgatpVmidMax(vmid_max);
        const initial_mstatus = readMstatus();
        writeMstatus(initial_mstatus | MSTATUS.MPV);
        const mstatus_with_v = readMstatus();
        writeMstatus(initial_mstatus);
        evalMstatusMpvProbe(mstatus_with_v) catch |err| {
            debug.printf("CRITICAL: mstatus.MPV write failure\n", .{});
            return err;
        };
    }
}

pub fn setTimer(stime: u64) void {
    if (comptime hal.backend != .native) return;
    const pcpu = getCPUContext();
    pcpu.last_timer_val = stime;

    const drivers = @import("../../../../core/drivers.zig");
    if (drivers.timer) |drv| {
        drv.setTimer(stime);
    } else {
        CLINT.setTimer(readMhartid(), stime);
    }
}

pub inline fn readTime() u64 {
    if (comptime hal.backend == .mock) return test_time;
    return hal.readTime();
}

pub inline fn setTp(val: usize) void {
    if (comptime hal.backend != .native) return;
    asm volatile ("mv tp, %[val]"
        :
        : [val] "r" (val),
    );
}

pub fn getOnlineCpuCount() u32 {
    if (comptime hal.backend != .native) return 1;
    const count = @import("../../../../core/pcore.zig").countOnline();
    return if (count > 0) @as(u32, @intCast(count)) else 1;
}

fn finishPowerState(finisher_code: u32, is_reset: bool) noreturn {
    const pcore = @import("../../../../core/pcore.zig");
    pcore.parkOtherCores();
    const drivers = @import("../../../../core/drivers.zig");
    if (drivers.reset) |drv| {
        if (is_reset) drv.reset() else drv.shutdown();
    }
    const base = test_device_base orelse SiFiveTest.DEFAULT_BASE;
    const ptr = @as(*volatile u32, @ptrFromInt(base));
    ptr.* = finisher_code;
    while (true) {}
}

pub fn reboot() void {
    if (comptime hal.backend != .native) return;
    finishPowerState(SiFiveTest.FINISHER_RESET, true);
}

pub fn shutdown() void {
    if (comptime hal.backend != .native) return;
    finishPowerState(SiFiveTest.FINISHER_PASS, false);
}

pub fn pause() void {
    if (comptime hal.backend != .native) return;
    hw_pause();
}

test "riscv mock hardware initialization and heap allocator" {
    std.testing.refAllDecls(@This());
    _ = csr;
    _ = guest_csr;
    _ = mock;
    _ = @import("pmp.zig");
    _ = @import("sv39x4.zig");
    _ = @import("xint.zig");
    initMockHardware();
    try initCPUHeapAllocator();
    const a = getCPUHeapAllocator();
    const buf = try a.alloc(u8, 64);
    defer a.free(buf);
    try std.testing.expectEqual(@as(usize, 64), buf.len);
}
