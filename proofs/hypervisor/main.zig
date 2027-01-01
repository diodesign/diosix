// Formal verification proofs for hypervisor entry initialization ordering and
// wraparound-safe dispatch timer arithmetic (`hypervisor/main.zig`,
// INV-MAIN-001..002).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hv_main = hv.hv_main;
const riscv = hv.riscv;
const pcore = hv.pcore;
const physmem = hv.physmem;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_main_compute_dispatch_timer() void {
    const now = ziguard.any(u64);
    const timer_scheduled = ziguard.any(bool);
    const timer_target = ziguard.any(u64);
    const is_emulated = ziguard.any(bool);
    const emu_offset = ziguard.any(u64);
    const sstc_enabled = ziguard.any(bool);
    const vstimecmp = ziguard.any(u64);

    const target = hv_main.computeDispatchTimer(
        now,
        timer_scheduled,
        timer_target,
        is_emulated,
        emu_offset,
        sstc_enabled,
        vstimecmp,
    );

    const slice_cap = now +| riscv.TIMESLICE_TICKS;

    // 1. Never wraps around past `now` and never exceeds saturating slice cap.
    ziguard.assert(
        target >= now and target <= slice_cap,
        "INV-MAIN-001: dispatch timer stays within [now, now +| TIMESLICE]",
    );

    // 2. Exact independent specification of the earliest future deadline.
    var expected = slice_cap;
    if (timer_scheduled) {
        const host_t = if (is_emulated)
            timer_target +| emu_offset
        else
            timer_target;
        if (host_t > now and host_t < expected) expected = host_t;
    }
    if (!is_emulated and sstc_enabled and vstimecmp > now and
        vstimecmp != 0 and vstimecmp != riscv.TIMER_INFINITY and
        vstimecmp < expected)
    {
        expected = vstimecmp;
    }
    ziguard.assert(
        target == expected,
        "INV-MAIN-001: dispatch timer selects exact earliest future deadline",
    );

    // 3. Past guest timers (<= now) never force immediate past-deadline storms.
    if (now < std.math.maxInt(u64)) {
        ziguard.assert(
            target > now,
            "INV-MAIN-001: when now < maxInt(u64), target is strictly > now",
        );
    }

    ziguard.cover(now > std.math.maxInt(u64) - riscv.TIMESLICE_TICKS);
    ziguard.cover(is_emulated and timer_scheduled and target < slice_cap);
    ziguard.cover(!is_emulated and sstc_enabled and vstimecmp <= now);
    ziguard.cover(!is_emulated and sstc_enabled and target == vstimecmp and
        target < slice_cap);
}

const InitMockState = struct {
    hw_hartid: usize = 0,
    fdt_paddr: usize = 0,
    fail_static_heap: bool = false,
    fail_dyn_reg: bool = false,
    fail_boot_init: bool = false,
    dyn_slab_base: usize = 0x9000_0000,
    dyn_slab_size: usize = 0,
    dyn_slab_init_ok: bool = false,
    expected_handle: u32 = 0,

    probed_fdt: bool = false,
    pmp_inited: bool = false,
    static_prepared: bool = false,
    static_registered: bool = false,
    dyn_registered: bool = false,
    dyn_tp_published: bool = false,
    dyn_lock_released: bool = false,
    xint_inited: bool = false,
    sched_inited: bool = false,
    host_stopping_cleared: bool = false,
    boot_init_called: bool = false,
    dyn_heap_ready_called: bool = false,
    dyn_heap_used_slab: bool = false,
    boot_prep_released: bool = false,
    features_inited: bool = false,
};

var init_state: InitMockState = .{};

const MockInitOps = struct {
    pub const CpuHandle = u32;

    pub fn readMhartid() usize {
        return init_state.hw_hartid;
    }
    pub fn probeDiscovery(fdt_paddr: usize) void {
        ziguard.assert(
            !init_state.pmp_inited and fdt_paddr == init_state.fdt_paddr,
            "INV-MAIN-002: boot CPU probes FDT strictly before PMP init",
        );
        init_state.probed_fdt = true;
    }
    pub fn pmpInit() void {
        ziguard.assert(
            !init_state.static_registered and !init_state.dyn_registered,
            "INV-MAIN-002: PMP init runs before core registration",
        );
        init_state.pmp_inited = true;
    }
    pub fn prepareStaticContext(core_id: usize, hart_id: usize) u32 {
        ziguard.assert(
            init_state.pmp_inited and core_id < pcore.TABLE_ROWS and
                hart_id == init_state.hw_hartid,
            "INV-MAIN-002: static context prepared after PMP for core < 32",
        );
        init_state.static_prepared = true;
        const h: u32 = 100 + @as(u32, @intCast(core_id));
        init_state.expected_handle = h;
        return h;
    }
    pub fn registerStaticCore(core_id: usize, hart_id: usize, h: u32) void {
        ziguard.assert(
            init_state.static_prepared and hart_id == init_state.hw_hartid and
                h == 100 + @as(u32, @intCast(core_id)),
            "INV-MAIN-002: static core registered with matching handle",
        );
        init_state.static_registered = true;
    }
    pub fn initStaticHeap(h: u32) !void {
        ziguard.assert(
            init_state.static_registered and h == init_state.expected_handle,
            "INV-MAIN-002: static heap gets registered handle after reg",
        );
        if (init_state.fail_static_heap) return error.OutOfMemory;
    }
    pub fn registerDynamicCore(core_id: usize, hart_id: usize) !u32 {
        ziguard.assert(
            init_state.pmp_inited and core_id >= pcore.TABLE_ROWS and
                hart_id == init_state.hw_hartid,
            "INV-MAIN-002: dynamic core registered after PMP for core >= 32",
        );
        if (init_state.fail_dyn_reg) return error.OutOfMemory;
        init_state.dyn_registered = true;
        init_state.expected_handle = 200;
        return 200;
    }
    pub fn publishDynamicCoreTp(h: u32) void {
        ziguard.assert(
            init_state.dyn_registered and !init_state.dyn_lock_released and
                h == 200,
            "INV-MAIN-002: dynamic TP/mscratch published before lock release",
        );
        init_state.dyn_tp_published = true;
    }
    pub fn releaseDynBootLock() void {
        ziguard.assert(
            !init_state.dyn_lock_released,
            "INV-MAIN-002: dyn_boot_lock released exactly once",
        );
        init_state.dyn_lock_released = true;
    }
    pub fn logDynAllocFailure(_: usize, _: []const u8) void {}
    pub fn initXint() void {
        ziguard.assert(
            init_state.pmp_inited and
                (init_state.static_registered or
                    (init_state.dyn_tp_published and
                        init_state.dyn_lock_released)),
            "INV-MAIN-002: initXint runs strictly after PMP & core reg/TP",
        );
        init_state.xint_inited = true;
    }
    pub fn initSchedulerCpu() void {
        ziguard.assert(
            init_state.xint_inited,
            "INV-MAIN-002: xint.init precedes scheduler.initCpu",
        );
        init_state.sched_inited = true;
    }
    pub fn clearHostStopping() void {
        ziguard.assert(
            init_state.sched_inited and !init_state.boot_init_called,
            "INV-MAIN-002: host_stopping cleared before bootCpuInit",
        );
        init_state.host_stopping_cleared = true;
    }
    pub fn bootCpuInit(h: u32, fdt_paddr: usize) !void {
        ziguard.assert(
            init_state.host_stopping_cleared and
                h == init_state.expected_handle and
                fdt_paddr == init_state.fdt_paddr,
            "INV-MAIN-002: bootCpuInit receives exact handle & FDT",
        );
        init_state.boot_init_called = true;
        if (init_state.fail_boot_init) return error.BootFailed;
    }
    pub fn logBootInitFailure(_: usize, _: []const u8) void {}
    pub fn getDynSlabRegion() physmem.Region {
        return .{
            .base = init_state.dyn_slab_base,
            .size = init_state.dyn_slab_size,
        };
    }
    pub fn tryInitDynSlabHeap(base: usize, size: usize) bool {
        ziguard.assert(
            base == init_state.dyn_slab_base and
                size == init_state.dyn_slab_size and size > 0,
            "INV-MAIN-002: tryInitDynSlabHeap receives exact region span",
        );
        return init_state.dyn_slab_init_ok;
    }
    pub fn setDynamicHeapReady(h: u32, use_dyn_slab: bool) void {
        ziguard.assert(
            init_state.boot_init_called and !init_state.boot_prep_released and
                h == init_state.expected_handle,
            "INV-MAIN-002: dynamic heap gets exact handle before boot gate",
        );
        init_state.dyn_heap_ready_called = true;
        init_state.dyn_heap_used_slab = use_dyn_slab;
    }
    pub fn releaseBootPrepDone() void {
        ziguard.assert(
            init_state.dyn_heap_ready_called,
            "INV-MAIN-002: boot_prep_done released after dynamic heap ready",
        );
        init_state.boot_prep_released = true;
    }
    pub fn initCpuFeatures() void {
        ziguard.assert(
            init_state.sched_inited,
            "INV-MAIN-002: initCpuFeatures runs after scheduler.initCpu",
        );
        init_state.features_inited = true;
    }
};

pub export fn proof_main_init_core_ordering() void {
    init_state = .{};
    const role = ziguard.anyRange(u2, 0, 2);
    const core_id: usize = switch (role) {
        0 => 0,
        1 => ziguard.anyRange(usize, 1, pcore.TABLE_ROWS - 1),
        2 => ziguard.anyRange(usize, pcore.TABLE_ROWS, pcore.TABLE_ROWS + 4),
        else => unreachable,
    };
    init_state.hw_hartid = ziguard.any(usize);
    init_state.fdt_paddr = ziguard.any(usize);
    init_state.fail_static_heap = ziguard.any(bool);
    init_state.fail_dyn_reg = ziguard.any(bool);
    init_state.fail_boot_init = ziguard.any(bool);
    init_state.dyn_slab_base = ziguard.any(usize);
    init_state.dyn_slab_size = if (ziguard.any(bool))
        ziguard.anyRange(usize, 0x1000, 0x10_0000)
    else
        0;
    init_state.dyn_slab_init_ok = ziguard.any(bool);

    const res = hv_main.initCoreWith(
        MockInitOps,
        core_id,
        init_state.fdt_paddr,
    );

    if (core_id == 0) {
        ziguard.assert(
            init_state.probed_fdt and init_state.pmp_inited,
            "INV-MAIN-002: boot CPU always probes FDT and initializes PMP",
        );
        if (init_state.fail_static_heap or init_state.fail_boot_init) {
            ziguard.assert(
                res == null and !init_state.boot_prep_released and
                    !init_state.dyn_heap_ready_called and
                    !init_state.features_inited,
                "INV-MAIN-002: boot failure keeps boot_prep_done gated",
            );
        } else {
            const want_slab =
                init_state.dyn_slab_size > 0 and init_state.dyn_slab_init_ok;
            ziguard.assert(
                res != null and init_state.boot_prep_released and
                    init_state.dyn_heap_ready_called and
                    init_state.dyn_heap_used_slab == want_slab and
                    init_state.features_inited,
                "INV-MAIN-002: boot success publishes heap, gate, and features",
            );
        }
    } else if (core_id < pcore.TABLE_ROWS) {
        ziguard.assert(
            !init_state.probed_fdt and !init_state.boot_init_called and
                !init_state.boot_prep_released and
                !init_state.dyn_lock_released,
            "INV-MAIN-002: static secondary skips boot-only and dyn paths",
        );
        ziguard.assert(
            (res != null) == !init_state.fail_static_heap and
                init_state.features_inited == !init_state.fail_static_heap,
            "INV-MAIN-002: static secondary succeeds iff static heap succeeds",
        );
    } else {
        ziguard.assert(
            !init_state.probed_fdt and init_state.dyn_lock_released and
                !init_state.boot_prep_released,
            "INV-MAIN-002: dynamic core ALWAYS releases dyn_boot_lock",
        );
        if (init_state.fail_dyn_reg) {
            ziguard.assert(
                res == null and !init_state.dyn_tp_published and
                    !init_state.features_inited,
                "INV-MAIN-002: failed dynamic reg returns null without TP set",
            );
        } else {
            ziguard.assert(
                res != null and init_state.dyn_tp_published and
                    init_state.features_inited,
                "INV-MAIN-002: dynamic reg sets TP, releases lock, inits core",
            );
        }
    }

    ziguard.cover(
        core_id == 0 and res != null and init_state.dyn_heap_used_slab,
    );
    ziguard.cover(
        core_id == 0 and res != null and !init_state.dyn_heap_used_slab,
    );
    ziguard.cover(core_id == 0 and init_state.fail_boot_init);
    ziguard.cover(core_id >= pcore.TABLE_ROWS and init_state.fail_dyn_reg);
    ziguard.cover(core_id >= pcore.TABLE_ROWS and !init_state.fail_dyn_reg);
}
