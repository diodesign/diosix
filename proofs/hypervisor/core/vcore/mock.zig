// Shared mock ops and state for VirtualCore formal verification proofs
// (`proofs/hypervisor/core/vcore.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const guest = hv.guest;
const vcore = hv.vcore;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

// Typed dummy guest address without allocating a 16+ MiB Guest struct.
var dummy_guest_anchor: u64 align(@alignOf(guest.Guest)) = 0;

pub fn fakeGuestPtr() *guest.Guest {
    return @ptrCast(&dummy_guest_anchor);
}

pub var mock_pcpu: riscv.CpuContext = undefined;

pub const MockVcoreState = struct {
    hgatp: u64 = 0,
    guest_valid: bool = true,
    host_passthrough: bool = false,
    pcpu_known: bool = true,
    my_cpu_id: usize = 0,
    host_time: u64 = 0,
    wait_teardown: bool = true,
    deinit_emu_calls: u8 = 0,
    shootdown_calls: u8 = 0,
    ipi_calls: u8 = 0,
    last_ipi_cpu: usize = vcore.NO_CPU,
    emu_flush_calls: u8 = 0,
    vvma_calls: u8 = 0,
    fence_i_calls: u8 = 0,
    clear_running_on_spin: u8 = 1,
    clear_queued_on_spin: u8 = 2,
};

pub var mv: MockVcoreState = .{};

pub const MockVcoreOps = struct {
    pub fn guestHgatp(_: *guest.Guest) u64 {
        return mv.hgatp;
    }
    pub fn guestIsValid(_: *const guest.Guest) bool {
        return mv.guest_valid;
    }
    pub fn guestHasHostPassthrough(_: *const guest.Guest) bool {
        return mv.host_passthrough;
    }
    pub fn deinitEmulated(_: *vcore.VirtualCore) void {
        mv.deinit_emu_calls +|= 1;
    }
    pub fn shouldWaitTeardown() bool {
        return mv.wait_teardown;
    }
    pub fn currentCpuId() usize {
        return mv.my_cpu_id;
    }
    pub fn pcoreFromId(cpu_id: usize) ?*riscv.CpuContext {
        if (mv.pcpu_known and cpu_id == mock_pcpu.cpu_core_id) {
            return &mock_pcpu;
        }
        return null;
    }
    pub fn serviceLocalShootdown() void {
        mv.shootdown_calls +|= 1;
    }
    pub fn sendIpiToCpu(cpu_id: usize) void {
        mv.ipi_calls +|= 1;
        mv.last_ipi_cpu = cpu_id;
    }
    pub fn onDeinitSpin(vc: *vcore.VirtualCore, spin: usize) void {
        if (spin >= mv.clear_running_on_spin) vc.setRunningCpu(null);
        if (spin >= mv.clear_queued_on_spin) {
            @atomicStore(bool, &vc.is_queued, false, .release);
        }
    }
    pub fn flushEmulatedEngine(_: *vcore.VirtualCore) void {
        mv.emu_flush_calls +|= 1;
    }
    pub fn execHfenceVvma() void {
        mv.vvma_calls +|= 1;
    }
    pub fn execFenceI() void {
        mv.fence_i_calls +|= 1;
    }
    pub fn readTime() u64 {
        return mv.host_time;
    }
};

pub export fn proof_vcore_deinit_teardown_and_zeroize() void {
    hal.proof.initHavoc();
    const gp = fakeGuestPtr();
    mv = .{};

    mock_pcpu.cpu_core_id = 1;
    mock_pcpu.blocked_lock.lock_value.store(0, .release);
    mock_pcpu.blocked_queue.init();

    const is_native = ziguard.any(bool);
    const has_blocked = ziguard.any(bool);
    const run_mode = ziguard.anyRange(u2, 0, 2);
    const was_queued = ziguard.any(bool);
    mv.pcpu_known = ziguard.any(bool);

    var vc = vcore.VirtualCore.initRaw(
        3,
        gp,
        1,
        if (is_native) .riscv64 else .riscv32,
        0x3333,
        0x8000,
        0x9000,
        .normal,
    );
    vc.setState(.running);
    vc.wfi_blocked = true;
    vc.pending_vseip.store(true, .release);
    if (has_blocked) {
        vc.blocked_node = .{ .contents = @ptrCast(&vc) };
        mock_pcpu.blocked_queue.pushEnd(&vc.blocked_node);
        vc.setBlockedCpu(1);
    }
    if (run_mode == 1) {
        vc.setRunningCpu(mv.my_cpu_id);
    } else if (run_mode == 2) {
        vc.setRunningCpu(2);
    }
    vc.is_queued = was_queued;

    // Seed symbolic secret bytes across registers, CSRs, FP, and vector state.
    const secret: u64 = ziguard.any(u64);
    const secret_byte: u8 = ziguard.any(u8);
    vc.context[0] = secret;
    vc.context[31] = secret ^ 0xff;
    vc.machine.mepc = secret;
    vc.guest_state.vsscratch = secret;
    vc.fp_state.fregs[0] = secret;
    vc.fp_state.fcsr = secret;
    vc.vec_state.vregs[0] = secret_byte;
    vc.vec_state.vregs[vc.vec_state.vregs.len - 1] = secret_byte ^ 0x5a;
    vc.vec_state.vl = secret;

    vc.deinitWith(MockVcoreOps);

    ziguard.assert(
        vc.getState() == .stopped and !vc.wfi_blocked and
            !vc.pending_vseip.load(.acquire) and
            vc.getBlockedCpu() == null and
            (!mv.pcpu_known or mock_pcpu.blocked_queue.count() == 0) and
            !vc.is_queued and
            mv.deinit_emu_calls == @intFromBool(!is_native),
        "INV-VCR-004: deinitWith drains blocked/running/queued & stops vCore",
    );
    if (run_mode == 2) {
        ziguard.assert(
            mv.ipi_calls >= 1 and mv.last_ipi_cpu == 2 and
                mv.shootdown_calls >= 1,
            "INV-VCR-004: deinitWith notifies remote running core & flushes",
        );
    } else if (run_mode == 1) {
        ziguard.assert(
            mv.ipi_calls == 0 and
                (was_queued or
                    (vc.getRunningCpu() == mv.my_cpu_id and
                        mv.shootdown_calls == 0)),
            "INV-VCR-004: self-teardown breaks without sending self-IPI",
        );
    }
    // DSX-073: Check arbitrary symbolic index in EVERY sensitive state buffer!
    const ctx_idx = ziguard.anyRange(usize, 0, vc.context.len - 1);
    const fp_idx = ziguard.anyRange(usize, 0, vc.fp_state.fregs.len - 1);
    const vec_idx = ziguard.anyRange(usize, 0, vc.vec_state.vregs.len - 1);
    ziguard.assert(
        vc.context[ctx_idx] == 0 and vc.machine.mepc == 0 and
            vc.guest_state.vsscratch == 0 and vc.fp_state.fregs[fp_idx] == 0 and
            vc.fp_state.fcsr == 0 and vc.vec_state.vregs[vec_idx] == 0 and
            vc.vec_state.vl == 0,
        "INV-VCR-004: DSX-073 scrubs all guest register/CSR/FP/vector state",
    );

    ziguard.cover(is_native and run_mode == 2 and was_queued);
    ziguard.cover(run_mode == 1 and !was_queued);
    ziguard.cover(!is_native and has_blocked and !mv.pcpu_known);
    ziguard.cover(
        !is_native and has_blocked and mv.pcpu_known and run_mode == 0,
    );
    hal.proof.assertQuiescent();
}
