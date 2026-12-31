// Physical PLIC External IRQ Delegation & End-of-Interrupt Forwarding.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const hal = @import("../hal.zig");
const dt = @import("../dt.zig");
const guest_mod = @import("../guest.zig");
const vcore = @import("../vcore.zig");
const pcore = @import("../pcore.zig");
const scheduler = @import("../scheduler.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const interface = @import("interface").sbi;
const sbi_core = @import("../sbi.zig");
const ipc = @import("../sbi/ipc.zig");
pub const fdt_ctx = @import("plic/fdt.zig");
pub const regs = @import("plic/regs.zig");
pub const proof_mmio = regs.proof_mmio;

pub const MAX_DELEGATED_IRQS: usize = interface.MAX_DELEGATED_IRQS;
const DELEGATED_IRQ_CAP: usize =
    if (hal.backend == .proof) 2 else MAX_DELEGATED_IRQS;
pub const PLIC_MAX_PHYS_IRQS: u32 = 1024;
pub const PLIC_MAX_VIRT_IRQS: u32 = 128;
pub const MIN_DELEGATABLE_VIRT_IRQ: u32 = 16;
pub const MAX_PLIC_HARTS: usize = fdt_ctx.MAX_PLIC_HARTS;
pub const MAX_PLIC_S_CTXS: usize = fdt_ctx.MAX_PLIC_S_CTXS;
pub const PlicContextMap = fdt_ctx.PlicContextMap;

var plic_ctx_map = PlicContextMap{};

const VIRT_PLIC_BASE: u32 = 0x0c00_0000;
const VIRT_PLIC_SIZE: u32 = 0x0400_0000;

var test_plic_base: if (builtin.is_test) ?usize else void =
    if (builtin.is_test) null else {};
var plic_lock = atomic.SpinLock.init();
var active_count = std.atomic.Value(usize).init(0);

const DelegatedIrq = struct {
    active: bool = false,
    committed: bool = false,
    in_flight: bool = false,
    guest: ?*guest_mod.Guest = null,
    guest_id: usize = 0,
    phys_irq: u32 = 0,
    virt_irq: u32 = 0,
    m_ctx: u32 = 0,
};

var delegated_irqs: [DELEGATED_IRQ_CAP]DelegatedIrq = @splat(.{});

pub const ExtIrqResult = struct { handled: bool, woke_child: bool };
pub const ReserveResult = struct { err: isize, slot_idx: usize = 0 };
pub const ClaimResult = struct {
    phys_irq: u32 = 0,
    matched: bool = false,
    guest: ?*guest_mod.Guest = null,
    guest_id: usize = 0,
    virt_irq: u32 = 0,
};

pub fn hasActiveDelegatedIrqs() bool {
    return active_count.load(.acquire) > 0;
}

pub fn resetForTest() void {
    if (!builtin.is_test and hal.backend != .proof) {
        @compileError("plic.resetForTest is test/proof-only");
    }
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    delegated_irqs = @splat(.{});
    plic_ctx_map = .{};
    active_count.store(0, .release);
    if (builtin.is_test) test_plic_base = null;
    if (comptime hal.backend == .proof) proof_mmio.reset();
    sv39x4.policy.resetHostPlicContextMap();
}

/// Parses PLIC `interrupts-extended` from host FDT for asymmetric SoCs.
pub fn parsePlicInterruptsExtended(
    device_tree: *const dt.DeviceTree,
    plic_path: []const u8,
) void {
    const parsed = fdt_ctx.parseFromDeviceTree(device_tree, plic_path) orelse
        return;
    {
        const s = plic_lock.lock();
        defer plic_lock.unlock(s);
        plic_ctx_map = parsed;
    }
    sv39x4.policy.setHostPlicSContexts(parsed.sContexts());
}

/// Resolves the M-mode PLIC context index for `hart_id`.
pub fn resolveMContextForHart(hart_id: usize) ?u32 {
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    return plic_ctx_map.resolveMContext(hart_id);
}

pub fn getTestPlicBase() ?usize {
    return if (builtin.is_test) test_plic_base else null;
}

pub fn getPlicBase() ?usize {
    if (builtin.is_test) return test_plic_base orelse riscv.plic_base;
    return riscv.plic_base;
}

fn getHandlerBootHartId() usize {
    if (pcore.fromId(0)) |p0| return p0.hardware_hart_id;
    return riscv.getCPUContext().hardware_hart_id;
}

fn releasePlicIrqLocked(entry: *DelegatedIrq) void {
    if (getPlicBase()) |base|
        regs.releaseIrq(base, entry.m_ctx, entry.phys_irq, entry.in_flight);
    entry.* = .{};
}

fn updateDelegatedCountLocked() void {
    var n: usize = 0;
    for (&delegated_irqs) |*e| {
        if (e.active and e.committed) n += 1;
    }
    active_count.store(n, .release);
}

pub fn validateDelegateIrqRequest(
    flags: u64,
    child_id: u64,
    phys_irq: u32,
    virt_irq_in: u32,
) isize {
    const F = interface.IrqPassFlags;
    if ((flags & ~F.VALID_MASK) != 0) return sbi_core.SBI_ERR_INVALID_PARAM;
    if (child_id < guest_mod.CID_FIRST_CHILD) return sbi_core.SBI_ERR_DENIED;
    if (phys_irq == 0 or phys_irq >= PLIC_MAX_PHYS_IRQS)
        return sbi_core.SBI_ERR_INVALID_PARAM;
    if ((flags & F.RELEASE) == 0) {
        const v_irq = if (virt_irq_in == 0) phys_irq else virt_irq_in;
        if (v_irq < MIN_DELEGATABLE_VIRT_IRQ or v_irq >= PLIC_MAX_VIRT_IRQS)
            return sbi_core.SBI_ERR_INVALID_PARAM;
    }
    return sbi_core.SBI_SUCCESS;
}

pub fn releaseDelegatedIrqForGuest(guest_id: usize, phys_irq: u32) bool {
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    for (&delegated_irqs) |*e| {
        if (e.active and e.committed and
            e.guest_id == guest_id and e.phys_irq == phys_irq)
        {
            releasePlicIrqLocked(e);
            updateDelegatedCountLocked();
            return true;
        }
    }
    return false;
}

fn isGuestValidLocked(g: ?*const guest_mod.Guest, valid: bool) bool {
    return if (g) |ptr| ptr.loadState() == .valid else valid;
}

pub fn reserveDelegatedIrqSlot(
    guest_id: usize,
    guest_ptr: ?*const guest_mod.Guest,
    child_valid: bool,
    phys_irq: u32,
    virt_irq: u32,
) ReserveResult {
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    if (!isGuestValidLocked(guest_ptr, child_valid))
        return .{ .err = sbi_core.SBI_ERR_DENIED };
    var free_idx: ?usize = null;
    for (delegated_irqs, 0..) |e, idx| {
        if (!e.active) {
            if (free_idx == null) free_idx = idx;
            continue;
        }
        if (e.phys_irq == phys_irq or
            (e.guest_id == guest_id and e.virt_irq == virt_irq))
        {
            return .{ .err = sbi_core.SBI_ERR_ALREADY_AVAILABLE };
        }
    }
    const slot_idx = free_idx orelse return .{ .err = sbi_core.SBI_ERR_FAILED };
    delegated_irqs[slot_idx] = .{
        .active = true,
        .guest_id = guest_id,
        .phys_irq = phys_irq,
        .virt_irq = virt_irq,
    };
    return .{ .err = sbi_core.SBI_SUCCESS, .slot_idx = slot_idx };
}

pub fn rollbackDelegatedIrqSlot(
    slot_idx: usize,
    guest_id: usize,
    phys_irq: u32,
) void {
    if (slot_idx >= DELEGATED_IRQ_CAP) return;
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    const e = &delegated_irqs[slot_idx];
    if (e.active and !e.committed and
        e.guest_id == guest_id and e.phys_irq == phys_irq)
    {
        e.* = .{};
    }
}

pub fn commitDelegatedIrqSlot(
    slot_idx: usize,
    guest_id: usize,
    guest_ptr: ?*guest_mod.Guest,
    child_valid: bool,
    phys_irq: u32,
    boot_hart_id: usize,
) isize {
    if (slot_idx >= DELEGATED_IRQ_CAP) return sbi_core.SBI_ERR_FAILED;
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    const e = &delegated_irqs[slot_idx];
    if (!e.active or e.committed or
        e.guest_id != guest_id or e.phys_irq != phys_irq)
    {
        return sbi_core.SBI_ERR_FAILED;
    }
    const m_ctx = plic_ctx_map.resolveMContext(boot_hart_id) orelse {
        e.* = .{};
        return sbi_core.SBI_ERR_FAILED;
    };
    if (!isGuestValidLocked(guest_ptr, child_valid)) {
        e.* = .{};
        return sbi_core.SBI_ERR_DENIED;
    }
    if (getPlicBase()) |base| {
        regs.configureIrq(base, &plic_ctx_map, m_ctx, phys_irq);
    }
    e.guest = guest_ptr;
    e.committed = true;
    e.m_ctx = m_ctx;
    updateDelegatedCountLocked();
    return sbi_core.SBI_SUCCESS;
}

inline fn reply(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    err: isize,
    val: usize,
) void {
    sbi_core.setResult(vc, ctx, err, val);
}

pub fn handleDelegateChildIrq(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    args_gpa: usize,
) void {
    const parent = vc.getGuest();
    const fid = interface.DIOSIX.DELEGATE_CHILD_IRQ;
    if (!(parent.loadTrusted() and parent.loadCanDelegatePassthrough()) or
        !guest_mod.containment_mod.checkDiosixCall(parent, fid, 0).allowed)
    {
        guest_mod.tripwire_mod.recordUntrustedSbiViolation(parent, fid, 0);
        return reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    var args = parent.space.readGuestStruct(
        interface.DelegateChildIrqArgs,
        args_gpa,
    ) catch return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);

    const v_err = validateDelegateIrqRequest(
        args.flags,
        args.child_id,
        args.phys_irq,
        args.virt_irq,
    );
    if (v_err != sbi_core.SBI_SUCCESS) return reply(vc, ctx, v_err, 0);
    const cid = std.math.cast(usize, args.child_id) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const child = parent.acquireGuestByCid(cid) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    defer child.releaseRef();

    if (child.loadParent() != parent or ipc.isChildConfidentialLocked(child) or
        guest_mod.containment_mod.effectiveContainmentMode(child) == .jail)
    {
        return reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    if (child.target_arch != .riscv64 or child.space.mode != .h_paging) {
        return reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
    }
    if ((args.flags & interface.IrqPassFlags.RELEASE) != 0) {
        const ok = releaseDelegatedIrqForGuest(child.id, args.phys_irq);
        const r = if (ok)
            sbi_core.SBI_SUCCESS
        else
            sbi_core.SBI_ERR_INVALID_PARAM;
        return reply(vc, ctx, r, 0);
    }

    const virt_irq = if (args.virt_irq == 0) args.phys_irq else args.virt_irq;
    const res = reserveDelegatedIrqSlot(
        child.id,
        child,
        true,
        args.phys_irq,
        virt_irq,
    );
    if (res.err != sbi_core.SBI_SUCCESS) return reply(vc, ctx, res.err, 0);

    args.virt_irq = virt_irq;
    parent.space.writeGuestStruct(
        interface.DelegateChildIrqArgs,
        args_gpa,
        args,
    ) catch {
        rollbackDelegatedIrqSlot(res.slot_idx, child.id, args.phys_irq);
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };

    const c_err = commitDelegatedIrqSlot(
        res.slot_idx,
        child.id,
        child,
        true,
        args.phys_irq,
        getHandlerBootHartId(),
    );
    reply(vc, ctx, c_err, if (c_err == sbi_core.SBI_SUCCESS) virt_irq else 0);
}

fn injectGuestExternalIrq(pcpu: *riscv.CpuContext, g: *guest_mod.Guest) bool {
    var woke = false;
    {
        const vs = g.vcores_lock.lock();
        defer g.vcores_lock.unlock(vs);
        var it = g.vcores.start;
        while (it) |node| : (it = node.next) {
            const tvc = node.contents;
            if (tvc.getState() == .stopped) continue;
            if (!g.pic.hasDeliverableIrqForHart(tvc.id)) continue;
            // DSX-083 / GAP-008: Never mutate hvip from a remote hart.
            tvc.pending_vseip.store(true, .release);
            if (pcpu.loadActiveVcore()) |opaque_vc| {
                const active_vc: *vcore.VirtualCore =
                    @ptrCast(@alignCast(opaque_vc));
                if (active_vc == tvc) tvc.drainPendingVseip();
            }
            if (tvc.tryWake()) {
                tvc.setBlockedCpu(null);
                scheduler.queue(tvc);
                woke = true;
            } else if (tvc.getRunningCpu()) |cpu| {
                if (cpu != pcpu.cpu_core_id) pcore.sendIpiToCpu(cpu);
            }
        }
    }
    if (woke and !builtin.is_test) pcore.wakeIdleCores();
    return woke;
}

pub fn claimNextExternalIrq(base: usize, m_ctx: u32) ClaimResult {
    const claim_off = regs.claimOff(m_ctx);
    const phys_irq = regs.readReg(base, claim_off);
    if (phys_irq == 0) return .{};
    if (builtin.is_test and test_plic_base != null)
        regs.regPtr(base, claim_off).* = 0;

    var out = ClaimResult{ .phys_irq = phys_irq };
    {
        const s = plic_lock.lock();
        defer plic_lock.unlock(s);
        for (&delegated_irqs) |*e| {
            if (e.active and e.committed and e.m_ctx == m_ctx and
                e.phys_irq == phys_irq)
            {
                if (e.guest) |g| {
                    if (g.tryAcquireRef()) {
                        e.in_flight = true;
                        out.matched = true;
                        out.guest = g;
                        out.guest_id = e.guest_id;
                        out.virt_irq = e.virt_irq;
                    }
                } else if (comptime hal.backend == .proof) {
                    e.in_flight = true;
                    out.matched = true;
                    out.guest_id = e.guest_id;
                    out.virt_irq = e.virt_irq;
                }
                break;
            }
        }
    }
    if (!out.matched) regs.writeReg(base, claim_off, phys_irq);
    return out;
}

pub fn handleMachineExternalIrq(pcpu: *riscv.CpuContext) ExtIrqResult {
    const base = getPlicBase() orelse
        return .{ .handled = false, .woke_child = false };
    if (!hasActiveDelegatedIrqs())
        return .{ .handled = false, .woke_child = false };
    const m_ctx = resolveMContextForHart(pcpu.hardware_hart_id) orelse
        return .{ .handled = false, .woke_child = false };
    var handled = false;
    var woke_child = false;

    var iter: usize = 0;
    while (iter < PLIC_MAX_PHYS_IRQS) : (iter += 1) {
        const claimed = claimNextExternalIrq(base, m_ctx);
        if (claimed.phys_irq == 0) break;
        handled = true;
        if (claimed.guest) |g| {
            defer g.releaseRef();
            g.pic.setPending(claimed.virt_irq);
            if (injectGuestExternalIrq(pcpu, g)) woke_child = true;
        }
    }
    return .{ .handled = handled, .woke_child = woke_child };
}

pub fn notifyGuestPlicWriteForId(
    guest_id: usize,
    host_passthrough: bool,
    gpa: u32,
    written_val: u32,
) void {
    if (host_passthrough or written_val == 0) return;
    if (gpa < VIRT_PLIC_BASE or gpa >= VIRT_PLIC_BASE + VIRT_PLIC_SIZE) return;
    const off = gpa - VIRT_PLIC_BASE;
    if (off < regs.PLIC_CONTEXT_BASE) return;
    if (((off - regs.PLIC_CONTEXT_BASE) & regs.PLIC_CONTEXT_OFFSET_MASK) !=
        regs.PLIC_REG_CLAIM_COMPLETE) return;

    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    const base = getPlicBase();
    for (&delegated_irqs) |*e| {
        if (e.active and e.guest_id == guest_id and
            e.virt_irq == written_val and e.in_flight)
        {
            e.in_flight = false;
            if (base) |b| regs.writeReg(b, regs.claimOff(e.m_ctx), e.phys_irq);
        }
    }
}

pub fn maybeNotifyGuestPlicWrite(
    g: *guest_mod.Guest,
    gpa: u32,
    written_val: u32,
) void {
    notifyGuestPlicWriteForId(g.id, g.loadHostPassthrough(), gpa, written_val);
}

pub fn releaseGuestIrqs(guest_id: usize) void {
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    for (&delegated_irqs) |*e| {
        if (e.active and e.guest_id == guest_id) {
            if (e.committed) releasePlicIrqLocked(e) else e.* = .{};
        }
    }
    updateDelegatedCountLocked();
}

pub fn setTestPlicBase(val: ?usize) void {
    if (!builtin.is_test) @compileError("setTestPlicBase is test-only");
    test_plic_base = val;
}

pub fn plicRegPtrForTest(base: usize, offset: usize) *volatile u32 {
    if (!builtin.is_test) @compileError("plicRegPtrForTest is test-only");
    return regs.regPtr(base, offset);
}

pub fn plicClaimOffForTest(ctx: u32) usize {
    if (!builtin.is_test) @compileError("plicClaimOffForTest is test-only");
    return regs.claimOff(ctx);
}

test "passthrough plic declarations" {
    _ = fdt_ctx;
    _ = regs;
    std.testing.refAllDecls(@This());
}
