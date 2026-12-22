// Physical PLIC External IRQ Delegation & End-of-Interrupt Forwarding.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const dt = @import("../dt.zig");
const guest_mod = @import("../guest.zig");
const vcore = @import("../vcore.zig");
const pcore = @import("../pcore.zig");
const scheduler = @import("../scheduler.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const physmem = @import("../physmem.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const interface = @import("interface").sbi;
const sbi_core = @import("../sbi.zig");
const ipc = @import("../sbi/ipc.zig");
pub const fdt_ctx = @import("plic/fdt.zig");

pub const MAX_DELEGATED_IRQS: usize = interface.MAX_DELEGATED_IRQS;
pub const PLIC_MAX_PHYS_IRQS: u32 = 1024;
pub const PLIC_MAX_VIRT_IRQS: u32 = 128;
pub const MIN_DELEGATABLE_VIRT_IRQ: u32 = 16;
pub const MAX_PLIC_HARTS: usize = fdt_ctx.MAX_PLIC_HARTS;
pub const MAX_PLIC_S_CTXS: usize = fdt_ctx.MAX_PLIC_S_CTXS;
pub const PlicContextMap = fdt_ctx.PlicContextMap;

var plic_ctx_map = PlicContextMap{};

const PLIC_PRIORITY_BASE: usize = 0x000000;
const PLIC_ENABLE_BASE: usize = 0x002000;
const PLIC_ENABLE_CTX_STRIDE: usize = 0x80;
const PLIC_CONTEXT_BASE: usize = 0x200000;
const PLIC_CONTEXT_STRIDE: usize = 0x1000;
const PLIC_CONTEXT_OFFSET_MASK: u32 = 0xfff;
const PLIC_REG_THRESHOLD: usize = 0x0;
const PLIC_REG_CLAIM_COMPLETE: usize = 0x4;

const VIRT_PLIC_BASE: u32 = 0x0c00_0000;
const VIRT_PLIC_SIZE: u32 = 0x0400_0000;

var test_plic_base: if (builtin.is_test) ?usize else void =
    if (builtin.is_test) null else {};
var plic_lock = atomic.SpinLock.init();
var active_count = std.atomic.Value(usize).init(0);

const DelegatedIrq = struct {
    active: bool = false,
    in_flight: bool = false,
    guest: ?*guest_mod.Guest = null,
    guest_id: usize = 0,
    phys_irq: u32 = 0,
    virt_irq: u32 = 0,
    m_ctx: u32 = 0,
};

var delegated_irqs: [MAX_DELEGATED_IRQS]DelegatedIrq = @splat(.{});

pub const ExtIrqResult = struct {
    handled: bool,
    woke_child: bool,
};

pub fn hasActiveDelegatedIrqs() bool {
    return active_count.load(.acquire) > 0;
}

pub fn resetForTest() void {
    if (!builtin.is_test) {
        @compileError("plic.resetForTest is restricted to unit tests");
    }
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    delegated_irqs = @splat(.{});
    plic_ctx_map = .{};
    active_count.store(0, .release);
    test_plic_base = null;
    sv39x4.policy.resetHostPlicContextMap();
}

/// Parses PLIC `interrupts-extended` from host FDT so asymmetric RISC-V SoCs
/// (such as FU740 / JH7110 where hart 0 has only an M-mode context) map each
/// `hardware_hart_id` to its exact M-mode and S-mode PLIC context indices.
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

/// Resolves the M-mode PLIC context index for `hart_id` using FDT
/// `interrupts-extended` when available, falling back to `2 * hart_id`.
pub fn resolveMContextForHart(hart_id: usize) ?u32 {
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    return resolveMContextLocked(hart_id);
}

fn resolveMContextLocked(hart_id: usize) ?u32 {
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

fn plicRegPtr(base: usize, offset: usize) *volatile u32 {
    return @ptrFromInt(base + offset);
}

fn plicEnableOff(ctx: u32, irq: u32) usize {
    const word = irq / 32;
    return PLIC_ENABLE_BASE +
        (@as(usize, ctx) * PLIC_ENABLE_CTX_STRIDE) +
        (@as(usize, word) * @sizeOf(u32));
}

fn plicClaimOff(ctx: u32) usize {
    return PLIC_CONTEXT_BASE +
        (@as(usize, ctx) * PLIC_CONTEXT_STRIDE) +
        PLIC_REG_CLAIM_COMPLETE;
}

fn configurePlicIrqLocked(base: usize, m_ctx: u32, phys_irq: u32) void {
    const bit: u5 = @truncate(phys_irq % 32);
    const mask: u32 = @as(u32, 1) << bit;
    const prio_ptr = plicRegPtr(
        base,
        PLIC_PRIORITY_BASE + (@as(usize, phys_irq) * @sizeOf(u32)),
    );
    if (prio_ptr.* == 0) prio_ptr.* = 1;

    // Ensure Root VM S-mode PLIC contexts cannot double-claim this IRQ.
    if (plic_ctx_map.has_fdt_map) {
        for (plic_ctx_map.s_contexts[0..plic_ctx_map.s_ctx_count]) |s_ctx| {
            const s_en = plicRegPtr(base, plicEnableOff(s_ctx, phys_irq));
            s_en.* &= ~mask;
        }
    } else {
        const max_s_ctx: u32 = 64;
        const cpu_cnt: u32 = std.math.cast(
            u32,
            riscv.getOnlineCpuCount(),
        ) orelse max_s_ctx;
        const s_limit: u32 = @min(max_s_ctx, cpu_cnt *| 2 +| 2);
        var s_ctx: u32 = 1;
        while (s_ctx < s_limit) : (s_ctx += 2) {
            const s_en = plicRegPtr(base, plicEnableOff(s_ctx, phys_irq));
            s_en.* &= ~mask;
        }
    }

    const thresh_off = PLIC_CONTEXT_BASE +
        (@as(usize, m_ctx) * PLIC_CONTEXT_STRIDE) +
        PLIC_REG_THRESHOLD;
    plicRegPtr(base, thresh_off).* = 0;

    const m_en = plicRegPtr(base, plicEnableOff(m_ctx, phys_irq));
    m_en.* |= mask;
}

fn releasePlicIrqLocked(entry: *DelegatedIrq) void {
    if (getPlicBase()) |base| {
        const bit: u5 = @truncate(entry.phys_irq % 32);
        const mask: u32 = @as(u32, 1) << bit;
        const m_en = plicRegPtr(
            base,
            plicEnableOff(entry.m_ctx, entry.phys_irq),
        );
        m_en.* &= ~mask;
        if (entry.in_flight) {
            plicRegPtr(base, plicClaimOff(entry.m_ctx)).* = entry.phys_irq;
        }
    }
    entry.* = .{};
}

fn updateDelegatedCountLocked() void {
    var n: usize = 0;
    for (&delegated_irqs) |*e| {
        if (e.active) n += 1;
    }
    active_count.store(n, .release);
}

pub fn handleDelegateChildIrq(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    args_gpa: usize,
) void {
    const parent = vc.getGuest();
    if (!(parent.loadTrusted() and parent.loadCanDelegatePassthrough()) or
        guest_mod.containment_mod.effectiveContainmentMode(parent) != .normal)
    {
        guest_mod.tripwire_mod.recordUntrustedSbiViolation(
            parent,
            interface.DIOSIX.DELEGATE_CHILD_IRQ,
            0,
        );
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const F = interface.IrqPassFlags;
    var args = parent.space.readGuestStruct(
        interface.DelegateChildIrqArgs,
        args_gpa,
    ) catch return sbi_core.setResult(
        vc,
        ctx,
        sbi_core.SBI_ERR_INVALID_ADDRESS,
        0,
    );

    if ((args.flags & ~F.VALID_MASK) != 0) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    if (args.child_id < guest_mod.CID_FIRST_CHILD) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const cid = std.math.cast(usize, args.child_id) orelse
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const child = parent.acquireGuestByCid(cid) orelse
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    defer child.releaseRef();

    if (child.loadParent() != parent or ipc.isChildConfidentialLocked(child) or
        guest_mod.containment_mod.effectiveContainmentMode(child) == .jail)
    {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    if (child.target_arch != .riscv64 or child.space.mode != .h_paging) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
    }
    if (args.phys_irq == 0 or args.phys_irq >= PLIC_MAX_PHYS_IRQS) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }

    if ((args.flags & F.RELEASE) != 0) {
        const s = plic_lock.lock();
        defer plic_lock.unlock(s);
        for (&delegated_irqs) |*e| {
            if (e.active and e.guest != null and
                e.guest_id == child.id and e.phys_irq == args.phys_irq)
            {
                releasePlicIrqLocked(e);
                updateDelegatedCountLocked();
                return sbi_core.setResult(vc, ctx, sbi_core.SBI_SUCCESS, 0);
            }
        }
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }

    const virt_irq = if (args.virt_irq == 0) args.phys_irq else args.virt_irq;
    if (virt_irq < MIN_DELEGATABLE_VIRT_IRQ or virt_irq >= PLIC_MAX_VIRT_IRQS) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }

    var slot_idx: usize = 0;
    {
        const s = plic_lock.lock();
        defer plic_lock.unlock(s);
        if (child.loadState() != .valid) {
            return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        }
        var free_idx: ?usize = null;
        for (delegated_irqs, 0..) |e, idx| {
            if (!e.active) {
                if (free_idx == null) free_idx = idx;
                continue;
            }
            if (e.phys_irq == args.phys_irq or
                (e.guest_id == child.id and e.virt_irq == virt_irq))
            {
                return sbi_core.setResult(
                    vc,
                    ctx,
                    sbi_core.SBI_ERR_ALREADY_AVAILABLE,
                    0,
                );
            }
        }
        slot_idx = free_idx orelse
            return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        delegated_irqs[slot_idx] = .{
            .active = true,
            .in_flight = false,
            .guest = null,
            .guest_id = child.id,
            .phys_irq = args.phys_irq,
            .virt_irq = virt_irq,
            .m_ctx = 0,
        };
    }

    args.virt_irq = virt_irq;
    parent.space.writeGuestStruct(
        interface.DelegateChildIrqArgs,
        args_gpa,
        args,
    ) catch {
        const s = plic_lock.lock();
        defer plic_lock.unlock(s);
        const e = &delegated_irqs[slot_idx];
        if (e.active and e.guest == null and
            e.guest_id == child.id and e.phys_irq == args.phys_irq)
        {
            e.* = .{};
        }
        return sbi_core.setResult(
            vc,
            ctx,
            sbi_core.SBI_ERR_INVALID_ADDRESS,
            0,
        );
    };

    {
        const s = plic_lock.lock();
        defer plic_lock.unlock(s);
        const e = &delegated_irqs[slot_idx];
        if (!e.active or e.guest != null or
            e.guest_id != child.id or e.phys_irq != args.phys_irq)
        {
            return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        }
        const m_ctx = resolveMContextLocked(getHandlerBootHartId()) orelse {
            e.* = .{};
            return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        };
        if (child.loadState() != .valid) {
            e.* = .{};
            return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        }
        if (getPlicBase()) |base| {
            configurePlicIrqLocked(base, m_ctx, args.phys_irq);
        }
        e.guest = child;
        e.m_ctx = m_ctx;
        updateDelegatedCountLocked();
    }
    sbi_core.setResult(vc, ctx, sbi_core.SBI_SUCCESS, virt_irq);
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

            // DSX-083 / GAP-008: Never mutate hvip from a remote hart; set
            // pending_vseip and let the owning hart fold it into hvip.
            tvc.pending_vseip.store(true, .release);
            if (pcpu.loadActiveVcore()) |opaque_vc| {
                const active_vc: *vcore.VirtualCore =
                    @ptrCast(@alignCast(opaque_vc));
                if (active_vc == tvc) {
                    tvc.drainPendingVseip();
                }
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
        const claim_ptr = plicRegPtr(base, plicClaimOff(m_ctx));
        const phys_irq = claim_ptr.*;
        if (phys_irq == 0) break;
        if (builtin.is_test and test_plic_base != null) claim_ptr.* = 0;
        handled = true;

        var matched_guest: ?*guest_mod.Guest = null;
        var matched_virt: u32 = 0;
        {
            const s = plic_lock.lock();
            defer plic_lock.unlock(s);
            for (&delegated_irqs) |*e| {
                if (e.active and e.m_ctx == m_ctx and e.phys_irq == phys_irq) {
                    if (e.guest) |g| {
                        if (g.tryAcquireRef()) {
                            e.in_flight = true;
                            matched_guest = g;
                            matched_virt = e.virt_irq;
                        }
                    }
                    break;
                }
            }
        }

        if (matched_guest) |g| {
            defer g.releaseRef();
            g.pic.setPending(matched_virt);
            if (injectGuestExternalIrq(pcpu, g)) woke_child = true;
        } else {
            plicRegPtr(base, plicClaimOff(m_ctx)).* = phys_irq;
        }
    }
    return .{ .handled = handled, .woke_child = woke_child };
}

pub fn maybeNotifyGuestPlicWrite(
    g: *guest_mod.Guest,
    gpa: u32,
    written_val: u32,
) void {
    if (g.loadHostPassthrough() or written_val == 0) return;
    if (gpa < VIRT_PLIC_BASE or gpa >= VIRT_PLIC_BASE + VIRT_PLIC_SIZE) return;
    const off = gpa - VIRT_PLIC_BASE;
    if (off < PLIC_CONTEXT_BASE) return;
    if (((off - PLIC_CONTEXT_BASE) & PLIC_CONTEXT_OFFSET_MASK) !=
        PLIC_REG_CLAIM_COMPLETE) return;

    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    const base = getPlicBase();
    for (&delegated_irqs) |*e| {
        if (e.active and e.guest_id == g.id and e.virt_irq == written_val and
            e.in_flight)
        {
            e.in_flight = false;
            if (base) |b| plicRegPtr(b, plicClaimOff(e.m_ctx)).* = e.phys_irq;
        }
    }
}

pub fn releaseGuestIrqs(guest_id: usize) void {
    const s = plic_lock.lock();
    defer plic_lock.unlock(s);
    for (&delegated_irqs) |*e| {
        if (e.active and e.guest_id == guest_id) {
            if (e.guest != null) releasePlicIrqLocked(e) else e.* = .{};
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
    return plicRegPtr(base, offset);
}

pub fn plicClaimOffForTest(ctx: u32) usize {
    if (!builtin.is_test) @compileError("plicClaimOffForTest is test-only");
    return plicClaimOff(ctx);
}

test "passthrough plic declarations" {
    _ = fdt_ctx;
    std.testing.refAllDecls(@This());
}
