// Resource quota enforcement and VMID allocation for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../physmem.zig");
const debug = @import("../debug.zig");
const guest_mod = @import("../guest.zig");
const sbi = @import("interface").sbi;
pub const manifest_mod = @import("manifest.zig");
pub const vmid_mod = @import("vmid.zig");
pub const accounting_mod = @import("quota/accounting.zig");
pub const nodes_mod = @import("quota/nodes.zig");
pub const pcpu_mod = @import("quota/pcpu.zig");
pub const resources_mod = @import("quota/resources.zig");

pub const allocGuestId = vmid_mod.allocGuestId;
pub const resetGuestManagerForTest = vmid_mod.resetGuestManagerForTest;
pub const isVmidAllocated = vmid_mod.isVmidAllocated;
pub const allocVmid = vmid_mod.allocVmid;
pub const freeVmid = vmid_mod.freeVmid;

pub const MAX_CHILD_PCPU_QUOTA_PCT: u32 = sbi.MAX_CHILD_PCPU_QUOTA_PCT;
pub const DEFAULT_CHILD_PCPU_QUOTA_PCT: u32 = sbi.DEFAULT_CHILD_PCPU_QUOTA_PCT;
pub const FULL_PCPU_BASIS_POINTS: u64 = 10_000;

pub const setManifest = manifest_mod.setManifest;
pub const readManifest = manifest_mod.readManifest;
pub const getManifestLength = manifest_mod.getManifestLength;
pub const hasAnyVcoreStarted = manifest_mod.hasAnyVcoreStarted;
pub const stop = manifest_mod.stop;
pub const resetForRun = manifest_mod.resetForRun;

pub const atomicAddUsize = accounting_mod.atomicAddUsize;
pub const atomicSubSatUsize = accounting_mod.atomicSubSatUsize;
pub const atomicAddU32 = accounting_mod.atomicAddU32;
pub const atomicSubSatU32 = accounting_mod.atomicSubSatU32;
pub const checkQuota = accounting_mod.checkQuota;
pub const checkRamQuota = accounting_mod.checkRamQuota;
pub const checkVcpuQuota = accounting_mod.checkVcpuQuota;
pub const tryReserveRamQuota = accounting_mod.tryReserveRamQuota;
pub const consumeQuota = accounting_mod.consumeQuota;
pub const releaseQuota = accounting_mod.releaseQuota;
pub const reclaimCommittedFromParent =
    accounting_mod.reclaimCommittedFromParent;
pub const loadPcpuNode = nodes_mod.loadPcpuNode;
pub const storePcpuNode = nodes_mod.storePcpuNode;
pub const promoteStandbyQuotas = nodes_mod.promoteStandbyQuotas;
pub const reparentChildPcpu = nodes_mod.reparentChildPcpu;
pub const reparentChildRam = nodes_mod.reparentChildRam;
pub const reparentChildVcpus = nodes_mod.reparentChildVcpus;

pub const QuotaSet = struct {
    max_ram_pages: usize = std.math.maxInt(usize),
    used_ram_pages: usize = 0,
    committed_ram_pages: usize = 0,
    delegated_ram_pages: usize = 0,
    max_vcpus: usize = std.math.maxInt(usize),
    used_vcpus: usize = 0,
    pcpu_quota_pct: u32 = 100,
    committed_pcpu_pct: u32 = 0,
    delegated_pcpu_pct: u32 = 0,
    window_id: u64 = 0,
    window_ticks_used: u64 = 0,
    subtree_window_ticks_used: u64 = 0,
    throttled_window_id: u64 = std.math.maxInt(u64),
    throttled_windows: u32 = 0,
    stage2_faults: u64 = 0,
    mmio_traps: u64 = 0,
    max_priority: u8 = std.math.maxInt(u8),
    max_child_depth: usize = std.math.maxInt(usize),
    current_depth: usize = 0,
    max_descendants: usize = std.math.maxInt(usize),
    used_descendants: usize = 0,
};

pub fn maxChildPcpuPctFor(total: u32) u32 {
    return sbi.maxChildPcpuPctFor(total);
}

pub fn maxChildPcpuPct(self: *const guest_mod.Guest) u32 {
    const total = @atomicLoad(u32, &self.quotas.pcpu_quota_pct, .acquire);
    return maxChildPcpuPctFor(total);
}

/// Invoked when a guest or its subtree exhausts its physical RAM quota pool
/// (either during a Stage-2 demand-paging fault or when a parent dials down
/// a running child's RAM quota below its currently in-use memory).
pub fn onMemoryPoolExhausted(self: *guest_mod.Guest) void {
    const parent = self.acquireParent() orelse return;
    defer parent.releaseRef();
    const used_ram = @atomicLoad(usize, &self.quotas.used_ram_pages, .acquire);
    const max_ram = @atomicLoad(usize, &self.quotas.max_ram_pages, .acquire);
    parent.events.push(.{
        .cid = self.local_cid,
        .event_type = @backingInt(sbi.EventType.child_memory_pressure),
        .exit_code = @truncate(used_ram),
    });
    debug.printf(
        "OOM: Child guest VM (ID {}, CID {}) exceeded RAM quota " ++
            "({}/{} pages). Terminating.\n",
        .{ self.id, self.local_cid, used_ram, max_ram },
    );
    self.terminateWithCode(1);
}

const computeParentOwnRamPages = accounting_mod.computeParentOwnRamPages;
const computeParentAvailRamPages = accounting_mod.computeParentAvailRamPages;
const adjustAncestorsVcpus = accounting_mod.adjustAncestorsVcpus;

fn checkedLogicalRangeBytes(
    target: *const guest_mod.Guest,
    pages_u64: u64,
) !usize {
    const bytes_u64 = resources_mod.ramPagesToBytes(pages_u64) orelse
        return error.InvalidParam;
    const bytes = std.math.cast(usize, bytes_u64) orelse
        return error.InvalidParam;
    const end_gpa = std.math.add(usize, target.space.base_gpa, bytes) catch
        return error.InvalidParam;
    const sbi_core = @import("../sbi.zig");
    const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
    const cap: usize = if (target.space.base_hpa == 0)
        @min(sbi_core.DIOSIX_CHILD_MEM_BASE, sv39x4.MAX_GPA)
    else
        sv39x4.MAX_GPA;
    if (end_gpa > cap) return error.InvalidParam;
    return bytes;
}

fn clampedRamRangeBytes(target: *const guest_mod.Guest, pages: usize) usize {
    const sbi_core = @import("../sbi.zig");
    const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
    const cap: usize = if (target.space.base_hpa == 0)
        @min(sbi_core.DIOSIX_CHILD_MEM_BASE, sv39x4.MAX_GPA)
    else
        sv39x4.MAX_GPA;
    const max_span = cap -| target.space.base_gpa;
    const raw_u64 = resources_mod.ramPagesToBytes(pages) orelse max_span;
    const raw = std.math.cast(usize, raw_u64) orelse max_span;
    return @min(raw, max_span);
}

fn applyQuotaToTarget(
    target: *guest_mod.Guest,
    ceil: *guest_mod.Guest,
    args: sbi.QuotaArgs,
) !void {
    const ceil_ql = ceil.quota_lock.lock();
    const tgt_ql = if (target != ceil) target.quota_lock.lock() else 0;
    var locks_held = true;
    defer if (locks_held) {
        if (target != ceil) target.quota_lock.unlock(tgt_ql);
        ceil.quota_lock.unlock(ceil_ql);
    };

    if (ceil.failover_reparenting.load(.acquire) or
        target.failover_reparenting.load(.acquire) or
        (target != ceil and
            (target.loadState() != .valid or target.loadParent() != ceil)))
    {
        return error.InvalidParam;
    }

    const validated_log_bytes: ?usize = if (!target.loadDmaTrusted() and
        !target.hasAnyVcoreStarted() and args.logical_ram_pages > 0)
        try checkedLogicalRangeBytes(target, args.logical_ram_pages)
    else
        null;

    if (args.pcpu_quota_pct > 0) {
        const req_pct = std.math.cast(u32, args.pcpu_quota_pct) orelse
            return error.AccessDenied;
        if (target != ceil) {
            var p_node = loadPcpuNode(ceil);
            var c_node = loadPcpuNode(target);
            try pcpu_mod.delegateChild(&p_node, &c_node, req_pct);
            storePcpuNode(target, c_node);
            @atomicStore(
                u32,
                &ceil.quotas.delegated_pcpu_pct,
                p_node.delegated_pct,
                .release,
            );
        } else {
            var s_node = loadPcpuNode(target);
            try pcpu_mod.reduceSelf(&s_node, req_pct);
            @atomicStore(
                u32,
                &target.quotas.pcpu_quota_pct,
                s_node.quota_pct,
                .release,
            );
        }
    }

    if (target != ceil) {
        const started = target.hasAnyVcoreStarted();
        const avail = computeParentAvailRamPages(ceil, target);
        if (args.max_ram_pages > 0) {
            const req_ram: usize = @intCast(args.max_ram_pages);
            const tgt_com = @atomicLoad(
                usize,
                &target.quotas.committed_ram_pages,
                .acquire,
            );
            if (target.loadDmaTrusted() and started and req_ram != tgt_com) {
                return error.AccessDenied;
            }
            var p_chk = nodes_mod.loadParentRamForDelegate(ceil, target, avail);
            var c_chk = nodes_mod.loadRamNode(target, 0);
            _ = try resources_mod.delegateRam(&p_chk, &c_chk, req_ram);
        }
        if (target.loadDmaTrusted() and !started and
            args.logical_ram_pages > 0 and args.max_ram_pages > 0 and
            args.logical_ram_pages > args.max_ram_pages)
        {
            return error.AccessDenied;
        }
        if (target.space.mode == .pmp_fallback and !started) {
            const log_p: usize = if (args.logical_ram_pages > 0)
                @intCast(args.logical_ram_pages)
            else if (args.max_ram_pages > 0)
                @intCast(args.max_ram_pages)
            else
                @intCast(resources_mod.ramBytesToPages(
                    target.space.range_size,
                ));
            const q_p: usize = if (args.max_ram_pages > 0)
                @intCast(args.max_ram_pages)
            else
                @atomicLoad(usize, &target.quotas.max_ram_pages, .acquire);
            if (log_p > q_p or log_p > avail) return error.AccessDenied;
        }
    }

    if (validated_log_bytes) |log_bytes| {
        target.space.setRangeSize(log_bytes);
    }

    if (args.max_ram_pages > 0) {
        const req_ram: usize = @intCast(args.max_ram_pages);
        if (target == ceil) {
            const own_used = computeParentOwnRamPages(ceil);
            const del_ram = @atomicLoad(
                usize,
                &ceil.quotas.delegated_ram_pages,
                .acquire,
            );
            const total_used = @atomicLoad(
                usize,
                &ceil.quotas.used_ram_pages,
                .acquire,
            );
            const eff_own: usize = @max(own_used, total_used -| del_ram);
            var s_ram = nodes_mod.loadRamNode(target, eff_own);
            try resources_mod.reduceSelfRam(&s_ram, req_ram);
            const new_max: usize = @intCast(s_ram.max_pages);
            @atomicStore(
                usize,
                &target.quotas.max_ram_pages,
                new_max,
                .release,
            );
            const max_bytes = clampedRamRangeBytes(target, new_max);
            if (target.space.range_size == 0 or
                target.space.range_size > max_bytes)
            {
                target.space.setRangeSize(max_bytes);
            }
        } else {
            const need_contig_ram = !target.hasAnyVcoreStarted() and
                ((target.loadDmaTrusted() and target.space.mode == .h_paging) or
                    target.space.mode == .pmp_fallback);
            var allocated_contig = false;
            if (need_contig_ram) {
                if (target.space.is_ram_allocated and
                    target.space.allocated_pages != req_ram)
                {
                    target.quota_lock.unlock(tgt_ql);
                    ceil.quota_lock.unlock(ceil_ql);
                    locks_held = false;
                    const rel_pages = target.space.releaseIdentityRam();
                    if (rel_pages > 0) target.releaseQuota(rel_pages, 0);
                    return applyQuotaToTarget(target, ceil, args);
                }
                if (!target.space.is_ram_allocated) {
                    const hpa_base = physmem.allocContiguousPages(
                        req_ram,
                    ) catch return error.OutOfMemory;
                    const cfg_res = if (target.space.mode == .pmp_fallback)
                        target.space.configurePmpRam(hpa_base, req_ram)
                    else
                        target.space.configureIdentityRam(hpa_base, req_ram);
                    cfg_res catch |err| {
                        for (0..req_ram) |i| {
                            physmem.decrementPageRef(
                                hpa_base + (i * physmem.PageSize),
                            );
                        }
                        return if (err == error.OutOfMemory)
                            error.OutOfMemory
                        else if (err == error.AccessDenied)
                            error.AccessDenied
                        else
                            error.InvalidParam;
                    };
                    target.consumeQuota(req_ram, 0);
                    allocated_contig = true;
                }
            }

            const avail_now = computeParentAvailRamPages(ceil, target);
            var p_ram =
                nodes_mod.loadParentRamForDelegate(ceil, target, avail_now);
            var c_ram = nodes_mod.loadChildRamForDelegate(target);
            const ram_out = resources_mod.delegateRam(
                &p_ram,
                &c_ram,
                req_ram,
            ) catch |err| {
                if (allocated_contig) {
                    target.quota_lock.unlock(tgt_ql);
                    ceil.quota_lock.unlock(ceil_ql);
                    locks_held = false;
                    const rel = target.space.releaseIdentityRam();
                    if (rel > 0) target.releaseQuota(rel, 0);
                }
                return err;
            };
            const cq = &target.quotas;
            @atomicStore(
                usize,
                &ceil.quotas.delegated_ram_pages,
                @intCast(p_ram.delegated_pages),
                .release,
            );
            const c_com: usize = @intCast(c_ram.committed_pages);
            const c_max: usize = @intCast(c_ram.max_pages);
            @atomicStore(usize, &cq.committed_ram_pages, c_com, .release);
            @atomicStore(usize, &cq.max_ram_pages, c_max, .release);

            if (!target.loadDmaTrusted() and !target.hasAnyVcoreStarted() and
                args.logical_ram_pages == 0)
            {
                const clamped_b = clampedRamRangeBytes(target, req_ram);
                target.space.setRangeSize(clamped_b);
            }

            if (ram_out == .oom_terminate) {
                target.quota_lock.unlock(tgt_ql);
                ceil.quota_lock.unlock(ceil_ql);
                locks_held = false;
                onMemoryPoolExhausted(target);
                return;
            }
        }
    }

    if (args.max_vcpus > 0) {
        const req_v = std.math.cast(u32, args.max_vcpus) orelse
            return error.InvalidParam;
        if (target != ceil) {
            var p_vcpu = nodes_mod.loadVcpuNode(ceil);
            var c_vcpu = nodes_mod.loadVcpuNode(target);
            const grow = !target.hasAnyVcoreStarted();
            const extra = try resources_mod.delegateVcpus(
                &p_vcpu,
                &c_vcpu,
                req_v,
                grow,
            );
            if (extra > 0 and !ceil.checkVcpuQuota(extra)) {
                return error.AccessDenied;
            }
            @atomicStore(
                usize,
                &target.quotas.max_vcpus,
                c_vcpu.max_vcpus,
                .release,
            );
            if (extra > 0) {
                const cur_vcpus = target.getVcoreCount();
                var added: usize = 0;
                defer if (added > 0) adjustAncestorsVcpus(target, added, true);
                for (cur_vcpus..cur_vcpus + extra) |vid| {
                    const vc = target.addVcore(
                        vid,
                        0,
                        0,
                        .normal,
                        null,
                    ) catch return error.OutOfMemory;
                    vc.setState(.stopped);
                    added += 1;
                }
            }
        } else {
            var s_vcpu = nodes_mod.loadVcpuNode(target);
            try resources_mod.reduceSelfVcpus(&s_vcpu, req_v);
            @atomicStore(
                usize,
                &target.quotas.max_vcpus,
                s_vcpu.max_vcpus,
                .release,
            );
        }
    }
    if (args.max_child_depth > 0) {
        const sent = sbi.QUOTA_ZERO_SENTINEL;
        const tgt_d =
            @atomicLoad(usize, &target.quotas.current_depth, .acquire);
        const raw_d: usize = if (args.max_child_depth == sent)
            tgt_d
        else
            @intCast(args.max_child_depth);
        const ceil_d =
            @atomicLoad(usize, &ceil.quotas.max_child_depth, .acquire);
        const max_d: usize = @min(ceil_d, raw_d);
        const cur_d =
            @atomicLoad(usize, &target.quotas.max_child_depth, .acquire);
        const new_d: usize = if (target != ceil) max_d else @min(cur_d, max_d);
        @atomicStore(usize, &target.quotas.max_child_depth, new_d, .release);
    }
    if (args.max_descendants > 0) {
        const raw_desc: usize = if (args.max_descendants ==
            sbi.QUOTA_ZERO_SENTINEL)
            0
        else
            @intCast(args.max_descendants);
        const ceil_desc =
            @atomicLoad(usize, &ceil.quotas.max_descendants, .acquire);
        const max_desc: usize = @min(ceil_desc, raw_desc);
        const tgt_used_desc =
            @atomicLoad(usize, &target.quotas.used_descendants, .acquire);
        if (target == ceil and max_desc < tgt_used_desc) {
            return error.AccessDenied;
        }
        const cur_desc =
            @atomicLoad(usize, &target.quotas.max_descendants, .acquire);
        const new_desc: usize = if (target != ceil)
            max_desc
        else
            @min(cur_desc, max_desc);
        @atomicStore(usize, &target.quotas.max_descendants, new_desc, .release);
    }
}

pub fn setQuota(self: *guest_mod.Guest, args: sbi.QuotaArgs) !void {
    if (args.target_cid == sbi.CID_SELF) {
        try applyQuotaToTarget(self, self, args);
    } else if (args.target_cid >= sbi.CID_FIRST_CHILD) {
        if (self.acquireGuestByCid(args.target_cid)) |child| {
            defer child.releaseRef();
            const need_guard =
                child.loadDmaTrusted() or child.space.mode == .pmp_fallback;
            if (need_guard) child.space.acquireRamReconfig();
            defer if (need_guard) child.space.releaseRamReconfig();
            try applyQuotaToTarget(child, self, args);
        } else {
            return error.InvalidParam;
        }
    } else {
        return error.AccessDenied;
    }
}

pub fn testApplyQuotaToTarget(
    target: *guest_mod.Guest,
    ceil: *guest_mod.Guest,
    args: sbi.QuotaArgs,
) !void {
    comptime std.debug.assert(@import("builtin").is_test);
    return applyQuotaToTarget(target, ceil, args);
}

test "guest quota declarations and submodule tests" {
    _ = manifest_mod;
    _ = vmid_mod;
    _ = accounting_mod;
    _ = nodes_mod;
    _ = pcpu_mod;
    _ = resources_mod;
    _ = @import("quota/tests.zig");
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(u32, 90), maxChildPcpuPctFor(100));
    try std.testing.expectEqual(@as(u32, 45), maxChildPcpuPctFor(50));
    try std.testing.expectEqual(@as(u32, 0), maxChildPcpuPctFor(1));
}
