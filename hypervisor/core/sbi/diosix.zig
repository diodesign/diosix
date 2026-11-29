// Diosix hypervisor SBI extension (0x0a000005) handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passthrough = @import("../passthrough.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const scheduler = @import("../scheduler.zig");
const physmem = @import("../physmem.zig");
const loader = @import("../loader.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const containment = @import("containment.zig");
const snapshot_sbi = @import("snapshot.zig");
const ipc = @import("ipc.zig");
const console = @import("console.zig");
const info = @import("info.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

pub const handleGetInfo = info.handleGetInfo;
pub const handleGetHvInfo = info.handleGetHvInfo;
pub const formatIsaString = info.formatIsaString;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

pub fn handleDiosix(
    vc: *VCore,
    ctx: *ThreadCtx,
    function: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    const g = vc.getGuest();
    if (!g.hasParent()) guest.containment_mod.recordRootHeartbeat();
    const D = interface.DIOSIX;
    switch (function) {
        D.TERMINATE => handleTerminate(vc, ctx, g, a0, a1),
        D.YIELD => {
            if (vc.exec_path == .native) {
                vc.getNativeMachine().mepc +=
                    sbi_core.ECALL_INSTRUCTION_SIZE_BYTES;
            }
            scheduler.yield(vc);
        },
        D.DROP_TRUST => {
            g.dropTrust();
            reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
        },
        D.GET_INFO => handleGetInfo(vc, ctx, g, a0, a1, a2),
        D.RUN => handleRun(vc, ctx, g, a0),
        D.POLL_EVENT => {
            if (a1 < @sizeOf(interface.Event)) {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
                return;
            }
            if (g.events.popIfWritten(a2, g, a0)) |found| {
                reply(vc, ctx, sbi_core.SBI_SUCCESS, if (found) 1 else 0);
            } else |_| {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            }
        },
        D.SET_QUOTA => handleSetQuota(vc, ctx, g, a0),
        D.GET_HV_INFO => handleGetHvInfo(vc, ctx, g, a0, a1),
        D.GET_MANIFEST => ipc.handleGetManifest(vc, ctx, g, a0),
        D.SET_MANIFEST => ipc.handleSetManifest(vc, ctx, g, a0),
        D.MAP_CHILD_MEM => ipc.handleMapChildMem(vc, ctx, g, a0),
        D.UNMAP_CHILD_MEM => ipc.handleUnmapChildMem(vc, ctx, g, a0),
        D.START => handleStart(vc, ctx, g, a0),
        D.NET_SEND => ipc.handleNetSend(vc, ctx, g, a0, a1, a2),
        D.NET_RECV => {
            const max_len: usize = @min(a1, guest.MAX_PACKET_LEN);
            if (g.net_rx.popToGuest(&g.space, a0, max_len)) |copy_len| {
                reply(vc, ctx, sbi_core.SBI_SUCCESS, copy_len);
            } else |_| {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            }
        },
        D.NET_POLL => reply(vc, ctx, sbi_core.SBI_SUCCESS, g.net_rx.getCount()),
        D.SEAL_CHARTER => charter.handleSealCharter(vc, ctx, a0, a1),
        D.RATIFY_CHARTER => charter.handleRatifyCharter(vc, ctx, a0),
        D.WHISPER_SEND => charter.handleWhisperSend(vc, ctx, a0, a1, a2),
        D.WHISPER_RECV => charter.handleWhisperRecv(vc, ctx, a0, a1),
        D.RESET_STEWARD => charter.handleResetSteward(vc, ctx, a0, a1),
        D.REQUEST_ROOT_FAILOVER => {
            charter.handleRequestRootFailover(vc, ctx, a0);
        },
        D.CONSOLE_WRITE => console.handleConsoleWrite(vc, ctx, g, a0),
        D.CONSOLE_READ => console.handleConsoleRead(vc, ctx, g, a0),
        D.SET_NET_POLICY => ipc.handleSetNetPolicy(vc, ctx, g, a0, a1, a2),
        D.GPU_READ_SCANOUT,
        D.GPU_MAP_SCANOUT,
        D.INPUT_SEND_EVENT,
        => reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0),
        D.SEAL_MISSION => charter.handleSealMission(vc, ctx, a0, a1),
        D.VOTE_MISSION => charter.handleVoteMission(vc, ctx, a0),
        D.MAP_CHILD_MMIO => passthrough.handleMapChildMmio(vc, ctx, a0),
        D.DELEGATE_CHILD_IRQ => {
            passthrough.handleDelegateChildIrq(vc, ctx, a0);
        },
        D.CONTAINMENT => containment.handleContainment(vc, ctx, g, a0, a1),
        D.SNAPSHOT => snapshot_sbi.handleSnapshot(vc, ctx, g, a0),
        else => reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0),
    }
}

fn handleTerminate(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    target_cid: usize,
    exit_code: usize,
) void {
    if (target_cid == guest.CID_SELF) {
        sbi_core.terminateOrRestart(g, exit_code);
    } else if (target_cid == guest.CID_PARENT) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    } else if (target_cid >= guest.CID_FIRST_CHILD) {
        if (g.getGuestByCid(target_cid)) |child| {
            const ok = (!child.is_steward and !child.is_standby_root) or
                charter.checkAndConsumeQuorum(target_cid);
            if (!ok) {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            child.terminateWithCode(exit_code);
            child.deinit();
            reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
        } else {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        }
    } else {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
}

fn handleRun(vc: *VCore, ctx: *ThreadCtx, g: *Guest, a0: usize) void {
    if (guest.containment_mod.effectiveContainmentMode(g) != .normal) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const args = g.space.readGuestStruct(interface.RunArgs, a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const want_trusted = (args.flags & interface.RunFlags.TRUSTED) != 0;
    const want_dma_trusted =
        (args.flags & interface.RunFlags.DMA_TRUSTED) != 0;
    const want_steward = (args.flags & interface.RunFlags.STEWARD) != 0;
    const want_stake = want_steward or
        (args.flags & interface.RunFlags.DELEGATE_STAKE) != 0;
    if ((want_trusted and !g.is_trusted) or
        (want_dma_trusted and !g.is_trusted and !g.has_host_passthrough) or
        (want_steward and (g.hasParent() or charter.isCharterSealed())) or
        (want_stake and g.hasParent() and !g.has_voting_stake))
    {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const elf_ptr: usize = @intCast(args.elf_ptr);
    const elf_sz: usize = @intCast(args.elf_size);
    if (elf_sz > sbi_core.MAX_FOREIGN_MAP_SIZE_BYTES) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (elf_sz > 0) {
        _ = std.math.add(usize, elf_ptr, elf_sz) catch {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
    }

    const req_arch = std.enums.fromInt(
        guest.TargetArch,
        args.target_arch,
    ) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const detected_arch: ?guest.TargetArch = if (elf_sz > 0)
        loader.Loader.detectArchFromGuest(&g.space, elf_ptr, elf_sz) catch |e| {
            const code = if (e == loader.LoaderError.TranslationFailed)
                sbi_core.SBI_ERR_INVALID_ADDRESS
            else
                sbi_core.SBI_ERR_FAILED;
            reply(vc, ctx, code, 0);
            return;
        }
    else
        null;

    const eff_arch = detected_arch orelse req_arch;
    if (eff_arch == .aarch64 or eff_arch == .x86_64) {
        reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        return;
    }

    const created_new = (args.child_id == 0);
    const child = (if (args.child_id >= guest.CID_FIRST_CHILD)
        g.getGuestByCid(args.child_id)
    else if (created_new)
        g.createChild(want_trusted, eff_arch, 1) catch null
    else
        null) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };

    if (!created_new) {
        if (child.is_confidential and child.hasAnyVcoreStarted()) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if ((child.is_steward or child.is_standby_root) and
            charter.isCharterSealed() and
            !charter.checkAndConsumeQuorum(child.local_cid))
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    }

    if (!created_new) {
        if (!child.is_dma_trusted and want_dma_trusted) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (child.is_dma_trusted and !want_dma_trusted) {
            passthrough.releaseAllForGuest(child);
        }
    }

    if (want_trusted) {
        child.is_trusted = true;
        child.space.is_trusted = true;
    } else {
        child.dropTrust();
    }
    child.is_dma_trusted = want_dma_trusted;
    child.is_steward = child.is_steward or want_steward;
    child.has_voting_stake = child.has_voting_stake or want_stake;
    if ((args.flags & interface.RunFlags.LEAF_NO_CHILDREN) != 0) {
        child.quotas.max_descendants = 0;
        child.quotas.max_child_depth = child.quotas.current_depth;
    }
    child.is_standby_root = child.is_standby_root or
        ((args.flags & interface.RunFlags.STANDBY_ROOT) != 0 and
            !g.hasParent());
    child.is_confidential = child.is_confidential or child.is_steward or
        ((args.flags & interface.RunFlags.CONFIDENTIAL) != 0);
    if (created_new or (args.flags & interface.RunFlags.NET_ISOLATED) != 0) {
        child.setNetIsolated(
            (args.flags & interface.RunFlags.NET_ISOLATED) != 0,
        );
    }
    const req_upstream: usize = @intCast(
        (args.flags >> interface.RunFlags.NET_UPSTREAM_SHIFT) &
            interface.RunFlags.NET_UPSTREAM_MASK,
    );
    if (created_new or req_upstream != 0) {
        child.setNetUpstreamCid(req_upstream);
    }

    child.stop();
    if (riscv.hasHExtension()) {
        riscv.hfenceGvmaVmid(child.vmid);
    } else {
        riscv.sfenceVma();
    }

    if (elf_sz == 0) {
        reply(vc, ctx, sbi_core.SBI_SUCCESS, child.local_cid);
        return;
    }
    if (detected_arch) |da| child.target_arch = da;

    const entry_point = loader.Loader.loadFromGuest(
        child,
        &g.space,
        elf_ptr,
        elf_sz,
    ) catch |err| {
        if (created_new) {
            child.terminate();
            child.deinit();
        }
        const err_code = if (err == loader.LoaderError.TranslationFailed)
            sbi_core.SBI_ERR_INVALID_ADDRESS
        else
            sbi_core.SBI_ERR_FAILED;
        reply(vc, ctx, err_code, 0);
        return;
    };

    child.resetForRun(entry_point, @intCast(args.dtb_ptr));
    if (child.vcores.start) |vc_node| scheduler.queue(vc_node.contents);
    reply(vc, ctx, sbi_core.SBI_SUCCESS, child.local_cid);
}

fn handleSetQuota(vc: *VCore, ctx: *ThreadCtx, g: *Guest, a0: usize) void {
    const qargs = g.space.readGuestStruct(interface.QuotaArgs, a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const t_cid: usize = @intCast(qargs.target_cid);
    if (t_cid >= guest.CID_FIRST_CHILD) {
        if (g.getGuestByCid(t_cid)) |child| {
            const sent = interface.QUOTA_ZERO_SENTINEL;
            const red_ram = qargs.max_ram_pages > 0 and
                qargs.max_ram_pages < child.quotas.max_ram_pages;
            const red_vcpu = qargs.max_vcpus > 0 and
                qargs.max_vcpus < child.quotas.max_vcpus;
            const red_pcpu = qargs.pcpu_quota_pct > 0 and
                qargs.pcpu_quota_pct < child.quotas.pcpu_quota_pct;
            const red_depth = qargs.max_child_depth > 0 and
                ((qargs.max_child_depth == sent and
                    child.quotas.current_depth <
                        child.quotas.max_child_depth) or
                    (qargs.max_child_depth != sent and
                        qargs.max_child_depth < child.quotas.max_child_depth));
            const red_desc = qargs.max_descendants > 0 and
                ((qargs.max_descendants == sent and
                    child.quotas.max_descendants > 0) or
                    (qargs.max_descendants != sent and
                        qargs.max_descendants < child.quotas.max_descendants));
            if (charter.isCharterSealed() and
                (child.is_steward or child.is_standby_root) and
                (red_ram or red_vcpu or red_pcpu or red_depth or red_desc) and
                !charter.checkAndConsumeQuorum(t_cid))
            {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
        }
    }
    g.setQuota(qargs) catch |err| {
        const code = switch (err) {
            error.AccessDenied => sbi_core.SBI_ERR_DENIED,
            error.InvalidParam => sbi_core.SBI_ERR_INVALID_PARAM,
            error.OutOfMemory => sbi_core.SBI_ERR_FAILED,
        };
        reply(vc, ctx, code, 0);
        return;
    };
    reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

fn handleStart(vc: *VCore, ctx: *ThreadCtx, g: *Guest, a0: usize) void {
    if (guest.containment_mod.effectiveContainmentMode(g) != .normal) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const sargs = g.space.readGuestStruct(interface.StartArgs, a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if ((sargs.entry_point & 1) != 0 or (sargs.dtb_ptr & 3) != 0) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const child = g.getGuestByCid(@intCast(sargs.child_id)) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    if (sargs.child_id < guest.CID_FIRST_CHILD or child.parent != g) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (child.target_arch == .aarch64 or child.target_arch == .x86_64) {
        reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        return;
    }
    if (((child.is_steward or child.is_standby_root) and
        charter.isCharterSealed()) or
        (child.is_confidential and child.hasAnyVcoreStarted()))
    {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    child.stop();
    if (riscv.hasHExtension()) {
        riscv.hfenceGvmaVmid(child.vmid);
    } else {
        riscv.sfenceVma();
    }
    const entry: usize = if (sargs.entry_point != 0)
        @intCast(sargs.entry_point)
    else
        child.initial_entry_point;
    const dtb: usize = if (sargs.dtb_ptr != 0 or sargs.entry_point != 0)
        @intCast(sargs.dtb_ptr)
    else
        child.initial_dtb_ptr;
    child.resetForRun(entry, dtb);
    if (child.vcores.start) |vc_node| {
        scheduler.queue(vc_node.contents);
    }
    reply(vc, ctx, sbi_core.SBI_SUCCESS, child.local_cid);
}

test "SBI Diosix hypervisor extension get info and drop trust" {
    _ = containment;
    _ = snapshot_sbi;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;
    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();
    const g = try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer g.deinit();
    var vc = vcore.VirtualCore.init(0, g, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    try testing.expect(g.is_trusted);
    ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.DROP_TRUST;
    sbi_core.handle(&vc, &ctx);
    const a0_idx = @backingInt(arch.Register.a0);
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);
    try testing.expect(!g.is_trusted);

    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.GET_HV_INFO;
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = @sizeOf(interface.HypervisorInfo) - 1;
    sbi_core.handle(&vc, &ctx);
    const inv_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);
    try testing.expectEqual(inv_param, ctx[a0_idx]);

    const page_hpa = try physmem.allocPage();
    const rw = sv39x4.PTEFlags.leaf_rw_user;
    try g.space.map(0x80000000, page_hpa, physmem.PageSize, rw);
    physmem.decrementPageRef(page_hpa);

    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = @sizeOf(interface.HypervisorInfo);
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);
    const HvInfo = interface.HypervisorInfo;
    const hv_info = try g.space.readGuestStruct(HvInfo, 0x80000000);
    try testing.expectEqual(@as(u16, 26), hv_info.version_major);
    const build_desc = std.mem.sliceTo(&hv_info.build_desc, 0);
    try testing.expect(std.mem.indexOf(u8, build_desc, "(beta)") != null or
        std.mem.indexOf(u8, build_desc, "(stable)") != null);
    const last_idx = hv_info.build_commit.len - 1;
    try testing.expectEqual(@as(u8, 0), hv_info.build_commit[last_idx]);
}
