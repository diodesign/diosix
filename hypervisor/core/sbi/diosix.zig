// Diosix hypervisor SBI extension (0x0a000005) handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const passthrough = @import("../passthrough.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const scheduler = @import("../scheduler.zig");
const physmem = @import("../physmem.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const children_sbi = @import("children.zig");
const containment = @import("containment.zig");
const ctrl_sbi = @import("ctrl.zig");
const lifecycle = @import("diosix/lifecycle.zig");
const snapshot_sbi = @import("snapshot.zig");
const entropy = @import("entropy.zig");
const ipc = @import("ipc.zig");
const console = @import("console.zig");
const info = @import("info.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;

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
        D.TERMINATE => lifecycle.handleTerminate(vc, ctx, g, a0, a1),
        D.YIELD => {
            if (vc.exec_path == .native) {
                vc.getNativeMachine().mepc +=
                    sbi_core.ECALL_INSTRUCTION_SIZE_BYTES;
            }
            reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
            scheduler.yield(vc);
        },
        D.DROP_TRUST => {
            g.dropTrust();
            reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
        },
        D.GET_INFO => info.handleGetInfo(vc, ctx, g, a0, a1, a2),
        D.RUN => lifecycle.handleRun(vc, ctx, g, a0),
        D.POLL_EVENT => {
            if (a1 < @sizeOf(interface.Event)) {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
                return;
            }
            const tflag: usize =
                @intCast(interface.WAIT_EVENT_SECURITY_TRAP_FLAG);
            const pop_res = if ((a2 & tflag) != 0)
                g.security_events.popIfWritten(a2 & ~tflag, g, a0)
            else
                g.events.popIfWritten(a2, g, a0);
            if (pop_res) |found| {
                reply(vc, ctx, sbi_core.SBI_SUCCESS, if (found) 1 else 0);
            } else |_| {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            }
        },
        D.SET_QUOTA => lifecycle.handleSetQuota(vc, ctx, g, a0),
        D.GET_HV_INFO => info.handleGetHvInfo(vc, ctx, g, a0, a1),
        D.GET_MANIFEST => ipc.handleGetManifest(vc, ctx, g, a0),
        D.SET_MANIFEST => ipc.handleSetManifest(vc, ctx, g, a0),
        D.MAP_CHILD_MEM => ipc.handleMapChildMem(vc, ctx, g, a0),
        D.UNMAP_CHILD_MEM => ipc.handleUnmapChildMem(vc, ctx, g, a0),
        D.START => lifecycle.handleStart(vc, ctx, g, a0),
        D.NET_SEND => ipc.handleNetSend(vc, ctx, g, a0, a1, a2),
        D.NET_RECV => {
            // Deny silently when jailed so `diosix_net_rx` does not spam traps.
            if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            const max_len: usize = @min(a1, guest.MAX_PACKET_LEN);
            if (g.net_rx.popToGuest(&g.space, a0, max_len)) |copy_len| {
                reply(vc, ctx, sbi_core.SBI_SUCCESS, copy_len);
            } else |_| {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            }
        },
        D.NET_POLL => {
            if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            reply(vc, ctx, sbi_core.SBI_SUCCESS, g.net_rx.getCount());
        },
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
        D.GET_ENTROPY => entropy.handleGetEntropy(vc, ctx, g, a0, a1),
        D.LIST_CHILDREN => children_sbi.handleListChildren(vc, ctx, g, a0),
        D.CTRL_SEND => ctrl_sbi.handleCtrlSend(vc, ctx, g, a0, a1, a2),
        D.CTRL_RECV => ctrl_sbi.handleCtrlRecv(vc, ctx, g, a0, a1, a2),
        else => {
            guest.tripwire_mod.recordUntrustedSbiViolation(
                g,
                function,
                0,
            );
            reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        },
    }
}

test "SBI Diosix hypervisor extension get info and drop trust" {
    _ = children_sbi;
    _ = containment;
    _ = ctrl_sbi;
    _ = lifecycle;
    _ = @import("diosix/quota.zig");
    _ = snapshot_sbi;
    _ = entropy;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;
    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();
    const g = try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer g.deinit();
    var vc = vcore.VirtualCore.init(0, g, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    try testing.expect(g.loadTrusted());
    ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.DROP_TRUST;
    sbi_core.handle(&vc, &ctx);
    const a0_idx = @backingInt(arch.Register.a0);
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);
    try testing.expect(!g.loadTrusted());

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

    // Jailed child NET_RECV fails closed with SBI_ERR_DENIED and zero traps.
    const child = try g.createChild(false, .riscv64, 1);
    defer child.deinit();
    var vc_c = vcore.VirtualCore.init(0, child, 0x80000000, 0, .normal);
    guest.containment_mod.setGuestContainmentMode(child, .jail);
    ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.NET_RECV;
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = 64;
    sbi_core.handle(&vc_c, &ctx);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    try testing.expectEqual(denied, ctx[a0_idx]);
    try testing.expectEqual(
        @as(u16, 0),
        guest.tripwire_mod.loadSecurityTrapCount(child),
    );

    // GAP-017: YIELD sets a0 = SBI_SUCCESS and a1 = 0 before yielding.
    scheduler.init();
    scheduler.initCpu();
    ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.YIELD;
    ctx[a0_idx] = 0xdead_beef;
    ctx[@backingInt(arch.Register.a1)] = 0x1234_5678;
    sbi_core.handle(&vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a1)]);
    try testing.expectEqual(@as(usize, 0), vc.getNativeContext()[a0_idx]);
}
