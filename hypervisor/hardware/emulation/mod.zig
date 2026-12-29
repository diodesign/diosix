// Diosix Native Dynamic Recompiler & Virtual Hardware Module Interface
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const sync = @import("sync.zig");
pub const vcpu = @import("vcpu.zig");
pub const vcpu_csr = @import("vcpu/csr.zig");
pub const VCpu = vcpu.VCpu;
pub const reservation = @import("reservation.zig");
pub const ReservationTable = reservation.ReservationTable;
pub const PRIV_USER = vcpu.PRIV_USER;
pub const PRIV_SUPERVISOR = vcpu.PRIV_SUPERVISOR;
pub const PRIV_MACHINE = vcpu.PRIV_MACHINE;

pub const softtlb = @import("softtlb.zig");
pub const softtlb_walk = @import("softtlb/walk.zig");
pub const SoftTlb = softtlb.SoftTlb;
pub const Engine = @import("engine/dynarec/engine.zig").Engine;
pub const ExitReason = Engine.ExitReason;
pub const Cache = @import("engine/dynarec/cache.zig").Cache;
pub const TranslationBlock =
    @import("engine/dynarec/block.zig").TranslationBlock;
pub const bus = @import("devices/bus.zig");
pub const Bus = bus.Bus;
pub const IRQ_UART0 = bus.IRQ_UART0;
pub const IRQ_VIRTIO_VSOCK = bus.IRQ_VIRTIO_VSOCK;
pub const vuart = @import("devices/vuart.zig");
pub const VirtualUart = vuart.VirtualUart;
pub const vtimer = @import("devices/vtimer.zig");
pub const VirtualTimer = vtimer.VirtualTimer;
pub const vpic = @import("devices/vpic.zig");
pub const VirtualPlic = vpic.VirtualPlic;
pub const vsock = @import("devices/vsock.zig");
pub const vsock_queues = @import("devices/vsock/queues.zig");
pub const VirtioVsock = vsock.VirtioVsock;
pub const VirtioVsockHdr = vsock.VirtioVsockHdr;
pub const MemoryAccessor = vsock.MemoryAccessor;
pub const vblk = @import("devices/vblk.zig");
pub const vblk_io = @import("devices/vblk/io.zig");
pub const VirtioBlk = vblk.VirtioBlk;
pub const vnet = @import("devices/vnet.zig");
pub const VirtioNet = vnet.VirtioNet;
pub const VsockRouter = vsock.VsockRouter;
pub const global_vsock_router = vsock.global_vsock_router;
pub const decoder_rv32 = @import("engine/decoders/rv32.zig");
pub const emitter_rv64 = @import("engine/emitters/rv64.zig");

test {
    _ = @import("sync.zig");
    _ = @import("vcpu.zig");
    _ = @import("vcpu/csr.zig");
    _ = @import("reservation.zig");
    _ = @import("softtlb.zig");
    _ = @import("softtlb/ops.zig");
    _ = @import("softtlb/walk.zig");
    _ = @import("softtlb/tests.zig");
    _ = @import("devices/bus.zig");
    _ = @import("devices/bus/tests.zig");
    _ = @import("devices/vuart.zig");
    _ = @import("devices/vtimer.zig");
    _ = @import("devices/vpic.zig");
    _ = @import("devices/vsock.zig");
    _ = @import("devices/vsock/router.zig");
    _ = @import("devices/vsock/queues.zig");
    _ = @import("devices/vsock/tests.zig");
    _ = @import("devices/vblk.zig");
    _ = @import("devices/vnet.zig");
    _ = @import("engine/decoders/rv32/encoding.zig");
    _ = @import("engine/decoders/rv32c.zig");
    _ = @import("engine/decoders/rv32.zig");
    _ = @import("engine/emitters/rv64.zig");
    _ = @import("engine/dynarec/block.zig");
    _ = @import("engine/dynarec/cache.zig");
    _ = @import("engine/dynarec/emit/alu.zig");
    _ = @import("engine/dynarec/emit/branch.zig");
    _ = @import("engine/dynarec/emit/fp.zig");
    _ = @import("engine/dynarec/emit/tlb.zig");
    _ = @import("engine/dynarec/emit/mem.zig");
    _ = @import("engine/dynarec/translator.zig");
    _ = @import("engine/dynarec/interpreter/fp.zig");
    _ = @import("engine/dynarec/interpreter/sys.zig");
    _ = @import("engine/dynarec/interpreter/mem.zig");
    _ = @import("engine/dynarec/interpreter.zig");
    _ = @import("engine/dynarec/engine.zig");
    _ = @import("engine/dynarec/tests/instruction.zig");
    _ = @import("engine/dynarec/tests/privilege.zig");
    _ = @import("engine/dynarec/tests/security.zig");
    _ = @import("engine/dynarec/tests/regression.zig");
    std.testing.refAllDecls(@This());
}
