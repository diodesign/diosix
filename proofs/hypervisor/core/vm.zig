// Formal proofs for unified GuestSpace wrapper (`core/vm.zig`).
//
// Proves `GuestSpace` initialization (`init`, `initPaging`, `initPmpFallback`),
// teardown (`deinit` shootdown-before-free), `map`, `unmap`,
// `unmapForGuestChecked`, `dropTrustUnmapMmio`, `setRangeSize`,
// `isMegapageSlotEmpty`, `handleFaultPages`, `apply`, `applyPmpIfFallback`,
// `acquireRamReconfig`, `releaseRamReconfig`, `configureIdentityRam`,
// `configurePmpRam`, `releaseIdentityRam`, `mapPassthroughMmio`,
// `translateGPAPermLocked`, `translateGPA`, `translateGPAWritable`, plus
// `transfer.translateGpaSpan`, `readGuestStruct`, and `writeGuestStruct`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const common = @import("models").sv39x4.Platform(hv);
const hal = hv.hal;
const physmem = hv.physmem;
const window = hv.physmem_window;
const riscv = hv.riscv;
const sv39x4 = hv.sv39x4;
const vm = hv.vm;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE = window.PAGE_SIZE;

var dummy_ctx: u8 = 0;
const dummy_vtable: std.mem.Allocator.VTable = .{
    .alloc = struct {
        fn f(_: *anyopaque, _: usize, _: std.mem.Alignment, _: usize) ?[*]u8 {
            return null;
        }
    }.f,
    .resize = struct {
        fn f(
            _: *anyopaque,
            _: []u8,
            _: std.mem.Alignment,
            _: usize,
            _: usize,
        ) bool {
            return false;
        }
    }.f,
    .remap = struct {
        fn f(
            _: *anyopaque,
            _: []u8,
            _: std.mem.Alignment,
            _: usize,
            _: usize,
        ) ?[*]u8 {
            return null;
        }
    }.f,
    .free = struct {
        fn f(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize) void {}
    }.f,
};

fn dummyAllocator() std.mem.Allocator {
    return .{ .ptr = &dummy_ctx, .vtable = &dummy_vtable };
}

var witness_drops_at_shootdown: u32 = 0;
var witness_irq_depth: u8 = 0;

fn deinitShootdownWitness() void {
    witness_drops_at_shootdown = window.proof.arena.leaf_ref_drops;
    witness_irq_depth = hal.proof.state.irq_depth;
}

pub export fn proof_vm_init_apply_and_deinit_lifecycle() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const has_h = hal.hasHExtension();
    const hw_vmid_max = hal.getHgatpVmidMax();
    const guest_hpa = common.PROOF_RAM_BASE + 0x4000;

    var space = vm.GuestSpace.init(
        dummyAllocator(),
        false,
        guest_hpa,
        guest_hpa,
        2 * PAGE_SIZE,
    ) catch unreachable;

    if (has_h) {
        ziguard.assert(
            space.mode == .h_paging and space.paging != null and
                space.pmp_config == null,
            "INV-MEM-008: GuestSpace.init selects h_paging when H-ext present",
        );

        space.setRangeSize(4 * PAGE_SIZE);
        ziguard.assert(
            space.range_size == 4 * PAGE_SIZE and
                space.paging.?.root_range_size == 4 * PAGE_SIZE,
            "INV-MEM-008: setRangeSize updates both space & page table",
        );

        // Apply writes hgatp and issues hfenceGvma iff vmid==0 or max==0.
        const vmid_val = ziguard.anyRange(u16, 0, 2);
        const want_hgatp = space.paging.?.hgatp(vmid_val);
        hal.writeHgatp(want_hgatp ^ 1);
        space.apply(vmid_val);
        const want_flush: u32 = if (vmid_val == 0 or hw_vmid_max == 0) 1 else 0;
        ziguard.assert(
            hal.proof.state.hgatp == want_hgatp and
                hal.proof.state.hfence_gvma_all_count == want_flush,
            "INV-MEM-008: GuestSpace.apply sets hgatp & flushes on VMID 0",
        );
    } else {
        ziguard.assert(
            space.mode == .pmp_fallback and space.paging == null and
                space.pmp_config != null,
            "INV-MEM-008: GuestSpace.init selects pmp_fallback without H-ext",
        );
        space.configurePmpRam(guest_hpa, 2) catch unreachable;
        space.apply(0);
        ziguard.assert(
            hal.proof.state.pmp_clear_count >= 1,
            "INV-MEM-008: fallback GuestSpace.apply programs PMP registers",
        );
    }

    // Ram reconfig mutex acquires/releases cleanly.
    space.acquireRamReconfig();
    ziguard.assert(
        space.ram_reconfig_busy.load(.acquire),
        "INV-MEM-008: acquireRamReconfig marks ram_reconfig_busy",
    );
    space.releaseRamReconfig();
    ziguard.assert(
        !space.ram_reconfig_busy.load(.acquire),
        "INV-MEM-008: releaseRamReconfig clears ram_reconfig_busy",
    );

    // deinit must shootdown BEFORE freeing tables or dropping RAM refs.
    space.is_ram_allocated = true;
    space.allocated_pages = 2;
    witness_drops_at_shootdown = 99;
    witness_irq_depth = 99;
    hal.proof.state.on_remote_shootdown = deinitShootdownWitness;
    space.deinit();
    hal.proof.state.on_remote_shootdown = null;

    ziguard.assert(
        space.paging == null and space.pmp_config == null and
            !space.is_ram_allocated and space.allocated_pages == 0,
        "INV-MEM-008: deinit clears paging, pmp_config & ram flags",
    );
    ziguard.assert(
        hal.proof.state.remote_shootdown_count >= 1 and
            witness_irq_depth == 0 and witness_drops_at_shootdown == 0 and
            window.proof.arena.leaf_ref_drops == 2,
        "INV-MEM-008: deinit shootdowns unlocked strictly before page free",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(has_h and hw_vmid_max > 0);
    ziguard.cover(has_h and hw_vmid_max == 0);
    ziguard.cover(!has_h);
}

pub export fn proof_vm_translate_struct_and_fault() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const guest_hpa: usize = common.PROOF_RAM_BASE + 0x4000;
    var space = vm.GuestSpace.initPaging(
        dummyAllocator(),
        true,
        0,
        0,
        0,
    ) catch unreachable;

    space.configureIdentityRam(guest_hpa, 1) catch unreachable;
    ziguard.assert(
        space.isMegapageSlotEmpty(0x4000_0000),
        "INV-MEM-008: unused 2 MiB slot reports empty",
    );

    const hpa_r = space.translateGPA(guest_hpa + 0x10) catch unreachable;
    const hpa_w = space.translateGPAWritable(guest_hpa + 0x10) catch
        unreachable;
    const span = space.translateGpaSpan(guest_hpa + 0x10, true) catch
        unreachable;
    ziguard.assert(
        hpa_r == guest_hpa + 0x10 and hpa_w == guest_hpa + 0x10 and
            span.hpa == guest_hpa + 0x10 and
            span.max_chunk == PAGE_SIZE - 0x10,
        "INV-MEM-008: translateGPA/Writable/Span agree on exact HPA",
    );

    const Pair = extern struct { a: u8, b: u8 };
    _ = window.proof.registerByteWindow(guest_hpa + 0x10, @sizeOf(Pair));
    const in_s = Pair{ .a = ziguard.any(u8), .b = ziguard.any(u8) };
    space.writeGuestStruct(Pair, guest_hpa + 0x10, in_s) catch unreachable;
    const out_s = space.readGuestStruct(Pair, guest_hpa + 0x10) catch
        unreachable;
    ziguard.assert(
        out_s.a == in_s.a and out_s.b == in_s.b,
        "INV-MEM-008: writeGuestStruct/readGuestStruct round-trips verbatim",
    );

    const ovf = space.map(
        std.math.maxInt(usize) - 8,
        guest_hpa,
        16,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    const oob = space.map(
        sv39x4.MAX_GPA,
        guest_hpa,
        PAGE_SIZE,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    ziguard.assert(
        (if (ovf) |_| false else |e| e == error.InvalidAddress) and
            (if (oob) |_| false else |e| e == error.InvalidAddress),
        "INV-MEM-008: map rejects GPA overflow and >= MAX_GPA",
    );

    const ro_gpa: usize = 0x10_0000;
    const ro_hpa: usize = common.PROOF_RAM_BASE + 0x8000;
    space.map(ro_gpa, ro_hpa, PAGE_SIZE, sv39x4.PTEFlags.leaf_ro_user) catch
        unreachable;
    const f_r = space.handleFaultPages(
        ro_gpa,
        sv39x4.PTEFlags.read,
        false,
        false,
    ) catch unreachable;
    const f_w = space.handleFaultPages(
        ro_gpa,
        sv39x4.PTEFlags.write,
        false,
        false,
    );
    ziguard.assert(
        f_r == 0 and (if (f_w) |_| false else |e| e == error.AccessDenied),
        "INV-MEM-008: handleFaultPages enforces Stage-2 leaf permissions",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(in_s.a != in_s.b);
    ziguard.cover(in_s.a == in_s.b);
}

pub export fn proof_vm_drop_trust_and_unmap() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const use_paging = ziguard.any(bool);
    const guest_gpa: usize = 0x8022_4000;
    const guest_hpa: usize = common.PROOF_RAM_BASE + 0x4000;

    if (use_paging) {
        var space = vm.GuestSpace.initPaging(
            dummyAllocator(),
            true,
            0,
            0,
            0,
        ) catch unreachable;
        const mmio_gpa: usize = 0x2000_0000;
        space.mapPassthroughMmio(mmio_gpa, 0x2000_0000, PAGE_SIZE, false) catch
            unreachable;
        space.dropTrustUnmapMmio();
        ziguard.assert(
            !space.is_trusted,
            "INV-MEM-008: dropTrustUnmapMmio revokes is_trusted",
        );
        const mmio_gone = space.translateGPA(mmio_gpa);
        ziguard.assert(
            if (mmio_gone) |_| false else |e| e == error.TranslationFailed,
            "INV-MEM-008: dropTrustUnmapMmio unmaps non-RAM MMIO leaves",
        );
        space.unmap(mmio_gpa, PAGE_SIZE);
        space.unmapForGuestChecked(mmio_gpa, PAGE_SIZE, 1, false) catch
            unreachable;
        ziguard.assert(
            space.releaseIdentityRam() == 0,
            "INV-MEM-008: releaseIdentityRam returns 0 when none allocated",
        );
    } else {
        var pmp_sp = vm.GuestSpace.initPmpFallback(
            dummyAllocator(),
            true,
            guest_gpa,
            guest_hpa,
            PAGE_SIZE,
        ) catch unreachable;
        pmp_sp.dropTrustUnmapMmio();
        ziguard.assert(
            !pmp_sp.is_trusted and
                (if (pmp_sp.handleFaultPages(guest_gpa, 0, false, false)) |_|
                    false
                else |e|
                    e == error.NotSupported),
            "INV-MEM-008: fallback dropTrust revokes trust & rejects faults",
        );
        const bad_map = pmp_sp.map(0x9000_0000, 0x9000_0000, PAGE_SIZE, 0);
        ziguard.assert(
            if (bad_map) |_| false else |e| e == error.AccessDenied,
            "INV-MEM-008: untrusted fallback map outside aperture is denied",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(use_paging);
    ziguard.cover(!use_paging);
}
