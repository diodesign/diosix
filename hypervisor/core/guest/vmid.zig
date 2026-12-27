// Hypervisor-internal Guest ID & Hardware VMID Bitmap Allocator.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("../atomic.zig");
const debug = @import("../debug.zig");
const hal = @import("../hal.zig");
const sbi = @import("interface").sbi;

pub const max_vmids: u16 = 4096;
pub const BITS_PER_WORD: usize = @bitSizeOf(u64);
pub const VMID_BITMAP_WORDS: usize = max_vmids / BITS_PER_WORD;

/// Fixed-capacity hardware VMID bitmap with VMID 0 permanently reserved
/// (`INV-VMD-001`). Parameterized so CBMC proofs can verify multi-word
/// rollover and exhaustion cleanly on `VmidBitmap(128)` as well as production
/// `VmidBitmap(max_vmids)`.
pub fn VmidBitmap(comptime capacity: u16) type {
    comptime {
        std.debug.assert(capacity >= BITS_PER_WORD);
        std.debug.assert((capacity % BITS_PER_WORD) == 0);
    }

    return struct {
        const Self = @This();
        pub const CAPACITY: u16 = capacity;
        pub const WORDS: usize = capacity / BITS_PER_WORD;

        words: [WORDS]u64 = blk: {
            var bm: [WORDS]u64 = @splat(0);
            // VMID 0 is permanently reserved in RISC-V hgatp.
            bm[0] = 1;
            break :blk bm;
        },

        pub fn init() Self {
            return .{};
        }

        pub fn reset(self: *Self) void {
            self.words = @splat(0);
            self.words[0] = 1;
        }

        pub fn satisfiesInvariant(self: *const Self) bool {
            return (self.words[0] & 1) != 0;
        }

        pub fn isAllocated(self: *const Self, id: u16) bool {
            if (id >= capacity) return false;
            const wi = id / BITS_PER_WORD;
            const bit: u6 = @intCast(id % BITS_PER_WORD);
            return (self.words[wi] & (@as(u64, 1) << bit)) != 0;
        }

        pub fn alloc(self: *Self, hw_max: u16) !u16 {
            if (hw_max == 0) return 0;
            const limit: u16 = @min(capacity - 1, hw_max);

            for (&self.words, 0..) |*word, wi| {
                if (word.* == std.math.maxInt(u64)) continue;
                const free_bit: u6 = @intCast(@ctz(~word.*));
                const vmid: u16 = @intCast(wi * BITS_PER_WORD + free_bit);
                if (vmid == 0 or vmid > limit) break;
                word.* |= @as(u64, 1) << free_bit;
                return vmid;
            }
            return error.OutOfMemory;
        }

        pub fn free(self: *Self, id: u16) void {
            if (id == 0 or id >= capacity) return;
            const wi = id / BITS_PER_WORD;
            const bit: u6 = @intCast(id % BITS_PER_WORD);
            self.words[wi] &= ~(@as(u64, 1) << bit);
        }
    };
}

const GuestManagerState = struct {
    vmids: VmidBitmap(max_vmids) = .{},
    guest_id_next: usize = sbi.CID_SELF,
};

var guest_manager = atomic.LockPayload(GuestManagerState).init(
    "Global guest manager state",
    .{},
);

pub fn allocGuestId() usize {
    const guard = guest_manager.acquire();
    defer guard.release();
    const state = guard.get();
    const next = state.guest_id_next;
    state.guest_id_next =
        std.math.add(usize, next, 1) catch std.math.maxInt(usize);
    return next;
}

pub fn peekLastGuestId() usize {
    const guard = guest_manager.acquire();
    defer guard.release();
    return guard.get().guest_id_next -| 1;
}

pub fn resetGuestManagerForTest() void {
    if (comptime hal.backend == .native) {
        @compileError("resetGuestManagerForTest is forbidden in .native");
    }
    const guard = guest_manager.acquire();
    defer guard.release();
    const state = guard.get();
    state.guest_id_next = sbi.CID_SELF;
    state.vmids.reset();
}

pub fn isVmidAllocated(id: u16) bool {
    if (id >= max_vmids) return false;
    const guard = guest_manager.acquire();
    defer guard.release();
    return guard.get().vmids.isAllocated(id);
}

pub fn allocVmid() !u16 {
    const hw_max = hal.getHgatpVmidMax();
    if (hw_max == 0) return 0;

    const guard = guest_manager.acquire();
    defer guard.release();
    return guard.get().vmids.alloc(hw_max) catch |err| {
        const limit: u16 = @min(max_vmids - 1, hw_max);
        debug.printf("VMID: All {} VMIDs exhausted\n", .{limit + 1});
        return err;
    };
}

pub fn freeVmid(id: u16) void {
    if (id == 0 or id >= max_vmids) return;
    // Shoot down stale Stage-2 TLB entries for `id` across harts before
    // returning it to the bitmap so a concurrent VM creation cannot reuse it
    // with stale translations still cached.
    if (hal.hasHExtension()) hal.hfenceGvmaVmid(id);
    if (comptime hal.backend == .proof) {
        hal.notifyRemoteStage2Shootdown();
    } else {
        @import("../pcore.zig").invalidateRemoteStage2Tlbs();
    }

    const guard = guest_manager.acquire();
    defer guard.release();
    guard.get().vmids.free(id);
}

test "guest ID and VMID allocator bitmap invariants" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
    riscv.initMockHardware();
    defer riscv.initMockHardware();
    resetGuestManagerForTest();

    try testing.expect(isVmidAllocated(0));
    const v1 = try allocVmid();
    try testing.expectEqual(@as(u16, 1), v1);
    try testing.expect(isVmidAllocated(v1));
    freeVmid(v1);
    try testing.expect(!isVmidAllocated(v1));
    const vmid_flushes = hal.mock.state.hfence_gvma_vmid_count.load(.acquire);
    try testing.expectEqual(@as(usize, 1), vmid_flushes);

    // freeVmid(0) and out-of-range frees are no-ops and preserve bit 0.
    freeVmid(0);
    freeVmid(max_vmids);
    try testing.expect(isVmidAllocated(0));

    // Hardware VMIDLEN clamping and VMIDLEN=0 fallback.
    hal.setHgatpVmidMax(1);
    const clamped = try allocVmid();
    try testing.expectEqual(@as(u16, 1), clamped);
    try testing.expectError(error.OutOfMemory, allocVmid());
    freeVmid(clamped);

    hal.setHgatpVmidMax(0);
    try testing.expectEqual(@as(u16, 0), try allocVmid());

    // Multi-word rollover (63 -> 64) on VmidBitmap(128).
    var small = VmidBitmap(128).init();
    try testing.expect(small.satisfiesInvariant());
    for (1..65) |expected| {
        try testing.expectEqual(
            @as(u16, @intCast(expected)),
            try small.alloc(127),
        );
    }
    small.free(0);
    try testing.expect(small.satisfiesInvariant());
}
