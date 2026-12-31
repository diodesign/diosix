// Sound sparse associative physical memory proof arena (`.proof` backend).
//
// Models 16 KiB Sv39x4 root tables and 4 KiB intermediate/leaf tables with
// bounded append-only sparse frames so CBMC verifies real `sv39x4.mapPage`
// logic in seconds without dense 16 KiB array SAT blowup.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../hal.zig");
const buddy = @import("../buddy.zig");
const window = @import("../window.zig");

comptime {
    if (hal.backend != .proof) {
        @compileError("window/proof.zig may only be analyzed in .proof builds");
    }
}

const ziguard = @import("ziguard");
pub const bytes = @import("proof/bytes.zig");

pub const SLOTS_PER_FRAME: usize = 6;
pub const MAX_ROOT_FRAMES: usize = 2;
pub const MAX_PAGE_FRAMES: usize = 6;
pub const PROOF_BYTE_BASE = bytes.PROOF_BYTE_BASE;
pub const MAX_BYTE_WINDOWS = bytes.MAX_BYTE_WINDOWS;
pub const BYTE_WINDOW_CAP = bytes.BYTE_WINDOW_CAP;
pub const ByteWindow = bytes.ByteWindow;
pub const ByteArena = bytes.ByteArena;

// Strictly disjoint from proof HV carveout [0x8000_0000, 0x8022_0000),
// proof guest RAM [0x8022_0000, 0x9000_0000), and all host critical MMIO.
pub const PROOF_ROOT_BASE: usize = 0xa000_0000;
pub const PROOF_PAGE_BASE: usize = 0xa001_0000;

const ROOT_TABLE_SHIFT: u6 = 14;
const ROOT_TABLE_MASK: usize = window.ROOT_TABLE_SIZE - 1;
const PAGE_SHIFT: u6 = 12;
const PAGE_MASK: usize = window.PAGE_SIZE - 1;

comptime {
    std.debug.assert((@as(usize, 1) << ROOT_TABLE_SHIFT) ==
        window.ROOT_TABLE_SIZE);
    std.debug.assert((@as(usize, 1) << PAGE_SHIFT) == window.PAGE_SIZE);
}

pub const SparseSlot = struct {
    used: bool = false,
    idx: u16 = 0,
    val: u64 = 0,
};

pub const SparseFrame = struct {
    slots: [SLOTS_PER_FRAME]SparseSlot = @splat(.{}),

    /// Two-phase read-only lookup with zero dynamic array indexing.
    /// Never allocates a slot on miss.
    pub fn read(self: *const SparseFrame, idx: u16) u64 {
        var out: u64 = 0;
        inline for (0..SLOTS_PER_FRAME) |s| {
            if (self.slots[s].used and self.slots[s].idx == idx) {
                out = self.slots[s].val;
            }
        }
        return out;
    }

    /// Two-phase append-only write with zero dynamic array indexing: writing 0
    /// updates `val = 0` without clearing `used` until `reset()`. Guarantees
    /// `idx` can never occupy two slots even under symbolic multi-GPA walks.
    pub fn write(self: *SparseFrame, idx: u16, val: u64) void {
        var found = false;
        inline for (0..SLOTS_PER_FRAME) |s| {
            if (self.slots[s].used and self.slots[s].idx == idx) {
                self.slots[s].val = val;
                found = true;
            }
        }
        if (found) return;
        var inserted = false;
        inline for (0..SLOTS_PER_FRAME) |s| {
            if (!inserted and !self.slots[s].used) {
                self.slots[s] = .{ .used = true, .idx = idx, .val = val };
                inserted = true;
            }
        }
        ziguard.assert(
            inserted,
            "INV-MMU-002: sparse proof frame slot capacity exceeded",
        );
    }

    /// Mutable slot pointer acquisition ONLY for mutable walk/split paths.
    pub fn ptrMut(self: *SparseFrame, idx: u16) *u64 {
        inline for (0..SLOTS_PER_FRAME) |s| {
            if (self.slots[s].used and self.slots[s].idx == idx) {
                return &self.slots[s].val;
            }
        }
        inline for (0..SLOTS_PER_FRAME) |s| {
            if (!self.slots[s].used) {
                self.slots[s] = .{ .used = true, .idx = idx, .val = 0 };
                return &self.slots[s].val;
            }
        }
        ziguard.assert(
            false,
            "INV-MMU-002: sparse proof frame slot capacity exceeded",
        );
        unreachable;
    }
};

pub const ProofArena = struct {
    roots: [MAX_ROOT_FRAMES]SparseFrame = @splat(.{}),
    root_live: [MAX_ROOT_FRAMES]bool = @splat(false),
    root_count: u8 = 0,
    pages: [MAX_PAGE_FRAMES]SparseFrame = @splat(.{}),
    page_live: [MAX_PAGE_FRAMES]bool = @splat(false),
    page_count: u8 = 0,
    alloc_calls: u8 = 0,
    fail_after: ?u8 = null,
    leaf_ref_bumps: u32 = 0,
    leaf_ref_drops: u32 = 0,
    last_ref_hpa: usize = 0,
};

pub const MAX_BUDDY_PAGES: usize = 4;

pub const BuddyProofState = struct {
    nexts: [MAX_BUDDY_PAGES]?usize = @splat(null),
    dirty: [MAX_BUDDY_PAGES]u8 = @splat(0),
    meta: [MAX_BUDDY_PAGES]buddy.PageDescriptor = @splat(.{}),
    underflows: u32 = 0,
    zero_calls: u32 = 0,
};

pub var arena: ProofArena = .{};
pub var buddy_state: BuddyProofState = .{};

pub fn buddyReset() void {
    buddy_state = .{};
}

pub fn reset() void {
    arena = .{};
    buddyReset();
    bytes.clearByteWindows();
}

/// Injects `error.OutOfMemory` after `k` successful table allocations (or
/// disables OOM injection when `null`). Resets the call counter.
pub fn setFailAfter(k: ?u8) void {
    arena.alloc_calls = 0;
    arena.fail_after = k;
}

fn checkFailInjection() bool {
    if (arena.fail_after) |limit| {
        if (arena.alloc_calls >= limit) return true;
    }
    arena.alloc_calls +|= 1;
    return false;
}

/// Returns true iff `[hpa, hpa + len)` overlaps either synthetic Stage-2
/// table address range (`PROOF_ROOT_BASE` or `PROOF_PAGE_BASE`).
pub fn overlapsTableRange(hpa: usize, len: usize) bool {
    if (len == 0) return false;
    const end = std.math.add(usize, hpa, len) catch return true;
    const root_span = MAX_ROOT_FRAMES * window.ROOT_TABLE_SIZE;
    const root_end = PROOF_ROOT_BASE + root_span;
    if (hpa < root_end and end > PROOF_ROOT_BASE) return true;
    const page_end = PROOF_PAGE_BASE + (MAX_PAGE_FRAMES * window.PAGE_SIZE);
    return hpa < page_end and end > PROOF_PAGE_BASE;
}

/// Returns true iff `[hpa, hpa + PAGE_SIZE)` overlaps any live synthetic
/// root or intermediate table frame in the proof arena.
pub fn isAllocatedTableFrame(hpa: usize) bool {
    const end = std.math.add(usize, hpa, window.PAGE_SIZE) catch
        std.math.maxInt(usize);
    inline for (0..MAX_ROOT_FRAMES) |i| {
        if (arena.root_live[i]) {
            const r_base = PROOF_ROOT_BASE + (i * window.ROOT_TABLE_SIZE);
            const r_end = r_base + window.ROOT_TABLE_SIZE;
            if (hpa < r_end and end > r_base) return true;
        }
    }
    inline for (0..MAX_PAGE_FRAMES) |j| {
        if (arena.page_live[j]) {
            const p_base = PROOF_PAGE_BASE + (j * window.PAGE_SIZE);
            const p_end = p_base + window.PAGE_SIZE;
            if (hpa < p_end and end > p_base) return true;
        }
    }
    return false;
}

fn rootIndex(root_hpa: usize) usize {
    ziguard.assert(
        root_hpa >= PROOF_ROOT_BASE,
        "INV-MMU-002: root table HPA below PROOF_ROOT_BASE",
    );
    const off = root_hpa - PROOF_ROOT_BASE;
    ziguard.assert(
        (off & ROOT_TABLE_MASK) == 0,
        "INV-MMU-002: root table HPA misaligned",
    );
    const frame_idx = off >> ROOT_TABLE_SHIFT;
    ziguard.assert(
        frame_idx < arena.root_count and frame_idx < MAX_ROOT_FRAMES,
        "INV-MMU-002: root table frame index out of bounds",
    );
    ziguard.assert(
        arena.root_live[frame_idx],
        "INV-MMU-002: root table use-after-free",
    );
    return frame_idx;
}

fn pageIndex(tbl_hpa: usize) usize {
    ziguard.assert(
        tbl_hpa >= PROOF_PAGE_BASE,
        "INV-MMU-002: page table HPA below PROOF_PAGE_BASE",
    );
    const off = tbl_hpa - PROOF_PAGE_BASE;
    ziguard.assert(
        (off & PAGE_MASK) == 0,
        "INV-MMU-002: page table HPA misaligned",
    );
    const frame_idx = off >> PAGE_SHIFT;
    ziguard.assert(
        frame_idx < arena.page_count and frame_idx < MAX_PAGE_FRAMES,
        "INV-MMU-002: page table frame index out of bounds",
    );
    ziguard.assert(
        arena.page_live[frame_idx],
        "INV-MMU-002: page table use-after-free",
    );
    return frame_idx;
}

pub fn allocRootTable() !usize {
    if (checkFailInjection()) return error.OutOfMemory;
    if (arena.root_count >= MAX_ROOT_FRAMES) return error.OutOfMemory;
    const idx: usize = arena.root_count;
    arena.root_count += 1;
    arena.roots[idx] = .{};
    arena.root_live[idx] = true;
    return PROOF_ROOT_BASE + (idx * window.ROOT_TABLE_SIZE);
}

pub fn allocTablePage() !usize {
    if (checkFailInjection()) return error.OutOfMemory;
    if (arena.page_count >= MAX_PAGE_FRAMES) return error.OutOfMemory;
    const idx: usize = arena.page_count;
    arena.page_count += 1;
    arena.pages[idx] = .{};
    arena.page_live[idx] = true;
    return PROOF_PAGE_BASE + (idx * window.PAGE_SIZE);
}

pub fn freeRootTable(hpa: usize) void {
    const idx = rootIndex(hpa);
    arena.root_live[idx] = false;
}

pub fn freeTablePage(hpa: usize) void {
    const idx = pageIndex(hpa);
    arena.page_live[idx] = false;
}

pub fn readRootPte(root_hpa: usize, idx: usize) u64 {
    ziguard.assert(
        idx < window.ROOT_ENTRIES,
        "INV-MMU-002: root PTE index out of bounds",
    );
    const frame_idx = rootIndex(root_hpa);
    const slot_idx: u16 = @intCast(idx);
    inline for (0..MAX_ROOT_FRAMES) |f| {
        if (frame_idx == f) return arena.roots[f].read(slot_idx);
    }
    unreachable;
}

pub fn readTablePte(tbl_hpa: usize, idx: usize) u64 {
    ziguard.assert(
        idx < window.LEVEL_ENTRIES,
        "INV-MMU-002: table PTE index out of bounds",
    );
    const frame_idx = pageIndex(tbl_hpa);
    const slot_idx: u16 = @intCast(idx);
    inline for (0..MAX_PAGE_FRAMES) |f| {
        if (frame_idx == f) return arena.pages[f].read(slot_idx);
    }
    unreachable;
}

pub fn writeRootPte(root_hpa: usize, idx: usize, val: u64) void {
    ziguard.assert(
        idx < window.ROOT_ENTRIES,
        "INV-MMU-002: root PTE index out of bounds",
    );
    const frame_idx = rootIndex(root_hpa);
    const slot_idx: u16 = @intCast(idx);
    inline for (0..MAX_ROOT_FRAMES) |f| {
        if (frame_idx == f) {
            arena.roots[f].write(slot_idx, val);
            return;
        }
    }
    unreachable;
}

pub fn writeTablePte(tbl_hpa: usize, idx: usize, val: u64) void {
    ziguard.assert(
        idx < window.LEVEL_ENTRIES,
        "INV-MMU-002: table PTE index out of bounds",
    );
    const frame_idx = pageIndex(tbl_hpa);
    const slot_idx: u16 = @intCast(idx);
    inline for (0..MAX_PAGE_FRAMES) |f| {
        if (frame_idx == f) {
            arena.pages[f].write(slot_idx, val);
            return;
        }
    }
    unreachable;
}

pub fn tablePtePtrMut(tbl_hpa: usize, idx: usize) *u64 {
    ziguard.assert(
        idx < window.LEVEL_ENTRIES,
        "INV-MMU-002: table PTE index out of bounds",
    );
    const frame_idx = pageIndex(tbl_hpa);
    const slot_idx: u16 = @intCast(idx);
    inline for (0..MAX_PAGE_FRAMES) |f| {
        if (frame_idx == f) return arena.pages[f].ptrMut(slot_idx);
    }
    unreachable;
}

pub fn seedRootPte(root_hpa: usize, idx: usize, val: u64) void {
    writeRootPte(root_hpa, idx, val);
}

pub fn seedTablePte(tbl_hpa: usize, idx: usize, val: u64) void {
    writeTablePte(tbl_hpa, idx, val);
}

pub fn incLeafRef(hpa: usize) void {
    arena.leaf_ref_bumps +|= 1;
    arena.last_ref_hpa = hpa;
}

pub fn decLeafRef(hpa: usize) void {
    arena.leaf_ref_drops +|= 1;
    arena.last_ref_hpa = hpa;
}

fn buddyIdxChecked(addr: usize, ram_base: usize, total_pages: usize) usize {
    const idx = buddy.pageIndex(
        addr,
        ram_base,
        total_pages,
        window.PAGE_SIZE,
    );
    ziguard.assert(
        idx != null and idx.? < MAX_BUDDY_PAGES,
        "INV-MEM-009: buddy hook HPA out of pool bounds or misaligned",
    );
    return idx.?;
}

pub fn buddyAllocMeta(total_pages: usize) []buddy.PageDescriptor {
    ziguard.assert(
        total_pages <= MAX_BUDDY_PAGES,
        "INV-MEM-009: proof buddy pool exceeds MAX_BUDDY_PAGES",
    );
    buddy_state.meta = @splat(.{});
    return buddy_state.meta[0..total_pages];
}

pub fn buddyReadNext(addr: usize, ram_base: usize, total_pages: usize) ?usize {
    return buddy_state.nexts[buddyIdxChecked(addr, ram_base, total_pages)];
}

pub fn buddyWriteNext(
    addr: usize,
    next: ?usize,
    ram_base: usize,
    total_pages: usize,
) void {
    buddy_state.nexts[buddyIdxChecked(addr, ram_base, total_pages)] = next;
}

pub fn buddyZeroBlock(
    addr: usize,
    order: u8,
    ram_base: usize,
    total_pages: usize,
) void {
    const start = buddyIdxChecked(addr, ram_base, total_pages);
    const count = buddy.pagesForOrder(order);
    ziguard.assert(
        count > 0 and start + count <= total_pages and
            start + count <= MAX_BUDDY_PAGES,
        "INV-MEM-009: buddyZeroBlock range stays inside pool bounds",
    );
    inline for (0..MAX_BUDDY_PAGES) |i| {
        if (i >= start and i < start + count) {
            buddy_state.dirty[i] = 0;
        }
    }
    buddy_state.zero_calls +|= 1;
}

pub fn buddyOnRefUnderflow() void {
    buddy_state.underflows +|= 1;
}

pub const registerByteWindow = bytes.registerByteWindow;
pub const clearByteWindows = bytes.clearByteWindows;
pub const byteSlice = bytes.byteSlice;
pub const byteSliceConst = bytes.byteSliceConst;
