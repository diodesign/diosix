// Segregated static proof allocator for DTB binary serialization proofs
// (`proofs/hypervisor/core/dt/serialize.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const dt = hv.dt;
const dt_ser = hv.dt_serialize;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub const BW_CAP: usize = 256;

var bw_buf: [BW_CAP]u8 align(16) = undefined;
var out_buf: [BW_CAP]u8 align(16) = undefined;
var big_bw: [4096]u8 align(16) = undefined;
var big_refs: [6144]u8 align(16) = undefined;
var ref_wire: [96]u8 align(8) = undefined;
var ref_wire2: [96]u8 align(8) = undefined;
var ref_pool: [4][64]u8 align(8) = undefined;

pub const SerAlloc = struct {
    bw_live: bool = false,
    bw_used: bool = false,
    out_live: bool = false,
    out_len: usize = 0,
    big_bw_live: bool = false,
    big_refs_live: bool = false,
    ref_wire_live: [2]bool = .{ false, false },
    ref_wire_len: [2]usize = .{ 0, 0 },
    ref_live: [4]bool = @splat(false),
    ref_len: [4]usize = @splat(0),
    ref_next: usize = 0,
    live_count: usize = 0,
    alloc_calls: usize = 0,
    fail_at: ?usize = null,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    pub fn allocator(self: *SerAlloc) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn allocFn(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        _: usize,
    ) ?[*]u8 {
        const self: *SerAlloc = @ptrCast(@alignCast(ctx));
        const cid = self.alloc_calls;
        self.alloc_calls += 1;
        if (self.fail_at) |fa| {
            if (cid == fa) return null;
        }
        if (alignment == .@"1") {
            if (len == big_bw.len) {
                if (self.big_bw_live) return null;
                self.big_bw_live = true;
                self.live_count += 1;
                return &big_bw;
            }
            if (len == bw_buf.len and !self.bw_used) {
                self.bw_used = true;
                self.bw_live = true;
                self.live_count += 1;
                return &bw_buf;
            }
            if (len <= out_buf.len and !self.out_live) {
                self.out_live = true;
                self.out_len = len;
                self.live_count += 1;
                return &out_buf;
            }
            return null;
        }
        if (len == big_refs.len) {
            if (self.big_refs_live) return null;
            self.big_refs_live = true;
            self.live_count += 1;
            return &big_refs;
        }
        if (len > ref_pool[0].len and len <= ref_wire.len) {
            if (!self.ref_wire_live[0]) {
                self.ref_wire_live[0] = true;
                self.ref_wire_len[0] = len;
                self.live_count += 1;
                return &ref_wire;
            }
            if (!self.ref_wire_live[1]) {
                self.ref_wire_live[1] = true;
                self.ref_wire_len[1] = len;
                self.live_count += 1;
                return &ref_wire2;
            }
            return null;
        }
        if (len <= ref_pool[0].len and self.ref_next < 4) {
            const i = self.ref_next;
            self.ref_next += 1;
            self.ref_live[i] = true;
            self.ref_len[i] = len;
            self.live_count += 1;
            return &ref_pool[i];
        }
        return null;
    }

    fn resizeFn(
        _: *anyopaque,
        _: []u8,
        _: std.mem.Alignment,
        _: usize,
        _: usize,
    ) bool {
        return false;
    }

    fn remapFn(
        _: *anyopaque,
        _: []u8,
        _: std.mem.Alignment,
        _: usize,
        _: usize,
    ) ?[*]u8 {
        return null;
    }

    fn freeFn(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        _: usize,
    ) void {
        if (memory.len == 0) return;
        const self: *SerAlloc = @ptrCast(@alignCast(ctx));
        if (alignment == .@"1") {
            if (memory.ptr == @as([*]u8, &bw_buf)) {
                ziguard.assert(self.bw_live, "INV-DTS-002: bw_buf freed once");
                self.bw_live = false;
                self.live_count -= 1;
                return;
            }
            if (memory.ptr == @as([*]u8, &out_buf)) {
                ziguard.assert(
                    self.out_live and self.out_len == memory.len,
                    "INV-DTS-002: out_buf freed once with exact length",
                );
                self.out_live = false;
                self.live_count -= 1;
                return;
            }
            if (memory.ptr == @as([*]u8, &big_bw)) {
                ziguard.assert(self.big_bw_live, "INV-DTS-002: big_bw once");
                self.big_bw_live = false;
                self.live_count -= 1;
                return;
            }
            ziguard.assert(false, "INV-DTS-002: unknown byte buffer free");
            return;
        }
        if (memory.ptr == @as([*]u8, &big_refs)) {
            ziguard.assert(self.big_refs_live, "INV-DTS-002: big_refs once");
            self.big_refs_live = false;
            self.live_count -= 1;
            return;
        }
        if (memory.ptr == @as([*]u8, &ref_wire)) {
            ziguard.assert(
                self.ref_wire_live[0] and self.ref_wire_len[0] == memory.len,
                "INV-DTS-002: ref_wire freed once",
            );
            self.ref_wire_live[0] = false;
            self.live_count -= 1;
            return;
        }
        if (memory.ptr == @as([*]u8, &ref_wire2)) {
            ziguard.assert(
                self.ref_wire_live[1] and self.ref_wire_len[1] == memory.len,
                "INV-DTS-002: ref_wire2 freed once",
            );
            self.ref_wire_live[1] = false;
            self.live_count -= 1;
            return;
        }
        var ok = false;
        inline for (0..4) |i| {
            if (memory.ptr == @as([*]u8, &ref_pool[i])) {
                ziguard.assert(
                    self.ref_live[i] and self.ref_len[i] == memory.len,
                    "INV-DTS-002: ref array freed once with exact length",
                );
                self.ref_live[i] = false;
                self.live_count -= 1;
                ok = true;
            }
        }
        ziguard.assert(ok, "INV-DTS-002: unknown ref array free");
    }

    pub fn assertNoLeaks(self: *const SerAlloc) void {
        ziguard.assert(
            self.live_count == 0,
            "INV-DTS-002: all serializer slots freed with zero leaks",
        );
    }
};

fn checkSerOomSite(comptime fail_idx: usize) void {
    var sa = SerAlloc{};
    defer sa.assertNoLeaks();
    const alloc = sa.allocator();

    var p_two = [_]dt.PropertyEntry{
        .{ .name = @constCast("k0"), .value = dt.DeviceTreeProperty.empty },
        .{ .name = @constCast("k1"), .value = dt.DeviceTreeProperty.empty },
    };
    var nodes = [_]dt.DeviceTreeNode{.{
        .path = @constCast("/a"),
        .props = &p_two,
        .prop_count = 2,
    }};
    const tree = dt.DeviceTree{
        .nodes = &nodes,
        .node_count = 1,
        .node_capacity = 1,
        .boot_cpu_id = 0,
        .reserved_memory = &.{},
        .reserved_count = 0,
        .reserved_capacity = 0,
        .allocator = alloc,
    };
    sa.fail_at = fail_idx;
    const res = dt_ser.serializeToBlobWithCaps(&tree, BW_CAP, 1);
    sa.fail_at = null;
    const is_err = if (res) |slice| blk: {
        alloc.free(slice);
        break :blk false;
    } else |_| true;
    ziguard.assert(
        is_err,
        "INV-DTS-002: injected OOM fails cleanly with zero leaks",
    );
}

pub export fn proof_dt_serialize_oom_rollback() void {
    const fail_idx = ziguard.anyRange(u3, 0, 5);
    switch (fail_idx) {
        0 => checkSerOomSite(0),
        1 => checkSerOomSite(1),
        2 => checkSerOomSite(2),
        3 => checkSerOomSite(3),
        4 => checkSerOomSite(4),
        5 => checkSerOomSite(5),
        else => unreachable,
    }

    ziguard.cover(fail_idx == 0);
    ziguard.cover(fail_idx == 2);
    ziguard.cover(fail_idx == 4);
    ziguard.cover(fail_idx == 5);
}
