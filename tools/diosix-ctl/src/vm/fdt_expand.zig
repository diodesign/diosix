// Child VM FDT `/cpus/cpu@N` Node Expansion with Checked Arithmetic (DSX-087).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const fdt_guest = @import("fdt_guest.zig");
const fdt_patch = @import("fdt_patch.zig");

const FDT_MAGIC_BE = fdt_patch.FDT_MAGIC_BE;
const FDT_OFF_DT_STRUCT = fdt_patch.FDT_OFF_DT_STRUCT;
const FDT_OFF_DT_STRINGS = fdt_patch.FDT_OFF_DT_STRINGS;
const FDT_MIN_HEADER_SIZE = fdt_patch.FDT_MIN_HEADER_SIZE;
const FDT_ALIGN = fdt_patch.FDT_ALIGN;
const FDT_PROP_HEADER_SIZE = fdt_patch.FDT_PROP_HEADER_SIZE;
const FdtToken = fdt_patch.FdtToken;

fn readBeU32(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off .. off + 4][0..4], .big);
}

fn writeBeU32(buf: []u8, off: usize, val: u32) void {
    std.mem.writeInt(u32, buf[off .. off + 4][0..4], val, .big);
}

fn writeBeU64(buf: []u8, off: usize, val: u64) void {
    std.mem.writeInt(u64, buf[off .. off + 8][0..8], val, .big);
}

fn addChecked(a: usize, b: usize) ?usize {
    return std.math.add(usize, a, b) catch null;
}

fn addAlign4(a: usize, b: usize) ?usize {
    const sum = std.math.add(usize, a, b) catch return null;
    if (sum > std.math.maxInt(usize) - (FDT_ALIGN - 1)) return null;
    return std.mem.alignForward(usize, sum, FDT_ALIGN);
}

fn patchClonedCpuBody(
    body: []u8,
    dtb: []const u8,
    off_dt_strings: usize,
    cpu_idx: usize,
) void {
    var off: usize = 0;
    var depth: usize = 1;
    var ph_sub: u32 = 0;
    while (off + FDT_ALIGN <= body.len and depth > 0) {
        const tag = std.enums.fromInt(
            FdtToken,
            readBeU32(body, off),
        ) orelse break;
        off += FDT_ALIGN;
        switch (tag) {
            .begin_node => {
                while (off < body.len and body[off] != 0) : (off += 1) {}
                off = addAlign4(off, 1) orelse break;
                depth += 1;
            },
            .end_node => depth -= 1,
            .prop => {
                if (off + FDT_PROP_HEADER_SIZE > body.len) break;
                const plen: usize = readBeU32(body, off);
                const noff: usize = readBeU32(body, off + 4);
                off += FDT_PROP_HEADER_SIZE;
                const prop_end = addChecked(off, plen) orelse break;
                if (prop_end > body.len) break;
                if (addChecked(off_dt_strings, noff)) |spos| {
                    if (spos < dtb.len) {
                        const s = std.mem.sliceTo(dtb[spos..], 0);
                        if (depth == 1 and std.mem.eql(u8, s, "reg")) {
                            if (plen >= 8) {
                                writeBeU64(body, off, cpu_idx);
                            } else if (plen >= 4) {
                                writeBeU32(body, off, @truncate(cpu_idx));
                            }
                        } else if (plen == 4 and
                            (std.mem.eql(u8, s, "phandle") or
                                std.mem.eql(u8, s, "linux,phandle")))
                        {
                            const new_ph: u32 = 0x4000 +
                                @as(u32, @truncate(cpu_idx * 2)) + ph_sub;
                            writeBeU32(body, off, new_ph);
                            ph_sub += 1;
                        }
                    }
                }
                off = addAlign4(off, plen) orelse break;
            },
            .nop => {},
            .end => break,
        }
    }
}

/// Expands `/cpus/cpu@N` nodes in `dtb` when `vcpus` exceeds the number of
/// CPU nodes present in the host template FDT (up to 4096 vCPUs).
pub fn expandChildDtbCpuNodes(
    allocator: std.mem.Allocator,
    dtb: []const u8,
    vcpus: usize,
) ?[]u8 {
    if (dtb.len < FDT_MIN_HEADER_SIZE) return null;
    if (readBeU32(dtb, 0) != FDT_MAGIC_BE) return null;
    if (vcpus <= 1) return fdt_guest.ensureChosenRngSeed(allocator, dtb);
    const off_struct = readBeU32(dtb, FDT_OFF_DT_STRUCT);
    const off_strings = readBeU32(dtb, FDT_OFF_DT_STRINGS);
    if (off_struct >= dtb.len or off_strings >= dtb.len) return null;

    var off: usize = off_struct;
    var depth: usize = 0;
    var cpus_depth: usize = 0;
    var cpu0_body_start: usize = 0;
    var cpu0_end: usize = 0;
    var cpus_end_off: usize = 0;
    var existing_cpus: usize = 0;

    while (off + FDT_ALIGN <= dtb.len) {
        const tag_off = off;
        const tag = std.enums.fromInt(
            FdtToken,
            readBeU32(dtb, off),
        ) orelse break;
        off += FDT_ALIGN;
        switch (tag) {
            .begin_node => {
                const nstart = off;
                while (off < dtb.len and dtb[off] != 0) : (off += 1) {}
                const name = dtb[nstart..off];
                off = addAlign4(off, 1) orelse break;
                depth += 1;
                if (depth == 2 and std.mem.eql(u8, name, "cpus")) {
                    cpus_depth = depth;
                } else if (cpus_depth > 0 and depth == cpus_depth + 1 and
                    std.mem.startsWith(u8, name, "cpu@"))
                {
                    existing_cpus += 1;
                    const sub_end = fdt_patch.scanNopSubtree(dtb, off);
                    if (cpu0_end == 0) {
                        cpu0_body_start = off;
                        cpu0_end = sub_end;
                    }
                    off = sub_end;
                    depth -= 1;
                }
            },
            .end_node => {
                if (cpus_depth > 0 and depth == cpus_depth) {
                    cpus_end_off = tag_off;
                    cpus_depth = 0;
                }
                depth -|= 1;
            },
            .prop => {
                if (off + FDT_PROP_HEADER_SIZE > dtb.len) break;
                const plen: usize = readBeU32(dtb, off);
                const step = addChecked(FDT_PROP_HEADER_SIZE, plen) orelse
                    break;
                off = addAlign4(off, step) orelse break;
            },
            .nop => {},
            .end => break,
        }
    }

    const target_vcpus: usize = @min(vcpus, 4096);
    if (target_vcpus <= existing_cpus or cpu0_end <= cpu0_body_start or
        cpus_end_off == 0 or off_strings < cpus_end_off)
    {
        return fdt_guest.ensureChosenRngSeed(allocator, dtb);
    }

    const body_tpl = dtb[cpu0_body_start..cpu0_end];
    var extra = std.ArrayList(u8).empty;
    defer extra.deinit(allocator);

    for (existing_cpus..target_vcpus) |idx| {
        var hdr_buf: [20]u8 = @splat(0);
        writeBeU32(&hdr_buf, 0, @backingInt(FdtToken.begin_node));
        const name_s = std.fmt.bufPrint(
            hdr_buf[4..19],
            "cpu@{x}",
            .{idx},
        ) catch return null;
        const hdr_len = std.mem.alignForward(
            usize,
            4 + name_s.len + 1,
            FDT_ALIGN,
        );
        extra.appendSlice(allocator, hdr_buf[0..hdr_len]) catch return null;
        const bstart = extra.items.len;
        extra.appendSlice(allocator, body_tpl) catch return null;
        patchClonedCpuBody(extra.items[bstart..], dtb, off_strings, idx);
    }

    const add_len = std.math.cast(u32, extra.items.len) orelse return null;
    const new_len = addChecked(dtb.len, extra.items.len) orelse return null;
    const new_tot = std.math.add(u32, readBeU32(dtb, 4), add_len) catch
        return null;
    const new_str = std.math.add(u32, off_strings, add_len) catch return null;
    const new_stsz = if (new_len >= 40 and dtb.len >= 40)
        std.math.add(u32, readBeU32(dtb, 36), add_len) catch return null
    else
        0;
    const out = allocator.alloc(u8, new_len) catch return null;
    @memcpy(out[0..cpus_end_off], dtb[0..cpus_end_off]);
    @memcpy(out[cpus_end_off .. cpus_end_off + extra.items.len], extra.items);
    @memcpy(out[cpus_end_off + extra.items.len ..], dtb[cpus_end_off..]);
    writeBeU32(out, 4, new_tot);
    writeBeU32(out, FDT_OFF_DT_STRINGS, new_str);
    if (out.len >= 40 and dtb.len >= 40) writeBeU32(out, 36, new_stsz);
    defer allocator.free(out);
    // GAP-046: fail closed if /chosen/rng-seed injection fails.
    return fdt_guest.ensureChosenRngSeed(allocator, out);
}
