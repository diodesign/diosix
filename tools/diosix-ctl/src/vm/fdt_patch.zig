// Child VM Flattened Device Tree (FDT) Sanitization & Patching.
//
// Strips host-only MMIO nodes, caps `/cpus` to the guest vCPU quota, and
// patches `/memory` `reg` to match the child VM's Stage-2 GPA and RAM size.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
const bootargs = @import("bootargs.zig");
const fdt_expand = @import("fdt_expand.zig");
const fdt_guest = @import("fdt_guest.zig");

pub const expandChildDtbCpuNodes = fdt_expand.expandChildDtbCpuNodes;

pub const FDT_MAGIC_BE: u32 = 0xd00dfeed;
pub const FDT_OFF_DT_STRUCT: usize = 8;
pub const FDT_OFF_DT_STRINGS: usize = 12;
pub const FDT_MIN_HEADER_SIZE: usize = 32;
pub const FDT_ALIGN: usize = 4;
pub const FDT_PROP_HEADER_SIZE: usize = 8;

pub const FdtToken = enum(u32) {
    begin_node = 1,
    end_node = 2,
    prop = 3,
    nop = 4,
    end = 9,
    _,
};

const HOST_FDT_PREFIXES = [_][]const u8{
    "pci@",    "pcie@",         "flash@",
    "fw-cfg@", "platform-bus@", "aliases",
    "cpu-map",
};

fn readBeU32(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off .. off + 4][0..4], .big);
}

fn writeBeU32(buf: []u8, off: usize, val: u32) void {
    std.mem.writeInt(u32, buf[off .. off + 4][0..4], val, .big);
}

fn writeBeU64(buf: []u8, off: usize, val: u64) void {
    std.mem.writeInt(u64, buf[off .. off + 8][0..8], val, .big);
}

fn addAlign4(a: usize, b: usize) ?usize {
    const sum = std.math.add(usize, a, b) catch return null;
    if (sum > std.math.maxInt(usize) - (FDT_ALIGN - 1)) return null;
    return std.mem.alignForward(usize, sum, FDT_ALIGN);
}

fn nopFdtRange(dtb: []u8, start_off: usize, end_off: usize) void {
    const limit = @min(end_off, dtb.len);
    var cur = start_off;
    const nop_val = @backingInt(FdtToken.nop);
    while (cur + FDT_ALIGN <= limit) : (cur += FDT_ALIGN) {
        writeBeU32(dtb, cur, nop_val);
    }
}

pub fn scanNopSubtree(dtb: []const u8, start_off: usize) usize {
    var depth: usize = 1;
    var scan_off = start_off;
    while (scan_off + FDT_ALIGN <= dtb.len and depth > 0) {
        const sub_tag: FdtToken = @fromBackingInt(
            @intCast(readBeU32(dtb, scan_off)),
        );
        scan_off += FDT_ALIGN;
        switch (sub_tag) {
            .begin_node => {
                while (scan_off < dtb.len and
                    dtb[scan_off] != 0) : (scan_off += 1)
                {}
                scan_off = std.mem.alignForward(usize, scan_off + 1, FDT_ALIGN);
                depth += 1;
            },
            .end_node => depth -= 1,
            .prop => {
                if (scan_off + FDT_PROP_HEADER_SIZE > dtb.len) break;
                const prop_len: usize = readBeU32(dtb, scan_off);
                const step = std.math.add(
                    usize,
                    FDT_PROP_HEADER_SIZE,
                    prop_len,
                ) catch break;
                scan_off = std.math.add(usize, scan_off, step) catch break;
                scan_off = std.mem.alignForward(usize, scan_off, FDT_ALIGN);
            },
            .nop => {},
            .end => break,
            _ => break,
        }
    }
    return @min(scan_off, dtb.len);
}

/// Reads the host FDT (`/sys/firmware/fdt`) or a custom `--dtb` file into a
/// writable anonymous mapping ready for `patchChildDtbWithExclusionsChecked`.
/// Fails closed (`error.DtbInjectionFailed`) if the DTB cannot be read or is
/// empty (GAP-046).
pub fn loadHostOrCustomDtb(dtb_path: ?[]const u8) ![]u8 {
    const data = if (dtb_path) |p|
        common.readBinaryFileNoFollow(p, common.MAX_DTB_FILE_SIZE) catch
            return error.DtbInjectionFailed
    else
        common.readBinaryFile(
            sysconfig.SYS_FIRMWARE_FDT_PATH,
            common.MAX_DTB_FILE_SIZE,
        ) catch return error.DtbInjectionFailed;
    if (data.len == 0) {
        common.unmapBinaryFile(data);
        return error.DtbInjectionFailed;
    }
    return data;
}

/// Patches a child DTB in place and returns `true` iff `/chosen/bootargs`
/// was found and safely replaced in place. Returns `false` if template
/// `bootargs` was missing or too short so callers MUST rebuild `/chosen`
/// via `fdt_guest.injectChosenProperties` (DSX-087).
pub fn patchChildDtbWithExclusionsChecked(
    dtb: []u8,
    base_gpa: u64,
    ram_bytes: u64,
    vcpus: usize,
    keep_prefixes: []const []const u8,
) bool {
    if (dtb.len < FDT_MIN_HEADER_SIZE) return false;
    if (readBeU32(dtb, 0) != FDT_MAGIC_BE) return false;

    const off_dt_struct = readBeU32(dtb, FDT_OFF_DT_STRUCT);
    const off_dt_strings = readBeU32(dtb, FDT_OFF_DT_STRINGS);
    if (off_dt_struct >= dtb.len or off_dt_strings >= dtb.len) return false;

    var offset: usize = off_dt_struct;
    var in_memory_node = false;
    var bootargs_patched = false;

    while (offset + FDT_ALIGN <= dtb.len) {
        const node_tag_offset = offset;
        const tag: FdtToken = @fromBackingInt(@intCast(readBeU32(dtb, offset)));
        offset += FDT_ALIGN;

        switch (tag) {
            .begin_node => {
                const name_start = offset;
                while (offset < dtb.len and dtb[offset] != 0) : (offset += 1) {}
                const name = dtb[name_start..offset];
                offset = std.mem.alignForward(usize, offset + 1, FDT_ALIGN);

                in_memory_node = std.mem.startsWith(u8, name, "memory@") or
                    std.mem.eql(u8, name, "memory");
                if (std.mem.startsWith(u8, name, "memory@") and
                    name.len == "memory@80000000".len)
                {
                    _ = std.fmt.bufPrint(
                        name[7..15],
                        "{x:0>8}",
                        .{@as(u32, @truncate(base_gpa))},
                    ) catch {};
                }

                var should_nop_node = false;
                for (HOST_FDT_PREFIXES) |prefix| {
                    if (std.mem.startsWith(u8, name, prefix) or
                        std.mem.eql(u8, name, prefix))
                    {
                        should_nop_node = true;
                        break;
                    }
                }
                if (should_nop_node) {
                    for (keep_prefixes) |kp| {
                        if (kp.len > 0 and (std.mem.startsWith(u8, name, kp) or
                            std.mem.eql(u8, name, kp)))
                        {
                            should_nop_node = false;
                            break;
                        }
                    }
                }
                if (!should_nop_node and std.mem.startsWith(u8, name, "cpu@")) {
                    const cpu_str = name[4..];
                    const cpu_idx = std.fmt.parseInt(usize, cpu_str, 16) catch
                        0;
                    if (cpu_idx >= vcpus) should_nop_node = true;
                }

                if (should_nop_node) {
                    const nop_end = scanNopSubtree(dtb, offset);
                    nopFdtRange(dtb, node_tag_offset, nop_end);
                    offset = nop_end;
                }
            },
            .end_node => in_memory_node = false,
            .prop => {
                if (offset + FDT_PROP_HEADER_SIZE > dtb.len) break;
                const prop_len: usize = readBeU32(dtb, offset);
                const name_off: usize = readBeU32(dtb, offset + 4);
                offset += FDT_PROP_HEADER_SIZE;

                const prop_end = std.math.add(usize, offset, prop_len) catch
                    break;
                if (prop_end > dtb.len) break;

                const str_pos = std.math.add(
                    usize,
                    off_dt_strings,
                    name_off,
                ) catch break;
                if (str_pos < dtb.len) {
                    const str_slice = dtb[str_pos..];
                    var str_len: usize = 0;
                    while (str_len < str_slice.len and
                        str_slice[str_len] != 0) : (str_len += 1)
                    {}
                    const prop_name = str_slice[0..str_len];

                    const DtbProperty = enum {
                        reg,
                        @"stdout-path",
                        bootargs,
                    };
                    if (std.meta.stringToEnum(DtbProperty, prop_name)) |prop| {
                        switch (prop) {
                            .reg => if (in_memory_node) {
                                if (prop_len >= 16) {
                                    writeBeU64(dtb, offset, base_gpa);
                                    writeBeU64(dtb, offset + 8, ram_bytes);
                                } else if (prop_len >= 8) {
                                    writeBeU32(
                                        dtb,
                                        offset,
                                        @truncate(base_gpa),
                                    );
                                    writeBeU32(
                                        dtb,
                                        offset + 4,
                                        @truncate(ram_bytes),
                                    );
                                }
                            },
                            .@"stdout-path" => {
                                const end_aligned = std.mem.alignForward(
                                    usize,
                                    prop_end,
                                    FDT_ALIGN,
                                );
                                nopFdtRange(dtb, node_tag_offset, end_aligned);
                            },
                            .bootargs => {
                                var args_buf: [256]u8 = undefined;
                                const child_args = std.fmt.bufPrint(
                                    &args_buf,
                                    bootargs.DEFAULT_ELF_CONSOLE ++
                                        " rootfstype=ramfs cma=0M no4lvl " ++
                                        "maxcpus={d} " ++
                                        bootargs.ELF_BOOTARGS_TAIL,
                                    .{@max(@as(usize, 1), vcpus)},
                                ) catch
                                    bootargs.DEFAULT_ELF_CONSOLE ++
                                        " rootfstype=ramfs cma=0M no4lvl";
                                if (prop_len > child_args.len) {
                                    const prop_slice =
                                        dtb[offset .. offset + prop_len];
                                    @memset(prop_slice, 0);
                                    @memcpy(
                                        prop_slice[0..child_args.len],
                                        child_args,
                                    );
                                    bootargs_patched = true;
                                }
                            },
                        }
                    }
                }

                offset = addAlign4(prop_end, 0) orelse break;
            },
            .nop => {},
            .end => break,
            _ => break,
        }
    }
    return bootargs_patched;
}

test "vm/fdt_patch: patchChildDtbWithExclusionsChecked & loadHostOrCustomDtb" {
    std.testing.refAllDecls(@This());
    _ = fdt_expand;
    _ = fdt_guest;
    const malformed_dtb_len: usize = 64;
    var bad_dtb: [malformed_dtb_len]u8 = @splat(0);
    try std.testing.expect(
        !patchChildDtbWithExclusionsChecked(
            &bad_dtb,
            0x8000_0000,
            0x1000_0000,
            1,
            &.{},
        ),
    );

    writeBeU32(&bad_dtb, 0, FDT_MAGIC_BE);
    writeBeU32(&bad_dtb, 8, 32);
    writeBeU32(&bad_dtb, 12, 48);
    writeBeU32(&bad_dtb, 32, @backingInt(FdtToken.prop));
    writeBeU32(&bad_dtb, 36, 0xffff_ffff);
    try std.testing.expect(
        !patchChildDtbWithExclusionsChecked(
            &bad_dtb,
            0x8000_0000,
            0x1000_0000,
            1,
            &.{},
        ),
    );

    // GAP-046: missing custom DTB fails closed instead of returning empty.
    try std.testing.expectError(
        error.DtbInjectionFailed,
        loadHostOrCustomDtb("/tmp/diosix-nonexistent-dtb-file.dtb"),
    );

    // Minimal valid FDT with `pci@30000000` node to test `keep_prefixes`.
    const min_fdt = [_]u8{
        0xd0, 0x0d, 0xfe, 0xed, 0x00, 0x00, 0x00, 0x60,
        0x00, 0x00, 0x00, 0x38, 0x00, 0x00, 0x00, 0x54,
        0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x11,
        0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28,
        0,    0,    0,    0,    0,    0,    0,    0,
        0,    0,    0,    0,    0,    0,    0,    0,
        0x00, 0x00, 0x00, 0x01, 'p',  'c',  'i',  '@',
        '3',  '0',  '0',  '0',  '0',  '0',  '0',  '0',
        0,    0,    0,    0,    0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x09, 0,    0,    0,    0,
        0,    0,    0,    0,    0,    0,    0,    0,
    };
    var kept = min_fdt;
    _ = patchChildDtbWithExclusionsChecked(
        &kept,
        0x8000_0000,
        0x1000_0000,
        1,
        &.{"pci@"},
    );
    try std.testing.expectEqual(@as(u32, 1), readBeU32(&kept, 56));
    var stripped = min_fdt;
    try std.testing.expect(
        !patchChildDtbWithExclusionsChecked(
            &stripped,
            0x8000_0000,
            0x1000_0000,
            1,
            &.{},
        ),
    );
    try std.testing.expectEqual(@as(u32, 4), readBeU32(&stripped, 56));
    // DSX-087: expandChildDtbCpuNodes handles 0xffff_ffff property len safely.
    try std.testing.expect(
        expandChildDtbCpuNodes(std.testing.allocator, &bad_dtb, 4) == null,
    );
}
