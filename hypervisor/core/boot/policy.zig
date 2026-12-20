// Root VM sizing policy, bootargs sanitization, and host peripheral discovery.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const dt = @import("../dt.zig");
const boot = @import("../boot.zig");
const physmem = @import("../physmem.zig");
const passthrough = @import("../passthrough.zig");

/// Computes Root VM RAM allocation from total host physical RAM.
pub fn computeRootVmRamBytes(total_host_ram_bytes: usize) usize {
    if (total_host_ram_bytes == 0) return boot.MIN_ROOT_VM_RAM_SIZE_BYTES;
    const align_2mb: usize = 2 * 1024 * 1024;
    if (total_host_ram_bytes < boot.MIN_HOST_RAM_SIZE_BYTES) {
        const half =
            std.mem.alignBackward(usize, total_host_ram_bytes / 2, align_2mb);
        const res: usize = @max(align_2mb, half);
        return res;
    }
    const scaled = std.mem.alignBackward(
        usize,
        total_host_ram_bytes / boot.ROOT_RAM_HOST_DIVISOR,
        align_2mb,
    );
    return std.math.clamp(
        scaled,
        boot.MIN_ROOT_VM_RAM_SIZE_BYTES,
        boot.MAX_ROOT_VM_RAM_SIZE_BYTES,
    );
}

/// Computes Root VM virtual CPU count from total discovered host CPUs.
pub fn computeRootVmVcpuCount(host_cpu_count: usize) usize {
    if (host_cpu_count == 0) return boot.MAX_ROOT_VM_VCPU_COUNT;
    return std.math.clamp(
        host_cpu_count,
        boot.MIN_ROOT_VM_VCPU_COUNT,
        boot.MAX_ROOT_VM_VCPU_COUNT,
    );
}

fn isForbiddenConsoleArg(tok: []const u8) bool {
    return std.mem.startsWith(u8, tok, "console=") or
        std.mem.eql(u8, tok, "earlycon") or
        std.mem.startsWith(u8, tok, "earlycon=");
}

/// Sanitizes host-supplied `/chosen/bootargs` by stripping control characters,
/// collapsing consecutive whitespace, dropping host console/earlycon flags,
/// and bounding length to `buf.len`.
pub fn sanitizeBootargs(buf: []u8, raw: []const u8) []const u8 {
    var out_len: usize = 0;
    var i: usize = 0;
    while (i < raw.len and out_len < buf.len) {
        while (i < raw.len and
            (std.ascii.isControl(raw[i]) or raw[i] == ' ')) : (i += 1)
        {}
        const start = i;
        while (i < raw.len and
            !std.ascii.isControl(raw[i]) and raw[i] != ' ') : (i += 1)
        {}
        if (i == start) break;
        const tok = raw[start..i];
        if (isForbiddenConsoleArg(tok)) continue;
        const need_space: usize = if (out_len > 0) 1 else 0;
        if (out_len + need_space >= buf.len) break;
        if (need_space > 0) {
            buf[out_len] = ' ';
            out_len += 1;
        }
        const take = @min(buf.len - out_len, tok.len);
        @memcpy(buf[out_len .. out_len + take], tok[0..take]);
        out_len += take;
        if (take < tok.len) break;
    }
    return buf[0..out_len];
}

fn isNodeEnabled(device_tree: *const dt.DeviceTree, path: []const u8) bool {
    const st_prop = device_tree.getProperty(path, "status") catch return true;
    const raw = st_prop.asText() catch return true;
    const st = std.mem.trim(u8, raw, " \t\r\n\x00");
    return std.mem.eql(u8, st, "okay") or std.mem.eql(u8, st, "ok");
}

fn resolveStdoutPath(
    device_tree: *const dt.DeviceTree,
    buf: *[128]u8,
) ?[]const u8 {
    const prop = device_tree.getProperty("/chosen", "stdout-path") catch
        return null;
    const raw = prop.asText() catch return null;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n\x00");
    const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse trimmed.len;
    var path = trimmed[0..colon];
    if (path.len == 0) return null;
    if (path[0] != '/') {
        const alias_p = device_tree.getProperty("/aliases", path) catch
            return null;
        const a_raw = alias_p.asText() catch return null;
        const a_trim = std.mem.trim(u8, a_raw, " \t\r\n\x00");
        const a_col = std.mem.indexOfScalar(u8, a_trim, ':') orelse a_trim.len;
        path = a_trim[0..a_col];
        if (path.len == 0 or path[0] != '/') return null;
    }
    if (path.len > buf.len) return null;
    @memcpy(buf[0..path.len], path);
    return buf[0..path.len];
}

fn hasNonEmptyCompat(compat_raw: []const u8) bool {
    var it = std.mem.splitScalar(u8, compat_raw, 0);
    while (it.next()) |elem| {
        if (elem.len > 0) return true;
    }
    return false;
}

fn compatListContains(compat_raw: []const u8, needle: []const u8) bool {
    var it = std.mem.splitScalar(u8, compat_raw, 0);
    while (it.next()) |elem| {
        if (elem.len == 0) continue;
        if (std.mem.indexOf(u8, elem, needle) != null) return true;
    }
    return false;
}

fn compatListContainsAny(
    compat_raw: []const u8,
    needles: []const []const u8,
) bool {
    var it = std.mem.splitScalar(u8, compat_raw, 0);
    while (it.next()) |elem| {
        if (elem.len == 0) continue;
        for (needles) |needle| {
            if (std.mem.indexOf(u8, elem, needle) != null) return true;
        }
    }
    return false;
}

fn applyUartNode(
    device_tree: *const dt.DeviceTree,
    path: []const u8,
    compat_raw: []const u8,
) !bool {
    const addr = (try device_tree.readAddress(path)) orelse return false;
    if (addr == 0) return false;
    riscv.uart_base = addr;
    if (compatListContains(compat_raw, "sifive,uart0")) {
        riscv.uart_is_sifive = true;
        riscv.uart_reg_shift = 0;
        riscv.uart_reg_io_width = 4;
    } else if (compatListContainsAny(
        compat_raw,
        &.{ "snps,dw-apb-uart", "mrvl,pxa-uart" },
    )) {
        riscv.uart_is_sifive = false;
        riscv.uart_reg_shift = 2;
        riscv.uart_reg_io_width = 4;
    } else {
        riscv.uart_is_sifive = false;
        riscv.uart_reg_shift = 0;
        riscv.uart_reg_io_width = 1;
    }
    if (device_tree.getProperty(path, "reg-shift")) |p| {
        if (p.asU32()) |shift| {
            if (shift <= 4) riscv.uart_reg_shift = @intCast(shift);
        } else |_| {}
    } else |_| {}
    if (device_tree.getProperty(path, "reg-io-width")) |p| {
        if (p.asU32()) |width| {
            if (width == 1 or width == 4) {
                riscv.uart_reg_io_width = @intCast(width);
            }
        } else |_| {}
    } else |_| {}
    return true;
}

fn readRegRange(
    device_tree: *const dt.DeviceTree,
    path: []const u8,
) ?struct { base: u64, size: u64 } {
    const reg_prop = device_tree.getProperty(path, "reg") catch return null;
    const data = reg_prop.data orelse return null;
    const parent = dt.getParent(device_tree.allocator, path) catch return null;
    defer device_tree.allocator.free(parent);
    const cells = device_tree.getAddressSizeCells(parent);
    const need = (cells.address + cells.size) * @sizeOf(u32);
    if (data.len < need) return null;
    const base = physmem.readCells(data, cells.address) catch return null;
    const size = physmem.readCells(
        data[cells.address * @sizeOf(u32) ..],
        cells.size,
    ) catch return null;
    if (size == 0) return null;
    return .{ .base = base, .size = size };
}

fn isCriticalForbiddenCompat(compat: []const u8) bool {
    const needles = [_][]const u8{
        "clint",
        "plic",
        "riscv,aplic",
        "riscv,imsics",
        "riscv,iommu",
        "riscv,iopmp",
        "pci-host-ecam",
        "pci-host-cam",
        "pcie",
        "tpm",
        "syscon",
        "sifive,test",
        "reboot",
        "poweroff",
        "watchdog",
        "wdt",
        "uart",
        "ns16550",
        "serial",
        "clock-controller",
        "reset-controller",
    };
    return compatListContainsAny(compat, &needles);
}

fn isStage2ExcludedCompat(compat: []const u8) bool {
    const needles = [_][]const u8{
        "riscv,iopmp",
        "syscon",
        "reboot",
        "poweroff",
        "watchdog",
        "wdt",
        "tpm",
    };
    return compatListContainsAny(compat, &needles);
}

fn isMemoryOrCpuNode(device_tree: *const dt.DeviceTree, path: []const u8) bool {
    if (std.mem.startsWith(u8, path, "/cpus") or
        std.mem.startsWith(u8, path, "/memory") or
        std.mem.startsWith(u8, path, "/reserved-memory"))
    {
        return true;
    }
    const prop = device_tree.getProperty(path, "device_type") catch
        return false;
    const raw = prop.asText() catch return false;
    const t = std.mem.trim(u8, raw, " \t\r\n\x00");
    return std.mem.eql(u8, t, "memory") or std.mem.eql(u8, t, "cpu");
}

fn registerPciMmioRanges(
    device_tree: *const dt.DeviceTree,
    path: []const u8,
) void {
    const prop = device_tree.getProperty(path, "ranges") catch return;
    const data = prop.data orelse return;
    const parent = dt.getParent(device_tree.allocator, path) catch return;
    defer device_tree.allocator.free(parent);
    const p_cells = device_tree.getAddressSizeCells(parent);
    const c_cells = device_tree.getAddressSizeCells(path);
    if (c_cells.address != 3 or p_cells.address == 0 or c_cells.size == 0) {
        return;
    }
    const stride = (3 + p_cells.address + c_cells.size) * @sizeOf(u32);
    var off: usize = 0;
    while (off + stride <= data.len) : (off += stride) {
        const flags = std.mem.readInt(u32, data[off..][0..4], .big);
        const space_code = (flags >> 24) & 3;
        if (space_code != 2 and space_code != 3) continue;
        const cpu_off = off + 3 * @sizeOf(u32);
        const sz_off = cpu_off + p_cells.address * @sizeOf(u32);
        const base = physmem.readCells(data[cpu_off..], p_cells.address) catch
            continue;
        const size = physmem.readCells(data[sz_off..], c_cells.size) catch
            continue;
        if (base != 0 and size != 0) {
            passthrough.registerAssignableMmio(base, size);
        }
    }
}

pub fn discoverHostPeripherals(device_tree: *const dt.DeviceTree) !void {
    defer passthrough.activateFdtAllowlist();

    var uart_found = false;
    var stdout_buf: [128]u8 = undefined;
    if (resolveStdoutPath(device_tree, &stdout_buf)) |sp| {
        if (isNodeEnabled(device_tree, sp)) {
            if (device_tree.getProperty(sp, "compatible")) |cp| {
                if (cp.data) |ct| {
                    uart_found = try applyUartNode(device_tree, sp, ct);
                }
            } else |_| {}
        }
    }

    var dt_it = device_tree.iter("/", boot.MAX_DT_DISCOVERY_DEPTH);
    while (dt_it.next()) |path| {
        if (!isNodeEnabled(device_tree, path)) continue;
        if (isMemoryOrCpuNode(device_tree, path)) continue;
        const compat_prop = device_tree.getProperty(path, "compatible") catch
            continue;
        const compat_raw = compat_prop.data orelse continue;
        if (!hasNonEmptyCompat(compat_raw)) continue;

        if (compatListContains(compat_raw, "riscv,iommu")) {
            if (readRegRange(device_tree, path)) |r| {
                riscv.iommu_base = @intCast(r.base);
                riscv.iommu_size = @intCast(r.size);
                passthrough.registerHardwareIommu(
                    @intCast(r.base),
                    @intCast(r.size),
                );
            }
            continue;
        }

        const is_crit = isCriticalForbiddenCompat(compat_raw);
        if (is_crit) {
            if (readRegRange(device_tree, path)) |r| {
                passthrough.registerHostForbiddenMmio(r.base, r.size);
                if (isStage2ExcludedCompat(compat_raw)) {
                    sv39x4.policy.addHostDeniedMmio(
                        @intCast(r.base),
                        @intCast(r.size),
                    );
                }
            }
            if (compatListContainsAny(
                compat_raw,
                &.{ "pci-host-ecam", "pci-host-cam", "pcie" },
            )) {
                registerPciMmioRanges(device_tree, path);
            }
        } else if (readRegRange(device_tree, path)) |r| {
            passthrough.registerAssignableMmio(r.base, r.size);
        }

        if (compatListContainsAny(compat_raw, &.{ "clint", "sifive,clint0" })) {
            if (readRegRange(device_tree, path)) |r| {
                riscv.clint_base = @intCast(r.base);
                riscv.clint_size = @intCast(r.size);
            } else if (try device_tree.readAddress(path)) |addr| {
                riscv.clint_base = addr;
            }
        } else if (!uart_found and compatListContainsAny(
            compat_raw,
            &.{
                "sifive,uart0",
                "snps,dw-apb-uart",
                "mrvl,pxa-uart",
                "ns16550a",
                "uart",
            },
        )) {
            uart_found = try applyUartNode(device_tree, path, compat_raw);
            if (uart_found) {
                if (readRegRange(device_tree, path)) |r| {
                    riscv.uart_size = @intCast(r.size);
                }
            }
        } else if (compatListContains(compat_raw, "sifive,test")) {
            if (readRegRange(device_tree, path)) |r| {
                riscv.test_device_base = @intCast(r.base);
                riscv.test_device_size = @intCast(r.size);
            } else if (try device_tree.readAddress(path)) |addr| {
                riscv.test_device_base = addr;
            }
        } else if (compatListContainsAny(
            compat_raw,
            &.{ "plic", "sifive,plic" },
        )) {
            if (readRegRange(device_tree, path)) |r| {
                riscv.plic_base = @intCast(r.base);
                riscv.plic_size = @intCast(r.size);
            } else if (try device_tree.readAddress(path)) |addr| {
                riscv.plic_base = addr;
            }
            passthrough.plic.parsePlicInterruptsExtended(device_tree, path);
        }
    }
}

test "boot policy RAM scaling, vCPU clamping, and bootargs sanitization" {
    _ = @import("tests.zig");
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const saved_u = riscv.uart_base;
    const saved_sh = riscv.uart_reg_shift;
    const saved_w = riscv.uart_reg_io_width;
    const saved_sf = riscv.uart_is_sifive;
    defer {
        riscv.uart_base = saved_u;
        riscv.uart_reg_shift = saved_sh;
        riscv.uart_reg_io_width = saved_w;
        riscv.uart_is_sifive = saved_sf;
        passthrough.resetForTest();
        sv39x4.policy.resetHostMmioDenylist();
    }

    const a = testing.allocator;
    const P = dt.DeviceTreeProperty;
    const t1 = try dt.DeviceTree.init(a);
    defer t1.deinit();
    try t1.editProperty("/soc", "#address-cells", try P.fromU32(a, 1));
    try t1.editProperty("/soc", "#size-cells", try P.fromU32(a, 1));
    try t1.editProperty(
        "/soc/uart@0",
        "compatible",
        try P.fromText(a, "ns16550a"),
    );
    try t1.editProperty("/soc/uart@0", "status", try P.fromText(a, "disabled"));
    try t1.editProperty(
        "/soc/uart@0",
        "reg",
        try P.fromMultiU32(a, &.{ 0x20000000, 0x100 }),
    );
    try t1.editProperty(
        "/soc/serial@10000000",
        "compatible",
        try P.fromText(a, "snps,dw-apb-uart"),
    );
    try t1.editProperty(
        "/soc/serial@10000000",
        "reg",
        try P.fromMultiU32(a, &.{ 0x10000000, 0x100 }),
    );
    try t1.editProperty(
        "/chosen",
        "stdout-path",
        try P.fromText(a, "/soc/serial@10000000:115200n8"),
    );
    try discoverHostPeripherals(t1);
    try testing.expectEqual(@as(?usize, 0x10000000), riscv.uart_base);
    try testing.expectEqual(@as(u3, 2), riscv.uart_reg_shift);
    try testing.expectEqual(@as(u8, 4), riscv.uart_reg_io_width);
    try testing.expect(!riscv.uart_is_sifive);

    const t2 = try dt.DeviceTree.init(a);
    defer t2.deinit();
    try t2.editProperty("/soc", "#address-cells", try P.fromU32(a, 1));
    try t2.editProperty(
        "/soc/serial@10010000",
        "compatible",
        try P.fromText(a, "sifive,uart0"),
    );
    try t2.editProperty(
        "/soc/serial@10010000",
        "reg",
        try P.fromMultiU32(a, &.{ 0x10010000, 0x100 }),
    );
    try t2.editProperty(
        "/aliases",
        "serial0",
        try P.fromText(a, "/soc/serial@10010000"),
    );
    try t2.editProperty(
        "/chosen",
        "stdout-path",
        try P.fromText(a, "serial0:115200"),
    );
    try discoverHostPeripherals(t2);
    try testing.expectEqual(@as(?usize, 0x10010000), riscv.uart_base);
    try testing.expect(riscv.uart_is_sifive);
    var buf: [32]u8 = undefined;
    const s1 = sanitizeBootargs(&buf, "  diosix.mode=dev\n\tdiosix.ui=gui  ");
    try testing.expectEqualStrings("diosix.mode=dev diosix.ui=gui", s1);
    const raw2 = "diosix.mode=live\x1b[2J  \x7fdiosix.ui=tui";
    const s2 = sanitizeBootargs(&buf, raw2);
    try testing.expectEqualStrings("diosix.mode=live [2J diosix.ui=t", s2);

    var sbuf: [64]u8 = undefined;
    const raw3 = "console=ttyS0,115200 earlycon earlycon=sbi diosix.mode=live";
    const s3 = sanitizeBootargs(&sbuf, raw3);
    try testing.expectEqualStrings("diosix.mode=live", s3);

    const mib: usize = 1024 * 1024;
    const gib: usize = 1024 * mib;
    try testing.expectEqual(128 * mib, computeRootVmRamBytes(512 * mib));
    try testing.expectEqual(256 * mib, computeRootVmRamBytes(1 * gib));
    try testing.expectEqual(384 * mib, computeRootVmRamBytes(1536 * mib));
    try testing.expectEqual(512 * mib, computeRootVmRamBytes(2 * gib));
    try testing.expectEqual(512 * mib, computeRootVmRamBytes(128 * gib));
    try testing.expectEqual(@as(usize, 4), computeRootVmVcpuCount(0));
    try testing.expectEqual(@as(usize, 1), computeRootVmVcpuCount(1));
    try testing.expectEqual(@as(usize, 2), computeRootVmVcpuCount(2));
    try testing.expectEqual(@as(usize, 4), computeRootVmVcpuCount(64));
    try testing.expect(isCriticalForbiddenCompat("jh7110-crg\x00syscon\x00"));
    try testing.expect(!isCriticalForbiddenCompat("foo,sys\x00con,bar\x00"));
}
