// Unit tests for boot CPU initialization, DTB GPA bounds, and resource scaling.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const boot = @import("../../boot.zig");
const dt = @import("../../dt.zig");
const physmem = @import("../../physmem.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const elf_spec = @import("interface").elf;

const test_rootvm_data = blk: {
    var data: [elf_spec.ELF64_EHDR_SIZE]u8 = @splat(0);
    @memcpy(
        data[elf_spec.EHDR.IDENT .. elf_spec.EHDR.IDENT + elf_spec.MAGIC.len],
        elf_spec.MAGIC,
    );
    data[elf_spec.EI_CLASS] = elf_spec.CLASS_64;
    data[elf_spec.EI_DATA] = elf_spec.DATA_LSB;
    std.mem.writeInt(
        u16,
        data[elf_spec.EHDR.TYPE..][0..2],
        elf_spec.TYPE_EXEC,
        .little,
    );
    std.mem.writeInt(
        u16,
        data[elf_spec.EHDR.MACHINE..][0..2],
        elf_spec.MACHINE_RISCV,
        .little,
    );
    std.mem.writeInt(
        u64,
        data[elf_spec.EHDR.ENTRY..][0..8],
        boot.DEFAULT_GUEST_GPA_BASE,
        .little,
    );
    data[elf_spec.EHDR.PHOFF] = elf_spec.ELF64_EHDR_SIZE;
    data[elf_spec.EHDR.PHENTSIZE] = elf_spec.ELF64_PHDR_SIZE;
    data[elf_spec.EHDR.PHNUM] = 0;
    break :blk data;
};

test "boot CPU initialization, bootargs forwarding, and resource scaling" {
    const testing = std.testing;
    const allocator = testing.allocator;

    riscv.initMockHardware();

    const ram_size = 1024 * 1024;
    const fake_ram = try allocator.alloc(u8, ram_size);
    defer allocator.free(fake_ram);
    const ram_base = @intFromPtr(fake_ram.ptr);

    const P = dt.DeviceTreeProperty;
    const host_tree = try dt.DeviceTree.init(allocator);
    try host_tree.editProperty(
        "/",
        "#address-cells",
        try P.fromU32(allocator, 2),
    );
    try host_tree.editProperty("/", "#size-cells", try P.fromU32(allocator, 2));
    try host_tree.editProperty(
        "/memory@80000000",
        "device_type",
        try P.fromText(allocator, "memory"),
    );
    try host_tree.editProperty(
        "/memory@80000000",
        "reg",
        try P.fromMultiU64(allocator, &.{ ram_base, ram_size }),
    );
    const args_p =
        try P.fromText(allocator, "diosix.mode=dev diosix.ui=gui");
    try host_tree.editProperty("/chosen", "bootargs", args_p);
    const host_blob = try host_tree.toBlob();
    host_tree.deinit();
    defer allocator.free(host_blob);
    const test_rootvm_data_buf = try allocator.alloc(u8, 1024);
    defer allocator.free(test_rootvm_data_buf);
    @memcpy(test_rootvm_data_buf[0..test_rootvm_data.len], &test_rootvm_data);
    boot.test_rootvm_start = @intFromPtr(test_rootvm_data_buf.ptr);
    boot.test_rootvm_end = boot.test_rootvm_start + test_rootvm_data_buf.len;
    var phys_test = try physmem.initForTest(allocator, 1024);
    defer phys_test.deinit();
    try boot.bootCpuInit(allocator, host_blob.ptr);

    const system_ctx_guard = boot.system_ctx_locked.acquire();
    defer system_ctx_guard.release();
    const system_ctx_ptr = system_ctx_guard.get();

    try testing.expect(system_ctx_ptr.* != null);
    if (system_ctx_ptr.*) |ctx| {
        if (ctx.device_tree) |tree| {
            const p = try tree.getProperty("/chosen", "bootargs");
            const text = try p.asText();
            const has_con = std.mem.indexOf(u8, text, "console=hvc0") != null;
            const has_arg =
                std.mem.indexOf(u8, text, "diosix.mode=dev") != null;
            const has_ui = std.mem.indexOf(u8, text, "diosix.ui=") != null;
            try testing.expect(has_con and has_arg and !has_ui);
            tree.deinit();
        }
        if (ctx.root_vm) |g| g.deinit();
        allocator.destroy(ctx);
    }
    system_ctx_ptr.* = null;

    var buf: [48]u8 = undefined;
    const s1 = boot.sanitizeBootargs(
        &buf,
        "  diosix.mode=dev\n\tdiosix.ui=gui diosix.demo=cli  ",
    );
    try testing.expectEqualStrings("diosix.mode=dev diosix.demo=cli", s1);
    const raw2 = "diosix.mode=live\x1b[2J  \x7fdiosix.ui=tui";
    const s2 = boot.sanitizeBootargs(&buf, raw2);
    try testing.expectEqualStrings("diosix.mode=live", s2);

    const mib: usize = 1024 * 1024;
    const gib: usize = 1024 * mib;
    try testing.expectEqual(128 * mib, boot.computeRootVmRamBytes(512 * mib));
    try testing.expectEqual(256 * mib, boot.computeRootVmRamBytes(1 * gib));
    try testing.expectEqual(384 * mib, boot.computeRootVmRamBytes(1536 * mib));
    try testing.expectEqual(512 * mib, boot.computeRootVmRamBytes(2 * gib));
    try testing.expectEqual(512 * mib, boot.computeRootVmRamBytes(128 * gib));
    try testing.expectEqual(@as(usize, 4), boot.computeRootVmVcpuCount(0));
    try testing.expectEqual(@as(usize, 1), boot.computeRootVmVcpuCount(1));
    try testing.expectEqual(@as(usize, 2), boot.computeRootVmVcpuCount(2));
    try testing.expectEqual(@as(usize, 4), boot.computeRootVmVcpuCount(64));

    // Regression checks for computeGuestDtbGpa underflow/OOB guards.
    try testing.expectError(
        error.OutOfBoundsWrite,
        boot.computeGuestDtbGpa(.riscv64, 0x8000_0000, 512 * 1024, 4096),
    );
    try testing.expectError(
        error.OutOfBoundsWrite,
        boot.computeGuestDtbGpa(.riscv32, 0x8000_0000, 32 * mib, 4096),
    );
}
