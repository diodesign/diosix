// Diosix Freestanding S-Mode Guest Bootloader Shim Entry Point.
//
// Boots S/U-mode guest kernels (Linux, FreeBSD, OpenBSD, NetBSD, QNX, Haiku)
// from attached installer ISO media or local virtual disks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const interface = @import("interface");
pub const boot_loader = @import("loader.zig");

const bl = boot_loader;
const fdt = boot_loader.fdt;
const SBI_EXT_LEGACY_PUTCHAR: usize = interface.sbi.EXT.LEGACY_CONSOLE_PUTCHAR;
const SBI_EXT_DIOSIX: usize = interface.sbi.EXT.DIOSIX;
const SBI_DIOSIX_FUNC_YIELD: usize = interface.sbi.DIOSIX.YIELD;
const EFI_IMAGE_HANDLE_STUB: usize = 1;
const SHIM_LINK_BASE: usize = 0xe000_0000;
const SHIM_RAM_ALIGN_MASK: usize = 0x001f_ffff;
const DEFAULT_PAYLOAD_OFFSET: usize = 0x0040_0000;
const MIN_PAYLOAD_WINDOW_MARGIN: usize = 0x0010_0000;

const is_riscv_freestanding = (builtin.target.cpu.arch == .riscv64 and
    builtin.target.os.tag == .freestanding);

var efi_sys_table: boot_loader.EfiSystemTable64 = undefined;
var efi_boot_services: boot_loader.EfiBootServices64 = undefined;

comptime {
    if (is_riscv_freestanding) {
        asm (
            \\.section .text.entry, "ax"
            \\.global _start
            \\_start:
            \\    la sp, __stack_top
            \\    la t0, __bss_start
            \\    la t1, __bss_end
            \\1:
            \\    bgeu t0, t1, 2f
            \\    sd zero, 0(t0)
            \\    addi t0, t0, 8
            \\    j 1b
            \\2:
            \\    call shimMain
            \\3:
            \\    wfi
            \\    j 3b
        );
    }
}

fn sbiPutChar(ch: u8) void {
    if (is_riscv_freestanding) {
        _ = asm volatile ("ecall"
            : [ret] "={x10}" (-> usize),
            : [arg0] "{x10}" (@as(usize, ch)),
              [ext] "{x17}" (SBI_EXT_LEGACY_PUTCHAR),
            : .{ .memory = true });
    }
}

fn sbiPrint(msg: []const u8) void {
    for (msg) |ch| {
        sbiPutChar(ch);
    }
}

fn sbiYieldLoop() noreturn {
    if (is_riscv_freestanding) {
        while (true) {
            _ = asm volatile ("ecall"
                : [ret] "={x10}" (-> usize),
                : [func] "{x16}" (SBI_DIOSIX_FUNC_YIELD),
                  [ext] "{x17}" (SBI_EXT_DIOSIX),
                : .{ .memory = true });
            asm volatile ("wfi");
        }
    }
    unreachable;
}

fn handoffLoadedKernel(
    hart_id: usize,
    dtb_addr: usize,
    dest_base: usize,
    loaded: boot_loader.KernelLoadResult,
) noreturn {
    const entry_addr = dest_base + loaded.entry_offset;
    if (loaded.format == .pe32_plus_efi) {
        boot_loader.initMinimalEfiTables(&efi_sys_table, &efi_boot_services);
        jumpToGuestKernel(
            EFI_IMAGE_HANDLE_STUB,
            @intFromPtr(&efi_sys_table),
            entry_addr,
        );
    } else {
        jumpToGuestKernel(hart_id, dtb_addr, entry_addr);
    }
}

fn relocateSlice(ram_base: usize, s: []const u8) []const u8 {
    const raw_ptr = @intFromPtr(s.ptr);
    const offset = if (raw_ptr >= SHIM_LINK_BASE)
        raw_ptr - SHIM_LINK_BASE
    else
        raw_ptr & SHIM_RAM_ALIGN_MASK;
    const reloc_ptr: [*]const u8 = @ptrFromInt(ram_base + offset);
    return reloc_ptr[0..s.len];
}

fn sbiPrintReloc(ram_base: usize, msg: []const u8) void {
    sbiPrint(relocateSlice(ram_base, msg));
}

fn stageIsoInitrdIntoDtb(
    ram_base: usize,
    dtb_addr: usize,
    mem_range: ?boot_loader.fdt.MemoryRange,
    policy: boot_loader.fdt.BootIntegrityPolicy,
    payload_slice: []const u8,
    vol: boot_loader.IsoVolumeInfo,
    dest_slice: []u8,
    kernel_end_off: usize,
) void {
    // Align initrd past the guest kernel's 2 MiB PMD hugepage reservation so
    // Linux setup_bootmem never treats the initrd start as overlapping _end.
    const pmd_pad: usize = (SHIM_RAM_ALIGN_MASK + 1) + SHIM_RAM_ALIGN_MASK;
    const aligned_off = (kernel_end_off + pmd_pad) & ~SHIM_RAM_ALIGN_MASK;
    inline for (boot_loader.ISO_INITRD_CANDIDATES) |ipath_lit| {
        const ipath = relocateSlice(ram_base, ipath_lit);
        if (boot_loader.findIso9660Path(payload_slice, vol, ipath)) |ext| {
            const f_off = std.math.mul(
                usize,
                ext.extent_lba,
                boot_loader.ISO_SECTOR_SIZE,
            ) catch 0;
            const f_end = if (f_off > 0 or ext.extent_lba == 0)
                (std.math.add(usize, f_off, ext.data_length) catch 0)
            else
                0;
            if (f_end > f_off and f_end <= payload_slice.len) {
                const initrd_bytes = payload_slice[f_off..f_end];
                fdt.verifyInitrdIntegrity(initrd_bytes, policy) catch {
                    sbiPrintReloc(ram_base, "[diosix-shim] Bad initrd.\r\n");
                    sbiYieldLoop();
                };
                var start_gpa: u64 = @intFromPtr(initrd_bytes.ptr);
                if (aligned_off + initrd_bytes.len <= dest_slice.len) {
                    const dst = dest_slice[aligned_off..][0..initrd_bytes.len];
                    @memcpy(dst, initrd_bytes);
                    start_gpa = @intFromPtr(dst.ptr);
                }
                const end_gpa: u64 = start_gpa + initrd_bytes.len;
                const mem = mem_range orelse return;
                const hdr: *const [fdt.FDT_HEADER_SIZE]u8 =
                    @ptrFromInt(dtb_addr);
                const hdr_total = fdt.readValidTotalSize(hdr) orelse return;
                const dtb_span = fdt.computeBoundedDtbSpan(
                    dtb_addr,
                    hdr_total,
                    fdt.DTB_SLACK_BYTES,
                    mem,
                ) orelse return;
                const dtb_ptr: [*]u8 = @ptrFromInt(dtb_addr);
                _ = fdt.patchChosenInitrdBounded(
                    dtb_ptr[0..dtb_span],
                    dtb_addr,
                    start_gpa,
                    end_gpa,
                );
                return;
            }
        } else |_| {}
    }
}

fn verifyOrHalt(
    ram_base: usize,
    img_slice: []const u8,
    policy: fdt.BootIntegrityPolicy,
) void {
    fdt.verifyKernelIntegrity(img_slice, policy) catch {
        sbiPrintReloc(ram_base, "[diosix-shim] Kernel verify failed.\r\n");
        sbiYieldLoop();
    };
}

export fn shimMain(hart_id: usize, dtb_addr: usize) callconv(.c) noreturn {
    const pc = if (is_riscv_freestanding)
        asm ("auipc %[ret], 0"
            : [ret] "=r" (-> usize),
        )
    else
        SHIM_LINK_BASE;
    const ram_base = pc & ~SHIM_RAM_ALIGN_MASK;

    sbiPrintReloc(
        ram_base,
        "[diosix-shim] S-mode universal guest bootloader starting...\r\n",
    );

    if (is_riscv_freestanding and dtb_addr != 0) {
        const dtb_hdr: *const [fdt.FDT_HEADER_SIZE]u8 = @ptrFromInt(dtb_addr);
        const dtb_total = fdt.readValidTotalSize(dtb_hdr) orelse {
            sbiPrintReloc(ram_base, "[diosix-shim] Invalid DTB; halting.\r\n");
            sbiYieldLoop();
        };
        const dtb_ro: [*]const u8 = @ptrFromInt(dtb_addr);
        const dtb_slice = dtb_ro[0..dtb_total];
        const policy = fdt.parseBootIntegrityPolicy(dtb_slice);
        const mem_range = fdt.parseMemoryRange(dtb_slice);
        const safe_window =
            if (dtb_addr > ram_base) (dtb_addr - ram_base) else 0;

        const min_win = bl.SHIM_KERNEL_DEST_OFFSET + MIN_PAYLOAD_WINDOW_MARGIN;
        if (safe_window > min_win) {
            const hdr_ptr: [*]const u8 =
                @ptrFromInt(ram_base + bl.SHIM_HEADER_OFFSET);
            const magic = std.mem.readInt(
                u64,
                hdr_ptr[bl.SHIM_HDR_MAGIC_OFFSET..][0..8],
                .little,
            );
            const raw_off = std.mem.readInt(
                u64,
                hdr_ptr[bl.SHIM_HDR_PAYLOAD_OFF_OFFSET..][0..8],
                .little,
            );
            const raw_len = std.mem.readInt(
                u64,
                hdr_ptr[bl.SHIM_HDR_PAYLOAD_LEN_OFFSET..][0..8],
                .little,
            );

            var payload_off: usize = DEFAULT_PAYLOAD_OFFSET;
            var payload_len: usize = 0;

            if (magic == boot_loader.SHIM_HEADER_MAGIC) {
                const cast_off = std.math.cast(usize, raw_off) orelse 0;
                const cast_len = std.math.cast(usize, raw_len) orelse 0;
                if (cast_off > boot_loader.SHIM_KERNEL_DEST_OFFSET and
                    cast_off < safe_window)
                {
                    payload_off = cast_off;
                    payload_len = @min(cast_len, safe_window - cast_off);
                }
            } else if (safe_window > DEFAULT_PAYLOAD_OFFSET) {
                payload_off = DEFAULT_PAYLOAD_OFFSET;
                payload_len = safe_window - DEFAULT_PAYLOAD_OFFSET;
            }

            if (payload_len > 0 and
                payload_off > boot_loader.SHIM_KERNEL_DEST_OFFSET)
            {
                const payload_ptr: [*]const u8 =
                    @ptrFromInt(ram_base + payload_off);
                const payload_slice = payload_ptr[0..payload_len];
                const dest_max =
                    payload_off - boot_loader.SHIM_KERNEL_DEST_OFFSET;
                const dest_ptr: [*]u8 =
                    @ptrFromInt(ram_base + boot_loader.SHIM_KERNEL_DEST_OFFSET);
                const dest_slice = dest_ptr[0..dest_max];

                // 1. Check if an ISO9660 volume is staged in payload window.
                const fmt = boot_loader.detectStorageFormat(payload_slice);
                if (fmt == .iso9660) {
                    sbiPrintReloc(
                        ram_base,
                        "[diosix-shim] ISO9660 boot media detected.\r\n",
                    );
                    if (boot_loader.parseIso9660Volume(payload_slice)) |vol| {
                        inline for (
                            boot_loader.ISO_BOOT_CANDIDATES,
                        ) |cpath_lit| {
                            const cpath = relocateSlice(ram_base, cpath_lit);
                            if (boot_loader.findIso9660Path(
                                payload_slice,
                                vol,
                                cpath,
                            )) |ext| {
                                const file_off = std.math.mul(
                                    usize,
                                    ext.extent_lba,
                                    boot_loader.ISO_SECTOR_SIZE,
                                ) catch 0;
                                const file_end = if (file_off > 0 or
                                    ext.extent_lba == 0)
                                    (std.math.add(
                                        usize,
                                        file_off,
                                        ext.data_length,
                                    ) catch 0)
                                else
                                    0;
                                if (file_end > file_off and
                                    file_end <= payload_slice.len)
                                {
                                    const img_slice =
                                        payload_slice[file_off..file_end];
                                    verifyOrHalt(ram_base, img_slice, policy);
                                    if (boot_loader.loadKernelAuto(
                                        img_slice,
                                        dest_slice,
                                    )) |loaded| {
                                        stageIsoInitrdIntoDtb(
                                            ram_base,
                                            dtb_addr,
                                            mem_range,
                                            policy,
                                            payload_slice,
                                            vol,
                                            dest_slice,
                                            loaded.loaded_end_offset,
                                        );
                                        sbiPrintReloc(
                                            ram_base,
                                            "[diosix-shim] Booting kernel " ++
                                                "from ISO9660 volume...\r\n",
                                        );
                                        handoffLoadedKernel(
                                            hart_id,
                                            dtb_addr,
                                            @intFromPtr(dest_ptr),
                                            loaded,
                                        );
                                    } else |_| {}
                                }
                            } else |_| {}
                        }
                    } else |_| {}
                } else if (fmt != .unknown) {
                    const half = (dest_slice.len / 2) & ~@as(usize, 0xfff);
                    const scratch = if (half > 0) dest_slice[half..] else null;
                    if (boot_loader.fs.readBootKernelFromDisk(
                        payload_slice,
                        scratch,
                    )) |img_slice| {
                        verifyOrHalt(ram_base, img_slice, policy);
                        const in_scr = scratch != null and
                            @intFromPtr(img_slice.ptr) >=
                                @intFromPtr(scratch.?.ptr) and
                            @intFromPtr(img_slice.ptr) <
                                @intFromPtr(scratch.?.ptr) + scratch.?.len;
                        const dst = if (in_scr)
                            dest_slice[0..half]
                        else
                            dest_slice;
                        if (boot_loader.loadKernelAuto(
                            img_slice,
                            dst,
                        )) |loaded| {
                            sbiPrintReloc(
                                ram_base,
                                "[diosix-shim] Booting kernel from " ++
                                    "attached virtual disk...\r\n",
                            );
                            handoffLoadedKernel(
                                hart_id,
                                dtb_addr,
                                @intFromPtr(dst.ptr),
                                loaded,
                            );
                        } else |_| {}
                    }
                }

                // 2. Check if a verified kernel image is staged directly.
                if (boot_loader.detectKernelFormat(payload_slice) != .unknown or
                    boot_loader.gzip.isGzipArchive(payload_slice))
                {
                    verifyOrHalt(ram_base, payload_slice, policy);
                    if (boot_loader.loadKernelAuto(
                        payload_slice,
                        dest_slice,
                    )) |loaded| {
                        sbiPrintReloc(
                            ram_base,
                            "[diosix-shim] Direct guest kernel loaded; " ++
                                "jumping to S-mode entry.\r\n",
                        );
                        handoffLoadedKernel(
                            hart_id,
                            dtb_addr,
                            @intFromPtr(dest_ptr),
                            loaded,
                        );
                    } else |_| {}
                }
            }
        }
    }

    sbiPrintReloc(ram_base, "\n[diosix-guest] Nested VM online!\r\n");
    sbiYieldLoop();
}

fn jumpToGuestKernel(arg0: usize, arg1: usize, entry_addr: usize) noreturn {
    if (is_riscv_freestanding) {
        asm volatile (
            \\fence.i
            \\mv a0, %[a0_val]
            \\mv a1, %[a1_val]
            \\jr %[entry]
            :
            : [a0_val] "r" (arg0),
              [a1_val] "r" (arg1),
              [entry] "r" (entry_addr),
            : .{ .memory = true });
    }
    while (true) {}
}

fn testPut32(buf: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, buf[off..][0..4], v, .big);
}

test "fdt verified boot (SHA-384 + ML-DSA-87) and RAM-bounded DTB slack" {
    _ = boot_loader;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

    var buf: [640]u8 = @splat(0);
    const k_img = "SIGNED_RISCV_KERNEL_IMAGE";
    var k_dig: [fdt.SHA384_DIGEST_LEN]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(k_img, &k_dig, .{});
    const strs = "reg\x00diosix,kernel-sha384\x00";
    testPut32(&buf, 48, fdt.FDT_BEGIN_NODE);
    testPut32(&buf, 56, fdt.FDT_BEGIN_NODE);
    @memcpy(buf[60..75], "memory@80000000");
    testPut32(&buf, 76, fdt.FDT_PROP);
    testPut32(&buf, 80, 16);
    testPut32(&buf, 84, 0);
    std.mem.writeInt(u64, buf[88..96], 0x8000_0000, .big);
    std.mem.writeInt(u64, buf[96..104], 0x0400_0000, .big);
    testPut32(&buf, 104, fdt.FDT_END_NODE);
    testPut32(&buf, 108, fdt.FDT_BEGIN_NODE);
    @memcpy(buf[112..118], "chosen");
    testPut32(&buf, 120, fdt.FDT_PROP);
    testPut32(&buf, 124, fdt.SHA384_DIGEST_LEN);
    testPut32(&buf, 128, 4);
    @memcpy(buf[132..][0..fdt.SHA384_DIGEST_LEN], &k_dig);
    const o: usize = 132 + fdt.SHA384_DIGEST_LEN;
    testPut32(&buf, o, fdt.FDT_END_NODE);
    testPut32(&buf, o + 4, fdt.FDT_END_NODE);
    testPut32(&buf, o + 8, fdt.FDT_END);
    const s_off: usize = o + 12;
    @memcpy(buf[s_off..][0..strs.len], strs);
    const tot: u32 = @intCast(s_off + strs.len);
    testPut32(&buf, fdt.HDR_MAGIC, fdt.FDT_MAGIC);
    testPut32(&buf, fdt.HDR_TOTALSIZE, tot);
    testPut32(&buf, fdt.HDR_OFF_DT_STRUCT, 48);
    testPut32(&buf, fdt.HDR_OFF_DT_STRINGS, @intCast(s_off));
    testPut32(&buf, fdt.HDR_OFF_MEM_RSVMAP, 40);
    testPut32(&buf, fdt.HDR_SIZE_DT_STRUCT, @intCast(s_off - 48));
    testPut32(&buf, fdt.HDR_SIZE_DT_STRINGS, strs.len);

    try t.expectError(
        error.MissingKernelDigest,
        fdt.verifyKernelIntegrity(k_img, .{}),
    );
    try t.expectError(
        error.MissingInitrdDigest,
        fdt.verifyInitrdIntegrity("rd", .{}),
    );
    const pol = fdt.parseBootIntegrityPolicy(&buf);
    try fdt.verifyKernelIntegrity(k_img, pol);
    try t.expectError(
        error.KernelDigestMismatch,
        fdt.verifyKernelIntegrity("TAMPERED", pol),
    );
    const kp = try MLDSA87.KeyPair.generateDeterministic(@splat(0x42));
    var msg: [fdt.KERNEL_SIG_DOMAIN.len + fdt.SHA384_DIGEST_LEN]u8 = undefined;
    @memcpy(msg[0..fdt.KERNEL_SIG_DOMAIN.len], fdt.KERNEL_SIG_DOMAIN);
    @memcpy(msg[fdt.KERNEL_SIG_DOMAIN.len..], &k_dig);
    const pk_b = kp.public_key.toBytes();
    var sig_b = (try kp.sign(&msg, null)).toBytes();
    const sp: fdt.BootIntegrityPolicy = .{
        .kernel_pubkey = &pk_b,
        .kernel_sig = &sig_b,
    };
    try fdt.verifyKernelIntegrity(k_img, sp);
    sig_b[0] ^= 0x01;
    try t.expectError(
        error.KernelSignatureInvalid,
        fdt.verifyKernelIntegrity(k_img, sp),
    );
    const ram_end: usize = 0x8400_0000;
    const r0: u64 = 0x8100_0000;
    const r1: u64 = 0x8110_0000;
    try t.expect(!fdt.patchChosenInitrdBounded(&buf, ram_end - tot, r0, r1));
    try t.expect(fdt.patchChosenInitrdBounded(&buf, 0x83f0_0000, r0, r1));
    // Re-patching in place preserves totalsize.
    const sz_a = std.mem.readInt(u32, buf[fdt.HDR_TOTALSIZE..][0..4], .big);
    try t.expect(fdt.patchChosenInitrdBounded(&buf, 0x83f0_0000, r0, r1));
    const sz_b = std.mem.readInt(u32, buf[fdt.HDR_TOTALSIZE..][0..4], .big);
    try t.expectEqual(sz_a, sz_b);
}
