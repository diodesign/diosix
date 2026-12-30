// Formal verification proofs for guest ELF/PE/shim loader and FDT patching.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const api = ctl.api;
const loader = ctl.loader;
const pe = loader.pe;
const fdt_patch = loader.fdt_patch;

pub const panic = ziguard.panic;

pub export fn proof_vm_shim_payload_offset() void {
    const ram_bytes = ziguard.any(usize);
    const dtb_offset = ziguard.any(usize);
    const payload_len = ziguard.any(usize);

    if (pe.computeShimPayloadOffset(ram_bytes, dtb_offset, payload_len)) |opt| {
        if (opt) |off| {
            ziguard.assert(
                payload_len > 0 and
                    dtb_offset > 0x0080_0000 and
                    pe.SHIM_HEADER_OFFSET + 24 <= ram_bytes,
                "INV-VML-004: non-null shim offset requires non-empty payload",
            );
            ziguard.assert(
                off >= 0x0040_0000 and
                    (off & (pe.PAGE_ALIGN - 1)) == 0 and
                    off < dtb_offset and
                    payload_len <= dtb_offset - off and
                    dtb_offset - off - payload_len >= pe.PAGE_ALIGN,
                "INV-VML-004: shim payload aligned >=4MiB before DTB guard",
            );
            var hdr: [24]u8 = @splat(0);
            pe.writeShimHeader(&hdr, off, payload_len);
            ziguard.assert(
                std.mem.readInt(u64, hdr[0..8], .little) ==
                    pe.SHIM_HEADER_MAGIC and
                    std.mem.readInt(u64, hdr[8..16], .little) == off and
                    std.mem.readInt(u64, hdr[16..24], .little) == payload_len,
                "INV-VML-004: writeShimHeader encodes exact LE magic/off/len",
            );
        } else {
            ziguard.assert(
                payload_len == 0,
                "INV-VML-004: computeShimPayloadOffset returns null iff len=0",
            );
        }
    } else |_| {
        ziguard.assert(
            payload_len > 0,
            "INV-VML-004: zero-length payload never fails with error",
        );
    }

    ziguard.cover(payload_len == 0);
    ziguard.cover(
        ram_bytes == 0x0200_0000 and dtb_offset == 0x01d0_0000 and
            payload_len == 0x0010_0000,
    );
    ziguard.cover(
        ram_bytes == 0x0200_0000 and dtb_offset == 0x01d0_0000 and
            payload_len > std.math.maxInt(usize) - pe.PAGE_ALIGN,
    );
    ziguard.cover(dtb_offset <= 0x0080_0000 and payload_len == 4096);
}

pub export fn proof_vm_loader_elf_and_pe_headers() void {
    var eh: [loader.ELF64_EHDR_SIZE]u8 = @splat(0);
    const bad_magic = ziguard.any(bool);
    const cls = ziguard.any(u8);
    const endian = ziguard.any(u8);
    const mach = ziguard.any(u16);
    if (!bad_magic) {
        eh[0] = 0x7f;
        eh[1] = 'E';
        eh[2] = 'L';
        eh[3] = 'F';
    }
    eh[loader.ELF_EI_CLASS_OFFSET] = cls;
    eh[loader.ELF_EI_DATA_OFFSET] = endian;
    std.mem.writeInt(
        u16,
        eh[loader.ELF_E_MACHINE_OFFSET..][0..2],
        mach,
        .little,
    );

    const detected = loader.detectElfArch(&eh);
    if (detected) |arch| {
        ziguard.assert(
            !bad_magic and endian == loader.ELFDATA2LSB,
            "INV-VML-005: detectElfArch requires ELF magic & little-endian",
        );
        switch (arch) {
            .riscv32 => ziguard.assert(
                cls == loader.ELFCLASS32 and mach == loader.EM_RISCV,
                "INV-VML-005: riscv32 iff ELFCLASS32 + EM_RISCV",
            ),
            .riscv64 => ziguard.assert(
                cls == loader.ELFCLASS64 and mach == loader.EM_RISCV,
                "INV-VML-005: riscv64 iff ELFCLASS64 + EM_RISCV",
            ),
            .aarch64 => ziguard.assert(
                cls == loader.ELFCLASS64 and mach == loader.EM_AARCH64,
                "INV-VML-005: aarch64 iff ELFCLASS64 + EM_AARCH64",
            ),
            .x86_64 => ziguard.assert(
                cls == loader.ELFCLASS64 and mach == loader.EM_X86_64,
                "INV-VML-005: x86_64 iff ELFCLASS64 + EM_X86_64",
            ),
        }
    } else {
        const valid_rv = !bad_magic and endian == loader.ELFDATA2LSB and
            mach == loader.EM_RISCV and
            (cls == loader.ELFCLASS32 or cls == loader.ELFCLASS64);
        ziguard.assert(
            !valid_rv,
            "INV-VML-005: valid LE RISC-V ELF32/64 always detected",
        );
    }

    var pe_buf: [128]u8 = @splat(0);
    const mz_ok = ziguard.any(bool);
    const pe_off = ziguard.any(u32);
    const sig_ok = ziguard.any(bool);
    const opt_ok = ziguard.any(bool);
    if (mz_ok) {
        std.mem.writeInt(u16, pe_buf[0..2], pe.MZ_SIGNATURE, .little);
    }
    std.mem.writeInt(
        u32,
        pe_buf[pe.PE_LFA_NEW_OFFSET..][0..4],
        pe_off,
        .little,
    );
    if (pe_off <= 128 - (4 + pe.COFF_HEADER_SIZE + 2)) {
        const off_u: usize = @intCast(pe_off);
        if (sig_ok) {
            std.mem.writeInt(
                u32,
                pe_buf[off_u..][0..4],
                pe.PE_SIGNATURE,
                .little,
            );
        }
        if (opt_ok) {
            std.mem.writeInt(
                u16,
                pe_buf[off_u + 4 + pe.COFF_HEADER_SIZE ..][0..2],
                pe.PE32_PLUS_MAGIC,
                .little,
            );
        }
    }
    const is_pe = pe.isPe32PlusEfi(&pe_buf);
    if (is_pe) {
        ziguard.assert(
            mz_ok and pe_off <= 128 - (4 + pe.COFF_HEADER_SIZE + 2) and
                sig_ok and opt_ok,
            "INV-VML-005: isPe32PlusEfi accepts iff MZ + in-bounds PE32+",
        );
        ziguard.assert(
            pe.requiresShimBoot("kernel.bin", &pe_buf),
            "INV-VML-005: PE32+ EFI payloads always route through guest-shim",
        );
    }

    var flat: [pe.RISCV_IMAGE_HEADER_SIZE]u8 = @splat(0);
    const use_m2 = ziguard.any(bool);
    if (use_m2) {
        std.mem.writeInt(
            u32,
            flat[pe.RISCV_IMAGE_MAGIC2_POS..][0..4],
            pe.RISCV_IMAGE_MAGIC2,
            .little,
        );
    }
    ziguard.assert(
        pe.isRiscvFlatImage(&flat) == use_m2,
        "INV-VML-005: flat RISC-V Image magic detection is exact",
    );
    ziguard.assert(
        pe.requiresShimBoot("Image", &flat) == !use_m2,
        "INV-VML-005: flat RISC-V Image boots directly without shim",
    );
    ziguard.assert(
        pe.requiresShimBoot("disk.iso", &flat),
        "INV-VML-005: .iso extension always requires guest-shim boot",
    );

    ziguard.cover(detected != null and detected.? == .riscv64);
    ziguard.cover(detected != null and detected.? == .riscv32);
    ziguard.cover(detected == null and endian == 2);
    ziguard.cover(is_pe and pe_off == 64);
    ziguard.cover(!is_pe and pe_off > 0xffff_ff00);
}

pub export fn proof_vm_fdt_patch_safety() void {
    // Verify FDT subtree scanner (`scanNopSubtree`) with symbolic tokens,
    // nested nodes, and arbitrary u32 property lengths (including 0xffffffff).
    var buf: [32]u8 = @splat(0);
    const mode = ziguard.anyRange(u8, 0, 4);
    const sym_plen = ziguard.any(u32);
    const sym_tok = ziguard.any(u32);

    switch (mode) {
        0 => {
            // Simple empty node: END_NODE at offset 0 -> returns 4.
            std.mem.writeInt(
                u32,
                buf[0..4],
                @backingInt(fdt_patch.FdtToken.end_node),
                .big,
            );
        },
        1 => {
            // Nested child node: BEGIN_NODE "a\0\0\0", END_NODE, END_NODE.
            std.mem.writeInt(
                u32,
                buf[0..4],
                @backingInt(fdt_patch.FdtToken.begin_node),
                .big,
            );
            buf[4] = 'a';
            std.mem.writeInt(
                u32,
                buf[8..12],
                @backingInt(fdt_patch.FdtToken.end_node),
                .big,
            );
            std.mem.writeInt(
                u32,
                buf[12..16],
                @backingInt(fdt_patch.FdtToken.end_node),
                .big,
            );
        },
        2 => {
            // PROP token with fully symbolic u32 length + trailing END_NODE.
            std.mem.writeInt(
                u32,
                buf[0..4],
                @backingInt(fdt_patch.FdtToken.prop),
                .big,
            );
            std.mem.writeInt(u32, buf[4..8], sym_plen, .big);
            std.mem.writeInt(
                u32,
                buf[16..20],
                @backingInt(fdt_patch.FdtToken.end_node),
                .big,
            );
        },
        3 => {
            // NOP followed by END_NODE.
            std.mem.writeInt(
                u32,
                buf[0..4],
                @backingInt(fdt_patch.FdtToken.nop),
                .big,
            );
            std.mem.writeInt(
                u32,
                buf[4..8],
                @backingInt(fdt_patch.FdtToken.end_node),
                .big,
            );
        },
        else => {
            // Arbitrary symbolic token word exercising std.enums.fromInt.
            std.mem.writeInt(u32, buf[0..4], sym_tok, .big);
            std.mem.writeInt(
                u32,
                buf[4..8],
                @backingInt(fdt_patch.FdtToken.end_node),
                .big,
            );
        },
    }

    const end_off = fdt_patch.scanNopSubtree(&buf, 0);
    ziguard.assert(
        end_off <= buf.len,
        "INV-VML-006: scanNopSubtree never returns offset past dtb.len",
    );
    switch (mode) {
        0 => ziguard.assert(
            end_off == 4,
            "INV-VML-006: immediate END_NODE advances exactly 4 bytes",
        ),
        1 => ziguard.assert(
            end_off == 16,
            "INV-VML-006: nested BEGIN_NODE/END_NODE matches outer depth",
        ),
        2 => {
            if (sym_plen == 4) {
                ziguard.assert(
                    end_off == 20,
                    "INV-VML-006: 4-byte PROP skips header+payload to END_NODE",
                );
            } else if (sym_plen > buf.len) {
                ziguard.assert(
                    end_off <= buf.len,
                    "INV-VML-006: huge/overflowing PROP length terminates safe",
                );
            }
        },
        3 => ziguard.assert(
            end_off == 8,
            "INV-VML-006: NOP skipped cleanly before END_NODE",
        ),
        else => {
            if (std.enums.fromInt(fdt_patch.FdtToken, sym_tok) == null) {
                ziguard.assert(
                    end_off == 0,
                    "INV-VML-006: unknown FDT token halts scan via fromInt",
                );
            }
        },
    }

    ziguard.cover(mode == 0);
    ziguard.cover(mode == 1);
    ziguard.cover(mode == 2 and sym_plen == 4);
    ziguard.cover(mode == 2 and sym_plen == 0xffff_ffff);
    ziguard.cover(
        mode == 4 and std.enums.fromInt(fdt_patch.FdtToken, sym_tok) == null,
    );
}
