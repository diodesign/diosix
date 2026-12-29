// Formal verification proofs for ELF architecture detection, program-header
// table bounds, entry resolution, and PT_LOAD segment validation
// (`mmode-rootvm-boot`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const loader = hv.loader;
const physmem = hv.physmem;
const sv39x4 = hv.sv39x4;
const elf_spec = @import("interface").elf;

pub const diosix_proof_harness = true;
pub const panic = ziguard.panic;

pub export fn proof_loader_detect_arch_from_header() void {
    var hdr: [24]u8 = @splat(0);
    inline for (0..24) |i| hdr[i] = ziguard.any(u8);
    const len = ziguard.anyRange(usize, 0, 24);

    const magic_ok = len >= elf_spec.MIN_HEADER_LEN and
        hdr[0] == 0x7f and hdr[1] == 'E' and hdr[2] == 'L' and hdr[3] == 'F';
    const data_ok = magic_ok and hdr[elf_spec.EI_DATA] == elf_spec.DATA_LSB;
    const class = hdr[elf_spec.EI_CLASS];
    const machine = std.mem.readInt(
        u16,
        hdr[elf_spec.EHDR.MACHINE..][0..2],
        .little,
    );

    var ok_rv64 = false;
    var ok_rv32 = false;
    var ok_other = false;
    var err_hdr = false;
    var err_data = false;
    var err_cls = false;
    var err_mach = false;

    if (loader.Loader.detectArchFromHeader(hdr[0..len])) |arch| {
        ziguard.assert(
            magic_ok and data_ok,
            "INV-LDR-001: detectArchFromHeader requires ELF magic and LSB data",
        );
        switch (arch) {
            .riscv32 => {
                ok_rv32 = true;
                ziguard.assert(
                    machine == elf_spec.MACHINE_RISCV and
                        class == elf_spec.CLASS_32,
                    "INV-LDR-001: riscv32 returned iff RISC-V + ELFCLASS32",
                );
            },
            .riscv64 => {
                ok_rv64 = true;
                ziguard.assert(
                    machine == elf_spec.MACHINE_RISCV and
                        class == elf_spec.CLASS_64,
                    "INV-LDR-001: riscv64 returned iff RISC-V + ELFCLASS64",
                );
            },
            .aarch64 => {
                ok_other = true;
                ziguard.assert(
                    machine == elf_spec.MACHINE_AARCH64,
                    "INV-LDR-001: aarch64 returned iff EM_AARCH64",
                );
            },
            .x86_64 => {
                ok_other = true;
                ziguard.assert(
                    machine == elf_spec.MACHINE_X86_64,
                    "INV-LDR-001: x86_64 returned iff EM_X86_64",
                );
            },
        }
    } else |err| switch (err) {
        loader.LoaderError.InvalidElfHeader => {
            err_hdr = true;
            ziguard.assert(
                !magic_ok,
                "INV-LDR-001: InvalidElfHeader iff short buffer or bad magic",
            );
        },
        loader.LoaderError.UnsupportedElfData => {
            err_data = true;
            ziguard.assert(
                magic_ok and !data_ok,
                "INV-LDR-001: UnsupportedElfData iff non-little-endian",
            );
        },
        loader.LoaderError.UnsupportedElfClass => {
            err_cls = true;
            ziguard.assert(
                data_ok and machine == elf_spec.MACHINE_RISCV and
                    class != elf_spec.CLASS_32 and class != elf_spec.CLASS_64,
                "INV-LDR-001: UnsupportedElfClass iff invalid RISC-V class",
            );
        },
        loader.LoaderError.UnsupportedElfMachine => {
            err_mach = true;
            ziguard.assert(
                data_ok and machine != elf_spec.MACHINE_RISCV and
                    machine != elf_spec.MACHINE_AARCH64 and
                    machine != elf_spec.MACHINE_X86_64,
                "INV-LDR-001: UnsupportedElfMachine iff unknown e_machine",
            );
        },
        else => ziguard.assert(
            false,
            "INV-LDR-001: detectArchFromHeader returns only known errors",
        ),
    }

    ziguard.cover(ok_rv64);
    ziguard.cover(ok_rv32);
    ziguard.cover(ok_other);
    ziguard.cover(err_hdr);
    ziguard.cover(err_data);
    ziguard.cover(err_cls);
    ziguard.cover(err_mach);
}

pub export fn proof_loader_phdr_and_segment_validation() void {
    // 1. validatePhdrTable bounds & overflow checks.
    const ph_off = ziguard.any(u64);
    const ph_size = ziguard.any(u16);
    const ph_num = ziguard.any(u16);
    const is_32 = ziguard.any(bool);
    const min_sz: u16 = if (is_32)
        @intCast(elf_spec.ELF32_PHDR_SIZE)
    else
        @intCast(elf_spec.ELF64_PHDR_SIZE);
    const src_len = ziguard.any(usize);

    const tot = std.math.mul(u64, ph_num, ph_size) catch null;
    const end = if (tot) |t| std.math.add(u64, ph_off, t) catch null else null;
    const ph_tbl_ok = ph_num <= loader.MAX_PHNUM and
        (ph_num == 0 or
            (ph_size >= min_sz and ph_size <= elf_spec.ELF64_EHDR_SIZE)) and
        end != null and end.? <= src_len;

    var tbl_ok = false;
    if (loader.validatePhdrTable(
        ph_off,
        ph_size,
        ph_num,
        min_sz,
        src_len,
    )) |_| {
        tbl_ok = true;
        ziguard.assert(
            ph_tbl_ok,
            "INV-LDR-002: validatePhdrTable succeeds iff table fits in source",
        );
    } else |_| {
        ziguard.assert(
            !ph_tbl_ok,
            "INV-LDR-002: validatePhdrTable rejects bad count, size, or OOB",
        );
    }

    // 2. resolveEntryPoint underflow & overflow safety.
    const base_gpa = ziguard.any(usize);
    const entry_pt = ziguard.any(u64);
    const min_vaddr = ziguard.any(u64);
    const min_paddr = ziguard.any(u64);
    var ep_ok = false;
    if (loader.resolveEntryPoint(
        base_gpa,
        entry_pt,
        min_vaddr,
        min_paddr,
    )) |ep| {
        ep_ok = true;
        ziguard.assert(
            ep >= base_gpa and
                (entry_pt >= min_vaddr or entry_pt >= min_paddr),
            "INV-LDR-003: resolved entry point is >= base_gpa without wrap",
        );
    } else |_| {
        ziguard.assert(
            (entry_pt < min_vaddr and entry_pt < min_paddr) or
                (entry_pt >= min_vaddr and
                    (std.math.add(usize, base_gpa, entry_pt - min_vaddr) catch
                        null) == null) or
                (entry_pt < min_vaddr and entry_pt >= min_paddr and
                    (std.math.add(usize, base_gpa, entry_pt - min_paddr) catch
                        null) == null),
            "INV-LDR-003: resolveEntryPoint rejects only underflow/overflow",
        );
    }

    // 3. validateLoadSegment alignment, overflow, and GPA containment.
    const ph = loader.ProgramHeader{
        .p_type = elf_spec.PT_LOAD,
        .p_offset = ziguard.any(u64),
        .p_vaddr = ziguard.any(u64),
        .p_paddr = ziguard.any(u64),
        .p_filesz = ziguard.any(u64),
        .p_memsz = ziguard.any(u64),
    };
    const range_sz = ziguard.any(usize);
    const max_gpa_bound = ziguard.any(usize);
    var seg_ok = false;
    var seg_rej = false;
    if (loader.validateLoadSegment(
        ph,
        min_vaddr,
        src_len,
        base_gpa,
        range_sz,
        max_gpa_bound,
    )) |seg| {
        seg_ok = true;
        ziguard.assert(
            ph.p_memsz >= ph.p_filesz and ph.p_vaddr >= min_vaddr,
            "INV-LDR-004: validated PT_LOAD satisfies memsz >= filesz",
        );
        ziguard.assert(
            ph.p_filesz == 0 or (ph.p_offset <= src_len and
                ph.p_filesz <= src_len - ph.p_offset),
            "INV-LDR-004: validated PT_LOAD file range stays within source",
        );
        ziguard.assert(
            (seg.aligned_gpa % physmem.PageSize) == 0 and
                (seg.aligned_sz % physmem.PageSize) == 0 and
                seg.aligned_gpa <= seg.gpa and
                seg.gpa <= seg.seg_end and
                seg.seg_end <= seg.aligned_end,
            "INV-LDR-004: validated PT_LOAD is page-aligned and covered",
        );
        ziguard.assert(
            range_sz > 0 and seg.aligned_gpa >= base_gpa and
                seg.aligned_end <= max_gpa_bound and
                seg.aligned_end <= sv39x4.MAX_GPA,
            "INV-LDR-004: validated PT_LOAD stays inside guest GPA & Sv39x4",
        );
    } else |_| {
        seg_rej = true;
    }

    ziguard.cover(tbl_ok and ph_num > 0);
    ziguard.cover(!tbl_ok);
    ziguard.cover(ep_ok);
    ziguard.cover(!ep_ok);
    ziguard.cover(seg_ok and ph.p_filesz > 0);
    ziguard.cover(seg_ok and ph.p_memsz > ph.p_filesz);
    ziguard.cover(seg_rej);
}
