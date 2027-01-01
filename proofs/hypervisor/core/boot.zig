// Formal verification proofs for boot CPU helpers, DTB GPA bounds, and Root
// VM quota calculations (`hypervisor/core/boot.zig` and
// `hypervisor/core/boot/init.zig`, INV-BOOT-001..002).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const boot = hv.boot;
const boot_init = hv.boot_init;
const dt = hv.dt;
const physmem = hv.physmem;
const guest = hv.guest;
const pcore = hv.pcore;
const sv39x4 = hv.sv39x4;
const sbi_iface = @import("interface").sbi;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_boot_helpers_and_bounds() void {
    // 1. Host timer frequency setter/getter and DTB resolver.
    const raw_hz = ziguard.any(u32);
    boot.setHostTimerFreqHz(raw_hz);
    const exp_hz: u32 = if (raw_hz > 0)
        raw_hz
    else
        sbi_iface.HOST_TIMER_FREQ_HZ;
    ziguard.assert(
        boot.getHostTimerFreqHz() == exp_hz,
        "INV-BOOT-001: setHostTimerFreqHz falls back to default on 0",
    );

    var hz_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &hz_bytes, raw_hz, .big);
    const add_prop = ziguard.any(bool);
    var props = [_]dt.PropertyEntry{.{
        .name = @constCast("timebase-frequency"),
        .value = .{ .data = &hz_bytes },
    }};
    var nodes = [_]dt.DeviceTreeNode{.{
        .path = @constCast("/cpus"),
        .props = &props,
        .prop_count = if (add_prop) 1 else 0,
    }};
    const tree = dt.DeviceTree{
        .nodes = &nodes,
        .node_count = 1,
        .node_capacity = 1,
        .boot_cpu_id = 0,
        .reserved_memory = &.{},
        .reserved_count = 0,
        .reserved_capacity = 0,
        .allocator = undefined,
    };
    const resolved_hz = boot_init.resolveHostTimerFreqHz(&tree);
    const want_resolved: u32 = if (add_prop and raw_hz > 0)
        raw_hz
    else
        sbi_iface.HOST_TIMER_FREQ_HZ;
    ziguard.assert(
        resolved_hz == want_resolved,
        "INV-BOOT-001: resolveHostTimerFreqHz rejects missing or zero freq",
    );

    // 2. selectRootVmGpaBase identity vs fallback at sv39x4.MAX_GPA.
    const hpa = ziguard.any(usize);
    const gpa = boot_init.selectRootVmGpaBase(hpa);
    if (hpa >= sv39x4.MAX_GPA) {
        ziguard.assert(
            gpa == boot.DEFAULT_GUEST_GPA_BASE,
            "INV-BOOT-001: HPA >= MAX_GPA falls back to DEFAULT_GUEST_GPA_BASE",
        );
    } else {
        ziguard.assert(
            gpa == hpa,
            "INV-BOOT-001: HPA < MAX_GPA identity-maps Root VM GPA",
        );
    }

    // 3. computeGuestDtbGpa bounds, underflow, and overflow safety.
    const arch: guest.TargetArch = if (ziguard.any(bool))
        .riscv32
    else
        .riscv64;
    const gpa_base = ziguard.any(usize);
    const ram_size = ziguard.any(usize);
    const dtb_len = ziguard.any(usize);
    const dtb_res = boot_init.computeGuestDtbGpa(
        arch,
        gpa_base,
        ram_size,
        dtb_len,
    );

    if (dtb_res) |dgpa| {
        ziguard.assert(
            dtb_len <= boot.GUEST_DTB_TAIL_RESERVE_BYTES,
            "INV-BOOT-002: DTB length bounded by tail reserve",
        );
        const end = std.math.add(usize, dgpa, dtb_len) catch {
            ziguard.assert(false, "INV-BOOT-002: DTB end must not overflow");
            unreachable;
        };
        const ram_end = std.math.add(usize, gpa_base, ram_size) catch null;
        ziguard.assert(
            dgpa >= gpa_base and (ram_end == null or end <= ram_end.?),
            "INV-BOOT-002: placed DTB lies strictly inside Root VM GPA range",
        );
        if (arch == .riscv32) {
            ziguard.assert(
                dgpa - gpa_base == boot.RV32_DTB_GPA_OFFSET,
                "INV-BOOT-002: RV32 DTB placed at RV32_DTB_GPA_OFFSET",
            );
        } else {
            ziguard.assert(
                dgpa - gpa_base == ram_size - boot.GUEST_DTB_TAIL_RESERVE_BYTES,
                "INV-BOOT-002: RV64 DTB placed at tail reserve offset",
            );
        }
    } else |_| {
        const too_big = dtb_len > boot.GUEST_DTB_TAIL_RESERVE_BYTES;
        const rv32_gpa = std.math.add(
            usize,
            gpa_base,
            boot.RV32_DTB_GPA_OFFSET,
        ) catch null;
        const rv32_end = if (rv32_gpa) |g|
            (std.math.add(usize, g, dtb_len) catch null)
        else
            null;
        const bad_rv32 = arch == .riscv32 and
            (ram_size < boot.RV32_DTB_GPA_OFFSET or
                dtb_len > ram_size - boot.RV32_DTB_GPA_OFFSET or
                rv32_end == null);
        const rv64_gpa = if (ram_size >= boot.GUEST_DTB_TAIL_RESERVE_BYTES)
            (std.math.add(
                usize,
                gpa_base,
                ram_size - boot.GUEST_DTB_TAIL_RESERVE_BYTES,
            ) catch null)
        else
            null;
        const rv64_end = if (rv64_gpa) |g|
            (std.math.add(usize, g, dtb_len) catch null)
        else
            null;
        const bad_rv64 = arch != .riscv32 and
            (ram_size < boot.GUEST_DTB_TAIL_RESERVE_BYTES or rv64_end == null);
        ziguard.assert(
            too_big or bad_rv32 or bad_rv64,
            "INV-BOOT-002: computeGuestDtbGpa fails iff out-of-bounds/overflow",
        );
    }

    // 4. configureRootQuotas saturating page arithmetic.
    var q: guest.QuotaSet = .{};
    const q_ram = ziguard.any(usize);
    const q_free = ziguard.any(usize);
    const q_cpus = ziguard.anyRange(usize, 1, pcore.TABLE_ROWS);
    boot_init.configureRootQuotas(&q, q_ram, q_free, q_cpus);
    const self_p = q_ram / physmem.PageSize;
    const free_p = q_free / physmem.PageSize;
    ziguard.assert(
        q.used_ram_pages == self_p and
            q.max_ram_pages == (self_p +| free_p) and
            q.max_ram_pages >= q.used_ram_pages and
            q.max_vcpus == sbi_iface.MAX_GUEST_VCPUS and
            q.used_vcpus == q_cpus and
            q.pcpu_quota_pct == 100 and
            q.delegated_pcpu_pct == 0,
        "INV-BOOT-002: configureRootQuotas enforces saturating page invariants",
    );

    ziguard.cover(raw_hz == 0 and !add_prop);
    ziguard.cover(raw_hz > 0 and add_prop);
    ziguard.cover(hpa >= sv39x4.MAX_GPA);
    ziguard.cover(arch == .riscv32 and ram_size >= boot.RV32_DTB_GPA_OFFSET and
        dtb_len <= boot.GUEST_DTB_TAIL_RESERVE_BYTES);
    ziguard.cover(
        arch == .riscv64 and ram_size < boot.GUEST_DTB_TAIL_RESERVE_BYTES,
    );
}
