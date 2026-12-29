// Formal verification proofs for PLIC `interrupts-extended` parsing and
// asymmetric hart-to-context resolution (`mmode-device-passthrough`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const plic_fdt = @import("hv").passthrough_plic_fdt;

pub const panic = ziguard.panic;

fn writeBeU32(buf: []u8, off: usize, v: u32) void {
    buf[off + 0] = @truncate(v >> 24);
    buf[off + 1] = @truncate(v >> 16);
    buf[off + 2] = @truncate(v >> 8);
    buf[off + 3] = @truncate(v);
}

pub export fn proof_plic_context_map_and_parser() void {
    // 1. Default (non-FDT) resolveMContext is total and overflow-safe over all
    // usize hart IDs.
    const default_map = plic_fdt.PlicContextMap{};
    const hart = ziguard.any(usize);
    const def_ctx = default_map.resolveMContext(hart);
    const expected_def = std.math.cast(u32, hart *| 2);
    ziguard.assert(
        def_ctx == expected_def,
        "INV-PLC-001: fallback resolveMContext equals checked cast(hart *| 2)",
    );

    // 2. FDT-mapped resolveMContext bounds hart_id < MAX_PLIC_HARTS and treats
    // NO_PLIC_CTX sentinel as unmapped.
    var fdt_map = plic_fdt.PlicContextMap{ .has_fdt_map = true };
    const mapped_hart = ziguard.anyRange(usize, 0, plic_fdt.MAX_PLIC_HARTS - 1);
    const mapped_ctx = ziguard.any(u32);
    fdt_map.m_ctx_by_hart[mapped_hart] = mapped_ctx;
    const res_fdt = fdt_map.resolveMContext(hart);
    if (hart >= plic_fdt.MAX_PLIC_HARTS) {
        ziguard.assert(
            res_fdt == null,
            "INV-PLC-002: out-of-range hart ID resolves to null in FDT mode",
        );
    } else if (hart == mapped_hart and mapped_ctx != plic_fdt.NO_PLIC_CTX) {
        ziguard.assert(
            res_fdt == mapped_ctx,
            "INV-PLC-002: mapped hart resolves to its exact M-mode context",
        );
    } else {
        ziguard.assert(
            res_fdt == null,
            "INV-PLC-002: unmapped hart or NO_PLIC_CTX resolves to null",
        );
    }

    // 3. Pure `parseInterruptsExtendedBytes` over symbolic 3-tuple stream and
    // symbolic 2-hart phandle table (including out-of-range hart IDs).
    const h0 = ziguard.anyRange(usize, 0, plic_fdt.MAX_PLIC_HARTS);
    const h1 = ziguard.anyRange(usize, 0, plic_fdt.MAX_PLIC_HARTS);
    const ph_map = [_]plic_fdt.PhandleHart{
        .{ .phandle = 10, .hart_id = h0 },
        .{ .phandle = 11, .hart_id = h1 },
    };

    var data: [24]u8 = undefined;
    const p0 = ziguard.any(u32);
    const irq0 = ziguard.any(u32);
    const p1 = ziguard.any(u32);
    const irq1 = ziguard.any(u32);
    const p2 = ziguard.any(u32);
    const irq2 = ziguard.any(u32);
    writeBeU32(&data, 0, p0);
    writeBeU32(&data, 4, irq0);
    writeBeU32(&data, 8, p1);
    writeBeU32(&data, 12, irq1);
    writeBeU32(&data, 16, p2);
    writeBeU32(&data, 20, irq2);
    const len = ziguard.anyRange(usize, 0, 24);

    const parsed_opt = plic_fdt.parseInterruptsExtendedBytes(
        data[0..len],
        &ph_map,
    );
    if (len < 8) {
        ziguard.assert(
            parsed_opt == null,
            "INV-PLC-003: property shorter than 8 bytes returns null",
        );
    }
    if (parsed_opt) |parsed| {
        ziguard.assert(
            parsed.has_fdt_map,
            "INV-PLC-003: parsed PLIC context map always sets has_fdt_map",
        );
        const s_ctxs = parsed.sContexts();
        ziguard.assert(
            s_ctxs.len <= 3 and parsed.s_ctx_count <= plic_fdt.MAX_PLIC_S_CTXS,
            "INV-PLC-003: S-mode context count bounded by tuple count",
        );
        for (s_ctxs) |sc| {
            ziguard.assert(
                sc < 3,
                "INV-PLC-003: every S-mode context index is in tuple range",
            );
        }
        if (h0 < plic_fdt.MAX_PLIC_HARTS) {
            if (parsed.resolveMContext(h0)) |mc| {
                ziguard.assert(
                    mc < 3 and mc != plic_fdt.NO_PLIC_CTX,
                    "INV-PLC-003: resolved M-context lies in valid tuple range",
                );
            }
        }
    }

    // 4. Asymmetric FU740 layout regression check (hart 0 M-only, hart 1 M+S).
    var fu740: [24]u8 = undefined;
    writeBeU32(&fu740, 0, 10);
    writeBeU32(&fu740, 4, 11);
    writeBeU32(&fu740, 8, 11);
    writeBeU32(&fu740, 12, 11);
    writeBeU32(&fu740, 16, 11);
    writeBeU32(&fu740, 20, 9);
    const fu_ph = [_]plic_fdt.PhandleHart{
        .{ .phandle = 10, .hart_id = 0 },
        .{ .phandle = 11, .hart_id = 1 },
    };
    const fu_map = plic_fdt.parseInterruptsExtendedBytes(&fu740, &fu_ph).?;
    ziguard.assert(
        fu_map.resolveMContext(0) == 0 and fu_map.resolveMContext(1) == 1 and
            fu_map.resolveMContext(2) == null and
            fu_map.sContexts().len == 1 and fu_map.sContexts()[0] == 2,
        "INV-PLC-004: asymmetric FU740 M-only hart 0 + M/S hart 1 maps exactly",
    );

    ziguard.cover(def_ctx != null);
    ziguard.cover(def_ctx == null);
    ziguard.cover(res_fdt != null);
    ziguard.cover(res_fdt == null and hart >= plic_fdt.MAX_PLIC_HARTS);
    ziguard.cover(parsed_opt != null and parsed_opt.?.sContexts().len > 0);
    ziguard.cover(parsed_opt == null and len >= 8);
}
