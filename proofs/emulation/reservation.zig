// Formal proofs for per-guest atomic LR/SC ReservationTable (INV-EMU-004).
//
// Proves `reservation.zig` static and dynamic hart reservation bounds,
// cache-line matching, single-use SC clearing, JIT write generation
// invalidation, pool exhaustion safety, `invalidate`, and `reset`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const emu = @import("emulation");
const res = emu.reservation;

pub const panic = ziguard.panic;

const SmallTable = res.ReservationTableCap(2, 2);

pub export fn proof_reservation_static_ops() void {
    var tbl = SmallTable{};

    // 1. Static hart LR/SC cache-line matching, zero-line rejection, and
    // single-use clearing across all static hart slots.
    const h_stat = ziguard.anyRange(usize, 0, SmallTable.STATIC_HARTS - 1);
    const p1 = ziguard.any(usize);
    const p2 = ziguard.any(usize);
    const line1 = p1 & ~res.CACHE_LINE_MASK;
    const line2 = p2 & ~res.CACHE_LINE_MASK;

    tbl.setReservation(h_stat, p1);
    const ok1 = tbl.checkAndClearReservation(h_stat, p2);
    ziguard.assert(
        ok1 == (line1 == line2 and line2 != 0),
        "INV-EMU-004: static SC succeeds iff same non-zero 64B cache line",
    );
    ziguard.assert(
        !tbl.checkAndClearReservation(h_stat, p1),
        "INV-EMU-004: static SC always clears reservation after check",
    );

    // 2. JIT write generation bump invalidates active static reservation.
    const p_gen = ziguard.any(usize);
    tbl.setReservation(h_stat, p_gen);
    tbl.bumpJitWriteGen();
    ziguard.assert(
        !tbl.checkAndClearReservation(h_stat, p_gen),
        "INV-EMU-004: bumpJitWriteGen invalidates active static reservation",
    );

    // 3. clearReservation on one static hart does not disturb another hart.
    const h_other = (h_stat + 1) % SmallTable.STATIC_HARTS;
    tbl.setReservation(h_stat, p1);
    tbl.setReservation(h_other, p2);
    tbl.clearReservation(h_stat);
    ziguard.assert(
        !tbl.checkAndClearReservation(h_stat, p1),
        "INV-EMU-004: clearReservation removes target static reservation",
    );
    const ok_other = tbl.checkAndClearReservation(h_other, p2);
    ziguard.assert(
        ok_other == (line2 != 0),
        "INV-EMU-004: clearReservation preserves sibling static hart",
    );

    ziguard.cover(ok1);
    ziguard.cover(!ok1 and line1 == 0);
    ziguard.cover(!ok1 and line1 != line2);
    ziguard.cover(ok_other);
}

pub export fn proof_reservation_dynamic_ops() void {
    var tbl = SmallTable{};

    // Two dynamic harts colliding in the same symbolic bucket remain isolated.
    const b = ziguard.anyRange(usize, 0, SmallTable.STATIC_HARTS - 1);
    const dyn_a = SmallTable.STATIC_HARTS + b;
    const dyn_b = (2 * SmallTable.STATIC_HARTS) + b;
    const pa = ziguard.any(usize);
    const pb = ziguard.any(usize);
    const line_a = pa & ~res.CACHE_LINE_MASK;
    const line_b = pb & ~res.CACHE_LINE_MASK;

    tbl.setReservation(dyn_a, pa);
    tbl.setReservation(dyn_b, pb);
    ziguard.assert(
        tbl.dynamic_pool_count == 2,
        "INV-EMU-004: two distinct dynamic harts allocate two pool nodes",
    );

    tbl.clearReservation(dyn_a);
    ziguard.assert(
        !tbl.checkAndClearReservation(dyn_a, pa),
        "INV-EMU-004: clearReservation clears target dynamic hart",
    );
    const ok_b = tbl.checkAndClearReservation(dyn_b, pb);
    ziguard.assert(
        ok_b == (line_b != 0),
        "INV-EMU-004: clearReservation preserves sibling dynamic hart",
    );

    // Pool exhaustion fails closed without out-of-bounds write.
    tbl.dynamic_pool_count = SmallTable.DYNAMIC_CAP;
    const dyn_overflow = (3 * SmallTable.STATIC_HARTS) + b;
    tbl.setReservation(dyn_overflow, pa);
    ziguard.assert(
        tbl.dynamic_pool_count == SmallTable.DYNAMIC_CAP,
        "INV-EMU-004: full dynamic pool never exceeds DYNAMIC_CAP",
    );
    ziguard.assert(
        !tbl.checkAndClearReservation(dyn_overflow, pa),
        "INV-EMU-004: unallocated dynamic hart fails SC cleanly",
    );

    ziguard.cover(ok_b and line_a != 0);
    ziguard.cover(!ok_b and line_b == 0);
}

pub export fn proof_reservation_invalidate_and_reset() void {
    var tbl = SmallTable{};

    const h_stat = ziguard.anyRange(usize, 0, SmallTable.STATIC_HARTS - 1);
    const b = ziguard.anyRange(usize, 0, SmallTable.STATIC_HARTS - 1);
    const h_dyn = SmallTable.STATIC_HARTS + b;

    const p_target = ziguard.any(usize);
    const p_other = ziguard.any(usize);
    const p_inv = ziguard.any(usize);
    const line_target = p_target & ~res.CACHE_LINE_MASK;
    const line_other = p_other & ~res.CACHE_LINE_MASK;
    const line_inv = p_inv & ~res.CACHE_LINE_MASK;

    tbl.setReservation(h_stat, p_target);
    tbl.setReservation(h_dyn, p_other);

    tbl.invalidate(p_inv);

    const stat_ok = tbl.checkAndClearReservation(h_stat, p_target);
    const dyn_ok = tbl.checkAndClearReservation(h_dyn, p_other);

    ziguard.assert(
        stat_ok == (line_target != 0 and line_target != line_inv),
        "INV-EMU-004: invalidate clears static hart iff cache lines match",
    );
    ziguard.assert(
        dyn_ok == (line_other != 0 and line_other != line_inv),
        "INV-EMU-004: invalidate clears dynamic hart iff cache lines match",
    );

    tbl.setReservation(h_stat, p_target);
    tbl.bumpJitWriteGen();
    tbl.reset();
    ziguard.assert(
        tbl.dynamic_pool_count == 0 and tbl.jit_write_gen.raw == 0,
        "INV-EMU-004: reset zeroes dynamic_pool_count and jit_write_gen",
    );
    ziguard.assert(
        !tbl.checkAndClearReservation(h_stat, p_target) and
            !tbl.checkAndClearReservation(h_dyn, p_other),
        "INV-EMU-004: reset clears all static and dynamic reservations",
    );

    ziguard.cover(line_target != 0 and line_target == line_inv and !stat_ok);
    ziguard.cover(line_target != 0 and line_target != line_inv and stat_ok);
    ziguard.cover(line_other != 0 and line_other == line_inv and !dyn_ok);
    ziguard.cover(line_other != 0 and line_other != line_inv and dyn_ok);
}
