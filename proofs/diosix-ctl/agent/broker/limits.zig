// Formal verification proofs for broker connection caps, emergency hold
// reservation, rate-limit windows, and unit termination counters.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const limits = ctl.agent.broker.limits;
const types = ctl.agent.broker.types;

pub const panic = ziguard.panic;

pub export fn proof_route_limits_well_formed() void {
    const routes = std.enums.values(types.BrokerRoute);
    const idx = ziguard.anyRange(usize, 0, routes.len - 1);
    const route = routes[idx];
    const lim = limits.limitsFor(route);

    ziguard.assert(
        lim.hdr_deadline_sec > 0 and lim.body_deadline_sec > 0,
        "INV-BRK-003: every broker route has positive framing deadlines",
    );
    ziguard.assert(
        lim.exec_timeout_ms > 0 and
            lim.client_timeout_sec * 1000 >= lim.exec_timeout_ms,
        "INV-BRK-003: client timeout covers server exec timeout",
    );
    ziguard.assert(
        lim.rate_per_min <= limits.RATE_MAX_BUCKETS,
        "INV-BRK-003: route rate limit fits within OpBucket capacity",
    );
    ziguard.assert(
        lim.max_body <= 256 * 1024,
        "INV-BRK-003: route max_body respects 256 KiB hard ceiling",
    );
    ziguard.assert(
        lim.min_gap_sec >= 0,
        "INV-BRK-003: route min_gap_sec is non-negative",
    );

    ziguard.cover(route == .@"/v1/healthz");
    ziguard.cover(route == .@"/v1/lifecycle/hold");
    ziguard.cover(lim.min_gap_sec > 0);
}

pub export fn proof_conn_pool_emergency_hold_and_caps() void {
    var pool = limits.ConnPool{
        .total_active = ziguard.anyRange(usize, 0, limits.MAX_TOTAL_CONNS),
        .normal_active = ziguard.anyRange(usize, 0, limits.MAX_NORMAL_CONNS),
        .reserved_hold_active = ziguard.anyRange(
            usize,
            0,
            limits.MAX_RESERVED_HOLD_CONNS,
        ),
        .inspect_active = ziguard.anyRange(
            usize,
            0,
            limits.MAX_CONCURRENT_INSPECT,
        ),
    };

    const op = ziguard.anyRange(u8, 0, 5);
    const is_hold = ziguard.any(bool);
    const normal_was_full = pool.normal_active == limits.MAX_NORMAL_CONNS;
    const hold_had_room =
        pool.reserved_hold_active < limits.MAX_RESERVED_HOLD_CONNS;

    var acquired_reserved = false;
    var denied_normal_full = false;
    var denied_total_full = false;

    switch (op) {
        0 => {
            const ok = pool.tryAcceptUnlocked();
            if (!ok) denied_total_full = true;
        },
        1 => pool.releaseAcceptedUnlocked(),
        2 => {
            const tier = pool.tryAcquireRouteUnlocked(is_hold);
            if (tier) |t| {
                if (t == .reserved_hold) {
                    acquired_reserved = true;
                    ziguard.assert(
                        is_hold,
                        "INV-BRK-003: non-hold route never takes reserved slot",
                    );
                }
            } else {
                if (!is_hold and normal_was_full) denied_normal_full = true;
                ziguard.assert(
                    normal_was_full and (!is_hold or !hold_had_room),
                    "INV-BRK-003: hold route succeeds whenever hold slot free",
                );
            }
        },
        3 => pool.releaseRouteUnlocked(
            if (is_hold) .reserved_hold else .normal,
        ),
        4 => _ = pool.tryAcquireInspectUnlocked(),
        else => pool.releaseInspectUnlocked(),
    }

    ziguard.assert(
        pool.total_active <= limits.MAX_TOTAL_CONNS,
        "INV-BRK-003: total_active never exceeds MAX_TOTAL_CONNS",
    );
    ziguard.assert(
        pool.normal_active <= limits.MAX_NORMAL_CONNS,
        "INV-BRK-003: normal_active never exceeds MAX_NORMAL_CONNS",
    );
    ziguard.assert(
        pool.reserved_hold_active <= limits.MAX_RESERVED_HOLD_CONNS,
        "INV-BRK-003: reserved_hold_active never exceeds emergency cap",
    );
    ziguard.assert(
        pool.inspect_active <= limits.MAX_CONCURRENT_INSPECT,
        "INV-BRK-003: inspect_active never exceeds MAX_CONCURRENT_INSPECT",
    );

    ziguard.cover(acquired_reserved and normal_was_full);
    ziguard.cover(denied_normal_full);
    ziguard.cover(denied_total_full);
    ziguard.cover(op == 1 and pool.total_active == 0);
}

pub export fn proof_rate_limiter_window_and_hold_isolation() void {
    var rl = limits.RateLimiter{};
    const t0: i64 = 1000;
    const t1 = ziguard.any(i64);

    // Saturate the spawn bucket (rate_per_min == 6) at t0.
    inline for (0..6) |_| {
        ziguard.assert(
            rl.allowAtUnlocked(.@"/v1/lifecycle/spawn", t0, false),
            "INV-BRK-003: spawn admits up to its 6/min cap",
        );
    }
    const spawn_7th = rl.allowAtUnlocked(.@"/v1/lifecycle/spawn", t0, false);
    ziguard.assert(
        !spawn_7th,
        "INV-BRK-003: spawn fails closed once per-minute cap is exhausted",
    );

    // Exhausting spawn NEVER starves emergency hold.
    const hold_ok = rl.allowAtUnlocked(.@"/v1/lifecycle/hold", t0, true);
    ziguard.assert(
        hold_ok,
        "INV-BRK-003: hold rate bucket is isolated from exhausted spawn",
    );

    // Arbitrary next timestamp t1 (including clock rollback or rollover)
    // never overflows or underflows and obeys window/cap semantics.
    const spawn_t1 = rl.allowAtUnlocked(.@"/v1/lifecycle/spawn", t1, false);
    if (t1 >= t0 and (t1 -| t0) < limits.RATE_WINDOW_SEC) {
        ziguard.assert(
            !spawn_t1,
            "INV-BRK-003: exhausted bucket stays closed inside 60s window",
        );
    } else {
        ziguard.assert(
            spawn_t1,
            "INV-BRK-003: bucket re-opens after window rollover or rollback",
        );
    }

    // Reconcile enforces min_gap_sec (2s) on consecutive calls.
    ziguard.assert(
        rl.allowAtUnlocked(.@"/v1/lifecycle/reconcile", t0, false),
        "INV-BRK-003: first reconcile succeeds",
    );
    const rec_next = rl.allowAtUnlocked(
        .@"/v1/lifecycle/reconcile",
        t0 + 1,
        false,
    );
    ziguard.assert(
        !rec_next,
        "INV-BRK-003: reconcile enforces 2-second minimum gap",
    );

    ziguard.cover(spawn_t1 and t1 > t0);
    ziguard.cover(spawn_t1 and t1 < t0);
    ziguard.cover(!spawn_t1);
}

pub export fn proof_unit_term_window_bounds() void {
    const t0: i64 = 1000;
    const t1 = ziguard.any(i64);
    const overlong: [65]u8 = @splat('u');
    const use_overlong = ziguard.any(bool);

    var c1: usize = 0;
    if (use_overlong) {
        var tw_bad = limits.UnitTermWindow{};
        tw_bad.record(&overlong, t0);
        c1 = tw_bad.recentCount(&overlong, t1);
        ziguard.assert(
            c1 == 0 and tw_bad.entry_count == 0,
            "INV-BRK-003: overlong unit ID is safely ignored without OOB",
        );
    } else {
        var tw = limits.UnitTermWindow{};
        tw.record("e", t0);
        c1 = tw.recentCount("e", t1);
        ziguard.assert(
            tw.entry_count <= limits.MAX_TRACKED_UNITS,
            "INV-BRK-003: tracked unit count bounded by MAX_TRACKED_UNITS",
        );
        ziguard.assert(
            c1 <= limits.MAX_UNIT_TERMS,
            "INV-BRK-003: recent termination count bounded by MAX_UNIT_TERMS",
        );
        if (t1 >= t0 and (t1 -| t0) < limits.TERM_WINDOW_SEC) {
            ziguard.assert(
                c1 == 1,
                "INV-BRK-003: termination within 600s window is counted",
            );
        } else {
            ziguard.assert(
                c1 == 0,
                "INV-BRK-003: expired or rolled-back termination is pruned",
            );
        }
    }

    ziguard.cover(use_overlong);
    ziguard.cover(!use_overlong and c1 == 1);
    ziguard.cover(!use_overlong and c1 == 0);
}
