// Formal verification proofs for swarm stake fencing, staleness, & rate limits.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const swarm = ctl.swarm;
const enroll = swarm.enroll;
const protocol = swarm.protocol;
const fencing = protocol.fencing;
const limit = swarm.server.limit;

pub const panic = ziguard.panic;

pub export fn proof_swarm_stake_clamp_invariants() void {
    const eligible = ziguard.any(u64);
    const approved = ziguard.any(u64);
    const rejected = ziguard.any(u64);
    const max_cap = ziguard.any(u64);

    const cl = fencing.clampPeerStake(eligible, approved, rejected, max_cap);
    const eff_cap: u64 = if (max_cap > 0)
        max_cap
    else
        fencing.DEFAULT_MAX_HOST_STAKE_PAGES;

    ziguard.assert(
        cl.eligible <= eff_cap and cl.eligible <= eligible,
        "INV-SWM-001: clamped eligible stake never exceeds cap or reported",
    );
    ziguard.assert(
        cl.approved <= cl.eligible and cl.approved <= approved,
        "INV-SWM-001: clamped approved stake never exceeds eligible or raw",
    );
    ziguard.assert(
        cl.rejected <= cl.eligible - cl.approved and cl.rejected <= rejected,
        "INV-SWM-001: clamped rejected stake fits remaining eligible budget",
    );
    ziguard.assert(
        @as(u128, cl.approved) + @as(u128, cl.rejected) <=
            @as(u128, cl.eligible),
        "INV-SWM-001: approved + rejected never exceeds clamped eligible",
    );

    // Idempotence: re-clamping an already-clamped stake tuple is a no-op.
    const cl2 = fencing.clampPeerStake(
        cl.eligible,
        cl.approved,
        cl.rejected,
        max_cap,
    );
    ziguard.assert(
        cl2.eligible == cl.eligible and
            cl2.approved == cl.approved and
            cl2.rejected == cl.rejected,
        "INV-SWM-001: clampPeerStake is strictly idempotent",
    );

    ziguard.cover(max_cap == 0 and eligible > eff_cap);
    ziguard.cover(max_cap > 0 and eligible > max_cap);
    ziguard.cover(max_cap > 0 and eligible <= max_cap and approved < eligible);
    ziguard.cover(approved +| rejected > cl.eligible and cl.rejected > 0);
}

pub export fn proof_swarm_peer_staleness_and_freshness() void {
    const local_ts = ziguard.any(i64);
    const last_ts = ziguard.any(i64);
    const now_ts = ziguard.any(i64);

    const rec = protocol.SwarmPeerRecord{
        .last_seen_ts = last_ts,
        .local_seen_ts = local_ts,
    };
    const stale = protocol.isPeerStale(rec, now_ts);
    const seen = if (local_ts != 0) local_ts else last_ts;
    const w: i128 = protocol.PEER_STALE_WINDOW_SEC;
    if (seen < 0) {
        ziguard.assert(
            stale,
            "INV-SWM-002: negative peer timestamp is always stale",
        );
    } else {
        const diff = @as(i128, now_ts) - @as(i128, seen);
        ziguard.assert(
            stale == (diff > w),
            "INV-SWM-002: peer staleness matches exact 120s window",
        );
    }

    // isPeerTimestampFresh must handle arbitrary i64 without signed overflow.
    const fresh = enroll.isPeerTimestampFresh(last_ts, now_ts);
    if (last_ts <= 0) {
        ziguard.assert(
            !fresh,
            "INV-SWM-003: non-positive peer timestamp is never fresh",
        );
    } else {
        const delta = @as(i128, now_ts) - @as(i128, last_ts);
        ziguard.assert(
            fresh == (delta >= -w and delta <= w),
            "INV-SWM-003: peer freshness exact within +/-120s with no overflow",
        );
    }

    ziguard.cover(local_ts != 0 and stale);
    ziguard.cover(local_ts == 0 and !stale and seen >= 0);
    ziguard.cover(last_ts > 0 and fresh);
    ziguard.cover(last_ts > 0 and !fresh and now_ts < 0);
    ziguard.cover(last_ts <= 0);
}

pub export fn proof_swarm_rate_limiter_isolation() void {
    var lim = limit.BoundedSwarmLimiter(2){};
    const ip_a = ziguard.any(u32);
    const ip_b = ziguard.any(u32);
    const ip_c = ziguard.any(u32);
    // ASSUME(precondition): Non-zero IPv4 values mark occupied limiter slots.
    ziguard.assume(ip_a != 0 and ip_b != 0 and ip_c != 0);
    // ASSUME(precondition): Distinct client IPs isolate per-IP eviction checks.
    ziguard.assume(ip_a != ip_b and ip_a != ip_c and ip_b != ip_c);

    const t0 = ziguard.any(i64);
    const now_ms = ziguard.any(i64);
    const win_ms: i64 = limit.RATE_WINDOW_SEC * 1000;

    const a_active = ziguard.anyRange(u16, 0, limit.MAX_CONNS_PER_IP);
    const a_reqs = ziguard.anyRange(u16, 0, limit.MAX_REQS_PER_IP_WINDOW);
    const b_active = ziguard.anyRange(u16, 0, 1);
    const b_reqs = ziguard.anyRange(u16, 0, limit.MAX_REQS_PER_IP_WINDOW);
    const total_before = ziguard.anyRange(
        usize,
        @as(usize, a_active) + @as(usize, b_active),
        limit.MAX_CONCURRENT_WORKERS,
    );

    lim.total_active = total_before;
    lim.slots[0] = .{
        .ip_be = ip_a,
        .window_start_ms = t0,
        .req_count = a_reqs,
        .active_conns = a_active,
    };
    lim.slots[1] = .{
        .ip_be = ip_b,
        .window_start_ms = t0,
        .req_count = b_reqs,
        .active_conns = b_active,
    };

    const pick = ziguard.anyRange(u8, 0, 1);
    const target_ip = if (pick == 0) ip_a else ip_c;
    const expired = now_ms < t0 or (now_ms -| t0) >= win_ms;

    const ok = lim.tryAcquireAtLocked(target_ip, now_ms);
    if (total_before >= limit.MAX_CONCURRENT_WORKERS) {
        ziguard.assert(
            !ok and lim.total_active == total_before,
            "INV-SWM-004: global worker cap fails closed without mutation",
        );
    } else if (pick == 0) {
        const eff_reqs: u16 = if (expired) 0 else a_reqs;
        const should_ok = a_active < limit.MAX_CONNS_PER_IP and
            eff_reqs < limit.MAX_REQS_PER_IP_WINDOW;
        ziguard.assert(
            ok == should_ok,
            "INV-SWM-004: per-IP conn/window caps enforced uniformly",
        );
        if (ok) {
            ziguard.assert(
                lim.slots[0].active_conns == a_active + 1 and
                    lim.slots[0].req_count == eff_reqs + 1 and
                    lim.total_active == total_before + 1,
                "INV-SWM-004: acquire increments active, req_count, & total",
            );
            lim.releaseLocked(ip_a);
            ziguard.assert(
                lim.slots[0].active_conns == a_active and
                    lim.total_active == total_before,
                "INV-SWM-004: release restores active_conns & total_active",
            );
        }
    } else {
        const can_evict = expired and (a_active == 0 or b_active == 0);
        ziguard.assert(
            ok == can_evict,
            "INV-SWM-004: full table never evicts active or unexpired slots",
        );
        if (ok) {
            ziguard.assert(
                lim.total_active == total_before + 1,
                "INV-SWM-004: reclaimed slot increments total_active by 1",
            );
            lim.releaseLocked(ip_c);
            ziguard.assert(
                lim.total_active == total_before,
                "INV-SWM-004: release on reclaimed slot restores total_active",
            );
        }
    }

    // Extra release on zeroed limiter never underflows.
    var empty = limit.BoundedSwarmLimiter(1){};
    empty.releaseLocked(ip_a);
    ziguard.assert(
        empty.total_active == 0,
        "INV-SWM-004: release on empty limiter never underflows",
    );

    const lo_ip = std.mem.nativeToBig(u32, 0x7f00_0001);
    ziguard.cover(pick == 0 and ip_a == lo_ip and !ok and !expired);
    ziguard.cover(pick == 0 and ok and expired);
    ziguard.cover(pick == 1 and ok);
    ziguard.cover(pick == 1 and !ok and !expired);
    ziguard.cover(total_before == limit.MAX_CONCURRENT_WORKERS);
}
