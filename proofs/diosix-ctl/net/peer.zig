// Formal verification proofs for ConnLimiter isolation & firewall lockdown.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const http = ctl.net.http;
const concurrency = http.concurrency;
const rules = ctl.net.firewall.rules;

pub const panic = ziguard.panic;

pub export fn proof_net_conn_limiter_isolation() void {
    const child_cap = ziguard.anyRange(usize, 0, 2);
    var lim = concurrency.BoundedConnLimiter(4){
        .max_total = 4,
        .max_per_child_cid = child_cap,
        .max_per_local = 3,
    };

    const a1 = lim.tryAcquireLocked(2);
    const a2 = lim.tryAcquireLocked(2);
    const a3 = lim.tryAcquireLocked(2);

    if (child_cap == 0) {
        ziguard.assert(
            !a1 and !a2 and !a3 and lim.active_total == 0,
            "INV-NET-003: cap=0 rejects all acquires without mutating count",
        );
    } else if (child_cap == 1) {
        ziguard.assert(
            a1 and !a2 and !a3 and lim.active_total == 1,
            "INV-NET-003: cap=1 permits 1 connection and rejects 2nd/3rd",
        );
    } else {
        ziguard.assert(
            a1 and a2 and !a3 and lim.active_total == 2,
            "INV-NET-003: cap=2 permits 2 connections and rejects 3rd",
        );
    }

    // Sibling child CID 3 and local parent CID 0 remain isolated from CID 2.
    const sib = lim.tryAcquireLocked(3);
    ziguard.assert(
        sib == (child_cap > 0),
        "INV-NET-003: noisy child CID 2 cannot starve sibling CID 3",
    );
    const par = lim.tryAcquireLocked(0);
    ziguard.assert(
        par,
        "INV-NET-003: parent CID 0 acquires cleanly under global cap",
    );
    ziguard.assert(
        lim.active_total <= lim.max_total,
        "INV-NET-003: active_total never exceeds max_total",
    );

    if (a1) lim.releaseLocked(2);
    if (a2) lim.releaseLocked(2);
    if (sib) lim.releaseLocked(3);
    if (par) lim.releaseLocked(0);
    ziguard.assert(
        lim.active_total == 0,
        "INV-NET-003: balanced releases return active_total to exact 0",
    );

    // Extra release on empty limiter never underflows active_total.
    lim.releaseLocked(99);
    ziguard.assert(
        lim.active_total == 0,
        "INV-NET-003: spurious release never underflows active_total",
    );

    ziguard.cover(child_cap == 0);
    ziguard.cover(child_cap == 1);
    ziguard.cover(child_cap == 2);
}

const FirewallHookState = struct {
    ipv6_present: bool = true,
    has_ip6tables: bool = true,
    sysctl_ok: bool = true,
    insert_ok: bool = true,
    sysctl_writes: usize = 0,
    insert_calls: usize = 0,
    conntrack_calls: usize = 0,
    arp_calls: usize = 0,

    fn runFn(ctx_opt: ?*anyopaque, argv: [*:null]const ?[*:0]const u8) i32 {
        const self: *@This() = @ptrCast(@alignCast(ctx_opt.?));
        const a0 = argv[0] orelse return 1;
        const a1 = argv[1] orelse return 1;
        if (a1[0] == '-' and a1[1] == 'C' and a1[2] == 0) return 1;
        if (a1[0] == '-' and a1[1] == 'D' and a1[2] == 0) {
            if (a0[0] == '/' and a0[1] == 'u') {
                // conntrack -D
                if (argv[2]) |a2| {
                    if (a2[0] == '-' and (a2[1] == 's' or a2[1] == 'd')) {
                        self.conntrack_calls += 1;
                        return 0;
                    }
                }
            }
            return 1;
        }
        if (a1[0] == '-' and a1[1] == 'I' and a1[2] == 0) {
            self.insert_calls += 1;
            return if (self.insert_ok) 0 else 1;
        }
        if (a1[0] == 'n') {
            self.arp_calls += 1;
            return if (self.insert_ok) 0 else 1;
        }
        return 0;
    }

    fn existsFn(ctx_opt: ?*anyopaque, path: [*:0]const u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx_opt.?));
        if (path[0] == '/' and path[1] == 'p') return self.ipv6_present;
        return self.has_ip6tables;
    }

    fn writeFn(
        ctx_opt: ?*anyopaque,
        _: [*:0]const u8,
        _: []const u8,
    ) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx_opt.?));
        self.sysctl_writes += 1;
        return self.sysctl_ok;
    }
};

pub export fn proof_net_firewall_lockdown() void {
    var st = FirewallHookState{
        .ipv6_present = ziguard.any(bool),
        .has_ip6tables = ziguard.any(bool),
        .sysctl_ok = ziguard.any(bool),
        .insert_ok = ziguard.any(bool),
    };
    const hooks = rules.ExecHooks{
        .ctx = &st,
        .run_fn = FirewallHookState.runFn,
        .exists_fn = FirewallHookState.existsFn,
        .write_fn = FirewallHookState.writeFn,
    };

    if (rules.applyIpv6Lockdown(hooks)) |_| {
        if (st.ipv6_present) {
            ziguard.assert(
                st.sysctl_ok and st.has_ip6tables and st.insert_ok and
                    st.sysctl_writes == 1 and st.insert_calls == 4,
                "INV-NET-004: IPv6 lockdown sets sysctl + all 4 DROP rules",
            );
        } else {
            ziguard.assert(
                st.sysctl_writes == 0 and st.insert_calls == 0,
                "INV-NET-004: absent /proc/sys/net/ipv6 is clean no-op",
            );
        }
    } else |err| {
        ziguard.assert(
            st.ipv6_present,
            "INV-NET-004: absent IPv6 stack never errors",
        );
        if (!st.sysctl_ok) {
            ziguard.assert(
                err == error.Ipv6SysctlFailed,
                "INV-NET-004: disable_ipv6 write failure fails closed",
            );
        } else {
            ziguard.assert(
                err == error.Ipv6FirewallRuleFailed,
                "INV-NET-004: missing ip6tables or DROP failure fails closed",
            );
        }
    }

    const revoke = ziguard.any(bool);
    st.insert_calls = 0;
    st.conntrack_calls = 0;
    if (rules.applyRevokeDropAndConntrack(
        hooks,
        "iptables",
        "10.0.3.2",
        "10.0.3.0/24",
        revoke,
    )) |_| {
        if (revoke) {
            ziguard.assert(
                st.insert_ok and st.insert_calls == 2,
                "INV-NET-004: WAN revoke installs both src & dst DROP rules",
            );
            if (st.has_ip6tables) {
                ziguard.assert(
                    st.conntrack_calls == 2,
                    "INV-NET-004: WAN revoke flushes src & dst conntrack",
                );
            }
        } else {
            ziguard.assert(
                st.insert_calls == 0 and st.conntrack_calls == 0,
                "INV-NET-004: non-revoke clears old DROP rules only",
            );
        }
    } else |err| {
        ziguard.assert(
            revoke and !st.insert_ok and err == error.FirewallRuleFailed,
            "INV-NET-004: revoke DROP failure always fails closed",
        );
    }

    const direct = ziguard.any(bool);
    st.arp_calls = 0;
    if (rules.applyPermanentArpNeighbor(
        hooks,
        "ip",
        "10.0.3.2",
        "02:00:00:00:00:02",
        direct,
    )) |_| {
        ziguard.assert(
            st.arp_calls == 1 and (!direct or st.insert_ok),
            "INV-NET-004: direct child permanent ARP succeeds iff ip succeeds",
        );
    } else |err| {
        ziguard.assert(
            direct and !st.insert_ok and err == error.ArpRuleFailed,
            "INV-NET-004: permanent ARP failure fails closed ArpRuleFailed",
        );
    }

    ziguard.cover(st.ipv6_present and st.sysctl_ok and st.has_ip6tables and
        st.insert_ok and revoke and direct);
    ziguard.cover(!st.ipv6_present and !revoke and !direct);
    ziguard.cover(st.ipv6_present and !st.sysctl_ok);
    ziguard.cover(st.ipv6_present and st.sysctl_ok and !st.insert_ok and
        revoke and direct);
}
