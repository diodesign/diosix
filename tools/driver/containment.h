/* SPDX-License-Identifier: MIT */
/*
 * Diosix Subtree Containment ABI definitions.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 */

#ifndef DIOSIX_CONTAINMENT_H
#define DIOSIX_CONTAINMENT_H

#define DIOSIX_FUNC_CONTAINMENT 35

#define IOCTL_GET_CONTAINMENT 0x1023
#define IOCTL_SET_CONTAINMENT 0x1024
#define IOCTL_GET_FLOW_STATS  0x1026

#define DIOSIX_CONTAINMENT_OP_QUERY      0UL
#define DIOSIX_CONTAINMENT_OP_SET_MODE   1UL
#define DIOSIX_CONTAINMENT_OP_QUERY_FLOW 2UL

struct containment_args {
    uint64_t target_cid;
    uint8_t  mode;
    uint8_t  effective_mode;
    uint16_t security_traps;
    uint32_t flags;
    uint64_t containment_epoch;
    uint64_t root_heartbeat_ticks;
};

struct flow_stats_args {
    uint64_t target_cid;
    uint64_t tx_packets;
    uint64_t tx_bytes;
    uint64_t rx_packets;
    uint64_t rx_bytes;
    uint16_t lateral_probes;
    uint16_t spoof_drops;
    uint16_t distinct_peers;
    uint16_t upward_syn_probes;
};

_Static_assert(
    sizeof(struct containment_args) == 32,
    "containment_args ABI size"
);
_Static_assert(
    offsetof(struct containment_args, security_traps) == 10,
    "containment_args.security_traps offset"
);
_Static_assert(
    offsetof(struct containment_args, flags) == 12,
    "containment_args.flags offset"
);
_Static_assert(
    sizeof(struct flow_stats_args) == 48,
    "flow_stats_args ABI size"
);
_Static_assert(
    offsetof(struct flow_stats_args, distinct_peers) == 44,
    "flow_stats_args.distinct_peers offset"
);
_Static_assert(
    offsetof(struct flow_stats_args, upward_syn_probes) == 46,
    "flow_stats_args.upward_syn_probes offset"
);

#endif /* DIOSIX_CONTAINMENT_H */
