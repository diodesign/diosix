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

#define DIOSIX_CONTAINMENT_OP_QUERY    0UL
#define DIOSIX_CONTAINMENT_OP_SET_MODE 1UL

struct containment_args {
    uint64_t target_cid;
    uint8_t  mode;
    uint8_t  effective_mode;
    uint8_t  _pad0[2];
    uint32_t flags;
    uint64_t containment_epoch;
    uint64_t root_heartbeat_ticks;
};

_Static_assert(
    sizeof(struct containment_args) == 32,
    "containment_args ABI size"
);

#endif /* DIOSIX_CONTAINMENT_H */
