/* SPDX-License-Identifier: MIT */
/*
 * Diosix Guest Snapshot & Live Arch/Device Checkpoint ABI definitions.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 */

#ifndef DIOSIX_SNAPSHOT_H
#define DIOSIX_SNAPSHOT_H

#define DIOSIX_FUNC_SNAPSHOT 36
#define IOCTL_SNAPSHOT 0x1025

#define DIOSIX_SNAPSHOT_OP_PAUSE        0UL
#define DIOSIX_SNAPSHOT_OP_SAVE_ARCH    1UL
#define DIOSIX_SNAPSHOT_OP_RESUME       2UL
#define DIOSIX_SNAPSHOT_OP_RESTORE_ARCH 3UL

#define DIOSIX_SNAPSHOT_ARCH_MAX_BYTES 32768UL

struct snapshot_args {
    uint64_t target_cid;
    uint64_t op;
    uint64_t data_ptr;
    uint64_t data_len;
};

_Static_assert(sizeof(struct snapshot_args) == 32, "snapshot_args ABI size");

#endif /* DIOSIX_SNAPSHOT_H */
