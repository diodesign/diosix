/* SPDX-License-Identifier: MIT */
/*
 * Diosix Entropy & Direct Child Enumeration ABI definitions.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 */

#ifndef DIOSIX_CHILDREN_H
#define DIOSIX_CHILDREN_H

#define DIOSIX_FUNC_GET_ENTROPY   37
#define DIOSIX_FUNC_LIST_CHILDREN 38

#define IOCTL_GET_ENTROPY   0x1029
#define IOCTL_LIST_CHILDREN 0x102a

#define DIOSIX_MAX_ENTROPY_BYTES       256UL
#define DIOSIX_MAX_LIST_CHILDREN_BATCH 64U

#define DIOSIX_CHILD_SUMMARY_FLAG_TRUSTED      (1U << 0)
#define DIOSIX_CHILD_SUMMARY_FLAG_STEWARD      (1U << 1)
#define DIOSIX_CHILD_SUMMARY_FLAG_STANDBY_ROOT (1U << 2)
#define DIOSIX_CHILD_SUMMARY_FLAG_CONFIDENTIAL (1U << 3)
#define DIOSIX_CHILD_SUMMARY_FLAG_NET_ISOLATED (1U << 4)
#define DIOSIX_CHILD_SUMMARY_FLAG_NET_ROUTER   (1U << 5)
#define DIOSIX_CHILD_SUMMARY_FLAG_DMA_TRUSTED  (1U << 6)

struct entropy_args {
    uint64_t data_ptr;
    uint64_t len;
    uint64_t actual_len;
};

struct child_summary {
    uint64_t cid;
    uint64_t vcpus;
    uint64_t ram_pages;
    uint64_t upstream_cid;
    uint32_t pcpu_quota_pct;
    uint32_t flags;
    uint32_t assigned_ipv4;
    uint8_t  target_arch;
    uint8_t  containment_mode;
    uint8_t  _reserved[2];
};

struct list_children_args {
    uint64_t entries_ptr;
    uint32_t max_entries;
    uint32_t start_index;
    uint32_t returned_count;
    uint32_t total_count;
    uint64_t _reserved;
};

_Static_assert(sizeof(struct entropy_args) == 24, "entropy_args ABI size");
_Static_assert(
    offsetof(struct entropy_args, len) == 8,
    "entropy_args.len offset"
);
_Static_assert(
    offsetof(struct entropy_args, actual_len) == 16,
    "entropy_args.actual_len offset"
);
_Static_assert(sizeof(struct child_summary) == 48, "child_summary ABI size");
_Static_assert(
    offsetof(struct child_summary, pcpu_quota_pct) == 32,
    "child_summary.pcpu_quota_pct offset"
);
_Static_assert(
    offsetof(struct child_summary, flags) == 36,
    "child_summary.flags offset"
);
_Static_assert(
    offsetof(struct child_summary, assigned_ipv4) == 40,
    "child_summary.assigned_ipv4 offset"
);
_Static_assert(
    offsetof(struct child_summary, target_arch) == 44,
    "child_summary.target_arch offset"
);
_Static_assert(
    offsetof(struct child_summary, containment_mode) == 45,
    "child_summary.containment_mode offset"
);
_Static_assert(
    sizeof(struct list_children_args) == 32,
    "list_children_args ABI size"
);
_Static_assert(
    offsetof(struct list_children_args, max_entries) == 8,
    "list_children_args.max_entries offset"
);
_Static_assert(
    offsetof(struct list_children_args, start_index) == 12,
    "list_children_args.start_index offset"
);
_Static_assert(
    offsetof(struct list_children_args, returned_count) == 16,
    "list_children_args.returned_count offset"
);
_Static_assert(
    offsetof(struct list_children_args, total_count) == 20,
    "list_children_args.total_count offset"
);
_Static_assert(
    offsetof(struct list_children_args, _reserved) == 24,
    "list_children_args._reserved offset"
);

#endif /* DIOSIX_CHILDREN_H */
