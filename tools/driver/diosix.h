/* SPDX-License-Identifier: MIT */
/*
 * Diosix Hypervisor Guest Character Driver (/dev/diosix) shared definitions.
 *
 * Exposes hypercall constants, ioctl command IDs, and ABI structures shared
 * across the /dev/diosix character device, governance helpers, and virtual
 * network interface.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 */

#ifndef DIOSIX_DRIVER_H
#define DIOSIX_DRIVER_H

#include <linux/types.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/stddef.h>

#define EXT_DIOSIX 0x0a000005

#define DIOSIX_FUNC_TERMINATE             0
#define DIOSIX_FUNC_YIELD                 1
#define DIOSIX_FUNC_DROP_TRUST            3
#define DIOSIX_FUNC_RUN                   4
#define DIOSIX_FUNC_GET_INFO              5
#define DIOSIX_FUNC_SET_QUOTA             6
#define DIOSIX_FUNC_POLL_EVENT            9
#define DIOSIX_FUNC_GET_HV_INFO           10
#define DIOSIX_FUNC_GET_MANIFEST          11
#define DIOSIX_FUNC_SET_MANIFEST          12
#define DIOSIX_FUNC_MAP_CHILD_MEM         13
#define DIOSIX_FUNC_UNMAP_CHILD_MEM       14
#define DIOSIX_FUNC_START                 15
#define DIOSIX_FUNC_NET_SEND              16
#define DIOSIX_FUNC_NET_RECV              17
#define DIOSIX_FUNC_SEAL_CHARTER          19
#define DIOSIX_FUNC_RATIFY_CHARTER        20
#define DIOSIX_FUNC_WHISPER_SEND          21
#define DIOSIX_FUNC_WHISPER_RECV          22
#define DIOSIX_FUNC_RESET_STEWARD         23
#define DIOSIX_FUNC_REQUEST_ROOT_FAILOVER 24
#define DIOSIX_FUNC_CONSOLE_WRITE         25
#define DIOSIX_FUNC_CONSOLE_READ          26
#define DIOSIX_FUNC_SET_NET_POLICY        27
#define DIOSIX_FUNC_SEAL_MISSION          31
#define DIOSIX_FUNC_VOTE_MISSION          32
#define DIOSIX_FUNC_MAP_CHILD_MMIO        33
#define DIOSIX_FUNC_DELEGATE_CHILD_IRQ    34
#define DIOSIX_FUNC_CTRL_SEND             39
#define DIOSIX_FUNC_CTRL_RECV             40

#define IOCTL_DROP_TRUST            0x1002
#define IOCTL_RUN                   0x1003
#define IOCTL_GET_INFO              0x1004
#define IOCTL_SET_QUOTA             0x1005
#define IOCTL_TERMINATE             0x1006
#define IOCTL_YIELD                 0x1007
#define IOCTL_WAIT_EVENT            0x1008
#define IOCTL_GET_HV_INFO           0x100b
#define IOCTL_GET_MANIFEST          0x100c
#define IOCTL_SET_MANIFEST          0x100d
#define IOCTL_MAP_CHILD_MEM         0x100e
#define IOCTL_UNMAP_CHILD_MEM       0x100f
#define IOCTL_START                 0x1010
#define IOCTL_SEAL_CHARTER          0x1011
#define IOCTL_GET_CHARTER           0x1012
#define IOCTL_RATIFY_CHARTER        0x1013
#define IOCTL_RESET_STEWARD         0x1014
#define IOCTL_REQUEST_ROOT_FAILOVER 0x1015
#define IOCTL_CONSOLE_WRITE         0x1016
#define IOCTL_CONSOLE_READ          0x1017
#define IOCTL_SET_NET_POLICY        0x1018
#define IOCTL_WHISPER_SEND          0x1019
#define IOCTL_WHISPER_RECV          0x101a
#define IOCTL_SEAL_MISSION          0x101e
#define IOCTL_GET_MISSION           0x101f
#define IOCTL_VOTE_MISSION          0x1020
#define IOCTL_MAP_CHILD_MMIO        0x1021
#define IOCTL_DELEGATE_CHILD_IRQ    0x1022
#define IOCTL_CTRL_SEND             0x1027
#define IOCTL_CTRL_RECV             0x1028

#define DIOSIX_CHILD_MEM_BASE       0x200000000ULL
#define DIOSIX_CHILD_MEM_MAX_SIZE   (256UL * 1024 * 1024)
#define DIOSIX_MAX_ELF_SIZE         (512UL * 1024 * 1024)
#define DIOSIX_MAX_EXACT_ALLOC_SIZE (2UL * 1024 * 1024)
#define DIOSIX_MAX_DTB_SIZE         DIOSIX_MAX_EXACT_ALLOC_SIZE
#define DIOSIX_MAX_MANIFEST_SIZE    (64UL * 1024)
#define DIOSIX_MAX_CONSOLE_IO_SIZE  4096UL
#define DIOSIX_NET_MAX_FRAME_SIZE   1536UL

#define DIOSIX_CID_PARENT              0UL
#define DIOSIX_CID_SELF                      1UL
#define DIOSIX_MAX_USER_CID_EXCL             4098ULL
#define DIOSIX_WAIT_FLAG_NONBLOCK            0x1UL
#define DIOSIX_EVENT_POLL_MS                 50
#define DIOSIX_WAIT_EVENT_SECURITY_TRAP_FLAG 0x40000000ULL
#define DIOSIX_CHARTER_OP_QUERY              0UL
#define DIOSIX_CHARTER_OP_SEAL         1UL
#define DIOSIX_MAC_PREFIX_BYTE0        0x02

#define DIOSIX_MAP_CHILD_READ               (1ULL << 0)
#define DIOSIX_MAP_CHILD_WRITE              (1ULL << 1)
#define DIOSIX_MAP_CHILD_READ_ONLY_NO_ALLOC (1ULL << 2)
#define DIOSIX_MAP_CHILD_VALID_MASK \
    (DIOSIX_MAP_CHILD_READ | DIOSIX_MAP_CHILD_WRITE | \
     DIOSIX_MAP_CHILD_READ_ONLY_NO_ALLOC)

static inline int diosix_u64_to_user_ptr(uint64_t ptr, void __user **out)
{
    if (ptr > (uint64_t)(~0UL))
        return -EFAULT;
    *out = (void __user *)(uintptr_t)ptr;
    return 0;
}

#define DIOSIX_SBI_ERR_FAILED            (-1L)
#define DIOSIX_SBI_ERR_NOT_SUPPORTED     (-2L)
#define DIOSIX_SBI_ERR_INVALID_PARAM     (-3L)
#define DIOSIX_SBI_ERR_DENIED            (-4L)
#define DIOSIX_SBI_ERR_INVALID_ADDRESS   (-5L)
#define DIOSIX_SBI_ERR_ALREADY_AVAILABLE (-6L)

static inline long diosix_sbi_to_errno(long sbi_err)
{
    switch (sbi_err) {
    case 0:
        return 0;
    case DIOSIX_SBI_ERR_NOT_SUPPORTED:
        return -EOPNOTSUPP;
    case DIOSIX_SBI_ERR_INVALID_PARAM:
        return -EINVAL;
    case DIOSIX_SBI_ERR_DENIED:
        return -EPERM;
    case DIOSIX_SBI_ERR_INVALID_ADDRESS:
        return -EFAULT;
    case DIOSIX_SBI_ERR_ALREADY_AVAILABLE:
        return -EEXIST;
    case DIOSIX_SBI_ERR_FAILED:
    default:
        return -EIO;
    }
}

struct charter_args {
    uint8_t  charter_hash[48];
    uint16_t quorum_required;
    uint16_t quorum_total;
    uint16_t standby_replicas;
    uint8_t  is_sealed;
    uint8_t  _reserved;
    uint64_t ratified_mask;
    uint64_t approved_target_cid;
    uint64_t failover_epoch;
};

struct mission_args {
    uint8_t  charter_hash[48];
    uint8_t  principal_pubkey[2592];
    uint8_t  signature[4627];
    uint8_t  _sig_pad;
    uint32_t version;
    uint32_t min_total_replicas;
    uint32_t flags;
    uint8_t  stake_quorum_pct;
    uint8_t  max_stepdown_pct;
    uint8_t  is_sealed;
    uint8_t  has_pubkey;
    uint8_t  quorum_required;
    uint8_t  quorum_total;
    uint8_t  standby_replicas;
    uint8_t  _pad0;
    uint64_t eligible_stake_pages;
    uint64_t approved_stake_pages;
    uint64_t rejected_stake_pages;
    uint32_t voter_count;
    uint32_t _reserved;
};

struct mission_vote_args {
    uint8_t  proposal_hash[48];
    uint8_t  decision;
    uint8_t  _reserved[7];
    uint64_t caller_stake_pages;
    uint64_t eligible_stake_pages;
    uint64_t approved_stake_pages;
    uint64_t rejected_stake_pages;
};

struct map_child_mem_args {
    uint64_t child_id;
    uint64_t child_gpa;
    uint64_t parent_gpa;
    uint64_t size;
    uint64_t flags;
};

struct unmap_child_mem_args {
    uint64_t parent_gpa;
    uint64_t size;
};

struct start_args {
    uint64_t child_id;
    uint64_t entry_point;
    uint64_t dtb_ptr;
};

struct net_policy_args {
    uint64_t target_cid;
    uint64_t flags;
    uint64_t upstream_cid;
};

struct hypervisor_info {
    uint16_t abi_version_major;
    uint16_t abi_version_minor;
    uint16_t abi_version_patch;
    uint16_t version_major;
    uint16_t version_minor;
    uint16_t version_patch;
    uint32_t _reserved1;
    char     build_commit[16];
    uint64_t features;
    uint32_t host_physical_cores;
    uint32_t host_timer_freq_hz;
    uint64_t host_total_ram_kb;
    uint64_t host_free_ram_kb;
    uint64_t hv_reserved_bytes;
    uint64_t hv_heap_free_bytes;
    char     host_cpu_isa[32];
    char     build_desc[192];
};

struct diosix_event {
    uint64_t cid;
    uint32_t event_type;
    uint32_t exit_code;
    uint64_t _reserved;
};

struct wait_event_args {
    uint64_t target_cid;
    uint64_t flags;
    struct diosix_event event;
};

struct quota_args {
    uint64_t target_cid;
    uint64_t max_ram_pages;
    uint64_t max_vcpus;
    uint64_t max_child_depth;
    uint64_t max_descendants;
    uint64_t pcpu_quota_pct;
    uint64_t logical_ram_pages;
};

struct manifest_args {
    uint64_t target_cid;
    uint64_t data_ptr;
    uint64_t max_len;
    uint64_t actual_len;
};

struct console_args {
    uint64_t target_cid;
    uint64_t data_ptr;
    uint64_t max_len;
    uint64_t actual_len;
};

struct run_args {
    uint64_t child_id;
    uint64_t elf_ptr;
    uint64_t elf_size;
    uint64_t dtb_ptr;
    uint64_t dtb_size;
    uint64_t target_arch;
    uint64_t flags;
};

struct map_child_mmio_args {
    uint64_t child_id;
    uint64_t host_pa;
    uint64_t child_gpa;
    uint64_t size;
    uint64_t flags;
};

struct delegate_child_irq_args {
    uint64_t child_id;
    uint32_t phys_irq;
    uint32_t virt_irq;
    uint64_t flags;
};

struct terminate_args {
    uint64_t target_id;
    uint64_t exit_code;
};

struct guest_info {
    uint64_t guest_id;
    uint64_t parent_id;
    uint8_t  is_trusted;
    uint8_t  has_parent;
    uint8_t  target_arch;
    uint8_t  _pad0;
    uint32_t assigned_cid;
    uint32_t cpu_khz_ticks;
    uint32_t _pad1;
    uint64_t vcpus;
    uint64_t self_ram_pages;
    uint64_t used_vcpus;
    uint64_t max_vcpus;
    uint64_t used_ram_pages;
    uint64_t max_ram_pages;
    uint64_t child_count;
    uint32_t pcpu_quota_pct;
    uint32_t delegated_pcpu_pct;
    uint64_t delegated_ram_pages;
    uint32_t runqueue_wait_khz_ticks;
    uint32_t throttled_windows;
    uint64_t stage2_faults;
    uint64_t mmio_traps;
};

_Static_assert(sizeof(struct charter_args) == 80, "charter_args ABI size");
_Static_assert(
    offsetof(struct charter_args, ratified_mask) == 56,
    "charter_args.ratified_mask offset"
);
_Static_assert(sizeof(struct mission_args) == 7320, "mission_args ABI size");
_Static_assert(
    offsetof(struct mission_args, version) == 7268,
    "mission_args.version offset"
);
_Static_assert(
    offsetof(struct mission_args, quorum_required) == 7284,
    "mission_args.quorum_required offset"
);
_Static_assert(
    offsetof(struct mission_args, quorum_total) == 7285,
    "mission_args.quorum_total offset"
);
_Static_assert(
    offsetof(struct mission_args, standby_replicas) == 7286,
    "mission_args.standby_replicas offset"
);
_Static_assert(
    offsetof(struct mission_args, eligible_stake_pages) == 7288,
    "mission_args.eligible_stake_pages offset"
);
_Static_assert(
    offsetof(struct mission_args, voter_count) == 7312,
    "mission_args.voter_count offset"
);
_Static_assert(
    sizeof(struct mission_vote_args) == 88,
    "mission_vote_args ABI size"
);
_Static_assert(
    offsetof(struct mission_vote_args, caller_stake_pages) == 56,
    "mission_vote_args.caller_stake_pages offset"
);
_Static_assert(
    sizeof(struct map_child_mem_args) == 40,
    "map_child_mem_args ABI size"
);
_Static_assert(
    sizeof(struct unmap_child_mem_args) == 16,
    "unmap_child_mem_args ABI size"
);
_Static_assert(sizeof(struct start_args) == 24, "start_args ABI size");
_Static_assert(
    sizeof(struct net_policy_args) == 24,
    "net_policy_args ABI size"
);
_Static_assert(
    sizeof(struct hypervisor_info) == 304,
    "hypervisor_info ABI size"
);
_Static_assert(sizeof(struct diosix_event) == 24, "diosix_event ABI size");
_Static_assert(
    sizeof(struct wait_event_args) == 40,
    "wait_event_args ABI size"
);
_Static_assert(sizeof(struct quota_args) == 56, "quota_args ABI size");
_Static_assert(sizeof(struct manifest_args) == 32, "manifest_args ABI size");
_Static_assert(sizeof(struct console_args) == 32, "console_args ABI size");
_Static_assert(sizeof(struct run_args) == 56, "run_args ABI size");
_Static_assert(
    sizeof(struct map_child_mmio_args) == 40,
    "map_child_mmio_args ABI size"
);
_Static_assert(
    sizeof(struct delegate_child_irq_args) == 24,
    "delegate_child_irq_args ABI size"
);
_Static_assert(sizeof(struct terminate_args) == 16, "terminate_args ABI size");
_Static_assert(sizeof(struct guest_info) == 128, "guest_info ABI size");
_Static_assert(
    offsetof(struct guest_info, assigned_cid) == 20,
    "guest_info.assigned_cid offset"
);
_Static_assert(
    offsetof(struct guest_info, vcpus) == 32,
    "guest_info.vcpus offset"
);

#include "children.h"
#include "containment.h"
#include "snapshot.h"

struct file;
struct vm_area_struct;

int diosix_child_mem_init(void);
void diosix_child_mem_exit(void);
int diosix_child_mem_mmap(struct file *file, struct vm_area_struct *vma);
void diosix_child_mem_release(struct file *file);
long diosix_handle_map_child_mem(struct file *file, unsigned long arg);
long diosix_handle_unmap_child_mem(struct file *file, unsigned long arg);
long diosix_ioctl_governance(
    struct file *file,
    unsigned int cmd,
    unsigned long arg
);
long diosix_ioctl_mission(unsigned int cmd, unsigned long arg);
long diosix_ioctl_net_policy(unsigned long arg);
long diosix_ioctl_whisper(unsigned int cmd, unsigned long arg);
long diosix_ioctl_ctrl(unsigned int cmd, unsigned long arg);
long diosix_ioctl_passthrough(unsigned int cmd, unsigned long arg);
long diosix_ioctl_children(unsigned int cmd, unsigned long arg);
int init_diosix_net(void);
void cleanup_diosix_net(void);

#endif /* DIOSIX_DRIVER_H */
