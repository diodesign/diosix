// SPDX-License-Identifier: MIT
/*
 * Diosix Hypervisor Guest Character Driver - Cryptographic Mission Governance.
 *
 * Handles Principal-signed Mission sealing and conserved physical quota-stake
 * ratification voting via M-mode SBI hypercalls.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 */

#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/io.h>
#include <linux/capability.h>
#include <linux/gfp.h>
#include <linux/string.h>
#include <asm/sbi.h>

#include "diosix.h"

static long handle_seal_or_get_mission(unsigned int cmd, unsigned long arg)
{
    struct mission_args *kargs;
    phys_addr_t kargs_pa;
    unsigned long seal_flag = (cmd == IOCTL_SEAL_MISSION) ?
        DIOSIX_CHARTER_OP_SEAL : DIOSIX_CHARTER_OP_QUERY;
    struct sbiret ret;

    kargs = kzalloc(sizeof(*kargs), GFP_KERNEL);
    if (!kargs)
        return -ENOMEM;

    if (copy_from_user(kargs, (void __user *)arg, sizeof(*kargs))) {
        memzero_explicit(kargs, sizeof(*kargs));
        kfree(kargs);
        return -EFAULT;
    }

    kargs_pa = virt_to_phys(kargs);
    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_SEAL_MISSION,
        (unsigned long)kargs_pa,
        seal_flag,
        0,
        0,
        0,
        0
    );
    if (ret.error) {
        memzero_explicit(kargs, sizeof(*kargs));
        kfree(kargs);
        return diosix_sbi_to_errno(ret.error);
    }

    if (copy_to_user((void __user *)arg, kargs, sizeof(*kargs))) {
        memzero_explicit(kargs, sizeof(*kargs));
        kfree(kargs);
        return -EFAULT;
    }

    memzero_explicit(kargs, sizeof(*kargs));
    kfree(kargs);
    return ret.value;
}

static long handle_vote_mission(unsigned long arg)
{
    struct mission_vote_args *kargs;
    phys_addr_t kargs_pa;
    struct sbiret ret;

    kargs = kzalloc(sizeof(*kargs), GFP_KERNEL);
    if (!kargs)
        return -ENOMEM;

    if (copy_from_user(kargs, (void __user *)arg, sizeof(*kargs))) {
        memzero_explicit(kargs, sizeof(*kargs));
        kfree(kargs);
        return -EFAULT;
    }

    kargs_pa = virt_to_phys(kargs);
    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_VOTE_MISSION,
        (unsigned long)kargs_pa,
        0,
        0,
        0,
        0,
        0
    );
    if (ret.error) {
        memzero_explicit(kargs, sizeof(*kargs));
        kfree(kargs);
        return diosix_sbi_to_errno(ret.error);
    }

    if (copy_to_user((void __user *)arg, kargs, sizeof(*kargs))) {
        memzero_explicit(kargs, sizeof(*kargs));
        kfree(kargs);
        return -EFAULT;
    }

    memzero_explicit(kargs, sizeof(*kargs));
    kfree(kargs);
    return 0;
}

static long handle_containment(unsigned int cmd, unsigned long arg)
{
    struct containment_args *kargs;
    phys_addr_t kargs_pa;
    unsigned long op = (cmd == IOCTL_GET_CONTAINMENT) ?
        DIOSIX_CONTAINMENT_OP_QUERY : DIOSIX_CONTAINMENT_OP_SET_MODE;
    struct sbiret ret;

    kargs = kzalloc(sizeof(*kargs), GFP_KERNEL);
    if (!kargs)
        return -ENOMEM;

    if (copy_from_user(kargs, (void __user *)arg, sizeof(*kargs))) {
        kfree(kargs);
        return -EFAULT;
    }

    kargs_pa = virt_to_phys(kargs);
    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_CONTAINMENT,
        (unsigned long)kargs_pa,
        op,
        0,
        0,
        0,
        0
    );
    if (ret.error) {
        kfree(kargs);
        return diosix_sbi_to_errno(ret.error);
    }

    if (copy_to_user((void __user *)arg, kargs, sizeof(*kargs))) {
        kfree(kargs);
        return -EFAULT;
    }

    kfree(kargs);
    return ret.value;
}

static long handle_flow_stats(unsigned long arg)
{
    struct flow_stats_args *fargs;
    phys_addr_t fargs_pa;
    struct sbiret ret;

    fargs = kzalloc(sizeof(*fargs), GFP_KERNEL);
    if (!fargs)
        return -ENOMEM;

    if (copy_from_user(fargs, (void __user *)arg, sizeof(*fargs))) {
        kfree(fargs);
        return -EFAULT;
    }

    fargs_pa = virt_to_phys(fargs);
    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_CONTAINMENT,
        (unsigned long)fargs_pa,
        DIOSIX_CONTAINMENT_OP_QUERY_FLOW,
        0,
        0,
        0,
        0
    );
    if (ret.error) {
        kfree(fargs);
        return diosix_sbi_to_errno(ret.error);
    }

    if (copy_to_user((void __user *)arg, fargs, sizeof(*fargs))) {
        kfree(fargs);
        return -EFAULT;
    }

    kfree(fargs);
    return ret.value;
}

static long handle_snapshot(unsigned long arg)
{
    struct snapshot_args *sargs;
    void *kbuf = NULL;
    phys_addr_t buf_pa = 0;
    void __user *uptr = NULL;
    struct sbiret ret;
    long rc = 0;
    size_t klen = 0;
    uint64_t op;

    sargs = kzalloc(sizeof(*sargs), GFP_KERNEL);
    if (!sargs)
        return -ENOMEM;

    if (copy_from_user(sargs, (void __user *)arg, sizeof(*sargs))) {
        rc = -EFAULT;
        goto out_free_sargs;
    }
    op = sargs->op;
    if (op != DIOSIX_SNAPSHOT_OP_PAUSE &&
        op != DIOSIX_SNAPSHOT_OP_SAVE_ARCH &&
        op != DIOSIX_SNAPSHOT_OP_RESUME &&
        op != DIOSIX_SNAPSHOT_OP_RESTORE_ARCH) {
        rc = -EINVAL;
        goto out_free_sargs;
    }
    if ((op == DIOSIX_SNAPSHOT_OP_PAUSE ||
         op == DIOSIX_SNAPSHOT_OP_RESUME) && sargs->data_len != 0) {
        rc = -EINVAL;
        goto out_free_sargs;
    }
    if (sargs->data_len > DIOSIX_SNAPSHOT_ARCH_MAX_BYTES) {
        rc = -EINVAL;
        goto out_free_sargs;
    }

    klen = (size_t)sargs->data_len;
    if (klen > 0) {
        if (!sargs->data_ptr ||
            diosix_u64_to_user_ptr(sargs->data_ptr, &uptr)) {
            rc = -EFAULT;
            goto out_free_sargs;
        }
        kbuf = alloc_pages_exact(klen, GFP_KERNEL);
        if (!kbuf) {
            rc = -ENOMEM;
            goto out_free_sargs;
        }
        memset(kbuf, 0, klen);
        if (op == DIOSIX_SNAPSHOT_OP_RESTORE_ARCH) {
            if (copy_from_user(kbuf, uptr, klen)) {
                rc = -EFAULT;
                goto out_free_kbuf;
            }
        }
        buf_pa = virt_to_phys(kbuf);
        sargs->data_ptr = (uint64_t)buf_pa;
    } else {
        sargs->data_ptr = 0;
    }

    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_SNAPSHOT,
        (unsigned long)virt_to_phys(sargs),
        0, 0, 0, 0, 0
    );
    if (ret.error) {
        rc = diosix_sbi_to_errno(ret.error);
        goto out_free_kbuf;
    }
    if (kbuf && op == DIOSIX_SNAPSHOT_OP_SAVE_ARCH) {
        if (copy_to_user(uptr, kbuf, klen)) {
            rc = -EFAULT;
            goto out_free_kbuf;
        }
    }

out_free_kbuf:
    if (kbuf) {
        memzero_explicit(kbuf, klen);
        free_pages_exact(kbuf, klen);
    }
out_free_sargs:
    kfree(sargs);
    return rc;
}

long diosix_ioctl_mission(unsigned int cmd, unsigned long arg)
{
    switch (cmd) {
    case IOCTL_SEAL_MISSION:
    case IOCTL_GET_MISSION:
        return handle_seal_or_get_mission(cmd, arg);

    case IOCTL_VOTE_MISSION:
        return handle_vote_mission(arg);

    case IOCTL_GET_CONTAINMENT:
    case IOCTL_SET_CONTAINMENT:
        return handle_containment(cmd, arg);

    case IOCTL_GET_FLOW_STATS:
        return handle_flow_stats(arg);

    case IOCTL_SNAPSHOT:
        return handle_snapshot(arg);

    default:
        return -ENOTTY;
    }
}
