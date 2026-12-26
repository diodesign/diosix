// SPDX-License-Identifier: MIT
/*
 * Diosix Hypervisor Guest Character Driver - Entropy & Child Enumeration.
 *
 * Exposes M-mode cryptographic entropy (GET_ENTROPY, FID 37) and direct
 * active child enumeration (LIST_CHILDREN, FID 38) via /dev/diosix ioctls.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 */

#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/io.h>
#include <linux/string.h>
#include <asm/sbi.h>

#include "diosix.h"

static long handle_get_entropy(unsigned long arg)
{
    struct entropy_args args;
    void __user *uptr = NULL;
    uint8_t *kbuf;
    size_t req_len;
    unsigned long n;
    struct sbiret ret;
    long rc = 0;

    if (copy_from_user(&args, (void __user *)arg, sizeof(args)))
        return -EFAULT;

    if (args.len == 0 || args.len > DIOSIX_MAX_ENTROPY_BYTES || !args.data_ptr)
        return -EINVAL;

    if (diosix_u64_to_user_ptr(args.data_ptr, &uptr))
        return -EFAULT;

    req_len = (size_t)args.len;
    kbuf = kzalloc(req_len, GFP_KERNEL);
    if (!kbuf)
        return -ENOMEM;

    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_GET_ENTROPY,
        (unsigned long)virt_to_phys(kbuf),
        (unsigned long)req_len,
        0,
        0,
        0,
        0
    );
    if (ret.error) {
        rc = diosix_sbi_to_errno(ret.error);
        goto out;
    }

    n = (unsigned long)ret.value > (unsigned long)req_len
        ? (unsigned long)req_len
        : (unsigned long)ret.value;
    if (n > 0 && copy_to_user(uptr, kbuf, n)) {
        rc = -EFAULT;
        goto out;
    }

    args.actual_len = (uint64_t)n;
    if (copy_to_user((void __user *)arg, &args, sizeof(args)))
        rc = -EFAULT;

out:
    memzero_explicit(kbuf, req_len);
    kfree(kbuf);
    return rc;
}

static long handle_list_children(unsigned long arg)
{
    struct list_children_args args;
    struct list_children_args *sbi_args;
    struct child_summary *kentries = NULL;
    void __user *uptr = NULL;
    uint32_t batch_cap;
    uint32_t returned;
    size_t buf_bytes = 0;
    struct sbiret ret;
    long rc = 0;

    if (copy_from_user(&args, (void __user *)arg, sizeof(args)))
        return -EFAULT;

    batch_cap = args.max_entries > DIOSIX_MAX_LIST_CHILDREN_BATCH
        ? DIOSIX_MAX_LIST_CHILDREN_BATCH
        : args.max_entries;

    if (batch_cap > 0) {
        if (!args.entries_ptr)
            return -EINVAL;
        if (diosix_u64_to_user_ptr(args.entries_ptr, &uptr))
            return -EFAULT;
    }

    sbi_args = kzalloc(sizeof(*sbi_args), GFP_KERNEL);
    if (!sbi_args)
        return -ENOMEM;

    if (batch_cap > 0) {
        buf_bytes = (size_t)batch_cap * sizeof(*kentries);
        kentries = kzalloc(buf_bytes, GFP_KERNEL);
        if (!kentries) {
            kfree(sbi_args);
            return -ENOMEM;
        }
        sbi_args->entries_ptr = (uint64_t)virt_to_phys(kentries);
    }

    sbi_args->max_entries = batch_cap;
    sbi_args->start_index = args.start_index;
    sbi_args->returned_count = 0;
    sbi_args->total_count = 0;
    sbi_args->_reserved = 0;

    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_LIST_CHILDREN,
        (unsigned long)virt_to_phys(sbi_args),
        0,
        0,
        0,
        0,
        0
    );
    if (ret.error) {
        rc = diosix_sbi_to_errno(ret.error);
        goto out;
    }

    returned = sbi_args->returned_count > batch_cap
        ? batch_cap
        : sbi_args->returned_count;
    if (returned > 0 && kentries && uptr) {
        size_t copy_bytes = (size_t)returned * sizeof(*kentries);
        if (copy_to_user(uptr, kentries, copy_bytes)) {
            rc = -EFAULT;
            goto out;
        }
    }

    args.returned_count = returned;
    args.total_count = sbi_args->total_count;
    if (copy_to_user((void __user *)arg, &args, sizeof(args)))
        rc = -EFAULT;

out:
    if (kentries) {
        memzero_explicit(kentries, buf_bytes);
        kfree(kentries);
    }
    kfree(sbi_args);
    return rc;
}

long diosix_ioctl_children(unsigned int cmd, unsigned long arg)
{
    switch (cmd) {
    case IOCTL_GET_ENTROPY:
        return handle_get_entropy(arg);

    case IOCTL_LIST_CHILDREN:
        return handle_list_children(arg);

    default:
        return -ENOTTY;
    }
}
