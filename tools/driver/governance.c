// SPDX-License-Identifier: MIT
/*
 * Diosix Hypervisor Guest Character Driver - Manifest, Memory & Governance.
 *
 * Handles manifest management, child guest memory mapping, deferred VM start,
 * charter sealing/ratification, and steward failover hypercalls.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/io.h>
#include <linux/capability.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <asm/sbi.h>

#include "diosix.h"

static long handle_get_manifest(unsigned long arg)
{
    struct manifest_args args;
    struct manifest_args *sbi_margs;
    char *kbuf = NULL;
    phys_addr_t margs_pa, kbuf_pa = 0;
    struct sbiret ret;
    uint64_t capped_len;

    if (copy_from_user(&args, (void __user *)arg, sizeof(args)))
        return -EFAULT;

    if (args.max_len > 0 && !args.data_ptr)
        return -EINVAL;

    capped_len = args.max_len > DIOSIX_MAX_MANIFEST_SIZE
        ? DIOSIX_MAX_MANIFEST_SIZE
        : args.max_len;

    sbi_margs = kzalloc(sizeof(*sbi_margs), GFP_KERNEL);
    if (!sbi_margs)
        return -ENOMEM;

    if (capped_len > 0) {
        kbuf = kzalloc((size_t)capped_len, GFP_KERNEL);
        if (!kbuf) {
            kfree(sbi_margs);
            return -ENOMEM;
        }
        kbuf_pa = virt_to_phys(kbuf);
    }

    sbi_margs->target_cid = args.target_cid;
    sbi_margs->data_ptr = (uint64_t)kbuf_pa;
    sbi_margs->max_len = capped_len;

    margs_pa = virt_to_phys(sbi_margs);
    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_GET_MANIFEST,
        (unsigned long)margs_pa,
        0,
        0,
        0,
        0,
        0
    );

    if (ret.error) {
        kfree_sensitive(kbuf);
        kfree_sensitive(sbi_margs);
        return diosix_sbi_to_errno(ret.error);
    }

    args.actual_len = sbi_margs->actual_len;
    if (sbi_margs->actual_len > 0 && args.data_ptr && kbuf) {
        unsigned long copy_len = min(capped_len, sbi_margs->actual_len);
        void __user *uptr = NULL;
        if (diosix_u64_to_user_ptr(args.data_ptr, &uptr) ||
            copy_to_user(uptr, kbuf, copy_len)) {
            kfree_sensitive(kbuf);
            kfree_sensitive(sbi_margs);
            return -EFAULT;
        }
    }

    if (copy_to_user((void __user *)arg, &args, sizeof(args))) {
        kfree_sensitive(kbuf);
        kfree_sensitive(sbi_margs);
        return -EFAULT;
    }

    kfree_sensitive(kbuf);
    kfree_sensitive(sbi_margs);
    return 0;
}

static long handle_set_manifest(unsigned long arg)
{
    struct manifest_args args;
    struct manifest_args *sbi_margs;
    char *kbuf = NULL;
    void __user *uptr = NULL;
    phys_addr_t margs_pa, kbuf_pa = 0;
    struct sbiret ret;

    if (copy_from_user(&args, (void __user *)arg, sizeof(args)))
        return -EFAULT;

    if (args.max_len == 0 || args.max_len > DIOSIX_MAX_MANIFEST_SIZE ||
        !args.data_ptr)
        return -EINVAL;

    if (diosix_u64_to_user_ptr(args.data_ptr, &uptr))
        return -EFAULT;

    sbi_margs = kzalloc(sizeof(*sbi_margs), GFP_KERNEL);
    if (!sbi_margs)
        return -ENOMEM;

    kbuf = kzalloc(args.max_len, GFP_KERNEL);
    if (!kbuf) {
        kfree(sbi_margs);
        return -ENOMEM;
    }
    if (copy_from_user(kbuf, uptr, args.max_len)) {
        kfree_sensitive(kbuf);
        kfree_sensitive(sbi_margs);
        return -EFAULT;
    }
    kbuf_pa = virt_to_phys(kbuf);

    sbi_margs->target_cid = args.target_cid;
    sbi_margs->data_ptr = (uint64_t)kbuf_pa;
    sbi_margs->max_len = args.max_len;

    margs_pa = virt_to_phys(sbi_margs);
    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_SET_MANIFEST,
        (unsigned long)margs_pa,
        0,
        0,
        0,
        0,
        0
    );

    kfree_sensitive(kbuf);
    kfree_sensitive(sbi_margs);

    if (ret.error)
        return diosix_sbi_to_errno(ret.error);

    return 0;
}

static long handle_start_guest(unsigned long arg)
{
    struct start_args *sbi_sargs;
    phys_addr_t sargs_pa;
    struct sbiret ret;

    sbi_sargs = kzalloc(sizeof(*sbi_sargs), GFP_KERNEL);
    if (!sbi_sargs)
        return -ENOMEM;

    if (copy_from_user(sbi_sargs, (void __user *)arg, sizeof(*sbi_sargs))) {
        kfree(sbi_sargs);
        return -EFAULT;
    }

    sargs_pa = virt_to_phys(sbi_sargs);
    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_START,
        (unsigned long)sargs_pa,
        0,
        0,
        0,
        0,
        0
    );
    kfree(sbi_sargs);

    if (ret.error)
        return diosix_sbi_to_errno(ret.error);

    return ret.value;
}

static long handle_charter(unsigned int cmd, unsigned long arg)
{
    struct charter_args *kargs;
    phys_addr_t kargs_pa;
    unsigned long seal_flag = (cmd == IOCTL_SEAL_CHARTER) ?
        DIOSIX_CHARTER_OP_SEAL : DIOSIX_CHARTER_OP_QUERY;
    struct sbiret ret;

    kargs = kzalloc(sizeof(*kargs), GFP_KERNEL);
    if (!kargs)
        return -ENOMEM;

    if (cmd == IOCTL_SEAL_CHARTER) {
        if (copy_from_user(kargs, (void __user *)arg, sizeof(*kargs))) {
            kfree_sensitive(kargs);
            return -EFAULT;
        }
    }

    kargs_pa = virt_to_phys(kargs);
    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_SEAL_CHARTER,
        (unsigned long)kargs_pa,
        seal_flag,
        0,
        0,
        0,
        0
    );
    if (ret.error) {
        kfree_sensitive(kargs);
        return diosix_sbi_to_errno(ret.error);
    }

    if (cmd == IOCTL_GET_CHARTER) {
        if (copy_to_user((void __user *)arg, kargs, sizeof(*kargs))) {
            kfree_sensitive(kargs);
            return -EFAULT;
        }
    }

    kfree_sensitive(kargs);
    return ret.value;
}

static long handle_console_io(unsigned int cmd, unsigned long arg)
{
    struct console_args args, *sbi_cargs;
    char *kbuf = NULL;
    void __user *uptr = NULL;
    bool is_write = (cmd == IOCTL_CONSOLE_WRITE);
    unsigned long fid = is_write ?
        DIOSIX_FUNC_CONSOLE_WRITE : DIOSIX_FUNC_CONSOLE_READ;
    struct sbiret ret;
    long rc = 0;

    if (copy_from_user(&args, (void __user *)arg, sizeof(args)))
        return -EFAULT;
    if (args.max_len > DIOSIX_MAX_CONSOLE_IO_SIZE ||
        (is_write && args.max_len == 0) ||
        (args.max_len > 0 && !args.data_ptr))
        return -EINVAL;
    if (args.max_len > 0 && diosix_u64_to_user_ptr(args.data_ptr, &uptr))
        return -EFAULT;

    sbi_cargs = kzalloc(sizeof(*sbi_cargs), GFP_KERNEL);
    if (!sbi_cargs)
        return -ENOMEM;
    if (args.max_len > 0) {
        kbuf = kzalloc(args.max_len, GFP_KERNEL);
        if (!kbuf) {
            kfree(sbi_cargs);
            return -ENOMEM;
        }
        if (is_write && copy_from_user(kbuf, uptr, args.max_len)) {
            kfree_sensitive(kbuf);
            kfree_sensitive(sbi_cargs);
            return -EFAULT;
        }
    }
    sbi_cargs->target_cid = args.target_cid;
    sbi_cargs->data_ptr = kbuf ? (uint64_t)virt_to_phys(kbuf) : 0;
    sbi_cargs->max_len = args.max_len;
    ret = sbi_ecall(
        EXT_DIOSIX, fid, (unsigned long)virt_to_phys(sbi_cargs), 0, 0, 0, 0, 0
    );
    if (ret.error) {
        rc = diosix_sbi_to_errno(ret.error);
        goto out;
    }
    args.actual_len = sbi_cargs->actual_len;
    if (!is_write && args.actual_len > 0 && uptr && kbuf) {
        unsigned long n = min(args.max_len, args.actual_len);
        if (copy_to_user(uptr, kbuf, n)) {
            rc = -EFAULT;
            goto out;
        }
    }
    if (copy_to_user((void __user *)arg, &args, sizeof(args)))
        rc = -EFAULT;
out:
    kfree_sensitive(kbuf);
    kfree_sensitive(sbi_cargs);
    return rc;
}

long diosix_ioctl_governance(
    struct file *file,
    unsigned int cmd,
    unsigned long arg
)
{
    struct sbiret ret;

    switch (cmd) {
    case IOCTL_GET_MANIFEST:
        return handle_get_manifest(arg);

    case IOCTL_SET_MANIFEST:
        return handle_set_manifest(arg);

    case IOCTL_MAP_CHILD_MEM:
        return diosix_handle_map_child_mem(file, arg);

    case IOCTL_UNMAP_CHILD_MEM:
        return diosix_handle_unmap_child_mem(file, arg);

    case IOCTL_START:
        return handle_start_guest(arg);

    case IOCTL_SEAL_CHARTER:
    case IOCTL_GET_CHARTER:
        return handle_charter(cmd, arg);

    case IOCTL_CONSOLE_WRITE:
    case IOCTL_CONSOLE_READ:
        return handle_console_io(cmd, arg);

    case IOCTL_SET_NET_POLICY:
        return diosix_ioctl_net_policy(arg);

    case IOCTL_WHISPER_SEND:
    case IOCTL_WHISPER_RECV:
        return diosix_ioctl_whisper(cmd, arg);

    case IOCTL_CTRL_SEND:
    case IOCTL_CTRL_RECV:
        return diosix_ioctl_ctrl(cmd, arg);

    case IOCTL_RATIFY_CHARTER:
        ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_RATIFY_CHARTER,
                        arg, 0, 0, 0, 0, 0);
        return ret.error ? diosix_sbi_to_errno(ret.error) : ret.value;

    case IOCTL_RESET_STEWARD:
        ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_RESET_STEWARD,
                        arg, 0, 0, 0, 0, 0);
        return ret.error ? diosix_sbi_to_errno(ret.error) : ret.value;

    case IOCTL_REQUEST_ROOT_FAILOVER:
        ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_REQUEST_ROOT_FAILOVER,
                        arg, 0, 0, 0, 0, 0);
        return ret.error ? diosix_sbi_to_errno(ret.error) : ret.value;

    default:
        return diosix_ioctl_mission(cmd, arg);
    }
}
