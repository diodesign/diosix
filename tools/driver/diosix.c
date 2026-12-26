// SPDX-License-Identifier: MIT
/*
 * Diosix Hypervisor Guest Character Driver (/dev/diosix).
 *
 * Exposes hypercall interfaces to guest userspace applications.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/io.h>
#include <linux/capability.h>
#include <linux/gfp.h>
#include <linux/dma-mapping.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <asm/sbi.h>

#include "diosix.h"

static struct miscdevice diosix_dev;

static int diosix_open(struct inode *inode, struct file *file)
{
    /* Restrict access strictly to root / administrative capabilities. */
    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    return 0;
}

static int diosix_release(struct inode *inode, struct file *file)
{
    diosix_child_mem_release(file);
    return 0;
}

static long handle_get_info(unsigned long arg)
{
    struct guest_info *kinfo = kzalloc(sizeof(*kinfo), GFP_KERNEL);
    phys_addr_t pa;
    unsigned long target_cid;
    struct sbiret ret;

    if (!kinfo)
        return -ENOMEM;

    if (copy_from_user(kinfo, (void __user *)arg, sizeof(*kinfo))) {
        kfree(kinfo);
        return -EFAULT;
    }
    if (kinfo->guest_id >= DIOSIX_MAX_USER_CID_EXCL) {
        kfree(kinfo);
        return -EINVAL;
    }
    target_cid = (unsigned long)kinfo->guest_id;

    pa = virt_to_phys(kinfo);
    ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_GET_INFO, target_cid,
                    (unsigned long)pa, sizeof(*kinfo), 0, 0, 0);
    if (ret.error) {
        kfree(kinfo);
        return diosix_sbi_to_errno(ret.error);
    }
    if (copy_to_user((void __user *)arg, kinfo, sizeof(*kinfo))) {
        kfree(kinfo);
        return -EFAULT;
    }
    kfree(kinfo);
    return 0;
}

static long handle_run_guest(unsigned long arg)
{
    struct run_args kargs;
    void *elf_kbuf = NULL;
    void *dtb_kbuf = NULL;
    phys_addr_t elf_pa = 0, dtb_pa = 0;
    dma_addr_t elf_dma_handle = 0;
    bool elf_is_dma = false;
    struct run_args *sbi_args = kzalloc(sizeof(*sbi_args), GFP_KERNEL);
    phys_addr_t sbi_args_pa;
    struct sbiret ret;
    long ret_val = 0;

    if (!sbi_args)
        return -ENOMEM;

    if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
        ret_val = -EFAULT;
        goto out_free_sbi;
    }

    if (kargs.elf_size > DIOSIX_MAX_ELF_SIZE ||
        kargs.dtb_size > DIOSIX_MAX_DTB_SIZE) {
        ret_val = -EINVAL;
        goto out_free_sbi;
    }

    if ((kargs.elf_size > 0 && !kargs.elf_ptr) ||
        (kargs.dtb_size > 0 && !kargs.dtb_ptr)) {
        ret_val = -EINVAL;
        goto out_free_sbi;
    }

    if (kargs.elf_size > 0 && kargs.elf_ptr) {
        void __user *elf_uptr = NULL;
        if (diosix_u64_to_user_ptr(kargs.elf_ptr, &elf_uptr)) {
            ret_val = -EFAULT;
            goto out_free_sbi;
        }
        if (kargs.elf_size <= DIOSIX_MAX_EXACT_ALLOC_SIZE) {
            elf_kbuf = alloc_pages_exact(
                kargs.elf_size,
                GFP_KERNEL | __GFP_ZERO
            );
            if (elf_kbuf) {
                elf_pa = virt_to_phys(elf_kbuf);
            }
        }
        if (!elf_kbuf) {
            elf_kbuf = dma_alloc_coherent(
                diosix_dev.this_device,
                kargs.elf_size,
                &elf_dma_handle,
                GFP_KERNEL | __GFP_ZERO
            );
            if (elf_kbuf) {
                elf_is_dma = true;
                elf_pa = (phys_addr_t)elf_dma_handle;
            }
        }
        if (!elf_kbuf) {
            ret_val = -ENOMEM;
            goto out_free_sbi;
        }
        if (copy_from_user(elf_kbuf, elf_uptr, kargs.elf_size)) {
            ret_val = -EFAULT;
            goto out_free_elf;
        }
    }

    if (kargs.dtb_size > 0 && kargs.dtb_ptr) {
        void __user *dtb_uptr = NULL;
        if (diosix_u64_to_user_ptr(kargs.dtb_ptr, &dtb_uptr)) {
            ret_val = -EFAULT;
            goto out_free_elf;
        }
        dtb_kbuf = alloc_pages_exact(kargs.dtb_size, GFP_KERNEL | __GFP_ZERO);
        if (!dtb_kbuf) {
            ret_val = -ENOMEM;
            goto out_free_elf;
        }
        if (copy_from_user(dtb_kbuf, dtb_uptr, kargs.dtb_size)) {
            ret_val = -EFAULT;
            goto out_free_dtb;
        }
        dtb_pa = virt_to_phys(dtb_kbuf);
    }

    sbi_args->child_id = kargs.child_id;
    sbi_args->elf_ptr = (uint64_t)elf_pa;
    sbi_args->elf_size = kargs.elf_size;
    sbi_args->dtb_ptr = (uint64_t)dtb_pa;
    sbi_args->dtb_size = kargs.dtb_size;
    sbi_args->target_arch = kargs.target_arch;
    sbi_args->flags = kargs.flags;
    sbi_args_pa = virt_to_phys(sbi_args);

    ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_RUN,
                    (unsigned long)sbi_args_pa, 0, 0, 0, 0, 0);

    if (ret.error) {
        ret_val = diosix_sbi_to_errno(ret.error);
        goto out_free_dtb;
    }

    kargs.child_id = ret.value;
    if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
        sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_TERMINATE,
                  (unsigned long)ret.value, 1, 0, 0, 0, 0);
        ret_val = -EFAULT;
        goto out_free_dtb;
    }

    ret_val = ret.value;

out_free_dtb:
    if (dtb_kbuf) {
        memzero_explicit(dtb_kbuf, kargs.dtb_size);
        free_pages_exact(dtb_kbuf, kargs.dtb_size);
    }
out_free_elf:
    if (elf_kbuf) {
        memzero_explicit(elf_kbuf, kargs.elf_size);
        if (elf_is_dma) {
            dma_free_coherent(
                diosix_dev.this_device,
                kargs.elf_size,
                elf_kbuf,
                elf_dma_handle
            );
        } else {
            free_pages_exact(elf_kbuf, kargs.elf_size);
        }
    }
out_free_sbi:
    kfree_sensitive(sbi_args);
    return ret_val;
}

static long handle_wait_event(unsigned long arg)
{
    struct wait_event_args wargs;
    struct diosix_event *kev = kzalloc(sizeof(*kev), GFP_KERNEL);
    phys_addr_t pa;
    unsigned long poll_arg;
    struct sbiret ret;
    long ret_val = 0;

    if (!kev)
        return -ENOMEM;

    if (copy_from_user(&wargs, (void __user *)arg, sizeof(wargs))) {
        kfree(kev);
        return -EFAULT;
    }
    if (wargs.flags & ~(DIOSIX_WAIT_FLAG_NONBLOCK |
                        DIOSIX_WAIT_EVENT_SECURITY_TRAP_FLAG)) {
        kfree(kev);
        return -EINVAL;
    }
    if (wargs.target_cid >= DIOSIX_MAX_USER_CID_EXCL) {
        kfree(kev);
        return -EINVAL;
    }

    poll_arg = (unsigned long)wargs.target_cid;
    if (wargs.flags & DIOSIX_WAIT_EVENT_SECURITY_TRAP_FLAG)
        poll_arg |= DIOSIX_WAIT_EVENT_SECURITY_TRAP_FLAG;
    pa = virt_to_phys(kev);

    while (1) {
        ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_POLL_EVENT,
                        (unsigned long)pa, sizeof(*kev),
                        poll_arg, 0, 0, 0);
        if (ret.error) {
            ret_val = diosix_sbi_to_errno(ret.error);
            break;
        }
        if (ret.value == 1) {
            memcpy(&wargs.event, kev, sizeof(*kev));
            if (copy_to_user((void __user *)arg, &wargs, sizeof(wargs))) {
                ret_val = -EFAULT;
                break;
            }
            ret_val = 0;
            break;
        }
        if (wargs.flags & DIOSIX_WAIT_FLAG_NONBLOCK) {
            ret_val = -EAGAIN;
            break;
        }
        if (signal_pending(current)) {
            ret_val = -ERESTARTSYS;
            break;
        }
        schedule_timeout_interruptible(msecs_to_jiffies(DIOSIX_EVENT_POLL_MS));
    }

    kfree(kev);
    return ret_val;
}

static long diosix_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    struct sbiret ret;

    /* Defense-in-depth: enforce admin capability for all hypervisor ioctls. */
    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;

    switch (cmd) {
    case IOCTL_DROP_TRUST:
        ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_DROP_TRUST, 0, 0, 0, 0, 0, 0);
        if (ret.error)
            return diosix_sbi_to_errno(ret.error);
        return 0;

    case IOCTL_GET_INFO:
        return handle_get_info(arg);

    case IOCTL_RUN:
        return handle_run_guest(arg);

    case IOCTL_TERMINATE: {
        struct terminate_args targs;
        if (copy_from_user(&targs, (void __user *)arg, sizeof(targs)))
            return -EFAULT;
        ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_TERMINATE,
                        targs.target_id, targs.exit_code, 0, 0, 0, 0);
        return ret.error ? diosix_sbi_to_errno(ret.error) : 0;
    }

    case IOCTL_YIELD:
        ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_YIELD, 0, 0, 0, 0, 0, 0);
        return diosix_sbi_to_errno(ret.error);

    case IOCTL_WAIT_EVENT:
        return handle_wait_event(arg);

    case IOCTL_SET_QUOTA: {
        struct quota_args *sbi_qargs = kzalloc(sizeof(*sbi_qargs), GFP_KERNEL);
        phys_addr_t pa;

        if (!sbi_qargs)
            return -ENOMEM;

        if (copy_from_user(sbi_qargs, (void __user *)arg, sizeof(*sbi_qargs))) {
            kfree(sbi_qargs);
            return -EFAULT;
        }

        pa = virt_to_phys(sbi_qargs);
        ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_SET_QUOTA,
                        (unsigned long)pa, 0, 0, 0, 0, 0);
        kfree(sbi_qargs);
        return ret.error ? diosix_sbi_to_errno(ret.error) : 0;
    }

    case IOCTL_GET_HV_INFO: {
        struct hypervisor_info *hv_info =
            kzalloc(sizeof(*hv_info), GFP_KERNEL);
        phys_addr_t pa;

        if (!hv_info)
            return -ENOMEM;

        pa = virt_to_phys(hv_info);
        ret = sbi_ecall(EXT_DIOSIX, DIOSIX_FUNC_GET_HV_INFO,
                        (unsigned long)pa, sizeof(*hv_info), 0, 0, 0, 0);
        if (ret.error) {
            kfree(hv_info);
            return diosix_sbi_to_errno(ret.error);
        }
        if (copy_to_user((void __user *)arg, hv_info, sizeof(*hv_info))) {
            kfree(hv_info);
            return -EFAULT;
        }
        kfree(hv_info);
        return 0;
    }

    case IOCTL_MAP_CHILD_MMIO:
    case IOCTL_DELEGATE_CHILD_IRQ:
        return diosix_ioctl_passthrough(cmd, arg);

    case IOCTL_GET_ENTROPY:
    case IOCTL_LIST_CHILDREN:
        return diosix_ioctl_children(cmd, arg);

    default:
        return diosix_ioctl_governance(file, cmd, arg);
    }
}

static const struct file_operations diosix_fops = {
    .owner          = THIS_MODULE,
    .open           = diosix_open,
    .release        = diosix_release,
    .mmap           = diosix_child_mem_mmap,
    .unlocked_ioctl = diosix_ioctl,
    .compat_ioctl   = compat_ptr_ioctl,
};

static struct miscdevice diosix_dev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name  = "diosix",
    .fops  = &diosix_fops,
    .mode  = 0600,
};

static int __init diosix_init(void)
{
    int ret = diosix_child_mem_init();
    if (ret) {
        pr_err("diosix: failed to allocate child_mem unmap buffer\n");
        return ret;
    }

    ret = misc_register(&diosix_dev);
    if (ret) {
        pr_err("diosix: failed to register /dev/diosix device\n");
        diosix_child_mem_exit();
        return ret;
    }
    dma_coerce_mask_and_coherent(diosix_dev.this_device, DMA_BIT_MASK(64));
    pr_info("diosix: /dev/diosix hypercall bridge registered\n");

    ret = init_diosix_net();
    if (ret) {
        misc_deregister(&diosix_dev);
        diosix_child_mem_exit();
        return ret;
    }
    return 0;
}

static void __exit diosix_exit(void)
{
    cleanup_diosix_net();
    misc_deregister(&diosix_dev);
    diosix_child_mem_exit();
    pr_info("diosix: /dev/diosix device unregistered\n");
}

module_init(diosix_init);
module_exit(diosix_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("Chris Williams <chrisw@diosix.org>");
MODULE_DESCRIPTION("Diosix Hypervisor Guest Interface Driver");
MODULE_VERSION("1.0");
