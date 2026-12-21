// SPDX-License-Identifier: MIT
/*
 * Diosix Hypervisor Guest Character Driver - Foreign Child Memory Aperture.
 *
 * Manages /dev/diosix child RAM Stage-2 mappings, fork-safe VMA refcounting,
 * and OOM-safe full-aperture teardown on unmap or file release.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 */

#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/io.h>
#include <linux/minmax.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <asm/sbi.h>

#include "diosix.h"

static DEFINE_MUTEX(diosix_child_mem_mutex);
static struct file *diosix_child_mem_owner;
static atomic_t diosix_child_mem_vmas = ATOMIC_INIT(0);
static u64 diosix_child_mem_mapped_base;
static u64 diosix_child_mem_mapped_size;
static bool diosix_child_mem_mapping_in_progress;
static bool diosix_child_mem_stale_mapping;
static bool diosix_child_mem_read_only;
static struct unmap_child_mem_args *diosix_unmap_arg_buf;

int diosix_child_mem_init(void)
{
    void *page = (void *)get_zeroed_page(GFP_KERNEL);

    if (!page)
        return -ENOMEM;

    mutex_lock(&diosix_child_mem_mutex);
    diosix_unmap_arg_buf = page;
    mutex_unlock(&diosix_child_mem_mutex);
    return 0;
}

void diosix_child_mem_exit(void)
{
    mutex_lock(&diosix_child_mem_mutex);
    if (diosix_unmap_arg_buf) {
        memzero_explicit(diosix_unmap_arg_buf, PAGE_SIZE);
        free_page((unsigned long)diosix_unmap_arg_buf);
        diosix_unmap_arg_buf = NULL;
    }
    mutex_unlock(&diosix_child_mem_mutex);
}

static bool diosix_child_mem_can_use_locked(struct file *file)
{
    return !diosix_child_mem_owner || diosix_child_mem_owner == file;
}

/*
 * Caller must hold diosix_child_mem_mutex. Uses the pre-allocated page-aligned
 * argument buffer so teardown during release or copy_to_user rollback cannot
 * fail with -ENOMEM.
 */
static long diosix_unmap_stage2_range_locked(u64 base, u64 size)
{
    struct sbiret ret;

    if (!diosix_unmap_arg_buf)
        return -ENOMEM;

    diosix_unmap_arg_buf->parent_gpa = base;
    diosix_unmap_arg_buf->size = size;
    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_UNMAP_CHILD_MEM,
        (unsigned long)virt_to_phys(diosix_unmap_arg_buf),
        0,
        0,
        0,
        0,
        0
    );
    memzero_explicit(diosix_unmap_arg_buf, sizeof(*diosix_unmap_arg_buf));
    return ret.error ? diosix_sbi_to_errno(ret.error) : 0;
}

static void diosix_child_mem_vma_open(struct vm_area_struct *vma)
{
    atomic_inc(&diosix_child_mem_vmas);
}

static void diosix_child_mem_vma_close(struct vm_area_struct *vma)
{
    atomic_dec(&diosix_child_mem_vmas);
}

static const struct vm_operations_struct diosix_child_mem_vm_ops = {
    .open  = diosix_child_mem_vma_open,
    .close = diosix_child_mem_vma_close,
};

void diosix_child_mem_release(struct file *file)
{
    mutex_lock(&diosix_child_mem_mutex);
    if (diosix_child_mem_owner == file) {
        u64 base = diosix_child_mem_mapped_size ?
            diosix_child_mem_mapped_base : DIOSIX_CHILD_MEM_BASE;
        u64 size = diosix_child_mem_mapped_size ?
            diosix_child_mem_mapped_size : DIOSIX_CHILD_MEM_MAX_SIZE;
        long rc = diosix_unmap_stage2_range_locked(base, size);

        if (rc == 0) {
            diosix_child_mem_mapped_base = 0;
            diosix_child_mem_mapped_size = 0;
            diosix_child_mem_stale_mapping = false;
            diosix_child_mem_read_only = false;
        } else {
            /*
             * Retain mapped_base/mapped_size and latch stale_mapping so
             * neither mmap() nor IOCTL_MAP_CHILD_MEM can reuse or expose the
             * aperture until an explicit IOCTL_UNMAP_CHILD_MEM succeeds.
             */
            pr_err(
                "diosix: child_mem unmap failed on release "
                "(base=0x%llx size=0x%llx rc=%ld); locking aperture\n",
                (unsigned long long)base,
                (unsigned long long)size,
                rc
            );
            diosix_child_mem_mapped_base = base;
            diosix_child_mem_mapped_size = size;
            diosix_child_mem_stale_mapping = true;
        }
        diosix_child_mem_owner = NULL;
    }
    mutex_unlock(&diosix_child_mem_mutex);
}

long diosix_handle_map_child_mem(struct file *file, unsigned long arg)
{
    struct map_child_mem_args args;
    struct map_child_mem_args *sbi_margs;
    phys_addr_t margs_pa;
    u64 max_gpa = DIOSIX_CHILD_MEM_BASE + DIOSIX_CHILD_MEM_MAX_SIZE;
    struct sbiret ret;
    unsigned long not_copied;

    if (copy_from_user(&args, (void __user *)arg, sizeof(args)))
        return -EFAULT;

    if (args.parent_gpa == 0)
        args.parent_gpa = DIOSIX_CHILD_MEM_BASE;

    if (args.size == 0 || args.size > DIOSIX_CHILD_MEM_MAX_SIZE)
        return -EINVAL;

    if ((args.flags & ~DIOSIX_MAP_CHILD_VALID_MASK) != 0)
        return -EINVAL;

    if ((args.flags & DIOSIX_MAP_CHILD_READ_ONLY_NO_ALLOC) &&
        (args.flags & DIOSIX_MAP_CHILD_WRITE))
        return -EINVAL;

    if ((args.parent_gpa & (PAGE_SIZE - 1)) ||
        (args.child_gpa & (PAGE_SIZE - 1)) ||
        (args.size & (PAGE_SIZE - 1)))
        return -EINVAL;

    if (args.child_gpa + args.size < args.child_gpa)
        return -EINVAL;

    if (args.parent_gpa < DIOSIX_CHILD_MEM_BASE ||
        args.parent_gpa + args.size < args.parent_gpa ||
        args.parent_gpa + args.size > max_gpa)
        return -EINVAL;

    sbi_margs = kzalloc(sizeof(*sbi_margs), GFP_KERNEL);
    if (!sbi_margs)
        return -ENOMEM;

    memcpy(sbi_margs, &args, sizeof(args));
    margs_pa = virt_to_phys(sbi_margs);

    mutex_lock(&diosix_child_mem_mutex);
    if (!diosix_child_mem_can_use_locked(file) ||
        diosix_child_mem_mapping_in_progress ||
        diosix_child_mem_stale_mapping ||
        diosix_child_mem_mapped_size != 0 ||
        atomic_read(&diosix_child_mem_vmas) > 0) {
        mutex_unlock(&diosix_child_mem_mutex);
        kfree_sensitive(sbi_margs);
        return -EBUSY;
    }

    /*
     * Reserve ownership and block concurrent mmap/map/unmap calls with
     * mapping_in_progress until copy_to_user() completes, avoiding holding
     * the mutex across user memory faults while preventing TOCTOU races.
     */
    diosix_child_mem_mapping_in_progress = true;
    diosix_child_mem_owner = file;

    ret = sbi_ecall(
        EXT_DIOSIX,
        DIOSIX_FUNC_MAP_CHILD_MEM,
        (unsigned long)margs_pa,
        0,
        0,
        0,
        0,
        0
    );
    if (ret.error) {
        diosix_child_mem_mapping_in_progress = false;
        diosix_child_mem_owner = NULL;
        mutex_unlock(&diosix_child_mem_mutex);
        kfree_sensitive(sbi_margs);
        return diosix_sbi_to_errno(ret.error);
    }
    mutex_unlock(&diosix_child_mem_mutex);
    kfree_sensitive(sbi_margs);

    not_copied = copy_to_user((void __user *)arg, &args, sizeof(args));

    mutex_lock(&diosix_child_mem_mutex);
    if (not_copied == 0) {
        diosix_child_mem_mapped_base = args.parent_gpa;
        diosix_child_mem_mapped_size = args.size;
        diosix_child_mem_read_only =
            !!(args.flags & DIOSIX_MAP_CHILD_READ_ONLY_NO_ALLOC);
        diosix_child_mem_mapping_in_progress = false;
        mutex_unlock(&diosix_child_mem_mutex);
        return 0;
    }

    if (diosix_child_mem_owner == file &&
        atomic_read(&diosix_child_mem_vmas) == 0) {
        long rc = diosix_unmap_stage2_range_locked(args.parent_gpa, args.size);

        if (rc == 0) {
            diosix_child_mem_mapped_base = 0;
            diosix_child_mem_mapped_size = 0;
            diosix_child_mem_stale_mapping = false;
            diosix_child_mem_read_only = false;
            diosix_child_mem_owner = NULL;
        } else {
            pr_err(
                "diosix: child_mem rollback unmap failed "
                "(base=0x%llx size=0x%llx rc=%ld); locking aperture\n",
                (unsigned long long)args.parent_gpa,
                (unsigned long long)args.size,
                rc
            );
            diosix_child_mem_mapped_base = args.parent_gpa;
            diosix_child_mem_mapped_size = args.size;
            diosix_child_mem_stale_mapping = true;
            diosix_child_mem_owner = NULL;
        }
    }
    diosix_child_mem_mapping_in_progress = false;
    mutex_unlock(&diosix_child_mem_mutex);
    return -EFAULT;
}

long diosix_handle_unmap_child_mem(struct file *file, unsigned long arg)
{
    struct unmap_child_mem_args args;
    u64 max_gpa = DIOSIX_CHILD_MEM_BASE + DIOSIX_CHILD_MEM_MAX_SIZE;
    u64 unmap_base;
    u64 unmap_end;
    long rc;

    if (copy_from_user(&args, (void __user *)arg, sizeof(args)))
        return -EFAULT;

    if (args.parent_gpa == 0)
        args.parent_gpa = DIOSIX_CHILD_MEM_BASE;

    if (args.size == 0 || args.size > DIOSIX_CHILD_MEM_MAX_SIZE)
        return -EINVAL;

    if ((args.parent_gpa & (PAGE_SIZE - 1)) ||
        (args.size & (PAGE_SIZE - 1)))
        return -EINVAL;

    if (args.parent_gpa < DIOSIX_CHILD_MEM_BASE ||
        args.parent_gpa + args.size < args.parent_gpa ||
        args.parent_gpa + args.size > max_gpa)
        return -EINVAL;

    mutex_lock(&diosix_child_mem_mutex);
    if (diosix_child_mem_mapping_in_progress ||
        !diosix_child_mem_can_use_locked(file) ||
        atomic_read(&diosix_child_mem_vmas) > 0) {
        mutex_unlock(&diosix_child_mem_mutex);
        return -EBUSY;
    }

    unmap_base = args.parent_gpa;
    unmap_end = args.parent_gpa + args.size;
    if (diosix_child_mem_mapped_size > 0) {
        u64 tracked_end =
            diosix_child_mem_mapped_base + diosix_child_mem_mapped_size;
        unmap_base = min_t(u64, unmap_base, diosix_child_mem_mapped_base);
        unmap_end = max_t(u64, unmap_end, tracked_end);
    }

    rc = diosix_unmap_stage2_range_locked(unmap_base, unmap_end - unmap_base);
    if (!rc) {
        diosix_child_mem_mapped_base = 0;
        diosix_child_mem_mapped_size = 0;
        diosix_child_mem_stale_mapping = false;
        diosix_child_mem_read_only = false;
        diosix_child_mem_owner = NULL;
    }
    mutex_unlock(&diosix_child_mem_mutex);
    return rc;
}

int diosix_child_mem_mmap(struct file *file, struct vm_area_struct *vma)
{
    unsigned long size;
    unsigned long pfn = vma->vm_pgoff;
    unsigned long base_pfn =
        (unsigned long)(DIOSIX_CHILD_MEM_BASE >> PAGE_SHIFT);
    unsigned long max_pfn = (unsigned long)(
        (DIOSIX_CHILD_MEM_BASE + DIOSIX_CHILD_MEM_MAX_SIZE) >> PAGE_SHIFT);
    u64 gpa;

    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;

    if (vma->vm_flags & VM_EXEC)
        return -EPERM;

    if (vma->vm_end <= vma->vm_start)
        return -EINVAL;

    size = vma->vm_end - vma->vm_start;
    if (size == 0 || size > DIOSIX_CHILD_MEM_MAX_SIZE)
        return -EINVAL;

    if (pfn == 0)
        pfn = base_pfn;

    if (pfn < base_pfn || pfn >= max_pfn)
        return -EINVAL;

    if ((size >> PAGE_SHIFT) > (max_pfn - pfn))
        return -EINVAL;

    gpa = (u64)pfn << PAGE_SHIFT;
    vm_flags_clear(vma, VM_MAYEXEC);
    vm_flags_set(
        vma,
        VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP | VM_DONTCOPY
    );
    vma->vm_ops = &diosix_child_mem_vm_ops;

    mutex_lock(&diosix_child_mem_mutex);
    if (diosix_child_mem_mapping_in_progress ||
        diosix_child_mem_stale_mapping ||
        !diosix_child_mem_can_use_locked(file)) {
        mutex_unlock(&diosix_child_mem_mutex);
        return -EBUSY;
    }
    if (diosix_child_mem_mapped_size == 0 ||
        gpa < diosix_child_mem_mapped_base ||
        gpa + size < gpa ||
        gpa + size >
            diosix_child_mem_mapped_base + diosix_child_mem_mapped_size) {
        mutex_unlock(&diosix_child_mem_mutex);
        return -EINVAL;
    }
    if (diosix_child_mem_read_only) {
        if (vma->vm_flags & VM_WRITE) {
            mutex_unlock(&diosix_child_mem_mutex);
            return -EPERM;
        }
        vm_flags_clear(vma, VM_MAYWRITE);
    }
    if (remap_pfn_range(vma, vma->vm_start, pfn, size, vma->vm_page_prot)) {
        mutex_unlock(&diosix_child_mem_mutex);
        return -EAGAIN;
    }
    atomic_inc(&diosix_child_mem_vmas);
    diosix_child_mem_owner = file;
    mutex_unlock(&diosix_child_mem_mutex);

    return 0;
}
