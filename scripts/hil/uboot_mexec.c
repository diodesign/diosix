/* Reference OpenSBI M-mode Handoff Extension + U-Boot `mexec` Command.
 *
 * Allows stock S-mode U-Boot Proper to load a cryptographically verified
 * `vmdiosix.bin` + `board.dtb` and hand off to the hypervisor entry point in
 * Machine mode (M-mode): a0 = hartid, a1 = dtb_pa.
 *
 * Hardening (DSX-066):
 *   - Strict atomic one-shot latch (`mexec_locked`) permanently disabling
 *     `SBI_EXT_DIOSIX_MEXEC` once entered or explicitly locked at boot.
 *   - DRAM physical bounds, page/DTB alignment, non-overlap, and FDT_MAGIC
 *     validation before touching CSRs or jumping.
 *   - Mandatory cryptographic verification hook (`diosix_mexec_verify_payload`)
 *     anchored in ROM/SPL (SHA-384 / verified FIT / ML-DSA-87); fails closed
 *     if no platform verifier approves the payload and DTB.
 *   - Secondary-hart parking hook and full M-mode CSR/PMP reset before jump.
 *
 * Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
 * SPDX-License-Identifier: MIT
 */

#include <stddef.h>
#include <stdint.h>

#define SBI_EXT_DIOSIX_MEXEC  0x09000d10UL
#define SBI_FID_JUMP_MMODE    0x0UL
#define SBI_FID_LOCK_MEXEC    0x1UL

#define SBI_SUCCESS               0
#define SBI_ERR_FAILED           -1
#define SBI_ERR_NOT_SUPPORTED    -2
#define SBI_ERR_INVALID_PARAM    -3
#define SBI_ERR_DENIED           -4
#define SBI_ERR_INVALID_ADDRESS  -5

#ifndef DIOSIX_DRAM_BASE
#define DIOSIX_DRAM_BASE         0x80000000UL
#endif
#ifndef DIOSIX_DRAM_SIZE
#define DIOSIX_DRAM_SIZE         0x80000000UL
#endif
#ifndef DIOSIX_MAX_PAYLOAD_SIZE
#define DIOSIX_MAX_PAYLOAD_SIZE  (128UL * 1024UL * 1024UL)
#endif
#ifndef DIOSIX_MAX_DTB_SIZE
#define DIOSIX_MAX_DTB_SIZE      (2UL * 1024UL * 1024UL)
#endif

#define DIOSIX_PAGE_MASK         0xfffUL
#define DIOSIX_DTB_ALIGN_MASK    0x7UL
#define DIOSIX_FDT_MAGIC_BE      0xd00dfeedU
#define DIOSIX_FDT_MIN_SIZE      40U

/* ---------- Part A: OpenSBI Platform Vendor Handler (M-mode) ---------- */
#ifdef OPENSBI_PLATFORM_VENDOR_HANDLER

/* Atomic one-shot latch: once non-zero, SBI_EXT_DIOSIX_MEXEC permanently
 * returns SBI_ERR_DENIED so post-boot S-mode can never re-enter M-mode.
 */
static volatile uint32_t mexec_locked = 0U;

static inline uint32_t load_be32(const volatile uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static int range_in_dram(unsigned long base, unsigned long size)
{
    unsigned long dram_end = DIOSIX_DRAM_BASE + DIOSIX_DRAM_SIZE;
    unsigned long end;

    if (size == 0UL || base < DIOSIX_DRAM_BASE || dram_end < DIOSIX_DRAM_BASE)
        return 0;
    end = base + size;
    if (end < base || end > dram_end)
        return 0;
    return 1;
}

static int ranges_overlap(unsigned long a_base, unsigned long a_size,
                          unsigned long b_base, unsigned long b_size)
{
    unsigned long a_end = a_base + a_size;
    unsigned long b_end = b_base + b_size;
    return (a_base < b_end) && (b_base < a_end);
}

/* Minimal CSR helpers inside OpenSBI M-mode firmware. */
static inline void write_csr_satp(unsigned long v)
{
    __asm__ volatile("csrw satp, %0" :: "r"(v) : "memory");
}

static inline void write_csr_mie(unsigned long v)
{
    __asm__ volatile("csrw mie, %0" :: "r"(v) : "memory");
}

static inline void write_csr_medeleg(unsigned long v)
{
    __asm__ volatile("csrw medeleg, %0" :: "r"(v) : "memory");
}

static inline void write_csr_mideleg(unsigned long v)
{
    __asm__ volatile("csrw mideleg, %0" :: "r"(v) : "memory");
}

static inline void write_csr_mscratch(unsigned long v)
{
    __asm__ volatile("csrw mscratch, %0" :: "r"(v) : "memory");
}

static inline void write_csr_mtvec(unsigned long v)
{
    __asm__ volatile("csrw mtvec, %0" :: "r"(v) : "memory");
}

static inline void reset_pmp_csrs(void)
{
    __asm__ volatile("csrw pmpcfg0, zero" ::: "memory");
#if __riscv_xlen == 64
    __asm__ volatile("csrw pmpcfg2, zero" ::: "memory");
#else
    __asm__ volatile("csrw pmpcfg1, zero" ::: "memory");
    __asm__ volatile("csrw pmpcfg2, zero" ::: "memory");
    __asm__ volatile("csrw pmpcfg3, zero" ::: "memory");
#endif
}

static inline void clear_mstatus_mie(void)
{
    __asm__ volatile("csrc mstatus, %0" :: "r"(1UL << 3) : "memory");
}

/* Platform-supplied cryptographic verifier (SHA-384 / signed FIT / ML-DSA-87
 * anchored in ROM/SPL). Fails closed (returns non-zero) unless overridden by
 * board firmware implementing verified boot.
 */
__attribute__((weak))
int diosix_mexec_verify_payload(unsigned long entry_pa,
                                unsigned long payload_size,
                                unsigned long dtb_pa,
                                unsigned long dtb_size)
{
    (void)entry_pa;
    (void)payload_size;
    (void)dtb_pa;
    (void)dtb_size;
    return SBI_ERR_DENIED;
}

/* Platform-supplied secondary-hart parking hook (e.g., OpenSBI HSM stop).
 * SMP platforms MUST override this hook so all secondary harts are halted
 * and quiescent before DRAM verification and M-mode handoff. Fails closed
 * (SBI_ERR_DENIED) unless overridden or compiled with an explicit
 * DIOSIX_SINGLE_HART_PLATFORM override for single-hart SoCs.
 */
__attribute__((weak))
int diosix_mexec_park_secondary_harts(unsigned long boot_hartid)
{
    (void)boot_hartid;
#ifdef DIOSIX_SINGLE_HART_PLATFORM
    return SBI_SUCCESS;
#else
    return SBI_ERR_DENIED;
#endif
}

/* Explicitly seal SBI_EXT_DIOSIX_MEXEC before handing off to an OS kernel. */
int sbi_diosix_mexec_lock(void)
{
    __atomic_store_n(&mexec_locked, 1U, __ATOMIC_RELEASE);
    return SBI_SUCCESS;
}

/* Vendor extension entry called by OpenSBI sbi_ecall_vendor_handler().
 * fid  = SBI_FID_JUMP_MMODE (0) or SBI_FID_LOCK_MEXEC (1)
 * arg0 = physical entry address of vmdiosix.bin (4 KiB aligned, in DRAM)
 * arg1 = physical address of FDT blob (8-byte aligned, in DRAM, FDT_MAGIC)
 * arg2 = byte length of vmdiosix.bin payload (> 0, <= DIOSIX_MAX_PAYLOAD_SIZE)
 */
int sbi_diosix_mexec_handler(unsigned long fid, unsigned long entry_pa,
                             unsigned long dtb_pa, unsigned long payload_size,
                             unsigned long hartid)
{
    typedef void (*mmode_entry_fn)(unsigned long a0, unsigned long a1);
    const volatile uint8_t *fdt;
    uint32_t fdt_magic;
    uint32_t fdt_totalsize;

    if (fid == SBI_FID_LOCK_MEXEC)
        return sbi_diosix_mexec_lock();
    if (fid != SBI_FID_JUMP_MMODE)
        return SBI_ERR_NOT_SUPPORTED;

    /* Fail immediately if already locked post-boot. */
    if (__atomic_load_n(&mexec_locked, __ATOMIC_ACQUIRE) != 0U)
        return SBI_ERR_DENIED;

    /* Validate alignment and physical DRAM bounds before dereferencing. */
    if (entry_pa == 0UL || dtb_pa == 0UL ||
        payload_size == 0UL || payload_size > DIOSIX_MAX_PAYLOAD_SIZE)
        return SBI_ERR_INVALID_PARAM;
    if ((entry_pa & DIOSIX_PAGE_MASK) != 0UL ||
        (dtb_pa & DIOSIX_DTB_ALIGN_MASK) != 0UL)
        return SBI_ERR_INVALID_ADDRESS;
    if (!range_in_dram(entry_pa, payload_size) ||
        !range_in_dram(dtb_pa, DIOSIX_FDT_MIN_SIZE))
        return SBI_ERR_INVALID_ADDRESS;

    /* DSX-066: Acquire the one-shot latch, disable local M-mode interrupts,
     * and park all secondary harts BEFORE reading or verifying DRAM so no
     * concurrent S-mode hart can race and modify entry_pa/dtb_pa after
     * verification (eliminates SMP TOCTOU). On any subsequent failure,
     * mexec_locked remains permanently latched (fail-closed boot refusal).
     */
    if (__atomic_exchange_n(&mexec_locked, 1U, __ATOMIC_ACQ_REL) != 0U)
        return SBI_ERR_DENIED;

    clear_mstatus_mie();
    {
        int park_rc = diosix_mexec_park_secondary_harts(hartid);
        if (park_rc != SBI_SUCCESS)
            return park_rc;
    }
    __asm__ volatile("fence iorw, iorw" ::: "memory");

    /* Validate FDT header magic, size, DRAM bounds, and non-overlap on
     * quiescent DRAM.
     */
    fdt = (const volatile uint8_t *)(uintptr_t)dtb_pa;
    fdt_magic = load_be32(fdt);
    fdt_totalsize = load_be32(fdt + 4);
    if (fdt_magic != DIOSIX_FDT_MAGIC_BE ||
        fdt_totalsize < DIOSIX_FDT_MIN_SIZE ||
        fdt_totalsize > DIOSIX_MAX_DTB_SIZE ||
        !range_in_dram(dtb_pa, (unsigned long)fdt_totalsize))
        return SBI_ERR_INVALID_ADDRESS;
    if (ranges_overlap(entry_pa, payload_size,
                       dtb_pa, (unsigned long)fdt_totalsize))
        return SBI_ERR_INVALID_PARAM;

    /* Mandatory ROM/SPL cryptographic verification (SHA-384 / signed FIT). */
    if (diosix_mexec_verify_payload(entry_pa, payload_size,
                                    dtb_pa,
                                    (unsigned long)fdt_totalsize) != 0)
        return SBI_ERR_DENIED;

    write_csr_mie(0);
    write_csr_medeleg(0);
    write_csr_mideleg(0);
    write_csr_mscratch(0);
    write_csr_mtvec(entry_pa);
    write_csr_satp(0);
    reset_pmp_csrs();
    __asm__ volatile("fence iorw, iorw; sfence.vma; fence.i" ::: "memory");

    ((mmode_entry_fn)(uintptr_t)entry_pa)(hartid, dtb_pa);
    return SBI_SUCCESS;
}

#endif /* OPENSBI_PLATFORM_VENDOR_HANDLER */

/* ---------- Part B: U-Boot `mexec <entry_pa> <dtb_pa> <size>` ---------- */
#ifdef UBOOT_MEXEC_COMMAND

static inline long sbi_call_mexec(unsigned long fid, unsigned long entry_pa,
                                  unsigned long dtb_pa,
                                  unsigned long payload_size)
{
    register unsigned long a0 __asm__("a0") = entry_pa;
    register unsigned long a1 __asm__("a1") = dtb_pa;
    register unsigned long a2 __asm__("a2") = payload_size;
    register unsigned long a6 __asm__("a6") = fid;
    register unsigned long a7 __asm__("a7") = SBI_EXT_DIOSIX_MEXEC;
    __asm__ volatile("ecall"
                     : "+r"(a0), "+r"(a1)
                     : "r"(a2), "r"(a6), "r"(a7)
                     : "memory");
    return (long)a0;
}

int diosix_uboot_do_mexec(unsigned long entry_pa, unsigned long dtb_pa,
                          unsigned long payload_size)
{
    return (int)sbi_call_mexec(SBI_FID_JUMP_MMODE, entry_pa, dtb_pa,
                               payload_size);
}

int diosix_uboot_lock_mexec(void)
{
    return (int)sbi_call_mexec(SBI_FID_LOCK_MEXEC, 0, 0, 0);
}

#endif /* UBOOT_MEXEC_COMMAND */
