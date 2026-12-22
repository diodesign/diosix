# U-Boot Diskless M-Mode Network Boot Script for Raspberry Pi TFTP Server.
# Compile into boot.scr on board microSD/SPI flash via:
#   mkimage -A riscv -O linux -T script -C none -d boot.cmd boot.scr
#
# Hardening (DSX-066):
#   - Every step is chained with `&&`; any fetch or verification error halts
#     boot immediately (never jumps to uninitialized or untrusted DRAM).
#   - Requires either a verified U-Boot FIT signature (`use_fit=1`, anchored
#     in SPL/ROM keys) OR pinned SHA-384 digests (`hv_sha384` and `fdt_sha384`
#     stored in read-only U-Boot environment/ROM) before calling `mexec`.
#
# Defaults assume DRAM base 0x80000000 (use 0x40200000 on Allwinner D1 R-01).

setenv autoload no
if test "${ethaddr}" = ""; then
    usb start || exit 1
fi
dhcp || exit 1

if test "${board_dir}" = ""; then
    if setexpr board_dir gsub : - "${ethaddr}"; then
        echo "Using normalized TFTP board_dir=${board_dir}"
    else
        echo "ERROR: Cannot normalize ethaddr; set hyphenated board_dir (e.g. 02-42-00-00-00-11)."
        exit 1
    fi
fi
if test "${hv_addr}" = ""; then
    setenv hv_addr 0x80000000
fi
if test "${fdt_addr}" = ""; then
    setenv fdt_addr 0x88000000
fi
if test "${fit_addr}" = ""; then
    setenv fit_addr 0x84000000
fi

if test "${use_fit}" = "1"; then
    echo "Fetching signed FIT image from ${serverip}:${board_dir}..."
    tftpboot ${fit_addr} ${board_dir}/vmdiosix.itb && \
        iminfo ${fit_addr} && \
        imxtract ${fit_addr} vmdiosix ${hv_addr} && \
        setenv hv_size "${filesize}" && \
        imxtract ${fit_addr} fdt ${fdt_addr} && \
        fdt addr ${fdt_addr} && \
        fdt header && \
        echo "Verified FIT; jumping to M-mode at ${hv_addr} (${hv_size} B)..." && \
        mexec ${hv_addr} ${fdt_addr} ${hv_size}
    echo "ERROR: Verified FIT boot failed; halting."
    exit 1
fi

if test "${hv_sha384}" = "" || test "${fdt_sha384}" = ""; then
    echo "ERROR: Refusing unverified TFTP boot (set use_fit=1 or pin hv_sha384 & fdt_sha384)."
    exit 1
fi

echo "Fetching & verifying Diosix hypervisor from ${serverip}:${board_dir}..."
tftpboot ${hv_addr} ${board_dir}/vmdiosix.bin && \
    setenv hv_size "${filesize}" && \
    hash sha384 ${hv_addr} ${hv_size} hv_got && \
    test "${hv_got}" = "${hv_sha384}" && \
    tftpboot ${fdt_addr} ${board_dir}/board.dtb && \
    setenv fdt_size "${filesize}" && \
    hash sha384 ${fdt_addr} ${fdt_size} fdt_got && \
    test "${fdt_got}" = "${fdt_sha384}" && \
    fdt addr ${fdt_addr} && \
    fdt header && \
    echo "SHA-384 verified; jumping to M-mode at ${hv_addr} (DTB ${fdt_addr})..." && \
    mexec ${hv_addr} ${fdt_addr} ${hv_size}

echo "ERROR: TFTP fetch or SHA-384 verification failed; halting."
exit 1
