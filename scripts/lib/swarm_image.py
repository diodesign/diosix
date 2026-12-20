# Hybrid GPT Image, FAT32 ESP, ext4 Staging & QEMU Runner Helper for Swarms.
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

import os
from pathlib import Path
import shutil
import stat
import subprocess


REQ_TOOLS = (
    "sfdisk",
    "mkfs.vfat",
    "mcopy",
    "mmd",
    "mke2fs",
    "truncate",
    "dd",
)


def find_objcopy():
    for cand in (
        "llvm-objcopy",
        "riscv64-unknown-elf-objcopy",
        "riscv64-linux-gnu-objcopy",
        "objcopy",
    ):
        if shutil.which(cand):
            return cand
    raise RuntimeError("Missing host objcopy (llvm-objcopy or objcopy).")


def check_host_tools():
    missing = [t for t in REQ_TOOLS if not shutil.which(t)]
    if missing:
        joined = ", ".join(missing)
        raise RuntimeError(
            f"Missing host utilities: {joined}. "
            "Install dosfstools, mtools, util-linux, and e2fsprogs."
        )
    return find_objcopy()


def run_cmd(argv, cwd=None, quiet=True):
    kwargs = {"cwd": str(cwd)} if cwd else {}
    if quiet:
        kwargs["stdout"] = subprocess.DEVNULL
        kwargs["stderr"] = subprocess.PIPE
    res = subprocess.run(argv, text=True, **kwargs)
    if res.returncode != 0:
        err = (res.stderr or "").strip() if quiet else ""
        raise RuntimeError(f"Command failed ({' '.join(argv[:3])}): {err}")


def dir_size_mb(path):
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for fn in files:
            fp = os.path.join(root, fn)
            if not os.path.islink(fp):
                total += os.path.getsize(fp)
    return (total // (1024 * 1024)) + 1


def write_extlinux_conf(path, swarm_name):
    txt = (
        f"menu title Diosix Swarm Appliance ({swarm_name})\n"
        f"timeout 20\n"
        f"default {swarm_name}-live\n\n"
        f"label {swarm_name}-live\n"
        f"    menu label {swarm_name} (Live Autonomous Swarm)\n"
        f"    kernel /boot/vmdiosix.elf\n"
        f"    append diosix.mode=live diosix.swarm=1 diosix.agent=1 "
        "console=ttyS0,115200 earlycon\n\n"
        f"label {swarm_name}-persistent\n"
        f"    menu label {swarm_name} (Persistent Storage)\n"
        f"    kernel /boot/vmdiosix.elf\n"
        f"    append diosix.swarm=1 diosix.agent=1 "
        "console=ttyS0,115200 earlycon\n\n"
        f"label {swarm_name}-install\n"
        f"    menu label {swarm_name} (Install to Disk)\n"
        f"    kernel /boot/vmdiosix.elf\n"
        f"    append diosix.mode=install diosix.swarm=1 diosix.agent=1 "
        "console=ttyS0,115200 earlycon\n"
    )
    Path(path).write_text(txt, encoding="utf-8")


FIT_ITS_TEXT = """/dts-v1/;

/ {
    description = "Diosix M-Mode Bare-Metal Hypervisor FIT Image";
    #address-cells = <2>;

    images {
        opensbi {
            description = "Diosix M-Mode Hypervisor (vmdiosix.bin)";
            data = /incbin/("vmdiosix.bin");
            type = "firmware";
            os = "opensbi";
            arch = "riscv";
            compression = "none";
            load = <0x0 0x80000000>;
            entry = <0x0 0x80000000>;
        };
    };

    configurations {
        default = "config-1";
        config-1 {
            description = "Diosix M-Mode Boot Configuration";
            firmware = "opensbi";
        };
    };
};
"""


def build_esp_image(tmp_dir, objcopy_bin, hv_bin, swarm_name, esp_mb=240):
    esp_img = tmp_dir / "esp.img"
    run_cmd(["truncate", "-s", f"{esp_mb}M", str(esp_img)])
    run_cmd(["mkfs.vfat", "-F", "32", "-n", "ESP_BOOT", str(esp_img)])
    run_cmd(
        [
            "mmd",
            "-i",
            str(esp_img),
            "::/extlinux",
            "::/boot",
            "::/EFI",
            "::/EFI/BOOT",
        ]
    )

    ext_conf = tmp_dir / "extlinux.conf"
    write_extlinux_conf(ext_conf, swarm_name)
    flat_bin = tmp_dir / "vmdiosix.bin"
    run_cmd([objcopy_bin, "-O", "binary", str(hv_bin), str(flat_bin)])
    fit_its = tmp_dir / "vmdiosix.its"
    fit_its.write_text(FIT_ITS_TEXT, encoding="utf-8")

    run_cmd(
        [
            "mcopy",
            "-i",
            str(esp_img),
            str(ext_conf),
            "::/extlinux/extlinux.conf",
        ]
    )
    run_cmd(["mcopy", "-i", str(esp_img), str(hv_bin), "::/boot/vmdiosix.elf"])
    run_cmd(
        [
            "mcopy",
            "-i",
            str(esp_img),
            str(hv_bin),
            "::/EFI/BOOT/BOOTRISCV64.EFI",
        ]
    )
    run_cmd(
        ["mcopy", "-i", str(esp_img), str(flat_bin), "::/boot/vmdiosix.bin"]
    )
    run_cmd(["mcopy", "-i", str(esp_img), str(fit_its), "::/boot/vmdiosix.its"])

    if shutil.which("mkimage"):
        itb = tmp_dir / "u-boot.itb"
        try:
            run_cmd(
                ["mkimage", "-f", "vmdiosix.its", "u-boot.itb"],
                cwd=tmp_dir,
            )
            if itb.is_file():
                run_cmd(
                    ["mcopy", "-i", str(esp_img), str(itb), "::/u-boot.itb"]
                )
        except RuntimeError:
            pass
    return esp_img


def stage_images_and_apks(repo_root, staging_dir, node_elf):
    common_sh = repo_root / "scripts" / "lib" / "buildroot_common.sh"
    run_cmd(
        [
            "bash",
            "-c",
            'set -e; . "$1"; stage_builtin_guest_images "$2" "$3"',
            "_",
            str(common_sh),
            str(node_elf),
            str(staging_dir),
        ],
        cwd=repo_root,
    )


def _find_debugfs():
    found = shutil.which("debugfs")
    if found:
        return found
    for cand in ("/usr/sbin/debugfs", "/sbin/debugfs"):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def verify_ext4_root_ownership(img_path):
    """Verify every inode inside a DIOSIX_DATA ext4 image is owned 0:0."""
    dbg = _find_debugfs()
    if not dbg:
        return
    queue = ["/"]
    visited = set()
    bad = []
    while queue:
        cur = queue.pop(0)
        if cur in visited:
            continue
        visited.add(cur)
        res = subprocess.run(
            [dbg, "-R", f"ls -l {cur}", str(img_path)],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"debugfs failed inspecting '{cur}' in {img_path}"
            )
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) < 8:
                continue
            try:
                int(parts[0])
                mode_oct = parts[1]
                uid = int(parts[3])
                gid = int(parts[4])
            except ValueError:
                continue
            name = parts[-1]
            if uid != 0 or gid != 0:
                entry = name if cur == "/" else f"{cur}/{name}"
                bad.append(f"{entry} ({uid}:{gid})")
            if name in (".", "..", "lost+found"):
                continue
            # Directory mode in debugfs starts with '4' (e.g., 40755).
            if mode_oct.startswith("4"):
                nxt = f"/{name}" if cur == "/" else f"{cur}/{name}"
                queue.append(nxt)
    if bad:
        sample = ", ".join(bad[:8])
        raise RuntimeError(
            f"DIOSIX_DATA non-root inode ownership detected (DSX-020): "
            f"{sample}"
        )


def _unshare_root_works():
    if not shutil.which("unshare"):
        return False
    res = subprocess.run(
        ["unshare", "-r", "true"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


def build_data_image(tmp_dir, staging_dir, req_data_mb):
    need_mb = dir_size_mb(staging_dir) + 96
    data_mb = max(req_data_mb, need_mb)
    data_img = tmp_dir / "data.img"
    run_cmd(["truncate", "-s", f"{data_mb}M", str(data_img)])

    mke2fs_argv = [
        "mke2fs",
        "-F",
        "-q",
        "-t",
        "ext4",
        "-E",
        "root_owner=0:0",
        "-d",
        str(staging_dir),
        "-L",
        "DIOSIX_DATA",
        str(data_img),
        f"{data_mb}M",
    ]
    if os.geteuid() == 0:
        run_cmd(["chown", "-R", "-h", "0:0", str(staging_dir)])
        run_cmd(mke2fs_argv)
    elif shutil.which("fakeroot"):
        run_cmd(
            [
                "fakeroot",
                "--",
                "sh",
                "-c",
                'chown -R -h 0:0 "$1" && shift && exec "$@"',
                "_",
                str(staging_dir),
                *mke2fs_argv,
            ]
        )
    elif _unshare_root_works():
        run_cmd(["unshare", "-r", "--", *mke2fs_argv])
    else:
        raise RuntimeError(
            "Cannot create root-owned (0:0) DIOSIX_DATA ext4 image without "
            "root privileges, fakeroot, or unshare -r (DSX-020)."
        )

    verify_ext4_root_ownership(data_img)
    return data_img, data_mb


def assemble_gpt_image(
    esp_img, data_img, out_img, esp_mb, data_mb, sensitive=False
):
    esp_start = 4096
    esp_sectors = esp_mb * 1024 * 1024 // 512
    data_start = esp_start + esp_sectors
    data_sectors = data_mb * 1024 * 1024 // 512
    total_mb = esp_mb + data_mb + 16
    esp_type = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
    data_type = "0FC63DE6-8442-43D4-BA40-5242857580A6"

    out_img = Path(os.path.abspath(str(out_img)))
    if out_img.is_symlink():
        raise RuntimeError(f"Refusing symlink output image path: {out_img}")
    if out_img.parent.is_symlink():
        raise RuntimeError(
            f"Refusing symlink output directory: {out_img.parent}"
        )
    out_img.parent.mkdir(parents=True, exist_ok=True)
    # DSX-040: Open output image with O_NOFOLLOW (and 0o600 when credentialed)
    # before writing so symlinks are never followed and credentialed images
    # are never world-readable.
    init_mode = 0o600 if sensitive else 0o644
    flags = (
        os.O_CREAT | os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(str(out_img), flags, init_mode)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RuntimeError(
                f"Refusing non-regular output image path: {out_img}"
            )
        if sensitive:
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    run_cmd(["truncate", "-s", f"{total_mb}M", str(out_img)])
    script = (
        "label: gpt\nunit: sectors\nsector-size: 512\n\n"
        f'start={esp_start}, size={esp_sectors}, type={esp_type}, '
        'name="ESP_BOOT", bootable\n'
        f'start={data_start}, size={data_sectors}, type={data_type}, '
        'name="DIOSIX_DATA"\n'
    )
    res = subprocess.run(
        ["sfdisk", "-q", str(out_img)],
        input=script,
        text=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    if res.returncode != 0:
        raise RuntimeError(f"sfdisk failed: {res.stderr.strip()}")

    run_cmd(
        [
            "dd",
            f"if={esp_img}",
            f"of={out_img}",
            "bs=512",
            f"seek={esp_start}",
            "conv=notrunc",
            "status=none",
        ]
    )
    run_cmd(
        [
            "dd",
            f"if={data_img}",
            f"of={out_img}",
            "bs=512",
            f"seek={data_start}",
            "conv=notrunc",
            "status=none",
        ]
    )
    if sensitive:
        fd = os.open(str(out_img), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fchmod(fd, 0o600)
            mode = stat.S_IMODE(os.fstat(fd).st_mode)
            if (mode & 0o077) != 0:
                raise RuntimeError(
                    f"Credentialed image {out_img} has unsafe mode {oct(mode)}"
                )
        finally:
            os.close(fd)
    return total_mb


import swarm_runner  # noqa: E402

RUNNER_TEMPLATE = swarm_runner.RUNNER_TEMPLATE
write_run_script = swarm_runner.write_run_script
