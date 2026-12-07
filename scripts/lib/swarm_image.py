# Hybrid GPT Image, FAT32 ESP, ext4 Staging & QEMU Runner Helper for Swarms.
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

import os
from pathlib import Path
import shutil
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


def build_data_image(tmp_dir, staging_dir, req_data_mb):
    need_mb = dir_size_mb(staging_dir) + 96
    data_mb = max(req_data_mb, need_mb)
    data_img = tmp_dir / "data.img"
    run_cmd(["truncate", "-s", f"{data_mb}M", str(data_img)])
    run_cmd(
        [
            "mke2fs",
            "-F",
            "-q",
            "-t",
            "ext4",
            "-d",
            str(staging_dir),
            "-L",
            "DIOSIX_DATA",
            str(data_img),
            f"{data_mb}M",
        ]
    )
    return data_img, data_mb


def assemble_gpt_image(esp_img, data_img, out_img, esp_mb, data_mb):
    esp_start = 4096
    esp_sectors = esp_mb * 1024 * 1024 // 512
    data_start = esp_start + esp_sectors
    data_sectors = data_mb * 1024 * 1024 // 512
    total_mb = esp_mb + data_mb + 16
    esp_type = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
    data_type = "0FC63DE6-8442-43D4-BA40-5242857580A6"

    out_img.parent.mkdir(parents=True, exist_ok=True)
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
    return total_mb


RUNNER_TEMPLATE = """#!/usr/bin/env bash
set -eo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
KERNEL="__KERNEL__"
IMG="__IMG__"
SMP=4
MEM="2G"
MODE="live"
SSH_PORT="2222"
SERIAL_LOG="${DIR}/__SWARM__-serial.log"
SSH_KEY="__DEFAULT_KEY__"
BAKED_KEYS=__BAKED_KEYS__
NO_RC=0
LOAD_RC="${DIOSIX_LOAD_RC:-0}"
RC_FILE_ARG="${DIOSIX_RC_FILE:-}"
SHOW_STATUS=0
REMOTE_CMD=""
EXTRA=()

require_arg() {
    if [ "$2" -lt 2 ]; then
        echo "Error: $1 requires a value" >&2
        exit 1
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --no-rc) NO_RC=1; shift ;;
        --load-rc) LOAD_RC=1; shift ;;
        --rc-file) require_arg "$1" $#; RC_FILE_ARG="$2"; shift 2 ;;
        --ssh-port) require_arg "$1" $#; SSH_PORT="$2"; shift 2 ;;
        --serial-log) require_arg "$1" $#; SERIAL_LOG="$2"; shift 2 ;;
        --ssh-key) require_arg "$1" $#; SSH_KEY="$2"; shift 2 ;;
        --smp) require_arg "$1" $#; SMP="$2"; shift 2 ;;
        --mem) require_arg "$1" $#; MEM="$2"; shift 2 ;;
        --mode) require_arg "$1" $#; MODE="$2"; shift 2 ;;
        --status) SHOW_STATUS=1; shift ;;
        --cmd) require_arg "$1" $#; REMOTE_CMD="$2"; shift 2 ;;
        *) EXTRA+=("$1"); shift ;;
    esac
done

find_diosixrc() {
    [ "$NO_RC" -eq 1 ] || [ "${DIOSIX_NO_RC:-0}" = "1" ] && return 1
    if [ -n "$RC_FILE_ARG" ]; then
        [ -f "$RC_FILE_ARG" ] && { printf '%s\\n' "$RC_FILE_ARG"; return 0; }
        return 1
    fi
    [ -f "${PWD}/.diosixrc" ] && {
        printf '%s\\n' "${PWD}/.diosixrc"
        return 0
    }
    [ "$LOAD_RC" != "1" ] && return 1
    local d="$PWD"
    while true; do
        [ -f "${d}/.diosixrc" ] && {
            printf '%s\\n' "${d}/.diosixrc"
            return 0
        }
        [ "$d" = "/" ] && break
        d="$(dirname "$d")"
    done
    return 1
}

qemu_has_exited() {
    [ -z "$QEMU_PID" ] && return 0
    kill -0 "$QEMU_PID" 2>/dev/null || return 0
    local st
    st=$(ps -o stat= -p "$QEMU_PID" 2>/dev/null | tr -d ' \\t')
    case "$st" in ""|Z*) return 0 ;; *) return 1 ;; esac
}

mkdir -p "$(dirname "$SSH_KEY")" "$(dirname "$SERIAL_LOG")"
if [ ! -f "$SSH_KEY" ] || [ ! -f "${SSH_KEY}.pub" ]; then
    rm -f "$SSH_KEY" "${SSH_KEY}.pub"
    ssh-keygen -q -t ecdsa -b 384 -N "" -f "$SSH_KEY"
    BAKED_KEYS=0
fi
chmod 600 "$SSH_KEY"
PUB_B64=$(awk '{print $2}' "${SSH_KEY}.pub")

APPEND="diosix.mode=${MODE} diosix.swarm=1 diosix.agent=1"
if [ "$BAKED_KEYS" -eq 0 ]; then
    APPEND="${APPEND} diosix.ssh_ecdsa384=${PUB_B64}"
fi
: > "$SERIAL_LOG"
QEMU_PID=""
cleanup() {
    if [ -n "$QEMU_PID" ] && ! qemu_has_exited; then
        kill "$QEMU_PID" 2>/dev/null || true
    fi
    [ -n "$QEMU_PID" ] && wait "$QEMU_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

KNOWN_HOSTS="$(dirname "$SSH_KEY")/.__SWARM__-known_hosts"
touch "$KNOWN_HOSTS"; chmod 600 "$KNOWN_HOSTS"
ssh-keygen -R "[127.0.0.1]:${SSH_PORT}" -f "$KNOWN_HOSTS" \\
    >/dev/null 2>&1 || true

echo "Serial log : ${SERIAL_LOG}"
echo "SSH target : ssh -i ${SSH_KEY} -p ${SSH_PORT} root@127.0.0.1"
NET_OPTS="user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22"
__EXPOSE_SETUP__
qemu-system-riscv64 \\
    -M virt -cpu rv64,h=true,smstateen=true,sstc=true,v=true \\
    -smp "$SMP" -m "$MEM" -nographic -serial "file:${SERIAL_LOG}" \\
    -bios none -kernel "$KERNEL" -append "$APPEND" \\
    -drive "file=${IMG},format=raw,id=hd0,if=none" \\
    -device virtio-blk-device,drive=hd0 \\
    -netdev "$NET_OPTS" \\
    -device virtio-net-device,netdev=net0 "${EXTRA[@]}" \\
    </dev/null >/dev/null 2>&1 &
QEMU_PID=$!

SSH_OPTS=(-i "$SSH_KEY" -p "$SSH_PORT" \\
    -o StrictHostKeyChecking=accept-new \\
    -o KexAlgorithms=mlkem768x25519-sha256 \\
    -o UserKnownHostsFile="$KNOWN_HOSTS" \\
    -o LogLevel=ERROR -o ConnectTimeout=2)
DEADLINE=$(($(date +%s) + 120))
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    qemu_has_exited && exit 1
    if ssh -o BatchMode=yes "${SSH_OPTS[@]}" root@127.0.0.1 true \\
       >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

if RC_FILE=$(find_diosixrc); then
    echo "Credentials: ${RC_FILE} -> /var/lib/diosix/keys/llm.secret"
    ssh -o BatchMode=yes "${SSH_OPTS[@]}" root@127.0.0.1 \\
        "dsx agent set-key --stdin >/dev/null && \\
         dsx agent models --refresh >/dev/null 2>&1" < "$RC_FILE" || true
fi

if [ "$SHOW_STATUS" -eq 1 ]; then
    REMOTE_CMD="dsx swarm resources; dsx charter status;"
    REMOTE_CMD="${REMOTE_CMD} dsx swarm status; dsx list"
fi

set +e
if [ -n "$REMOTE_CMD" ]; then
    ssh -o BatchMode=yes "${SSH_OPTS[@]}" root@127.0.0.1 "$REMOTE_CMD"
else
    ssh -tt "${SSH_OPTS[@]}" root@127.0.0.1
fi
SSH_RC=$?
set -e
exit "$SSH_RC"
"""


def write_run_script(
    run_sh,
    swarm_name,
    img_path,
    hv_bin,
    default_key_path,
    has_baked_keys,
    expose_ports=None,
):
    fwd_lines = []
    for port in expose_ports or []:
        fwd_lines.append(
            f'NET_OPTS="${{NET_OPTS}},hostfwd=tcp:127.0.0.1:'
            f'${{PORT_{port}:-{port}}}-:{port}"'
        )
        fwd_lines.append(
            f'echo "-> HTTP/TCP port : 127.0.0.1:'
            f'${{PORT_{port}:-{port}}} -> guest :{port}"'
        )
    expose_blk = "\n".join(fwd_lines)
    text = (
        RUNNER_TEMPLATE.replace("__KERNEL__", str(hv_bin.resolve()))
        .replace("__IMG__", str(img_path.resolve()))
        .replace("__SWARM__", swarm_name)
        .replace("__DEFAULT_KEY__", str(default_key_path))
        .replace("__BAKED_KEYS__", "1" if has_baked_keys else "0")
        .replace("__EXPOSE_SETUP__", expose_blk)
    )
    run_sh.write_text(text, encoding="utf-8")
    os.chmod(run_sh, 0o755)
