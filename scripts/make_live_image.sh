#!/usr/bin/env bash
#
# make_live_image.sh: Generate bootable hybrid GPT live & installer disk image.
#
# Usage: make_live_image.sh [hypervisor_bin] [kernel_elf] [out_img] [size_mb]
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

set -eo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=scripts/lib/buildroot_common.sh
. "${SCRIPT_DIR}/lib/buildroot_common.sh"

HYPERVISOR_BIN="${1:-zig-out/guest-riscv64/bin/vmdiosix}"
KERNEL_ELF="${2:-zig-out/guest-riscv64/bin/diosix-node.elf}"
OUT_IMG="${3:-zig-out/diosix-live-riscv64.img}"
IMAGE_SIZE_MB="${4:-640}"

log_banner "Live Image Builder"

# 1. Dependency checks.
for tool in sfdisk mkfs.vfat mcopy mmd mke2fs truncate dd; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo -e "${YELLOW}Error: Missing host utility: '$tool'${RESET}" >&2
        echo "Install dosfstools, mtools, util-linux, and e2fsprogs." >&2
        exit 1
    fi
done

if [ ! -f "$HYPERVISOR_BIN" ]; then
    echo -e "${YELLOW}Error: Missing binary at $HYPERVISOR_BIN${RESET}" >&2
    echo "Run './scripts/build.sh' first to compile the hypervisor." >&2
    exit 1
fi
if [ ! -f "$KERNEL_ELF" ]; then
    echo -e "${YELLOW}Error: Missing guest image at $KERNEL_ELF${RESET}" >&2
    exit 1
fi
if [ -n "${DIOSIX_EXPECTED_SUMS_DIGEST:-}" ]; then
    ACTUAL_DIGEST=$(sha256sum "$HYPERVISOR_BIN" "$KERNEL_ELF" | sha256sum | awk '{print $1}')
    if [ "$ACTUAL_DIGEST" != "$DIOSIX_EXPECTED_SUMS_DIGEST" ]; then
        echo -e "${YELLOW}Error: Input digest mismatch (DSX-103).${RESET}" >&2
        exit 1
    fi
fi

mkdir -p "$(dirname "$OUT_IMG")"
TMP_DIR=$(mktemp -d -p "$(dirname "$OUT_IMG")")
trap 'rm -rf "$TMP_DIR"' EXIT

ESP_IMG="$TMP_DIR/esp.img"
DATA_IMG="$TMP_DIR/data.img"
ESP_SIZE_MB=240
DATA_SIZE_MB=384
MIN_SIZE_MB=$((ESP_SIZE_MB + DATA_SIZE_MB + 4))
if ! [[ "$IMAGE_SIZE_MB" =~ ^[0-9]+$ ]] || \
   [ "$IMAGE_SIZE_MB" -lt "$MIN_SIZE_MB" ]; then
    echo -e "${YELLOW}Error: Invalid size_mb '${IMAGE_SIZE_MB}'" \
        "(minimum ${MIN_SIZE_MB}MB).${RESET}" >&2
    exit 1
fi
if [ "$IMAGE_SIZE_MB" -gt 640 ]; then
    DATA_SIZE_MB=$((IMAGE_SIZE_MB - ESP_SIZE_MB - 16))
fi

# 2. Build Partition 1: ESP / Boot (FAT32).
log_step "[1/4] Generating EFI System Partition (FAT32, ${ESP_SIZE_MB}MB)..."
truncate -s "${ESP_SIZE_MB}M" "$ESP_IMG"
mkfs.vfat -F 32 -n "ESP_BOOT" "$ESP_IMG" >/dev/null

mmd -i "$ESP_IMG" "::/extlinux" "::/boot"

# Create standard extlinux.conf with Live, CLI, Installer, and Host entries.
EXTLINUX_CONF="$TMP_DIR/extlinux.conf"
DEMO_CLI_ARGS="diosix.mode=live diosix.demo=cli console=ttyS0,115200 earlycon"
cat <<EOF > "$EXTLINUX_CONF"
menu title Diosix Hypervisor Boot Menu
timeout 30
default diosix-live

label diosix-live
    menu label Diosix Bare-Metal Hypervisor (Ephemeral Live System)
    kernel /boot/vmdiosix.elf
    append diosix.mode=live console=ttyS0,115200 earlycon

label diosix-live-cli
    menu label Diosix Instant Linux CLI VM (Live Test-Drive)
    kernel /boot/vmdiosix.elf
    append ${DEMO_CLI_ARGS}

label diosix-install
    menu label Diosix System Installer (Guided / Declarative)
    kernel /boot/vmdiosix.elf
    append diosix.mode=install console=ttyS0,115200 earlycon

label diosix-persistent
    menu label Diosix Persistent Host Supervisor
    kernel /boot/vmdiosix.elf
    append console=ttyS0,115200 earlycon
EOF

mcopy -i "$ESP_IMG" "$EXTLINUX_CONF" "::/extlinux/extlinux.conf"
mcopy -i "$ESP_IMG" "$HYPERVISOR_BIN" "::/boot/vmdiosix.elf"
# Do not copy raw ELF vmdiosix to ::/EFI/BOOT/BOOTRISCV64.EFI until a real
# PE32+ EFI stub exists.

# Extract flat M-mode binary (vmdiosix.bin) and U-Boot SPL FIT descriptor
# (vmdiosix.its / u-boot.itb) so U-Boot SPL on physical RISC-V boards
# (VisionFive 2, Unmatched, SpacemiT K1) boots vmdiosix directly in M-mode.
OBJCOPY_TOOL=""
for cand in llvm-objcopy riscv64-unknown-elf-objcopy \
    riscv64-linux-gnu-objcopy objcopy; do
    if command -v "$cand" >/dev/null 2>&1; then
        OBJCOPY_TOOL="$cand"
        break
    fi
done

VMDIOSIX_FLAT="$TMP_DIR/vmdiosix.bin"
if [ -z "$OBJCOPY_TOOL" ] || \
   ! "$OBJCOPY_TOOL" -O binary "$HYPERVISOR_BIN" "$VMDIOSIX_FLAT" \
   2>/dev/null; then
    echo -e "${YELLOW}Error: objcopy failed extracting flat binary" \
        "from $HYPERVISOR_BIN${RESET}" >&2
    exit 1
fi
mcopy -i "$ESP_IMG" "$VMDIOSIX_FLAT" "::/boot/vmdiosix.bin"

FIT_ITS="$TMP_DIR/vmdiosix.its"
cat <<'EOF' > "$FIT_ITS"
/dts-v1/;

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
EOF
mcopy -i "$ESP_IMG" "$FIT_ITS" "::/boot/vmdiosix.its"
OUT_DIR="$(dirname "$OUT_IMG")"
cp "$VMDIOSIX_FLAT" "$OUT_DIR/guest-riscv64/bin/vmdiosix.bin" \
    2>/dev/null || true
cp "$FIT_ITS" "$OUT_DIR/vmdiosix.its"

if command -v mkimage >/dev/null 2>&1; then
    if (cd "$TMP_DIR" && \
        mkimage -f vmdiosix.its u-boot.itb >/dev/null 2>&1); then
        mcopy -i "$ESP_IMG" "$TMP_DIR/u-boot.itb" "::/u-boot.itb"
        cp "$TMP_DIR/u-boot.itb" "$OUT_DIR/u-boot.itb"
    fi
fi

log_ok "ESP partition populated (vmdiosix.elf, vmdiosix.bin, vmdiosix.its)."

# 3. Build Partition 2: Persistent Storage Pool (ext4).
log_step "[2/4] Generating Persistent Storage (ext4, ${DATA_SIZE_MB}MB)..."
STAGING_DIR="$TMP_DIR/staging"
mkdir -p "$STAGING_DIR/images" "$STAGING_DIR/manifests" \
    "$STAGING_DIR/keys" "$STAGING_DIR/disks"
chmod 700 "$STAGING_DIR/keys"

stage_builtin_guest_images "$KERNEL_ELF" "$STAGING_DIR"

cat <<'EOF' > "$STAGING_DIR/README.txt"
=== Diosix Persistent Storage Datastore ===
This filesystem provides persistent guest image storage and state volumes for
the Diosix hypervisor and Root VM (trusted host supervisor), mounted canonically
at /var/lib/diosix.

Directory structure:
  /var/lib/diosix/images/    - Built-in guest OS images (diosix-node.elf,
                               optional linux-cli.elf)
  /var/lib/diosix/apk/       - Offline Alpine riscv64 .apk seed mirror
  /var/lib/diosix/manifests/ - Declarative domain manifests (system.toml)
  /var/lib/diosix/keys/      - Enrolled FIDO2/TPM passkeys and management keys
  /var/lib/diosix/disks/     - Persistent guest VM storage disks
EOF

build_root_owned_ext4 "$STAGING_DIR" "$DATA_IMG" \
    "${DATA_SIZE_MB}M" "DIOSIX_DATA"
log_ok "Storage partition created (root-owned 0:0, guest images, README)."

# 4. Assemble Hybrid GPT Disk Image.
log_step "[3/4] Assembling GPT Disk Image (${IMAGE_SIZE_MB}MB)..."
truncate -s "${IMAGE_SIZE_MB}M" "$OUT_IMG"

# Calculate partition sector ranges (512-byte sectors).
# 2MB offset for MBR/GPT header = sector 4096.
ESP_START=4096
ESP_SECTORS=$((ESP_SIZE_MB * 1024 * 1024 / 512))
DATA_START=$((ESP_START + ESP_SECTORS))
DATA_SECTORS=$((DATA_SIZE_MB * 1024 * 1024 / 512))
ESP_TYPE="C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
DATA_TYPE="0FC63DE6-8442-43D4-BA40-5242857580A6"

ESP_LINE="start=${ESP_START}, size=${ESP_SECTORS}, type=${ESP_TYPE}"
ESP_LINE="${ESP_LINE}, name=\"ESP_BOOT\", bootable"
DATA_LINE="start=${DATA_START}, size=${DATA_SECTORS}, type=${DATA_TYPE}"
DATA_LINE="${DATA_LINE}, name=\"DIOSIX_DATA\""

SFDISK_SCRIPT=$(cat <<EOF
label: gpt
unit: sectors
sector-size: 512

${ESP_LINE}
${DATA_LINE}
EOF
)

printf "%s\n" "$SFDISK_SCRIPT" | sfdisk -q "$OUT_IMG" >/dev/null

log_step "[4/4] Writing partition slices to disk image..."
dd if="$ESP_IMG" of="$OUT_IMG" bs=512 seek="$ESP_START" \
    conv=notrunc status=none
dd if="$DATA_IMG" of="$OUT_IMG" bs=512 seek="$DATA_START" \
    conv=notrunc status=none
log_ok "Partitions successfully written to $OUT_IMG."

RUN_QEMU_SH="$(dirname "$OUT_IMG")/run-qemu.sh"
cat <<'EOF' > "$RUN_QEMU_SH"
#!/usr/bin/env bash
set -eo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
KERNEL="${DIR}/guest-riscv64/bin/vmdiosix"
[ ! -f "$KERNEL" ] && KERNEL="${DIR}/vmdiosix"
IMG="${DIR}/diosix-live-riscv64.img"

SMP=4
MEM="2G"
MODE="live"
SSH_PORT="${DIOSIX_SSH_PORT:-2222}"
SERIAL_LOG="${DIR}/serial.log"
SSH_KEY="${DIR}/.diosix-ssh-key"
HOST_KEY_PIN="${DIOSIX_KNOWN_HOSTS:-}"
RC_MODE="${DIOSIX_RC_MODE:-}"
if [ -z "$RC_MODE" ]; then
    if [ "${DIOSIX_NO_RC:-0}" = "1" ]; then
        RC_MODE="off"
    elif [ "${DIOSIX_LOAD_RC:-0}" = "1" ]; then
        RC_MODE="search"
    else
        RC_MODE="off"
    fi
fi
RC_FILE_ARG="${DIOSIX_RC_FILE:-}"
DEMO=""
EXTRA=()

require_arg() {
    if [ "$2" -lt 2 ]; then
        echo "Error: $1 requires a value" >&2
        exit 1
    fi
}

is_valid_port() {
    case "$1" in
        ''|0*|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

check_port_free() {
    local port="$1" purpose="$2"
    if ! python3 -B -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(1)
finally:
    s.close()
' "$port" 2>/dev/null; then
        echo "Error: Host TCP port 127.0.0.1:${port} (${purpose}) is in use." >&2
        exit 1
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --cli) DEMO="cli"; shift ;;
        --rc-mode) require_arg "$1" $#; RC_MODE="$2"; shift 2 ;;
        --no-rc) RC_MODE="off"; shift ;;
        --load-rc) RC_MODE="search"; shift ;;
        --rc-file) require_arg "$1" $#; RC_FILE_ARG="$2"; RC_MODE="local"; shift 2 ;;
        --known-hosts) require_arg "$1" $#; HOST_KEY_PIN="$2"; shift 2 ;;
        --ssh-port) require_arg "$1" $#; SSH_PORT="$2"; shift 2 ;;
        --serial-log) require_arg "$1" $#; SERIAL_LOG="$2"; shift 2 ;;
        --ssh-key) require_arg "$1" $#; SSH_KEY="$2"; shift 2 ;;
        --smp) require_arg "$1" $#; SMP="$2"; shift 2 ;;
        --mem) require_arg "$1" $#; MEM="$2"; shift 2 ;;
        --mode) require_arg "$1" $#; MODE="$2"; shift 2 ;;
        *) EXTRA+=("$1"); shift ;;
    esac
done

if ! is_valid_port "$SSH_PORT"; then
    echo "Error: Invalid --ssh-port '${SSH_PORT}' (expected 1-65535)." >&2
    exit 1
fi
check_port_free "$SSH_PORT" "SSH forwarding"

case "$RC_MODE" in
    local|search|off) ;;
    *)
        echo "Error: Invalid --rc-mode '${RC_MODE}' (local|search|off)." >&2
        exit 1
        ;;
esac

find_diosixrc() {
    if [ "$RC_MODE" = "off" ]; then
        return 1
    fi
    if [ -n "$RC_FILE_ARG" ]; then
        [ -f "$RC_FILE_ARG" ] && { printf '%s\n' "$RC_FILE_ARG"; return 0; }
        echo "Warning: Credentials file not found: ${RC_FILE_ARG}" >&2
        return 1
    fi
    [ -f "${PWD}/.diosixrc" ] && { printf '%s\n' "${PWD}/.diosixrc"; return 0; }
    [ "$RC_MODE" != "search" ] && return 1
    local dir="$PWD"
    while true; do
        if [ -f "${dir}/.diosixrc" ]; then
            printf '%s\n' "${dir}/.diosixrc"
            return 0
        fi
        [ "$dir" = "/" ] && break
        dir="$(dirname "$dir")"
    done
    if [ -n "${HOME:-}" ] && [ -f "${HOME}/.diosixrc" ]; then
        printf '%s\n' "${HOME}/.diosixrc"
        return 0
    fi
    local xdg="${XDG_CONFIG_HOME:-${HOME:-}/.config}/diosix/diosixrc"
    [ -n "${HOME:-}" ] && [ -f "$xdg" ] && { printf '%s\n' "$xdg"; return 0; }
    return 1
}

qemu_has_exited() {
    [ -z "$QEMU_PID" ] && return 0
    kill -0 "$QEMU_PID" 2>/dev/null || return 0
    local st
    st=$(ps -o stat= -p "$QEMU_PID" 2>/dev/null | tr -d ' \t')
    case "$st" in
        ""|Z*) return 0 ;;
        *) return 1 ;;
    esac
}

mkdir -p "$(dirname "$SSH_KEY")" "$(dirname "$SERIAL_LOG")"
if [ ! -f "$SSH_KEY" ] || [ ! -f "${SSH_KEY}.pub" ]; then
    rm -f "$SSH_KEY" "${SSH_KEY}.pub"
    ssh-keygen -q -t ecdsa -b 384 -N "" -f "$SSH_KEY"
fi
chmod 600 "$SSH_KEY"
PUB_SPEC=$(awk '{print $1 ":" $2}' "${SSH_KEY}.pub")

APPEND="diosix.mode=${MODE} diosix.ssh_pubkey=${PUB_SPEC}"
: > "$SERIAL_LOG"
QEMU_PID=""
cleanup() {
    if [ -n "$QEMU_PID" ] && ! qemu_has_exited; then
        kill "$QEMU_PID" 2>/dev/null || true
    fi
    if [ -n "$QEMU_PID" ]; then
        wait "$QEMU_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

if [ -n "$HOST_KEY_PIN" ]; then
    KNOWN_HOSTS="$HOST_KEY_PIN"
    if [ ! -s "$KNOWN_HOSTS" ]; then
        echo "Error: Pinned known_hosts file missing or empty: $KNOWN_HOSTS" >&2
        exit 1
    fi
    PROBE_STRICT="yes"
else
    KNOWN_HOSTS="$(dirname "$SSH_KEY")/known_hosts"
    touch "$KNOWN_HOSTS"
    chmod 600 "$KNOWN_HOSTS"
    ssh-keygen -R "[127.0.0.1]:${SSH_PORT}" -f "$KNOWN_HOSTS" \
        >/dev/null 2>&1 || true
    PROBE_STRICT="accept-new"
fi

# DSX-065: Never expose wildcard 0.0.0.0 / :: GDB stubs via extra QEMU args.
SAFE_EXTRA=()
_ei=0
while [ "$_ei" -lt "${#EXTRA[@]}" ]; do
    _earg="${EXTRA[$_ei]}"
    case "$_earg" in
        -s)
            SAFE_EXTRA+=("-gdb" "tcp:127.0.0.1:1234")
            _ei=$((_ei + 1))
            ;;
        -gdb)
            if [ $((_ei + 1)) -ge "${#EXTRA[@]}" ]; then
                echo "Error: -gdb requires a value" >&2
                exit 1
            fi
            _enxt="${EXTRA[$((_ei + 1))]}"
            case "$_enxt" in
                tcp::*|tcp:0.0.0.0:*|tcp:\[::\]:*)
                    _egp="${_enxt##*:}"
                    SAFE_EXTRA+=("-gdb" "tcp:127.0.0.1:${_egp}")
                    ;;
                *)
                    SAFE_EXTRA+=("-gdb" "$_enxt")
                    ;;
            esac
            _ei=$((_ei + 2))
            ;;
        *)
            SAFE_EXTRA+=("$_earg")
            _ei=$((_ei + 1))
            ;;
    esac
done

echo "Serial log : ${SERIAL_LOG} (monitor with: tail -f ${SERIAL_LOG})"
echo "SSH target : ssh -i ${SSH_KEY} -p ${SSH_PORT} root@127.0.0.1"
qemu-system-riscv64 \
    -M virt -cpu rv64,h=true,smstateen=true,sstc=true,v=true \
    -smp "$SMP" -m "$MEM" -nographic -serial "file:${SERIAL_LOG}" \
    -bios none -kernel "$KERNEL" \
    -append "$APPEND" \
    -drive "file=${IMG},format=raw,id=hd0,if=none" \
    -device virtio-blk-device,drive=hd0 \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22" \
    -device virtio-net-device,netdev=net0 "${SAFE_EXTRA[@]}" \
    </dev/null >/dev/null 2>&1 &
QEMU_PID=$!

PROBE_OPTS=(-i "$SSH_KEY" -p "$SSH_PORT" -o StrictHostKeyChecking="$PROBE_STRICT" \
    -o KexAlgorithms=mlkem768x25519-sha256 \
    -o UserKnownHostsFile="$KNOWN_HOSTS" -o LogLevel=ERROR -o ConnectTimeout=2)
SSH_OPTS=(-i "$SSH_KEY" -p "$SSH_PORT" -o StrictHostKeyChecking=yes \
    -o KexAlgorithms=mlkem768x25519-sha256 \
    -o UserKnownHostsFile="$KNOWN_HOSTS" -o LogLevel=ERROR -o ConnectTimeout=2)
DEADLINE=$(($(date +%s) + 120))
READY=0
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    qemu_has_exited && exit 1
    if ssh -o BatchMode=yes "${PROBE_OPTS[@]}" root@127.0.0.1 true \
       >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done

if [ "$READY" -ne 1 ]; then
    echo "Error: Timed out waiting for SSH on 127.0.0.1:${SSH_PORT}." >&2
    exit 1
fi

if RC_FILE=$(find_diosixrc); then
    echo "Credentials: ${RC_FILE} -> /var/lib/diosix/keys/llm.secret"
    ssh -o BatchMode=yes "${SSH_OPTS[@]}" root@127.0.0.1 \
        "dsx agent set-key --stdin >/dev/null" < "$RC_FILE" || \
        echo "Warning: Failed to apply credentials from ${RC_FILE}" >&2
fi

set +e
if [ "$DEMO" = "cli" ]; then
    CLI_CMD="dsx run /var/lib/diosix/images/default.elf --name cli-guest"
    CLI_CMD="${CLI_CMD} --vcpus 2 --ram 256M >/dev/null 2>&1 || true;"
    CLI_CMD="${CLI_CMD} exec dsx console cli-guest"
    ssh -tt "${SSH_OPTS[@]}" root@127.0.0.1 "$CLI_CMD"
else
    ssh -tt "${SSH_OPTS[@]}" root@127.0.0.1
fi
SSH_RC=$?
set -e

if qemu_has_exited; then
    set +e; wait "$QEMU_PID" 2>/dev/null; QEMU_RC=$?; set -e
    QEMU_PID=""
    [ "$QEMU_RC" -eq 0 ] && exit 0
fi
if [ "$SSH_RC" -eq 255 ] && [ -n "$QEMU_PID" ]; then
    for _ in $(seq 1 25); do
        if qemu_has_exited; then
            set +e; wait "$QEMU_PID" 2>/dev/null; QEMU_RC=$?; set -e
            QEMU_PID=""
            [ "$QEMU_RC" -eq 0 ] && exit 0
            break
        fi
        sleep 0.1
    done
fi
exit "$SSH_RC"
EOF
chmod +x "$RUN_QEMU_SH"

sha384sum "$OUT_IMG" > "${OUT_IMG}.sha384"
sha384sum -c "${OUT_IMG}.sha384" >/dev/null
echo ""
echo -e "${BOLD}${GREEN}✓ Live & Installer disk image built!${RESET}"
IMG_SZ=$(du -h "$OUT_IMG" | cut -f1)
echo -e "    ${DIM}->${RESET} Output image  : ${BOLD}$OUT_IMG${RESET} ($IMG_SZ)"
FLASH_CMD="sudo dd if=$OUT_IMG of=/dev/sdX bs=4M status=progress conv=fsync"
echo -e "    ${DIM}->${RESET} Flash command : ${CYAN}${FLASH_CMD}${RESET}"
QEMU_CMD="./scripts/build.sh run-live"
echo -e "    ${DIM}->${RESET} QEMU test     : ${CYAN}${QEMU_CMD}${RESET}"
echo ""
