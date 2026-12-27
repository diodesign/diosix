#!/usr/bin/env bash
#
# package_release.sh: Build standalone edition and libdiosix SDK bundles.
#
# Usage: package_release.sh [arch] [edition] [out_dir]
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

set -eo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/lib/buildroot_common.sh
. "${SCRIPT_DIR}/lib/buildroot_common.sh"

if [ -n "${DIOSIX_ZIGUARD_FORK:-}" ]; then
    log_err "DIOSIX_ZIGUARD_FORK is disallowed during release packaging."
    exit 2
fi
unset DIOSIX_ZIGUARD_FORK

ARCH="${1:-riscv64}"
EDITION="${2:-swarm}"
RELEASE_ROOT="${3:-zig-out/release}"

case "$ARCH" in
    riscv64) ;;
    *)
        log_err "Unsupported release architecture '$ARCH' (only riscv64 is supported)."
        exit 1
        ;;
esac

case "$EDITION" in
    core|swarm|personal) ;;
    *)
        log_err "Invalid edition '$EDITION' (expected core|swarm|personal)."
        exit 1
        ;;
esac

VERSION_STR="$(tr -d ' \t\r\n' < VERSION)"
BUNDLE_NAME="diosix-${VERSION_STR}-${EDITION}-${ARCH}"
STAGE_DIR="${RELEASE_ROOT}/${BUNDLE_NAME}"
ARCHIVE_PATH="${RELEASE_ROOT}/${BUNDLE_NAME}.tar.xz"

SDK_SRC_DIR="zig-out/sdk-${ARCH}"
SDK_NAME="libdiosix-${VERSION_STR}-${ARCH}"
SDK_STAGE_DIR="${RELEASE_ROOT}/${SDK_NAME}"
SDK_ARCHIVE_PATH="${RELEASE_ROOT}/${SDK_NAME}.tar.xz"

HV_BIN="zig-out/guest-${ARCH}/bin/vmdiosix"
ROOTVM_ELF="zig-out/guest-${ARCH}/bin/diosix-node.elf"
LIVE_IMG="zig-out/diosix-live-${ARCH}.img"
VERIFY_REPORT="zig-out/verify/VERIFY-REPORT.json"

log_banner "Release Packager (${BUNDLE_NAME})"

check_verify_report() {
    local report_path="$1"
    local expected_rev="${DIOSIX_GIT_REVISION:-}"
    if [ -z "$expected_rev" ] && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        expected_rev="$(git rev-parse --short HEAD 2>/dev/null || true)"
    fi
    python3 -B - "$report_path" "$expected_rev" <<'PY'
import json, os, sys

path, expected_rev = sys.argv[1], sys.argv[2]
if not os.path.isfile(path):
    sys.exit(1)
try:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
except Exception:
    sys.exit(1)

schema_ver = data.get("schema_version")
if type(schema_ver) is not int or schema_ver != 1:
    sys.exit(1)
summary = data.get("summary")
if not isinstance(summary, dict):
    sys.exit(1)
failed = summary.get("failed")
total = summary.get("total_harnesses")
passed = summary.get("passed")
if not (type(total) is int and type(passed) is int and type(failed) is int):
    sys.exit(1)
if failed != 0 or total <= 0 or passed != total:
    sys.exit(1)
rev = data.get("git_revision")
if not isinstance(rev, str) or not rev:
    sys.exit(1)
if expected_rev and rev != expected_rev:
    sys.exit(1)
PY
}

if ! check_verify_report "$VERIFY_REPORT"; then
    log_step "Verification receipt missing or stale; running verify-full..."
    if [ -d /opt/zig-pkgs ]; then
        ./scripts/build.sh verify-full --system /opt/zig-pkgs
    else
        ./scripts/build.sh verify-full
    fi
    if ! check_verify_report "$VERIFY_REPORT"; then
        log_err "Invalid or stale formal verification report (${VERIFY_REPORT})."
        exit 1
    fi
fi

if [ ! -f "$HV_BIN" ] || [ ! -f "$ROOTVM_ELF" ]; then
    log_err "Missing artifacts ($HV_BIN). Run './scripts/build.sh' first."
    exit 1
fi

if [ ! -f "${SDK_SRC_DIR}/lib/libdiosix.a" ] || \
   [ ! -f "${SDK_SRC_DIR}/lib/libdiosix.so" ]; then
    log_step "Building libdiosix SDK (${SDK_SRC_DIR})..."
    if [ -d /opt/zig-pkgs ]; then
        ./scripts/build.sh sdk -Dguest-arch="${ARCH}" --system /opt/zig-pkgs
    else
        ./scripts/build.sh sdk -Dguest-arch="${ARCH}"
    fi
fi

if [ "${DIOSIX_SKIP_LIVE_BUILD:-0}" = "1" ] && [ -f "$LIVE_IMG" ]; then
    log_step "Reusing freshly built hybrid GPT live image ($LIVE_IMG)..."
else
    log_step "Building hybrid GPT live image ($LIVE_IMG)..."
    bash "${SCRIPT_DIR}/make_live_image.sh" "$HV_BIN" "$ROOTVM_ELF" "$LIVE_IMG"
fi

log_step "[1/4] Staging edition bundle in ${STAGE_DIR}..."
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

cp "$HV_BIN" "${STAGE_DIR}/vmdiosix"
cp "$LIVE_IMG" "${STAGE_DIR}/diosix-live-${ARCH}.img"
cp "$VERIFY_REPORT" "${STAGE_DIR}/VERIFY-REPORT.json"

printf '#!/usr/bin/env bash\nARCH="%s"\n' "$ARCH" > "${STAGE_DIR}/run-diosix.sh"
cat <<'EOF' >> "${STAGE_DIR}/run-diosix.sh"
# Launch headless Diosix in QEMU with SSH forwarded on localhost.
#
# Usage:
#   ./run-diosix.sh                 # Boot live supervisor (SSH on port 2222)
#   ./run-diosix.sh --cli           # Boot into interactive Linux CLI child VM
#   ./run-diosix.sh --ssh-port 2223 # Forward host TCP port 2223 to guest :22

set -eo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
KERNEL="${DIR}/vmdiosix"
IMG="${DIR}/diosix-live-${ARCH}.img"
QEMU_BIN="qemu-system-${ARCH}"

if ! command -v "$QEMU_BIN" >/dev/null 2>&1; then
    echo "Error: '${QEMU_BIN}' is not installed." >&2
    echo "Install it via your package manager:" >&2
    echo "  Ubuntu / Debian : sudo apt install qemu-system-misc" >&2
    echo "  Fedora          : sudo dnf install qemu-system-riscv" >&2
    echo "  macOS (Homebrew): brew install qemu" >&2
    exit 1
fi

SMP=4
MEM="2G"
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
MODE=""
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
        --cli) MODE="cli"; shift ;;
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
        -h|--help)
            sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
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

APPEND="diosix.mode=live diosix.ssh_pubkey=${PUB_SPEC}"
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
"$QEMU_BIN" \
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
if [ "$MODE" = "cli" ]; then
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
chmod 0755 "${STAGE_DIR}/run-diosix.sh"

cat <<EOF > "${STAGE_DIR}/README-QUICKSTART.txt"
Diosix ${VERSION_STR} (${EDITION} / ${ARCH}) — Standalone Quickstart Bundle
======================================================================

Contents:
  vmdiosix                  M-mode Type-1 hypervisor + embedded Root VM
  diosix-live-${ARCH}.img   Bootable GPT live & installer disk image containing:
                              - diosix-node.elf (${EDITION} Alpine node image)
                              - Alpine riscv64 .apk seed mirror + manifests
  run-diosix.sh             Headless SSH-first QEMU launcher
  VERIFY-REPORT.json        Formal verification receipt (ziguard + CBMC)
  SHA256SUMS                SHA-256 integrity manifest
  SHA384SUMS                SHA-384 integrity manifest

1. Prerequisites
----------------
Install QEMU's 64-bit RISC-V system emulator (QEMU 10.0+ recommended):
  Ubuntu / Debian : sudo apt install qemu-system-misc
  Fedora          : sudo dnf install qemu-system-riscv
  macOS (Homebrew): brew install qemu

2. Instant Test-Drive in QEMU (SSH & Serial Console)
----------------------------------------------------
  * Boot the live hypervisor & Root VM with SSH forwarded on port 2222:
      ./run-diosix.sh

  * Connect via SSH once booted (post-quantum ML-KEM KEX):
      ssh -i .diosix-ssh-key -o KexAlgorithms=mlkem768x25519-sha256 \
          -p 2222 root@127.0.0.1

  * Boot directly into an interactive Linux CLI child VM on console:
      ./run-diosix.sh --cli

3. Bare-Metal RISC-V Hardware
-----------------------------
Flash diosix-live-${ARCH}.img to a USB drive or SD card:
  sudo dd if=diosix-live-${ARCH}.img of=/dev/sdX bs=4M status=progress \
      conv=fsync

4. Integrity Verification
-------------------------
  sha256sum -c SHA256SUMS
  sha384sum -c SHA384SUMS
  # Inspect formal verification coverage and tool versions:
  cat VERIFY-REPORT.json

Documentation: https://diosix.org
EOF

log_step "[2/4] Staging libdiosix SDK in ${SDK_STAGE_DIR}..."
rm -rf "$SDK_STAGE_DIR"
mkdir -p "${SDK_STAGE_DIR}/lib/pkgconfig" "${SDK_STAGE_DIR}/include" \
    "${SDK_STAGE_DIR}/examples"
cp -f "${SDK_SRC_DIR}/lib/libdiosix.a" "${SDK_STAGE_DIR}/lib/libdiosix.a"
cp -f "${SDK_SRC_DIR}/lib/libdiosix.so" "${SDK_STAGE_DIR}/lib/libdiosix.so"
cp -f "${SDK_SRC_DIR}/lib/pkgconfig/diosix.pc" \
    "${SDK_STAGE_DIR}/lib/pkgconfig/diosix.pc"
cp -f "${SDK_SRC_DIR}/include/diosix.h" "${SDK_STAGE_DIR}/include/diosix.h"
cp -f "${SDK_SRC_DIR}/examples/vm_info.c" \
    "${SDK_STAGE_DIR}/examples/vm_info.c"

cat <<EOF > "${SDK_STAGE_DIR}/README.txt"
libdiosix ${VERSION_STR} (${ARCH}-linux-musl) — Userland Hypervisor SDK
=====================================================================

Static and shared libraries for making SBI hypercalls via /dev/diosix
from C, C++, Zig, or FFI userland programs inside Diosix guests.

Compile and link the example statically:
  zig cc -target ${ARCH}-linux-musl -Iinclude \\
      examples/vm_info.c lib/libdiosix.a -o vm_info

Or dynamically inside a guest with libdiosix.so installed:
  cc \$(pkg-config --cflags --libs diosix) examples/vm_info.c -o vm_info
EOF

log_step "[3/4] Generating & verifying SHA256SUMS + SHA384SUMS manifests..."
(
    cd "$STAGE_DIR"
    sha256sum vmdiosix "diosix-live-${ARCH}.img" \
        run-diosix.sh VERIFY-REPORT.json README-QUICKSTART.txt > SHA256SUMS
    sha384sum vmdiosix "diosix-live-${ARCH}.img" \
        run-diosix.sh VERIFY-REPORT.json README-QUICKSTART.txt > SHA384SUMS
    sha256sum -c SHA256SUMS >/dev/null
    sha384sum -c SHA384SUMS >/dev/null
)
(
    cd "$SDK_STAGE_DIR"
    sha256sum include/diosix.h lib/libdiosix.a lib/libdiosix.so \
        lib/pkgconfig/diosix.pc examples/vm_info.c README.txt > SHA256SUMS
    sha384sum include/diosix.h lib/libdiosix.a lib/libdiosix.so \
        lib/pkgconfig/diosix.pc examples/vm_info.c README.txt > SHA384SUMS
    sha256sum -c SHA256SUMS >/dev/null
    sha384sum -c SHA384SUMS >/dev/null
)

log_step "[4/4] Compressing release tarballs..."
rm -f "$ARCHIVE_PATH" "${ARCHIVE_PATH}.sha256" "${ARCHIVE_PATH}.sha384" \
    "$SDK_ARCHIVE_PATH" "${SDK_ARCHIVE_PATH}.sha256" "${SDK_ARCHIVE_PATH}.sha384"
XZ_OPT="-T0 -6" tar -C "$RELEASE_ROOT" -cJf "$ARCHIVE_PATH" "$BUNDLE_NAME"
XZ_OPT="-T0 -6" tar -C "$RELEASE_ROOT" -cJf "$SDK_ARCHIVE_PATH" "$SDK_NAME"
(
    cd "$RELEASE_ROOT"
    sha256sum "$(basename "$ARCHIVE_PATH")" \
        > "$(basename "$ARCHIVE_PATH").sha256"
    sha384sum "$(basename "$ARCHIVE_PATH")" \
        > "$(basename "$ARCHIVE_PATH").sha384"
    sha256sum "$(basename "$SDK_ARCHIVE_PATH")" \
        > "$(basename "$SDK_ARCHIVE_PATH").sha256"
    sha384sum "$(basename "$SDK_ARCHIVE_PATH")" \
        > "$(basename "$SDK_ARCHIVE_PATH").sha384"
    sha256sum -c "$(basename "$ARCHIVE_PATH").sha256" >/dev/null
    sha384sum -c "$(basename "$ARCHIVE_PATH").sha384" >/dev/null
    sha256sum -c "$(basename "$SDK_ARCHIVE_PATH").sha256" >/dev/null
    sha384sum -c "$(basename "$SDK_ARCHIVE_PATH").sha384" >/dev/null
)

ARCHIVE_SZ="$(du -h "$ARCHIVE_PATH" | cut -f1)"
SDK_SZ="$(du -h "$SDK_ARCHIVE_PATH" | cut -f1)"
log_ok "Edition archive : ${BOLD}${ARCHIVE_PATH}${RESET} (${ARCHIVE_SZ})"
log_ok "SDK archive     : ${BOLD}${SDK_ARCHIVE_PATH}${RESET} (${SDK_SZ})"
