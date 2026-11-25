#!/usr/bin/env bash
# Launch QEMU with serial output redirected to a log file and connect via SSH.
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

set -eo pipefail

CLI_MODE=0
SERIAL_LOG="${DIOSIX_SERIAL_LOG:-zig-out/serial.log}"
SSH_PORT="${DIOSIX_SSH_PORT:-2222}"
SSH_KEY="${DIOSIX_SSH_KEY:-.zig-cache/ssh/id_ed25519}"
BOOT_TIMEOUT="${DIOSIX_BOOT_TIMEOUT:-120}"

while [ $# -gt 0 ]; do
    case "$1" in
        --cli) CLI_MODE=1; shift ;;
        --serial-log) SERIAL_LOG="$2"; shift 2 ;;
        --ssh-port) SSH_PORT="$2"; shift 2 ;;
        --ssh-key) SSH_KEY="$2"; shift 2 ;;
        --timeout) BOOT_TIMEOUT="$2"; shift 2 ;;
        --) shift; break ;;
        *) break ;;
    esac
done

if [ $# -lt 1 ]; then
    echo "Usage: $0 [--cli] [--serial-log PATH] [--ssh-port PORT] -- QEMU_CMD..." >&2
    exit 1
fi

if [ "$SSH_PORT" = "0" ]; then
    SSH_PORT=$(python3 -B -c \
        'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
fi

SSH_DIR="$(dirname "$SSH_KEY")"
mkdir -p "$SSH_DIR" "$(dirname "$SERIAL_LOG")"
chmod 700 "$SSH_DIR" 2>/dev/null || true
if [ ! -f "$SSH_KEY" ] || [ ! -f "${SSH_KEY}.pub" ]; then
    rm -f "$SSH_KEY" "${SSH_KEY}.pub"
    ssh-keygen -q -t ed25519 -N "" -f "$SSH_KEY"
fi
chmod 600 "$SSH_KEY"
PUB_B64=$(awk '{print $2}' "${SSH_KEY}.pub")
if [ -z "$PUB_B64" ]; then
    echo "Error: Failed to extract Ed25519 public key from ${SSH_KEY}.pub" >&2
    exit 1
fi

RAW_ARGS=("$@")
FINAL_ARGS=("${RAW_ARGS[0]}")
SAW_SERIAL=0
i=1
while [ "$i" -lt "${#RAW_ARGS[@]}" ]; do
    arg="${RAW_ARGS[$i]}"
    case "$arg" in
        -serial)
            FINAL_ARGS+=("-serial" "file:${SERIAL_LOG}")
            SAW_SERIAL=1
            i=$((i + 2))
            ;;
        -append)
            next_val="${RAW_ARGS[$((i + 1))]:-}"
            FINAL_ARGS+=("-append" "${next_val} diosix.ssh_ed25519=${PUB_B64}")
            i=$((i + 2))
            ;;
        -netdev)
            next_val="${RAW_ARGS[$((i + 1))]:-}"
            updated=$(printf '%s' "$next_val" | \
                sed -E "s|hostfwd=tcp:[0-9.]*:[0-9]+-:22|hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22|g")
            FINAL_ARGS+=("-netdev" "$updated")
            i=$((i + 2))
            ;;
        *)
            FINAL_ARGS+=("$arg")
            i=$((i + 1))
            ;;
    esac
done

if [ "$SAW_SERIAL" -eq 0 ]; then
    FINAL_ARGS+=("-serial" "file:${SERIAL_LOG}")
fi

: > "$SERIAL_LOG"
QEMU_ERR="${SERIAL_LOG}.stderr"
: > "$QEMU_ERR"
QEMU_PID=""

cleanup() {
    if [ -n "$QEMU_PID" ] && kill -0 "$QEMU_PID" 2>/dev/null; then
        # Wait briefly in case dsx host poweroff already initiated shutdown.
        for _ in 1 2 3 4 5; do
            kill -0 "$QEMU_PID" 2>/dev/null || break
            sleep 0.2
        done
        if kill -0 "$QEMU_PID" 2>/dev/null; then
            kill "$QEMU_PID" 2>/dev/null || true
            sleep 0.2
            kill -9 "$QEMU_PID" 2>/dev/null || true
        fi
        wait "$QEMU_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

echo "Serial log : ${SERIAL_LOG} (monitor with: tail -f ${SERIAL_LOG})"
echo "SSH target : ssh -i ${SSH_KEY} -p ${SSH_PORT} root@127.0.0.1"
echo "Booting Diosix and waiting for SSH..."

"${FINAL_ARGS[@]}" </dev/null >/dev/null 2>"$QEMU_ERR" &
QEMU_PID=$!

SSH_OPTS=(
    -i "$SSH_KEY"
    -p "$SSH_PORT"
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o LogLevel=ERROR
    -o ConnectTimeout=2
)

DEADLINE=$(($(date +%s) + BOOT_TIMEOUT))
READY=0
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    if ! kill -0 "$QEMU_PID" 2>/dev/null; then
        echo "Error: QEMU exited prematurely before SSH became ready." >&2
        cat "$QEMU_ERR" >&2 || true
        exit 1
    fi
    if ssh -o BatchMode=yes "${SSH_OPTS[@]}" root@127.0.0.1 true \
       >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done

if [ "$READY" -ne 1 ]; then
    echo "Error: Timed out waiting for SSH after ${BOOT_TIMEOUT}s." >&2
    echo "Check hypervisor serial output in ${SERIAL_LOG}" >&2
    exit 1
fi

set +e
if [ "$CLI_MODE" -eq 1 ]; then
    ssh -tt "${SSH_OPTS[@]}" root@127.0.0.1 \
        "dsx run /var/lib/diosix/images/default.elf --name cli-guest --vcpus 2 --ram 256M >/dev/null 2>&1 || true; exec dsx console cli-guest"
else
    ssh -tt "${SSH_OPTS[@]}" root@127.0.0.1
fi
SSH_RC=$?
set -e

if ! kill -0 "$QEMU_PID" 2>/dev/null; then
    exit 0
fi
exit "$SSH_RC"
