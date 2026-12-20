#!/usr/bin/env bash
# Launch QEMU with serial output redirected to a log file and connect via SSH.
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

set -eo pipefail

CLI_MODE=0
# DSX-103: Default RC_MODE=off (never silently push .diosixrc secrets).
RC_MODE="${DIOSIX_RC_MODE:-}"
if [ -z "$RC_MODE" ]; then
    if [ "${DIOSIX_NO_RC:-0}" = "1" ]; then
        RC_MODE="off"
    elif [ "${DIOSIX_DEFER_RC:-0}" = "1" ]; then
        RC_MODE="defer"
    elif [ "${DIOSIX_LOAD_RC:-0}" = "1" ]; then
        RC_MODE="search"
    else
        RC_MODE="off"
    fi
fi
RC_FILE_ARG="${DIOSIX_RC_FILE:-}"
HOST_KEY_PIN="${DIOSIX_KNOWN_HOSTS:-}"
SERIAL_LOG="${DIOSIX_SERIAL_LOG:-zig-out/serial.log}"
SSH_PORT="${DIOSIX_SSH_PORT:-2222}"
SSH_KEY="${DIOSIX_SSH_KEY:-.zig-cache/ssh/id_launcher}"
BOOT_TIMEOUT="${DIOSIX_BOOT_TIMEOUT:-120}"

is_valid_port() {
    case "$1" in
        ''|0*|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

require_arg() {
    if [ "$2" -lt 2 ]; then
        echo "Error: $1 requires a value" >&2
        exit 1
    fi
}

check_port_free() {
    local port="$1" purpose="$2" hint="${3:-}"
    if ! python3 -B -c '
import socket, sys
p = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s.bind(("127.0.0.1", p))
except OSError:
    sys.exit(1)
finally:
    s.close()
' "$port" 2>/dev/null; then
        local msg="Error: Host TCP port 127.0.0.1:${port} (${purpose})"
        echo "${msg} is already in use." >&2
        if [ -n "$hint" ]; then
            echo "       Another VM or service holds it; try: ${hint}" >&2
        fi
        exit 1
    fi
}

report_qemu_failure() {
    local label="$1"
    echo "Error: ${label}" >&2
    if [ -s "$QEMU_ERR" ]; then
        echo "--- QEMU stderr (${QEMU_ERR}) ---" >&2
        cat "$QEMU_ERR" >&2 || true
    fi
    if [ -s "$SERIAL_LOG" ]; then
        echo "--- Serial tail (${SERIAL_LOG}) ---" >&2
        tail -n 20 "$SERIAL_LOG" >&2 || true
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --cli) CLI_MODE=1; shift ;;
        --rc-mode) require_arg "$1" $#; RC_MODE="$2"; shift 2 ;;
        --no-rc) RC_MODE="off"; shift ;;
        --load-rc) RC_MODE="search"; shift ;;
        --defer-rc) RC_MODE="defer"; shift ;;
        --rc-file) require_arg "$1" $#; RC_FILE_ARG="$2"; RC_MODE="local"; shift 2 ;;
        --known-hosts) require_arg "$1" $#; HOST_KEY_PIN="$2"; shift 2 ;;
        --serial-log) require_arg "$1" $#; SERIAL_LOG="$2"; shift 2 ;;
        --ssh-port) require_arg "$1" $#; SSH_PORT="$2"; shift 2 ;;
        --ssh-key) require_arg "$1" $#; SSH_KEY="$2"; shift 2 ;;
        --timeout) require_arg "$1" $#; BOOT_TIMEOUT="$2"; shift 2 ;;
        --) shift; break ;;
        *) break ;;
    esac
done

case "$RC_MODE" in
    local|search|defer|off) ;;
    *)
        echo "Error: Invalid --rc-mode '${RC_MODE}'." >&2
        echo "       Expected: local | search | defer | off" >&2
        exit 1
        ;;
esac

find_diosixrc() {
    if [ "$RC_MODE" = "off" ]; then
        return 1
    fi
    if [ -n "$RC_FILE_ARG" ]; then
        if [ -f "$RC_FILE_ARG" ]; then
            printf '%s\n' "$RC_FILE_ARG"
            return 0
        fi
        echo "Warning: Credentials file not found: ${RC_FILE_ARG}" >&2
        return 1
    fi
    if [ -f "${PWD}/.diosixrc" ]; then
        printf '%s\n' "${PWD}/.diosixrc"
        return 0
    fi
    if [ "$RC_MODE" != "search" ]; then
        return 1
    fi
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
    if [ -n "${HOME:-}" ] && [ -f "$xdg" ]; then
        printf '%s\n' "$xdg"
        return 0
    fi
    return 1
}

if [ $# -lt 1 ]; then
    echo "Usage: $0 [--cli] [--serial-log PATH] [--ssh-port PORT] -- CMD" >&2
    exit 1
fi

if [ "$SSH_PORT" = "0" ]; then
    SSH_PORT=$(python3 -B -c \
        'import socket; s=socket.socket();
s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
fi
if ! is_valid_port "$SSH_PORT"; then
    echo "Error: Invalid --ssh-port '${SSH_PORT}' (expected 1-65535)." >&2
    exit 1
fi

SSH_DIR="$(dirname "$SSH_KEY")"
mkdir -p "$SSH_DIR" "$(dirname "$SERIAL_LOG")"
chmod 700 "$SSH_DIR" 2>/dev/null || true
if [ ! -f "$SSH_KEY" ] || [ ! -f "${SSH_KEY}.pub" ]; then
    rm -f "$SSH_KEY" "${SSH_KEY}.pub"
    ssh-keygen -q -t ecdsa -b 384 -N "" -f "$SSH_KEY"
fi
chmod 600 "$SSH_KEY"
PUB_SPEC=$(awk '{print $1 ":" $2}' "${SSH_KEY}.pub")
if [ -z "$PUB_SPEC" ] || [ "$PUB_SPEC" = ":" ]; then
    echo "Error: Failed to read SSH public key from ${SSH_KEY}.pub" >&2
    exit 1
fi

RAW_ARGS=("$@")
FINAL_ARGS=("${RAW_ARGS[0]}")
SAW_SERIAL=0
SAW_APPEND=0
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
            FINAL_ARGS+=("-append" "${next_val} diosix.ssh_pubkey=${PUB_SPEC}")
            SAW_APPEND=1
            i=$((i + 2))
            ;;
        -netdev)
            next_val="${RAW_ARGS[$((i + 1))]:-}"
            hf_pat="hostfwd=tcp:[0-9.]*:[0-9]+-:22"
            hf_new="hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22"
            updated=$(printf '%s' "$next_val" | \
                sed -E "s|${hf_pat}|${hf_new}|g")
            FINAL_ARGS+=("-netdev" "$updated")
            i=$((i + 2))
            ;;
        -s)
            # DSX-065: Never expose wildcard 0.0.0.0:1234 GDB stub.
            FINAL_ARGS+=("-gdb" "tcp:127.0.0.1:1234")
            i=$((i + 1))
            ;;
        -gdb)
            next_val="${RAW_ARGS[$((i + 1))]:-}"
            case "$next_val" in
                tcp::*|tcp:0.0.0.0:*)
                    gp="${next_val##*:}"
                    FINAL_ARGS+=("-gdb" "tcp:127.0.0.1:${gp}")
                    ;;
                *)
                    FINAL_ARGS+=("-gdb" "$next_val")
                    ;;
            esac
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
if [ "$SAW_APPEND" -eq 0 ]; then
    FINAL_ARGS+=("-append" "diosix.mode=dev diosix.ssh_pubkey=${PUB_SPEC}")
fi

: > "$SERIAL_LOG"
QEMU_ERR="${SERIAL_LOG}.stderr"
: > "$QEMU_ERR"
QEMU_PID=""

check_qemu_ports() {
    check_port_free "$SSH_PORT" "SSH forwarding" \
        "--ssh-port <free_port> or -Dqemu-ssh-port=<free_port>"
    local idx=0 n="${#FINAL_ARGS[@]}" arg nxt gp hps hp
    while [ "$idx" -lt "$n" ]; do
        arg="${FINAL_ARGS[$idx]}"
        case "$arg" in
            -s)
                check_port_free 1234 "QEMU GDB stub (-s)" \
                    "-Dqemu-gdb-port=<free_port> or -Dqemu-gdb-port=0"
                ;;
            -gdb)
                nxt="${FINAL_ARGS[$((idx + 1))]:-}"
                gp=$(printf '%s' "$nxt" | \
                    sed -nE 's/^tcp:[^:]*:([0-9]+).*/\1/p')
                if [ -n "$gp" ]; then
                    check_port_free "$gp" "QEMU GDB stub" \
                        "-Dqemu-gdb-port=<free_port> or -Dqemu-gdb-port=0"
                fi
                idx=$((idx + 1))
                ;;
            -netdev)
                nxt="${FINAL_ARGS[$((idx + 1))]:-}"
                hps=$(printf '%s' "$nxt" | \
                    grep -oE 'hostfwd=tcp:[0-9.]*:[0-9]+-' | \
                    sed -E 's/.*:([0-9]+)-/\1/' || true)
                for hp in $hps; do
                    [ "$hp" = "$SSH_PORT" ] && continue
                    check_port_free "$hp" "hostfwd TCP port" \
                        "use an unused host forwarding port"
                done
                idx=$((idx + 1))
                ;;
        esac
        idx=$((idx + 1))
    done
}

check_qemu_ports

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

cleanup() {
    if [ -n "$QEMU_PID" ] && ! qemu_has_exited; then
        # Wait briefly in case dsx host poweroff already initiated shutdown.
        for _ in 1 2 3 4 5; do
            qemu_has_exited && break
            sleep 0.2
        done
        if ! qemu_has_exited; then
            kill "$QEMU_PID" 2>/dev/null || true
            sleep 0.2
            kill -9 "$QEMU_PID" 2>/dev/null || true
        fi
    fi
    if [ -n "$QEMU_PID" ]; then
        wait "$QEMU_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

echo "Serial log : ${SERIAL_LOG} (monitor with: tail -f ${SERIAL_LOG})"
echo "SSH target : ssh -i ${SSH_KEY} -p ${SSH_PORT} root@127.0.0.1"
echo "Booting Diosix and waiting for SSH..."

if [ -n "$HOST_KEY_PIN" ]; then
    KNOWN_HOSTS="$HOST_KEY_PIN"
    if [ ! -s "$KNOWN_HOSTS" ]; then
        echo "Error: Pinned known_hosts file missing or empty: $KNOWN_HOSTS" >&2
        exit 1
    fi
    PROBE_STRICT="yes"
else
    KNOWN_HOSTS="${SSH_DIR}/known_hosts"
    touch "$KNOWN_HOSTS"
    chmod 600 "$KNOWN_HOSTS"
    ssh-keygen -R "[127.0.0.1]:${SSH_PORT}" -f "$KNOWN_HOSTS" \
        >/dev/null 2>&1 || true
    PROBE_STRICT="accept-new"
fi

"${FINAL_ARGS[@]}" </dev/null >/dev/null 2>"$QEMU_ERR" &
QEMU_PID=$!

PROBE_OPTS=(
    -i "$SSH_KEY"
    -p "$SSH_PORT"
    -o StrictHostKeyChecking="$PROBE_STRICT"
    -o UserKnownHostsFile="$KNOWN_HOSTS"
    -o KexAlgorithms=mlkem768x25519-sha256
    -o LogLevel=ERROR
    -o ConnectTimeout=2
)
SSH_OPTS=(
    -i "$SSH_KEY"
    -p "$SSH_PORT"
    -o StrictHostKeyChecking=yes
    -o UserKnownHostsFile="$KNOWN_HOSTS"
    -o KexAlgorithms=mlkem768x25519-sha256
    -o LogLevel=ERROR
    -o ConnectTimeout=2
)

DEADLINE=$(($(date +%s) + BOOT_TIMEOUT))
READY=0
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    if qemu_has_exited; then
        set +e
        wait "$QEMU_PID" 2>/dev/null
        QEMU_RC=$?
        set -e
        QEMU_PID=""
        report_qemu_failure \
            "QEMU exited prematurely (rc=${QEMU_RC}) before SSH became ready."
        exit 1
    fi
    if ssh -o BatchMode=yes "${PROBE_OPTS[@]}" root@127.0.0.1 true \
       >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done

if [ "$READY" -ne 1 ]; then
    report_qemu_failure \
        "Timed out waiting for SSH (:127.0.0.1:${SSH_PORT}, ${BOOT_TIMEOUT}s)."
    exit 1
fi

if RC_FILE=$(find_diosixrc); then
    if [ "$RC_MODE" = "defer" ]; then
        ssh -o BatchMode=yes "${SSH_OPTS[@]}" root@127.0.0.1 \
            "umask 077 && mkdir -p /run/diosix && cat > /run/diosix/host.diosixrc" \
            < "$RC_FILE" || \
            echo "Warning: Failed to stage credentials from ${RC_FILE}" >&2
        echo "Credentials staged: ${RC_FILE} -> /run/diosix/host.diosixrc"
        echo "Run 'dsx agent set-key' inside the guest when ready."
    else
        # DSX-103: Pipe credentials via --stdin so plaintext .diosixrc is never
        # left behind in /run/diosix/host.diosixrc on guest tmpfs.
        echo "Credentials: ${RC_FILE} -> /var/lib/diosix/keys/llm.secret"
        ssh -o BatchMode=yes "${SSH_OPTS[@]}" root@127.0.0.1 \
            "dsx agent set-key --stdin >/dev/null && rm -f /run/diosix/host.diosixrc" \
            < "$RC_FILE" || \
            echo "Warning: Failed to apply credentials from ${RC_FILE}" >&2
    fi
fi

set +e
if [ "$CLI_MODE" -eq 1 ]; then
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
    set +e
    wait "$QEMU_PID" 2>/dev/null
    QEMU_RC=$?
    set -e
    QEMU_PID=""
    if [ "$QEMU_RC" -eq 0 ]; then
        exit 0
    fi
fi
if [ "$SSH_RC" -eq 255 ] && [ -n "$QEMU_PID" ]; then
    for _ in $(seq 1 25); do
        if qemu_has_exited; then
            set +e
            wait "$QEMU_PID" 2>/dev/null
            QEMU_RC=$?
            set -e
            QEMU_PID=""
            if [ "$QEMU_RC" -eq 0 ]; then
                exit 0
            fi
            report_qemu_failure "QEMU exited unexpectedly (rc=${QEMU_RC})."
            break
        fi
        sleep 0.1
    done
fi
if [ "$SSH_RC" -ne 0 ] && [ -s "$QEMU_ERR" ]; then
    report_qemu_failure "SSH session failed (rc=${SSH_RC})."
fi
exit "$SSH_RC"
