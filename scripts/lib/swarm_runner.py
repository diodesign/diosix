#!/usr/bin/env python3
"""QEMU runner template generator for compiled Swarm Appliances.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import os
import re
import shlex
import sys

sys.dont_write_bytecode = True


RUNNER_TEMPLATE = """#!/usr/bin/env bash
set -eo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
SWARM_NAME=__SWARM__
KERNEL=__KERNEL__
IMG=__IMG__
SMP=4
MEM="2G"
MODE="live"
SSH_PORT="${DIOSIX_SSH_PORT:-2222}"
EXPOSE_PORTS=(__EXPOSE_PORTS__)
PORT_SPECS=()
SERIAL_LOG="${DIR}/${SWARM_NAME}-serial.log"
QEMU_ERR="${SERIAL_LOG}.stderr"
SSH_KEY=__DEFAULT_KEY__
BAKED_KEYS=__BAKED_KEYS__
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
HOST_KEY_PIN="${DIOSIX_KNOWN_HOSTS:-}"
POST_SET_KEY_HOOK="${DIOSIX_POST_SET_KEY_HOOK:-__POST_SET_KEY_HOOK__}"
SHOW_STATUS=0
REMOTE_CMD=""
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

if [ -n "${DIOSIX_PORTS:-}" ]; then
    IFS=', ' read -r -a _env_ports <<< "$DIOSIX_PORTS"
    for _sp in "${_env_ports[@]}"; do
        if [ -n "$_sp" ]; then
            PORT_SPECS+=("$_sp")
        fi
    done
fi

while [ $# -gt 0 ]; do
    case "$1" in
        --rc-mode) require_arg "$1" $#; RC_MODE="$2"; shift 2 ;;
        --no-rc) RC_MODE="off"; shift ;;
        --load-rc) RC_MODE="search"; shift ;;
        --rc-file) require_arg "$1" $#; RC_FILE_ARG="$2"; RC_MODE="local"; shift 2 ;;
        --known-hosts) require_arg "$1" $#; HOST_KEY_PIN="$2"; shift 2 ;;
        --ssh-port) require_arg "$1" $#; SSH_PORT="$2"; shift 2 ;;
        --port) require_arg "$1" $#; PORT_SPECS+=("$2"); shift 2 ;;
        --serial-log) require_arg "$1" $#; SERIAL_LOG="$2"; shift 2 ;;
        --ssh-key) require_arg "$1" $#; SSH_KEY="$2"; shift 2 ;;
        --smp) require_arg "$1" $#; SMP="$2"; shift 2 ;;
        --mem) require_arg "$1" $#; MEM="$2"; shift 2 ;;
        --mode) require_arg "$1" $#; MODE="$2"; shift 2 ;;
        --status) SHOW_STATUS=1; shift ;;
        --cmd) require_arg "$1" $#; REMOTE_CMD="$2"; shift 2 ;;
        --post-set-key-hook)
            require_arg "$1" $#; POST_SET_KEY_HOOK="$2"; shift 2 ;;
        *) EXTRA+=("$1"); shift ;;
    esac
done
QEMU_ERR="${SERIAL_LOG}.stderr"
case "$RC_MODE" in
    local|search|off) ;;
    *)
        echo "Error: Invalid --rc-mode '${RC_MODE}' (local|search|off)." >&2
        exit 1
        ;;
esac

find_diosixrc() {
    [ "$RC_MODE" = "off" ] && return 1
    if [ -n "$RC_FILE_ARG" ]; then
        [ -f "$RC_FILE_ARG" ] && { printf '%s\\n' "$RC_FILE_ARG"; return 0; }
        return 1
    fi
    [ -f "${PWD}/.diosixrc" ] && {
        printf '%s\\n' "${PWD}/.diosixrc"
        return 0
    }
    [ "$RC_MODE" != "search" ] && return 1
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

[ -f "$KERNEL" ] || { echo "Error: Kernel not found: $KERNEL" >&2; exit 1; }
[ -f "$IMG" ] || { echo "Error: Disk image not found: $IMG" >&2; exit 1; }
if ! is_valid_port "$SSH_PORT"; then
    echo "Error: Invalid SSH port '${SSH_PORT}' (expected 1-65535)." >&2
    exit 1
fi

declare -A HOST_PORT_MAP=()
for gp in "${EXPOSE_PORTS[@]}"; do
    HOST_PORT_MAP["$gp"]="$gp"
done

for spec in "${PORT_SPECS[@]}"; do
    case "$spec" in
        *:*:*)
            echo "Error: Invalid --port '${spec}' (use <host>:<guest>)." >&2
            exit 1
            ;;
        *:*)
            hp="${spec%%:*}"
            gp="${spec#*:}"
            if ! is_valid_port "$hp" || ! is_valid_port "$gp"; then
                echo "Error: Invalid --port '${spec}' (1-65535)." >&2
                exit 1
            fi
            if [ -z "${HOST_PORT_MAP[$gp]+x}" ]; then
                exp="${EXPOSE_PORTS[*]:-none}"
                echo "Error: Guest :${gp} not exposed (exposed: ${exp})." >&2
                exit 1
            fi
            HOST_PORT_MAP["$gp"]="$hp"
            ;;
        *)
            if ! is_valid_port "$spec"; then
                echo "Error: Invalid --port '${spec}' (expected 1-65535)." >&2
                exit 1
            fi
            if [ "${#EXPOSE_PORTS[@]}" -eq 0 ]; then
                echo "Error: '${SWARM_NAME}' exposes no ports for --port." >&2
                exit 1
            fi
            if [ "${#EXPOSE_PORTS[@]}" -gt 1 ]; then
                exp="${EXPOSE_PORTS[*]}"
                echo "Error: --port '${spec}' is ambiguous (${exp});" >&2
                echo "       use --port <host>:<guest>." >&2
                exit 1
            fi
            HOST_PORT_MAP["${EXPOSE_PORTS[0]}"]="$spec"
            ;;
    esac
done

declare -A USED_HOST_PORTS=()
USED_HOST_PORTS["$SSH_PORT"]="SSH forwarding"
check_port_free "$SSH_PORT" "SSH forwarding" "--ssh-port <free_port>"
for gp in "${EXPOSE_PORTS[@]}"; do
    hp="${HOST_PORT_MAP[$gp]}"
    if [ -n "${USED_HOST_PORTS[$hp]+x}" ]; then
        prev="${USED_HOST_PORTS[$hp]}"
        echo "Error: Host TCP port ${hp} clashes between ${prev}" >&2
        echo "       and guest :${gp}; remap with --port or --ssh-port." >&2
        exit 1
    fi
    USED_HOST_PORTS["$hp"]="guest :${gp}"
    if [ "${#EXPOSE_PORTS[@]}" -eq 1 ]; then
        hint="--port <free_port> (or --port <free_port>:${gp})"
    else
        hint="--port <free_port>:${gp}"
    fi
    check_port_free "$hp" "guest :${gp}" "$hint"
done

mkdir -p "$(dirname "$SSH_KEY")" "$(dirname "$SERIAL_LOG")"
if [ ! -f "$SSH_KEY" ] || [ ! -f "${SSH_KEY}.pub" ]; then
    rm -f "$SSH_KEY" "${SSH_KEY}.pub"
    ssh-keygen -q -t ecdsa -b 384 -N "" -f "$SSH_KEY"
    BAKED_KEYS=0
fi
chmod 600 "$SSH_KEY"
PUB_SPEC=$(awk '{print $1 ":" $2}' "${SSH_KEY}.pub")

APPEND="diosix.mode=${MODE} diosix.swarm=1 diosix.agent=1"
if [ "$BAKED_KEYS" -eq 0 ]; then
    APPEND="${APPEND} diosix.ssh_pubkey=${PUB_SPEC}"
fi
: > "$SERIAL_LOG"
: > "$QEMU_ERR"
QEMU_PID=""
cleanup() {
    if [ -n "$QEMU_PID" ] && ! qemu_has_exited; then
        kill "$QEMU_PID" 2>/dev/null || true
    fi
    [ -n "$QEMU_PID" ] && wait "$QEMU_PID" 2>/dev/null || true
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
    KNOWN_HOSTS="$(dirname "$SSH_KEY")/.${SWARM_NAME}-known_hosts"
    touch "$KNOWN_HOSTS"; chmod 600 "$KNOWN_HOSTS"
    ssh-keygen -R "[127.0.0.1]:${SSH_PORT}" -f "$KNOWN_HOSTS" \\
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
                tcp::*|tcp:0.0.0.0:*|tcp:\\[::\\]:*)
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

echo "Serial log : ${SERIAL_LOG}"
echo "SSH target : ssh -i ${SSH_KEY} -p ${SSH_PORT} root@127.0.0.1"
NET_OPTS="user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22"
for gp in "${EXPOSE_PORTS[@]}"; do
    hp="${HOST_PORT_MAP[$gp]}"
    NET_OPTS="${NET_OPTS},hostfwd=tcp:127.0.0.1:${hp}-:${gp}"
    echo "-> HTTP/TCP port : 127.0.0.1:${hp} -> guest :${gp}"
done
qemu-system-riscv64 \\
    -M virt -cpu rv64,h=true,smstateen=true,sstc=true,v=true \\
    -smp "$SMP" -m "$MEM" -nographic -serial "file:${SERIAL_LOG}" \\
    -bios none -kernel "$KERNEL" -append "$APPEND" \\
    -drive "file=${IMG},format=raw,id=hd0,if=none" \\
    -device virtio-blk-device,drive=hd0 \\
    -netdev "$NET_OPTS" \\
    -device virtio-net-device,netdev=net0 "${SAFE_EXTRA[@]}" \\
    </dev/null >/dev/null 2>"$QEMU_ERR" &
QEMU_PID=$!

PROBE_OPTS=(-i "$SSH_KEY" -p "$SSH_PORT" \\
    -o StrictHostKeyChecking="$PROBE_STRICT" \\
    -o KexAlgorithms=mlkem768x25519-sha256 \\
    -o UserKnownHostsFile="$KNOWN_HOSTS" \\
    -o LogLevel=ERROR -o ConnectTimeout=2)
SSH_OPTS=(-i "$SSH_KEY" -p "$SSH_PORT" \\
    -o StrictHostKeyChecking=yes \\
    -o KexAlgorithms=mlkem768x25519-sha256 \\
    -o UserKnownHostsFile="$KNOWN_HOSTS" \\
    -o LogLevel=ERROR -o ConnectTimeout=2)
DEADLINE=$(($(date +%s) + 120))
READY=0
while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    if qemu_has_exited; then
        set +e
        wait "$QEMU_PID" 2>/dev/null
        QEMU_RC=$?
        set -e
        QEMU_PID=""
        report_qemu_failure \\
            "QEMU exited prematurely (rc=${QEMU_RC}) before SSH became ready."
        exit 1
    fi
    if ssh -o BatchMode=yes "${PROBE_OPTS[@]}" root@127.0.0.1 true \\
       >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done

if [ "$READY" -ne 1 ]; then
    report_qemu_failure "Timed out waiting for SSH on 127.0.0.1:${SSH_PORT}."
    exit 1
fi

if RC_FILE=$(find_diosixrc); then
    echo "Credentials: ${RC_FILE} -> /var/lib/diosix/keys/llm.secret"
    if [ -n "$POST_SET_KEY_HOOK" ]; then
        case "$POST_SET_KEY_HOOK" in
            /*) ;;
            *)
                echo "Error: --post-set-key-hook must be an absolute path." >&2
                exit 1
                ;;
        esac
        case "$POST_SET_KEY_HOOK" in
            *[!A-Za-z0-9_./-]*)
                echo "Error: Invalid characters in --post-set-key-hook." >&2
                exit 1
                ;;
        esac
    fi
    REMOTE_SET_KEY='dsx agent set-key --stdin --no-probe >/dev/null || exit 1
for _hk in /etc/diosix/hooks/post-set-key.d/*; do
    [ -f "$_hk" ] && [ -x "$_hk" ] && [ ! -L "$_hk" ] && "$_hk" >/dev/null 2>&1 || true
done
if [ -n "'"$POST_SET_KEY_HOOK"'" ] && [ -f "'"$POST_SET_KEY_HOOK"'" ] && [ -x "'"$POST_SET_KEY_HOOK"'" ] && [ ! -L "'"$POST_SET_KEY_HOOK"'" ]; then
    "'"$POST_SET_KEY_HOOK"'" >/dev/null 2>&1 || true
fi
for _try in 1 2 3 4; do
    dsx agent models --refresh >/dev/null 2>&1 && break
    sleep 1
done'
    ssh -o BatchMode=yes "${SSH_OPTS[@]}" root@127.0.0.1 \\
        "$REMOTE_SET_KEY" < "$RC_FILE" || true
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
if [ "$SSH_RC" -ne 0 ]; then
    if qemu_has_exited && [ -n "$QEMU_PID" ]; then
        set +e
        wait "$QEMU_PID" 2>/dev/null
        QEMU_RC=$?
        set -e
        QEMU_PID=""
        report_qemu_failure \\
            "SSH ended (rc=${SSH_RC}); QEMU exited (rc=${QEMU_RC})."
    elif [ -s "$QEMU_ERR" ]; then
        report_qemu_failure "SSH ended with error (rc=${SSH_RC})."
    fi
fi
exit "$SSH_RC"
"""


_HOOK_PATH_RE = re.compile(r"^/[A-Za-z0-9_./-]+$")


def write_run_script(
    run_sh,
    swarm_name,
    img_path,
    hv_bin,
    default_key_path,
    has_baked_keys,
    expose_ports=None,
    post_set_key_hook="",
):
    hook_val = str(post_set_key_hook or "").strip()
    if hook_val and not _HOOK_PATH_RE.fullmatch(hook_val):
        raise ValueError(f"Invalid post_set_key_hook path: {hook_val!r}")
    exp_list = " ".join(shlex.quote(str(int(p))) for p in (expose_ports or []))
    text = (
        RUNNER_TEMPLATE.replace("__KERNEL__", shlex.quote(str(hv_bin.resolve())))
        .replace("__IMG__", shlex.quote(str(img_path.resolve())))
        .replace("__SWARM__", shlex.quote(str(swarm_name)))
        .replace("__DEFAULT_KEY__", shlex.quote(str(default_key_path)))
        .replace("__BAKED_KEYS__", "1" if has_baked_keys else "0")
        .replace("__EXPOSE_PORTS__", exp_list)
        .replace("__POST_SET_KEY_HOOK__", hook_val)
    )
    run_sh.write_text(text, encoding="utf-8")
    os.chmod(run_sh, 0o755)
