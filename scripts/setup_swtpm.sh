#!/usr/bin/env bash
#
# setup_swtpm.sh: Provision and manage a virtual TPM 2.0 emulator (swtpm).
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT
#

set -eo pipefail

BOLD="$(printf '\033[1m')"
GREEN="$(printf '\033[32m')"
BLUE="$(printf '\033[34m')"
YELLOW="$(printf '\033[33m')"
RED="$(printf '\033[31m')"
RESET="$(printf '\033[0m')"

log_info() { echo -e "${BLUE}==>${RESET} ${BOLD}$1${RESET}"; }
log_ok()   { echo -e "${GREEN}  ✓${RESET} $1"; }
log_warn() { echo -e "${YELLOW}  !${RESET} $1"; }
log_err()  { echo -e "${RED}  ✗${RESET} $1"; }

# DSX-104: Never default to predictable /tmp/diosix-tpm. Prefer explicit
# DIOSIX_TPM_DIR, then private $XDG_RUNTIME_DIR/diosix-tpm, then local
# .zig-cache/diosix-tpm (or a private mktemp dir outside a workspace).
resolve_tpm_dir() {
    if [ -n "${DIOSIX_TPM_DIR:-}" ]; then
        printf '%s\n' "$DIOSIX_TPM_DIR"
        return 0
    fi
    if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -d "$XDG_RUNTIME_DIR" ] && \
       [ ! -L "$XDG_RUNTIME_DIR" ]; then
        printf '%s/diosix-tpm\n' "$XDG_RUNTIME_DIR"
        return 0
    fi
    if [ -d ".zig-cache" ] || [ -f "build.zig" ]; then
        printf '%s/.zig-cache/diosix-tpm\n' "$(pwd)"
        return 0
    fi
    mktemp -d "${TMPDIR:-/tmp}/diosix-tpm.XXXXXX"
}

TPM_DIR="$(resolve_tpm_dir)"
SOCK_PATH="${TPM_DIR}/swtpm-sock"
LOG_PATH="${TPM_DIR}/swtpm.log"
PID_FILE="${TPM_DIR}/swtpm.pid"

ensure_private_tpm_dir() {
    if [ -L "$TPM_DIR" ]; then
        log_err "Refusing symlink TPM directory: $TPM_DIR"
        exit 1
    fi
    if [ ! -e "$TPM_DIR" ]; then
        (umask 077 && mkdir -p "$TPM_DIR")
    fi
    if [ ! -d "$TPM_DIR" ] || [ -L "$TPM_DIR" ]; then
        log_err "TPM path is not a regular directory: $TPM_DIR"
        exit 1
    fi
    local owner me
    owner=$(stat -c '%u' "$TPM_DIR")
    me=$(id -u)
    if [ "$owner" != "$me" ]; then
        log_err "Refusing TPM dir owned by UID $owner (expected $me): $TPM_DIR"
        exit 1
    fi
    chmod 0700 "$TPM_DIR"
}

refuse_symlink_state_files() {
    if [ -L "$PID_FILE" ]; then
        log_err "Refusing symlink PID file: $PID_FILE" >&2
        exit 1
    fi
    if [ -L "$SOCK_PATH" ]; then
        log_err "Refusing symlink TPM socket: $SOCK_PATH" >&2
        exit 1
    fi
}

read_verified_pid() {
    if [ -L "$PID_FILE" ]; then
        log_err "Refusing symlink PID file: $PID_FILE" >&2
        return 1
    fi
    [ -f "$PID_FILE" ] && [ ! -L "$PID_FILE" ] || return 1
    local pid owner me comm
    pid=$(tr -cd '0-9' < "$PID_FILE")
    [ -n "$pid" ] || return 1
    [ -d "/proc/${pid}" ] || return 1
    owner=$(stat -c '%u' "/proc/${pid}" 2>/dev/null || echo "")
    me=$(id -u)
    [ "$owner" = "$me" ] || return 1
    comm=$(cat "/proc/${pid}/comm" 2>/dev/null || echo "")
    [ "$comm" = "swtpm" ] || return 1
    printf '%s\n' "$pid"
    return 0
}

check_prereqs() {
    if ! command -v swtpm >/dev/null 2>&1; then
        log_err "'swtpm' is not installed on this host."
        echo "    Install with: sudo dnf install swtpm swtpm-tools (Fedora)"
        echo "              or: sudo apt install swtpm swtpm-tools (Debian)"
        exit 1
    fi
    if ! command -v swtpm_setup >/dev/null 2>&1; then
        log_err "'swtpm_setup' is missing. Please install swtpm-tools."
        exit 1
    fi
}

cmd_start() {
    check_prereqs
    ensure_private_tpm_dir
    refuse_symlink_state_files

    # 1. Initialize TPM state if not already initialized.
    if [ ! -f "$TPM_DIR/tpm2-00.permall" ]; then
        log_info "Initializing virtual TPM 2.0 state in $TPM_DIR..."
        (umask 077 && swtpm_setup --tpm2 --tpmstate "$TPM_DIR" \
            --create-spk >/dev/null 2>&1) || {
            log_err "Failed to initialize TPM 2.0 state via swtpm_setup."
            exit 1
        }
        log_ok "TPM 2.0 storage root key and PCR state initialized."
    fi

    # 2. Check if already running and socket responsive via verified PID file.
    local pid
    if [ -S "$SOCK_PATH" ] && pid=$(read_verified_pid); then
        log_ok "Virtual TPM 2.0 (swtpm PID $pid) already running at $SOCK_PATH."
        return 0
    fi

    # Clean stale socket and PID file (never follow symlinks).
    rm -f "$SOCK_PATH" "$PID_FILE"

    # 3. Launch swtpm socket daemon under restrictive umask.
    log_info "Starting swtpm socket daemon..."
    (
        umask 077
        exec swtpm socket \
            --tpm2 \
            --tpmstate dir="$TPM_DIR" \
            --ctrl type=unixio,path="$SOCK_PATH",mode=0600 \
            --flags not-need-init \
            --pid file="$PID_FILE" \
            --log file="$LOG_PATH"
    ) &

    # 4. Wait for socket to become active.
    local tries=0
    while [ ! -S "$SOCK_PATH" ]; do
        sleep 0.1
        tries=$((tries + 1))
        if [ "$tries" -ge 30 ]; then
            log_err "Timed out waiting for swtpm socket at $SOCK_PATH."
            [ -f "$LOG_PATH" ] && cat "$LOG_PATH"
            exit 1
        fi
    done
    chmod 0600 "$SOCK_PATH" 2>/dev/null || true

    log_ok "Virtual TPM 2.0 active and listening on $SOCK_PATH."
}

cmd_stop() {
    ensure_private_tpm_dir
    refuse_symlink_state_files
    local pid
    if pid=$(read_verified_pid); then
        log_info "Stopping virtual TPM 2.0 daemon (PID $pid)..."
        kill "$pid" 2>/dev/null || true
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -9 "$pid" 2>/dev/null || true
        rm -f "$SOCK_PATH" "$PID_FILE"
        log_ok "Virtual TPM 2.0 stopped."
    else
        rm -f "$SOCK_PATH" "$PID_FILE"
        log_info "Virtual TPM 2.0 is not running."
    fi
}

cmd_status() {
    ensure_private_tpm_dir
    refuse_symlink_state_files
    local pid
    if [ -S "$SOCK_PATH" ] && pid=$(read_verified_pid); then
        log_ok "Virtual TPM 2.0 is RUNNING (PID $pid, socket: $SOCK_PATH)."
    else
        log_warn "Virtual TPM 2.0 is STOPPED."
    fi
}

cmd_clean() {
    cmd_stop
    ensure_private_tpm_dir
    log_info "Purging virtual TPM 2.0 state directory ($TPM_DIR)..."
    rm -rf "$TPM_DIR"
    log_ok "TPM state directory purged."
}

case "${1:-start}" in
    start)
        cmd_start
        ;;
    stop)
        cmd_stop
        ;;
    status)
        cmd_status
        ;;
    clean)
        cmd_clean
        ;;
    help|--help|-h)
        echo "Usage: $0 [start|stop|status|clean]"
        ;;
    *)
        echo "Unknown command: $1. Run '$0 help' for usage."
        exit 1
        ;;
esac
