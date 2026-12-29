#!/usr/bin/env bash

# Diosix build wrapper.
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

# Exit immediately if a command exits with a non-zero status.
set -eo pipefail

# Gather deterministic, scrubbed build metadata (DSX-125).
# Never embed developer username or hostname unless explicitly opted in.
GIT_BRANCH=$(git symbolic-ref --short HEAD 2>/dev/null || echo "unknown")
GIT_REVISION="${DIOSIX_GIT_REVISION:-$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")}"
ZIG_VERSION=$(zig version 2>/dev/null || echo "unknown")
if [ "${DIOSIX_INCLUDE_BUILD_HOST:-0}" = "1" ]; then
    HOST_USER=$(whoami 2>/dev/null || echo "diosix")
    HOST_NAME=$(hostname 2>/dev/null || echo "reproducible")
    BUILD_USER="${DIOSIX_BUILD_USER:-$HOST_USER}"
    BUILD_HOSTNAME="${DIOSIX_BUILD_HOSTNAME:-$HOST_NAME}"
else
    BUILD_USER="${DIOSIX_BUILD_USER:-diosix}"
    BUILD_HOSTNAME="${DIOSIX_BUILD_HOSTNAME:-reproducible}"
fi
if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    BUILD_DATE=$(
        date -u -d "@${SOURCE_DATE_EPOCH}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null \
        || date -u -r "${SOURCE_DATE_EPOCH}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null \
        || echo "1970-01-01T00:00:00Z"
    )
elif [ -n "${DIOSIX_BUILD_DATE:-}" ]; then
    BUILD_DATE="$DIOSIX_BUILD_DATE"
else
    BUILD_DATE=$(
        TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ \
            2>/dev/null || echo "1970-01-01T00:00:00Z"
    )
fi

# Load M-mode hypervisor build-time configuration defaults if present,
# allowing namespaced DIOSIX_* environment overrides.
conf_val() {
    [ -f "boot/hypervisor.conf" ] || return 0
    sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" \
        boot/hypervisor.conf | head -n 1 | tr -d ' \t\r'
}

has_flag() {
    local prefix="$1"
    shift
    for a in "$@"; do
        [ "$a" = "--" ] && break
        case "$a" in
            "${prefix}="*) return 0 ;;
        esac
    done
    return 1
}

has_rss_or_jobs_flag() {
    for a in "$@"; do
        [ "$a" = "--" ] && break
        case "$a" in
            --maxrss|--maxrss=*|-j|-j[0-9]*) return 0 ;;
        esac
    done
    return 1
}

has_pos_arg() {
    local target="$1"
    shift
    for a in "$@"; do
        [ "$a" = "--" ] && break
        if [ "$a" = "$target" ]; then
            return 0
        fi
    done
    return 1
}

compute_default_maxrss() {
    local mem_total=0
    local mem_avail=0
    if [ -r /proc/meminfo ]; then
        local kb
        kb=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo \
            2>/dev/null || true)
        case "$kb" in
            ''|*[!0-9]*) ;;
            *) mem_total=$((kb * 1024)) ;;
        esac
        kb=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo \
            2>/dev/null || true)
        case "$kb" in
            ''|*[!0-9]*) ;;
            *) mem_avail=$((kb * 1024)) ;;
        esac
    fi
    if [ -r /sys/fs/cgroup/memory.max ]; then
        local cg_max
        cg_max=$(tr -d ' \t\r\n' < /sys/fs/cgroup/memory.max \
            2>/dev/null || true)
        case "$cg_max" in
            ''|*[!0-9]*) ;;
            *)
                # Ignore huge kernel cgroup sentinels (e.g., ~INT64_MAX).
                if [ "${#cg_max}" -le 18 ] && [ "$cg_max" -gt 0 ] && \
                    [ "$cg_max" -lt 9000000000000000000 ] && \
                    { [ "$mem_total" -eq 0 ] || \
                        [ "$cg_max" -lt "$mem_total" ]; }; then
                    mem_total="$cg_max"
                fi
                ;;
        esac
    fi
    if [ "$mem_total" -gt 0 ]; then
        local budget=$(( (mem_total / 100) * 45 ))
        if [ "$mem_avail" -gt 0 ]; then
            local avail_cap=$(( (mem_avail / 100) * 55 ))
            if [ "$avail_cap" -lt "$budget" ]; then
                budget="$avail_cap"
            fi
        fi
        # Cap <= 16 GiB hosts (shared with desktop) at 5 GiB.
        local sixteen_gib=$((16 * 1024 * 1024 * 1024))
        local five_gib=$((5 * 1024 * 1024 * 1024))
        if [ "$mem_total" -le "$sixteen_gib" ] && \
            [ "$budget" -gt "$five_gib" ]; then
            budget="$five_gib"
        fi
        if [ "$budget" -gt 0 ]; then
            echo "$budget"
        fi
    fi
}

# Reject --skip-oom-steps unconditionally so memory pressure fails closed
# rather than silently dropping formal verification steps.
for arg in "$@"; do
    [ "$arg" = "--" ] && break
    case "$arg" in
        --skip-oom-steps|--skip-oom-steps=*)
            echo "Error: '--skip-oom-steps' is disallowed in Diosix " \
                "(memory pressure must fail closed, never skip proofs)." >&2
            exit 2
            ;;
    esac
done

BUILD_ARGS=()
add_conf_opt() {
    local flag="$1" env_v="$2" conf_k="$3" val=""
    val="${env_v:-$(conf_val "$conf_k")}"
    if [ -n "$val" ] && ! has_flag "$flag" "${@:4}"; then
        BUILD_ARGS+=("${flag}=${val}")
    fi
}

add_conf_opt "-Droot-ram-min-mb" "${DIOSIX_ROOT_RAM_MIN_MB:-}" \
    "ROOT_RAM_MIN_MB" "$@"
add_conf_opt "-Droot-ram-max-mb" "${DIOSIX_ROOT_RAM_MAX_MB:-}" \
    "ROOT_RAM_MAX_MB" "$@"
add_conf_opt "-Droot-ram-divisor" "${DIOSIX_ROOT_RAM_DIVISOR:-}" \
    "ROOT_RAM_HOST_DIVISOR" "$@"
add_conf_opt "-Droot-vcpus-max" "${DIOSIX_ROOT_VCPUS_MAX:-}" \
    "ROOT_VCPUS_MAX" "$@"
add_conf_opt "-Dchild-ram-default-mb" "${DIOSIX_CHILD_RAM_DEFAULT_MB:-}" \
    "CHILD_RAM_DEFAULT_MB" "$@"
add_conf_opt "-Dmax-emulated-vcores" "${DIOSIX_MAX_EMULATED_VCORES:-}" \
    "MAX_EMULATED_VCORES" "$@"
add_conf_opt "-Dinstruction-batch-size" "${DIOSIX_INSTRUCTION_BATCH_SIZE:-}" \
    "INSTRUCTION_BATCH_SIZE" "$@"
add_conf_opt "-Dstatus-interval-sec" "${DIOSIX_STATUS_INTERVAL_SEC:-}" \
    "STATUS_INTERVAL_SEC" "$@"

# Default run-personal to Personal edition unless -Dedition= is explicit.
if has_pos_arg "run-personal" "$@" && ! has_flag "-Dedition" "$@"; then
    BUILD_ARGS+=("-Dedition=personal")
fi

# Auto-budget --maxrss conservatively from host/cgroup total and available RAM
# when neither --maxrss nor -j is passed (overrideable via DIOSIX_MAXRSS).
if ! has_rss_or_jobs_flag "$@"; then
    MAXRSS_VAL="${DIOSIX_MAXRSS:-$(compute_default_maxrss)}"
    if [ -n "$MAXRSS_VAL" ]; then
        BUILD_ARGS+=("--maxrss" "$MAXRSS_VAL")
    fi
fi

# Allow local co-development with a sibling ziguard checkout ONLY when CI is
# unset and not building a release.
if [ -n "${DIOSIX_ZIGUARD_FORK:-}" ] && \
   [ -z "${CI:-}" ] && [ -z "${GITHUB_ACTIONS:-}" ] && \
   ! has_pos_arg "release" "$@"; then
    BUILD_ARGS+=("--fork=${DIOSIX_ZIGUARD_FORK}")
fi

# Parse command line arguments for --debug (QEMU GDB stays opt-in via
# -Dqemu-gdb-port=1234; default qemu-gdb-port=0).
PAST_DDASH=0
for arg in "$@"; do
    if [ "$PAST_DDASH" -eq 0 ] && [ "$arg" = "--" ]; then
        PAST_DDASH=1
        BUILD_ARGS+=("$arg")
    elif [ "$PAST_DDASH" -eq 0 ] && [ "$arg" == "--debug" ]; then
        BUILD_ARGS+=("-Doptimize=Debug")
    else
        BUILD_ARGS+=("$arg")
    fi
done

# Forward to zig build with metadata and hypervisor.conf options.
exec zig build \
  -Dgit_branch="$GIT_BRANCH" \
  -Dgit_revision="$GIT_REVISION" \
  -Dzig_version="$ZIG_VERSION" \
  -Dbuild_user="$BUILD_USER" \
  -Dbuild_hostname="$BUILD_HOSTNAME" \
  -Dbuild_date="$BUILD_DATE" \
  "${BUILD_ARGS[@]}"
