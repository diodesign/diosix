#!/usr/bin/env bash

# Diosix build wrapper.
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

# Exit immediately if a command exits with a non-zero status.
set -eo pipefail

# Gather metadata.
GIT_BRANCH=$(git symbolic-ref --short HEAD 2>/dev/null || echo "unknown")
GIT_REVISION=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
ZIG_VERSION=$(zig version 2>/dev/null || echo "unknown")
BUILD_USER=$(whoami 2>/dev/null || echo "unknown")
BUILD_HOSTNAME=$(hostname 2>/dev/null || echo "unknown")
BUILD_DATE=$(date 2>/dev/null || echo "unknown")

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
        case "$a" in
            "${prefix}="*) return 0 ;;
        esac
    done
    return 1
}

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
add_conf_opt "-Dstatus-interval-sec" "${DIOSIX_STATUS_INTERVAL_SEC:-}" \
    "STATUS_INTERVAL_SEC" "$@"

# Parse command line arguments for --debug.
for arg in "$@"; do
    if [ "$arg" == "--debug" ]; then
        BUILD_ARGS+=("-Doptimize=Debug" "-Dgdb=true")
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
