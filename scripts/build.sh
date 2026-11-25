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

# Load M-mode hypervisor build-time configuration defaults if present.
if [ -f "boot/hypervisor.conf" ]; then
    # shellcheck source=/dev/null
    source "boot/hypervisor.conf"
fi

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
if [ -n "${ROOT_RAM_MIN_MB:-}" ] && ! has_flag "-Droot-ram-min-mb" "$@"; then
    BUILD_ARGS+=("-Droot-ram-min-mb=$ROOT_RAM_MIN_MB")
fi
if [ -n "${ROOT_RAM_MAX_MB:-}" ] && ! has_flag "-Droot-ram-max-mb" "$@"; then
    BUILD_ARGS+=("-Droot-ram-max-mb=$ROOT_RAM_MAX_MB")
fi
if [ -n "${ROOT_RAM_HOST_DIVISOR:-}" ] && \
   ! has_flag "-Droot-ram-divisor" "$@"; then
    BUILD_ARGS+=("-Droot-ram-divisor=$ROOT_RAM_HOST_DIVISOR")
fi
if [ -n "${ROOT_VCPUS_MAX:-}" ] && ! has_flag "-Droot-vcpus-max" "$@"; then
    BUILD_ARGS+=("-Droot-vcpus-max=$ROOT_VCPUS_MAX")
fi
if [ -n "${STATUS_INTERVAL_SEC:-}" ] && \
   ! has_flag "-Dstatus-interval-sec" "$@"; then
    BUILD_ARGS+=("-Dstatus-interval-sec=$STATUS_INTERVAL_SEC")
fi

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
