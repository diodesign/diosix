#!/usr/bin/env bash
# Shared post-fakeroot rootfs hardening for non-Alpine Buildroot profiles.
# Invoked via BR2_ROOTFS_POST_FAKEROOT_SCRIPT inside host-fakeroot.
#
# Usage: harden_buildroot_rootfs.sh <target_dir> [getty_port]
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

set -euo pipefail

TARGET_DIR="$1"
GETTY_PORT="${2:-hvc0}"

if [ -z "$TARGET_DIR" ] || [ ! -d "$TARGET_DIR" ]; then
    echo "Error: Invalid target directory '${TARGET_DIR}'" >&2
    exit 1
fi

# DSX-102: Lock root account password ('!') and clear /etc/securetty so
# passwordless serial/console root logins are impossible.
if [ -f "$TARGET_DIR/etc/passwd" ]; then
    awk -F: 'BEGIN { OFS = ":" }
        $1 == "root" { $2 = "x" }
        { print }
    ' "$TARGET_DIR/etc/passwd" > "$TARGET_DIR/etc/passwd.tmp"
    mv -f "$TARGET_DIR/etc/passwd.tmp" "$TARGET_DIR/etc/passwd"
    chmod 0644 "$TARGET_DIR/etc/passwd"
fi

if [ -f "$TARGET_DIR/etc/shadow" ]; then
    awk -F: 'BEGIN { OFS = ":" }
        $1 == "root" { $2 = "!"; seen = 1 }
        { print }
        END { if (!seen) print "root:!:0:0:99999:7:::" }
    ' "$TARGET_DIR/etc/shadow" > "$TARGET_DIR/etc/shadow.tmp"
    mv -f "$TARGET_DIR/etc/shadow.tmp" "$TARGET_DIR/etc/shadow"
else
    printf "root:!:0:0:99999:7:::\n" > "$TARGET_DIR/etc/shadow"
fi
chmod 0600 "$TARGET_DIR/etc/shadow"
: > "$TARGET_DIR/etc/securetty"
chmod 0600 "$TARGET_DIR/etc/securetty"

# DSX-102: Gate console getty strictly behind diosix.mode=dev so production,
# live, and swarm images never spawn an interactive serial login prompt.
mkdir -p "$TARGET_DIR/usr/local/sbin"
cat <<EOF > "$TARGET_DIR/usr/local/sbin/diosix-console-getty"
#!/bin/sh
if grep -qE '(^|[[:space:]])diosix\.mode=dev([[:space:]]|$)' \
   /proc/cmdline 2>/dev/null; then
    GETTY="/sbin/getty"
    [ ! -x "\$GETTY" ] && [ -x /sbin/agetty ] && GETTY="/sbin/agetty"
    if [ -r /run/diosix/node-env ] && \\
       grep -q '^HAS_PARENT=1\$' /run/diosix/node-env 2>/dev/null; then
        exec "\$GETTY" -n -l /bin/sh -L ${GETTY_PORT} 0 vt100
    fi
    exec "\$GETTY" -L ${GETTY_PORT} 0 vt100
fi
while :; do
    sleep 86400
done
EOF
chmod 0755 "$TARGET_DIR/usr/local/sbin/diosix-console-getty"

if [ -f "$TARGET_DIR/etc/inittab" ]; then
    GETTY_CMD="/usr/local/sbin/diosix-console-getty"
    awk -v port="$GETTY_PORT" -v cmd="$GETTY_CMD" '
        /getty|GENERIC_SERIAL/ {
            if (!replaced) {
                printf "%s::respawn:%s\n", port, cmd
                replaced = 1
            }
            next
        }
        { print }
        END {
            if (!replaced) {
                printf "%s::respawn:%s\n", port, cmd
            }
        }
    ' "$TARGET_DIR/etc/inittab" > "$TARGET_DIR/etc/inittab.tmp"
    mv -f "$TARGET_DIR/etc/inittab.tmp" "$TARGET_DIR/etc/inittab"
    chmod 0644 "$TARGET_DIR/etc/inittab"
fi

# Remove OpenSSL legacy provider so weak ciphers cannot be loaded.
rm -f "$TARGET_DIR"/usr/lib/ossl-modules/legacy.so \
    "$TARGET_DIR"/lib/ossl-modules/legacy.so

# DSX-102 (Wave C): Remove unpinned Dropbear client (dbclient) and any ssh
# symlink pointing at dropbearmulti.
rm -f "$TARGET_DIR"/usr/bin/dbclient "$TARGET_DIR"/usr/sbin/dbclient \
    "$TARGET_DIR"/bin/dbclient "$TARGET_DIR"/sbin/dbclient \
    "$TARGET_DIR"/usr/local/bin/dbclient "$TARGET_DIR"/usr/local/sbin/dbclient
for ssh_cand in "$TARGET_DIR/usr/bin/ssh" "$TARGET_DIR/bin/ssh" \
                "$TARGET_DIR/usr/local/bin/ssh"; do
    if [ -L "$ssh_cand" ]; then
        target_link="$(readlink "$ssh_cand" 2>/dev/null || true)"
        case "$target_link" in
            *dropbear*|*dbclient*) rm -f "$ssh_cand" ;;
        esac
    fi
done

# Enforce strict staged overlay permissions inside TARGET_DIR only (never
# mutating tracked tools/overlay-* files in the working tree).
rm -f "$TARGET_DIR"/etc/diosix/keys/id_*
chmod 0755 "$TARGET_DIR/etc/diosix" 2>/dev/null || true
chmod 0644 "$TARGET_DIR"/etc/diosix/*.toml \
    "$TARGET_DIR"/etc/diosix/*.md 2>/dev/null || true
chmod 0700 "$TARGET_DIR/etc/diosix/keys" 2>/dev/null || true
chmod 0755 "$TARGET_DIR"/etc/init.d/S* 2>/dev/null || true
chmod 0755 "$TARGET_DIR"/usr/sbin/diosix-* 2>/dev/null || true
if [ -f "$TARGET_DIR/usr/bin/doas" ]; then
    chmod 0755 "$TARGET_DIR/usr/bin/doas"
fi
if [ -d "$TARGET_DIR/usr/share/diosix/skills" ]; then
    find "$TARGET_DIR/usr/share/diosix/skills" -type d -exec chmod 0755 {} +
    find "$TARGET_DIR/usr/share/diosix/skills" -type f -exec chmod 0644 {} +
fi
