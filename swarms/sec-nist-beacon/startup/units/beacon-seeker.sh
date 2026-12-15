#!/bin/sh
set -eu
mkdir -p /etc/diosix /var/lib/diosix
printf 'unit:beacon-seeker\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role

if [ -f /etc/diosix/agent.toml ]; then
    BINS="/usr/sbin/dsx,/usr/bin/dsx,/usr/sbin/diosix-ctl,"
    BINS="${BINS}/usr/local/bin/wget,/usr/bin/wget,/usr/bin/nslookup,"
    BINS="${BINS}/bin/ping,/usr/bin/nc,/bin/netstat,/usr/local/sbin/ip,"
    BINS="${BINS}/sbin/ip,/usr/sbin/ip,/usr/local/sbin/iptables,"
    BINS="${BINS}/usr/sbin/iptables"
    sed -i "s|^allowed_exec_bins = .*|allowed_exec_bins = \"${BINS}\"|" \
        /etc/diosix/agent.toml
    sed -i 's|^poll_interval_sec = .*|poll_interval_sec = 2|' \
        /etc/diosix/agent.toml
fi
