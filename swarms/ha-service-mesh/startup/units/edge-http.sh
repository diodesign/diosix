#!/bin/sh
set -eu
mkdir -p /etc/diosix /var/lib/diosix
printf 'unit:edge-http\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
printf 'ok\n' > /var/lib/diosix/appliance-ready
# Defer FIM verification until tripwire init-guest creates fim.sha384 so
# guest-init does not emit a false-negative FIM failure at boot.
(
    FIM_PATH="/var/lib/diosix/tripwire/fim.sha384"
    for _w in $(seq 1 30); do
        [ -s "$FIM_PATH" ] && break
        sleep 1
    done
    if [ -s "$FIM_PATH" ]; then
        fim=$(dsx tripwire fim --check --json 2>/dev/null || \
            echo '{"clean":false}')
    else
        fim='{"clean":false,"reason":"fim_baseline_pending"}'
    fi
    for _i in 1 2 3 4 5; do
        dsx board post "UNIT_READY:edge-http:${fim}" --topic ops \
            >/dev/null 2>&1 && break
        sleep 1
    done
) </dev/null >/dev/null 2>&1 &
