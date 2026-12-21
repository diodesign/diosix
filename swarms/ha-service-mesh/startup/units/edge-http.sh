#!/bin/sh
set -eu
mkdir -p /etc/diosix /var/lib/diosix
printf 'unit:edge-http\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
printf 'ok\n' > /var/lib/diosix/appliance-ready
fim=$(dsx tripwire fim --check --json 2>/dev/null || echo '{"clean":false}')
for _i in 1 2 3 4 5; do
    dsx board post "UNIT_READY:edge-http:${fim}" --topic ops >/dev/null 2>&1 \
        && break
    sleep 1
done
