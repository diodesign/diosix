#!/bin/sh
set -eu
mkdir -p /etc/diosix /var/lib/diosix
printf 'root:ha-service-mesh\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
printf 'ok\n' > /var/lib/diosix/appliance-ready
