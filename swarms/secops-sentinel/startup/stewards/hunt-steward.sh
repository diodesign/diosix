#!/bin/sh
set -eu
mkdir -p /etc/diosix
printf 'steward:hunt-steward\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
