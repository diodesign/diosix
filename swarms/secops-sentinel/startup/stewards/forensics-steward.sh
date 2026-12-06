#!/bin/sh
set -eu
mkdir -p /etc/diosix
printf 'steward:forensics-steward\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
