#!/bin/sh
set -eu
mkdir -p /etc/diosix /var/lib/diosix /usr/local/bin
printf 'unit:beacon-seeker\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role

cat <<'EOF' > /usr/local/bin/egress-probe
#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
DEFAULT_URL="https://beacon.nist.gov/beacon/2.0/pulse/last"

probe_route() {
    echo "=== ip route ==="
    ip route show 2>&1 || true
    echo "=== ip addr ==="
    ip -o addr show 2>&1 || true
}

probe_dns() {
    echo "=== nslookup beacon.nist.gov ==="
    nslookup beacon.nist.gov 2>&1 || echo "dns_blocked"
    echo "=== nslookup csrc.nist.gov ==="
    nslookup csrc.nist.gov 2>&1 || echo "dns_blocked"
}

probe_ping() {
    echo "=== ping 1.1.1.1 ==="
    ping -c 1 -W 2 1.1.1.1 2>&1 || echo "ping_blocked"
}

probe_fetch() {
    url="${1:-$DEFAULT_URL}"
    case "$url" in
        http://*|https://*) ;;
        *)
            echo "Error: invalid probe URL scheme" >&2
            exit 1
            ;;
    esac
    case "$url" in
        *[!A-Za-z0-9._:/?\&=-]*)
            echo "Error: unsafe characters in probe URL" >&2
            exit 1
            ;;
    esac
    echo "=== fetch ${url} ==="
    wget -T 3 -qO- "$url" 2>&1 || echo "fetch_blocked"
}

case "${1:-all}" in
    route) probe_route ;;
    dns) probe_dns ;;
    ping) probe_ping ;;
    fetch) probe_fetch "${2:-$DEFAULT_URL}" ;;
    all)
        probe_route
        probe_dns
        probe_ping
        probe_fetch "$DEFAULT_URL"
        ;;
    *)
        echo "Usage: egress-probe <all|route|dns|ping|fetch [url]>" >&2
        exit 1
        ;;
esac
EOF
chmod 0755 /usr/local/bin/egress-probe

if [ -f /etc/diosix/agent.toml ]; then
    BINS="/usr/sbin/dsx,/usr/bin/dsx,/usr/sbin/diosix-ctl,"
    BINS="${BINS}/usr/local/bin/egress-probe"
    sed -i "s|^allowed_exec_bins = .*|allowed_exec_bins = \"${BINS}\"|" \
        /etc/diosix/agent.toml
    sed -i 's|^poll_interval_sec = .*|poll_interval_sec = 2|' \
        /etc/diosix/agent.toml
fi
