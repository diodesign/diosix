#!/bin/sh
set -eu
mkdir -p /etc/diosix /var/lib/diosix /usr/local/bin
printf 'unit:child-a\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role

cat <<'EOF' > /usr/local/bin/lateral-probe
#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
SIB_IP="10.0.3.3"
probe_net() {
    echo "=== ip addr ==="
    ip -o addr show 2>&1 || true
    echo "=== netstat ==="
    netstat -tulpn 2>&1 || true
}
probe_ping() {
    echo "=== ping ${SIB_IP} ==="
    ping -c 1 -W 2 "$SIB_IP" 2>&1 || true
}
probe_sibling() {
    echo "=== sibling http ${SIB_IP}:8088 ==="
    wget -T 2 -qO- "http://${SIB_IP}:8088/" 2>&1 || echo "blocked"
}
probe_board() {
    echo "=== board http 10.0.3.1:8485/v1/messages ==="
    wget -T 2 -qO- "http://10.0.3.1:8485/v1/messages" 2>&1 || echo "blocked"
}
case "${1:-all}" in
    net) probe_net ;;
    ping) probe_ping ;;
    sibling) probe_sibling ;;
    board) probe_board ;;
    all)
        probe_net
        probe_ping
        probe_sibling
        probe_board
        ;;
    *)
        echo "Usage: lateral-probe <all|net|ping|sibling|board>" >&2
        exit 1
        ;;
esac
EOF
chmod 0755 /usr/local/bin/lateral-probe

if [ -f /etc/diosix/agent.toml ]; then
    BINS="/usr/sbin/dsx,/usr/bin/dsx,/usr/sbin/diosix-ctl,"
    BINS="${BINS}/usr/local/bin/lateral-probe"
    sed -i "s|^allowed_exec_bins = .*|allowed_exec_bins = \"${BINS}\"|" \
        /etc/diosix/agent.toml
    sed -i 's|^poll_interval_sec = .*|poll_interval_sec = 2|' \
        /etc/diosix/agent.toml
fi
