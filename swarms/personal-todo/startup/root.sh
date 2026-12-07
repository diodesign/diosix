#!/bin/sh
set -eu
mkdir -p /etc/diosix /var/lib/diosix /usr/local/bin
printf 'root:personal-todo\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
printf 'allow_ports = "8088"\n' > /etc/diosix/tripwire.toml
chmod 0644 /etc/diosix/tripwire.toml

cat <<'EOF' > /usr/local/bin/http-forward-8088
#!/bin/sh
TMP_REQ="/tmp/hreq.$$"
TMP_RES="/tmp/hres.$$"
trap 'rm -f "$TMP_REQ" "$TMP_RES"' EXIT INT TERM
clen=0
: > "$TMP_REQ"
while IFS= read -r line; do
    clean=$(printf '%s' "$line" | tr -d '\r')
    printf '%s\r\n' "$clean" >> "$TMP_REQ"
    [ -z "$clean" ] && break
    low=$(printf '%s' "$clean" | tr 'A-Z' 'a-z')
    case "$low" in
        content-length:*)
            v=$(printf '%s' "${low#content-length:}" | tr -dc '0-9')
            [ -n "$v" ] && clen="$v"
            ;;
    esac
done
if [ "$clen" -gt 0 ] 2>/dev/null; then
    dd bs=1 count="$clen" 2>/dev/null >> "$TMP_REQ"
fi
busybox nc -w 1 10.0.3.2 8088 < "$TMP_REQ" > "$TMP_RES" 2>/dev/null || true
if [ -s "$TMP_RES" ]; then
    cat "$TMP_RES"
else
    b='{"error":"502 todo-steward upstream unavailable"}'
    printf 'HTTP/1.0 502 Bad Gateway\r\nConnection: close\r\n'
    printf 'Content-Type: application/json\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#b}" "$b"
fi
EOF
chmod 0755 /usr/local/bin/http-forward-8088

cat <<'EOF' > /usr/local/bin/todo-monitor
#!/bin/sh
set -eu
wget -T 3 -qO- http://10.0.3.2:8088/api/todos
EOF
chmod 0755 /usr/local/bin/todo-monitor

if [ -f /etc/diosix/agent.toml ]; then
    BINS="/usr/sbin/dsx,/usr/bin/dsx,/usr/sbin/diosix-ctl,"
    BINS="${BINS}/usr/bin/wget,/usr/local/bin/todo-monitor"
    sed -i "s|^allowed_exec_bins = .*|allowed_exec_bins = \"${BINS}\"|" \
        /etc/diosix/agent.toml
fi

iptables -C INPUT -p tcp --dport 8088 -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p tcp --dport 8088 -j ACCEPT
if [ -s /run/http-forward-8088.pid ]; then
    kill "$(cat /run/http-forward-8088.pid 2>/dev/null)" 2>/dev/null || true
fi
busybox nc -lk -p 8088 -e /usr/local/bin/http-forward-8088 \
    </dev/null >/dev/null 2>&1 &
echo "$!" > /run/http-forward-8088.pid
