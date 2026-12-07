#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
mkdir -p /etc/diosix /var/lib/diosix /usr/local/bin
printf 'root:hello-web\n' > /etc/diosix/appliance-role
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
    b='502 web-steward upstream unavailable'
    printf 'HTTP/1.0 502 Bad Gateway\r\nConnection: close\r\n'
    printf 'Content-Type: text/plain\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#b}" "$b"
fi
EOF
chmod 0755 /usr/local/bin/http-forward-8088

cat <<'EOF' > /usr/local/bin/hello-monitor
#!/bin/sh
set -eu
PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
for _ in $(seq 1 60); do
    out=$(wget -T 2 -qO- http://10.0.3.2:8088/ 2>/dev/null || true)
    case "$out" in
        *"hello world"*)
            printf '%s\n' "$out"
            exit 0
            ;;
    esac
    sleep 2
done
echo "hello-leaf upstream timeout" >&2
exit 1
EOF
chmod 0755 /usr/local/bin/hello-monitor

if [ -f /etc/diosix/agent.toml ]; then
    BINS="/usr/sbin/dsx,/usr/bin/dsx,/usr/sbin/diosix-ctl,"
    BINS="${BINS}/usr/bin/wget,/usr/local/bin/hello-monitor"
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

if [ -s /var/lib/diosix/keys/llm.secret ] && [ -x /usr/sbin/dsx ]; then
    (
        sleep 2
        /usr/sbin/dsx agent models --refresh >/dev/null 2>&1 || true
    ) &
fi
