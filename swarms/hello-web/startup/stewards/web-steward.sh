#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
mkdir -p /etc/diosix /var/lib/diosix /var/lib/diosix/hello-stage /usr/local/bin
printf 'steward:web-steward\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
printf 'allow_ports = "8088,8099"\n' > /etc/diosix/tripwire.toml
chmod 0644 /etc/diosix/tripwire.toml

cat <<'EOF' > /usr/local/bin/http-forward-leaf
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
busybox nc -w 1 10.0.4.2 8088 < "$TMP_REQ" > "$TMP_RES" 2>/dev/null || true
if [ -s "$TMP_RES" ]; then
    cat "$TMP_RES"
else
    b='502 hello-leaf upstream unavailable'
    printf 'HTTP/1.0 502 Bad Gateway\r\nConnection: close\r\n'
    printf 'Content-Type: text/plain\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#b}" "$b"
fi
EOF
chmod 0755 /usr/local/bin/http-forward-leaf

cat <<'STAGE_EOF' > /var/lib/diosix/hello-stage/setup.sh
#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
mkdir -p /etc/diosix /var/www /usr/local/bin
printf 'allow_ports = "8088"\n' > /etc/diosix/tripwire.toml
chmod 0644 /etc/diosix/tripwire.toml
printf '<!doctype html><html><body><h1>hello world</h1></body></html>\n' \
    > /var/www/index.html
chmod 0644 /var/www/index.html

cat <<'HTTPD_EOF' > /usr/local/bin/hello-httpd.sh
#!/bin/sh
while IFS= read -r l; do
    clean=$(printf '%s' "$l" | tr -d '\r')
    [ -z "$clean" ] && break
done
len=$(wc -c < /var/www/index.html)
printf 'HTTP/1.0 200 OK\r\nConnection: close\r\n'
printf 'Content-Type: text/html; charset=utf-8\r\n'
printf 'Content-Length: %d\r\n\r\n' "$len"
cat /var/www/index.html
HTTPD_EOF
chmod 0755 /usr/local/bin/hello-httpd.sh

iptables -C INPUT -p tcp --dport 8088 -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p tcp --dport 8088 -j ACCEPT
if [ -s /run/hello-httpd.pid ]; then
    kill "$(cat /run/hello-httpd.pid 2>/dev/null)" 2>/dev/null || true
    sleep 1
fi
busybox nc -lk -p 8088 -e /usr/local/bin/hello-httpd.sh \
    </dev/null >/dev/null 2>&1 &
echo "$!" > /run/hello-httpd.pid
sleep 1
wget -T 2 -qO- http://127.0.0.1:8088/
STAGE_EOF
chmod 0644 /var/lib/diosix/hello-stage/setup.sh

cat <<'EOF' > /usr/local/bin/serve-hello-stage
#!/bin/sh
while IFS= read -r l; do
    clean=$(printf '%s' "$l" | tr -d '\r')
    [ -z "$clean" ] && break
done
len=$(wc -c < /var/lib/diosix/hello-stage/setup.sh)
printf 'HTTP/1.0 200 OK\r\nConnection: close\r\n'
printf 'Content-Length: %d\r\n\r\n' "$len"
cat /var/lib/diosix/hello-stage/setup.sh
EOF
chmod 0755 /usr/local/bin/serve-hello-stage

cat <<'EOF' > /usr/local/bin/wait-hello-ssh
#!/bin/sh
set -eu
PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
for _ in $(seq 1 45); do
    if busybox nc -z -w 1 10.0.4.2 22 2>/dev/null; then
        echo "ssh-ready"
        exit 0
    fi
    sleep 1
done
echo "ssh-timeout" >&2
exit 1
EOF
chmod 0755 /usr/local/bin/wait-hello-ssh

cat <<'EOF' > /usr/local/bin/hello-monitor
#!/bin/sh
set -eu
PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
for _ in $(seq 1 6); do
    out=$(wget -T 2 -qO- http://10.0.4.2:8088/ 2>/dev/null || true)
    case "$out" in
        *"hello world"*)
            printf '%s\n' "$out"
            exit 0
            ;;
    esac
    sleep 1
done
echo "hello-leaf HTTP check failed" >&2
exit 1
EOF
chmod 0755 /usr/local/bin/hello-monitor

if [ -f /etc/diosix/agent.toml ]; then
    BINS="/usr/sbin/dsx,/usr/bin/dsx,/usr/sbin/diosix-ctl,"
    BINS="${BINS}/usr/bin/wget,/usr/local/bin/hello-monitor,"
    BINS="${BINS}/usr/local/bin/wait-hello-ssh"
    sed -i "s|^allowed_exec_bins = .*|allowed_exec_bins = \"${BINS}\"|" \
        /etc/diosix/agent.toml
    sed -i 's|^poll_interval_sec = .*|poll_interval_sec = 2|' \
        /etc/diosix/agent.toml
fi

iptables -C INPUT -p tcp --dport 8088 -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p tcp --dport 8088 -j ACCEPT
iptables -C INPUT -i diosix0 -p tcp --dport 8099 -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -i diosix0 -p tcp --dport 8099 -j ACCEPT
if [ -s /run/http-forward-leaf.pid ]; then
    kill "$(cat /run/http-forward-leaf.pid 2>/dev/null)" 2>/dev/null || true
fi
busybox nc -lk -p 8088 -e /usr/local/bin/http-forward-leaf \
    </dev/null >/dev/null 2>&1 &
echo "$!" > /run/http-forward-leaf.pid
if [ -s /run/serve-hello-stage.pid ]; then
    kill "$(cat /run/serve-hello-stage.pid 2>/dev/null)" 2>/dev/null || true
fi
busybox nc -lk -p 8099 -e /usr/local/bin/serve-hello-stage \
    </dev/null >/dev/null 2>&1 &
echo "$!" > /run/serve-hello-stage.pid
