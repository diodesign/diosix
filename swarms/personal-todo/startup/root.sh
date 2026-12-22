#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
SERVICE_PORT=8088
mkdir -p /etc/diosix /var/lib/diosix /usr/local/bin /run/diosix/http-fwd
chown 0:0 /run/diosix/http-fwd
chmod 0700 /run/diosix/http-fwd
sysctl -q -w fs.protected_symlinks=1 fs.protected_regular=2 2>/dev/null || true
printf 'root:personal-todo\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
printf 'allow_ports = "%s"\n' "$SERVICE_PORT" > /etc/diosix/tripwire.toml
chmod 0644 /etc/diosix/tripwire.toml

cat <<'EOF' > /usr/local/bin/http-forward-steward
#!/bin/sh
UPSTREAM_PORT="${1:-8088}"
MAX_BODY=8192
FWD_DIR="/run/diosix/http-fwd"
mkdir -p "$FWD_DIR"
chmod 0700 "$FWD_DIR" 2>/dev/null || true
umask 077
TMP_REQ=$(mktemp "${FWD_DIR}/req.XXXXXX")
TMP_RES=$(mktemp "${FWD_DIR}/res.XXXXXX")
trap 'rm -f "$TMP_REQ" "$TMP_RES"' EXIT INT TERM
clen=0
clen_ovf=0
hdr_cnt=0
hdr_ovf=0
req_method=""
host_hdr=""
origin_hdr=""
: > "$TMP_REQ"
while IFS= read -r -t 5 line; do
    hdr_cnt=$((hdr_cnt + 1))
    if [ "$hdr_cnt" -gt 64 ]; then
        hdr_ovf=1
        break
    fi
    clean=$(printf '%s' "$line" | tr -d '\r')
    if [ "$hdr_cnt" -eq 1 ]; then
        req_method=$(printf '%s' "$clean" | awk '{print $1}')
    fi
    printf '%s\r\n' "$clean" >> "$TMP_REQ"
    [ -z "$clean" ] && break
    low=$(printf '%s' "$clean" | tr 'A-Z' 'a-z')
    case "$low" in
        content-length:*)
            v=$(printf '%s' "${low#content-length:}" | tr -dc '0-9')
            if [ "${#v}" -gt 5 ]; then
                clen_ovf=1
            elif [ -n "$v" ]; then
                clen="$v"
            fi
            ;;
        host:*)
            host_hdr=$(printf '%s' "${low#host:}" | tr -d ' \t')
            ;;
        origin:*)
            origin_hdr=$(printf '%s' "${low#origin:}" | tr -d ' \t')
            ;;
    esac
done
if [ "$hdr_ovf" -eq 1 ]; then
    b='{"error":"431 request header fields too large"}'
    printf 'HTTP/1.0 431 Request Header Fields Too Large\r\n'
    printf 'Connection: close\r\nContent-Type: application/json\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#b}" "$b"
    exit 0
fi
if [ "$req_method" = "POST" ] && [ -n "$origin_hdr" ]; then
    orig_host="${origin_hdr#http://}"
    orig_host="${orig_host#https://}"
    orig_host="${orig_host%%/*}"
    if [ -z "$host_hdr" ] || [ "$orig_host" != "$host_hdr" ]; then
        b='{"error":"cross-origin request forbidden"}'
        printf 'HTTP/1.0 403 Forbidden\r\nConnection: close\r\n'
        printf 'Content-Type: application/json\r\n'
        printf 'Content-Length: %d\r\n\r\n%s' "${#b}" "$b"
        exit 0
    fi
fi
if [ "$clen_ovf" -eq 1 ] || [ "$clen" -gt "$MAX_BODY" ] 2>/dev/null; then
    b='{"error":"413 payload too large"}'
    printf 'HTTP/1.0 413 Payload Too Large\r\nConnection: close\r\n'
    printf 'Content-Type: application/json\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#b}" "$b"
    exit 0
fi
if [ "$clen" -gt 0 ] 2>/dev/null; then
    timeout 5 dd bs=1 count="$clen" 2>/dev/null >> "$TMP_REQ"
fi
busybox nc -w 6 10.0.3.2 "$UPSTREAM_PORT" \
    < "$TMP_REQ" > "$TMP_RES" 2>/dev/null || true
if [ -s "$TMP_RES" ]; then
    cat "$TMP_RES"
else
    b='{"error":"502 todo-steward upstream unavailable"}'
    printf 'HTTP/1.0 502 Bad Gateway\r\nConnection: close\r\n'
    printf 'Content-Type: application/json\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#b}" "$b"
fi
EOF
chmod 0755 /usr/local/bin/http-forward-steward

cat <<'EOF' > /usr/local/bin/todo-monitor
#!/bin/sh
set -eu
PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
for _ in $(seq 1 60); do
    out=$(wget -T 5 -qO- http://10.0.3.2:8088/api/todos 2>/dev/null || true)
    case "$out" in
        *'"storage":"ext4"'*)
            printf '%s\n' "$out"
            exit 0
            ;;
    esac
    sleep 2
done
echo "todo-leaf upstream timeout" >&2
exit 1
EOF
chmod 0755 /usr/local/bin/todo-monitor

if [ -f /etc/diosix/agent.toml ]; then
    BINS="/usr/sbin/dsx,/usr/bin/dsx,/usr/sbin/diosix-ctl,"
    BINS="${BINS}/usr/local/bin/todo-monitor"
    sed -i "s|^allowed_exec_bins = .*|allowed_exec_bins = \"${BINS}\"|" \
        /etc/diosix/agent.toml
fi

iptables -C INPUT ! -i diosix0 -p tcp --dport "$SERVICE_PORT" \
    -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 ! -i diosix0 -p tcp --dport "$SERVICE_PORT" \
    -m conntrack --ctstate NEW -j ACCEPT
if [ -s /run/http-forward-steward.pid ]; then
    kill "$(cat /run/http-forward-steward.pid 2>/dev/null)" 2>/dev/null || true
fi
busybox nc -lk -p "$SERVICE_PORT" \
    -e /usr/local/bin/http-forward-steward "$SERVICE_PORT" \
    </dev/null >/dev/null 2>&1 &
echo "$!" > /run/http-forward-steward.pid

if [ -s /var/lib/diosix/keys/llm.secret ] && [ -x /usr/sbin/dsx ]; then
    (
        sleep 2
        /usr/sbin/dsx agent models --refresh >/dev/null 2>&1 || true
    ) &
fi
