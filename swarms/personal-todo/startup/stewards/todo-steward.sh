#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
mkdir -p /etc/diosix /var/lib/diosix /var/lib/diosix/todo-stage /usr/local/bin
printf 'steward:todo-steward\n' > /etc/diosix/appliance-role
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
busybox nc -w 3 10.0.4.2 8088 < "$TMP_REQ" > "$TMP_RES" 2>/dev/null || true
if [ -s "$TMP_RES" ]; then
    cat "$TMP_RES"
else
    b='{"error":"502 todo-leaf upstream unavailable"}'
    printf 'HTTP/1.0 502 Bad Gateway\r\nConnection: close\r\n'
    printf 'Content-Type: application/json\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#b}" "$b"
fi
EOF
chmod 0755 /usr/local/bin/http-forward-leaf

cat <<'STAGE_EOF' > /var/lib/diosix/todo-stage/setup.sh
#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
mkdir -p /etc/diosix /mnt/todo-data /var/lib /usr/local/bin
printf 'allow_ports = "8088"\n' > /etc/diosix/tripwire.toml
chmod 0644 /etc/diosix/tripwire.toml

if ! grep -q ' /mnt/todo-data ' /proc/mounts 2>/dev/null; then
    if [ ! -f /var/lib/todo-disk.ext4 ]; then
        dd if=/dev/zero of=/var/lib/todo-disk.ext4 bs=1M count=16 2>/dev/null
        if ! mkfs.ext4 -F -q /var/lib/todo-disk.ext4; then
            rm -f /var/lib/todo-disk.ext4
            exit 1
        fi
    fi
    mount -t ext4 -o loop /var/lib/todo-disk.ext4 /mnt/todo-data
fi
[ -f /mnt/todo-data/todos.tsv ] || : > /mnt/todo-data/todos.tsv
[ -f /mnt/todo-data/seq ] || printf '0\n' > /mnt/todo-data/seq
sync

cat <<'HTTPD_EOF' > /usr/local/bin/todo-httpd.sh
#!/bin/sh
PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
DATA_DIR="/mnt/todo-data"
DB="${DATA_DIR}/todos.tsv"
SEQ_F="${DATA_DIR}/seq"
LOCK_F="${DATA_DIR}/todos.lock"

decode_val() {
    awk -v raw="$1" 'BEGIN {
        gsub(/\+/, " ", raw)
        out = ""; i = 1; n = length(raw); hex = "0123456789ABCDEF"
        while (i <= n) {
            c = substr(raw, i, 1)
            if (c == "%" && i + 2 <= n) {
                h1 = index(hex, toupper(substr(raw, i + 1, 1))) - 1
                h2 = index(hex, toupper(substr(raw, i + 2, 1))) - 1
                if (h1 >= 0 && h2 >= 0) {
                    v = h1 * 16 + h2
                    if (v >= 32 && v != 127) c = sprintf("%c", v)
                    i += 2
                }
            }
            if (c != "\r" && c != "\n" && c != "\t") out = out c
            i++
        }
        gsub(/&/, "", out); gsub(/</, "", out); gsub(/>/, "", out)
        print out
    }'
}

render_json() {
    items=$(awk -F '\t' 'NF >= 3 {
        t = $3; gsub(/\\/, "\\\\", t); gsub(/"/, "\\\"", t)
        d = ($2 == "1") ? "true" : "false"
        if (cnt++) printf ","
        printf "{\"id\":%d,\"done\":%s,\"text\":\"%s\"}", $1, d, t
    }' "$DB" 2>/dev/null || true)
    printf '{"storage":"ext4","mount":"%s","items":[%s]}\n' \
        "$DATA_DIR" "$items"
}

render_html() {
    rows=$(awk -F '\t' 'NF >= 3 {
        chk = ($2 == "1") ? "[x]" : "[ ]"
        printf "<li>%s #%d: %s", chk, $1, $3
        printf " <form method=POST action=/ui/toggle style=display:inline>"
        printf "<input type=hidden name=id value=%d>", $1
        printf "<button type=submit>Toggle</button></form>"
        printf " <form method=POST action=/ui/delete style=display:inline>"
        printf "<input type=hidden name=id value=%d>", $1
        printf "<button type=submit>Delete</button></form></li>"
    }' "$DB" 2>/dev/null || true)
    printf '<!doctype html><html><head><title>Personal Todo</title></head>'
    printf '<body><h1>Personal Todo</h1>'
    printf '<form method="POST" action="/ui/todos">'
    printf '<input name="text" placeholder="Add task">'
    printf '<button type="submit">Add</button></form>'
    printf '<ul>%s</ul></body></html>\n' "$rows"
}

extract_field() {
    key="$1"; body="$2"
    printf '%s' "$body" | awk -F '&' -v k="$key" '{
        for (i = 1; i <= NF; i++) {
            eq = index($i, "=")
            if (eq > 0 && substr($i, 1, eq - 1) == k) {
                print substr($i, eq + 1)
                exit
            }
        }
    }'
}

add_item() {
    txt=$(decode_val "$1")
    [ -n "$txt" ] || return 0
    cur=$(cat "$SEQ_F" 2>/dev/null || echo 0)
    nxt=$((cur + 1))
    printf '%d\n' "$nxt" > "${SEQ_F}.tmp"
    mv "${SEQ_F}.tmp" "$SEQ_F"
    cp "$DB" "${DB}.tmp" 2>/dev/null || : > "${DB}.tmp"
    printf '%d\t0\t%s\n' "$nxt" "$txt" >> "${DB}.tmp"
    sync
    mv "${DB}.tmp" "$DB"
}

toggle_item() {
    tid=$(printf '%s' "$1" | tr -dc '0-9')
    [ -n "$tid" ] || return 0
    awk -F '\t' -v OFS='\t' -v id="$tid" '
        $1 == id { $2 = ($2 == "1") ? "0" : "1" } { print }
    ' "$DB" > "${DB}.tmp"
    sync
    mv "${DB}.tmp" "$DB"
}

delete_item() {
    did=$(printf '%s' "$1" | tr -dc '0-9')
    [ -n "$did" ] || return 0
    awk -F '\t' -v id="$did" '$1 != id { print }' "$DB" > "${DB}.tmp"
    sync
    mv "${DB}.tmp" "$DB"
}

IFS= read -r req_line || exit 0
req_line=$(printf '%s' "$req_line" | tr -d '\r')
method=$(printf '%s' "$req_line" | awk '{print $1}')
path=$(printf '%s' "$req_line" | awk '{print $2}')
clen=0
while IFS= read -r hdr; do
    clean=$(printf '%s' "$hdr" | tr -d '\r')
    [ -z "$clean" ] && break
    low=$(printf '%s' "$clean" | tr 'A-Z' 'a-z')
    case "$low" in
        content-length:*)
            v=$(printf '%s' "${low#content-length:}" | tr -dc '0-9')
            [ -n "$v" ] && clen="$v"
            ;;
    esac
done
body=""
if [ "$clen" -gt 0 ] 2>/dev/null; then
    [ "$clen" -gt 4096 ] && clen=4096
    body=$(dd bs=1 count="$clen" 2>/dev/null | tr -d '\r\n')
fi
query=""
case "$path" in *\?*) query="${path#*\?}" ;; esac

(
    flock -x 9
    redir=0
    case "${method}:${path}" in
        POST:/api/todos*|POST:/ui/todos*)
            raw_t=$(extract_field "text" "$body")
            [ -z "$raw_t" ] && raw_t="$body"
            add_item "$raw_t"
            case "$path" in /ui/*) redir=1 ;; esac
            OUT=$(render_json); CT="application/json"
            ;;
        GET:/add*|POST:/add*)
            raw_t=$(extract_field "item" "$query")
            [ -z "$raw_t" ] && raw_t=$(extract_field "text" "$query")
            [ -z "$raw_t" ] && raw_t=$(extract_field "text" "$body")
            add_item "$raw_t"
            OUT=$(render_json); CT="application/json"
            ;;
        POST:/api/toggle*|POST:/ui/toggle*)
            toggle_item "$(extract_field "id" "$body")"
            case "$path" in /ui/*) redir=1 ;; esac
            OUT=$(render_json); CT="application/json"
            ;;
        POST:/api/delete*|POST:/ui/delete*)
            delete_item "$(extract_field "id" "$body")"
            case "$path" in /ui/*) redir=1 ;; esac
            OUT=$(render_json); CT="application/json"
            ;;
        GET:/api/todos*)
            OUT=$(render_json); CT="application/json"
            ;;
        *)
            OUT=$(render_html); CT="text/html"
            ;;
    esac
    if [ "$redir" -eq 1 ]; then
        printf 'HTTP/1.0 303 See Other\r\nLocation: /\r\n'
        printf 'Connection: close\r\nContent-Length: 0\r\n\r\n'
    else
        printf 'HTTP/1.0 200 OK\r\nConnection: close\r\n'
        printf 'Content-Type: %s\r\n' "$CT"
        printf 'Content-Length: %d\r\n\r\n%s' "${#OUT}" "$OUT"
    fi
) 9>"$LOCK_F"
HTTPD_EOF
chmod 0755 /usr/local/bin/todo-httpd.sh

cat <<'R_EOF' > /usr/local/bin/restart-todo-httpd.sh
#!/bin/sh
set -eu
if [ -s /run/todo-httpd.pid ]; then
    kill "$(cat /run/todo-httpd.pid 2>/dev/null)" 2>/dev/null || true
    sleep 1
fi
busybox nc -lk -p 8088 -e /usr/local/bin/todo-httpd.sh \
    </dev/null >/dev/null 2>&1 &
echo "$!" > /run/todo-httpd.pid
sleep 1
R_EOF
chmod 0755 /usr/local/bin/restart-todo-httpd.sh

iptables -C INPUT -p tcp --dport 8088 -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -p tcp --dport 8088 -j ACCEPT
/usr/local/bin/restart-todo-httpd.sh
wget -T 3 -qO- http://127.0.0.1:8088/api/todos
STAGE_EOF
chmod 0644 /var/lib/diosix/todo-stage/setup.sh

cat <<'EOF' > /usr/local/bin/serve-todo-stage
#!/bin/sh
while IFS= read -r l; do
    clean=$(printf '%s' "$l" | tr -d '\r')
    [ -z "$clean" ] && break
done
len=$(wc -c < /var/lib/diosix/todo-stage/setup.sh)
printf 'HTTP/1.0 200 OK\r\nConnection: close\r\n'
printf 'Content-Length: %d\r\n\r\n' "$len"
cat /var/lib/diosix/todo-stage/setup.sh
EOF
chmod 0755 /usr/local/bin/serve-todo-stage

cat <<'EOF' > /usr/local/bin/wait-todo-ssh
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
chmod 0755 /usr/local/bin/wait-todo-ssh

cat <<'EOF' > /usr/local/bin/todo-monitor
#!/bin/sh
set -eu
PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
for _ in $(seq 1 10); do
    out=$(wget -T 3 -qO- http://10.0.4.2:8088/api/todos 2>/dev/null || true)
    case "$out" in
        *'"storage":"ext4"'*)
            printf '%s\n' "$out"
            exit 0
            ;;
    esac
    sleep 1
done
echo "todo-leaf HTTP check failed" >&2
exit 1
EOF
chmod 0755 /usr/local/bin/todo-monitor

if [ -f /etc/diosix/agent.toml ]; then
    BINS="/usr/sbin/dsx,/usr/bin/dsx,/usr/sbin/diosix-ctl,"
    BINS="${BINS}/usr/bin/wget,/usr/local/bin/todo-monitor,"
    BINS="${BINS}/usr/local/bin/wait-todo-ssh"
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
if [ -s /run/serve-todo-stage.pid ]; then
    kill "$(cat /run/serve-todo-stage.pid 2>/dev/null)" 2>/dev/null || true
fi
busybox nc -lk -p 8099 -e /usr/local/bin/serve-todo-stage \
    </dev/null >/dev/null 2>&1 &
echo "$!" > /run/serve-todo-stage.pid
