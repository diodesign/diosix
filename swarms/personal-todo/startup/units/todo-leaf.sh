#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
mkdir -p /etc/diosix /mnt/todo-data /var/lib /usr/local/bin
printf 'unit:todo-leaf\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
printf 'allow_ports = "8088"\n' > /etc/diosix/tripwire.toml
chmod 0644 /etc/diosix/tripwire.toml

umask 077
if ! grep -q ' /mnt/todo-data ' /proc/mounts 2>/dev/null; then
    if [ ! -f /var/lib/todo-disk.ext4 ]; then
        dd if=/dev/zero of=/var/lib/todo-disk.ext4 bs=1M count=16 2>/dev/null
        chmod 0600 /var/lib/todo-disk.ext4
        if ! mkfs.ext4 -F -q /var/lib/todo-disk.ext4; then
            rm -f /var/lib/todo-disk.ext4
            exit 1
        fi
    fi
    mount -t ext4 -o loop,nosuid,nodev,noexec \
        /var/lib/todo-disk.ext4 /mnt/todo-data
fi
chmod 0700 /mnt/todo-data 2>/dev/null || true
[ -f /mnt/todo-data/todos.tsv ] || : > /mnt/todo-data/todos.tsv
[ -f /mnt/todo-data/seq ] || printf '0\n' > /mnt/todo-data/seq
chmod 0600 /mnt/todo-data/todos.tsv /mnt/todo-data/seq 2>/dev/null || true
sync

cat <<'HTTPD_EOF' > /usr/local/bin/todo-httpd.sh
#!/bin/sh
umask 077
PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
DATA_DIR="/mnt/todo-data"
DB="${DATA_DIR}/todos.tsv"
SEQ_F="${DATA_DIR}/seq"
LOCK_F="${DATA_DIR}/todos.lock"
MAX_ITEMS=500
MAX_DB_BYTES=131072

decode_val() {
    RAW="$1" awk 'BEGIN {
        raw = ENVIRON["RAW"]
        for (b = 32; b <= 126; b++) printable[sprintf("%c", b)] = 1
        gsub(/\+/, " ", raw)
        out = ""; i = 1; n = length(raw); hex = "0123456789ABCDEF"
        while (i <= n) {
            c = substr(raw, i, 1)
            if (c == "%" && i + 2 <= n) {
                h1 = index(hex, toupper(substr(raw, i + 1, 1))) - 1
                h2 = index(hex, toupper(substr(raw, i + 2, 1))) - 1
                if (h1 >= 0 && h2 >= 0) {
                    v = h1 * 16 + h2
                    i += 2
                    if (v >= 32 && v <= 126) {
                        c = sprintf("%c", v)
                    } else {
                        c = ""
                    }
                }
            }
            if (c != "" && (c in printable)) out = out c
            i++
        }
        gsub(/&/, "", out); gsub(/</, "", out); gsub(/>/, "", out)
        print substr(out, 1, 256)
    }'
}

render_json() {
    items=$(awk -F '\t' 'BEGIN {
        for (b = 32; b <= 126; b++) ok[sprintf("%c", b)] = 1
    } NF >= 3 {
        raw_t = $3; t = ""
        for (i = 1; i <= length(raw_t); i++) {
            c = substr(raw_t, i, 1)
            if (c in ok) t = t c
        }
        gsub(/\\/, "\\\\", t); gsub(/"/, "\\\"", t)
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
    cnt=$(wc -l < "$DB" 2>/dev/null | tr -dc '0-9')
    [ "${cnt:-0}" -ge "$MAX_ITEMS" ] && return 0
    sz=$(wc -c < "$DB" 2>/dev/null | tr -dc '0-9')
    [ "${sz:-0}" -ge "$MAX_DB_BYTES" ] && return 0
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

IFS= read -r -t 5 req_line || exit 0
req_line=$(printf '%s' "$req_line" | tr -d '\r')
method=$(printf '%s' "$req_line" | awk '{print $1}')
path=$(printf '%s' "$req_line" | awk '{print $2}')
clen=0
clen_ovf=0
cross_site=0
hdr_cnt=0
hdr_ovf=0
host_hdr=""
origin_hdr=""
while IFS= read -r -t 5 hdr; do
    hdr_cnt=$((hdr_cnt + 1))
    if [ "$hdr_cnt" -gt 64 ]; then
        hdr_ovf=1
        break
    fi
    clean=$(printf '%s' "$hdr" | tr -d '\r')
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
        sec-fetch-site:*cross-site*)
            cross_site=1
            ;;
    esac
done
if [ "$hdr_ovf" -eq 1 ]; then
    OUT='{"error":"431 request header fields too large"}'
    printf 'HTTP/1.0 431 Request Header Fields Too Large\r\n'
    printf 'Connection: close\r\nContent-Type: application/json\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#OUT}" "$OUT"
    exit 0
fi
if [ -n "$origin_hdr" ]; then
    orig_host="${origin_hdr#http://}"
    orig_host="${orig_host#https://}"
    orig_host="${orig_host%%/*}"
    if [ -z "$host_hdr" ] || [ "$orig_host" != "$host_hdr" ]; then
        cross_site=1
    fi
fi
if [ "$clen_ovf" -eq 1 ] || [ "$clen" -gt 4096 ] 2>/dev/null; then
    OUT='{"error":"413 payload too large"}'
    printf 'HTTP/1.0 413 Payload Too Large\r\nConnection: close\r\n'
    printf 'Content-Type: application/json\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#OUT}" "$OUT"
    exit 0
fi
if [ "$method" = "POST" ] && [ "$cross_site" -eq 1 ]; then
    OUT='{"error":"cross-site request forbidden"}'
    printf 'HTTP/1.0 403 Forbidden\r\nConnection: close\r\n'
    printf 'Content-Type: application/json\r\n'
    printf 'Content-Length: %d\r\n\r\n%s' "${#OUT}" "$OUT"
    exit 0
fi
body=""
if [ "$clen" -gt 0 ] 2>/dev/null; then
    body=$(timeout 5 dd bs=1 count="$clen" 2>/dev/null | tr -d '\r\n')
fi
query=""
case "$path" in *\?*) query="${path#*\?}" ;; esac

(
    flock -x 9
    redir=0
    status="200 OK"
    case "${method}:${path}" in
        POST:/api/todos*|POST:/ui/todos*)
            raw_t=$(extract_field "text" "$body")
            [ -z "$raw_t" ] && raw_t="$body"
            add_item "$raw_t"
            case "$path" in /ui/*) redir=1 ;; esac
            OUT=$(render_json); CT="application/json"
            ;;
        POST:/add*)
            raw_t=$(extract_field "item" "$query")
            [ -z "$raw_t" ] && raw_t=$(extract_field "text" "$query")
            [ -z "$raw_t" ] && raw_t=$(extract_field "text" "$body")
            add_item "$raw_t"
            OUT=$(render_json); CT="application/json"
            ;;
        GET:/add*)
            status="405 Method Not Allowed"
            OUT='{"error":"POST required for state mutation"}'
            CT="application/json"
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
        printf 'HTTP/1.0 %s\r\nConnection: close\r\n' "$status"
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

iptables -C INPUT -i eth0 -p tcp --dport 8088 \
    -m conntrack --ctstate NEW -j ACCEPT 2>/dev/null || \
    iptables -I INPUT 1 -i eth0 -p tcp --dport 8088 \
    -m conntrack --ctstate NEW -j ACCEPT
/usr/local/bin/restart-todo-httpd.sh
wget -T 3 -qO- http://127.0.0.1:8088/api/todos >/dev/null || true
