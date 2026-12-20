#!/bin/sh
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/bin:/usr/bin"
mkdir -p /etc/diosix /var/www /usr/local/bin
printf 'unit:hello-leaf\n' > /etc/diosix/appliance-role
chmod 0644 /etc/diosix/appliance-role
printf 'allow_ports = "8088"\n' > /etc/diosix/tripwire.toml
chmod 0644 /etc/diosix/tripwire.toml
printf '<!doctype html><html><body><h1>hello world</h1></body></html>\n' \
    > /var/www/index.html
chmod 0644 /var/www/index.html

cat <<'HTTPD_EOF' > /usr/local/bin/hello-httpd.sh
#!/bin/sh
hdr_cnt=0
while IFS= read -r -t 5 l; do
    hdr_cnt=$((hdr_cnt + 1))
    [ "$hdr_cnt" -gt 64 ] && break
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
wget -T 2 -qO- http://127.0.0.1:8088/ >/dev/null || true
