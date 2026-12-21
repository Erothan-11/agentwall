#!/bin/bash
# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Load the rules written by `agentwall vpatch apply --target all --out DIR`
# into a throwaway nginx and Apache on 127.0.0.1 and replay cases.txt with
# curl --path-as-is against both. Nothing listens outside loopback.
#
#   contrib/vpatch-validate/run.sh DIR [cases.txt]
#
# NGINX_BIN, APACHE_BIN and APACHE_ROOT (the ServerRoot holding modules/) default to
# the Debian/Ubuntu locations; set them to use other builds.
set -u
OUT=$(cd "$1" && pwd); CASES=${2:-$(dirname "$0")/cases.txt}
NGINX_BIN=${NGINX_BIN:-/usr/sbin/nginx}; APACHE_BIN=${APACHE_BIN:-/usr/sbin/apache2}
APACHE_ROOT=${APACHE_ROOT:-/usr/lib/apache2}
W=$(mktemp -d); mkdir -p "$W/logs"
cat > "$W/nginx.conf" <<NG
pid $W/nginx.pid; error_log $W/logs/nginx-error.log;
events {}
http { access_log off;
  client_body_temp_path $W/cb; proxy_temp_path $W/pt; fastcgi_temp_path $W/ft; uwsgi_temp_path $W/ut; scgi_temp_path $W/st;
  include $OUT/vpatch-http.conf;
  server { listen 127.0.0.1:18189; include $OUT/vpatch-server.conf; location / { return 200 "ok\n"; } }
}
NG
cat > "$W/apache.conf" <<AP
ServerRoot $APACHE_ROOT
Mutex file:$W
PidFile $W/apache.pid
ErrorLog $W/logs/apache-error.log
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule rewrite_module modules/mod_rewrite.so
Listen 127.0.0.1:18190
ServerName localhost
DocumentRoot $W
<VirtualHost *:18190>
    Include $OUT/vpatch-apache.conf
    RewriteRule ^ - [R=200,L]
</VirtualHost>
AP
"$NGINX_BIN" -t -p "$W" -c "$W/nginx.conf" || exit 1
"$APACHE_BIN" -t -f "$W/apache.conf" || exit 1
"$NGINX_BIN" -p "$W" -c "$W/nginx.conf"
"$APACHE_BIN" -f "$W/apache.conf" -k start
sleep 1
fail=0; n=0
while IFS='|' read -r want method url; do
  case "$want" in ''|'#'*) continue ;; esac
  for port in 18189 18190; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --path-as-is -X "$method" "http://127.0.0.1:$port$url")
    got=pass; [ "$code" = "403" ] && got=deny
    n=$((n+1))
    if [ "$got" != "$want" ]; then fail=$((fail+1)); echo "MISMATCH port=$port want=$want got=$code $method $url"; fi
  done
done < "$CASES"
echo "requests: $n, mismatches: $fail"
"$NGINX_BIN" -p "$W" -c "$W/nginx.conf" -s stop; "$APACHE_BIN" -f "$W/apache.conf" -k stop
[ "$fail" = 0 ]
