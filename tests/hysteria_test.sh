#!/usr/bin/env bash
# Hysteria module with a real server.  Sandbox only!
source "$(dirname "$0")/lib/common.sh"
require_sandbox
load_fortify
detect_os
set +e +u +o pipefail
tui_confirm() { return 0; }
has_cmd hysteria || { echo "Hysteria is not installed"; exit 2; }
FORTIFY_BACKUP_DIR=$(mktemp -d)
C=/etc/hysteria/config.yaml; mkdir -p /etc/hysteria; systemctl stop hysteria-server
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /etc/hysteria/k.pem -out /etc/hysteria/c.pem -days 100 -subj /CN=t.test -addext subjectAltName=DNS:t.test &>/dev/null
chown -R hysteria /etc/hysteria 2>/dev/null
cfg() { cat > $C; hysteria_detect; }
base() { cfg <<'J'
# obfs: comment only
listen: :8443   # port

tls:
  cert: /etc/hysteria/c.pem
  key: /etc/hysteria/k.pem
auth:
  type: password
  password: "long-Secret#pass: 1"
J
}
base; systemctl restart hysteria-server; sleep 1; hysteria_detect

section "detection and parsing"
is "service" "$HY_SERVICE" hysteria-server.service; yes_ "pid" test -n "$HY_PID"; is "port" "$(_hy_port)" 8443; is "proto" "$HY_PROTO" hysteria2
is "quoted value" "$(_hy_get auth.password)" "long-Secret#pass: 1"; is "auth" "$(_hy_auth_state)" ok; is "tls" "$(_hy_tls_state)" ok
no_ "comment is not obfuscation" _hy_is_disguised; no_ "private open" _hy_blocks_private; hasnt "password hidden" "$(_hy_view_config)" long-Secret
yes_ "certificate check" _hy_check_tls

section "states"
cfg <<< $'auth:\n  type: password\n  password: Se7RAuF'; is "short password" "$(_hy_auth_state)" weak; is "no tls" "$(_hy_tls_state)" none; is "default port" "$(HY_PID= _hy_port)" 443
cfg <<< $'acme:\n  domains:\n    - your.domain.net\n  email: a@b.c\nauth:\n  type: userpass\n  userpass:\n    bob: bobs-secret\n    eve: eves-secret\nobfs:\n  type: salamander\n  salamander:\n    password: obfs-secret\nbandwidth:\n  up: 1 gbps\noutbounds:\n  - name: s\n    type: socks5\n    socks5:\n      addr: x\n  - {name: d, type: direct}\nmasquerade:\n  proxy:\n    url: https://u:urlsecret@h/'
is "placeholder" "$(_hy_tls_state)" placeholder; is "userpass" "$(_hy_auth_state)" ok; yes_ "obfs" _hy_is_disguised; yes_ "bandwidth" _hy_has_bandwidth
v=$(_hy_view_config); for s in bobs-secret eves-secret obfs-secret urlsecret; do hasnt "view hides $s" "$v" $s; done; has "keeps the rest" "$v" "up: 1 gbps"
cfg <<< $'tls:\n  cert: /nope.pem'; is "missing cert" "$(_hy_tls_state)" missing; is "no auth" "$(_hy_auth_state)" none
cfg <<< '{"listen":":7000","auth":{"type":"password","password":"abcdefghijkl"},"acl":{"inline":["reject(geoip:private)"]}}'; is "JSON" "$(HY_PID= _hy_port)" 7000; yes_ "ACL" _hy_blocks_private
cfg <<< $'acl:\n  inline:\n    - direct(all)\n    - reject(geoip:private)'; no_ "ACL behind a catch-all" _hy_blocks_private
acl() { printf 'acl:\n  inline:\n'; printf '    - %s\n' "$@"; }
ALL=(); for n in $PRIVATE_NETS; do ALL+=("reject($n)"); done
cfg <<< "$(acl "${ALL[@]}" 'direct(all)')"; yes_ "list of Fortify" _hy_blocks_private
cfg <<< "$(acl 'direct(127.0.0.0/8)' 'reject(geoip:private)')"; no_ "allowed before the block" _hy_blocks_private
cfg <<< "$(acl 'direct(0.0.0.0/0)' 'reject(geoip:private)')"; no_ "all of IPv4 allowed before" _hy_blocks_private
cfg <<< "$(acl 'direct(10.0.0.5, tcp/443)' 'reject(geoip:private) # x')"; yes_ "one exception is fine" _hy_blocks_private
for r in 'direct(all, tcp/1-65535)' 'direct(all, tcp/443)' 'direct(localhost)' 'direct(suffix:nip.io)'; do cfg <<< "$(acl "$r" 'reject(geoip:private)' 'direct(all)')"; no_ "hole in front: $r" _hy_blocks_private; done
OLD=("${ALL[@]/reject(169.254.0.0\/16)}"); cfg <<< "$(for r in "${OLD[@]}"; do [[ -n $r ]] && echo "$r"; done | sed 's/^/    - /;1i acl:\n  inline:')"; no_ "169.254 (cloud metadata) forgotten" _hy_blocks_private
cfg <<< "$(acl 'reject(10.0.0.0/8)' 'reject(172.16.0.0/12)' 'reject(192.168.0.0/16)' 'reject(127.0.0.0/8)')"; no_ "0.0.0.0 and ::1 forgotten" _hy_blocks_private
cfg <<< "$(acl 'reject(geoip:private, tcp/22)')"; no_ "one port only" _hy_blocks_private
cfg <<< $'acl:\n  rules:\n    - outbound: reject\n      match: cidr("10.0.0.0/8") || geoip("private")\n    - outbound: direct'; yes_ "acl.rules" _hy_blocks_private
cfg <<< $'acl:\n  rules:\n    - outbound: direct\n    - outbound: reject\n      match: geoip("private")'; no_ "acl.rules, allowed before" _hy_blocks_private
cfg <<< $'tls: {cert: /etc/hysteria/c.pem, key: /etc/hysteria/k.pem}\nauth: {type: userpass, userpass: {bob: "a, b: {c"}}\nmasquerade: {type: string}'; is "one-line YAML: auth" "$(_hy_auth_state)" ok; is "one-line YAML: tls" "$(_hy_tls_state)" ok; yes_ "one-line YAML: masquerade" _hy_is_disguised; is "value with comma" "$(_hy_get auth.userpass.bob)" "a, b: {c"
cfg <<< $'# your.domain.net\nacme:\n  domains: [my.site.org]'; is "real domain, example in a comment" "$(_hy_tls_state)" ok
cfg <<< $'acme:\n  domains: [vpn.bestexample.com]'; is "real domain that only looks like the example" "$(_hy_tls_state)" ok
cfg < /dev/null; is "empty: score" "$(hysteria_score)" 0

section "block private IPs"
base; systemctl restart hysteria-server; sleep 1
echo '{"server":"127.0.0.1:8443","auth":"long-Secret#pass: 1","tls":{"insecure":true,"sni":"t.test"},"socks5":{"listen":"127.0.0.1:1090"}}' > /tmp/hc.json
hysteria client -c /tmp/hc.json &>/tmp/hc.log & hc=$!; python3 -m http.server 8099 --bind :: &>/dev/null & web=$!; sleep 1.5
yes_ "reachable before" curl -s -m 5 --socks5-hostname 127.0.0.1:1090 http://localhost:8099/ -o /dev/null
kill $hc; hysteria_detect; own=$(stat -c '%U %a' $C); _hy_block_private >/tmp/o 2>&1; is "rc" $? 0; yes_ "running" systemctl is-active hysteria-server; is "owner kept" "$(stat -c '%U %a' $C)" "$own"; yes_ "seen" _hy_blocks_private
sleep 1; hysteria client -c /tmp/hc.json &>/tmp/hc.log & hc=$!; sleep 1.5
for a in 0.0.0.0 '[::1]' '[::]'; do no_ "$a refused" curl -s -m 5 --socks5-hostname 127.0.0.1:1090 "http://$a:8099/" -o /dev/null; done
no_ "IP refused" curl -s -m 5 --socks5 127.0.0.1:1090 http://127.0.0.1:8099/ -o /dev/null
no_ "name refused" curl -s -m 5 --socks5-hostname 127.0.0.1:1090 http://localhost:8099/ -o /dev/null
kill $hc $web
yes_ "second time" _hy_block_private; is "one acl block" "$(grep -c '^acl:' $C)" 1
backup_restore "$(basename "$BACKUP_LAST_DIR")" &>/dev/null; is "restore" $? 0; no_ "open again" _hy_blocks_private
printf 'acl:\n  file: /x\n' >> $C; hysteria_detect; sum=$(md5sum < $C); no_ "own ACL is not touched" _hy_block_private; is "same" "$(md5sum < $C)" "$sum"
section "not started by a service"
base; systemctl stop hysteria-server; (exec -a hysteria hysteria server -c $C &>/dev/null) & sleep 1; hysteria_detect
_hy_block_private >/tmp/o 2>&1; is "reported" $? 1; has "says what to do" "$(cat /tmp/o)" "Restart Hysteria yourself"; pkill -x hysteria; sleep 0.5; systemctl start hysteria-server; sleep 1; hysteria_detect
section "firewall"
_hy_firewall_config >/tmp/o 2>&1; is "open port rc" $? 0; yes_ "smtp" fw_block_profile smtp; yes_ "blocked" fw_profile_blocked smtp
_fw_delete_all &>/dev/null
summary
