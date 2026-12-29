#!/usr/bin/env bash
# Xray module, against a real Xray (must be installed: /usr/local/bin/xray).  Sandbox only!
source "$(dirname "$0")/lib/common.sh"
require_sandbox
load_fortify
detect_os
set +e +u +o pipefail
tui_confirm() { return 0; }
CFG=/usr/local/etc/xray/config.json
[[ -x /usr/local/bin/xray ]] || { echo "Xray is not installed"; exit 2; }
FORTIFY_BACKUP_DIR=$(mktemp -d)

cfg() { cat > "$CFG"; chown root:xray "$CFG" 2>/dev/null; chmod 640 "$CFG"; xray_detect; }
base() { cfg <<'J'
{ // comment
  "log": {"loglevel": "warning"}, /* block
  comment */
  "inbounds": [
    {"tag": "socks", "listen": "127.0.0.1", "port": 1080, "protocol": "socks", "settings": {"udp": true}},
    {"tag": "api", "listen": "127.0.0.1", "port": 62789, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}
  ],
  "outbounds": [{"protocol": "freedom", "tag": "direct"}],
  "api": {"tag": "api", "services": ["StatsService"]}, "stats": {},
  "routing": {"rules": [
    {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
    {"type": "field", "domain": ["full:keep.example//x#y"], "outboundTag": "direct"},
    {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
  ]}
}
J
}
j() { jq -r "$1" "$CFG"; }
systemctl enable xray &>/dev/null

section "detection"
base; systemctl restart xray; sleep 1; xray_detect
is "panel" "$XRAY_PANEL" standalone
is "config from the process" "$XRAY_CONFIG" "$CFG"
is "service" "$XRAY_SERVICE" "xray.service"
yes_ "version read" test "$XRAY_VERSION" != unknown
yes_ "comments removed, strings kept" _xray_q '.routing.rules[1].domain[0] == "full:keep.example//x#y"'
no_  "nothing blocked yet" _xray_private_blocked
no_  "score is low" test "$(xray_score)" -gt 40

section "apply everything"
_xray_apply_all >/tmp/o 2>&1; is "rc" $? 0
yes_ "valid for Xray" xray run -test -c "$CFG"
yes_ "still running" systemctl is-active xray
is "owner and mode kept" "$(stat -c '%U:%G %a' "$CFG")" "root:xray 640"
is "api rule stays first" "$(j '.routing.rules[0].outboundTag')" api
is "own rule count" "$(j '[.routing.rules[] | select(.ruleTag // "" | startswith("fortify-"))] | length')" 4
is "user's rules stay last" "$(j '.routing.rules[-1].network')" "tcp,udp"
is "domain strategy" "$(j .routing.domainStrategy)" IPOnDemand
is "sniffing on user inbound" "$(j '.inbounds[0].sniffing | "\(.enabled) \(.routeOnly)"')" "true false"
is "api inbound untouched" "$(j '.inbounds[1].sniffing')" null
for p in 25 465 587 3306 5432; do yes_ "port $p blocked" _xray_port_blocked $p; done
no_ "443 not blocked" _xray_port_blocked 443
is "score" "$(xray_score)" 95
hasnt "no critical finding" "$(xray_findings)" CRITICAL
sum=$(md5sum < "$CFG"); n=$(ls "$FORTIFY_BACKUP_DIR" | wc -l)
_xray_apply_all >/tmp/o 2>&1
is "second run changes nothing" "$(md5sum < "$CFG")" "$sum"
is "and makes no backup" "$(ls "$FORTIFY_BACKUP_DIR" | wc -l)" "$n"
has "says so" "$(cat /tmp/o)" "already set"

section "real traffic"
python3 -m http.server 8099 --bind 127.0.0.1 &>/dev/null & web=$!
sleep 0.7
no_ "private IP refused"        curl -s -m 4 --socks5 127.0.0.1:1080 http://127.0.0.1:8099/ -o /dev/null
no_ "name to private IP refused" curl -s -m 4 --socks5-hostname 127.0.0.1:1080 http://localhost:8099/ -o /dev/null
_xray_toggle "Private IPs" _xray_private_blocked ip geoip:private &>/dev/null
no_ "unblocked in config" _xray_private_blocked
yes_ "private IP reachable after unblocking" curl -s -m 4 --socks5 127.0.0.1:1080 http://127.0.0.1:8099/ -o /dev/null
kill $web
_xray_toggle "Private IPs" _xray_private_blocked ip geoip:private &>/dev/null
yes_ "blocked again" _xray_private_blocked

section "ways around the private IP block"
python3 -m http.server 8099 --bind 0.0.0.0 &>/dev/null & web=$!
ip addr add 11.22.33.44/32 dev lo
SOCKS='"inbounds":[{"tag":"in","listen":"127.0.0.1","port":1080,"protocol":"socks","settings":{"udp":true}'
O2='"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"b"}]'
get() { curl -s -m 3 --socks5-hostname 127.0.0.1:1080 -o /dev/null "$@"; }
use() { cfg <<< "$1"; systemctl reset-failed xray; systemctl restart xray; sleep 1; xray_detect; }
use "{$SOCKS,\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\"],\"routeOnly\":true}}],\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\"},{\"protocol\":\"blackhole\",\"tag\":\"b\"}],\"routing\":{\"domainStrategy\":\"IPOnDemand\",\"rules\":[{\"ip\":[\"geoip:private\"],\"outboundTag\":\"b\"}]}}"
yes_ "routeOnly: a fake Host gets through" get -H 'Host: example.com' http://127.0.0.1:8099/
no_ "routeOnly: is seen" _xray_private_safe; has "finding" "$(xray_findings)" "WARN:Private IPs blocked, but"
_xray_toggle "Private IPs" _xray_private_safe ip geoip:private &>/dev/null; yes_ "fixed" _xray_private_safe
no_ "fake Host refused" get -H 'Host: example.com' http://127.0.0.1:8099/; no_ "0.0.0.0 refused" get http://0.0.0.0:8099/; no_ "::1 refused" get 'http://[::1]:8099/'
yes_ "normal address works" get http://11.22.33.44:8099/
use "{$SOCKS}],\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\"},{\"protocol\":\"blackhole\",\"tag\":\"b\"}],\"routing\":{\"domainStrategy\":\"IPIfNonMatch\",\"rules\":[{\"ip\":[\"geoip:private\"],\"outboundTag\":\"b\"},{\"network\":\"tcp,udp\",\"outboundTag\":\"direct\"}]}}"
yes_ "IPIfNonMatch + catch-all: a name gets through" get http://localhost:8099/; no_ "is seen" _xray_private_safe
_xray_toggle "Private IPs" _xray_private_safe ip geoip:private &>/dev/null; no_ "name refused" get http://localhost:8099/
cat > /tmp/dns.py <<'P'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 5353))
while True:
    d, a = s.recvfrom(2000)
    q = d[12:d.index(b"\0", 12) + 5]; v4 = q[-3] == 1
    s.sendto(d[:2] + b"\x81\x80\0\1\0" + (b"\1" if v4 else b"\0") + b"\0\0\0\0" + q + (b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\x0b\x16\x21\x2c" if v4 else b""), a)
P
python3 /tmp/dns.py & dns=$!
use "{\"dns\":{\"servers\":[{\"address\":\"127.0.0.1\",\"port\":5353}]},$SOCKS}],\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\",\"settings\":{\"domainStrategy\":\"UseIPv4\"},\"streamSettings\":{\"sockopt\":{\"domainStrategy\":\"UseIPv4\"}}}]}"
yes_ "own DNS server on a private address: before" get http://web.test:8099/
_xray_apply_all &>/dev/null; yes_ "and after" get http://web.test:8099/; no_ "but clients cannot reach it" _xray_q 'any(rules[]; .outboundTag == "direct" and .inboundTag == null)'; yes_ "private stays blocked" _xray_private_safe
sum=$(md5sum < "$CFG"); _xray_apply_all &>/dev/null; is "second run changes nothing" "$(md5sum < "$CFG")" "$sum"
_xray_begin; _xray_unblock ip geoip:private; no_ "its rule goes with the block" grep -q 'fortify-dns"' <<< "$(jq -c .routing <<< "$_XRAY_NEW")"
use "{$SOCKS}],$O2,\"routing\":{\"domainStrategy\":\"IPOnDemand\",\"rules\":[{\"port\":\"8000-9000\",\"outboundTag\":\"direct\"},{\"ip\":[\"geoip:private\"],\"outboundTag\":\"b\"}]}}"
yes_ "port rule in front: gets through" get http://127.0.0.1:8099/; _xray_apply_all &>/dev/null; no_ "refused now" get http://127.0.0.1:8099/; yes_ "port rule still works" get http://11.22.33.44:8099/
D='{"tag":"front","listen":"127.0.0.1","port":6000,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":8099,"network":"tcp"},"sniffing":{"enabled":true,"destOverride":["http"],"routeOnly":true}}'
use "{$SOCKS},$D],$O2}"; yes_ "fixed inbound to this server: before" curl -s -m 3 -o /dev/null http://127.0.0.1:6000/
_xray_apply_all &>/dev/null; yes_ "and after" curl -s -m 3 -o /dev/null http://127.0.0.1:6000/; no_ "clients are blocked" get http://127.0.0.1:8099/; yes_ "judged safe" _xray_private_safe; is "its routeOnly stays" "$(j '.inbounds[1].sniffing.routeOnly')" true
sum=$(md5sum < "$CFG"); _xray_apply_all &>/dev/null; is "second run changes nothing" "$(md5sum < "$CFG")" "$sum"
kill $web $dns; base; systemctl restart xray; sleep 1; xray_detect; _xray_apply_all &>/dev/null

section "geo-block on and off"
_xray_begin && _xray_block_geo ip geoip:cn geoip:ru &>/dev/null && _xray_commit x &>/dev/null
is "countries" "$(_xray_countries | paste -sd,)" "cn,ru"
_xray_begin && _xray_unblock ip geoip:cn && _xray_commit x &>/dev/null
is "one removed" "$(_xray_countries | paste -sd,)" "ru"
yes_ "private stays" _xray_private_blocked
eval "real_$(declare -f updater_update_geodat)"; updater_update_geodat() { return 1; }
_xray_begin; _xray_block_geo ip geoip:zz geoip:kp &>/tmp/o; is "unknown country: rc 2" $? 2
has "is named" "$(cat /tmp/o)" "Skipped geoip:zz"
_xray_commit x &>/dev/null; yes_ "still running" systemctl is-active xray

eval "$(declare -f real_updater_update_geodat | sed '1s/real_//')"

section "rules that do not really block"
cfg <<< '{"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"b"}],"routing":{"rules":[
 {"type":"field","network":"tcp,udp","outboundTag":"direct"},{"type":"field","ip":["geoip:private"],"outboundTag":"b"},{"type":"field","port":"25","outboundTag":"b"}]}}'
no_ "behind a catch-all" _xray_private_blocked
cfg <<< '{"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"b"}],"routing":{"rules":[
 {"type":"field","user":["a@b"],"ip":["geoip:private"],"outboundTag":"b"},{"type":"field","port":"25","network":"udp","outboundTag":"b"},{"type":"field","protocol":["bittorrent"],"outboundTag":"direct"}]}}'
no_ "for one user only" _xray_private_blocked
no_ "for UDP only" _xray_port_blocked 25
no_ "to a normal outbound" _xray_torrent_blocked
cfg <<< '{"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"b"}],"routing":{"rules":[
 {"type":"field","ip":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8"],"outboundTag":"b"},{"port":"20-30, 587","outboundTag":"b"},{"port":465,"outboundTag":"b"}]}}'
yes_ "private as CIDRs" _xray_private_blocked
yes_ "range, spaces, number" _xray_ports_blocked 25,465,587
no_ "not outside the range" _xray_port_blocked 31

O='"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"b"}]'
R() { cfg <<< "{$O,\"routing\":{\"domainStrategy\":\"IPOnDemand\",\"rules\":[$1]}}"; }
P='{"ip":["geoip:private"],"outboundTag":"b"}'
R "{\"ip\":[\"geoip:private\"],\"outboundTag\":\"direct\"},$P"; no_ "private allowed before" _xray_private_blocked
R "{\"port\":\"0-65535\",\"outboundTag\":\"direct\"},$P"; no_ "all ports allowed before" _xray_private_blocked
R "{\"ip\":[\"0.0.0.0/0\"],\"outboundTag\":\"direct\"},$P"; no_ "all addresses allowed before" _xray_private_blocked
R "{\"ip\":[\"10.0.0.5\"],\"outboundTag\":\"direct\"},$P,{\"port\":\"443\",\"outboundTag\":\"direct\"}"; yes_ "one exception is fine" _xray_private_safe; has "but is shown" "$(xray_findings)" "opens private addresses for clients: 10.0.0.5"
for r in '"port":"443"' '"inboundTag":["in"]' '"domain":["domain:a.b"]' '"protocol":["http"]' '"network":"tcp"' '"inboundTag":["in"],"ip":["127.0.0.0/8"]'; do
  R "{$r,\"outboundTag\":\"direct\"},$P"; no_ "hole in front: $r" _xray_private_safe
  _xray_toggle x _xray_private_safe ip geoip:private &>/dev/null; yes_ "fixed" _xray_private_safe; yes_ "rule of the user is still there" jq -e 'any(.routing.rules[]; .outboundTag == "direct" and .ruleTag == null)' "$CFG"
done
R "{\"user\":[\"me@x\"],\"outboundTag\":\"direct\"},$P"; yes_ "rule for one user is the admin's decision" _xray_private_safe
R '{"ip":["0.0.0.0/8","10.0.0.0/8","127.0.0.0/8","172.16.0.0/12","192.168.0.0/16","::1"],"outboundTag":"b"}'; no_ "169.254 (cloud metadata) forgotten" _xray_private_safe
R "{\"port\":\"20-30\",\"outboundTag\":\"direct\"},{\"port\":\"25,465\",\"outboundTag\":\"b\"}"; no_ "port allowed before" _xray_port_blocked 25; yes_ "the other one is blocked" _xray_port_blocked 465
R '{"ip":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8"],"outboundTag":"b"}'; no_ "0.0.0.0 and ::1 forgotten" _xray_private_safe
_xray_toggle "Private IPs" _xray_private_safe ip geoip:private &>/dev/null; yes_ "completed" _xray_private_safe
_xray_toggle "Private IPs" _xray_private_safe ip geoip:private &>/dev/null; is "unblocked" $? 0; no_ "also the CIDRs of the user" _xray_private_blocked
R '{"network":"tcp,udp","outboundTag":"b"}'; no_ "catch-all block cannot be removed here" _xray_toggle "Private IPs" _xray_private_safe ip geoip:private
R '{"ruleTag":"fortify-ip","ip":["geoip:private","geoip:cn"],"outboundTag":"b","enabled":false}'; no_ "disabled rule does not count" _xray_private_blocked
_xray_begin; _xray_block ip geoip:private; _xray_commit x &>/dev/null; yes_ "enabled again" _xray_private_blocked; is "without its old values" "$(_xray_countries)" ""
cfg <<< "{\"inbounds\":[{\"tag\":\"in\",\"listen\":\"127.0.0.1\",\"port\":1080,\"protocol\":\"socks\",\"sniffing\":{\"enabled\":true,\"metadataOnly\":true}}],$O}"; no_ "metadataOnly is no sniffing" _xray_has_sniffing
_xray_enable_sniffing &>/dev/null; yes_ "fixed" _xray_has_sniffing
cfg <<< '{"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"freedom","tag":"b","settings":{"firewall":[{"action":"block"}]}}],"routing":{"domainStrategy":"IPOnDemand","rules":[{"ip":["geoip:private"],"outboundTag":"b"}]}}'
yes_ "blocking firewall in a freedom outbound" _xray_private_safe; _xray_begin; _xray_block port 25; is "is used" "$(jq -c '[.outbounds[].protocol]' <<< "$_XRAY_NEW")" '["freedom","freedom"]'

section "v0.9 rules"
cfg <<< '{"outbounds":[{"protocol":"freedom","tag":"direct"},{"protocol":"blackhole","tag":"blocked"}],"routing":{"rules":[
 {"type":"field","ip":["geoip:cn","geoip:ru"],"outboundTag":"blocked"},{"type":"field","port":"25,465,587","outboundTag":"blocked"}]}}'
_xray_begin && _xray_unblock ip geoip:cn && _xray_unblock port 25 465 587 && _xray_commit x &>/dev/null
is "country removed from the old rule" "$(_xray_countries | paste -sd,)" ru
is "empty old rule removed" "$(j '.routing.rules | length')" 1

section "odd configs"
cfg <<< '{}'
is "empty config: score" "$(xray_score)" 10
_xray_apply_all &>/dev/null; is "apply on {}" $? 0; yes_ "valid" xray run -test -c "$CFG"
is "direct outbound first" "$(j '.outbounds[0].protocol')" freedom
cfg <<< '{"outbounds":[{"protocol":"freedom","tag":"blocked"}]}'
_xray_begin && _xray_block port 25 && _xray_commit x &>/dev/null
is "tag 'blocked' in use" "$(j '.outbounds[1].tag')" fortify-blocked
cfg <<< '{"outbounds": [,}'
sum=$(md5sum < "$CFG"); no_ "broken JSON refused" _xray_apply_all
is "untouched" "$(md5sum < "$CFG")" "$sum"; is "score 0" "$(xray_score)" 0
cfg < /dev/null; no_ "empty file refused" _xray_apply_all
cfg <<< '{"outbounds":[{"protocol":"nonsense","tag":"x"}]}'
sum=$(md5sum < "$CFG"); no_ "config Xray rejects" _xray_apply_all; is "untouched" "$(md5sum < "$CFG")" "$sum"

section "service fails with the new config"
base; systemctl restart xray; sleep 1; xray_detect; sum=$(md5sum < "$CFG")
mkdir -p /etc/systemd/system/xray.service.d
printf '[Service]\nExecStartPre=/bin/sh -c "! grep -q fortify- %s"\n' $CFG > /etc/systemd/system/xray.service.d/zz.conf; systemctl daemon-reload
no_ "reports the failure" _xray_apply_all
is "old config is back" "$(md5sum < "$CFG")" "$sum"
yes_ "service runs again" systemctl is-active xray
rm /etc/systemd/system/xray.service.d/zz.conf; systemctl daemon-reload

section "dry-run"
export FORTIFY_DRY_RUN=1; xray_detect
_xray_apply_all >/tmp/o 2>&1; is "rc" $? 0; has "shows the rules" "$(cat /tmp/o)" geoip:private
is "file untouched" "$(md5sum < "$CFG")" "$sum"; FORTIFY_DRY_RUN=0

section "profiles and restore"
for p in paranoid public-share private-use reseller; do
  base; xray_apply_profile "$FORTIFY_DIR/profiles/$p.conf" >/tmp/o 2>&1; is "profile $p" "$?" 0; yes_ "$p valid" xray run -test -c "$CFG"
done
base; _xray_apply_all &>/dev/null; printf '[xray]\nblock_private_ips=no\nblock_torrent=no\nblock_ads=no\nblock_ports=smtp\n' > /tmp/off.conf
xray_apply_profile /tmp/off.conf &>/dev/null; is "profile with no" $? 0; no_ "private" _xray_private_blocked; no_ "torrent" _xray_torrent_blocked; no_ "torrent ports" _xray_port_blocked 6881; no_ "ads" _xray_domain_blocked "$XRAY_ADS"; yes_ "smtp stays" _xray_port_blocked 25
base; before=$(md5sum < "$CFG"); _xray_apply_all &>/dev/null; b=$(basename "$BACKUP_LAST_DIR")
backup_restore "$b" >/tmp/o 2>&1; is "restore rc" $? 0
is "file is back" "$(md5sum < "$CFG")" "$before"; yes_ "running" systemctl is-active xray

section "stopped service and other locations"
systemctl stop xray; base; _xray_apply_all &>/dev/null; is "apply while stopped" $? 0
no_ "stays stopped" systemctl is-active xray
mkdir -p /tmp/conf; echo '{"outbounds":[{"protocol":"freedom","tag":"direct"}]}' > /tmp/conf/a.json
echo '{"routing":{"rules":[{"port":"25","outboundTag":"direct"}]}}' > /tmp/conf/b.json
(exec -a xray /usr/local/bin/xray run -confdir /tmp/conf &>/dev/null) & sleep 1; xray_detect
is "confdir found" "$XRAY_SPLIT" /tmp/conf; yes_ "rules of all files" _xray_has_rules; no_ "read only" _xray_begin
pkill -x xray; sleep 0.3
B='{"routing":{"domainStrategy":"IPOnDemand","rules":[{"ip":["geoip:private"],"outboundTag":"b"}]},"outbounds":[{"protocol":"freedom","tag":"d"},{"protocol":"blackhole","tag":"b"}]}'
run() { (cd /tmp/conf && exec -a xray /usr/local/bin/xray run "$@" &>/dev/null) & sleep 0.8; xray_detect; }
rm /tmp/conf/*; echo "$B" > /tmp/conf/1.json; echo '{"routing":{"rules":[{"network":"tcp,udp","outboundTag":"d"}]}}' > /tmp/conf/2.json
run -c /tmp/conf/1.json -c /tmp/conf/2.json; no_ "several -c: only the routing of the last file counts" _xray_private_blocked; no_ "several -c: read only" _xray_begin; pkill -x xray; sleep 0.3
run -c 1.json; is "relative path" "$XRAY_CONFIG" /tmp/conf/1.json; yes_ "blocked there" _xray_private_safe
_xray_begin; _xray_block port 25; _xray_commit x >/tmp/o 2>&1; is "not started by a service: reported" $? 1; has "says what to do" "$(cat /tmp/o)" "Restart Xray yourself"; yes_ "config is saved" _xray_port_blocked 25
pkill -x xray; sleep 0.3
run -confdir /tmp/conf; no_ "confdir: last routing counts" _xray_private_blocked; pkill -x xray
summary
