#!/usr/bin/env bash
# sing-box module, against a real sing-box (must be installed).  Sandbox only!
source "$(dirname "$0")/lib/common.sh"
require_sandbox
load_fortify
detect_os
set +e +u +o pipefail
tui_confirm() { return 0; }
CFG=/etc/sing-box/config.json
has_cmd sing-box || { echo "sing-box is not installed"; exit 2; }
FORTIFY_BACKUP_DIR=$(mktemp -d)
cfg() { cat > "$CFG"; singbox_detect; }
base() { cfg <<'J'
{ // comment
  "log": {"level": "warn"},
  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 1081}],
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "route": {"rules": [{"domain": ["keep.example"], "outbound": "direct"}, {"inbound": ["in"], "outbound": "direct"}]}
}
J
}
j() { jq -r "$1" "$CFG"; }
base; systemctl restart sing-box; sleep 1; singbox_detect

section "detection"
is "config" "$SB_CONFIG" "$CFG"; is "service" "$SB_SERVICE" "sing-box.service"; yes_ "pid" test -n "$SB_PID"
no_ "nothing blocked" _sb_private_blocked; no_ "no sniff" _sb_sniffs
yes_ "low score" test "$(singbox_score)" -lt 40

section "apply everything"
_sb_apply_all >/tmp/o 2>&1; is "rc" $? 0
yes_ "valid" sing-box check -c "$CFG"; yes_ "running" systemctl is-active sing-box
is "rule order" "$(j '[.route.rules[] | .action // "route"] | join(",")')" "sniff,reject,reject,reject,reject,resolve,reject,reject,route,route"
is "score" "$(singbox_score)" 100; hasnt "no critical" "$(singbox_findings)" CRITICAL
for p in 25 465 587 3306 22 6881 6885; do yes_ "port $p blocked" _sb_port_blocked $p; done; no_ "443 open" _sb_port_blocked 443
sum=$(md5sum < "$CFG"); _sb_apply_all >/tmp/o 2>&1; is "second run changes nothing" "$(md5sum < "$CFG")" "$sum"; has "says so" "$(cat /tmp/o)" "already set"

section "real traffic"
python3 -m http.server 8099 --bind 127.0.0.1 &>/dev/null & web=$!; sleep 0.7
no_ "private IP refused" curl -s -m 4 --socks5 127.0.0.1:1081 http://127.0.0.1:8099/ -o /dev/null
no_ "name to private IP refused" curl -s -m 4 --socks5-hostname 127.0.0.1:1081 http://localhost:8099/ -o /dev/null
_sb_toggle x _sb_private_blocked private &>/dev/null; no_ "unblocked" _sb_private_blocked
yes_ "reachable after unblocking" curl -s -m 4 --socks5 127.0.0.1:1081 http://127.0.0.1:8099/ -o /dev/null
kill $web
for w in ports torrent ads; do _sb_begin; _sb_remove $w; _sb_commit x &>/dev/null; is "remove $w" $? 0; done
no_ "smtp open" _sb_smtp_blocked; no_ "torrent open" _sb_torrent_blocked; no_ "ads open" _sb_ads_blocked
is "only sniff, resolve and the user's rules left" "$(j '[.route.rules[] | .action // "route"] | join(",")')" "sniff,resolve,route,route"

section "rules that do not really block"
cfg <<< '{"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"network":["tcp","udp"],"outbound":"d"},{"ip_is_private":true,"action":"reject"}]}}'
no_ "behind a catch-all" _sb_private_blocked
cfg <<< '{"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"port":25,"auth_user":["x"],"action":"reject"},{"port":465,"network":"udp","action":"reject"},{"port":"25x","domain":"port25.example","outbound":"d"},{"type":"logical","mode":"and","rules":[{"port":25},{"domain":"a"}],"action":"reject"}]}}'
no_ "one user" _sb_port_blocked 25; no_ "UDP only" _sb_port_blocked 465
R() { cfg <<< "{\"inbounds\":[{\"type\":\"mixed\",\"tag\":\"in\",\"listen\":\"127.0.0.1\",\"listen_port\":1081}],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"d\"}],\"route\":{\"rules\":[$1]}}"; }
P='{"ip_is_private":true,"action":"reject"}'; N='{"ip_cidr":["100.64.0.0/10"],"action":"reject"}'; S='{"action":"sniff"}'; L='{"action":"resolve"}'; T='{"protocol":"bittorrent","action":"reject"}'
R "$L,{\"ip_is_private\":true,\"outbound\":\"d\"},$P"; no_ "private allowed before" _sb_private_blocked
R "$L,{\"port_range\":[\"0:65535\"],\"outbound\":\"d\"},$P"; no_ "all ports allowed before" _sb_private_blocked
R "$L,{\"ip_cidr\":[\"10.0.0.5/32\"],\"outbound\":\"d\"},$P,$N,{\"port\":443,\"outbound\":\"d\"}"; yes_ "one exception is fine" _sb_private_safe; has "but is shown" "$(singbox_findings)" "opens private addresses for clients: 10.0.0.5/32"
for r in '"port":[443]' '"inbound":["in"],"port_range":["1:65535"]' '"domain_suffix":["a.b"]' '"network":"tcp"'; do
  R "$L,{$r,\"outbound\":\"d\"},$P,$N"; no_ "hole in front: $r" _sb_private_safe; _sb_toggle x _sb_private_safe private &>/dev/null; yes_ "fixed" _sb_private_safe; yes_ "valid" sing-box check -c "$CFG"; yes_ "rule of the user is still there" jq -e 'any(.route.rules[]; .outbound == "d")' "$CFG"
done
R "$L,{\"auth_user\":[\"me\"],\"outbound\":\"d\"},$P,$N"; yes_ "rule for one user is the admin's decision" _sb_private_safe
R "$L,$P"; no_ "100.64.0.0/10 is not in ip_is_private" _sb_private_safe
R "$P,$L"; no_ "lookup behind the block" _sb_private_safe; R "{\"domain_suffix\":[\"x.y\"],\"action\":\"resolve\"},$P"; no_ "lookup for some names only" _sb_private_safe
_sb_toggle x _sb_private_safe private &>/dev/null; yes_ "fixed" _sb_private_safe; yes_ "valid" sing-box check -c "$CFG"
R "$T,$S"; no_ "sniffing behind the block" _sb_sniffs; R "{\"port\":443,\"action\":\"sniff\"},$T"; no_ "sniffing for one port only" _sb_sniffs; R "{\"action\":\"sniff\",\"sniffer\":[\"http\",\"tls\"]},$T"; no_ "sniffer without BitTorrent" _sb_sniffs
_sb_begin; _sb_add_torrent; _sb_commit x &>/dev/null; yes_ "fixed" _sb_sniffs
cfg <<< '{"outbounds":[{"type":"direct","tag":"d"},],"route":{"rules":[{"port":25,"action":"reject",},]},}'; yes_ "trailing commas are read" _sb_port_blocked 25
cfg <<< '{"outbounds":[{"type":"direct","tag":"d"},{"type":"block","tag":"b"}],"route":{"rules":[{"port_range":["20:30"],"outbound":"b"},{"ip_cidr":["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","127.0.0.0/8"],"outbound":"b"}]}}'
yes_ "old block outbound, range" _sb_port_blocked 25; yes_ "CIDRs" _sb_private_blocked

section "odd configs"
cfg <<< '{}'; _sb_apply_all &>/dev/null; is "apply on {}" $? 0; yes_ "valid" sing-box check -c "$CFG"
cfg <<< '{"route": [,}'; sum=$(md5sum < "$CFG"); no_ "broken JSON refused" _sb_apply_all; is "untouched" "$(md5sum < "$CFG")" "$sum"; is "score 0" "$(singbox_score)" 0
base; SB_RULESET=1; sum=$(md5sum < "$CFG")
export FORTIFY_DRY_RUN=1; _sb_apply_all >/tmp/o 2>&1; is "dry-run rc" $? 0; is "dry-run changes nothing" "$(md5sum < "$CFG")" "$sum"; has "shows rules" "$(cat /tmp/o)" ip_is_private; FORTIFY_DRY_RUN=0

section "profiles, restore, rollback"
for p in paranoid public-share private-use reseller; do
  base; singbox_apply_profile "$FORTIFY_DIR/profiles/$p.conf" >/tmp/o 2>&1; is "profile $p" $? 0; yes_ "$p valid" sing-box check -c "$CFG"
done
base; _sb_apply_all &>/dev/null; printf '[xray]\nblock_private_ips=no\nblock_torrent=no\nblock_ads=no\nblock_ports=smtp\n' > /tmp/off.conf
singbox_apply_profile /tmp/off.conf &>/dev/null; is "profile with no" $? 0; no_ "private" _sb_private_blocked; no_ "torrent" _sb_torrent_blocked; no_ "ads" _sb_ads_blocked; yes_ "smtp stays" _sb_smtp_blocked
base; sum=$(md5sum < "$CFG"); _sb_apply_all &>/dev/null; backup_restore "$(basename "$BACKUP_LAST_DIR")" &>/dev/null; is "restore" $? 0; is "same file" "$(md5sum < "$CFG")" "$sum"; yes_ "running" systemctl is-active sing-box
mkdir -p /etc/systemd/system/sing-box.service.d
printf '[Service]\nExecStartPre=/bin/sh -c "! grep -q ip_is_private %s"\n' $CFG > /etc/systemd/system/sing-box.service.d/zz.conf; systemctl daemon-reload
no_ "failure reported" _sb_apply_all; is "old config is back" "$(md5sum < "$CFG")" "$sum"; yes_ "running again" systemctl is-active sing-box
rm /etc/systemd/system/sing-box.service.d/zz.conf; systemctl daemon-reload

section "directory with several files"
echo '{"route":{"rules":[{"port":25,"action":"reject"}]}}' > /etc/sing-box/b.json; singbox_detect
is "confdir" "$SB_SPLIT" /etc/sing-box; yes_ "rules of all files" _sb_port_blocked 25; no_ "read only" _sb_begin
mkdir -p /tmp/two; mv /etc/sing-box/b.json /tmp/two/b.json; echo '{"inbounds":[]}' > /tmp/two/a.json; systemctl stop sing-box
(cd /tmp/two && exec -a sing-box sing-box run -c a.json -c b.json &>/dev/null) & sleep 1; singbox_detect; yes_ "several -c" _sb_port_blocked 25; no_ "read only" _sb_begin; pkill -x sing-box; sleep 0.5
(cd /tmp/two && exec -a sing-box sing-box run -c b.json &>/dev/null) & sleep 1; singbox_detect; is "relative path" "$SB_CONFIG" /tmp/two/b.json
_sb_begin; _sb_add_ports database; _sb_commit x >/tmp/o 2>&1; is "not started by a service: reported" $? 1; has "says what to do" "$(cat /tmp/o)" "Restart sing-box yourself"; pkill -x sing-box
summary
