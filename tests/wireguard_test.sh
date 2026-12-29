#!/usr/bin/env bash
# WireGuard module with real interfaces and a real client in a network namespace.  Sandbox only!
source "$(dirname "$0")/lib/common.sh"
require_sandbox
load_fortify
detect_os
set +e +u +o pipefail
tui_confirm() { return 0; }
tui_prompt() { echo "$2"; }
_server_ip() { echo 203.0.113.9; }
has_cmd wg || { echo "wireguard-tools is not installed"; exit 2; }
FORTIFY_BACKUP_DIR=$(mktemp -d)
wg-quick down wg0 &>/dev/null; rm -rf /etc/wireguard; mkdir -p /etc/wireguard; chmod 700 /etc/wireguard
P1=$(wg genkey); K1=$(wg pubkey <<< "$P1"); K2=$(wg genkey | wg pubkey); K3=$(wg genkey | wg pubkey); KU=$(wg genkey | wg pubkey)
SP=$(wg genkey); SK=$(wg pubkey <<< "$SP")
conf() { cat > /etc/wireguard/wg0.conf; chmod "${1:-600}" /etc/wireguard/wg0.conf; wireguard_detect; }
base() { conf "$@" <<J
[interface]
privatekey=$SP # key
 Address = 10.66.66.1/24
ListenPort	=	51820

[Peer]
PublicKey = $K1
AllowedIPs = 10.66.66.2/32
[ peer ]
# PresharedKey = not active
 publickey=$K2 # phone
allowedips = 10.66.66.3/32, 10.9.0.0/16

[Peer]
AllowedIPs = 10.66.66.4/32
PresharedKey = $(wg genpsk)
PublicKey = $K3
J
}

section "parsing"
base 644
is "interfaces" "${WG_INTERFACES[*]}" wg0
is "peers" "$(_wg_peers wg0 | cut -d' ' -f1 | paste -sd,)" "$K1,$K2,$K3"
is "psk" "$(_wg_peers wg0 | cut -d' ' -f2 | paste -sd,)" "no,no,yes"
is "missing" "$(_wg_count_missing_psk wg0)" 2
is "port while down" "$(_wg_port wg0)" 51820
is "free ip" "$(_wg_free_ip wg0)" 10.66.66.5
has "open file is critical" "$(wireguard_findings)" "CRITICAL:/etc/wireguard/wg0.conf"
_wg_fix_permissions >/dev/null; is "fixed" "$(stat -c %a /etc/wireguard/wg0.conf)" 600; hasnt "no critical" "$(wireguard_findings)" CRITICAL

section "real tunnel"
wg-quick up wg0 &>/tmp/up || { skip "cannot create a WireGuard interface here: $(tail -1 /tmp/up)"; }
if _wg_is_up wg0; then
  ip netns add cl; ip link add v0 type veth peer name v1; ip link set v1 netns cl; ip addr add 192.0.2.1/24 dev v0; ip link set v0 up
  ip -n cl addr add 192.0.2.2/24 dev v1; ip -n cl link set v1 up; ip -n cl link set lo up
  ip netns exec cl ip link add wgc type wireguard; ip -n cl addr add 10.66.66.2/24 dev wgc
  ip netns exec cl wg set wgc private-key <(echo "$P1") peer "$SK" endpoint 192.0.2.1:51820 allowed-ips 10.66.66.0/24; ip -n cl link set wgc up
  yes_ "tunnel works" ip netns exec cl ping -c1 -W3 10.66.66.1
fi
_wg_enforce_psk >/tmp/o 2>&1; is "enforce rc" $? 0
is "all have a PSK" "$(_wg_count_missing_psk wg0)" 0
is "config still valid, right peers" "$(_wg_peers wg0 | cut -d' ' -f1 | paste -sd,)" "$K1,$K2,$K3"
f=$(ls /etc/wireguard/fortify-psks-wg0-*.txt); is "key file mode" "$(stat -c %a "$f")" 600; is "keys in the file" "$(grep -c '^PresharedKey' "$f")" 2
hasnt "keys not on screen" "$(cat /tmp/o)" "$(sed -n 's/^PresharedKey = //p' "$f" | head -1)"
psk=$(awk -v k="$K1" '$2 == k { getline; print $3 }' "$f")
if _wg_is_up wg0; then
  is "live key of peer 1 = file" "$(wg show wg0 preshared-keys | awk -v k="$K1" '$1 == k { print $2 }')" "$psk"
  ip netns exec cl wg set wgc peer "$SK" remove
  ip netns exec cl wg set wgc peer "$SK" endpoint 192.0.2.1:51820 allowed-ips 10.66.66.0/24
  no_ "client without the key is refused" ip netns exec cl ping -c1 -W3 10.66.66.1
  ip netns exec cl wg set wgc peer "$SK" preshared-key <(echo "$psk")
  yes_ "client with the key works" ip netns exec cl ping -c2 -W6 10.66.66.1
fi
_wg_enforce_psk >/tmp/o 2>&1; has "second run: nothing to do" "$(cat /tmp/o)" "nothing to do"

section "peers that are only in memory, rollback"
if _wg_is_up wg0; then
  KM=$(wg genkey | wg pubkey); wg set wg0 peer "$KM" allowed-ips 10.66.66.5/32; sum=$(md5sum < /etc/wireguard/wg0.conf)
  is "listed" "$(_wg_peers wg0 | awk '$3 == "memory" { print $1 }')" "$KM"; is "its address is taken" "$(_wg_free_ip wg0)" 10.66.66.6
  has "no PSK: reported" "$(wireguard_findings)" memory
  wg() { [[ "$1" == set ]] && return 1; command wg "$@"; }; no_ "failure reported" _wg_add_client wg0 broken; unset -f wg
  is "old config is back" "$(md5sum < /etc/wireguard/wg0.conf)" "$sum"; no_ "no client file" test -e /etc/wireguard/clients/wg0-broken.conf
  _wg_add_client wg0 tmp1 &>/dev/null; is "address of the new one" "$(_wg_peers wg0 | awk '$3 == "client"' | tail -1 | cut -d' ' -f4)" 10.66.66.6/32
  yes_ "memory peer is still connected" grep -qF "$KM" <<< "$(wg show wg0 peers)"; wg set wg0 peer "$KM" remove
fi
section "add a client"
_wg_add_client wg0 phone >/tmp/o 2>&1; is "rc" $? 0
c=/etc/wireguard/clients/wg0-phone.conf
is "mode" "$(stat -c %a $c)" 600; has "address" "$(cat $c)" "Address = 10.66.66.5/32"; has "endpoint" "$(cat $c)" "Endpoint = 203.0.113.9:51820"; has "server key" "$(cat $c)" "PublicKey = $SK"
is "server knows it" "$(_wg_peers wg0 | tail -1 | cut -d' ' -f1)" "$(sed -n 's/^PrivateKey = //p' $c | wg pubkey)"
no_ "same name refused" _wg_add_client wg0 phone; no_ "bad name refused" _wg_add_client wg0 'a/../b'
if _wg_is_up wg0; then
  ip netns exec cl ip link del wgc; sed -e '/^DNS/d;/^PersistentKeep/d' -e 's/203.0.113.9/192.0.2.1/;s#0.0.0.0/0, ::/0#10.66.66.0/24#' $c > /tmp/wgx.conf; chmod 600 /tmp/wgx.conf
  ip netns exec cl wg-quick up /tmp/wgx.conf &>/tmp/up; yes_ "client config connects" ip netns exec cl ping -c1 -W4 10.66.66.1
  ip netns exec cl wg-quick down /tmp/wgx.conf &>/dev/null
fi

section "SaveConfig, own connection, upstream, restore"
wg-quick down wg0 &>/dev/null
conf <<< "[Interface]
PrivateKey = $SP
Address = 10.66.66.1/24
ListenPort = 51820
SaveConfig = true
[Peer]
PublicKey = $K1
AllowedIPs = 10.66.66.2/32"
if wg-quick up wg0 &>/dev/null; then
  wg set wg0 peer "$K2" allowed-ips 10.66.66.3/32; _wg_enforce_psk &>/dev/null
  wg-quick down wg0 &>/dev/null; is "SaveConfig: both peers keep a PSK" "$(_wg_peers wg0 | cut -d' ' -f2 | paste -sd,)" "yes,yes"
fi
base; _admin_ips() { echo 10.66.66.2; }; _wg_enforce_psk >/tmp/o 2>&1; has "own peer skipped" "$(cat /tmp/o)" "your own connection"; is "only the other one changed" "$(_wg_count_missing_psk wg0)" 1
conf <<< "[Interface]
PrivateKey = $SP
[Peer]
PublicKey = $KU
Endpoint = engage.example.com:2408
AllowedIPs = 0.0.0.0/0, ::/0"
is "upstream VPN needs no PSK" "$(_wg_count_missing_psk wg0)" 0; is "score" "$(wireguard_score)" 100
base; sum=$(md5sum < /etc/wireguard/wg0.conf); _admin_ips() { :; }
FORTIFY_DRY_RUN=1; _wg_enforce_psk &>/dev/null; _wg_add_client wg0 dry &>/dev/null; is "dry-run" "$(md5sum < /etc/wireguard/wg0.conf)" "$sum"; FORTIFY_DRY_RUN=0
_wg_enforce_psk &>/dev/null; backup_restore "$(basename "$BACKUP_LAST_DIR")" &>/dev/null; is "restore" "$(md5sum < /etc/wireguard/wg0.conf)" "$sum"
yes_ "peer audit runs" _wg_peer_audit
ip netns del cl &>/dev/null
summary
