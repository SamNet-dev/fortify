#!/usr/bin/env bash
# OpenVPN module with a real server and client.  Sandbox only!
source "$(dirname "$0")/lib/common.sh"
require_sandbox
load_fortify
detect_os
set +e +u +o pipefail
tui_confirm() { return 0; }
tui_prompt() { echo "$2"; }
has_cmd openvpn || { echo "OpenVPN is not installed"; exit 2; }
FORTIFY_BACKUP_DIR=$(mktemp -d)
[[ -e /dev/net/tun ]] || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200; }
D=/etc/openvpn/server; mkdir -p $D; cd $D
if [[ ! -f ca.crt ]]; then
  export EASYRSA_BATCH=1 EASYRSA_PKI=$D/pki EASYRSA_ALGO=ec; e=/usr/share/easy-rsa/easyrsa
  { $e init-pki && $e build-ca nopass && $e build-server-full srv nopass && $e build-client-full cl nopass; } &>/tmp/pki || { echo "easy-rsa failed"; tail /tmp/pki; exit 2; }
  cp pki/ca.crt pki/issued/srv.crt pki/private/srv.key pki/issued/cl.crt pki/private/cl.key .
fi
[[ -f ta.key ]] || openvpn --genkey secret ta.key 2>/dev/null || openvpn --genkey --secret ta.key
C=$D/server.conf
base() { { cat <<J
# port 9999
port 1195
proto udp4
dev tun
ca ca.crt
cert srv.crt
key srv.key
dh none
topology subnet
server 10.77.0.0 255.255.255.0
keepalive 10 60
;client-to-client
client-to-client
duplicate-cn
auth SHA512
cipher BF-CBC
data-ciphers AES-256-GCM:BF-CBC
providers legacy default
push "redirect-gateway def1"
<tls-auth>
$(cat ta.key)
</tls-auth>
key-direction 0
J
printf 'verb 3'; } > $C; openvpn_detect; }
cl() { # connect a client: cl <extra options>
  rm -f /tmp/cl.log; timeout 12 openvpn --client --dev tun9 --proto udp4 --remote 127.0.0.1 1195 --nobind --ca ca.crt --cert cl.crt --key cl.key --route-nopull --auth SHA512 --log /tmp/cl.log "$@" & local p=$! i
  for i in $(seq 40); do grep -q 'Initialization Sequence Completed' /tmp/cl.log 2>/dev/null && { kill $p; wait $p 2>/dev/null; return 0; }; sleep 0.25; done
  kill $p; wait $p 2>/dev/null; return 1; }
base; systemctl restart openvpn-server@server; sleep 1; openvpn_detect

section "detection and parsing"
is "config" "$OVPN_SERVER_CONF" $C; is "service" "$OVPN_SERVICE" "openvpn-server@server.service"; yes_ "running" test -n "$OVPN_PID"
is "port, not the comment" "$(_ovpn_value port)" 1195; is "inline tls-auth" "$(_ovpn_tls_mode)" tls-auth; is "cipher class" "$(_ovpn_cipher_class)" weak
is "score" "$(openvpn_score)" 40
has "dns leak found" "$(openvpn_findings)" "DNS leak"
hasnt "no key in the view" "$(_ovpn_view_config)" "$(sed -n 5p ta.key)"
yes_ "client connects before" cl --tls-auth ta.key 1

section "changes"
_ovpn_enable_tls_crypt >/tmp/o 2>&1; is "tls-crypt rc" $? 0; is "mode" "$(_ovpn_tls_mode)" tls-crypt
yes_ "server runs" systemctl is-active openvpn-server@server
hasnt "old inline block gone" "$(cat $C)" "OpenVPN Static key"; yes_ "verb still there" _ovpn_has verb; hasnt "key-direction gone" "$(cat $C)" "key-direction"
is "key mode" "$(stat -c %a $D/fortify-tls-crypt.key)" 600
yes_ "client with the new key" cl --tls-crypt fortify-tls-crypt.key; no_ "client with the old key" cl --tls-auth ta.key 1
_ovpn_set_cipher &>/tmp/o; is "cipher rc" $? 0; is "class" "$(_ovpn_cipher_class)" strong; is "auth untouched" "$(_ovpn_value auth)" SHA512
is "2.5 also uses cipher" "$(OVPN_SERVER_CONF=/tmp/c25; printf "data-ciphers AES-256-GCM\ncipher BF-CBC\n" > /tmp/c25; OVPN_VERSION=2.5.9 _ovpn_ciphers | paste -sd,)" "AES-256-GCM,BF-CBC"; is "network" "$(_ovpn_nets)" 10.77.0.0/24
is "network with nopool" "$(printf 'server 10.8.0.0 255.255.255.0 nopool\n' > /tmp/np; OVPN_SERVER_CONF=/tmp/np; _ovpn_conf_nets)" 10.8.0.0/24
_ovpn_isolate >/tmp/o 2>&1; is "isolate rc" $? 0; yes_ "isolated" _ovpn_isolated; _ovpn_turn_off duplicate-cn x &>/dev/null; no_ "c2c off" _ovpn_has client-to-client; no_ "dup off" _ovpn_has duplicate-cn
has "comments kept" "$(cat $C)" ";client-to-client"
_ovpn_push_dns &>/dev/null; _ovpn_push_dns &>/dev/null; is "DNS lines once" "$(grep -c 'dhcp-option DNS' $C)" 2; is "block-outside-dns once" "$(grep -c block-outside-dns $C)" 1
is "score" "$(openvpn_score)" 100
yes_ "client still connects" cl --tls-crypt fortify-tls-crypt.key
sum=$(md5sum < $C); for f in "_ovpn_enable_tls_crypt" "_ovpn_set_cipher" "_ovpn_turn_off duplicate-cn x"; do $f &>/dev/null; is "again: $f" "$?" 0; done; is "nothing changed" "$(md5sum < $C)" "$sum"

section "rollback, restore, dry-run"
_ovpn_begin; _ovpn_add "this-is-no-option 1"; no_ "bad option reported" _ovpn_commit x; is "old config back" "$(md5sum < $C)" "$sum"; yes_ "runs again" systemctl is-active openvpn-server@server
base; sum=$(md5sum < $C); FORTIFY_DRY_RUN=1; _ovpn_enable_tls_crypt &>/dev/null; _ovpn_set_cipher &>/dev/null; is "dry-run" "$(md5sum < $C)" "$sum"; FORTIFY_DRY_RUN=0
_ovpn_turn_off duplicate-cn x &>/dev/null; backup_restore "$(basename "$BACKUP_LAST_DIR")" &>/tmp/o; is "restore rc" $? 0; is "restored" "$(md5sum < $C)" "$sum"
systemctl stop openvpn-server@server; openvpn_detect; is "stopped: service from the path" "$OVPN_SERVICE" "openvpn-server@server"
printf 'client\nremote x 1194\n' > /etc/openvpn/a-client.conf; openvpn_detect; is "client config is not the server" "$OVPN_SERVER_CONF" $C
sed 's/$/\r/' $C > /tmp/crlf; cp /tmp/crlf $C; openvpn_detect; is "CRLF file" "$(_ovpn_value port)" 1195
_ovpn_turn_off duplicate-cn x &>/dev/null; no_ "CRLF: option removed" grep -q '^duplicate-cn' $C; _ovpn_enable_tls_crypt &>/dev/null; hasnt "CRLF: old key block removed" "$(cat $C)" "OpenVPN Static key"

section "two clients"
rm /etc/openvpn/a-client.conf; base; sed -i '/^client-to-client/d' $C; systemctl restart openvpn-server@server; sleep 1; openvpn_detect
echo 1 > /proc/sys/net/ipv4/ip_forward; _fw_delete_all &>/dev/null; n=1
for i in 1 2; do
  ip netns add c$i; ip link add v$i type veth peer name e$i; ip link set e$i netns c$i; ip addr add 192.0.$((i + 1)).1/24 dev v$i; ip link set v$i up
  ip -n c$i addr add 192.0.$((i + 1)).2/24 dev e$i; ip -n c$i link set e$i up; ip -n c$i link set lo up
  ip netns exec c$i openvpn --client --dev tun --proto udp4 --remote 192.0.$((i + 1)).1 1195 --nobind --ca ca.crt --cert cl.crt --key cl.key --route-nopull --auth SHA512 --tls-auth ta.key 1 --log /tmp/c$i.log --writepid /tmp/c$i.pid --daemon
done
for i in $(seq 40); do grep -q 'Initialization Sequence Completed' /tmp/c1.log && grep -q 'Initialization Sequence Completed' /tmp/c2.log && break; sleep 0.25; done
a2=$(ip -n c2 -4 -o addr show dev tun0 | awk '{print $4}' | cut -d/ -f1)
yes_ "client reaches client without the rule" ip netns exec c1 ping -c1 -W3 "$a2"; no_ "and Fortify knows" _ovpn_isolated; has "finding" "$(openvpn_findings)" "can reach each other"
_ovpn_isolate &>/tmp/o; is "isolate" $? 0
no_ "client cannot reach client" ip netns exec c1 ping -c1 -W2 "$a2"; yes_ "but the server" ip netns exec c1 ping -c1 -W3 10.77.0.1
sed 's/^port 1195/port 1196/; s/10\.77\.0\.0/10.78.0.0/' $C > $D/second.conf; systemctl start openvpn-server@second; sleep 1; openvpn_detect
is "both servers are seen" "${#OVPN_CONFS[@]}" 2; no_ "second server is not isolated yet" _ovpn_isolated; _ovpn_isolate &>/dev/null; yes_ "now it is" _ovpn_isolated
systemctl stop openvpn-server@second; rm $D/second.conf
kill $(cat /tmp/c1.pid /tmp/c2.pid); ip netns del c1; ip netns del c2; _fw_delete_all &>/dev/null
summary
