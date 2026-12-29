#!/usr/bin/env bash
# Deployers: real downloads, real services, real client connections.  Fresh sandbox only!
# Usage: deploy_test.sh xray|singbox|hysteria|keep|wireguard|3xui|marzban|openvpn   (keep: needs sing-box and Hysteria installed)
source "$(dirname "$0")/lib/common.sh"
require_sandbox
load_fortify
utils_init
fw_detect_backend
set +e +u +o pipefail
MENU=0; declare -A ANSWER=()
tui_menu() { MENU_RESULT=$MENU; MENU=0; return 0; }
tui_confirm() { return 0; }
tui_prompt() { local k; for k in "${!ANSWER[@]}"; do [[ "$1" == *"$k"* ]] && { echo "${ANSWER[$k]}"; return; }; done; echo "${2:-}"; }
_server_ip() { echo 127.0.0.1; }
web() { python3 -m http.server 8099 --bind 0.0.0.0 &>/dev/null & WEB=$!; }
ip_self=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')

case "${1:-}" in
xray)
    MENU=2
    deploy_xray >/tmp/o 2>&1; rc=$?; is "rc" $rc 0; [[ $rc -eq 0 ]] || cat /tmp/o
    yes_ "running" systemctl is-active xray; yes_ "enabled" systemctl is-enabled xray
    C=/usr/local/etc/xray/config.json; is "mode" "$(stat -c %a $C)" 640
    _deploy_load xray; is "hardened" "$(xray_score)" 95
    link=$(grep -o 'vless://.*' /tmp/o); has "link" "$link" "security=reality"
    id=${link#vless://}; id=${id%%@*}; q=${link#*\?}; q=${q%%#*}; for kv in ${q//&/ }; do declare "L_${kv%%=*}=${kv#*=}"; done
    jq -n --arg id "$id" --arg sni "$L_sni" --arg pbk "$L_pbk" --arg sid "$L_sid" '{log:{loglevel:"warning"},inbounds:[{port:1099,listen:"127.0.0.1",protocol:"socks",settings:{udp:true}}],outbounds:[{protocol:"vless",settings:{address:"127.0.0.1",port:443,id:$id,encryption:"none",flow:"xtls-rprx-vision"},streamSettings:{network:"tcp",security:"reality",realitySettings:{serverName:$sni,fingerprint:"chrome",publicKey:$pbk,shortId:$sid}}}]}' > /tmp/cl.json
    xray run -c /tmp/cl.json &>/tmp/cl.log & cl=$!; sleep 2
    yes_ "client reaches the internet" curl -fsS -m 12 --socks5-hostname 127.0.0.1:1099 https://www.cloudflare.com/cdn-cgi/trace -o /dev/null; [[ $FAIL -eq 0 ]] || tail -3 /tmp/cl.log
    no_ "client does not reach private IPs" curl -s -m 5 --socks5-hostname 127.0.0.1:1099 "http://${ip_self}:22/" -o /dev/null
    kill $cl
    MENU=2; sum=$(md5sum < $C); yes_ "second run" deploy_xray; is "keeps the config" "$(md5sum < $C)" "$sum" ;;
singbox)
    deploy_singbox >/tmp/o 2>&1; rc=$?; is "rc" $rc 0; [[ $rc -eq 0 ]] || cat /tmp/o
    yes_ "running" systemctl is-active sing-box; is "user" "$(ps -o user= -C sing-box | tr -d ' ')" sing-box; is "mode" "$(stat -c %a /etc/sing-box/config.json)" 640
    _deploy_load singbox; is "hardened" "$(singbox_score)" 100
    link=$(grep -o 'vless://.*' /tmp/o); id=${link#vless://}; id=${id%%@*}; q=${link#*\?}; q=${q%%#*}; for kv in ${q//&/ }; do declare "L_${kv%%=*}=${kv#*=}"; done
    jq -n --arg id "$id" --arg sni "$L_sni" --arg pbk "$L_pbk" --arg sid "$L_sid" '{inbounds:[{type:"mixed",listen:"127.0.0.1",listen_port:1099}],outbounds:[{type:"vless",server:"127.0.0.1",server_port:443,uuid:$id,flow:"xtls-rprx-vision",tls:{enabled:true,server_name:$sni,utls:{enabled:true,fingerprint:"chrome"},reality:{enabled:true,public_key:$pbk,short_id:$sid}}}]}' > /tmp/cl.json
    sing-box run -c /tmp/cl.json &>/tmp/cl.log & cl=$!; sleep 2
    yes_ "client reaches the internet" curl -fsS -m 12 --socks5-hostname 127.0.0.1:1099 https://www.cloudflare.com/cdn-cgi/trace -o /dev/null; [[ $FAIL -eq 0 ]] || tail -3 /tmp/cl.log
    no_ "client does not reach private IPs" curl -s -m 5 --socks5-hostname 127.0.0.1:1099 "http://${ip_self}:22/" -o /dev/null; kill $cl ;;
hysteria)
    ANSWER["Password"]='p@ss%w=rd+1:x,y'
    deploy_hysteria >/tmp/o 2>&1; rc=$?; is "rc" $rc 0; [[ $rc -eq 0 ]] || cat /tmp/o
    yes_ "running" systemctl is-active hysteria-server; is "mode" "$(stat -c %a /etc/hysteria/config.yaml)" 640
    link=$(grep -o 'hysteria2://.*' /tmp/o)
    printf 'server: "%s"\nsocks5:\n  listen: 127.0.0.1:1099\n' "${link%#*}" > /tmp/cl.yaml
    hysteria client -c /tmp/cl.yaml &>/tmp/cl.log & cl=$!; sleep 2; web
    yes_ "client reaches the internet" curl -fsS -m 12 --socks5-hostname 127.0.0.1:1099 https://www.cloudflare.com/cdn-cgi/trace -o /dev/null; [[ $FAIL -eq 0 ]] || tail -3 /tmp/cl.log
    no_ "client does not reach private IPs" curl -s -m 5 --socks5-hostname 127.0.0.1:1099 "http://${ip_self}:8099/" -o /dev/null; kill $cl $WEB
    _deploy_load hysteria; yes_ "score" test "$(hysteria_score)" -ge 80; yes_ "second run keeps the config" deploy_hysteria ;;
keep)
    # The setup of the user: own unit, own user, own place for the config
    systemctl disable --now sing-box hysteria-server &>/dev/null
    U=$(systemctl show -p FragmentPath --value sing-box); [[ -n "$U" ]] || U=/etc/systemd/system/sing-box.service
    mv "$(command -v sing-box)" /usr/bin/sing-box 2>/dev/null; hash -r; mkdir -p /srv/sb
    echo '{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":1081}],"outbounds":[{"type":"direct","tag":"d"}]}' > /srv/sb/own.json; chmod 600 /srv/sb/own.json
    printf '[Service]\nExecStart=/usr/bin/sing-box run -c /srv/sb/own.json\n[Install]\nWantedBy=multi-user.target\n' > "$U"; systemctl daemon-reload; sum=$(md5sum < "$U")
    deploy_singbox >/tmp/o 2>&1; rc=$?; is "sing-box rc" $rc 0; [[ $rc -eq 0 ]] || cat /tmp/o
    is "unit kept" "$(md5sum < "$U")" "$sum"; yes_ "running" systemctl is-active sing-box; is "still root" "$(ps -o user= -C sing-box | tr -d ' ')" root; no_ "no second binary" test -e /usr/local/bin/sing-box
    is "own inbound kept" "$(jq -c '[.inbounds[].listen_port]' /srv/sb/own.json)" "[1081]"; yes_ "hardened" _sb_smtp_blocked; hasnt "no link from another server" "$(cat /tmp/o)" "vless://"
    # The binary is ours, the config is not accepted by the new version: nothing may break
    systemctl stop sing-box; mv /usr/bin/sing-box /usr/local/bin/sing-box; hash -r; sed -i 's#/usr/bin/#/usr/local/bin/#' "$U"; systemctl daemon-reload; echo '{"nonsense":1}' > /srv/sb/own.json; sum=$(md5sum < /usr/local/bin/sing-box)
    no_ "bad config is reported" deploy_singbox; is "binary stays" "$(md5sum < /usr/local/bin/sing-box)" "$sum"; is "config stays" "$(cat /srv/sb/own.json)" '{"nonsense":1}'
    # Hysteria: the example domain in a comment is not the example config
    C=/etc/hysteria/config.yaml; mkdir -p /etc/hysteria; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /etc/hysteria/k.pem -out /etc/hysteria/c.pem -days 100 -subj /CN=t.test &>/dev/null; chmod 644 /etc/hysteria/*.pem
    printf '# was: your.domain.net\nlisten: :8443\ntls:\n  cert: /etc/hysteria/c.pem\n  key: /etc/hysteria/k.pem\nauth:\n  type: password\n  password: my-own-password\n' > $C; chmod 644 $C; sum=$(md5sum < $C)
    deploy_hysteria >/tmp/o 2>&1; rc=$?; is "hysteria rc" $rc 0; [[ $rc -eq 0 ]] || cat /tmp/o; is "own config kept" "$(md5sum < $C)" "$sum"
    systemctl stop hysteria-server; printf 'acme:\n  domains:\n    - your.domain.net\n  email: me@my.org\n' > $C; deploy_hysteria >/tmp/o 2>&1; is "example config is replaced" $? 0; yes_ "running" systemctl is-active hysteria-server
    yes_ "with a backup of it" grep -rq 'me@my.org' "$FORTIFY_BACKUP_DIR" ;;
wireguard)
    ANSWER["Address of the server in"]=10.66.66.0/24
    deploy_wireguard >/tmp/o 2>&1; rc=$?; is "rc" $rc 0; [[ $rc -eq 0 ]] || { cat /tmp/o; summary; exit 1; }
    yes_ "running" systemctl is-active wg-quick@wg0; has "server address" "$(cat /etc/wireguard/wg0.conf)" "Address = 10.66.66.1/24"
    no_ "does not overwrite" deploy_wireguard
    ip netns add cl; ip link add v0 type veth peer name v1 netns cl; ip addr add 192.0.2.1/24 dev v0; ip link set v0 up; ip -n cl addr add 192.0.2.2/24 dev v1; ip -n cl link set v1 up; ip -n cl link set lo up
    sed -e '/^DNS/d' -e 's/127.0.0.1:/192.0.2.1:/;s#0.0.0.0/0, ::/0#10.66.66.0/24, 1.1.1.1/32#' /etc/wireguard/clients/wg0-client1.conf > /tmp/wgx.conf; chmod 600 /tmp/wgx.conf
    ip netns exec cl wg-quick up /tmp/wgx.conf &>/tmp/up || cat /tmp/up
    yes_ "client reaches the server" ip netns exec cl ping -c1 -W4 10.66.66.1
    yes_ "client reaches the internet (NAT)" ip netns exec cl curl -sk -m 10 https://1.1.1.1/cdn-cgi/trace -o /dev/null
    systemctl stop wg-quick@wg0; no_ "NAT rule removed on stop" sh -c "firewall-cmd --state 2>/dev/null && exit 1; iptables-save 2>/dev/null | grep 10.66.66; nft list ruleset | grep 10.66.66"
    systemctl start wg-quick@wg0; yes_ "starts again" systemctl is-active wg-quick@wg0; ip netns del cl ;;
3xui)
    MENU=0; ANSWER["Panel password"]='Str0ng.pass_word'; ANSWER["Panel username"]=sam.admin
    deploy_xray >/tmp/o 2>&1; rc=$?; is "rc" $rc 0; [[ $rc -eq 0 ]] || cat /tmp/o
    yes_ "running" systemctl is-active x-ui; url=$(grep -o 'http://127.0.0.1:.*' /tmp/o)
    yes_ "panel answers on the shown URL" curl -fsS -m 8 -o /dev/null "$url"
    curl -s -m 8 -c /tmp/ck -o /tmp/pg "$url"; tok=$(grep -oE 'csrf[^>]*content="[^"]+' /tmp/pg | sed 's/.*"//')
    r=$(curl -s -m 8 -b /tmp/ck -H "X-CSRF-Token: $tok" --data-urlencode username=sam.admin --data-urlencode password='Str0ng.pass_word' "${url}login"); has "login works" "$r" '"success":true'
    r=$(curl -s -m 8 -b /tmp/ck -H "X-CSRF-Token: $tok" --data-urlencode username=sam.admin --data-urlencode password=wrong "${url}login"); hasnt "wrong password refused" "$r" '"success":true'
    _deploy_load xray; yes_ "hardened" _xray_ports_blocked 25,465,587 ;;
marzban)
    MENU=1; ANSWER["Admin password"]='Str0ng.pass_word'; ANSWER["Admin username"]=sam.admin
    deploy_xray >/tmp/o 2>&1; rc=$?; is "rc" $rc 0; [[ $rc -eq 0 ]] || { cat /tmp/o; summary; exit 1; }
    is "no installer left running" "$(pgrep -fc 'install.sh install')" 0; is "mode" "$(stat -c %a /opt/marzban/.env)" 600
    r=$(curl -s -m 8 -d "username=sam.admin&password=Str0ng.pass_word" http://127.0.0.1:8000/api/admin/token); has "login works" "$r" access_token
    r=$(curl -s -m 8 -d "username=sam.admin&password=wrong" http://127.0.0.1:8000/api/admin/token); hasnt "wrong password refused" "$r" access_token
    _deploy_load xray; yes_ "hardened" _xray_ports_blocked 25,465,587; has "seen" "$(xray_info)" Marzban ;;
openvpn)
    # The installer asks its questions on the terminal: press Enter for each
    python3 - "$ROOT" <<'P' >/tmp/o 2>&1
import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0: os.execvp("bash", ["bash", "-c", 'source "$0/tests/lib/common.sh"; load_fortify; utils_init; tui_confirm() { return 0; }; deploy_openvpn', sys.argv[1]])
last = time.time(); end = last + 400
while time.time() < end:
    if select.select([fd], [], [], 1)[0]:
        try: d = os.read(fd, 65536)
        except OSError: break
        if not d: break
        sys.stdout.write(d.decode("utf-8", "replace")); sys.stdout.flush(); last = time.time(); tail = d.decode("utf-8", "replace").rstrip()
        if tail.endswith((":", "?")) or "]:" in tail[-60:]: time.sleep(.2); os.write(fd, b"client1\r" if "lient name" in tail else b"\r")
    elif time.time() - last > 25: os.write(fd, b"\r"); last = time.time()
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
P
    rc=$?; is "rc" $rc 0; [[ $rc -eq 0 ]] || tail -30 /tmp/o
    _deploy_load openvpn; yes_ "running" test -n "$OVPN_PID"; _ovpn_isolate &>/dev/null; yes_ "clients isolated" _ovpn_isolated; yes_ "score $(openvpn_score)" test "$(openvpn_score)" -ge 80
    cl=$(ls /root/*.ovpn /home/*/*.ovpn 2>/dev/null | head -1); yes_ "client file" test -s "$cl"
    ip netns add cl; ip link add v0 type veth peer name v1 netns cl; ip addr add 192.0.2.1/24 dev v0; ip link set v0 up; ip -n cl addr add 192.0.2.2/24 dev v1; ip -n cl link set v1 up; ip -n cl link set lo up
    sed -E '/block-outside-dns|setenv opt/d; s/^remote [^ ]+/remote 192.0.2.1/' "$cl" > /tmp/cl.ovpn
    ip netns exec cl openvpn --config /tmp/cl.ovpn --daemon --log /tmp/cl.log --writepid /tmp/cl.pid; for i in $(seq 20); do grep -q "Initialization Sequence Completed" /tmp/cl.log && break; sleep .5; done
    yes_ "client connects" grep "Initialization Sequence Completed" /tmp/cl.log; yes_ "client reaches the internet" ip netns exec cl curl -sk -m 10 https://1.1.1.1/cdn-cgi/trace -o /dev/null
    kill "$(cat /tmp/cl.pid)"; ip netns del cl ;;
*) echo "Which one? xray singbox hysteria keep wireguard 3xui marzban openvpn"; exit 2 ;;
esac
summary
