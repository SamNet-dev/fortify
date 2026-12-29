#!/usr/bin/env bash
# Sends real packets through the rules Fortify creates.
#   client netns ──(10.9.0.0/24, fd09::/64)── this host ──(10.8.0.0/24)── internet netns
# FW=nft|iptables selects the backend.
source "$(dirname "$0")/lib/common.sh"; require_sandbox
load_fortify; utils_init
FW="${FW:-nft}"

cleanup() { ip netns del cli 2>/dev/null; ip netns del net 2>/dev/null; pkill -f fw_test_srv 2>/dev/null; }
trap cleanup EXIT; cleanup
systemctl mask --now firewalld ufw &>/dev/null; systemctl stop firewalld ufw &>/dev/null; command -v ufw >/dev/null && ufw --force disable >/dev/null   # only our rules in this test
ip netns add cli; ip netns add net
ip link add v-cli type veth peer name eth0 netns cli; ip link add v-net type veth peer name eth0 netns net
ip addr add 10.9.0.1/24 dev v-cli; ip -6 addr add fd09::1/64 dev v-cli nodad; ip link set v-cli up
ip addr add 10.8.0.1/24 dev v-net; ip link set v-net up
ip -n cli addr add 10.9.0.2/24 dev eth0; ip -n cli addr add 10.9.0.3/24 dev eth0; ip -n cli -6 addr add fd09::2/64 dev eth0 nodad
ip -n net addr add 10.8.0.2/24 dev eth0
for n in cli net; do ip -n $n link set eth0 up; ip -n $n link set lo up; done
ip -n cli route add default via 10.9.0.1; ip -n net route add default via 10.8.0.1
ip route replace default via 10.8.0.2 dev v-net
sysctl -qw net.ipv4.ip_forward=1; sysctl -qw net.ipv4.conf.all.rp_filter=0
if [[ $FW == iptables ]]; then iptables -P FORWARD ACCEPT; fi

cat > /tmp/fw_test_srv.py <<'P'
import selectors,socket,sys
sel=selectors.DefaultSelector()
for p in map(int,sys.argv[1].split(',')):
    s=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0); s.bind(('::',p)); s.listen(512); sel.register(s,1,'l')
    u=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); u.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0); u.bind(('::',p)); sel.register(u,1,'u')
keep=[]
while True:
    for k,_ in sel.select():
        if k.data=='l': keep.append(k.fileobj.accept()[0])
        else:
            d,a=k.fileobj.recvfrom(99); k.fileobj.sendto(d,a)
P
cat > /tmp/fw_test_cli.py <<'P'
# cli.py tcp|udp|hold host port [count] [source]  → prints how many attempts got through
import socket,sys,time
mode,host,port=sys.argv[1],sys.argv[2],int(sys.argv[3]); n=int(sys.argv[4]) if len(sys.argv)>4 else 1
src=sys.argv[5] if len(sys.argv)>5 else None; fam=socket.AF_INET6 if ':' in host else socket.AF_INET; good=0; socks=[]
if mode=='udp':
    for i in range(n):
        s=socket.socket(fam,socket.SOCK_DGRAM); s.settimeout(.6 if n==1 else .05)
        try: s.sendto(b'x',(host,port)); s.recv(9); good+=1
        except OSError: pass
else:
    for i in range(n):
        s=socket.socket(fam); s.setblocking(False)
        if src: s.bind((src.split('#')[0],int((src+'#0').split('#')[1])));
        s.connect_ex((host,port)); socks.append(s)
    time.sleep(.7)
    for s in socks:
        try: s.getpeername(); good+=1
        except OSError: pass
print(good)
P
python3 /tmp/fw_test_srv.py 22,25,80,443,3000,7000 fw_test_srv 2>/dev/null & python3 /tmp/fw_test_srv.py 80,443,3000,7000,2525 fw_test_srv 2>/dev/null &
ip netns exec net python3 /tmp/fw_test_srv.py 25,465,587,443,6881,6885,6889,51413 fw_test_srv &
sleep 1
C()  { ip netns exec cli python3 /tmp/fw_test_cli.py "$@"; }   # from the client
S()  { python3 /tmp/fw_test_cli.py "$@"; }                       # from the server itself

fw_detect_backend 2>/dev/null; _fw_delete_all; FW_BACKEND=$FW
yes_ "init" fw_init_chains
yes_ "init twice" fw_init_chains
is "init adds exactly 3 input rules" "$(_fw_load in; echo ${#_FW_TAGS[@]})" "$(( 2 + $(_fw_ssh_ports | wc -l) ))"

section "outgoing blocks ($FW)"
is "before: server can reach port 587" "$(S tcp 10.8.0.2 587)" 1
no_ "status before: not blocked" fw_is_blocked_out 25,465,587
smtp=$(fw_port_profile smtp); tor=$(fw_port_profile torrent)
is "smtp list" "$smtp" "25,465,587"
is "torrent list is compact" "$tor" "1337,2710,4662,4672,6881-6889,6969,51413,58261-58262"
yes_ "block smtp" fw_block_ports_out "$smtp" tcp fortify-antabuse-smtp
yes_ "block torrent tcp" fw_block_ports_out "$tor" tcp fortify-antabuse-torrent
yes_ "block torrent udp" fw_block_ports_out "$tor" udp fortify-antabuse-torrent
for p in 25 465 587 6881 6885 6889 51413; do
    is "server cannot reach tcp/$p" "$(S tcp 10.8.0.2 $p)" 0
    is "routed VPN client cannot reach tcp/$p" "$(C tcp 10.8.0.2 $p)" 0
done
is "server cannot reach udp/6885" "$(S udp 10.8.0.2 6885)" 0
is "server still reaches 443" "$(S tcp 10.8.0.2 443)" 1
is "routed client still reaches 443" "$(C tcp 10.8.0.2 443)" 1
yes_ "status: all smtp ports" fw_is_blocked_out 25,465,587
yes_ "status: torrent range" fw_is_blocked_out "$tor" udp
no_ "status: 443 not blocked" fw_is_blocked_out 443
before=$(_fw_load out; echo ${#_FW_TAGS[@]}); fw_block_ports_out "$smtp" tcp fortify-antabuse-smtp
is "no duplicates on second run" "$(_fw_load out; echo ${#_FW_TAGS[@]})" "$before"
fw_remove_by_comment fortify-antabuse-smtp
is "unblocked again" "$(S tcp 10.8.0.2 587)/$(C tcp 10.8.0.2 25)" 1/1
yes_ "torrent block survives smtp removal" fw_is_blocked_out "$tor"

section "sources"
is "client reaches 80 (v4/v6)" "$(C tcp 10.9.0.1 80)/$(C tcp fd09::1 80)" 1/1
yes_ "block range" fw_block_ip 10.9.0.0/24 fortify-antabuse-manual
yes_ "block same range twice" fw_block_ip 10.9.0.0/24 fortify-antabuse-manual
yes_ "block v6" fw_block_ip FD09::2 fortify-antabuse-manual
is "blocked: 80 and SSH, v4/v6" "$(C tcp 10.9.0.1 80)$(C tcp 10.9.0.1 22)/$(C tcp fd09::1 80)$(C tcp fd09::1 22)" 00/00
yes_ "whitelist one IP" fw_allow_ip 10.9.0.3 fortify-antabuse-whitelist
is "whitelisted IP bypasses the range block" "$(C tcp 10.9.0.1 80 1 10.9.0.3)" 1
is "listed once each" "$(fw_list_ips fortify-antabuse-manual | sort | tr '\n' ' ')" "10.9.0.0/24 fd09::2 "
no_ "refuses 0.0.0.0/0" fw_block_ip 0.0.0.0/0
no_ "refuses ::/0" fw_block_ip ::/0
no_ "refuses the admin's own address" env SSH_CONNECTION="10.9.0.2 1 10.9.0.1 22" bash -c "source $ROOT/tests/lib/common.sh; load_fortify; FW_BACKEND=$FW; fw_block_ip 10.9.0.0/16"
no_ "refuses junk" fw_block_ip "1.2.3.4; id"
fw_remove_by_comment fortify-antabuse-manual; fw_remove_by_comment fortify-antabuse-whitelist
is "reachable again" "$(C tcp 10.9.0.1 80)/$(C tcp fd09::1 80)" 1/1

yes_ "whitelist a range" fw_allow_ip 10.9.0.0/28 fortify-antabuse-whitelist
no_ "blocking inside it is refused, not ignored" fw_block_ip 10.9.0.3 fortify-antabuse-manual
fw_remove_by_comment fortify-antabuse-whitelist
yes_ "block one" fw_block_ip 10.9.0.3 fortify-antabuse-manual
is "blocked behind this server too (containers, routed networks)" "$(C tcp 10.8.0.2 443 1 10.9.0.3)/$(C tcp 10.8.0.2 443 1 10.9.0.2)" 0/1
yes_ "IPv4 written as IPv6" fw_block_ip ::ffff:10.9.0.2 fortify-antabuse-manual; is "really blocks" "$(C tcp 10.9.0.1 80 1 10.9.0.2)" 0
fw_block_ip fd09::2 fortify-antabuse-manual; fw_block_ip fd09::2:5 fortify-antabuse-manual; fw_remove_by_comment fortify-antabuse-manual:fd09::2 exact
is "taking one off the list keeps the others" "$(fw_list_ips fortify-antabuse-manual | sort | tr '\n' ' ')" "10.9.0.2 10.9.0.3 fd09::2:5 "
fw_remove_by_comment fortify-antabuse-manual

section "side effects"
fw_block_ports_out 25,2525,6881-6889 tcp fortify-antabuse-smtp
is "a local service on a blocked port still works" "$(S tcp 127.0.0.1 2525)" 1
is "a client that uses 6885 as its own port still works" "$(C tcp 10.9.0.1 80 1 10.9.0.2#6885)" 1
ip link add v-new type dummy; ip addr add 10.7.0.1/24 dev v-new; ip link set v-new up; yes_ "status" fw_is_blocked_out 25
ip route replace default via 10.7.0.2 dev v-new; no_ "another uplink without rules: not called blocked" fw_is_blocked_out 25
fw_block_ports_out 25 tcp fortify-antabuse-smtp; yes_ "blocked again after applying" fw_is_blocked_out 25
ip route replace default via 10.8.0.2 dev v-net; ip link del v-new; fw_remove_by_comment fortify-antabuse-smtp
if [[ $FW == iptables ]]; then
    # Bans of fail2ban and SSH rules of the admin must survive
    _fw_delete_all; iptables -N f2b-t; iptables -A f2b-t -s 10.9.0.3 -j REJECT; iptables -I INPUT -p tcp -j f2b-t; iptables -A INPUT -p tcp --dport 22 -s 10.9.0.4 -j DROP; ip -n cli addr add 10.9.0.4/24 dev eth0; FW_BACKEND=iptables; fw_init_chains
    is "banned, limited by the admin, normal" "$(C tcp 10.9.0.1 22 1 10.9.0.3)$(C tcp 10.9.0.1 22 1 10.9.0.4)$(C tcp 10.9.0.1 22 1 10.9.0.2)" 001
    fw_open_service 7000 tcp t-open x >/dev/null; is "a ban also holds for an opened port" "$(C tcp 10.9.0.1 7000 1 10.9.0.3)$(C tcp 10.9.0.1 7000)" 01; fw_remove_by_comment t-open
    iptables -D INPUT -p tcp -j f2b-t; iptables -F f2b-t; iptables -X f2b-t; iptables -D INPUT -p tcp --dport 22 -s 10.9.0.4 -j DROP
    if command -v nft >/dev/null; then is "iptables rules in use: nft does not take over" "$(FW_BACKEND=; fw_detect_backend; echo $FW_BACKEND)" iptables; fi
fi

section "limits"
yes_ "connection limit" fw_conn_limit 7000 tcp 5 fortify-dnstt-connlimit
is "max 5 at once, per IP" "$(C tcp 10.9.0.1 7000 12 10.9.0.2)/$(C tcp 10.9.0.1 7000 12 10.9.0.3)" 5/5
yes_ "SYN protection" fw_syn_flood_protect
yes_ "new-connection limit" fw_new_conn_limit 100 fortify-antabuse-ratelimit
n=$(C tcp 10.9.0.1 3000 90); [[ $n -ge 48 && $n -le 60 ]] && ok "burst of 90 capped near 50" || bad "burst of 90 capped near 50" "got $n"
ip -n cli -6 addr add fd09::3/64 dev eth0 nodad
n=$(( $(C tcp fd09::1 3000 40 fd09::2) + $(C tcp fd09::1 3000 40 fd09::3) )); [[ $n -ge 48 && $n -le 62 ]] && ok "IPv6 is counted per /64" || bad "IPv6 is counted per /64" "got $n"
is "SSH is never limited" "$(C tcp 10.9.0.1 22 90)" 90
is "loopback is never limited" "$(S tcp 127.0.0.1 3000 200)" 200
yes_ "raise the limit" fw_new_conn_limit 6000 fortify-antabuse-ratelimit
is "new value replaces the old one" "$(C tcp 10.9.0.1 3000 90)" 90
yes_ "udp rate limit" fw_rate_limit 443 udp 60/minute fortify-dnstt-ratelimit
n=$(C udp 10.9.0.1 443 150); [[ $n -ge 58 && $n -le 75 ]] && ok "udp capped near 60" || bad "udp capped near 60" "got $n"
_t_rate() { fw_rate_limit 443 udp "$1" x; }; for b in "0/minute" "x/minute" "5/hour"; do no_ "bad rate '$b'" _t_rate "$b"; done

section "bad packets, ping"
yes_ "drop invalid" fw_drop_invalid; yes_ "bad flags" fw_drop_bad_flags
is "normal traffic still works" "$(C tcp 10.9.0.1 80)/$(C tcp fd09::1 80)" 1/1
yes_ "icmp limit" fw_icmp_ratelimit
yes_ "one ping passes" ip netns exec cli ping -c1 -W1 10.9.0.1
yes_ "one ping passes (v6)" ip netns exec cli ping -c1 -W1 fd09::1
n=$(ip netns exec cli ping -q -i 0.02 -c 60 -W1 10.9.0.1 | sed -n 's/.* \([0-9]*\) received.*/\1/p'); [[ $n -ge 5 && $n -le 30 ]] && ok "one long ping is limited" || bad "one long ping is limited" "got $n of 60"
yes_ "icmp block" fw_icmp_block
no_ "ping blocked" ip netns exec cli ping -c1 -W1 10.9.0.1
no_ "ping blocked (v6)" ip netns exec cli ping -c1 -W1 fd09::1
is "TCP over IPv6 still works with ping blocked" "$(C tcp fd09::1 80)" 1

section "port rules"
yes_ "block incoming 80" fw_block_port_in 80 tcp t-block
is "80 closed, 443 open" "$(C tcp 10.9.0.1 80)/$(C tcp 10.9.0.1 443)" 0/1
fw_open_service 443 tcp t-open x >/dev/null; yes_ "close an open port" fw_block_port_in 443 tcp t-close; is "closed wins" "$(C tcp 10.9.0.1 443)" 0; fw_remove_by_comment t-open; fw_remove_by_comment t-close
yes_ "try to block SSH" fw_block_port_in 22 tcp t-block
is "SSH stays open" "$(C tcp 10.9.0.1 22)" 1
yes_ "allow port" fw_allow_port_in 51820 udp fortify-wireguard-wg0
yes_ "allow status" fw_is_allowed_in 51820 udp
no_ "allow status other port" fw_is_allowed_in 51821 udp
for p in 0 65536 abc 08 "22 accept" "80-79" ""; do no_ "invalid port '$p'" fw_allow_port_in "$p" tcp x; done
no_ "invalid proto" fw_allow_port_in 80 icmp x
if [[ $FW == iptables ]]; then
    if iptables -m string -h &>/dev/null; then
        yes_ "torrent payload rules" fw_block_torrent_dpi; yes_ "twice" fw_block_torrent_dpi
        got=$(python3 - <<'P'
import socket
def t(m):
    s=socket.create_connection(('10.8.0.2',443),2); s.settimeout(.5); s.sendall(m)
    import time; time.sleep(.3); import subprocess
    q=subprocess.run(['ss','-tnH','dst','10.8.0.2:443'],stdout=subprocess.PIPE,universal_newlines=True).stdout
    r=any(int(l.split()[2])>0 for l in q.splitlines()); s.close(); return 'blocked' if r else 'sent'
print(t(b'hello world'),t(b'\x13BitTorrent protocol'+b'0'*48))
P
)
        is "payload match drops only BitTorrent" "$got" "sent blocked"
    fi
else fw_block_torrent_dpi; is "payload matching reports 'unsupported' on nft" $? 2; fi

if [[ $FW == iptables ]]; then
    section "rules that are there but not used"
    fw_block_profile smtp &>/dev/null; yes_ "smtp blocked" fw_profile_blocked smtp
    iptables -F OUTPUT; no_ "somebody flushed OUTPUT: seen" fw_profile_blocked smtp; fw_init_chains; yes_ "repaired" fw_profile_blocked smtp; is "really blocked" "$(S tcp 10.8.0.2 25)" 0
    iptables -I OUTPUT 1 -j ACCEPT; no_ "ACCEPT in front: seen" fw_profile_blocked smtp; iptables -D OUTPUT 1
    ip6tables -S FORTIFY_OUT > /tmp/v6; ip6tables -F FORTIFY_OUT; no_ "IPv6 rules gone: seen" fw_profile_blocked smtp; fw_block_profile smtp &>/dev/null; yes_ "blocked again" fw_profile_blocked smtp; has "IPv6 too" "$(ip6tables -S FORTIFY_OUT)" smtp
    ip6tables -F FORTIFY_OUT; sed -n 's/^-A/ip6tables -A/p' /tmp/v6 | sh
fi

section "save, reboot, flush"
_dump() { for d in in out fwd; do for f in 4 6; do [[ $FW == nft && $f == 6 ]] && continue; _fw_load $d $f; printf "$d$f %s\n" "${_FW_TAGS[@]}"; done; done; }
want=$(_dump)
yes_ "save" fw_save
_fw_delete_all
yes_ "boot script loads into an empty kernel" sh /etc/fortify/restore-firewall.sh
is "same rules, same order" "$(_dump)" "$want"
yes_ "boot script twice" sh /etc/fortify/restore-firewall.sh
is "still the same" "$(_dump)" "$want"
if [[ $FW == iptables ]]; then is "one jump per chain" "$(iptables -S INPUT | grep -c FORTIFY_IN)" 1; fi
is "limits work after restore" "$(C tcp 10.9.0.1 7000 12 10.9.0.2)" 5
if [[ $FW == nft ]] && systemctl cat nftables.service &>/dev/null; then
    for a in start reload restart; do systemctl $a nftables 2>/dev/null; is "rules are back after: $a nftables" "$(_dump)" "$want"; done; systemctl stop nftables; sh /etc/fortify/restore-firewall.sh
fi
yes_ "flush" fw_flush_fortify
is "only the base rules are left" "$(_dump | grep -vcE 'loopback|established|ssh-safety| $|[46]$')" 0
is "everything reachable" "$(C tcp 10.9.0.1 80)$(S tcp 10.8.0.2 25)$(C tcp 10.9.0.1 22)" 111

section "dry run"
want=$(_dump); export FORTIFY_DRY_RUN=1
{ fw_block_ports_out 25; fw_block_ip 9.9.9.9; fw_allow_ip 9.9.9.8; fw_syn_flood_protect; fw_conn_limit 80; fw_rate_limit 80; fw_new_conn_limit 100 x
  fw_icmp_ratelimit; fw_drop_invalid; fw_drop_bad_flags; fw_remove_by_comment fortify-loopback; fw_flush_fortify; fw_save; _sysctl_persist net.ipv4.ip_forward 0; } >/dev/null 2>&1
is "dry run changes no rule" "$(_dump)" "$want"; is "dry run changes no sysctl" "$(sysctl -n net.ipv4.ip_forward)" 1
unset FORTIFY_DRY_RUN; FORTIFY_DRY_RUN=0
_fw_delete_all; fw_remove_persistence
is "nothing left behind" "$(nft list tables 2>/dev/null | grep -c fortify; ls /etc/fortify 2>/dev/null)" 0
summary
