#!/usr/bin/env bash
# SSH module with a real sshd and real logins.  Sandbox only!
source "$(dirname "$0")/lib/common.sh"
require_sandbox
load_fortify
utils_init
fw_detect_backend
set +e +u +o pipefail
YES=0; tui_confirm() { return $YES; }; tui_confirm_timeout() { return $YES; }; tui_pause() { :; }; tui_alert() { echo "ALERT $*"; }
NEWPORT=2222; tui_prompt() { echo "$NEWPORT"; }
FORTIFY_BACKUP_DIR=$(mktemp -d); W=$(mktemp -d); chmod 755 "$W"
cp -a /etc/ssh "$W/orig"; mkdir -p "$W/keys"; for d in /root /home/*; do [[ -d $d/.ssh ]] && mkdir -p "$W/keys$d" && cp -a "$d/.ssh" "$W/keys$d/"; done
restore_keys() { local d; reset_opts; for d in /root /home/*; do rm -rf "$d/.ssh"; [[ -d "$W/keys$d/.ssh" ]] && cp -a "$W/keys$d/.ssh" "$d/"; done; rm -rf /etc/ssh/sshd_config.d; cp -a "$W/orig/." /etc/ssh/; _ssh_restart; }
trap restore_keys EXIT; trap 'exit 1' TERM HUP INT
OPTF=/etc/default/ssh; OPTN=SSHD_OPTS; [[ -f /etc/sysconfig/sshd || -d /etc/sysconfig ]] && { OPTF=/etc/sysconfig/sshd; OPTN=OPTIONS; }
cp -a $OPTF "$W/optf" 2>/dev/null
reset_opts() { if [[ -f "$W/optf" ]]; then cp -a "$W/optf" $OPTF; else rm -f $OPTF; fi; }
getent group sudo >/dev/null && SG=sudo || SG=wheel
has_cmd sudo || ensure_pkg sudo
for u in admin1 plain1; do id $u &>/dev/null || useradd -m -s /bin/bash $u; echo "$u:Secret-pass-1" | chpasswd; done
usermod -aG $SG admin1
ssh-keygen -q -t ed25519 -N '' -f "$W/k"
unset SUDO_USER SSH_CONNECTION; _ssh_login_user() { echo "${ME:-}"; }

reset() { # original config, no keys
    rm -rf /etc/ssh/sshd_config.d; cp -a "$W/orig/." /etc/ssh/; rm -f /etc/ssh/sshd_config.d/00-fortify.conf "$SSH_JAIL"
    # the test needs a known start: passwords allowed
    [[ -d /etc/ssh/sshd_config.d ]] && { rm -f /etc/ssh/sshd_config.d/*cloud*; }
    sed -i '/^[[:space:]]*\(PasswordAuthentication\|PermitRootLogin\|Port\|MaxAuthTries\)/d' /etc/ssh/sshd_config
    rm -rf /root/.ssh /home/*/.ssh; _ssh_forget; _ssh_restart; sleep 0.3; }
key() { local h; h=$(getent passwd "$1" | cut -d: -f6); mkdir -p "$h/.ssh"; cat "$W/k.pub" > "$h/.ssh/authorized_keys"; chmod 700 "$h/.ssh"; chmod 600 "$h/.ssh/authorized_keys"; chown -R "$1:" "$h/.ssh"; has_cmd restorecon && restorecon -R "$h/.ssh"; }
S="ssh -q -i $W/k -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o BatchMode=yes"
login() { $S -p "${2:-22}" "$1@127.0.0.1" true; }
methods() { ssh -v -o PreferredAuthentications=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o BatchMode=yes -p "${2:-22}" "$1@127.0.0.1" true 2>&1 | sed -n 's/.*Authentications that can continue: //p' | head -1; }

if [[ "${PART:-1}" == 1 ]]; then      # PART=1, 2 or 3 runs one part
section "lockout protection"
reset
has "passwords offered at the start" "$(methods admin1)" password
YES=1; _ssh_disable_password_auth >/tmp/o 2>&1; has "warned" "$(cat /tmp/o)" "no admin account has a working SSH key"; has "nothing changed" "$(methods admin1)" password; YES=0
key plain1; no_ "a key of a normal user is not enough" _ssh_key_only_is_safe
key admin1; chmod 777 /home/admin1/.ssh; no_ "key file that sshd ignores is not enough" _ssh_key_only_is_safe; no_ "(sshd agrees)" login admin1; chmod 700 /home/admin1/.ssh
yes_ "admin with a key" _ssh_key_only_is_safe; yes_ "(sshd agrees)" login admin1
ME=plain2; no_ "own account has no key" _ssh_key_only_is_safe; ME=
sed -i 's/^/command="echo no" /' /home/admin1/.ssh/authorized_keys; no_ "forced command is not a login" _ssh_key_only_is_safe; key admin1
echo "AllowUsers root" >> /etc/ssh/sshd_config; _ssh_forget; no_ "AllowUsers is respected" _ssh_key_only_is_safe; reset

section "keys and accounts that sshd refuses"
reset; key admin1; K=/home/admin1/.ssh/authorized_keys; pub=$(cat "$W/k.pub"); yes_ "good key" _ssh_key_ok admin1
echo "from=\"203.0.113.9\" $pub" > $K; no_ "from= another address" _ssh_key_ok admin1; no_ "(sshd agrees)" login admin1
export SSH_CONNECTION="127.0.0.1 1 127.0.0.1 22"; echo "from=\"10.0.0.1,127.0.0.*\" $pub" > $K; yes_ "from= this address" _ssh_key_ok admin1; yes_ "(sshd agrees)" login admin1
echo "from=\"127.0.0.0/8,!127.0.0.1\" $pub" > $K; no_ "from= with an exception" _ssh_key_ok admin1; no_ "(sshd agrees)" login admin1; unset SSH_CONNECTION
echo "expiry-time=\"20200101\" $pub" > $K; no_ "expired key" _ssh_key_ok admin1; no_ "(sshd agrees)" login admin1; echo "expiry-time=\"20990101\" $pub" > $K; yes_ "not expired yet" _ssh_key_ok admin1
ssh-keygen -q -t rsa -b 1024 -N '' -f "$W/r1" 2>/dev/null; [[ -s $W/r1.pub ]] && { cat "$W/r1.pub" > $K; a=$(_ssh_key_ok admin1; echo $?); o=; ssh -G -o RequiredRSASize=1024 x &>/dev/null && o="-o RequiredRSASize=1024"; b=$(ssh -q -i "$W/r1" $o -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes admin1@127.0.0.1 true 2>/dev/null; echo $?); [[ $b == 255 && $a == 0 ]] && bad "short RSA key" "sshd refuses it, Fortify does not" || ok "short RSA key"; }
key admin1; chage -E 0 admin1; no_ "expired account" _ssh_key_ok admin1; no_ "(sshd agrees)" login admin1; chage -E -1 admin1
echo -e 'Match User admin1\n  PubkeyAuthentication no' >> /etc/ssh/sshd_config; _ssh_forget; no_ "Match block for this user" _ssh_key_only_is_safe; reset
key admin1; usermod -L admin1; no_ "sudo needs a password that the account does not have" _ssh_can_sudo admin1; no_ "so root stays on" _ssh_root_off_is_safe
echo 'admin1 ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/t-admin1; yes_ "NOPASSWD: fine" _ssh_can_sudo admin1; echo 'admin1 ALL=(ALL) NOPASSWD: /bin/true' > /etc/sudoers.d/t-admin1; no_ "NOPASSWD for one command is not enough" _ssh_can_sudo admin1; rm /etc/sudoers.d/t-admin1; usermod -U admin1
reset; key root; printf '[ssh]\nkey_only=yes\nroot_login=no\n' > "$W/p.conf"; ssh_apply_profile "$W/p.conf" >/tmp/o 2>&1; is "passwords and root are judged together" "$(_ssh_get_root_login)" prohibit-password; yes_ "root still gets in" login root
is "tmux: the login user is known" "$(unset -f _ssh_login_user; source <(sed -n '/^_ssh_login_user()/,/^}/p' "$ROOT/modules/ssh.sh"); unset SUDO_USER; SSH_CONNECTION='1.1.1.1 1 1.1.1.2 22' LOGNAME=root _ssh_login_user)" root
reset; key admin1; mv /etc/ssh/sshd_config /etc/ssh/real_config; ln -s real_config /etc/ssh/sshd_config; s=$(md5sum < /etc/ssh/real_config); no_ "symlinked config: bad value" _ssh_change x "MaxAuthTries banana"; is "content is intact" "$(md5sum < /etc/ssh/sshd_config)" "$s"; YES=1; _ssh_change_port &>/dev/null; YES=0; is "after a port rollback too" "$(md5sum < /etc/ssh/sshd_config)" "$s"; yes_ "still a link" test -L /etc/ssh/sshd_config; rm /etc/ssh/sshd_config /etc/ssh/real_config

section "key-only, root login"
reset
key admin1; key root
_ssh_disable_password_auth >/tmp/o 2>&1; m=$(methods admin1); hasnt "no password" "$m" password; hasnt "no keyboard-interactive" "$m" keyboard; yes_ "key login works" login admin1
is "score sees it" "$(_ssh_password_login_on; echo $?)" 1
ME=root; _ssh_disable_root_login >/tmp/o 2>&1; is "logged in as root: key only" "$(_ssh_get_root_login)" prohibit-password; yes_ "root key works" login root
ME=admin1; _ssh_disable_root_login >/tmp/o 2>&1; no_ "root refused" login root; yes_ "admin works" login admin1; ME=

section "settings that fight back"
reset; key admin1; mkdir -p /etc/ssh/sshd_config.d
if _ssh_has_include; then
    echo "PasswordAuthentication yes" > /etc/ssh/sshd_config.d/50-cloud-init.conf; sed -i '1i PasswordAuthentication yes\nMaxAuthTries 9' /etc/ssh/sshd_config; _ssh_forget
    _ssh_disable_password_auth >/tmp/o 2>&1; hasnt "wins against cloud-init and a line above Include" "$(methods admin1)" password
    _ssh_change x "MaxAuthTries 4" &>/dev/null; is "MaxAuthTries" "$(sshd -T | sed -n 's/^maxauthtries //p')" 4
fi
reset; key admin1; sed -i '/^[[:space:]]*Include/d' /etc/ssh/sshd_config; rm -rf /etc/ssh/sshd_config.d; printf 'Match User plain1\n  PasswordAuthentication yes\n' >> /etc/ssh/sshd_config; _ssh_forget
_ssh_disable_password_auth >/tmp/o 2>&1; hasnt "no Include directory: block in sshd_config" "$(methods admin1)" password; has "Match block is reported" "$(cat /tmp/o)" "Match block"; has "(sshd agrees)" "$(methods plain1)" password
_ssh_change x "MaxAuthTries 5" &>/dev/null; is "one block only" "$(grep -c 'BEGIN Fortify' /etc/ssh/sshd_config)" 1; hasnt "first setting still there" "$(methods admin1)" password
reset; echo "NonsenseOption 1" >> /etc/ssh/sshd_config; s=$(md5sum < /etc/ssh/sshd_config); _ssh_forget; no_ "broken config: refuses" _ssh_change x "MaxAuthTries 4"; is "untouched" "$(md5sum < /etc/ssh/sshd_config)" "$s"
reset; no_ "bad value rolled back" _ssh_change x "MaxAuthTries banana"; no_ "no leftovers" test -e "$SSH_DROPIN"; yes_ "valid" sshd -t

section "weak algorithms, everything"
reset; key admin1; key root; _ssh_harden_ciphers >/tmp/o 2>&1; is "rc" $? 0
if grep -q "Weak algorithms stay on" /tmp/o; then skip "algorithms are set by the system (sshd start options)"; a=curve25519; else a=$(sshd -T | grep -E '^(ciphers|macs|kexalgorithms|hostkeyalgorithms|pubkeyaccepted)'); fi; hasnt "no cbc" "$a" "-cbc"; hasnt "no sha1 kex" "$a" "group14-sha1"; has "modern kex stays" "$a" curve25519; yes_ "login works" login admin1
reset; echo 'Ciphers aes256-gcm@openssh.com,aes256-cbc' >> /etc/ssh/sshd_config; sed -i '/^Include/d' /etc/ssh/sshd_config; _ssh_forget; [[ " ${_SSH_OPTS[*]}" == *Ciphers* ]] || { _ssh_harden_ciphers >/tmp/o 2>&1; is "own list: only the weak one goes" "$(sshd -T | sed -n 's/^ciphers //p')" aes256-gcm@openssh.com; }
reset; key admin1; key root; ME=root; _ssh_apply_all >/tmp/o 2>&1; hasnt "no errors" "$(cat /tmp/o)" "✗"; yes_ "login works" login root; yes_ "score" test "$(ssh_score)" -ge 85; ME=
yes_ "fail2ban guards sshd" fail2ban-client status sshd

fi; if [[ "${PART:-2}" == 2 ]]; then
section "port change"
reset; key admin1; _ssh_setup_fail2ban &>/dev/null
YES=1; _ssh_change_port >/tmp/o 2>&1; yes_ "not confirmed: back on 22" login admin1; no_ "2222 closed" login admin1 2222; is "config back" "$(_ssh_forget; _ssh_get_ports | paste -sd,)" 22; YES=0
_ssh_change_port >/tmp/o 2>&1; yes_ "confirmed: 2222 works" login admin1 2222; no_ "22 closed" login admin1 22; has "jail follows" "$(grep ^port "$SSH_JAIL")" 2222; yes_ "jail matches" _ssh_jail_ports_ok
yes_ "firewall accepts 2222" fw_is_allowed_in 2222 tcp
python3 -m http.server 2300 &>/dev/null & w=$!; sleep 0.5; NEWPORT=2300; no_ "port in use" _ssh_change_port; kill $w; NEWPORT=70000; no_ "invalid port" _ssh_change_port; NEWPORT=2222; yes_ "still on 2222" login admin1 2222
_ssh_change x "MaxAuthTries 5" &>/dev/null; sleep 0.5; yes_ "other change keeps the port" login admin1 2222
yes_ "remove hardening" ssh_remove_hardening; yes_ "port stays" login admin1 2222; is "the rest is gone" "$(_ssh_forget; _ssh_managed | paste -sd,)" "Port 2222"

section "backup, profiles, dry-run"
reset; key admin1; key root; ME=root; _ssh_disable_password_auth &>/dev/null; b=$(basename "$BACKUP_LAST_DIR"); backup_restore "$b" >/tmp/o 2>&1; is "restore rc" $? 0; has "passwords back" "$(methods admin1)" password; no_ "own file removed" test -e "$SSH_DROPIN"
for p in paranoid public-share private-use reseller; do reset; key admin1; key root; yes_ "profile $p" ssh_apply_profile "$FORTIFY_DIR/profiles/$p.conf"; yes_ "$p: login works" login root; done
reset; ssh_apply_profile "$FORTIFY_DIR/profiles/paranoid.conf" >/tmp/o 2>&1; has "no keys: passwords stay on" "$(methods admin1)" password
s=$(find /etc/ssh /etc/fail2ban -type f -exec md5sum {} + | sort | md5sum); FORTIFY_DRY_RUN=1; key root; ssh_apply_profile "$FORTIFY_DIR/profiles/paranoid.conf" &>/dev/null; _ssh_apply_all &>/dev/null; _ssh_change_port &>/dev/null; is "dry-run changes nothing" "$(find /etc/ssh /etc/fail2ban -type f -exec md5sum {} + | sort | md5sum)" "$s"; FORTIFY_DRY_RUN=0

section "fail2ban really bans"
reset; _ssh_setup_fail2ban >/tmp/o 2>&1; is "rc" $? 0
if ip netns add atk 2>/dev/null; then
    ip link add va type veth peer name vb netns atk; ip addr add 198.18.0.1/24 dev va; ip link set va up; ip -n atk addr add 198.18.0.2/24 dev vb; ip -n atk link set vb up
    for i in 1 2 3 4 5 6 7; do ip netns exec atk timeout 6 ssh -q -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 "nobody$i@198.18.0.1" true 2>/dev/null; done
    for i in $(seq 20); do fail2ban-client status sshd | grep -q 198.18.0.2 && break; sleep 0.5; done
    has "attacker is banned" "$(fail2ban-client status sshd)" 198.18.0.2; ip netns del atk; fail2ban-client unban --all &>/dev/null
else skip "no network namespaces here"; fi

rm -f "$SSH_JAIL"
fi; if [[ "${PART:-3}" == 3 ]]; then
printf '#!/bin/sh\necho Secret-pass-1\n' > "$W/ap"; chmod 755 "$W/ap"
both() { DISPLAY=x SSH_ASKPASS="$W/ap" SSH_ASKPASS_REQUIRE=force timeout 15 setsid -w ssh -q -i "$W/k" -o IdentitiesOnly=yes -o NumberOfPasswordPrompts=1 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$1@127.0.0.1" true < /dev/null; }
pwonly() { DISPLAY=x SSH_ASKPASS="$W/ap" SSH_ASKPASS_REQUIRE=force timeout 15 setsid -w ssh -q -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$1@127.0.0.1" true < /dev/null; }
opts() { echo "$OPTN=\"$1\"" > $OPTF; _ssh_forget; systemctl stop ssh.socket &>/dev/null; systemctl restart "$(_ssh_unit)"; sleep 0.5; _ssh_forget; }

section "key and code for one user (2FA in a Match block)"
reset; key admin1; sed -i -E '/^[[:space:]]*(KbdInteractive|ChallengeResponse)Authentication/d' /etc/ssh/sshd_config; rm -f /etc/ssh/sshd_config.d/50-redhat.conf
sed -i '1i ChallengeResponseAuthentication yes\nUsePAM yes' /etc/ssh/sshd_config; printf 'Match User admin1\n  AuthenticationMethods publickey,keyboard-interactive\n' >> /etc/ssh/sshd_config; _ssh_forget; _ssh_restart; sleep 0.5
yes_ "key + password works before" both admin1
ME=admin1; _ssh_disable_password_auth >/tmp/o 2>&1; yes_ "and after key-only" both admin1; no_ "a password alone does not" pwonly plain1; no_ "score: no password login" _ssh_password_login_on; ME=

section "admins who do not get a shell"
reset; key admin1; printf 'Match User admin1\n  ForceCommand internal-sftp\n' >> /etc/ssh/sshd_config; _ssh_forget
no_ "ForceCommand" _ssh_key_ok admin1; no_ "root stays on" _ssh_root_off_is_safe
reset; key admin1; usermod -s /usr/bin/no-such-shell admin1 2>/dev/null; no_ "shell is missing" _ssh_key_ok admin1; no_ "(sshd agrees)" login admin1; usermod -s /bin/bash admin1; yes_ "shell is back" _ssh_key_ok admin1

section "never looser"
for v in no forced-commands-only; do
  reset; key root; sed -i "1i PermitRootLogin $v" /etc/ssh/sshd_config; gpasswd -d admin1 $SG &>/dev/null; _ssh_forget
  _ssh_disable_root_login &>/dev/null; is "root login was $v" "$(_ssh_get_root_login)" "$v"
  printf '[ssh]\nroot_login=prohibit-password\n' > "$W/p.conf"; ssh_apply_profile "$W/p.conf" &>/dev/null; is "$v: profile" "$(_ssh_get_root_login)" "$v"; usermod -aG $SG admin1
done
reset; key admin1; sed -i '/^Include/d' /etc/ssh/sshd_config; sed -i '1i Ciphers aes128-cbc,aes256-cbc' /etc/ssh/sshd_config; _ssh_forget
if [[ " ${_SSH_OPTS[*]}" == *[Cc]iphers* ]]; then skip "ciphers are set by the system"; else _ssh_harden_ciphers >/tmp/o 2>&1; is "only weak ciphers: rc" $? 0; c=$(sshd -T | sed -n 's/^ciphers //p'); hasnt "no cbc" "$c" cbc; has "gets strong ones" "$c" aes256-ctr; fi

section "start options of sshd"
reset; key admin1; key root; opts "-o PasswordAuthentication=yes"; yes_ "option is seen" test "${_SSH_OPTS[*]:-$(_ssh_read_opts; echo "${_SSH_OPTS[*]}")}" != ""
$S root@127.0.0.1 'sleep 8' & sleep 1; systemctl restart "$(_ssh_unit)"; sleep 0.5; _ssh_forget
no_ "wins over the file: reported" _ssh_change x "PasswordAuthentication no"; no_ "nothing left behind" test -e "$SSH_DROPIN"
cp /etc/ssh/sshd_config /etc/ssh/other_config; opts "-f /etc/ssh/other_config"; no_ "other config file: refuses" _ssh_change x "MaxAuthTries 4"; no_ "nothing written" test -e "$SSH_DROPIN"; yes_ "still in" login admin1
rm /etc/ssh/other_config; reset_opts; systemctl restart "$(_ssh_unit)"; _ssh_forget

section "restore over a port change"
reset; key root; ME=root; b0=$(ls "$FORTIFY_BACKUP_DIR"); _ssh_change_port >/tmp/o 2>&1; yes_ "on 2222" login root 2222
b=$(ls "$FORTIFY_BACKUP_DIR" | grep _ssh | grep -vxF "${b0:-none}" | head -1)
python3 -c 'import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",22)); s.listen()
while 1: s.accept()[0].close()' & w=$!; sleep 0.5
no_ "port 22 is taken: restore fails" backup_restore "$b"; yes_ "2222 still works" login root 2222; kill $w; wait $w 2>/dev/null
if command -v ufw >/dev/null; then
  ufw --force reset &>/dev/null; ufw allow 2222/tcp &>/dev/null; ufw --force enable &>/dev/null
  yes_ "restore" backup_restore "$b"; has "ufw lets port 22 in" "$(ufw status)" "22/tcp"; ufw --force disable &>/dev/null; ufw --force reset &>/dev/null
else yes_ "restore" backup_restore "$b"; fi
yes_ "back on 22" login root 22; ME=
rm -f "$SSH_JAIL"
fi
summary
