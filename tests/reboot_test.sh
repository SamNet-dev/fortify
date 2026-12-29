#!/usr/bin/env bash
# What is still there after a real reboot?  Throwaway VM only.
#   reboot_test.sh prepare   → reboot →   reboot_test.sh check
# HOST_FW=ufw|firewalld turns that firewall on first.
source "$(dirname "$0")/lib/common.sh"; require_sandbox; load_fortify; utils_init; fw_detect_backend
tui_confirm() { return 0; }; tui_confirm_timeout() { return 0; }; tui_pause() { :; }; tui_prompt() { echo "${ANS:-${2:-}}"; }
load_modules
case "${1:-}" in
prepare)
    if [[ "${HOST_FW:-}" == ufw ]]; then ensure_pkg ufw; ufw allow 22/tcp; ufw --force enable; fi
    if [[ "${HOST_FW:-}" == firewalld ]]; then ensure_pkg firewall-cmd firewalld; systemctl enable --now firewalld; firewall-cmd --state; fi
    [[ -f /etc/wireguard/wg0.conf ]] || yes_ "WireGuard" deploy_wireguard
    yes_ "smtp" fw_block_profile smtp; yes_ "block" fw_block_ip 203.0.113.0/24 fortify-antabuse-manual; yes_ "syn" fw_syn_flood_protect
    yes_ "limit" fw_new_conn_limit 300 fortify-antabuse-ratelimit
    yes_ "save" fw_save
    ANS=2222; yes_ "ssh port" _ssh_change_port ;;
check)
    yes_ "smtp blocked" fw_is_blocked_out 25 tcp; no_ "really" timeout 4 bash -c '</dev/tcp/smtp.gmail.com/587'
    yes_ "source blocked" fw_has_rule in fortify-antabuse-manual; yes_ "SSH rule for 2222" fw_is_allowed_in 2222 tcp
    is "ssh port" "$(_ssh_get_ports | paste -sd,)" 2222; yes_ "ssh answers" _ssh_answers_on 2222
    yes_ "WireGuard" wg show wg0; yes_ "forwarding" test "$(sysctl -n net.ipv4.ip_forward)" = 1; yes_ "syncookies" test "$(sysctl -n net.ipv4.tcp_syncookies)" = 1
    is "one boot service" "$(systemctl is-active fortify-firewall 2>/dev/null)" active
    if [[ "${HOST_FW:-}" == ufw ]]; then has "ufw is on" "$(ufw status)" 2222/tcp; has "ufw wg" "$(ufw status)" 51820/udp; fi
    if [[ "${HOST_FW:-}" == firewalld ]]; then has "firewalld" "$(firewall-cmd --list-ports)" 2222/tcp; has "firewalld wg" "$(firewall-cmd --list-ports)" 51820/udp; fi ;;
*) echo "reboot_test.sh prepare|check"; exit 2 ;;
esac
summary
