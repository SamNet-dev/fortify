#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/firewall_mod.sh
# System firewall audit & hardening

# ── Metadata ────────────────────────────────────────────────

firewall_mod_name() { echo "Firewall"; }
firewall_mod_describe() { echo "System firewall audit, SYN flood, port scan protection"; }

# ── Detection (always active) ───────────────────────────────

firewall_mod_detect() {
    # Always active — every server has networking
    return 0
}

firewall_mod_info() {
    local info="Firewall" other
    case "${FW_BACKEND}" in
        iptables)  info+=" (iptables)" ;;
        nft)       info+=" (nftables)" ;;
        *)         info+=" ${C_RED}(NONE DETECTED)${C_RESET}" ;;
    esac
    other=$(_fw_other_firewall)
    [[ -n "$other" ]] && info+=" + ${other}"
    info+=" $(count_listen_tcp) ports open"
    echo "$info"
}

# ufw or firewalld, when active
_fw_other_firewall() {
    if has_cmd ufw && [[ "$(LC_ALL=C ufw status 2>/dev/null | head -n1)" == "Status: active" ]]; then echo "ufw"
    elif has_cmd firewall-cmd && firewall-cmd --state &>/dev/null; then echo "firewalld"; fi
}

_fw_sysctl_is() { [[ "$(sysctl -n "$1" 2>/dev/null || true)" == "$2" ]]; }
_fw_ipv6_on() { [[ -s /proc/net/if_inet6 ]] && grep -qv ' lo$' /proc/net/if_inet6 && ! _fw_sysctl_is net.ipv6.conf.all.disable_ipv6 1; }

# ── Scoring ─────────────────────────────────────────────────

firewall_mod_score() {
    local score=100 open_ports

    # No firewall at all
    [[ "$FW_BACKEND" == "none" ]] && { echo "0"; return; }

    _fw_sysctl_is net.ipv4.tcp_syncookies 1 || score=$((score - 15))

    # Many open ports = many things to attack
    open_ports=$(count_listen_tcp)
    [[ $open_ports -gt 10 ]] && score=$((score - 10))
    [[ $open_ports -gt 20 ]] && score=$((score - 10))

    # IPv6 reachable, but Fortify's rules do not cover it (iptables without ip6tables)
    if _fw_ipv6_on && [[ "$FW_BACKEND" == "iptables" ]] && ! _fw_has_ip6; then score=$((score - 15)); fi

    fw_has_rule in "fortify-icmp-drop" || score=$((score - 5))
    fw_has_rule in "fortify-bad-flags" || score=$((score - 5))
    fw_has_rule in "fortify-syn-limit" || score=$((score - 10))
    fw_has_rule in "fortify-ssh-safety" || score=$((score - 10))   # Fortify not set up yet

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

firewall_mod_findings() {
    [[ "$FW_BACKEND" == "none" ]] && { echo "CRITICAL:No firewall detected"; return; }

    if fw_has_rule in "fortify-ssh-safety"; then echo "OK:Firewall active (${FW_BACKEND})"
    else echo "WARN:Firewall available (${FW_BACKEND}), but no Fortify rules yet"; fi

    if _fw_sysctl_is net.ipv4.tcp_syncookies 1; then echo "OK:SYN cookies enabled"
    else echo "WARN:SYN cookies disabled (SYN flood risk)"; fi

    if fw_has_rule in "fortify-bad-flags"; then echo "OK:TCP flags validation active"
    else echo "WARN:No TCP flags validation (malformed packet risk)"; fi

    if _fw_ipv6_on && [[ "$FW_BACKEND" == "iptables" ]] && ! _fw_has_ip6; then
        echo "WARN:IPv6 is on, but ip6tables is missing (no IPv6 filtering)"
    fi

    local open_ports
    open_ports=$(count_listen_tcp)
    [[ $open_ports -gt 10 ]] && echo "WARN:${open_ports} ports listening (review for unnecessary services)"
    return 0
}

# ── Menu ────────────────────────────────────────────────────

# Label/status of a switchable protection
_fw_rule_status() {
    if fw_has_rule in "$1"; then echo "${C_GREEN}active${C_RESET} — select to switch off"; else echo "${C_YELLOW}off${C_RESET} — select to switch on"; fi
}

firewall_mod_menu() {
    set +e
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend
    while true; do
        local ipv6_desc="Disabled — select to switch it on again"
        _fw_sysctl_is net.ipv6.conf.all.disable_ipv6 1 || ipv6_desc="Enabled — filtered by the same rules as IPv4"
        local opts=(
            "Audit open ports"
            "SYN flood protection"
            "Invalid packet dropping"
            "TCP flags validation"
            "ICMP rate-limit (ping)"
            "IPv6 on/off"
            "View Fortify firewall rules"
            "Flush all Fortify rules"
            "Save rules (persist reboot)"
            "Back"
        )
        local descs=(
            "Show all listening ports"
            "$(_fw_rule_status fortify-syn-limit)"
            "$(_fw_rule_status fortify-drop-invalid)"
            "$(_fw_rule_status fortify-bad-flags)"
            "$(_fw_rule_status fortify-icmp-drop)"
            "$ipv6_desc"
            ""
            "Remove all rules managed by Fortify"
            "Every change is saved automatically; this saves again"
            ""
        )

        if tui_menu "Firewall Hardening (${FW_BACKEND})" opts descs; then
            case $MENU_RESULT in
                0) _fw_audit_ports ;;
                1) _fw_toggle "SYN flood protection" _fw_enable_syn_protection fortify-syn-limit ;;
                2) _fw_toggle "Invalid packet dropping" fw_drop_invalid fortify-drop-invalid ;;
                3) _fw_toggle "TCP flags validation" fw_drop_bad_flags fortify-bad-flags ;;
                4) _fw_toggle "Ping rate limit (5/sec)" fw_icmp_ratelimit fortify-icmp-drop fortify-icmp6-drop fortify-icmp-limit fortify-icmp6-limit ;;
                5) _fw_toggle_ipv6; tui_pause ;;
                6) fw_status; tui_pause ;;
                7)
                    if tui_confirm "Remove all Fortify-managed firewall rules?"; then
                        fw_flush_fortify && { fw_save || true; }
                    fi
                    tui_pause
                    ;;
                8) if fw_init_chains && fw_save && [[ $FW_PERSISTENT -eq 1 ]]; then msg_done "Rules saved"; else msg_err "Rules could not be saved"; fi; tui_pause ;;
                9) return ;;
            esac
        else
            return
        fi
    done
}

# _fw_toggle <name> <function that enables it> <tag>...
_fw_toggle() {
    local name="$1" enable="$2" tag; shift 2
    if fw_has_rule in "$1"; then
        for tag in "$@"; do fw_remove_by_comment "$tag"; done
        if fw_save; then msg_done "${name} switched off"; fi
    elif fw_init_chains && "$enable" && fw_save; then
        msg_done "${name} enabled"
    else
        msg_err "${name} could not be enabled — see ${FORTIFY_LOG}"
    fi
    tui_pause
}

_fw_profile_off() { # <name> <tag>...
    local name="$1" tag; shift
    fw_has_rule in "$1" || return 0
    for tag in "$@"; do fw_remove_by_comment "$tag"; done
    msg_done "${name} switched off"
}

firewall_mod_apply_profile() {
    local section rc=0
    section=$(_profile_section "$1" "firewall_mod")
    [[ -z "$section" ]] && return 0

    fw_init_chains || return 1

    if _profile_is "$section" syn_flood_protection yes; then
        if _fw_enable_syn_protection; then msg_done "SYN flood protection enabled"
        else msg_err "SYN flood protection could not be enabled"; rc=1; fi
    elif _profile_is "$section" syn_flood_protection no; then
        _fw_profile_off "SYN flood protection" fortify-syn-limit
    fi

    if _profile_is "$section" drop_invalid yes; then
        if fw_drop_invalid && fw_drop_bad_flags; then msg_done "Invalid packets and bad TCP flags are dropped"
        else msg_err "Invalid packet dropping could not be enabled"; rc=1; fi
    elif _profile_is "$section" drop_invalid no; then
        _fw_profile_off "Invalid packet dropping" fortify-drop-invalid fortify-bad-flags
    fi

    local icmp
    icmp=$(_profile_val "$section" "icmp")
    case "${icmp,,}" in
        "") ;;
        disable|disabled|block)
            if fw_icmp_block; then msg_done "Ping blocked"; else msg_err "Ping could not be blocked"; rc=1; fi ;;
        rate-limit|ratelimit)
            if fw_icmp_ratelimit; then msg_done "Ping rate limited"; else msg_err "Ping could not be rate limited"; rc=1; fi ;;
        allow|enable|enabled)
            _fw_profile_off "Ping limit" fortify-icmp-drop fortify-icmp6-drop fortify-icmp-limit fortify-icmp6-limit ;;
        *)  msg_warn "Profile: unknown value icmp=${icmp}"; rc=1 ;;
    esac

    if _profile_is "$section" ipv6 no; then
        # Skipped on purpose when it would cut off the admin — not a failure
        if fw_disable_ipv6; then msg_done "IPv6 disabled"; fi
    elif _profile_is "$section" ipv6 yes && grep -qs 'disable_ipv6 *= *1' "$FORTIFY_SYSCTL_FILE"; then
        # Only when Fortify switched it off itself
        if _fw_ipv6_enable; then msg_done "IPv6 is on again"; else msg_err "IPv6 could not be enabled"; rc=1; fi
    fi

    fw_save || rc=1
    return $rc
}

firewall_mod_backup_paths() {
    printf '%s\n' "$FORTIFY_SYSCTL_FILE" "$FW_NFT_FILE" "${FW_STATE_DIR}/iptables.v4" "${FW_STATE_DIR}/iptables.v6"
}

firewall_mod_after_restore() {
    local rc=0 f ip admin tag
    if [[ " $* " == *" ${FORTIFY_SYSCTL_FILE} "* || " $* " == *" /etc/sysctl.conf "* ]]; then
        if grep -qs 'disable_ipv6 *= *1' "$FORTIFY_SYSCTL_FILE" /etc/sysctl.conf && ! _fw_ipv6_may_go; then
            for f in "$FORTIFY_SYSCTL_FILE" /etc/sysctl.conf; do
                [[ -f "$f" ]] && { _sed_inplace 's/^[[:space:]]*\(net\.ipv6\.conf\.[a-z]*\.disable_ipv6\)[[:space:]]*=.*/\1 = 0/' "$f" || rc=1; }
            done
        fi
        # Keys that are no longer in a file keep their value until the next boot; IPv6 matters now
        if ! grep -qs 'disable_ipv6 *= *1' "$FORTIFY_SYSCTL_FILE" /etc/sysctl.conf; then _fw_ipv6_live_on; fi
        sysctl --system &>/dev/null || log_warn "sysctl --system reported errors"
        # That reads /etc/sysctl.conf last; at boot our own file is the last one
        if [[ -f "$FORTIFY_SYSCTL_FILE" ]]; then sysctl -p "$FORTIFY_SYSCTL_FILE" &>/dev/null || true; fi
    fi
    if [[ " $* " == *" ${FW_STATE_DIR}/"* ]]; then
        _fw_delete_all
        # Only the kind of rules that came from the backup
        if [[ " $* " == *" ${FW_NFT_FILE} "* && -f "$FW_NFT_FILE" ]]; then rm -f "${FW_STATE_DIR}"/iptables.v[46]
        elif [[ " $* " == *" ${FW_STATE_DIR}/iptables.v4 "* && -f "${FW_STATE_DIR}/iptables.v4" ]]; then rm -f "$FW_NFT_FILE"; fi
        if [[ -f "$FW_NFT_FILE" || -f "${FW_STATE_DIR}/iptables.v4" ]]; then
            sh "$FW_RESTORE_SCRIPT" 2>>"${FORTIFY_LOG}" || rc=1
            FW_BACKEND=""; fw_detect_backend
            # A block from the past must not hit the person who restores it
            for tag in fortify-antabuse-manual fortify-blocked; do
                for ip in $(fw_list_ips "$tag"); do
                    for admin in $(_admin_ips); do
                        _fw_ip_inside "$admin" "$ip" || continue
                        fw_remove_by_comment "${tag}:${ip}" exact
                        msg_warn "Not restored: the block of ${ip} (your own SSH session comes from ${admin})"
                        break
                    done
                done
            done
            # The SSH port may have changed since the backup
            fw_init_chains && fw_refresh_ssh_access && fw_save || rc=1
        fi
        if [[ $rc -eq 0 ]]; then msg_ok "Firewall rules reloaded"; else msg_err "The restored firewall rules could not be loaded"; fi
    fi
    return $rc
}

# ── Internal helpers ────────────────────────────────────────

_fw_audit_ports() {
    msg_header "Open Ports Audit"
    echo ""
    echo -e "  ${C_BOLD}Proto  Port   Reachable    Process${C_RESET}"
    echo -e "  ${C_DIM}─────  ─────  ───────────  ───────${C_RESET}"

    local proto addr port proc color scope
    while read -r proto addr port proc; do
        scope="network"; color="$C_WHITE"
        case "$addr" in 127.*|"[::1]"*|::1|"[::ffff:127."*) scope="local only" ;; esac
        if [[ "$scope" == "network" && "$proto" == "tcp" ]]; then
            case "$port" in
                22) color="$C_YELLOW" ;;
                23|25|465|587|3306|3389|5432|6379|9200|27017) color="$C_RED" ;;
            esac
        fi
        printf "  %b%-6s %-6s %-12s %s%b\n" "$color" "$proto" "$port" "$scope" "$proc" "$C_RESET"
    done < <(list_listeners | sort -u -k1,1 -k3,3n -k2,2)

    echo ""
    tui_pause
}

_fw_enable_syn_protection() {
    _sysctl_persist "net.ipv4.tcp_syncookies" "1" || msg_warn "SYN cookies could not be switched on"
    fw_syn_flood_protect
}

_fw_ipv6_live_on() {
    _fw_sysctl_is net.ipv6.conf.all.disable_ipv6 1 || return 0
    sysctl -w net.ipv6.conf.all.disable_ipv6=0 &>/dev/null || return 1
    sysctl -w net.ipv6.conf.default.disable_ipv6=0 &>/dev/null || return 1
}

_fw_ipv6_enable() { _sysctl_persist "net.ipv6.conf.all.disable_ipv6" "0" && _sysctl_persist "net.ipv6.conf.default.disable_ipv6" "0"; }

_fw_toggle_ipv6() {
    if _fw_sysctl_is net.ipv6.conf.all.disable_ipv6 1; then
        tui_confirm "Switch IPv6 on again?" || return 0
        if _fw_ipv6_enable; then
            msg_done "IPv6 enabled (a fixed IPv6 address may need a reboot to come back)"
        else msg_err "IPv6 could not be enabled"; fi
    else
        tui_confirm "Disable IPv6? Clients that connect over IPv6 lose access" || return 0
        if fw_disable_ipv6; then msg_done "IPv6 disabled"; fi
    fi
}
