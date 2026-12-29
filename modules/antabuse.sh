#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/antabuse.sh
# Cross-protocol anti-abuse: torrent, SMTP, flood detection & blocking

readonly AA_SMTP="fortify-antabuse-smtp"
readonly AA_TORRENT="fortify-antabuse-torrent"
readonly AA_RATE="fortify-antabuse-ratelimit"
readonly AA_BLOCKED="fortify-antabuse-manual"
readonly AA_ALLOWED="fortify-antabuse-whitelist"
# New connections per minute from one IP. People behind one mobile operator share an IP,
# and every page opened through a proxy makes dozens of connections.
readonly AA_DEFAULT_RATE=600
readonly AA_CONNTRACK=131072

# ── Metadata ────────────────────────────────────────────────

antabuse_name() { echo "Anti-Abuse"; }
antabuse_describe() { echo "Torrent/SMTP/flood blocking, IP block list"; }

# ── Detection ───────────────────────────────────────────────

antabuse_detect() {
    # Active whenever any proxy/VPN service is running
    # Note: can't rely on ACTIVE_MODULES here — antabuse sorts first alphabetically,
    # so ACTIVE_MODULES may not be populated yet during scan_services()
    local _proc svc
    for _proc in xray xray-linux-amd64 xray-linux-arm64 v2ray x-ui dnstt-server sing-box hysteria openvpn; do
        _pgrep_x "${_proc:0:15}" &>/dev/null && return 0   # the kernel cuts names at 15 characters
    done

    for svc in xray x-ui marzban sing-box hysteria-server openvpn-server@server openvpn@server; do
        service_is_active "$svc" 2>/dev/null && return 0
    done

    # Also active if WireGuard interfaces exist
    has_cmd wg && [[ -n "$(wg show interfaces 2>/dev/null)" ]] && return 0

    # Or if its rules are already in place
    local tag
    for tag in "$AA_SMTP" "$AA_TORRENT" "$AA_RATE" "$AA_BLOCKED"; do
        fw_has_rule out "$tag" && return 0
        fw_has_rule in "$tag" && return 0
    done
    return 1
}

antabuse_info() {
    local protections=()
    _aa_is_smtp_blocked && protections+=("SMTP")
    _aa_is_torrent_blocked && protections+=("torrent")
    _aa_has_rate_limits && protections+=("rate-limit")

    if [[ ${#protections[@]} -gt 0 ]]; then
        echo "Anti-Abuse (${protections[*]})"
    else
        echo "Anti-Abuse ${C_YELLOW}(no protections active)${C_RESET}"
    fi
}

# ── Scoring ─────────────────────────────────────────────────

antabuse_score() {
    local score=100

    _aa_is_smtp_blocked || score=$((score - 30))
    _aa_is_torrent_blocked || score=$((score - 25))
    _aa_has_rate_limits || score=$((score - 20))

    # A full connection table drops everybody. (Not readable until the module is loaded.)
    local conntrack_max
    conntrack_max=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo "")
    [[ "$conntrack_max" =~ ^[0-9]+$ && $conntrack_max -lt 65536 ]] && score=$((score - 10))

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

antabuse_findings() {
    if _aa_is_smtp_blocked; then echo "OK:SMTP ports blocked outbound (anti-spam)"
    else echo "CRITICAL:SMTP ports open — server can send spam"; fi

    if _aa_is_torrent_blocked; then echo "OK:Torrent ports blocked outbound"
    else echo "WARN:Torrent ports open (DMCA/abuse risk)"; fi

    if _aa_has_rate_limits; then echo "OK:Connection rate limiting active"
    else echo "WARN:No rate limiting (flood risk)"; fi
}

# ── Menu ────────────────────────────────────────────────────

antabuse_menu() {
    set +e
    while true; do
        # Dynamic labels: show block/unblock based on current state
        local smtp_label="Block SMTP (anti-spam)" smtp_action=_aa_block_smtp
        local torrent_label="Block torrent ports" torrent_action=_aa_block_torrent_ports
        local rate_label="Enable connection rate limiting" rate_action=_aa_enable_rate_limiting
        local dpi_label="Block torrent via DPI strings" dpi_action=_aa_block_torrent_dpi
        fw_has_rule out "$AA_SMTP" && { smtp_label="Unblock SMTP"; smtp_action=_aa_unblock_smtp; }
        fw_has_rule out "$AA_TORRENT" && { torrent_label="Unblock torrent ports"; torrent_action=_aa_unblock_torrent; }
        fw_has_rule in "$AA_RATE" && { rate_label="Disable rate limiting"; rate_action=_aa_unblock_rate; }
        _aa_has_dpi && { dpi_label="Disable torrent DPI"; dpi_action=_aa_unblock_dpi; }

        local opts=(
            "$smtp_label"
            "$torrent_label"
            "$dpi_label"
            "$rate_label"
            "Set conntrack limits"
            "Block IP or range"
            "Whitelist IP or range"
            "View / remove blocked and whitelisted IPs"
            "Remove all anti-abuse rules"
            "Apply all recommended"
            "Back"
        )
        local descs=(
            "$(_aa_smtp_status) — ports 25,465,587 outbound"
            "$(_aa_torrent_status) — common P2P ports"
            "Search packets for BitTorrent text (iptables only)"
            "$(_aa_rate_status) — new connections per IP"
            "Max concurrent connections tracked"
            "Block single IP or CIDR range (e.g. 1.2.3.0/24)"
            "Allow IP/range to bypass all blocks"
            "Show the lists and take entries off"
            "Clean removal of all Fortify anti-abuse rules"
            "Enable all anti-abuse protections"
            ""
        )

        if tui_menu "Anti-Abuse Protection" opts descs; then
            case $MENU_RESULT in
                0) $smtp_action; tui_pause ;;
                1) $torrent_action; tui_pause ;;
                2) $dpi_action; tui_pause ;;
                3) $rate_action; tui_pause ;;
                4) _aa_set_conntrack; tui_pause ;;
                5) _aa_block_ip_interactive ;;
                6) _aa_whitelist_ip_interactive ;;
                7) _aa_view_blocked ;;
                8) _aa_remove_all ;;
                9) _aa_apply_all ;;
                10) return ;;
            esac
        else
            return
        fi
    done
}

antabuse_backup_paths() {
    # Antabuse modifies sysctl and the saved firewall rules
    printf '%s\n' "$FORTIFY_SYSCTL_FILE" "$FW_NFT_FILE" "${FW_STATE_DIR}/iptables.v4" "${FW_STATE_DIR}/iptables.v6"
    if [[ -f /etc/sysctl.conf ]]; then echo "/etc/sysctl.conf"; fi
}

antabuse_apply_profile() {
    local section rc=0
    section=$(_profile_section "$1" "antabuse")
    [[ -z "$section" ]] && return 0

    fw_init_chains || return 1

    if _profile_is "$section" smtp_block yes; then _aa_block_smtp || rc=1
    elif _profile_is "$section" smtp_block no && fw_has_rule out "$AA_SMTP"; then _aa_unblock_smtp || rc=1; fi

    if _profile_is "$section" torrent_block yes; then _aa_block_torrent_ports || rc=1
    elif _profile_is "$section" torrent_block no && fw_has_rule out "$AA_TORRENT"; then _aa_unblock_torrent || rc=1; fi

    if _profile_is "$section" torrent_dpi yes; then
        # Not possible on nftables; the port block above still applies
        if [[ "$FW_BACKEND" == "iptables" ]]; then _aa_block_torrent_dpi || rc=1
        else msg_info "Torrent DPI needs the iptables backend — ports are blocked, DPI skipped"; fi
    elif _profile_is "$section" torrent_dpi no && _aa_has_dpi; then _aa_unblock_dpi || rc=1; fi

    if _profile_is "$section" flood_detection yes; then
        local rate
        rate=$(_profile_val "$section" "flood_threshold"); rate="${rate:-$AA_DEFAULT_RATE}"
        if [[ "$rate" =~ ^[1-9][0-9]{0,5}$ ]]; then _aa_limit_connections "$rate" || rc=1
        else msg_err "Profile: flood_threshold must be a number (new connections per minute): ${rate}"; rc=1; fi
    elif _profile_is "$section" flood_detection no && fw_has_rule in "$AA_RATE"; then _aa_unblock_rate || rc=1; fi

    return $rc
}

# ── Internal: Status checks ─────────────────────────────────
# These ask the kernel whether every port is really blocked, no matter who added the rule

_aa_is_smtp_blocked() { fw_is_blocked_out "$(fw_port_profile smtp || echo 25,465,587)" tcp; }

_aa_is_torrent_blocked() {
    local ports
    ports=$(fw_port_profile torrent) || return 1
    fw_is_blocked_out "$ports" tcp && fw_is_blocked_out "$ports" udp
}

_aa_has_rate_limits() { fw_has_rule in "$AA_RATE" || fw_has_rule in "fortify-syn-limit"; }
_aa_has_dpi() { fw_has_rule out "fortify-antabuse-bt-dpi"; }

_aa_smtp_status() {
    if _aa_is_smtp_blocked; then echo "${C_GREEN}blocked${C_RESET}"; else echo "${C_RED}open${C_RESET}"; fi
}

_aa_torrent_status() {
    if _aa_is_torrent_blocked; then echo "${C_GREEN}blocked${C_RESET}"; else echo "${C_RED}open${C_RESET}"; fi
}

_aa_rate_status() {
    if _aa_has_rate_limits; then echo "${C_GREEN}active${C_RESET}"; else echo "${C_YELLOW}not configured${C_RESET}"; fi
}

# ── Internal: Unblock/Remove actions ───────────────────────

# _aa_remove "message" <tag>...
_aa_remove() {
    local text="$1" tag; shift
    for tag in "$@"; do fw_remove_by_comment "$tag"; done
    fw_save || return 1
    log_info "Anti-abuse: ${text}"
    msg_done "$text"
}
_aa_unblock_smtp()    { _aa_remove "SMTP ports unblocked" "$AA_SMTP" "fortify-dnstt-smtp"; }
_aa_unblock_torrent() { _aa_remove "Torrent ports unblocked" "$AA_TORRENT" "fortify-dnstt-torrent"; }
_aa_unblock_rate()    { _aa_remove "Rate limiting removed" "$AA_RATE"; }
_aa_unblock_dpi()     { _aa_remove "Torrent DPI removed" fortify-antabuse-{bt,dht,announce}-dpi; }

_aa_remove_all() {
    if ! tui_confirm "Remove ALL anti-abuse firewall rules (also blocked and whitelisted IPs)?"; then
        return
    fi
    _aa_remove "All anti-abuse rules removed" "$AA_SMTP" "$AA_TORRENT" "$AA_RATE" "$AA_BLOCKED" "$AA_ALLOWED" \
        fortify-antabuse-{bt,dht,announce}-dpi
    tui_pause
}

# ── Internal: Block actions ────────────────────────────────

_aa_failed() { msg_err "$1 — see ${FORTIFY_LOG}"; return 1; }

_aa_block_smtp() {
    local ports
    ports=$(fw_port_profile smtp) || ports="25,465,587"
    fw_init_chains && fw_block_ports_out "$ports" tcp "$AA_SMTP" && fw_save || { _aa_failed "SMTP could not be blocked"; return 1; }
    log_info "Anti-abuse: SMTP blocked"
    msg_done "SMTP ports (${ports//,/, }) blocked outbound"
}

_aa_block_torrent_ports() {
    local ports
    ports=$(fw_port_profile torrent) || { _aa_failed "Torrent port list is missing"; return 1; }
    fw_init_chains && fw_block_ports_out "$ports" tcp "$AA_TORRENT" && fw_block_ports_out "$ports" udp "$AA_TORRENT" && \
        fw_save || { _aa_failed "Torrent ports could not be blocked"; return 1; }
    log_info "Anti-abuse: torrent ports blocked"
    msg_done "Torrent ports blocked (TCP+UDP)"
}

_aa_block_torrent_dpi() {
    local rc=0
    fw_init_chains || return 1
    fw_block_torrent_dpi || rc=$?
    if [[ $rc -eq 2 ]]; then
        msg_warn "nftables cannot search inside packets, so this works with iptables only"
        msg_info "Use port blocking here, or bittorrent blocking in Xray / sing-box (sniffing)"
        return 1
    fi
    [[ $rc -eq 0 ]] && fw_save || { _aa_failed "Torrent DPI could not be enabled"; return 1; }
    msg_done "BitTorrent DPI string matching enabled (unencrypted torrent traffic)"
}

_aa_limit_connections() {
    fw_init_chains && fw_new_conn_limit "$1" "$AA_RATE" && fw_save || { _aa_failed "Rate limit could not be enabled"; return 1; }
    msg_done "New connections limited to ${1}/min per IP"
}

_aa_enable_rate_limiting() {
    local rate
    msg_info "People behind one mobile operator share an IP. Below 300 real users notice it."
    rate=$(tui_prompt "Max new connections per IP per minute" "$AA_DEFAULT_RATE")
    [[ "$rate" =~ ^[1-9][0-9]{0,5}$ ]] || { msg_err "Invalid rate: must be a number from 1 to 999999"; return 1; }
    _aa_limit_connections "$rate"
}

# Never lower a value that the server already has
_aa_raise_conntrack() {
    local current
    current=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo 0)
    [[ "$current" =~ ^[0-9]+$ ]] || current=0
    if [[ $current -ge $AA_CONNTRACK ]]; then
        msg_ok "conntrack max is already ${current}"
    elif _sysctl_persist "net.netfilter.nf_conntrack_max" "$AA_CONNTRACK"; then
        msg_done "conntrack max set to ${AA_CONNTRACK}"
    else
        msg_warn "conntrack max could not be set now (container?)"
    fi
}

_aa_set_conntrack() {
    local current new_max
    current=$(sysctl -n net.netfilter.nf_conntrack_max 2>/dev/null || echo "unknown")
    msg_info "Current conntrack max: ${current}"

    new_max=$(tui_prompt "New conntrack max" "$AA_CONNTRACK")
    [[ "$new_max" =~ ^[1-9][0-9]{3,8}$ && "$new_max" -ge 16384 ]] || { msg_err "Invalid value: must be a number of at least 16384"; return 1; }

    if _sysctl_persist "net.netfilter.nf_conntrack_max" "$new_max"; then
        msg_done "conntrack max set to ${new_max}"
    else
        msg_err "The kernel did not accept this value"
        return 1
    fi
}

_aa_ask_ip() {
    local ip
    ip=$(tui_prompt "$1") || return 1
    ip="${ip//[[:space:]]/}"
    [[ -n "$ip" ]] || return 1
    if ! is_valid_ip "$ip" && ! is_valid_cidr "$ip"; then
        msg_err "Invalid IP/CIDR: ${ip}"
        return 1
    fi
    echo "$ip"
}

_aa_block_ip_interactive() {
    local ip
    if ip=$(_aa_ask_ip "IP or CIDR range to block (e.g. 1.2.3.4 or 10.0.0.0/8)"); then
        if fw_init_chains && fw_block_ip "$ip" "$AA_BLOCKED" && fw_save; then msg_done "Blocked: ${ip}"
        else msg_err "Not blocked: ${ip}"; fi
    fi
    tui_pause
}

_aa_whitelist_ip_interactive() {
    local ip
    if ip=$(_aa_ask_ip "IP or CIDR range to whitelist (e.g. 1.2.3.4 or 10.0.0.0/8)"); then
        if fw_init_chains && fw_allow_ip "$ip" "$AA_ALLOWED" && fw_save; then
            msg_done "Whitelisted: ${ip} (Fortify's own blocks and limits no longer apply to it)"
        else msg_err "Not whitelisted: ${ip}"; fi
    fi
    tui_pause
}

_aa_view_blocked() {
    local ips=() tags=() ip n
    while IFS= read -r ip; do [[ -n "$ip" ]] && { ips+=("$ip"); tags+=("$AA_BLOCKED"); }; done < <(fw_list_ips "$AA_BLOCKED")
    local blocked=${#ips[@]}
    while IFS= read -r ip; do [[ -n "$ip" ]] && { ips+=("$ip"); tags+=("$AA_ALLOWED"); }; done < <(fw_list_ips "$AA_ALLOWED")

    msg_header "Blocked and whitelisted IPs"
    msg_info "${blocked} blocked, $(( ${#ips[@]} - blocked )) whitelisted"
    for n in "${!ips[@]}"; do
        if [[ "${tags[$n]}" == "$AA_BLOCKED" ]]; then echo -e "  $((n + 1))) ${C_RED}blocked${C_RESET}      ${ips[$n]}"
        else echo -e "  $((n + 1))) ${C_GREEN}whitelisted${C_RESET}  ${ips[$n]}"; fi
    done
    if [[ ${#ips[@]} -gt 0 ]]; then
        n=$(tui_prompt "Number to remove (Enter = none)")
        if [[ "$n" =~ ^[1-9][0-9]{0,4}$ && $n -le ${#ips[@]} ]]; then
            fw_remove_by_comment "${tags[$((n - 1))]}:${ips[$((n - 1))]}" exact
            fw_save && msg_done "Removed: ${ips[$((n - 1))]}"
        fi
    fi
    tui_pause
}

_aa_apply_all() {
    if ! tui_confirm "Enable all anti-abuse protections?"; then
        return
    fi
    local rc=0
    _aa_block_smtp || rc=1
    _aa_block_torrent_ports || rc=1
    _aa_limit_connections "$AA_DEFAULT_RATE" || rc=1
    _aa_raise_conntrack
    if [[ $rc -eq 0 ]]; then msg_done "All anti-abuse protections enabled!"
    else msg_err "Some protections could not be enabled"; fi
    tui_pause
}
