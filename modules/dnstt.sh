#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/dnstt.sh
# DNSTT DNS tunnel server security hardening

DNSTT_PID=""
DNSTT_PORT=""
DNSTT_SOCKS=""
# A tunnel sends hundreds of queries per second, and all users of one public DNS resolver
# arrive from the resolver's IP. A low limit would stop the tunnel itself.
readonly DNSTT_DEFAULT_RATE=1000

# ── Metadata ────────────────────────────────────────────────

dnstt_name() { echo "DNSTT"; }
dnstt_describe() { echo "DNS tunnel rate-limiting, abuse protection, firewall"; }

# ── Detection ───────────────────────────────────────────────

dnstt_detect() {
    DNSTT_PORT=""; DNSTT_SOCKS=""
    DNSTT_PID=$(_pgrep_x "dnstt-server" 2>/dev/null | head -n1 || true)
    [[ "$DNSTT_PID" =~ ^[0-9]+$ ]] || DNSTT_PID=""
    [[ -n "$DNSTT_PID" ]] || service_is_active dnstt 2>/dev/null || return 1

    if [[ -n "$DNSTT_PID" ]]; then
        DNSTT_PORT=$(_udp_port_of_pid "$DNSTT_PID")
        # dnstt-server [-udp ADDR] -privkey-file FILE DOMAIN UPSTREAM — the upstream comes last
        local last
        last=$(tr '\0' '\n' < "/proc/${DNSTT_PID}/cmdline" 2>/dev/null | tail -n1 || true)
        [[ "$last" =~ :([0-9]{1,5})$ ]] && DNSTT_SOCKS="${BASH_REMATCH[1]}"
    fi
    [[ -n "$DNSTT_PORT" ]] || DNSTT_PORT="53"
    return 0
}

dnstt_info() {
    local info="DNSTT server"
    if [[ -n "$DNSTT_PID" ]]; then
        info+=" :${DNSTT_PORT} (PID ${DNSTT_PID})"
    else
        info+=" ${C_RED}(stopped)${C_RESET}"
    fi
    echo "$info"
}

# ── Scoring ─────────────────────────────────────────────────

_dnstt_smtp_blocked()    { fw_is_blocked_out "$(fw_port_profile smtp || echo 25,465,587)" tcp; }
_dnstt_torrent_blocked() { local p; p=$(fw_port_profile torrent) && fw_is_blocked_out "$p" tcp && fw_is_blocked_out "$p" udp; }

# The SOCKS port behind the tunnel must not be reachable from outside
_dnstt_socks_exposed() {
    [[ -n "$DNSTT_SOCKS" && "$DNSTT_SOCKS" != "$(_dnstt_ssh_port)" ]] || return 1
    [[ -n "$(list_listeners | awk -v p="$DNSTT_SOCKS" '$1 == "tcp" && $3 == p && $2 !~ /^(127\.|\[::1\]|::1)/')" ]] || return 1
    ! fw_has_rule in "fortify-dnstt-socks"
}
_dnstt_ssh_port() { _fw_ssh_ports | grep -x "${DNSTT_SOCKS:-0}" || true; }

dnstt_score() {
    local score=100
    fw_has_rule in "fortify-dnstt-ratelimit" || score=$((score - 30))
    _dnstt_socks_exposed && score=$((score - 25))
    _dnstt_smtp_blocked || score=$((score - 25))
    _dnstt_torrent_blocked || score=$((score - 10))
    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

dnstt_findings() {
    if fw_has_rule in "fortify-dnstt-ratelimit"; then echo "OK:DNS query rate limiting active"
    else echo "WARN:No rate limiting on DNS port ${DNSTT_PORT} (flood risk)"; fi

    if _dnstt_socks_exposed; then echo "CRITICAL:Tunnel upstream port ${DNSTT_SOCKS} is open to everyone (open proxy)"; fi

    if _dnstt_smtp_blocked; then echo "OK:SMTP blocked through tunnel"
    else echo "WARN:SMTP not blocked (tunnel can be used for spam)"; fi
}

# ── Menu ────────────────────────────────────────────────────

dnstt_menu() {
    set +e
    while true; do
        local opts=(
            "Rate-limit DNS queries per IP"
            "Close the SOCKS port from outside"
            "Block SMTP through tunnel"
            "Block torrent ports through tunnel"
            "Open the DNS port in the firewall"
            "View DNSTT status"
            "Back"
        )
        local rate_st="off" socks_st="not reachable from outside" smtp_st="open" bt_st="open"
        fw_has_rule in "fortify-dnstt-ratelimit" && rate_st="active"
        _dnstt_socks_exposed && socks_st="OPEN to everyone"
        _dnstt_smtp_blocked && smtp_st="blocked"
        _dnstt_torrent_blocked && bt_st="blocked"
        local descs=(
            "${rate_st} — stops floods, high enough for real tunnels"
            "${socks_st}"
            "${smtp_st} — ports 25,465,587 outbound"
            "${bt_st} — common torrent ports outbound"
            "Allow UDP ${DNSTT_PORT}, also in ufw/firewalld"
            ""
            ""
        )

        if tui_menu "DNSTT Security (:${DNSTT_PORT})" opts descs; then
            case $MENU_RESULT in
                0) _dnstt_rate_limit; tui_pause ;;
                1) _dnstt_close_socks; tui_pause ;;
                2) fw_block_profile smtp; tui_pause ;;
                3) fw_block_profile torrent; tui_pause ;;
                4) fw_open_service "$DNSTT_PORT" udp "fortify-dnstt" DNSTT; tui_pause ;;
                5) _dnstt_status ;;
                6) return ;;
            esac
        else
            return
        fi
    done
}

# ── Internal ────────────────────────────────────────────────

_dnstt_rate_limit() {
    local rate
    msg_info "One user needs 100-300 queries per second. Users of one DNS resolver share its IP."
    rate=$(tui_prompt "Max DNS queries per IP per second" "$DNSTT_DEFAULT_RATE")
    [[ "$rate" =~ ^[1-9][0-9]{0,4}$ && "$rate" -ge 50 ]] || { msg_err "Invalid rate: must be a number from 50 to 99999"; return 1; }

    if fw_init_chains && fw_rate_limit "$DNSTT_PORT" udp "${rate}/second" "fortify-dnstt-ratelimit" && fw_save; then
        msg_done "DNS queries rate-limited to ${rate}/sec per IP"
    else
        msg_err "Rate limit could not be set — see ${FORTIFY_LOG}"
        return 1
    fi
}

_dnstt_close_socks() {
    local port
    port=$(tui_prompt "SOCKS/upstream port behind the tunnel" "${DNSTT_SOCKS:-1080}")
    is_valid_port "$port" || { msg_err "Invalid port"; return 1; }
    if _fw_ssh_ports | grep -qx "$port"; then msg_err "Port ${port} is your SSH port — not closed"; return 1; fi
    fw_remove_by_comment "fortify-dnstt-socks"
    # Loopback stays open, so the tunnel itself still reaches it
    if fw_init_chains && fw_block_port_in "$port" tcp "fortify-dnstt-socks" && fw_save; then
        msg_done "Port ${port} is closed from outside; the tunnel still uses it"
    else
        msg_err "Port could not be closed — see ${FORTIFY_LOG}"
        return 1
    fi
}

dnstt_backup_paths() {
    # DNSTT is configured via command-line args, not a config file.
    # Back up the systemd unit which captures the launch parameters.
    local unit
    for unit in /etc/systemd/system/dnstt*.service; do
        [[ -f "$unit" ]] && echo "$unit"
    done
    return 0
}

_dnstt_status() {
    msg_header "DNSTT Status"

    if [[ -n "$DNSTT_PID" ]]; then
        msg_ok "dnstt-server running (PID ${DNSTT_PID})"
        echo ""
        echo -e "  ${C_DIM}Process:${C_RESET}"
        ps -p "$DNSTT_PID" -o pid,user,vsz,rss,args 2>/dev/null | sed 's/^/    /'
        echo ""
        echo -e "  ${C_DIM}Listening sockets:${C_RESET}"
        list_listeners | awk '$4 ~ /^dnstt/ { print "    " $1 " " $2 ":" $3 }'
    else
        msg_warn "dnstt-server is not running"
    fi

    tui_pause
}
