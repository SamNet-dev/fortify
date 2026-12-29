#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════╗
# ║  Fortify — Universal Proxy & VPN Security Hardener      ║
# ║  https://github.com/SamNet-dev/fortify                  ║
# ║  Harden everything. Trust nothing.                      ║
# ╚══════════════════════════════════════════════════════════╝

set -euo pipefail

# ── Resolve install directory ───────────────────────────────
# Resolve symlinks to find real install directory
_self="${BASH_SOURCE[0]}"
_self="$(readlink -f "$_self" 2>/dev/null || echo "$_self")"
SCRIPT_DIR="$(cd "$(dirname "$_self")" && pwd)"
export FORTIFY_DIR="${FORTIFY_DIR:-${SCRIPT_DIR}}"

# cron and "su" often leave out the sbin directories
export PATH="${PATH}:/usr/local/sbin:/usr/sbin:/sbin"

# Tool output is parsed in English, and the menus need UTF-8 to line up
for _loc in C.UTF-8 C.utf8 en_US.UTF-8; do
    if [[ "$(LC_ALL=$_loc locale charmap 2>/dev/null)" == "UTF-8" ]]; then export LC_ALL=$_loc; break; fi
done

# ── Source core modules ─────────────────────────────────────
for _src in utils tui backup firewall loader scorer notify updater deployer; do
    source "${FORTIFY_DIR}/core/${_src}.sh" || { echo "FATAL: Failed to load core/${_src}.sh" >&2; exit 1; }
done

# ── CLI argument parsing ────────────────────────────────────
ACTION=""
ACTION_ARG=""

_set_action() {
    [[ -n "$ACTION" ]] && { echo "Error: --${ACTION} and $1 cannot be used together" >&2; exit 1; }
    ACTION="$2"
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --scan)        _set_action "$1" "scan" ;;
            --profile)
                _set_action "$1" "profile"
                ACTION_ARG="${2:-}"
                [[ -z "$ACTION_ARG" || "$ACTION_ARG" == -* ]] && { echo "Error: --profile requires a name ($(profile_names | paste -sd, | sed 's/,/, /g'))" >&2; exit 1; }
                shift
                ;;
            --harden-all)  _set_action "$1" "harden-all" ;;
            --deploy)      _set_action "$1" "deploy" ;;
            --backup)      _set_action "$1" "backup" ;;
            --restore)
                _set_action "$1" "restore"
                ACTION_ARG="${2:-}"
                [[ -z "$ACTION_ARG" || "$ACTION_ARG" == -* ]] && { echo "Error: --restore requires a backup name or number (see --list-backups)" >&2; exit 1; }
                shift
                ;;
            --list-backups) _set_action "$1" "list-backups" ;;
            --update)      _set_action "$1" "update" ;;
            --update-geodat) _set_action "$1" "update-geodat" ;;
            --uninstall)   _set_action "$1" "uninstall" ;;
            --status)      _set_action "$1" "status" ;;
            --json)        _set_action "$1" "json" ;;
            --dry-run)     export FORTIFY_DRY_RUN=1 ;;
            --verify)      _set_action "$1" "verify" ;;
            --debug)       export FORTIFY_DEBUG=1 ;;
            --help|-h)     _set_action "$1" "help" ;;
            --version|-v)  _set_action "$1" "version" ;;
            *)
                msg_err "Unknown option: $1"
                msg_info "Run 'fortify --help' for usage" >&2
                exit 1
                ;;
        esac
        shift
    done
}

# ── Help ────────────────────────────────────────────────────
show_help() {
    echo -e "${C_BOLD}Fortify${C_RESET} v${FORTIFY_VERSION} — Universal Proxy & VPN Security Hardener"
    echo ""
    echo -e "${C_BOLD}Usage:${C_RESET}"
    echo "  fortify                       Launch interactive TUI"
    echo "  fortify --scan                Scan and print security score"
    echo "  fortify --profile <name>      Apply a security profile"
    echo "  fortify --harden-all          Same as --profile paranoid"
    echo "  fortify --backup              Backup all managed configs"
    echo "  fortify --list-backups        Show all backups"
    echo "  fortify --restore <name>      Restore from a backup (name or list number)"
    echo "  fortify --deploy              Deploy new proxy/VPN backend"
    echo "  fortify --update              Update Fortify + geo-databases"
    echo "  fortify --update-geodat       Update only geo-databases"
    echo "  fortify --status              One-line status (for monitoring)"
    echo "  fortify --json                JSON security report"
    echo "  fortify --verify              Health check — verify rules and services"
    echo "  fortify --uninstall           Remove Fortify cleanly"
    echo ""
    echo -e "${C_BOLD}Options:${C_RESET}"
    echo "  --dry-run                     Preview changes without applying them"
    echo "  --debug                       Enable debug logging (combine with any command)"
    echo "  --help, -h                    Show this help"
    echo "  --version, -v                 Show version"
    echo ""
    echo -e "${C_BOLD}Profiles:${C_RESET}"
    echo "  public-share     Maximum security for publicly shared configs"
    echo "  private-use      Moderate security for personal use"
    echo "  reseller         Anti-abuse + monitoring for resellers"
    echo "  paranoid         Maximum lockdown"
}

# ── Non-interactive: Scan ───────────────────────────────────
do_scan() {
    msg_header "Fortify Security Scan"
    spinner_start "Scanning services..."
    load_modules || { spinner_stop; msg_err "Failed to load modules"; exit 1; }
    scan_services || { log_warn "scan_services encountered errors"; msg_warn "Some services could not be scanned"; }
    score_all_modules || { log_warn "score_all_modules encountered errors"; msg_warn "Some modules could not be scored"; }
    spinner_stop

    # Print detected services
    echo -e "\n  ${C_BOLD}Detected Services:${C_RESET}"
    if [[ ${#ACTIVE_MODULES[@]} -eq 0 ]]; then
        echo -e "  ${C_DIM}No services detected${C_RESET}"
    else
        local total=${#ACTIVE_MODULES[@]} idx=0 mod is_last score status
        for mod in "${ACTIVE_MODULES[@]}"; do
            idx=$((idx + 1))
            is_last=0
            [[ $idx -eq $total ]] && is_last=1
            score=${MODULE_SCORES[$mod]:-0}
            status="green"
            [[ $score -lt 70 ]] && status="yellow"
            [[ $score -lt 40 ]] && status="red"
            tui_tree_item "$is_last" "$(module_info "$mod") (score: ${score})" "$status"
        done
    fi

    echo ""
    print_score_dashboard
    echo ""
    print_findings_summary
}

# ── Non-interactive: Status ─────────────────────────────────
do_status() {
    load_modules 2>>"${FORTIFY_LOG}" || { echo "fortify error=module_load_failed"; return 1; }
    scan_services 2>>"${FORTIFY_LOG}" || log_warn "scan_services failed in do_status"
    score_all_modules 2>>"${FORTIFY_LOG}" || log_warn "score_all_modules failed in do_status"
    local overall
    overall=$(calculate_overall_score)
    local grade
    grade=$(get_grade "$overall")
    echo "fortify score=${overall} grade=${grade} modules=${#ACTIVE_MODULES[@]}"
}

# ── Non-interactive: JSON report ────────────────────────────
do_json() {
    load_modules 2>>"${FORTIFY_LOG}" || { echo '{"error":"module_load_failed"}'; return 1; }
    scan_services 2>>"${FORTIFY_LOG}" || log_warn "scan_services failed in do_json"
    score_all_modules 2>>"${FORTIFY_LOG}" || log_warn "score_all_modules failed in do_json"
    generate_json_report
}

# ── Non-interactive: Backup ─────────────────────────────────
do_backup() {
    load_modules || { msg_err "Failed to load modules"; return 1; }
    scan_services || { log_warn "scan_services encountered errors in do_backup"; msg_warn "Some services could not be scanned"; }
    local paths=()
    local line
    while IFS= read -r line; do
        [[ -n "$line" ]] && paths+=("$line")
    done < <(get_all_backup_paths)

    if [[ ${#paths[@]} -eq 0 ]]; then
        msg_err "No config paths found to backup"
        return 1
    fi

    backup_create "manual" "${paths[@]}"
}

# ── Uninstall ──────────────────────────────────────────────
do_uninstall() {
    # Only delete a directory that the installer made, never somebody's git checkout elsewhere
    local remove_dir=0
    case "$FORTIFY_DIR" in
        /opt/fortify|/usr/local/fortify) [[ -f "${FORTIFY_DIR}/fortify.sh" ]] && remove_dir=1 ;;
    esac

    echo ""
    msg_warn "This will remove Fortify from your system:"
    if [[ $remove_dir -eq 1 ]]; then echo -e "  - Remove ${FORTIFY_DIR}"
    else echo -e "  - Keep ${FORTIFY_DIR} (not an installed copy, delete it yourself)"; fi
    echo -e "  - Remove the 'fortify' command, its cron job and log rotation"
    echo -e "  - Remove all Fortify firewall rules, now and at boot"
    echo -e "  - Remove Fortify's kernel settings (IPv6 comes back if Fortify switched it off)"
    echo -e "  - Remove /etc/fortify (notification settings)"
    echo -e "  - Keep changes in your proxy/VPN configs"
    echo -e "  - Keep ${FORTIFY_BACKUP_DIR} (your backups are safe)"
    echo -e "  - Keep ${FORTIFY_LOG}"
    echo ""
    if is_dry_run; then
        msg_info "[DRY-RUN] Nothing was removed"
        return 0
    fi

    if ! confirm "Proceed with uninstall?" "n"; then
        msg_info "Uninstall cancelled"
        return 0
    fi

    load_modules &>/dev/null || true
    local undo_ssh=0
    if [[ -f "$SSH_DROPIN" || -f "$SSH_JAIL" ]] || grep -qsF "$SSH_BLOCK_BEGIN" "$SSH_CONFIG"; then
        msg_info "SSH hardening (${SSH_DROPIN}, fail2ban) can stay: it works without Fortify."
        if confirm "Remove the SSH hardening too? (password login may become possible again)" "n"; then undo_ssh=1; fi
    fi

    tui_critical_begin
    _fw_delete_all
    fw_remove_persistence
    msg_ok "Firewall rules removed"

    if [[ $undo_ssh -eq 1 ]]; then
        if ssh_remove_hardening; then msg_ok "SSH hardening removed"; else msg_warn "SSH hardening could not be removed — it stays active"; fi
    fi

    if [[ -f "$FORTIFY_SYSCTL_FILE" ]]; then
        rm -f "$FORTIFY_SYSCTL_FILE"
        _fw_ipv6_live_on || true
    fi
    # Version 0.9 wrote into this file, without a mark that it did
    if grep -qsE '^[[:space:]]*net\.ipv6\.conf\.[a-z]+\.disable_ipv6[[:space:]]*=[[:space:]]*1' /etc/sysctl.conf; then
        msg_warn "IPv6 is also switched off in /etc/sysctl.conf. Delete those lines if you want it back after a reboot"
    fi
    rm -f /etc/modules-load.d/fortify.conf /etc/cron.d/fortify-geodat /etc/logrotate.d/fortify
    rm -f /etc/fortify/notify.conf /var/lib/fortify/last-score
    rmdir /etc/fortify 2>/dev/null || true
    if [[ "$(readlink -f /usr/local/bin/fortify 2>/dev/null)" == "${FORTIFY_DIR}/fortify.sh" ]]; then
        rm -f /usr/local/bin/fortify
    fi
    log_security "uninstall" "system" "$FORTIFY_DIR"
    if [[ $remove_dir -eq 1 ]]; then
        rm -rf "$FORTIFY_DIR"
        rm -rf "${FORTIFY_DIR}.previous"
    fi
    tui_critical_end

    msg_ok "Fortify has been uninstalled."
    msg_info "Backups preserved at ${FORTIFY_BACKUP_DIR}/"
    msg_info "Log preserved at ${FORTIFY_LOG}"
    if compgen -G "${FORTIFY_DIR}.backup.*" >/dev/null; then
        msg_info "Copies made by the old installer can be deleted: ${FORTIFY_DIR}.backup.*"
    fi
}

# ── Non-interactive: Health check ─────────────────────────
# Exit status 0 = everything that Fortify set up is working
do_health_check() {
    msg_header "Fortify Health Check"
    _HC_PASS=0; _HC_FAIL=0

    # Loading a module turns "set -e" on again; a failed check must not end the list
    local rc=0
    load_modules 2>/dev/null || rc=1; set +e; _hc $rc "Module loader (${#LOADED_MODULES[@]} modules)"
    scan_services 2>/dev/null; _hc $? "Service detection (${#ACTIVE_MODULES[@]} active)"
    [[ "$FW_BACKEND" != "none" ]]; _hc $? "Firewall backend: ${FW_BACKEND}"

    if fw_has_rule in "fortify-ssh-safety"; then
        _hc 0 "Firewall rules are loaded"
        if [[ "$INIT_SYSTEM" == "systemd" ]]; then
            systemctl is-enabled --quiet fortify-firewall.service 2>/dev/null; _hc $? "Firewall rules are restored at boot"
        fi
        local p
        for p in $(_fw_ssh_ports); do
            fw_has_rule in "fortify-ssh-safety:tcp/${p}"; _hc $? "SSH port ${p} is always allowed"
        done
        _fw_live out && _fw_live fwd; _hc $? "Outgoing and routed traffic passes the rules"
    elif [[ -f "$FW_NFT_FILE" || -f "${FW_STATE_DIR}/iptables.v4" ]]; then
        _hc 1 "Firewall rules are saved but not loaded (run: systemctl restart fortify-firewall)"
    else
        msg_info "Firewall rules: none set up yet"
    fi

    if has_cmd sshd; then _ssh_test; _hc $? "SSH configuration is valid"; fi
    if [[ -f "$SSH_JAIL" ]]; then _ssh_has_fail2ban && _ssh_jail_ports_ok; _hc $? "fail2ban guards the SSH port"; fi
    [[ -w "$FORTIFY_LOG" ]]; _hc $? "Log file is writable"
    [[ -d "$FORTIFY_BACKUP_DIR" && -w "$FORTIFY_BACKUP_DIR" ]]; _hc $? "Backup directory is writable"

    echo ""
    if [[ $_HC_FAIL -eq 0 ]]; then
        msg_ok "${C_BOLD}Health check passed${C_RESET} (${_HC_PASS} checks OK)"
        return 0
    fi
    msg_warn "${C_BOLD}Health check: ${_HC_PASS} passed, ${_HC_FAIL} failed${C_RESET}"
    return 1
}
_hc() {
    if [[ $1 -eq 0 ]]; then msg_ok "$2"; _HC_PASS=$((_HC_PASS + 1))
    else msg_err "FAILED: $2"; _HC_FAIL=$((_HC_FAIL + 1)); fi
}

# ── Interactive TUI: Main Dashboard ─────────────────────────
draw_dashboard() {
    set +e
    local w rows
    w=$(get_term_width)
    [[ $w -gt 68 ]] && w=68
    rows=$(tui_rows)

    # Clean redraw (cursor home + clear to end — no flicker, no stale content)
    screen_clear

    tui_box_top "$w"
    tui_box_line "$w" "  ${C_BOLD}${SYM_SHIELD} Fortify${C_RESET} v${FORTIFY_VERSION}  ${C_DIM}Harden everything. Trust nothing.${C_RESET}" "left"
    tui_box_line "$w" "  ${C_DIM}by Sam — SamNet Technologies${C_RESET}" "left"
    tui_box_sep "$w"

    # Services: the number opens the module's menu
    local total=${#ACTIVE_MODULES[@]} idx=0 mod score sym
    for mod in "${ACTIVE_MODULES[@]}"; do
        idx=$((idx + 1))
        score=${MODULE_SCORES[$mod]:-0}
        sym="${C_GREEN}${SYM_CHECK}${C_RESET}"
        [[ $score -lt 70 ]] && sym="${C_YELLOW}${SYM_WARN}${C_RESET}"
        [[ $score -lt 40 ]] && sym="${C_RED}${SYM_CROSS}${C_RESET}"
        tui_box_line "$w" "  ${C_CYAN}[${idx}]${C_RESET} ${sym} $(printf '%3d' "$score")  $(module_info "$mod")"
    done
    [[ $total -eq 0 ]] && tui_box_line "$w" "  ${C_DIM}No services detected${C_RESET}"
    tui_box_empty "$w"

    local overall
    overall=$(calculate_overall_score)
    tui_box_line "$w" "  ${C_BOLD}Security Score:${C_RESET} $(tui_progress_bar "$overall" 100 20)  $(get_grade_color "$overall")[$(get_grade "$overall")]${C_RESET}"

    # As many findings as fit on the screen
    local room=$((rows - total - 15)) line
    [[ $room -gt 7 ]] && room=7
    if [[ $room -ge 1 ]]; then
        while IFS= read -r line; do
            [[ -n "$line" ]] && tui_box_line "$w" "$line"
        done < <(print_findings_summary "$room" 2>/dev/null)
    fi

    tui_box_sep "$w"
    tui_box_line "$w" "  ${C_DIM}[d] Deploy  [p] Profile  [b] Backup  [n] Notify${C_RESET}"
    tui_box_line "$w" "  ${C_DIM}[u] Update  [r] Rescan   [h] Help    [q] Quit${C_RESET}"
    tui_box_bottom "$w"
}

# ── Interactive TUI: Main loop ──────────────────────────────
run_tui() {
    if [[ ! -t 0 ]]; then
        msg_err "TUI requires an interactive terminal. Use --scan for non-interactive mode."
        exit 1
    fi
    cursor_hide

    # Disable set -e for interactive TUI (menus return non-zero on cancel, which is normal)
    set +e

    # Initial scan
    spinner_start "Scanning services..."
    load_modules || { spinner_stop; msg_err "Failed to load modules"; exit 1; }
    scan_services || log_warn "scan_services encountered errors during TUI init"
    score_all_modules || log_warn "score_all_modules encountered errors during TUI init"
    spinner_stop
    set +e  # TUI loop: menus/actions return non-zero on cancel — that's normal, not an error

    while true; do
        draw_dashboard

        printf '  %bEnter choice:%b ' "${C_CYAN}" "${C_RESET}"
        cursor_show
        # Flush any leftover input from previous menu
        while IFS= read -rsn1 -t 0.05 _ 2>/dev/null; do :; done
        local key
        read_key; key="$KEY"
        cursor_hide

        case "$key" in
            [1-9])
                local idx=$((key - 1))
                if [[ $idx -lt ${#ACTIVE_MODULES[@]} ]]; then
                    local mod="${ACTIVE_MODULES[$idx]}"
                    cursor_show
                    "${mod}_menu"
                    cursor_hide
                    # A module can change what is running (ports, services)
                    scan_services || true
                    invalidate_scores
                    score_all_modules || true
                fi
                ;;
            d|D)
                cursor_show
                run_deploy_menu
                cursor_hide
                # Rescan after deploy
                spinner_start "Rescanning..."
                scan_services || true
                invalidate_scores
                score_all_modules || true
                spinner_stop
                ;;
            p|P)
                cursor_show
                local applied=0
                run_profile_picker
                cursor_hide
                if [[ $applied -eq 1 ]]; then
                    spinner_start "Rescanning..."
                    scan_services || true
                    invalidate_scores
                    score_all_modules || log_warn "Re-scoring failed after profile apply"
                    spinner_stop
                fi
                ;;
            b|B)
                cursor_show
                run_backup_menu
                cursor_hide
                ;;
            n|N)
                cursor_show
                notify_setup_menu
                cursor_hide
                ;;
            u|U)
                cursor_show
                updater_menu
                cursor_hide
                ;;
            h|H)
                cursor_show
                run_help_menu
                cursor_hide
                ;;
            r|R)
                spinner_start "Rescanning..."
                scan_services || log_warn "Rescan encountered errors"
                invalidate_scores
                score_all_modules || log_warn "Re-scoring encountered errors"
                spinner_stop
                ;;
            q|Q|EOF)
                cursor_show
                screen_clear
                msg_ok "Fortify session ended. Stay secure!"
                exit 0
                ;;
        esac
    done
}

# ── Help system ────────────────────────────────────────────
run_help_menu() {
    local opts=(
        "About Fortify"
        "Xray / VLESS / VMess"
        "WireGuard"
        "DNS Tunneling (DNSTT)"
        "sing-box"
        "Hysteria 2"
        "OpenVPN"
        "SSH Hardening"
        "Firewall & Anti-Abuse"
        "Profiles & Scoring"
        "Back"
    )
    local descs=(
        "What is Fortify and how it works"
        "Xray-core, 3X-UI, Marzban, Reality"
        "Fast modern VPN with peer management"
        "Route traffic through DNS queries"
        "Universal proxy platform"
        "QUIC-based high-speed proxy"
        "Traditional VPN with TLS hardening"
        "SSH security, fail2ban, key-only auth"
        "iptables/nft rules, rate limiting, DPI"
        "Security profiles and scoring system"
        "Return to dashboard"
    )

    while true; do
        if tui_menu "Help & Documentation" opts descs; then
            case $MENU_RESULT in
                0)  _help_about ;;
                1)  _help_xray ;;
                2)  _help_wireguard ;;
                3)  _help_dnstt ;;
                4)  _help_singbox ;;
                5)  _help_hysteria ;;
                6)  _help_openvpn ;;
                7)  _help_ssh ;;
                8)  _help_firewall ;;
                9)  _help_profiles ;;
                10) return ;;
            esac
        else
            return
        fi
    done
}

_help_page() {
    local title="$1"; shift
    echo ""
    msg_header "$title"
    echo ""
    for line in "$@"; do
        echo -e "  $line"
    done
    echo ""
    tui_pause
}

_help_about() {
    _help_page "About Fortify" \
        "${C_BOLD}Fortify${C_RESET} v${FORTIFY_VERSION}" \
        "${C_DIM}Harden everything. Trust nothing.${C_RESET}" \
        "" \
        "Universal security hardener for proxy and VPN servers." \
        "Auto-detects running services, scores their security posture," \
        "and hardens them with one-click profiles or granular controls." \
        "" \
        "${C_BOLD}Supported backends:${C_RESET}" \
        "  Xray (VLESS/VMess/Trojan) | WireGuard | sing-box" \
        "  Hysteria 2 | OpenVPN | DNSTT | SSH | nftables/iptables" \
        "" \
        "${C_BOLD}Recommended workflow:${C_RESET}" \
        "  1. Install your proxy/VPN backend separately" \
        "  2. Run ${C_CYAN}fortify${C_RESET} to auto-detect and harden it" \
        "  3. Use the Deploy menu for quick setup if needed" \
        "" \
        "${C_BOLD}CLI usage:${C_RESET}" \
        "  ${C_CYAN}fortify${C_RESET}                  Interactive TUI" \
        "  ${C_CYAN}fortify --scan${C_RESET}            Full security scan" \
        "  ${C_CYAN}fortify --status${C_RESET}          One-line score" \
        "  ${C_CYAN}fortify --json${C_RESET}            JSON report" \
        "  ${C_CYAN}fortify --profile NAME${C_RESET}    Apply hardening profile" \
        "  ${C_CYAN}fortify --deploy${C_RESET}          Deploy a new backend" \
        "  ${C_CYAN}fortify --backup${C_RESET}          Backup all configs" \
        "" \
        "${C_BOLD}Install:${C_RESET}" \
        "  ${C_CYAN}bash <(curl -sL https://github.com/SamNet-dev/fortify/raw/main/install.sh)${C_RESET}" \
        "" \
        "${C_BOLD}Path:${C_RESET} /opt/fortify/ | ${C_BOLD}Binary:${C_RESET} /usr/local/bin/fortify" \
        "" \
        "${C_DIM}Created by ${C_RESET}${C_BOLD}Sam — SamNet Technologies${C_RESET}" \
        "${C_DIM}github.com/SamNet-dev/fortify${C_RESET}"
}

_help_xray() {
    _help_page "Xray / VLESS / VMess" \
        "${C_BOLD}Xray-core${C_RESET} is a high-performance proxy platform supporting" \
        "VLESS, VMess, Trojan, and Shadowsocks protocols." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects Xray, 3X-UI, Marzban, and Hiddify panels" \
        "  ${C_CYAN}*${C_RESET} Enables traffic sniffing (protocol detection)" \
        "  ${C_CYAN}*${C_RESET} Blocks geo-regions (CN, RU, IR, etc.)" \
        "  ${C_CYAN}*${C_RESET} Blocks private IP ranges (anti-probe)" \
        "  ${C_CYAN}*${C_RESET} Blocks torrent/SMTP/database ports via routing" \
        "  ${C_CYAN}*${C_RESET} Ads/adult domain blocking via geosite" \
        "" \
        "${C_BOLD}Deploy options:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Xray-core standalone (VLESS+TCP, VLESS+WS, VMess+WS)" \
        "  ${C_CYAN}*${C_RESET} 3X-UI panel — web UI with user management" \
        "  ${C_CYAN}*${C_RESET} Marzban panel — Docker-based multi-protocol"
}

_help_wireguard() {
    _help_page "WireGuard" \
        "${C_BOLD}WireGuard${C_RESET} is a modern, fast VPN with minimal attack surface." \
        "Uses state-of-the-art cryptography (Curve25519, ChaCha20)." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects active WireGuard interfaces and peers" \
        "  ${C_CYAN}*${C_RESET} Audits config file permissions (must be 600)" \
        "  ${C_CYAN}*${C_RESET} Checks for PresharedKey on every peer" \
        "  ${C_CYAN}*${C_RESET} Detects stale peers (no handshake)" \
        "  ${C_CYAN}*${C_RESET} Opens firewall port for WireGuard traffic" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Generates server keys, creates wg0 config with NAT," \
        "enables IP forwarding, and makes a first client config."
}

_help_dnstt() {
    _help_page "DNS Tunneling (DNSTT)" \
        "${C_BOLD}DNSTT${C_RESET} routes traffic through DNS queries, bypassing" \
        "most firewalls and deep packet inspection (DPI) systems." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects running dnstt-server process" \
        "  ${C_CYAN}*${C_RESET} Finds an upstream proxy port that is open to everyone" \
        "  ${C_CYAN}*${C_RESET} Limits floods without slowing down real tunnels" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Uses ${C_BOLD}dnstm-setup${C_RESET} by SamNet Technologies" \
        "for full interactive deployment including:" \
        "  ${C_CYAN}*${C_RESET} NoizDNS (DPI-resistant fork)" \
        "  ${C_CYAN}*${C_RESET} SOCKS5 upstream proxy" \
        "  ${C_CYAN}*${C_RESET} Systemd service creation" \
        "" \
        "${C_DIM}github.com/SamNet-dev/dnstm-setup${C_RESET}"
}

_help_singbox() {
    _help_page "sing-box" \
        "${C_BOLD}sing-box${C_RESET} is a universal proxy platform supporting" \
        "Shadowsocks, VMess, VLESS, Trojan, Hysteria, TUIC, and more." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects sing-box process and config" \
        "  ${C_CYAN}*${C_RESET} Validates JSON configuration" \
        "  ${C_CYAN}*${C_RESET} Blocks private IPs, SMTP, ads and regions with route rules" \
        "  ${C_CYAN}*${C_RESET} Enables protocol sniffing" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Downloads latest release for your architecture" \
        "and creates a systemd service."
}

_help_hysteria() {
    _help_page "Hysteria 2" \
        "${C_BOLD}Hysteria 2${C_RESET} is a QUIC-based proxy designed for" \
        "high-speed, low-latency connections in hostile networks." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects Hysteria process and version" \
        "  ${C_CYAN}*${C_RESET} Validates TLS certificate configuration" \
        "  ${C_CYAN}*${C_RESET} Checks auth password strength" \
        "  ${C_CYAN}*${C_RESET} Checks masquerade and port rules" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Installs via official installer, prompts for" \
        "port and auth password, generates config file."
}

_help_openvpn() {
    _help_page "OpenVPN" \
        "${C_BOLD}OpenVPN${C_RESET} is a battle-tested VPN solution using" \
        "TLS for key exchange and AES/ChaCha20 for data encryption." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects OpenVPN server config and process" \
        "  ${C_CYAN}*${C_RESET} Enforces TLS 1.2+ minimum" \
        "  ${C_CYAN}*${C_RESET} Checks for tls-auth/tls-crypt (DoS protection)" \
        "  ${C_CYAN}*${C_RESET} Validates cipher strength (AES-256-GCM)" \
        "  ${C_CYAN}*${C_RESET} Configures DNS leak prevention" \
        "" \
        "${C_BOLD}Deploy:${C_RESET} Uses angristan/openvpn-install interactive" \
        "script for full PKI + server setup."
}

_help_ssh() {
    _help_page "SSH Hardening" \
        "${C_BOLD}SSH${C_RESET} is always detected and hardened by Fortify." \
        "" \
        "${C_BOLD}What Fortify does:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Detects password vs key-only authentication" \
        "  ${C_CYAN}*${C_RESET} Checks PermitRootLogin setting" \
        "  ${C_CYAN}*${C_RESET} Limits MaxAuthTries (never below 4)" \
        "  ${C_CYAN}*${C_RESET} Installs and configures fail2ban" \
        "  ${C_CYAN}*${C_RESET} Disables X11Forwarding" \
        "" \
        "${C_BOLD}Safety:${C_RESET} Fortify ${C_RED}never${C_RESET} locks you out:" \
        "  ${C_CYAN}*${C_RESET} SSH port always allowed in firewall rules" \
        "  ${C_CYAN}*${C_RESET} Key-only mode only when your own login has a working key" \
        "  ${C_CYAN}*${C_RESET} Every change is tested and rolled back when sshd rejects it" \
        "  ${C_CYAN}*${C_RESET} A new SSH port goes back by itself if you cannot log in" \
        "  ${C_CYAN}*${C_RESET} Profiles keep root login with a key (prohibit-password)"
}

_help_firewall() {
    _help_page "Firewall & Anti-Abuse" \
        "${C_BOLD}Firewall${C_RESET} module manages iptables/nftables rules." \
        "${C_BOLD}Anti-Abuse${C_RESET} module blocks common abuse patterns." \
        "" \
        "${C_BOLD}Firewall features:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} Dual-stack IPv4+IPv6 with automatic mirroring" \
        "  ${C_CYAN}*${C_RESET} SYN flood protection with per-IP rate limiting" \
        "  ${C_CYAN}*${C_RESET} Invalid TCP flag detection (7 bad combos)" \
        "  ${C_CYAN}*${C_RESET} ICMP rate limiting" \
        "  ${C_CYAN}*${C_RESET} Connection limiting per IP" \
        "" \
        "${C_BOLD}Anti-Abuse features:${C_RESET}" \
        "  ${C_CYAN}*${C_RESET} SMTP port blocking (25, 465, 587)" \
        "  ${C_CYAN}*${C_RESET} Torrent port and DPI blocking" \
        "  ${C_CYAN}*${C_RESET} New-connection limit per IP" \
        "  ${C_CYAN}*${C_RESET} IP block list and whitelist" \
        "" \
        "${C_DIM}DPI works with the iptables backend only.${C_RESET}"
}

_help_profiles() {
    _help_page "Profiles & Scoring" \
        "${C_BOLD}Profiles${C_RESET} apply predefined security settings across" \
        "all detected modules with a single command." \
        "" \
        "${C_BOLD}Available profiles:${C_RESET}" \
        "  ${C_CYAN}paranoid${C_RESET}      — Maximum lockdown (geo-block, DPI, strict SSH)" \
        "  ${C_CYAN}public-share${C_RESET}  — For shared/resold configs" \
        "  ${C_CYAN}private-use${C_RESET}   — Personal server hardening" \
        "  ${C_CYAN}reseller${C_RESET}      — Panel operator preset" \
        "" \
        "${C_BOLD}Scoring:${C_RESET} Each module scores 0-100 based on:" \
        "  ${C_CYAN}*${C_RESET} Configuration security (encryption, auth)" \
        "  ${C_CYAN}*${C_RESET} Firewall rules (ports, rate limits)" \
        "  ${C_CYAN}*${C_RESET} Anti-abuse measures (SMTP, torrent, flood)" \
        "  ${C_CYAN}*${C_RESET} Best practices (key-only SSH, TLS 1.2+)" \
        "" \
        "Grades: ${C_GREEN}A+${C_RESET}(90+) ${C_GREEN}A${C_RESET}(80+) ${C_CYAN}B${C_RESET}(70+) ${C_YELLOW}C${C_RESET}(60+) ${C_RED}D${C_RESET}(40+) ${C_RED}F${C_RESET}(<40)"
}

# ── Deploy menu ─────────────────────────────────────────────
run_deploy_menu() {
    if is_dry_run; then
        msg_err "--dry-run cannot preview a deployment: the installers of other projects do not support it"
        return 1
    fi
    if [[ ! -t 0 ]]; then
        msg_err "Deploy asks questions and needs an interactive terminal"
        return 1
    fi
    # Build list of deployable services (exclude already-detected ones)
    local deploy_opts=() deploy_descs=() deploy_funcs=()
    local -A active_set=()
    local mod
    for mod in "${ACTIVE_MODULES[@]}"; do
        active_set[$mod]=1
    done

    # Available deployers
    if [[ -z "${active_set[xray]+x}" ]]; then
        deploy_opts+=("Xray / Panel")
        deploy_descs+=("Deploy Xray-core, 3X-UI, or Marzban")
        deploy_funcs+=("deploy_xray")
    fi
    if [[ -z "${active_set[wireguard]+x}" ]]; then
        deploy_opts+=("WireGuard")
        deploy_descs+=("Deploy WireGuard VPN server")
        deploy_funcs+=("deploy_wireguard")
    fi
    if [[ -z "${active_set[dnstt]+x}" ]]; then
        deploy_opts+=("DNS Tunnel (DNSTT)")
        deploy_descs+=("Deploy a DNS tunnel with dnstm-setup")
        deploy_funcs+=("deploy_dnstt")
    fi
    if [[ -z "${active_set[singbox]+x}" ]]; then
        deploy_opts+=("sing-box")
        deploy_descs+=("Deploy sing-box proxy server")
        deploy_funcs+=("deploy_singbox")
    fi
    if [[ -z "${active_set[hysteria]+x}" ]]; then
        deploy_opts+=("Hysteria 2")
        deploy_descs+=("Deploy Hysteria 2 proxy server")
        deploy_funcs+=("deploy_hysteria")
    fi
    if [[ -z "${active_set[openvpn]+x}" ]]; then
        deploy_opts+=("OpenVPN")
        deploy_descs+=("Deploy OpenVPN server")
        deploy_funcs+=("deploy_openvpn")
    fi

    if [[ ${#deploy_opts[@]} -eq 0 ]]; then
        msg_ok "All supported services are already deployed!"
        tui_pause
        return
    fi

    deploy_opts+=("Back")
    deploy_descs+=("Return to main menu")

    while true; do
        if tui_menu "Deploy New Service" deploy_opts deploy_descs; then
            local idx=$MENU_RESULT
            if [[ $idx -eq $((${#deploy_opts[@]} - 1)) ]]; then
                return
            fi
            local rc=0
            "${deploy_funcs[$idx]}" || rc=$?
            [[ $rc -ne 2 ]] || return 0    # cancelled
            [[ $rc -eq 0 ]] || msg_err "Deployment failed — nothing more was done. Details: ${FORTIFY_LOG}"
            tui_pause
            return  # Return to main to rescan
        else
            return
        fi
    done
}

# ── Profile picker ──────────────────────────────────────────
run_profile_picker() {
    local profiles_dir="${FORTIFY_DIR}/profiles"
    local profile_names=()
    local profile_descs=() pf

    for pf in "${profiles_dir}"/*.conf; do
        [[ ! -f "$pf" ]] && continue
        # No-fork basename
        local name="${pf##*/}"
        name="${name%.conf}"
        # Read description without grep fork
        local desc="" _line
        while IFS= read -r _line; do
            if [[ "$_line" == description=* ]]; then
                desc="${_line#description=}"
                break
            fi
        done < "$pf"
        [[ -z "$desc" ]] && desc="$name"
        profile_names+=("$name")
        profile_descs+=("$desc")
    done

    profile_names+=("Back")
    profile_descs+=("Return to main menu")

    if tui_menu "Apply Security Profile" profile_names profile_descs; then
        local idx=$MENU_RESULT
        if [[ $idx -lt $((${#profile_names[@]} - 1)) ]]; then
            local selected="${profile_names[$idx]}"
            if tui_confirm "Apply profile '${selected}' to all detected services?"; then
                apply_profile_all "$selected"
                applied=1      # tells the dashboard to rescan
                tui_pause
            fi
        fi
    fi
}

# ── Backup menu ─────────────────────────────────────────────
run_backup_menu() {
    local opts=("Create backup" "List backups" "Restore backup" "Clean old backups" "Back")
    local descs=("Snapshot all managed configs" "Show available backups" "Restore from a backup" "Keep the newest ${FORTIFY_MAX_BACKUPS} of every kind" "Return to main menu")

    while true; do
        if tui_menu "Backup & Restore" opts descs; then
            case $MENU_RESULT in
                0)  # Create
                    do_backup
                    tui_pause
                    ;;
                1)  # List
                    backup_list
                    tui_pause
                    ;;
                2)  # Restore
                    backup_list
                    local name
                    name=$(tui_prompt "Enter backup number or name to restore")
                    if [[ -n "$name" ]]; then
                        if tui_confirm "Restore from '${name}'? Current configs will be overwritten."; then
                            backup_restore "$name"
                        fi
                    fi
                    tui_pause
                    ;;
                3)  # Clean
                    backup_cleanup "${FORTIFY_MAX_BACKUPS}"
                    tui_pause
                    ;;
                4)  return ;;
            esac
        else
            return
        fi
    done
}

# ── Main ────────────────────────────────────────────────────
main() {
    parse_args "$@"

    # Non-root actions that don't need privileges
    case "${ACTION}" in
        help)    show_help; exit 0 ;;
        version) echo "Fortify v${FORTIFY_VERSION}"; exit 0 ;;
    esac

    # Initialize
    require_root
    utils_init
    fw_detect_backend

    # Restore the terminal and stop cleanly on Ctrl-C, kill and lost connections
    tui_init

    # Dispatch
    local rc=0
    case "${ACTION}" in
        scan)       do_scan ;;
        status)     do_status ;;
        json)       do_json ;;
        backup)     do_backup ;;
        list-backups) backup_list ;;
        restore)    load_modules; backup_restore "${ACTION_ARG}" ;;
        profile)    do_profile "${ACTION_ARG}" ;;
        harden-all) do_profile "paranoid" ;;
        deploy)     load_modules; scan_services || true; run_deploy_menu ;;
        update)
            updater_self_update || rc=1
            updater_update_geodat || rc=1
            return $rc
            ;;
        update-geodat)  updater_update_geodat ;;
        verify)         set +e; do_health_check ;;
        uninstall)      do_uninstall ;;
        "")         run_tui ;;  # Default: interactive TUI
        *)          show_help; exit 1 ;;
    esac
}

do_profile() {
    load_modules
    scan_services || true
    apply_profile_all "$1"
}

# One line on purpose: an update may replace this file while it runs, and bash
# would go on reading the new file at the old position
main "$@"; exit $?
