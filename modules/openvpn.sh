#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/openvpn.sh
# OpenVPN security hardening

OVPN_CONFIG_DIR="/etc/openvpn"
OVPN_SERVER_CONF=""
OVPN_SERVICE=""
OVPN_VERSION=""
OVPN_PID=""
OVPN_CONFS=()     # configs of all servers that run; more than one is common (UDP and TCP)

# ── Metadata ────────────────────────────────────────────────

openvpn_name() { echo "OpenVPN"; }
openvpn_describe() { echo "TLS hardening, cipher strength, client isolation"; }

# ── Detection ───────────────────────────────────────────────

openvpn_detect() {
    has_cmd openvpn || return 1
    local pid path dir unit
    OVPN_PID=""; OVPN_SERVER_CONF=""; OVPN_SERVICE=""; OVPN_CONFS=()
    OVPN_VERSION=$({ openvpn --version 2>/dev/null || true; } | sed -n '1s/^OpenVPN \([0-9][0-9.]*\).*/\1/p')

    # A running server first. The same program can also run as a client.
    for pid in $(_pgrep_x openvpn 2>/dev/null || true); do
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        path=$(_cmdline_opt "$pid" config)
        dir=$(_cmdline_opt "$pid" cd)
        [[ -n "$dir" ]] || dir=$(readlink "/proc/${pid}/cwd" 2>/dev/null || true)
        [[ "$path" == /* ]] || path="${dir}/${path}"
        if [[ -f "$path" ]] && _ovpn_is_server "$path"; then
            OVPN_CONFS+=("$path")
            [[ -z "$OVPN_PID" ]] || continue
            OVPN_PID="$pid"; OVPN_SERVER_CONF="$path"; OVPN_SERVICE=$(_unit_of_pid "$pid")
        fi
    done
    if [[ -z "$OVPN_SERVER_CONF" ]]; then
        while IFS= read -r path; do
            if _ovpn_is_server "$path"; then OVPN_SERVER_CONF="$path"; break; fi
        done < <(find "$OVPN_CONFIG_DIR" -maxdepth 2 -name '*.conf' 2>/dev/null | sort)
    fi
    [[ -n "$OVPN_SERVER_CONF" ]] || return 1
    [[ ${#OVPN_CONFS[@]} -gt 0 ]] || OVPN_CONFS=("$OVPN_SERVER_CONF")

    if [[ -z "$OVPN_SERVICE" ]]; then
        unit=$(basename "$OVPN_SERVER_CONF" .conf)
        if [[ "$INIT_SYSTEM" != "systemd" ]]; then OVPN_SERVICE="openvpn"
        elif [[ "$OVPN_SERVER_CONF" == "${OVPN_CONFIG_DIR}/server/"* ]]; then OVPN_SERVICE="openvpn-server@${unit}"
        else OVPN_SERVICE="openvpn@${unit}"; fi
    fi
}

openvpn_info() {
    local info="OpenVPN${OVPN_VERSION:+ v${OVPN_VERSION}}" port
    if [[ -n "$OVPN_PID" ]]; then port=$(_ovpn_value port); info+=" :${port:-1194}"
    else info+=" ${C_RED}(stopped)${C_RESET}"; fi
    echo "$info"
}

# ── Reading the config ──────────────────────────────────────

# Active directives only: no comments, no "--", inline files (<ca>...</ca>) as "ca [inline]"
_ovpn_lines() {
    awk '
        block != "" { if ($0 ~ "^[[:space:]]*</" block ">") block = ""; next }
        { sub(/\r$/, ""); gsub(/^[[:space:]]+|[[:space:]]+$/, "") }
        /^<[a-zA-Z0-9-]+>$/ { block = substr($0, 2, length($0) - 2); if (block != "connection") print block " [inline]"; else block = ""; next }
        $0 == "" || /^[#;]/ { next }
        { sub(/[[:space:]]+[#;].*$/, ""); sub(/^--/, ""); print }' "$1" 2>/dev/null
}
_ovpn_is_server() { _ovpn_lines "$1" | grep -E '^(server|server-ipv6|server-bridge)([[:space:]]|$)|^mode[[:space:]]+server' >/dev/null; }
_ovpn_has()   { _ovpn_lines "$OVPN_SERVER_CONF" | awk -v k="$1" '$1 == k { f = 1 } END { exit !f }'; }
_ovpn_value() { _ovpn_lines "$OVPN_SERVER_CONF" | awk -v k="$1" '$1 == k { sub(/^[^[:space:]]+[[:space:]]*/, ""); gsub(/"/, ""); v = $0 } END { print v }'; }
_ovpn_pushes() { _ovpn_lines "$OVPN_SERVER_CONF" | grep -E "^push[[:space:]].*${1}" >/dev/null; }

_ovpn_tls_mode() {
    local m
    for m in tls-crypt-v2 tls-crypt tls-auth; do _ovpn_has "$m" && { echo "$m"; return; }; done
    echo "none"
}

# Ciphers that the server can really agree on with a client
_ovpn_ciphers() {
    local list cipher
    list=$(_ovpn_value data-ciphers); [[ -n "$list" ]] || list=$(_ovpn_value ncp-ciphers)
    cipher=$(_ovpn_value cipher)
    if _ver_ge "${OVPN_VERSION:-2.6}" 2.5; then
        [[ -n "$list" ]] || list="AES-256-GCM:AES-128-GCM"
        # 2.5 still accepts the old "cipher" option, 2.6 ignores it
        _ver_ge "${OVPN_VERSION:-2.6}" 2.6 && cipher=""
        [[ -z "$(_ovpn_value data-ciphers-fallback)" ]] || cipher+="${cipher:+:}$(_ovpn_value data-ciphers-fallback)"
    else
        [[ -n "$list" ]] || list="AES-256-GCM:AES-128-GCM"
        cipher="${cipher:-BF-CBC}"
    fi
    echo "${list}${cipher:+:${cipher}}" | tr 'a-z:' 'A-Z\n' | awk 'NF && !s[$0]++'
}
_ovpn_cipher_class() {
    local list; list=$(_ovpn_ciphers)
    if grep -E '^(BF|DES|RC2|CAST5|RC5|IDEA|SEED|NONE)' <<< "$list" >/dev/null; then echo "weak"
    elif grep -vE '(GCM|POLY1305)$' <<< "$list" >/dev/null; then echo "old"
    else echo "strong"; fi
}

# Networks of the clients in CIDR form, one per line. Fails when a server has none (bridge).
_ovpn_nets() {
    local OVPN_SERVER_CONF nets rc=0
    for OVPN_SERVER_CONF in "${OVPN_CONFS[@]}"; do
        nets=$(_ovpn_conf_nets)
        if [[ -n "$nets" ]]; then echo "$nets"; else rc=1; fi
    done
    return $rc
}
# Pairs of networks that must not reach each other: "<from> <to>"
_ovpn_net_pairs() {
    local nets a b
    nets=$(_ovpn_nets | awk '!s[$0]++')
    for a in $nets; do for b in $nets; do
        if [[ "$a" == *:* && "$b" == *:* ]] || [[ "$a" != *:* && "$b" != *:* ]]; then echo "$a $b"; fi
    done; done
}
# Running servers with client-to-client
_ovpn_c2c_confs() {
    local OVPN_SERVER_CONF
    for OVPN_SERVER_CONF in "${OVPN_CONFS[@]}"; do if _ovpn_has client-to-client; then echo "$OVPN_SERVER_CONF"; fi; done
}
_ovpn_conf_nets() {
    local net mask a b c d bits _
    read -r net mask _ <<< "$(_ovpn_value server)"
    if is_valid_ip "$net" && is_valid_ip "$mask"; then
        IFS=. read -r a b c d <<< "$mask"
        mask=$(( a << 24 | b << 16 | c << 8 | d ))
        for (( bits = 0; bits < 32 && (mask >> (31 - bits) & 1); bits++ )); do :; done
        echo "${net}/${bits}"
    fi
    net=$(_ovpn_value server-ipv6); net="${net%%[[:space:]]*}"
    if is_valid_cidr "$net"; then echo "$net"; fi
}

# Without "client-to-client" OpenVPN hands the packets to the kernel, which sends them back into
# the tunnel when it routes. So a firewall rule is needed too.
_ovpn_isolated() {
    local net to pairs
    [[ -z "$(_ovpn_c2c_confs)" ]] && _ovpn_nets >/dev/null || return 1
    pairs=$(_ovpn_net_pairs)
    [[ -n "$pairs" ]] || return 1
    while read -r net to; do
        if [[ "$net" == *:* ]]; then [[ "$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)" == "1" ]] || continue
        else [[ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" == "1" ]] || continue; fi
        fw_has_rule fwd "fortify-openvpn-isolate:${net}-${to}" || return 1
    done <<< "$pairs"
}

# ── Scoring ─────────────────────────────────────────────────

openvpn_score() {
    local score=100
    [[ -f "$OVPN_SERVER_CONF" ]] || { echo "0"; return; }
    case "$(_ovpn_tls_mode)" in none) score=$((score - 25)) ;; tls-auth) score=$((score - 5)) ;; esac
    case "$(_ovpn_cipher_class)" in weak) score=$((score - 25)) ;; old) score=$((score - 5)) ;; esac
    _ovpn_isolated || score=$((score - 10))
    _ovpn_has duplicate-cn && score=$((score - 10))
    _ovpn_no_client_auth && score=$((score - 40))
    _ovpn_has_compression && score=$((score - 10))
    _ovpn_dns_leaks && score=$((score - 10))
    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

_ovpn_no_client_auth() {
    { [[ "$(_ovpn_value verify-client-cert)" == "none" ]] || _ovpn_has client-cert-not-required; } && \
        ! _ovpn_has auth-user-pass-verify && ! _ovpn_has plugin && ! _ovpn_has management-client-auth
}
_ovpn_has_compression() {
    [[ "$(_ovpn_value compress)" =~ ^lz ]] || { _ovpn_has comp-lzo && [[ "$(_ovpn_value comp-lzo)" != "no" ]]; }
}
# Clients send all traffic through the VPN, but still ask the DNS server at home
_ovpn_dns_leaks() { _ovpn_pushes 'redirect-gateway' && ! _ovpn_pushes '(dhcp-option[[:space:]]+DNS|dns[[:space:]]+server)'; }

openvpn_findings() {
    [[ -f "$OVPN_SERVER_CONF" ]] || { echo "CRITICAL:OpenVPN config not found"; return; }
    case "$(_ovpn_tls_mode)" in
        none)     echo "CRITICAL:OpenVPN: no tls-crypt or tls-auth (open to scans and floods)" ;;
        tls-auth) echo "OK:OpenVPN: tls-auth enabled (tls-crypt is better)" ;;
        *)        echo "OK:OpenVPN: $(_ovpn_tls_mode) enabled" ;;
    esac
    case "$(_ovpn_cipher_class)" in
        weak) echo "CRITICAL:OpenVPN: weak cipher allowed ($(_ovpn_ciphers | paste -sd, ))" ;;
        old)  echo "WARN:OpenVPN: older cipher allowed ($(_ovpn_ciphers | paste -sd, ))" ;;
        *)    echo "OK:OpenVPN: strong ciphers only" ;;
    esac
    if _ovpn_no_client_auth; then echo "CRITICAL:OpenVPN: clients can connect without certificate or password"; fi
    if [[ -n "$(_ovpn_c2c_confs)" ]]; then echo "WARN:OpenVPN: client-to-client is on (clients can attack each other)"
    elif ! _ovpn_isolated; then echo "WARN:OpenVPN: clients can reach each other through the routing of this server"
    else echo "OK:OpenVPN: clients are isolated from each other"; fi
    if _ovpn_has duplicate-cn; then echo "WARN:OpenVPN: duplicate-cn is on (one certificate for many devices)"; fi
    if _ovpn_has_compression; then echo "WARN:OpenVPN: compression is on (VORACLE attack) — turn it off on server and clients"; fi
    if _ovpn_dns_leaks; then echo "WARN:OpenVPN: clients get no DNS server (DNS leak)"; fi
}

# ── Menu ────────────────────────────────────────────────────

openvpn_menu() {
    set +e
    while true; do
        local dns_st="no leak found" dup_st="${C_GREEN}off${C_RESET}" c2c_st="${C_GREEN}yes${C_RESET}" cc
        _ovpn_dns_leaks && dns_st="${C_YELLOW}clients get no DNS server${C_RESET}"
        _ovpn_has duplicate-cn && dup_st="${C_YELLOW}on${C_RESET}"
        _ovpn_isolated || c2c_st="${C_YELLOW}no${C_RESET}"
        cc=$(_ovpn_cipher_class)
        local opts=(
            "Enable tls-crypt"
            "Allow strong ciphers only"
            "Isolate clients from each other"
            "Push DNS through tunnel"
            "Turn off duplicate-cn"
            "Open the OpenVPN port in the firewall"
            "Block SMTP through VPN"
            "View current config"
            "Back"
        )
        local descs=(
            "Now: $(_ovpn_tls_mode)"
            "Now: ${cc}"
            "Now: ${c2c_st}"
            "${dns_st}"
            "Now: ${dup_st}"
            "Also in ufw/firewalld"
            "$(fw_profile_status smtp)"
            ""
            ""
        )

        if tui_menu "OpenVPN Security" opts descs; then
            case $MENU_RESULT in
                0) _ovpn_enable_tls_crypt ;;
                1) _ovpn_set_cipher ;;
                2) _ovpn_isolate ;;
                3) _ovpn_push_dns ;;
                4) _ovpn_turn_off duplicate-cn "Each certificate can be used by one device at a time" ;;
                5) _ovpn_firewall_config ;;
                6) fw_block_profile smtp ;;
                7) _ovpn_view_config ;;
                8) return ;;
            esac
            tui_pause
        else
            return
        fi
    done
}

openvpn_backup_paths() {
    [[ -n "$OVPN_SERVER_CONF" ]] && echo "$OVPN_SERVER_CONF"
    return 0
}

openvpn_after_restore() {
    openvpn_detect || return 0
    [[ " $* " == *" ${OVPN_SERVER_CONF} "* ]] || return 0
    service_restart_verified "$OVPN_SERVICE" || { msg_err "OpenVPN does not start with the restored config"; return 1; }
    config_in_use OpenVPN "$OVPN_PID" || return 1
    msg_ok "OpenVPN uses the restored config"
}

# ══════════════════════════════════════════════════════════════
# Changing the config
# ══════════════════════════════════════════════════════════════

# Work on a copy: _ovpn_begin, _ovpn_drop / _ovpn_add, _ovpn_commit
_OVPN_TMP=""
_ovpn_begin() {
    _OVPN_TMP=$(umask 077; mktemp) || return 1
    # The last line may have no newline
    awk '{ sub(/\r$/, ""); print }' "$OVPN_SERVER_CONF" > "$_OVPN_TMP"
}
# Remove every active line (or inline block) of a directive; comments stay
_ovpn_drop() {
    local t; t=$(umask 077; mktemp) || return 1
    awk -v k="$1" '
        skip { if ($1 == "</" k ">") skip = 0; next }
        inblock != "" { print; if ($1 == "</" inblock ">") inblock = ""; next }
        $1 == "<" k ">" { skip = 1; next }
        $1 ~ /^<[a-zA-Z0-9-]+>$/ { inblock = substr($1, 2, length($1) - 2); print; next }
        $1 == k || $1 == "--" k { next }
        { print }' "$_OVPN_TMP" > "$t" && mv "$t" "$_OVPN_TMP"
}
_ovpn_add() { printf '%s\n' "$1" >> "$_OVPN_TMP"; }
_ovpn_commit() {
    if cmp -s "$_OVPN_TMP" "$OVPN_SERVER_CONF"; then rm -f "$_OVPN_TMP"; msg_ok "${1} (already set)"; return 0; fi
    config_swap "openvpn" "$OVPN_SERVER_CONF" "$_OVPN_TMP" service_restart_verified "$OVPN_SERVICE" || return 1
    if ! is_dry_run; then
        local old_pid="$OVPN_PID"
        openvpn_detect || true
        config_in_use OpenVPN "$old_pid" || return 1
    fi
    msg_done "$1"
}

_ovpn_enable_tls_crypt() {
    local mode key="${OVPN_SERVER_CONF%/*}/fortify-tls-crypt.key"
    mode=$(_ovpn_tls_mode)
    if [[ "$mode" == tls-crypt* ]]; then msg_ok "${mode} is already enabled"; return 0; fi
    msg_warn "No client can connect any more until its config has the new key."
    tui_confirm "Enable tls-crypt?" || return 0
    if [[ ! -s "$key" ]] && ! dry_run_guard "generate ${key}"; then
        (umask 077; openvpn --genkey secret "$key" || openvpn --genkey --secret "$key") &>>"${FORTIFY_LOG}" || true
        if ! grep -q 'BEGIN OpenVPN Static key' "$key" 2>/dev/null; then msg_err "Could not generate the key"; return 1; fi
        chmod 600 "$key"
    fi
    _ovpn_begin && _ovpn_drop tls-auth && _ovpn_drop key-direction && _ovpn_add "tls-crypt ${key}" && _ovpn_commit "tls-crypt enabled" || return 1
    msg_info "On each client: remove tls-auth and key-direction, and add this file as <tls-crypt>...</tls-crypt>:"
    msg_info "  ${key}"
}

_ovpn_set_cipher() {
    local list="AES-256-GCM:AES-128-GCM" key="data-ciphers" fallback=""
    if [[ "$(_ovpn_cipher_class)" == "strong" ]]; then msg_ok "Only strong ciphers are allowed already"; return 0; fi
    msg_info "Clients older than OpenVPN 2.4 (2016) cannot connect after this change."
    tui_confirm "Allow strong ciphers only?" || return 0
    if _ver_ge "${OVPN_VERSION:-2.6}" 2.5; then
        openvpn --show-ciphers 2>/dev/null | grep -i 'CHACHA20-POLY1305' >/dev/null && list+=":CHACHA20-POLY1305"
    else
        key="ncp-ciphers"; fallback="cipher AES-256-GCM"
    fi
    _ovpn_begin && _ovpn_drop data-ciphers && _ovpn_drop ncp-ciphers && _ovpn_drop data-ciphers-fallback && _ovpn_drop cipher && \
        _ovpn_add "${key} ${list}" && { [[ -z "$fallback" ]] || _ovpn_add "$fallback"; } && _ovpn_commit "Only strong ciphers are allowed: ${list//:/, }"
}

_ovpn_turn_off() {
    if ! _ovpn_has "$1"; then msg_ok "${1} is already off"; return 0; fi
    tui_confirm "Turn off ${1}? (restarts OpenVPN)" || return 0
    _ovpn_begin && _ovpn_drop "$1" && _ovpn_commit "$2"
}

_ovpn_isolate() {
    local net to other
    if _ovpn_isolated; then msg_ok "Clients cannot reach each other"; return 0; fi
    if ! _ovpn_nets >/dev/null; then msg_err "This server has no client network of its own (bridge?) — Fortify cannot isolate its clients"; return 1; fi
    tui_confirm "Stop clients from reaching each other?$(_ovpn_has client-to-client && echo " (restarts OpenVPN)")" || return 0
    if _ovpn_has client-to-client; then _ovpn_begin && _ovpn_drop client-to-client && _ovpn_commit "client-to-client is off" || return 1; fi
    fw_init_chains || { msg_err "The firewall could not be set up — see ${FORTIFY_LOG}"; return 1; }
    while read -r net to; do
        fw_isolate_nets "$net" "$to" fortify-openvpn-isolate || { msg_err "The firewall rule for ${net} could not be added — see ${FORTIFY_LOG}"; return 1; }
    done < <(_ovpn_net_pairs)
    is_dry_run && return 0
    other=$(_ovpn_c2c_confs)
    if [[ -n "$other" ]]; then fw_save; msg_err "Also remove the line client-to-client from: ${other//$'\n'/, }"; return 1; fi
    fw_save && _ovpn_isolated || { msg_err "Clients can still reach each other — see ${FORTIFY_LOG}"; return 1; }
    msg_done "Clients can no longer reach each other"
}

_ovpn_push_dns() {
    local a b t
    a=$(tui_prompt "First DNS server for clients" "1.1.1.1") && b=$(tui_prompt "Second DNS server" "9.9.9.9") || return 1
    if ! is_valid_ip "$a" || ! is_valid_ip "$b"; then msg_err "Invalid IP address"; return 1; fi
    _ovpn_begin || return 1
    t=$(umask 077; mktemp) || return 1
    awk '!($1 == "push" && /dhcp-option[[:space:]]+DNS[[:space:]]|block-outside-dns/)' "$_OVPN_TMP" > "$t" && mv "$t" "$_OVPN_TMP" || return 1
    _ovpn_add "push \"dhcp-option DNS ${a}\"" && _ovpn_add "push \"dhcp-option DNS ${b}\"" && _ovpn_add 'push "block-outside-dns"' && \
        _ovpn_commit "Clients use ${a} and ${b} through the tunnel"
}

_ovpn_firewall_config() {
    local port proto
    port=$(_ovpn_value port); proto=$(_ovpn_value proto)
    case "$proto" in tcp*) proto="tcp" ;; *) proto="udp" ;; esac
    fw_open_service "${port:-1194}" "$proto" "fortify-openvpn" OpenVPN
}

_ovpn_view_config() {
    msg_header "OpenVPN Server Config"
    echo -e "  ${C_DIM}Config: ${OVPN_SERVER_CONF}   Service: ${OVPN_SERVICE}${C_RESET}\n"
    # Inline keys are not shown; a management password file and paths are fine to show
    _ovpn_lines "$OVPN_SERVER_CONF" | sed 's/^/  /'
}
