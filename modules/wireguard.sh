#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/wireguard.sh
# WireGuard security hardening, PSK enforcement, peer audit

WG_INTERFACES=()
WG_CONFIG_DIR="/etc/wireguard"
readonly WG_CLIENT_DIR="/etc/wireguard/clients"

# ── Metadata ────────────────────────────────────────────────

wireguard_name() { echo "WireGuard"; }
wireguard_describe() { echo "PSK enforcement, peer audit, clients, firewall"; }

# ── Detection ───────────────────────────────────────────────

wireguard_detect() {
    has_cmd wg || return 1
    local conf
    WG_INTERFACES=()
    # Active interfaces and config files, each name once
    mapfile -t WG_INTERFACES < <({
        wg show interfaces 2>/dev/null | tr ' ' '\n' || true
        for conf in "${WG_CONFIG_DIR}"/*.conf; do
            [[ -f "$conf" ]] && basename "$conf" .conf
        done
    } | awk 'NF && !s[$0]++')
    [[ ${#WG_INTERFACES[@]} -gt 0 ]]
}

wireguard_info() {
    local iface peers=0
    for iface in "${WG_INTERFACES[@]}"; do peers=$((peers + $(_wg_peers "$iface" | wc -l))); done
    echo "WireGuard $(IFS=,; echo "${WG_INTERFACES[*]}") (${peers} peers)"
}

_wg_is_up() { wg show "$1" &>/dev/null; }
_wg_conf()  { echo "${WG_CONFIG_DIR}/${1}.conf"; }

# Peers of a config, one per line: <public key> <yes|no preshared key> <client|upstream> <allowed ips>
# WireGuard ignores case and spaces, and "#" starts a comment anywhere. A peer that this server
# connects to for its own internet traffic (WARP, a VPN provider) is "upstream". "memory" peers were
# added to the running interface by another program and are not in the file.
_wg_peers() {
    local conf
    conf=$(_wg_conf "$1")
    if [[ -f "$conf" ]] && _wg_is_up "$1"; then
        { _wg_file_peers "$1"; echo "--"; wg show "$1" dump 2>/dev/null; } | awk '
            $0 == "--" { live = 1; next }
            !live { seen[$1] = 1; print; next }
            n++ && !($1 in seen) { print $1, ($2 == "(none)" ? "no" : "yes"), "memory", $4 }'
        return 0
    fi
    _wg_file_peers "$1"
}

_wg_file_peers() {
    local conf
    conf=$(_wg_conf "$1")
    if [[ ! -f "$conf" ]]; then
        # Interface made without wg-quick
        wg show "$1" dump 2>/dev/null | awk -F'\t' 'NR > 1 { print $1, ($2 == "(none)" ? "no" : "yes"), "client", $4 }'
        return 0
    fi
    awk '
        function flush() { if (peer && key != "") print key, psk, (ep && all ? "upstream" : "client"), (ips == "" ? "-" : ips) }
        { sub(/#.*/, ""); line = tolower($0); gsub(/[[:space:]]/, "", line) }
        line ~ /^\[/ { flush(); peer = (line == "[peer]"); key = ips = ""; psk = "no"; ep = all = 0; next }
        !peer { next }
        { val = $0; sub(/^[^=]*=/, "", val); gsub(/[[:space:]]/, "", val) }
        line ~ /^publickey=/ { key = val }
        line ~ /^presharedkey=/ { psk = "yes" }
        line ~ /^endpoint=/ { ep = 1 }
        line ~ /^allowedips=/ { ips = ips (ips == "" ? "" : ",") val; if (val ~ /(^|,)(0\.0\.0\.0|::)\/0/) all = 1 }
        END { flush() }' "$conf"
}

# One value of the [Interface] section: _wg_iface_val <iface> <key in lower case>
_wg_iface_val() {
    awk -v want="$2" '
        { sub(/#.*/, ""); line = tolower($0); gsub(/[[:space:]]/, "", line) }
        line ~ /^\[/ { on = (line == "[interface]"); next }
        on && index(line, want "=") == 1 { sub(/^[^=]*=/, ""); gsub(/[[:space:]]/, ""); v = v (v == "" ? "" : ",") $0 }
        END { print v }' "$(_wg_conf "$1")" 2>/dev/null
}

_wg_port() {
    local port
    port=$(wg show "$1" listen-port 2>/dev/null) || port=$(_wg_iface_val "$1" listenport)
    if is_valid_port "$port"; then echo "$port"; fi
}

# _wg_count_missing_psk <iface> [client|memory]
_wg_count_missing_psk() { _wg_peers "$1" | awk -v k="${2:-}" '$2 == "no" && $3 != "upstream" && (k == "" || $3 == k) { n++ } END { print n + 0 }'; }
_wg_count_clients() { _wg_peers "$1" | awk '$3 != "upstream" { n++ } END { print n + 0 }'; }

_wg_mode_ok() { [[ "$(stat -c '%a %u' "$1" 2>/dev/null)" =~ ^[64]00\ 0$ ]]; }

# Files with private keys of an interface
_wg_secret_files() {
    local f
    for f in "$(_wg_conf "$1")" "${WG_CONFIG_DIR}/${1}"*private* "${WG_CONFIG_DIR}"/private* "${WG_CONFIG_DIR}"/*.key "${WG_CLIENT_DIR}"/*.conf; do
        [[ -f "$f" && "$f" != *public* && "$f" != *.pub* ]] && echo "$f"
    done | awk '!s[$0]++'
}

# ── Scoring ─────────────────────────────────────────────────

wireguard_score() {
    local score=100 iface total=0 missing=0 f loose=0
    for iface in "${WG_INTERFACES[@]}"; do
        total=$((total + $(_wg_count_clients "$iface")))
        missing=$((missing + $(_wg_count_missing_psk "$iface")))
        while IFS= read -r f; do
            [[ -z "$f" ]] || _wg_mode_ok "$f" || loose=1
        done < <(_wg_secret_files "$iface")
    done
    [[ $total -gt 0 ]] && score=$((score - missing * 25 / total))
    [[ $loose -eq 1 ]] && score=$((score - 30))
    echo "$score"
}

wireguard_findings() {
    local iface missing memory f total
    for iface in "${WG_INTERFACES[@]}"; do
        missing=$(_wg_count_missing_psk "$iface" client)
        memory=$(_wg_count_missing_psk "$iface" memory)
        total=$(_wg_count_clients "$iface")
        if [[ $memory -gt 0 ]]; then echo "WARN:WireGuard ${iface}: ${memory} peers without a PresharedKey are only in memory — change them in the program that added them"; fi
        if [[ $missing -gt 0 ]]; then echo "WARN:WireGuard ${iface}: ${missing} peers without a PresharedKey"
        elif [[ $total -gt 0 && $memory -eq 0 ]]; then echo "OK:WireGuard ${iface}: all peers have a PresharedKey"; fi
    done
    for iface in "${WG_INTERFACES[@]}"; do
        while IFS= read -r f; do
            [[ -z "$f" ]] || _wg_mode_ok "$f" || echo "CRITICAL:${f} holds a private key and is not protected ($(stat -c '%a %U' "$f"), should be 600 root)"
        done < <(_wg_secret_files "$iface")
    done | awk '!s[$0]++'
}

# ── Menu ────────────────────────────────────────────────────

wireguard_menu() {
    set +e
    while true; do
        local opts=(
            "Peer audit (list all peers + status)"
            "Add a client"
            "Enforce PresharedKey on all peers"
            "Fix file permissions"
            "Open the WireGuard port in the firewall"
            "View WireGuard status"
            "Back"
        )
        local descs=(
            "Interfaces: ${WG_INTERFACES[*]}"
            "New keys + ready config for a phone or PC"
            "$(_wg_psk_status)"
            "Private keys readable by root only"
            "Also in ufw/firewalld"
            "wg show output"
            ""
        )

        if tui_menu "WireGuard Security" opts descs; then
            case $MENU_RESULT in
                0) _wg_peer_audit ;;
                1) _wg_add_client_menu ;;
                2) _wg_enforce_psk ;;
                3) _wg_fix_permissions ;;
                4) _wg_firewall_config ;;
                5) msg_header "WireGuard Status"; wg show 2>/dev/null | sed 's/^/  /' ;;
                6) return ;;
            esac
            tui_pause
        else
            return
        fi
    done
}

wireguard_backup_paths() {
    local iface
    for iface in "${WG_INTERFACES[@]}"; do
        [[ -f "$(_wg_conf "$iface")" ]] && _wg_conf "$iface"
    done
    return 0
}

wireguard_after_restore() {
    local conf rc=0 iface
    for conf in "$@"; do
        [[ "$conf" == "${WG_CONFIG_DIR}/"*.conf && -f "$conf" ]] || continue
        iface=$(basename "$conf" .conf)
        _wg_is_up "$iface" || continue
        if wg syncconf "$iface" <(wg-quick strip "$iface") 2>>"${FORTIFY_LOG}"; then msg_ok "${iface} uses the restored peers"
        else msg_err "${iface} could not load the restored config"; rc=1; fi
    done
    return $rc
}

# ── Internal helpers ────────────────────────────────────────

_wg_psk_status() {
    local missing=0 iface
    for iface in "${WG_INTERFACES[@]}"; do missing=$((missing + $(_wg_count_missing_psk "$iface"))); done
    if [[ $missing -eq 0 ]]; then echo "${C_GREEN}all peers have a PSK${C_RESET}"
    else echo "${C_YELLOW}${missing} peers without a PSK${C_RESET}"; fi
}

_wg_peer_audit() {
    local iface key psk kind ips num now age endpoint handshake seen has_psk
    msg_header "WireGuard Peer Audit"
    printf -v now '%(%s)T' -1
    for iface in "${WG_INTERFACES[@]}"; do
        echo -e "\n  ${C_BOLD}Interface: ${iface}${C_RESET}$(_wg_is_up "$iface" || echo " ${C_RED}(down)${C_RESET}")"
        echo -e "  Listen port: $(_wg_port "$iface")\n"
        num=0
        while read -r key psk kind ips; do
            num=$((num + 1))
            read -r endpoint handshake < <(wg show "$iface" dump 2>/dev/null | awk -F'\t' -v k="$key" '$1 == k { print $3, $5 }') || { endpoint=""; handshake=0; }
            seen="${C_DIM}never${C_RESET}"
            if [[ "${handshake:-0}" =~ ^[1-9][0-9]*$ ]]; then
                age=$((now - handshake))
                if [[ $age -lt 180 ]]; then seen="${C_GREEN}${age}s ago (connected)${C_RESET}"
                elif [[ $age -lt 86400 ]]; then seen="${C_YELLOW}$((age / 60)) min ago${C_RESET}"
                else seen="${C_RED}$((age / 86400)) days ago${C_RESET}"; fi
            fi
            has_psk="${C_GREEN}yes${C_RESET}"; [[ "$psk" == "yes" ]] || has_psk="${C_RED}no${C_RESET}"
            echo -e "  ${C_CYAN}Peer ${num}:${C_RESET} ${key:0:12}...$([[ "$kind" == "upstream" ]] && echo " (this server's own VPN connection)"; [[ "$kind" == "memory" ]] && echo " (only in memory: gone after a restart)")"
            echo -e "    Endpoint:   ${endpoint:-(none)}"
            echo -e "    Allowed:    ${ips}"
            echo -e "    Handshake:  ${seen}"
            echo -e "    PSK:        ${has_psk}\n"
        done < <(_wg_peers "$iface")
        [[ $num -gt 0 ]] || echo -e "  ${C_DIM}No peers configured${C_RESET}"
    done
}

# Is the admin connected through this peer? _wg_is_admin <allowed ips>
_wg_is_admin() {
    local ip net
    for ip in $(_admin_ips); do
        for net in ${1//,/ }; do _ip_in_cidr "$ip" "$net" && return 0; done
    done
    return 1
}

# Write a changed config and give its new keys to the running interface. Only these peers are
# touched, so that others stay connected. If something fails, the old state comes back.
# _wg_write <iface> <temp file> <allowed ips of a new peer or ""> <public key> <psk> [<public key> <psk>...]
_wg_write() {
    local iface="$1" tmp="$2" ips="$3" conf old rc=0 done_keys=() key; shift 3
    conf=$(_wg_conf "$iface")
    old=$(umask 077; mktemp) && cat "$conf" > "$old" && backup_before_change "wireguard" "$conf" || { rm -f "$tmp" "$old"; return 1; }
    tui_critical_begin
    if ! { replace_file "$tmp" "$conf" && chmod 600 "$conf" && wg-quick strip "$iface" >/dev/null 2>>"${FORTIFY_LOG}"; }; then rc=1
    elif _wg_is_up "$iface"; then
        while [[ $# -ge 2 ]]; do
            done_keys+=("$1")
            wg set "$iface" peer "$1" preshared-key <(echo "$2") ${ips:+allowed-ips "$ips"} 2>>"${FORTIFY_LOG}" || { rc=1; break; }
            shift 2
        done
    fi
    if [[ $rc -ne 0 ]]; then
        replace_file "$old" "$conf" || msg_err "The old config could not be put back: ${conf}"
        for key in "${done_keys[@]}"; do
            if [[ -n "$ips" ]]; then wg set "$iface" peer "$key" remove; else wg set "$iface" peer "$key" preshared-key /dev/null; fi 2>>"${FORTIFY_LOG}" || true
        done
    fi
    rm -f "$old"
    tui_critical_end
    return $rc
}

_wg_enforce_psk() {
    local iface key psk kind ips conf tmp keys=() pairs n rc=0 file value new
    msg_header "Enforce PresharedKey on All Peers"
    msg_warn "Each client loses its connection until you enter its new key there."

    for iface in "${WG_INTERFACES[@]}"; do
        conf=$(_wg_conf "$iface")
        if [[ ! -f "$conf" ]]; then msg_info "${iface}: no config file — skipped"; continue; fi
        # With SaveConfig the running peers are the truth and the file is written at shutdown
        if [[ "$(_wg_iface_val "$iface" saveconfig)" == "true" ]] && _wg_is_up "$iface" && ! is_dry_run; then
            wg-quick save "$iface" &>>"${FORTIFY_LOG}" || true
        fi
        keys=()
        while read -r key psk kind ips; do
            [[ "$psk" == "no" && "$kind" == "client" ]] || continue
            if _wg_is_admin "$ips"; then
                msg_warn "${iface}: ${key:0:12}... skipped — your own connection runs through this peer"
                continue
            fi
            keys+=("$key")
        done < <(_wg_peers "$iface")
        if [[ ${#keys[@]} -eq 0 ]]; then msg_ok "${iface}: nothing to do"; continue; fi

        tui_confirm "Generate a PSK for ${#keys[@]} peers on ${iface} and disconnect them until they have it?" || continue
        dry_run_guard "add a PresharedKey to ${#keys[@]} peers in ${conf}" && continue

        file="${WG_CONFIG_DIR}/fortify-psks-${iface}-$(date +%Y%m%d_%H%M%S).txt"
        tmp=$(umask 077; mktemp) || return 1
        (umask 077; echo "# New preshared keys for ${iface}: add the PresharedKey line to [Peer] on each client" > "$file") || return 1
        cat "$conf" > "$tmp"
        pairs=()
        for key in "${keys[@]}"; do
            value=$(wg genpsk) || { rm -f "$tmp"; return 1; }
            printf '\nClient %s\nPresharedKey = %s\n' "$key" "$value" >> "$file"
            pairs+=("$key" "$value")
            # Right behind the PublicKey line of this peer
            new=$(awk -v want="$key" -v psk="$value" '{ print } {
                line = $0; sub(/#.*/, "", line); low = tolower(line); gsub(/[[:space:]]/, "", low); sub(/^[^=]*=/, "", line); gsub(/[[:space:]]/, "", line)
                if (low ~ /^publickey=/ && line == want && !done) { print "PresharedKey = " psk; done = 1 } }' "$tmp") && printf '%s\n' "$new" > "$tmp" || { rm -f "$tmp" "$file"; return 1; }
        done
        n=$(awk '$2 == "no" && $3 == "client"' < <(_wg_peers "$iface") | wc -l)

        if _wg_write "$iface" "$tmp" "" "${pairs[@]}"; then
            log_security "psk_added" "wireguard" "$iface" "${#keys[@]} of ${n} peers"
            msg_ok "${iface}: ${#keys[@]} peers have a PresharedKey now"
            msg_info "The keys for the clients are in ${file}"
        else
            rm -f "$file"
            msg_err "${iface}: could not load the new config, so the old one is active — see ${FORTIFY_LOG}"
            rc=1
        fi
    done
    return $rc
}

_wg_fix_permissions() {
    local iface f fixed=0 rc=0
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        _wg_mode_ok "$f" && continue
        dry_run_guard "chmod 600 ${f}" && continue
        if chown root:root "$f" && chmod 600 "$f"; then fixed=$((fixed + 1)); else msg_err "Could not change ${f}"; rc=1; fi
    done < <(for iface in "${WG_INTERFACES[@]}"; do _wg_secret_files "$iface"; done | awk '!s[$0]++')
    msg_done "Permissions checked, ${fixed} file(s) changed to 600 root"
    return $rc
}

_wg_firewall_config() {
    local iface port
    for iface in "${WG_INTERFACES[@]}"; do
        port=$(_wg_port "$iface")
        if [[ -n "$port" ]]; then fw_open_service "$port" udp "fortify-wireguard-${iface}" "$iface"
        else msg_info "${iface} has no fixed listen port"; fi
    done
}

# ── Add a client ────────────────────────────────────────────

_wg_add_client_menu() {
    local iface="${WG_INTERFACES[0]}" name
    if [[ ${#WG_INTERFACES[@]} -gt 1 ]]; then
        local descs=()
        for name in "${WG_INTERFACES[@]}"; do descs+=("port $(_wg_port "$name")"); done
        tui_menu "Which interface?" WG_INTERFACES descs || return 0
        iface="${WG_INTERFACES[$MENU_RESULT]}"
    fi
    name=$(tui_prompt "Client name (letters, digits, - and _)" "client$(( $(_wg_peers "$iface" | wc -l) + 1 ))") || return 0
    _wg_add_client "$iface" "$name"
}

# Next free IPv4 of the tunnel network: _wg_free_ip <iface>
_wg_free_ip() {
    local iface="$1" addr ip bits a b c d base size i used
    for addr in $(_wg_iface_val "$iface" address | tr ',' ' '); do [[ "$addr" == *.* ]] && break; done
    ip="${addr%%/*}"; bits="${addr##*/}"
    is_valid_ip "$ip" && [[ "$addr" == */* && "$bits" =~ ^[0-9]+$ && $bits -ge 8 && $bits -le 30 ]] || return 1
    IFS=. read -r a b c d <<< "$ip"
    size=$((1 << (32 - bits)))
    base=$(( (a << 24 | b << 16 | c << 8 | d) & ~(size - 1) ))
    used=" ${ip} $(_wg_peers "$iface" | awk '{ print $4 }' | tr ',\n' '  ' | sed 's#/[0-9]*##g') "
    for (( i = 1; i < size - 1 && i < 65536; i++ )); do
        d=$((base + i)); ip="$((d >> 24 & 255)).$((d >> 16 & 255)).$((d >> 8 & 255)).$((d & 255))"
        [[ "$used" == *" ${ip} "* ]] || { echo "$ip"; return 0; }
    done
    return 1
}

_wg_add_client() {
    local iface="$1" name="$2" conf ip port priv pub psk server_pub endpoint tmp file dns
    conf=$(_wg_conf "$iface"); file="${WG_CLIENT_DIR}/${iface}-${name}.conf"
    [[ "$name" =~ ^[A-Za-z0-9_-]{1,32}$ ]] || { msg_err "Invalid client name"; return 1; }
    [[ -f "$conf" ]] || { msg_err "${iface} has no config file"; return 1; }
    [[ ! -e "$file" ]] || { msg_err "Client ${name} exists already: ${file}"; return 1; }
    port=$(_wg_port "$iface"); [[ -n "$port" ]] || { msg_err "${iface} has no listen port"; return 1; }
    ip=$(_wg_free_ip "$iface") || { msg_err "No free IPv4 address in the network of ${iface}"; return 1; }
    server_pub=$(_wg_iface_val "$iface" privatekey | wg pubkey 2>/dev/null) || { msg_err "${conf} has no valid PrivateKey"; return 1; }
    endpoint=$(tui_prompt "Address of this server, as clients reach it" "$(_server_ip)") || return 1
    [[ "$endpoint" =~ ^[A-Za-z0-9.:-]+$ ]] || { msg_err "Invalid address: ${endpoint}"; return 1; }
    [[ "$endpoint" == *:*:* ]] && endpoint="[${endpoint}]"
    dry_run_guard "add client ${name} (${ip}) to ${iface}" && return 0

    if [[ "$(_wg_iface_val "$iface" saveconfig)" == "true" ]] && _wg_is_up "$iface"; then wg-quick save "$iface" &>>"${FORTIFY_LOG}" || true; fi
    dns="1.1.1.1, 9.9.9.9"
    priv=$(wg genkey) && pub=$(wg pubkey <<< "$priv") && psk=$(wg genpsk) || return 1
    tmp=$(umask 077; mktemp) || return 1
    # The config may end without a newline
    { cat "$conf"; printf '\n# %s\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s/32\n' "$name" "$pub" "$psk" "$ip"; } > "$tmp"
    if ! _wg_write "$iface" "$tmp" "${ip}/32" "$pub" "$psk"; then
        msg_err "Client could not be added — see ${FORTIFY_LOG}"
        return 1
    fi
    (
        umask 077; mkdir -p "$WG_CLIENT_DIR"
        printf '[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = %s\n\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nEndpoint = %s:%s\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n' \
            "$priv" "$ip" "$dns" "$server_pub" "$psk" "$endpoint" "$port" > "$file"
    ) || { msg_err "Could not write ${file}"; return 1; }
    log_security "client_added" "wireguard" "$iface" "$name"
    msg_ok "Client ${name} added (${ip})"
    msg_info "Config for the client: ${file}"
    if has_cmd qrencode; then qrencode -t ansiutf8 < "$file"; else msg_info "Tip: install qrencode to get a QR code for phones"; fi
}
