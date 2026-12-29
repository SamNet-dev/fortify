#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/deployer.sh
# Deployment engine: install proxy/VPN backends from scratch
#
# Return codes of deploy_*: 0 = runs now, 1 = failed, 2 = cancelled by the user.
# "Installed" is only reported after the service was seen running.

# ── Helpers ─────────────────────────────────────────────────

_deploy_arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        armv7*|armhf) echo "armv7" ;;
        i386|i686) echo "386" ;;
        *) uname -m ;;
    esac
}

_deploy_download() {
    local url="$1" dest="$2"
    log_info "Downloading: ${url}"
    if has_cmd curl; then
        curl -fsSL --retry 2 --connect-timeout 15 --max-time 300 -o "$dest" "$url" 2>>"${FORTIFY_LOG}" || return 1
    elif has_cmd wget; then
        wget -q --timeout=60 -O "$dest" "$url" 2>>"${FORTIFY_LOG}" || return 1
    else
        log_error "Neither curl nor wget available"
        return 1
    fi
    [[ -s "$dest" ]]
}

# _deploy_pkg <command> [package]: also looks in EPEL on RHEL-like systems
_deploy_pkg() {
    ensure_pkg "$@" && return 0
    if [[ "$OS_FAMILY" == "rhel" && "$OS_ID" != "fedora" ]]; then
        "$PKG_MANAGER" install -y -q epel-release &>>"${FORTIFY_LOG}" || true
        ensure_pkg "$@" && return 0
    fi
    msg_err "Could not install ${2:-$1} — see ${FORTIFY_LOG}"
    return 1
}

_deploy_need_systemd() {
    [[ "$INIT_SYSTEM" == "systemd" ]] && return 0
    msg_err "This installer needs a server with systemd"
    return 1
}

# Run the installer script of another project without questions. Its output goes to the log.
# _deploy_run_installer <url> [arguments...]
_deploy_run_installer() {
    local url="$1" dir rc=0; shift
    dir=$(mktemp -d) || return 1
    if ! _deploy_download "$url" "${dir}/install.sh"; then
        msg_err "Could not download the installer: ${url}"
        rm -rf "$dir"; return 1
    fi
    msg_info "Running the installer (this can take a few minutes)..."
    bash "${dir}/install.sh" "$@" </dev/null &> "${dir}/out" || rc=$?
    cat "${dir}/out" >> "${FORTIFY_LOG}" 2>/dev/null || true
    if [[ $rc -ne 0 ]]; then
        msg_err "The installer failed (exit code ${rc}):"
        tail -n 5 "${dir}/out" | sed 's/^/    /' >&2
    fi
    rm -rf "$dir"
    return $rc
}

# Ask for a port that is valid and free: _deploy_ask_port <question> <default> <tcp|udp>
_deploy_ask_port() {
    local port try used
    for try in 1 2 3; do
        port=$(tui_prompt "$1" "$2") || return 1
        used=$(list_listeners | awk -v p="$port" -v t="$3" '$1 == t && $3 == p { print $4; exit }')
        if ! is_valid_port "$port"; then msg_warn "Not a valid port: ${port}"
        elif [[ -n "$used" ]]; then msg_warn "Port ${port}/${3} is already used by ${used}"
        else echo "$port"; return 0; fi
    done
    msg_err "No usable port given"
    return 1
}

_deploy_ask_password() {
    local pass try
    for try in 1 2 3; do
        pass=$(tui_prompt "$1" "$(_random_string 20)") || return 1
        if [[ ${#pass} -lt 10 ]]; then msg_warn "Use at least 10 characters"
        elif [[ ! "$pass" =~ ^[A-Za-z0-9_@%+=:,.~-]+$ ]]; then msg_warn "Use only letters, digits and _ @ % + = : , . ~ -"
        else echo "$pass"; return 0; fi
    done
    msg_err "No usable password given"
    return 1
}

_deploy_valid_name()   { [[ "$1" =~ ^[A-Za-z0-9_.-]{3,64}$ ]]; }
_deploy_valid_domain() { [[ "$1" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; }

# Give a config with secrets to root and to the group of the service user
_deploy_protect() {
    local file="$1" user
    user=$(systemctl show -p User --value "$2" 2>/dev/null || true)
    if [[ -n "$user" ]] && id "$user" &>/dev/null; then chown "root:$(id -gn "$user")" "$file" && chmod 640 "$file"
    else chown root:root "$file" && chmod 600 "$file"; fi
}

# Start a service now and at boot, and make sure that it stays up
_deploy_start() {
    systemctl daemon-reload
    systemctl enable "$1" &>>"${FORTIFY_LOG}" || true
    if SVC_FORCE=1 service_restart_verified "$1"; then log_security "deploy" "deployer" "$1"; return 0; fi
    msg_err "${1} does not start:"
    { journalctl -u "$1" -n 5 -o cat --no-pager 2>/dev/null || true; } | cut -c1-200 | sed 's/^/    /' >&2
    return 1
}

# The rest of the module needs to know the new service: _deploy_load <module>
_deploy_load() {
    declare -f "${1}_detect" &>/dev/null || source "${FORTIFY_DIR}/modules/${1}.sh"
    "${1}_detect"
}

# ── VLESS + REALITY server (Xray and sing-box) ──────────────
# Asks for port and camouflage site, sets _RL_*: _deploy_reality_ask
_deploy_reality_ask() {
    _RL_PUB=""; _RL_PRIV=""
    _RL_PORT=$(_deploy_ask_port "Listen port" 443 tcp) || return 1
    msg_info "REALITY looks like a visit to a big foreign website. It must support TLS 1.3."
    _RL_SNI=$(tui_prompt "Website to look like" "www.microsoft.com") || return 1
    if ! _deploy_valid_domain "$_RL_SNI"; then msg_err "Invalid website name: ${_RL_SNI}"; return 1; fi
    _RL_UUID=$(cat /proc/sys/kernel/random/uuid) && _RL_SID=$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')
}

_deploy_reality_link() {
    local ip; ip=$(_server_ip); [[ "$ip" == *:* ]] && ip="[${ip}]"
    echo ""
    msg_info "Link for the client app (keep it secret):"
    echo "  vless://${_RL_UUID}@${ip}:${_RL_PORT}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${_RL_SNI}&fp=chrome&pbk=${_RL_PUB}&sid=${_RL_SID}&type=tcp#fortify"
}

# ══════════════════════════════════════════════════════════════
# DEPLOYERS — One function per backend
# ══════════════════════════════════════════════════════════════

# ── Xray + Panel ────────────────────────────────────────────
deploy_xray() {
    local opts=("3X-UI Panel" "Marzban Panel" "Xray Core only" "Back")
    local descs=("Web panel for users and traffic (recommended)" "Web panel, runs in Docker" "No panel, one ready VLESS config" "")
    _deploy_need_systemd || return 1
    tui_menu "Xray Deployment" opts descs || return 2
    case $MENU_RESULT in
        0) _deploy_3xui ;;
        1) _deploy_marzban ;;
        2) _deploy_xray_core ;;
        *) return 2 ;;
    esac
}

_deploy_xray_core() {
    local cfg="/usr/local/etc/xray/config.json" tmp inbound keys kind link
    local proto_opts=("VLESS + REALITY" "VLESS + WebSocket" "VMess + WebSocket" "Back")
    local proto_descs=("Direct connection, no domain needed (recommended)" "Only behind a CDN or web server with TLS" "Only behind a CDN or web server with TLS, for old apps" "")
    _deploy_pkg curl && _deploy_pkg unzip && _deploy_pkg jq || return 1
    _RL_PUB=""
    # The installer leaves a config with only "{}"; anything with inbounds is the user's
    if [[ -f "$cfg" && "$(jq -r '(.inbounds // []) | length' "$cfg" 2>/dev/null || echo 1)" != "0" ]]; then kind="keep"
    else
        tui_menu "Protocol" proto_opts proto_descs || return 2
        kind=$MENU_RESULT
        [[ $kind -le 2 ]] || return 2
    fi
    if [[ "$kind" == "keep" ]]; then msg_info "Keeping your existing config: ${cfg}"
    elif [[ $kind -eq 0 ]]; then _deploy_reality_ask || return 1
    else
        _RL_PORT=$(_deploy_ask_port "Listen port (on this server only)" 8080 tcp) || return 1
        _RL_UUID=$(cat /proc/sys/kernel/random/uuid)
    fi

    _deploy_run_installer "https://github.com/XTLS/Xray-install/raw/main/install-release.sh" install || return 1
    hash -r
    has_cmd xray || { msg_err "Xray was not installed — see ${FORTIFY_LOG}"; return 1; }

    if [[ "$kind" == "keep" ]]; then
        _deploy_start xray || return 1
        msg_ok "Xray is installed and running"
        return 0
    fi

    if [[ $kind -eq 0 ]]; then
        keys=$(xray x25519) || return 1
        # The names of these lines changed between versions
        _RL_PRIV=$(sed -n 's/^Private *[Kk]ey: *//p' <<< "$keys"); _RL_PUB=$(sed -n -E 's/^(Public key|Password \(PublicKey\)|Password|PublicKey): *//p' <<< "$keys" | sed -n 1p)
        [[ -n "$_RL_PRIV" && -n "$_RL_PUB" ]] || { msg_err "Xray did not create a key pair"; return 1; }
        inbound=$(jq -n --argjson port "$_RL_PORT" --arg id "$_RL_UUID" --arg sni "$_RL_SNI" --arg key "$_RL_PRIV" --arg sid "$_RL_SID" '{
            tag: "vless-reality", port: $port, protocol: "vless",
            settings: {clients: [{id: $id, email: "user1", flow: "xtls-rprx-vision"}], decryption: "none"},
            streamSettings: {network: "tcp", security: "reality",
                realitySettings: {dest: ($sni + ":443"), serverNames: [$sni], privateKey: $key, shortIds: [$sid]}}}')
    else
        inbound=$(jq -n --argjson port "$_RL_PORT" --arg id "$_RL_UUID" --arg proto "$([[ $kind -eq 1 ]] && echo vless || echo vmess)" '{
            tag: ($proto + "-ws"), listen: "127.0.0.1", port: $port, protocol: $proto,
            settings: ({clients: [{id: $id, email: "user1"}]} + (if $proto == "vless" then {decryption: "none"} else {} end)),
            streamSettings: {network: "ws", wsSettings: {path: "/ws"}}}')
    fi
    mkdir -p "${cfg%/*}"
    # Xray accepts only files that end in .json
    tmp=$(umask 077; mktemp --suffix=.json) || return 1
    jq -n --argjson in "$inbound" '{log: {loglevel: "warning"}, inbounds: [$in],
        outbounds: [{protocol: "freedom", tag: "direct"}, {protocol: "blackhole", tag: "blocked"}],
        routing: {domainStrategy: "IPOnDemand", rules: []}}' > "$tmp"
    if ! xray run -test -c "$tmp" &>>"${FORTIFY_LOG}"; then rm -f "$tmp"; msg_err "Xray does not accept the new config — see ${FORTIFY_LOG}"; return 1; fi
    cat "$tmp" > "$cfg" && rm -f "$tmp" && _deploy_protect "$cfg" xray || return 1
    _deploy_start xray || return 1
    if [[ -z "$(list_listeners | awk -v p="$_RL_PORT" '$1 == "tcp" && $3 == p')" ]]; then msg_err "Xray runs, but does not listen on port ${_RL_PORT}"; return 1; fi

    msg_ok "Xray is installed and running"
    if [[ $kind -eq 0 ]]; then
        fw_open_service "$_RL_PORT" tcp fortify-xray Xray || true
        _deploy_reality_link
    else
        msg_info "It listens on 127.0.0.1:${_RL_PORT}, path /ws, UUID ${_RL_UUID}"
        msg_info "Point your web server or tunnel (with TLS) to it: nginx, Caddy, cloudflared"
    fi
    echo ""
    if _deploy_load xray; then _xray_apply_all || true; fi
}

_deploy_3xui() {
    local user pass port path domain ssl="none" ip out
    _deploy_pkg curl && _deploy_pkg jq || return 1
    if ! _deploy_pkg sqlite3 "$([[ "$OS_FAMILY" == "debian" ]] && echo sqlite3 || echo sqlite)"; then return 1; fi
    msg_header "3X-UI Panel"
    user=$(tui_prompt_validated "Panel username" _deploy_valid_name 3 "$(_random_string 10)") || return 1
    pass=$(_deploy_ask_password "Panel password") || return 1
    port=$(_deploy_ask_port "Panel port" 2053 tcp) || return 1
    path=$(_random_string 18)
    msg_info "With a domain that points to this server, the panel gets a certificate (needs port 80)."
    domain=$(tui_prompt "Domain for the panel (empty = none)" "") || return 1
    if [[ -n "$domain" ]]; then
        _deploy_valid_domain "$domain" || { msg_err "Invalid domain: ${domain}"; return 1; }
        ssl="domain"
        fw_open_service 80 tcp fortify-acme "the certificate" || true
    fi

    XUI_NONINTERACTIVE=1 XUI_USERNAME="$user" XUI_PASSWORD="$pass" XUI_PANEL_PORT="$port" XUI_WEB_BASE_PATH="$path" \
        XUI_SSL_MODE="$ssl" XUI_DOMAIN="$domain" \
        _deploy_run_installer "https://raw.githubusercontent.com/mhsanaei/3x-ui/master/install.sh" || return 1
    [[ -x /usr/local/x-ui/x-ui ]] || { msg_err "3X-UI was not installed — see ${FORTIFY_LOG}"; return 1; }
    # Older versions of the installer ignore the variables above
    /usr/local/x-ui/x-ui setting -username "$user" -password "$pass" -port "$port" -webBasePath "$path" &>/dev/null || \
        { msg_err "The panel login could not be set. Set it yourself with: x-ui"; return 1; }
    _deploy_start x-ui || return 1

    out=$(/usr/local/x-ui/x-ui setting -show 2>/dev/null || true)
    port=$(sed -n 's/^port: *//p' <<< "$out"); path=$(sed -n 's/^webBasePath: *//p' <<< "$out")
    ip=$(_server_ip)
    echo ""
    msg_ok "3X-UI is installed and running"
    if ! grep -q 'not secure with SSL' <<< "$out"; then
        fw_open_service "$port" tcp fortify-x-ui "the panel" || true
        msg_info "Panel:     https://${domain:-$ip}:${port}${path}"
    else
        [[ -z "$domain" ]] || msg_warn "The certificate could not be created. Does ${domain} point to this server?"
        msg_warn "The panel has no certificate, so do not open it over the internet. Use an SSH tunnel:"
        msg_info "On your PC: ssh -L ${port}:127.0.0.1:${port} root@${ip}"
        msg_info "Panel:     http://127.0.0.1:${port}${path}"
    fi
    msg_info "Username:  ${user}"
    msg_info "Password:  ${pass}"
    msg_warn "Save this login — it is not shown again"
    echo ""
    if _deploy_load xray; then _xray_apply_all || true; fi
}

_deploy_marzban() {
    local user pass port dir pid i env="/opt/marzban/.env" tmp ip up=0
    if [[ -e /opt/marzban ]]; then msg_err "/opt/marzban exists already"; return 1; fi
    _deploy_pkg curl && _deploy_pkg jq || return 1
    # Its installer needs this on Debian and Ubuntu
    if [[ "$OS_FAMILY" == "debian" ]]; then _deploy_pkg lsb_release lsb-release || return 1; fi
    msg_header "Marzban Panel"
    user=$(tui_prompt_validated "Admin username" _deploy_valid_name 3 "$(_random_string 10)") || return 1
    pass=$(_deploy_ask_password "Admin password") || return 1
    port=$(_deploy_ask_port "Panel port" 8000 tcp) || return 1

    dir=$(mktemp -d) || return 1
    if ! _deploy_download "https://raw.githubusercontent.com/Gozargah/Marzban-scripts/master/marzban.sh" "${dir}/install.sh"; then
        msg_err "Could not download the Marzban installer"; rm -rf "$dir"; return 1
    fi
    msg_info "Installing Docker and Marzban (this can take several minutes)..."
    # The installer never ends: it goes on to show the live log. Stop it when the container runs.
    setsid bash "${dir}/install.sh" install </dev/null &> "${dir}/out" & pid=$!
    for (( i = 0; i < 300; i++ )); do
        sleep 2
        if [[ -f "$env" ]] && has_cmd docker && docker compose -f /opt/marzban/docker-compose.yml -p marzban ps --status running -q 2>/dev/null | grep -q .; then up=1; break; fi
        kill -0 "$pid" 2>/dev/null || break
    done
    kill -- "-${pid}" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    cat "${dir}/out" >> "${FORTIFY_LOG}" 2>/dev/null || true
    if [[ $up -eq 0 ]]; then
        msg_err "Marzban did not start:"; tail -n 5 "${dir}/out" | sed 's/^/    /' >&2
        rm -rf "$dir"; return 1
    fi
    rm -rf "$dir"

    tmp=$(umask 077; mktemp) || return 1
    { grep -vE '^[[:space:]]*(SUDO_USERNAME|SUDO_PASSWORD|UVICORN_PORT)[[:space:]]*=' "$env" || true
      printf '\nUVICORN_PORT = %s\nSUDO_USERNAME = "%s"\nSUDO_PASSWORD = "%s"\n' "$port" "$user" "$pass"; } > "$tmp"
    replace_file "$tmp" "$env" && chmod 600 "$env" || return 1
    docker compose -f /opt/marzban/docker-compose.yml -p marzban up -d --force-recreate &>>"${FORTIFY_LOG}" || { msg_err "Marzban could not be restarted"; return 1; }
    for (( i = 0; i < 45; i++ )); do
        sleep 1
        [[ -n "$(list_listeners | awk -v p="$port" '$1 == "tcp" && $3 == p')" ]] && break
    done
    if [[ $i -ge 45 ]]; then msg_err "Marzban runs, but its panel does not answer — see: docker logs marzban-marzban-1"; return 1; fi

    ip=$(_server_ip)
    echo ""
    msg_ok "Marzban is installed and running"
    msg_warn "The panel has no certificate yet, so use an SSH tunnel:"
    msg_info "On your PC: ssh -L ${port}:127.0.0.1:${port} root@${ip}"
    msg_info "Panel:     http://127.0.0.1:${port}/dashboard/"
    msg_info "Username:  ${user}"
    msg_info "Password:  ${pass}"
    msg_warn "Save this login — it is not shown again"
    echo ""
    if _deploy_load xray; then _xray_apply_all || true; fi
}

# ── WireGuard ───────────────────────────────────────────────
# _deploy_wg_firewalld <add|remove> <network>: now and after a reboot
_deploy_wg_firewalld() {
    local when zone rc=0
    for when in "" --permanent; do
        firewall-cmd ${when:+"$when"} --zone=trusted "--${1}-interface=wg0" &>>"${FORTIFY_LOG}" || rc=1
        for zone in $(_fw_firewalld_zones); do
            firewall-cmd ${when:+"$when"} --zone="$zone" "--${1}-rich-rule=rule family=ipv4 source address=${2} masquerade" &>>"${FORTIFY_LOG}" || rc=1
        done
    done
    return $rc
}

deploy_wireguard() {
    local conf="/etc/wireguard/wg0.conf" port net ip bits base wan priv lines tmp fwd=0
    _deploy_need_systemd || return 1
    if [[ -e "$conf" ]]; then msg_err "${conf} exists already — not overwritten"; return 1; fi
    msg_header "Deploy WireGuard"
    _deploy_pkg wg wireguard-tools && _deploy_pkg wg-quick wireguard-tools || return 1
    if ip link add ftfywg0 type wireguard 2>>"${FORTIFY_LOG}"; then ip link del ftfywg0
    else msg_err "The kernel of this server has no WireGuard support"; return 1; fi

    port=$(_deploy_ask_port "WireGuard listen port" 51820 udp) || return 1
    net=$(tui_prompt "Address of the server in the tunnel" "10.66.66.1/24") || return 1
    ip="${net%%/*}"; bits="${net##*/}"
    if ! is_valid_cidr "$net" || [[ "$ip" == *:* || $bits -lt 8 || $bits -gt 29 ]]; then msg_err "Invalid address: ${net} (example: 10.66.66.1/24)"; return 1; fi
    # 10.66.66.0/24 is the network, the server needs an address in it
    base=$(( $(IFS=.; read -r a b c d <<< "$ip"; echo $(( a << 24 | b << 16 | c << 8 | d ))) ))
    if (( (base & ((1 << (32 - bits)) - 1)) == 0 )); then
        base=$((base + 1)); ip="$((base >> 24 & 255)).$((base >> 16 & 255)).$((base >> 8 & 255)).$((base & 255))"; net="${ip}/${bits}"
    fi
    if ip -4 route show to match "$ip" 2>/dev/null | grep -v '^default' | grep -q .; then msg_err "${net} is already used on this server — choose another network"; return 1; fi
    wan=$(_fw_wan_ifaces | sed -n 1p)
    [[ "$wan" =~ ^[a-zA-Z0-9_.@-]+$ ]] || { msg_err "Could not find the network card that leads to the internet"; return 1; }

    # Clients reach the internet with the address of this server (NAT)
    if has_cmd firewall-cmd && firewall-cmd --state &>/dev/null; then
        # Not as PostUp: SELinux does not let wg-quick talk to firewalld. These rules are permanent.
        lines="# NAT for the clients is in firewalld: zone trusted + rich rule masquerade"
        fwd=1
    elif has_cmd iptables; then
        lines="PostUp = iptables -w -t nat -A POSTROUTING -s ${net} -o ${wan} -j MASQUERADE
PostUp = iptables -w -I FORWARD -i %i -j ACCEPT; iptables -w -I FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
PostDown = iptables -w -t nat -D POSTROUTING -s ${net} -o ${wan} -j MASQUERADE
PostDown = iptables -w -D FORWARD -i %i -j ACCEPT; iptables -w -D FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
    else
        _deploy_pkg nft nftables || return 1
        lines="PostUp = nft 'add table ip wg_%i; add chain ip wg_%i nat { type nat hook postrouting priority 100; }; add rule ip wg_%i nat ip saddr ${net} oifname \"${wan}\" masquerade'
PostDown = nft delete table ip wg_%i"
    fi

    # Own file: it has to stay when Fortify is uninstalled
    printf '# WireGuard: route the traffic of the clients\nnet.ipv4.ip_forward = 1\n' > /etc/sysctl.d/99-wireguard-forward.conf
    sysctl -w net.ipv4.ip_forward=1 &>>"${FORTIFY_LOG}" || msg_warn "IP forwarding could not be turned on"
    priv=$(wg genkey) || return 1
    (umask 077; mkdir -p "${conf%/*}")
    tmp=$(umask 077; mktemp "${conf}.XXXXXX") || return 1
    printf '[Interface]\nPrivateKey = %s\nAddress = %s\nListenPort = %s\n%s\n' "$priv" "$net" "$port" "$lines" > "$tmp"
    mv "$tmp" "$conf" || return 1
    if [[ $fwd -eq 1 ]] && ! _deploy_wg_firewalld add "$net"; then msg_warn "firewalld did not accept the NAT rules — clients may not reach the internet"; fi
    if ! _deploy_start wg-quick@wg0; then
        if [[ $fwd -eq 1 ]]; then _deploy_wg_firewalld remove "$net" || true; fi
        systemctl disable wg-quick@wg0 &>/dev/null || true
        mv "$conf" "${conf}.failed"
        msg_info "The config is kept as ${conf}.failed"
        return 1
    fi
    fw_open_service "$port" udp fortify-wireguard-wg0 WireGuard || true
    msg_ok "WireGuard is running on UDP port ${port}"
    echo ""
    _deploy_load wireguard || return 1
    msg_info "Now the first client. You can add more in the WireGuard menu."
    _wg_add_client wg0 "$(tui_prompt "Client name (letters, digits, - and _)" "client1")"
}

# ── DNS tunnel ──────────────────────────────────────────────
readonly DNSTM_REPO="https://github.com/SamNet-dev/dnstm-setup"
deploy_dnstt() {
    local dir="/opt/dnstm-setup"
    msg_header "Deploy DNS Tunnel (DNSTT)"
    echo -e "\n  ${C_BOLD}DNS tunneling${C_RESET} sends traffic through DNS queries. It works in many blocked networks."
    echo -e "  Fortify uses ${C_BOLD}dnstm-setup${C_RESET} by SamNet Technologies: ${DNSTM_REPO}\n"
    local opts=("Install with dnstm-setup" "Show the commands" "Back")
    local descs=("Download and start its setup wizard" "To run them yourself" "")
    tui_menu "DNS Tunnel Deployment" opts descs || return 2
    case $MENU_RESULT in
        0) ;;
        1) echo -e "\n  ${C_CYAN}git clone ${DNSTM_REPO}.git\n  cd dnstm-setup && sudo bash dnstm-setup.sh${C_RESET}\n"; return 0 ;;
        *) return 2 ;;
    esac

    _deploy_pkg git && _deploy_pkg curl || return 1
    if [[ -d "${dir}/.git" ]]; then
        git -C "$dir" pull -q --ff-only 2>>"${FORTIFY_LOG}" || msg_warn "Could not update dnstm-setup — using the version in ${dir}"
    elif ! git clone -q --depth 1 "${DNSTM_REPO}.git" "$dir" 2>>"${FORTIFY_LOG}"; then
        msg_err "Could not download dnstm-setup"; return 1
    fi
    bash "${dir}/dnstm-setup.sh" || { msg_err "dnstm-setup ended with an error"; return 1; }
}

# ── sing-box ────────────────────────────────────────────────
deploy_singbox() {
    local version arch dir pkg cfg="/etc/sing-box/config.json" keys unit=0 bin="/usr/local/bin/sing-box" keep="" f args=()
    _deploy_need_systemd || return 1
    msg_header "Deploy sing-box"
    _deploy_pkg curl && _deploy_pkg jq && _deploy_pkg tar || return 1
    _RL_PUB=""
    # An existing service or config stays as it is
    if systemctl cat sing-box.service &>/dev/null; then
        unit=1
        f=$(systemctl cat sing-box.service 2>/dev/null | sed -n 's/^ExecStart=[-@:+!]*//p' | tail -n1 | awk '{ gsub(/"/, "", $1); print $1 }')
        [[ -z "$f" ]] || bin="$f"
    fi
    if _deploy_load singbox; then keep="${SB_CONFIG:-$SB_SPLIT}"; elif [[ -s "$cfg" ]]; then keep="$cfg"; fi
    if [[ -n "$keep" ]]; then msg_info "Keeping your existing config: ${keep}"
    else _deploy_reality_ask || return 1; fi

    if [[ -x "$bin" && "$bin" != "/usr/local/bin/sing-box" ]]; then
        msg_info "sing-box is installed already: ${bin} (update it the way you installed it)"
    else
        arch=$(_deploy_arch)
        # The release page redirects to the newest version; the API has a request limit
        version=$({ curl -fsSLI -m 20 -o /dev/null -w '%{url_effective}' https://github.com/SagerNet/sing-box/releases/latest 2>/dev/null || true; } | sed -n 's#.*/tag/v\([0-9][0-9.]*\)$#\1#p')
        [[ -n "$version" ]] || { msg_err "Could not find the newest sing-box version (is GitHub reachable?)"; return 1; }
        msg_info "Installing sing-box v${version}..."
        dir=$(mktemp -d) || return 1
        pkg="sing-box-${version}-linux-${arch}"
        if ! _deploy_download "https://github.com/SagerNet/sing-box/releases/download/v${version}/${pkg}.tar.gz" "${dir}/sb.tar.gz" || \
           ! tar -xzf "${dir}/sb.tar.gz" -C "$dir" 2>>"${FORTIFY_LOG}" || ! "${dir}/${pkg}/sing-box" version &>>"${FORTIFY_LOG}"; then
            msg_err "sing-box ${version} for ${arch} could not be downloaded — see ${FORTIFY_LOG}"
            rm -rf "$dir"; return 1
        fi
        # A new version can refuse an old config
        [[ -d "${SB_WORKDIR:-}" ]] && args+=(-D "$SB_WORKDIR")
        if [[ -n "$keep" ]]; then
            if [[ ${#SB_FILES[@]} -gt 0 ]]; then for f in "${SB_FILES[@]}"; do args+=(-c "$f"); done; else args+=(-c "${SB_CONFIG:-$cfg}"); fi
        fi
        if [[ -n "$keep" ]] && ! "${dir}/${pkg}/sing-box" check "${args[@]}" &>>"${FORTIFY_LOG}"; then
            rm -rf "$dir"
            if [[ ! -x "$bin" ]]; then msg_err "sing-box v${version} does not accept your config — see ${FORTIFY_LOG}"; return 1; fi
            msg_warn "sing-box v${version} does not accept your config, so the installed version stays"
        elif ! mkdir -p "${bin%/*}" || ! install -m 755 "${dir}/${pkg}/sing-box" "$bin"; then
            msg_err "sing-box could not be installed to ${bin}"
            rm -rf "$dir"; return 1
        else
            rm -rf "$dir"
        fi
    fi
    hash -r

    if [[ $unit -eq 0 ]]; then
        if [[ -n "${SB_SPLIT:-}" ]]; then msg_err "There is no sing-box service, and Fortify cannot make one for a config with several files"; return 1; fi
        id sing-box &>/dev/null || useradd --system --home-dir /var/lib/sing-box --shell /usr/sbin/nologin sing-box 2>>"${FORTIFY_LOG}" || return 1
        # Certificates and other files of an existing config may be readable for root only
        cat > /etc/systemd/system/sing-box.service <<UNIT
[Unit]
Description=sing-box proxy server
Documentation=https://sing-box.sagernet.org
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=$([[ -n "$keep" ]] && echo root || echo sing-box)
StateDirectory=sing-box
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH
AmbientCapabilities=$([[ -n "$keep" ]] || echo CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE)
ExecStart=${bin} -D /var/lib/sing-box -c ${SB_CONFIG:-$cfg} run
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=10s
LimitNOFILE=infinity

[Install]
WantedBy=multi-user.target
UNIT
        systemctl daemon-reload
    fi

    if [[ -z "$keep" ]]; then
        mkdir -p "${cfg%/*}"
        keys=$("$bin" generate reality-keypair) || return 1
        _RL_PRIV=$(sed -n 's/^PrivateKey: *//p' <<< "$keys"); _RL_PUB=$(sed -n 's/^PublicKey: *//p' <<< "$keys")
        (umask 077; jq -n --argjson port "$_RL_PORT" --arg id "$_RL_UUID" --arg sni "$_RL_SNI" --arg key "$_RL_PRIV" --arg sid "$_RL_SID" '{
            log: {level: "warn"},
            inbounds: [{type: "vless", tag: "vless-reality", listen: "::", listen_port: $port,
                users: [{name: "user1", uuid: $id, flow: "xtls-rprx-vision"}],
                tls: {enabled: true, server_name: $sni,
                    reality: {enabled: true, handshake: {server: $sni, server_port: 443}, private_key: $key, short_id: [$sid]}}}],
            outbounds: [{type: "direct", tag: "direct"}], route: {rules: []}}' > "$cfg") || return 1
        _deploy_protect "$cfg" sing-box || return 1
    fi
    _deploy_start sing-box || return 1
    msg_ok "sing-box $("$bin" version 2>/dev/null | sed -n '1s/.*version /v/p') is installed and running"
    if [[ -n "$_RL_PUB" ]]; then
        fw_open_service "$_RL_PORT" tcp fortify-sing-box sing-box || true
        _deploy_reality_link
    fi
    echo ""
    if _deploy_load singbox; then _sb_apply_all || true; fi
}

# ── Hysteria 2 ──────────────────────────────────────────────
deploy_hysteria() {
    local cfg="/etc/hysteria/config.yaml" port pass domain ip tls host query pin keep=0
    _deploy_need_systemd || return 1
    msg_header "Deploy Hysteria 2"
    _deploy_pkg curl && _deploy_pkg openssl || return 1
    # The installer creates an example config that cannot work; anything else is the user's
    declare -f _hy_load &>/dev/null || source "${FORTIFY_DIR}/modules/hysteria.sh"
    HY_CONFIG="$cfg"; HY_PROTO="hysteria2"
    if [[ -f "$cfg" ]]; then
        _hy_load
        if [[ "$(_hy_tls_state)" != "placeholder" ]]; then keep=1
        else
            msg_warn "${cfg} still has the example domain, so it cannot work"
            tui_confirm "Replace this config with a new one? (the old one goes to the backups)" || return 2
        fi
    fi
    if [[ $keep -eq 0 ]]; then
        port=$(_deploy_ask_port "Hysteria listen port (UDP)" 443 udp) || return 1
        pass=$(_deploy_ask_password "Password for the clients") || return 1
        msg_info "With a domain that points to this server, Hysteria gets a real certificate (needs port 80)."
        domain=$(tui_prompt "Domain (empty = self-signed certificate)" "") || return 1
        if [[ -n "$domain" ]] && ! _deploy_valid_domain "$domain"; then msg_err "Invalid domain: ${domain}"; return 1; fi
    fi

    _deploy_run_installer "https://get.hy2.sh/" || return 1
    hash -r
    has_cmd hysteria || { msg_err "Hysteria was not installed — see ${FORTIFY_LOG}"; return 1; }

    if [[ $keep -eq 1 ]]; then
        msg_info "Keeping your existing config: ${cfg}"
        _deploy_start hysteria-server || return 1
        msg_ok "Hysteria 2 is installed and running"
        return 0
    fi

    ip=$(_server_ip); host="$ip"; [[ "$ip" == *:* ]] && host="[${ip}]"
    if [[ -n "$domain" ]]; then
        fw_open_service 80 tcp fortify-acme "the certificate" || true
        tls=$(printf 'acme:\n  domains:\n    - %s' "$domain")
        host="$domain"; query="sni=${domain}"
    else
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 -subj "/CN=www.bing.com" \
            -keyout /etc/hysteria/key.pem -out /etc/hysteria/cert.pem &>>"${FORTIFY_LOG}" || { msg_err "Could not create a certificate"; return 1; }
        _deploy_protect /etc/hysteria/key.pem hysteria-server && chmod 644 /etc/hysteria/cert.pem || return 1
        pin=$(openssl x509 -noout -fingerprint -sha256 -in /etc/hysteria/cert.pem | cut -d= -f2-)
        tls=$(printf 'tls:\n  cert: /etc/hysteria/cert.pem\n  key: /etc/hysteria/key.pem\n  sniGuard: disable')
        query="sni=www.bing.com&insecure=1&pinSHA256=${pin}"
    fi
    # Also when it looks like the example: never lose a config
    if [[ -s "$cfg" ]]; then backup_before_change "hysteria" "$cfg" || return 1; fi
    (umask 077; cat > "$cfg" <<HYEOF
listen: :${port}

${tls}

auth:
  type: password
  password: "${pass}"

masquerade:
  type: proxy
  proxy:
    url: https://www.bing.com/
    rewriteHost: true

# No access to the internal network of the server
acl:
  inline:
$(printf '    - reject(%s)\n' $PRIVATE_NETS)
    - direct(all)
HYEOF
    ) || return 1
    _deploy_protect "$cfg" hysteria-server || return 1
    _deploy_start hysteria-server || return 1

    fw_open_service "$port" udp fortify-hysteria Hysteria || true
    msg_ok "Hysteria 2 is installed and running"
    [[ -z "$domain" ]] || msg_info "The first connection works as soon as the certificate is there: journalctl -u hysteria-server"
    msg_info "Link for the client app (keep it secret):"
    # Only % : @ + = , need encoding: the password check allows no others
    pass=$(sed 's/%/%25/g; s/:/%3A/g; s/@/%40/g; s/+/%2B/g; s/=/%3D/g; s/,/%2C/g' <<< "$pass")
    echo "  hysteria2://${pass}@${host}:${port}/?${query}#fortify"
}

# ── OpenVPN ─────────────────────────────────────────────────
deploy_openvpn() {
    local script="/usr/local/sbin/openvpn-install.sh"
    _deploy_need_systemd || return 1
    msg_header "Deploy OpenVPN"
    if _deploy_load openvpn; then
        msg_ok "There is already an OpenVPN server: ${OVPN_SERVER_CONF}"
        [[ -x "$script" ]] && msg_info "Add or remove clients with: openvpn-install.sh interactive"
        return 0
    fi
    _deploy_pkg curl || return 1
    msg_info "This uses the installer from github.com/angristan/openvpn-install"
    if ! _deploy_download "https://raw.githubusercontent.com/angristan/openvpn-install/master/openvpn-install.sh" "$script"; then
        msg_err "Could not download the OpenVPN installer"; return 1
    fi
    chmod 700 "$script"
    # It asks its own questions
    if ! bash "$script" install --interactive; then msg_err "The OpenVPN installer ended with an error"; return 1; fi
    if ! _deploy_load openvpn || [[ -z "$OVPN_PID" ]]; then msg_err "OpenVPN is not running after the installation"; return 1; fi
    msg_ok "OpenVPN is running"
    _ovpn_firewall_config || true
    msg_info "Add or remove clients with: openvpn-install.sh interactive"
}
