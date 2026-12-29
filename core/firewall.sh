#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/firewall.sh
# One rule engine for nftables and iptables/ip6tables.
# Modules call these functions — never iptables/nft directly.
#
# How it works:
#   * Every rule carries a unique tag in its comment: "<base>" or "<base>:<detail>",
#     e.g. "fortify-antabuse-smtp:tcp/25,465,587". A rule is only added when its tag is
#     missing, so running anything twice never creates duplicates.
#   * Every rule has a rank that decides its place in the chain (see _fw_rank), so the
#     result does not depend on the order in which features were switched on.
#   * ufw and firewalld are not backends: they are other users of the same kernel tables.
#     An "accept" in our table does not override a "drop" in theirs, so ports that must
#     stay reachable are opened there as well (_fw_open_host_firewall).
#   * Trusted traffic only skips the rest of OUR rules ("accept" in our own nft table,
#     RETURN with iptables). Bans of fail2ban and the admin's own rules still apply to it.

FW_BACKEND="${FW_BACKEND:-}"
FORTIFY_CHAIN="FORTIFY"
readonly FW_STATE_DIR="/etc/fortify"
readonly FW_NFT_FILE="${FW_STATE_DIR}/nftables-fortify.nft"
readonly FW_RESTORE_SCRIPT="${FW_STATE_DIR}/restore-firewall.sh"
readonly FW_UNIT="/etc/systemd/system/fortify-firewall.service"
readonly FW_NFT_DROPIN_DIR="/etc/systemd/system/nftables.service.d"

# ── Detect firewall backend ─────────────────────────────────
fw_detect_backend() {
    # Cache: skip re-detection if already set
    [[ -n "$FW_BACKEND" ]] && return 0

    # Rules that are already in use decide first: nft may have been installed later
    if [[ -f "${FW_STATE_DIR}/iptables.v4" && ! -f "$FW_NFT_FILE" ]] && has_cmd iptables && iptables -S FORTIFY_IN &>/dev/null; then
        FW_BACKEND="iptables"
    elif has_cmd nft && nft list tables &>/dev/null; then
        FW_BACKEND="nft"
    elif has_cmd iptables && iptables -S INPUT &>/dev/null; then
        FW_BACKEND="iptables"
    else
        FW_BACKEND="none"
    fi
    log_info "Firewall backend: ${FW_BACKEND}"
}

# Make sure there is a usable backend; install nftables on servers that have none
_fw_require_backend() {
    fw_detect_backend
    [[ "$FW_BACKEND" != "none" ]] && return 0
    is_dry_run && { msg_info "[DRY-RUN] Would: install nftables (no firewall found)"; return 1; }
    if ensure_pkg nft nftables; then
        FW_BACKEND=""
        fw_detect_backend
    fi
    [[ "$FW_BACKEND" != "none" ]] && return 0
    msg_err "No usable firewall: neither nftables nor iptables works on this server"
    return 1
}

# Called as "_ipt${v}" with v=4 or v=6. -w waits for other programs that use iptables.
_ipt4() { iptables -w 5 "$@"; }
_ipt6() { ip6tables -w 5 "$@"; }
_fw_has_ip6() { has_cmd ip6tables && ip6tables -S INPUT &>/dev/null; }

_fw_ipt_chain() {
    case "$1" in
        in)  echo "${FORTIFY_CHAIN}_IN" ;;
        out) echo "${FORTIFY_CHAIN}_OUT" ;;
        fwd) echo "${FORTIFY_CHAIN}_FWD" ;;
    esac
}
# Our chain goes first, but behind the bans of fail2ban
_fw_jump_pos() { "_ipt${1}" -S "$2" 2>/dev/null | awk '/^-A/ { n++; if (/ -j f2b-/) p = n } END { print p + 1 }'; }
_fw_nft_chain() {
    case "$1" in in) echo input ;; out) echo output ;; fwd) echo forward ;; esac
}

# ── Rule order ──────────────────────────────────────────────
# Lower rank = earlier in the chain. First match wins, so:
# trusted sources → blocked sources → ping → existing connections → SSH → junk → limits → port rules
_fw_rank() {
    case "${1%%:*}" in
        fortify-loopback)                                   echo 5 ;;
        fortify-antabuse-whitelist|fortify-allowed)         echo 10 ;;
        fortify-antabuse-manual|fortify-blocked)            echo 20 ;;
        fortify-antabuse-*-dpi)                             echo 24 ;;
        fortify-dnstt-ratelimit*)                           echo 25 ;;
        fortify-icmp-limit|fortify-icmp6-limit)             echo 27 ;;   # one long ping is one "connection"
        fortify-icmp-*|fortify-icmp6-*)                     echo 28 ;;
        fortify-openvpn-isolate*)                           echo 29 ;;
        fortify-established)                                echo 30 ;;
        fortify-ssh-safety|fortify-ssh)                     echo 40 ;;
        fortify-drop-invalid|fortify-bad-flags*)            echo 50 ;;
        fortify-syn-log)                                    echo 59 ;;
        fortify-syn*|fortify-antabuse-ratelimit|*connlimit) echo 60 ;;
        *)                                                  echo 80 ;;
    esac
}

# iptables: does the traffic really pass our chain? Somebody can flush INPUT or put an ACCEPT in
# front of it. (An nft chain has its own hook, so there it is enough that the chain exists.)
# _fw_live <in|out|fwd> [4|6]
_fw_live() {
    local v parent chain
    [[ "$FW_BACKEND" == "iptables" ]] || return 0
    case "$1" in in) parent=INPUT ;; out) parent=OUTPUT ;; fwd) parent=FORWARD ;; esac
    chain=$(_fw_ipt_chain "$1")
    for v in ${2:-4 6}; do
        [[ $v == 6 ]] && { _fw_has_ip6 || continue; }
        "_ipt${v}" -S "$parent" 2>/dev/null | awk -v c="$chain" '
            $1 == "-A" && NF == 4 && $3 == "-j" { if ($4 == c) { ok = 1; exit } if ($4 == "ACCEPT") exit }
            END { exit !ok }' || return 1
    done
}

# ── Read a chain ────────────────────────────────────────────
# Fills _FW_TAGS, _FW_REFS (nft handle or iptables rule number) and _FW_LINES.
_FW_TAGS=(); _FW_REFS=(); _FW_LINES=()
_fw_load() {
    local dir="$1" fam="${2:-4}" out line tag n=0
    _FW_TAGS=(); _FW_REFS=(); _FW_LINES=()
    if [[ "$FW_BACKEND" == "nft" ]]; then
        out=$(nft -a list chain inet fortify "$(_fw_nft_chain "$dir")" 2>/dev/null) || return 1
        while IFS= read -r line; do
            [[ "$line" =~ ^[[:space:]]*(table|chain|set|type)[[:space:]] ]] && continue
            [[ "$line" =~ \#\ handle\ ([0-9]+)$ ]] || continue
            _FW_REFS+=("${BASH_REMATCH[1]}")
            tag=""; [[ "$line" =~ comment\ \"([^\"]*)\" ]] && tag="${BASH_REMATCH[1]}"
            _FW_TAGS+=("$tag"); _FW_LINES+=("$line")
        done <<< "$out"
    elif [[ "$FW_BACKEND" == "iptables" ]]; then
        out=$("_ipt${fam}" -S "$(_fw_ipt_chain "$dir")" 2>/dev/null) || return 1
        while IFS= read -r line; do
            [[ "$line" == "-A "* ]] || continue
            n=$((n + 1))
            _FW_REFS+=("$n")
            tag=""; [[ "$line" =~ --comment\ \"?([^\"\ ]+) ]] && tag="${BASH_REMATCH[1]}"
            _FW_TAGS+=("$tag"); _FW_LINES+=("$line")
        done <<< "$out"
    else
        return 1
    fi
}

# Is there a rule with this tag (or with this base tag)?  fw_has_rule <in|out|fwd> <tag>
fw_has_rule() {
    local dir="$1" want="$2" t
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend
    _fw_live "$dir" && _fw_load "$dir" || return 1
    for t in "${_FW_TAGS[@]}"; do
        [[ "$t" == "$want" || "$t" == "${want}:"* ]] && return 0
    done
    return 1
}

# ── Add one rule ────────────────────────────────────────────
# _fw_rule <in|out|fwd> <tag> <4|6|both> <nft expression> [iptables args...]
# With "both", nft gets one inet rule and iptables one rule per IP version.
_fw_rule() {
    local dir="$1" tag="${2:0:120}" fam="$3" expr="$4"; shift 4
    local rank i at
    rank="${_FW_FORCE_RANK:-$(_fw_rank "$tag")}"
    is_dry_run && return 0

    if [[ "$FW_BACKEND" == "nft" ]]; then
        [[ -n "$expr" ]] || return 1
        _fw_load "$dir" || { log_error "nft chain missing: ${dir}"; return 1; }
        at=""
        for i in "${!_FW_TAGS[@]}"; do
            [[ "${_FW_TAGS[$i]}" == "$tag" ]] && return 0
            [[ -z "$at" && $(_fw_rank "${_FW_TAGS[$i]}") -gt $rank ]] && at="${_FW_REFS[$i]}"
        done
        local chain verb="add rule inet fortify"
        chain=$(_fw_nft_chain "$dir")
        [[ -n "$at" ]] && verb="insert rule inet fortify ${chain} handle ${at}" || verb+=" ${chain}"
        nft "${verb} ${expr} comment \"${tag}\"" 2>>"${FORTIFY_LOG}" || {
            log_error "nft: failed to add rule ${tag}"
            return 1
        }
        return 0
    fi

    [[ "$FW_BACKEND" == "iptables" ]] || return 1
    local v rc=0 chain found
    chain=$(_fw_ipt_chain "$dir")
    for v in 4 6; do
        [[ "$fam" == "both" || "$fam" == "$v" ]] || continue
        [[ $v == 6 ]] && { _fw_has_ip6 || continue; }
        _fw_load "$dir" "$v" || { log_error "iptables chain missing: ${chain} (IPv${v})"; rc=1; continue; }
        at=$(( ${#_FW_TAGS[@]} + 1 )); found=0
        for i in "${!_FW_TAGS[@]}"; do
            [[ "${_FW_TAGS[$i]}" == "$tag" ]] && { found=1; break; }
            [[ $(_fw_rank "${_FW_TAGS[$i]}") -gt $rank && ${_FW_REFS[$i]} -lt $at ]] && at="${_FW_REFS[$i]}"
        done
        [[ $found -eq 1 ]] && continue
        "_ipt${v}" -I "$chain" "$at" -m comment --comment "$tag" "$@" 2>>"${FORTIFY_LOG}" || {
            log_error "iptables (IPv${v}): failed to add rule ${tag}"
            rc=1
        }
    done
    return $rc
}

# Create the pair of per-source-IP sets a limit needs: _fw_limit_sets <name> <rate|count>
_fw_limit_sets() {
    [[ "$FW_BACKEND" == "nft" ]] || return 0
    is_dry_run && return 0
    local flags="flags dynamic,timeout; timeout 2m;" t
    [[ "$2" == "count" ]] && flags="flags dynamic;"
    for t in 4 6; do
        nft "add set inet fortify ${1}_${t} { type ipv${t}_addr; size 65535; ${flags} }" 2>>"${FORTIFY_LOG}" || return 1
    done
}

# ── SSH must always stay reachable ──────────────────────────
# Every port sshd uses now or will use after a restart
_fw_ssh_ports() {
    {
        # What sshd would use with the current config
        if has_cmd sshd; then { sshd -T 2>/dev/null || true; } | awk '$1 == "port" {print $2}'; fi
        # What is really listening (also covers a config that was edited but not loaded yet)
        list_listeners | awk '$1 == "tcp" && ($4 == "sshd" || $4 == "dropbear") {print $3}'
        # Socket activation (Ubuntu 22.10+): systemd owns the socket
        if has_cmd systemctl && systemctl is-active --quiet ssh.socket 2>/dev/null; then
            { systemctl show ssh.socket -p Listen 2>/dev/null || true; } | sed -n 's/.*:\([0-9]\{1,5\}\) (Stream).*/\1/p'
        fi
        # The port of the session we are running in
        awk '{print $4}' <<< "${SSH_CONNECTION:-}"
    } | awk '/^[0-9]+$/ && $1 > 0 && $1 < 65536 && !s[$1]++' || true
}

_fw_ensure_ssh_access() {
    local ports p rc=0
    ports=$(_fw_ssh_ports)
    if [[ -z "$ports" ]]; then
        ports=$({ grep -hE "^[[:space:]]*Port[[:space:]]+[0-9]+" /etc/ssh/sshd_config 2>/dev/null || true; } | awk '{print $2}')
    fi
    for p in ${ports:-22}; do
        _fw_rule in "fortify-ssh-safety:tcp/${p}" both \
            "tcp dport ${p} accept" -p tcp --dport "$p" -j RETURN || rc=1
    done
    [[ $rc -eq 0 ]] && log_info "SSH safety rule: port(s) ${ports//$'\n'/ } always allowed"
    return $rc
}

# Drop safety rules of ports that sshd no longer uses
fw_refresh_ssh_access() {
    [[ "$FW_BACKEND" == "nft" || "$FW_BACKEND" == "iptables" ]] || return 0
    _fw_ensure_ssh_access || return 1
    local keep p t
    keep=" $(_fw_ssh_ports | tr '\n' ' ')"
    [[ -n "${keep// /}" ]] || return 0      # port unknown: keep what is there
    _fw_load in || return 0
    for t in "${_FW_TAGS[@]}"; do
        [[ "$t" == fortify-ssh-safety:tcp/* ]] || continue
        p="${t##*/}"
        [[ "$keep" == *" ${p} "* ]] || fw_remove_by_comment "$t"
    done
}

# ── Other firewalls on the same server ──────────────────────
# firewalld zones that the internet reaches: the zones of the uplinks, else the default zone
_fw_firewalld_zones() {
    local dev zone
    {
        while IFS= read -r dev; do
            zone=$(firewall-cmd --get-zone-of-interface="$dev" 2>/dev/null) && echo "$zone"
        done < <(_fw_wan_ifaces)
        echo ""
    } | awk 'NF && !s[$0]++ { print; n++ } END { exit n == 0 }' || firewall-cmd --get-default-zone 2>/dev/null || true
}

_fw_open_host_firewall() {
    local port="$1" proto="$2" rc=0
    if has_cmd ufw && [[ "$(LC_ALL=C ufw status 2>/dev/null | head -n1)" == "Status: active" ]]; then
        dry_run_guard "allow ${proto}/${port} in ufw" || {
            ufw allow "${port}/${proto}" comment "Fortify" >/dev/null 2>>"${FORTIFY_LOG}" || rc=1
        }
    fi
    if has_cmd firewall-cmd && firewall-cmd --state &>/dev/null; then
        dry_run_guard "allow ${proto}/${port} in firewalld" || {
            local zone
            for zone in $(_fw_firewalld_zones); do
                firewall-cmd --zone="$zone" --add-port="${port}/${proto}" &>/dev/null || rc=1
                firewall-cmd --permanent --zone="$zone" --add-port="${port}/${proto}" &>/dev/null || rc=1
            done
        }
    fi
    [[ $rc -eq 0 ]] || log_warn "Could not open ${proto}/${port} in ufw/firewalld"
    return $rc
}

# ── Ensure fortify chains exist ─────────────────────────────
fw_init_chains() {
    _fw_require_backend || return 1
    is_dry_run && return 0

    case "${FW_BACKEND}" in
        nft)
            # "add" is a no-op for objects that already exist
            nft -f - 2>>"${FORTIFY_LOG}" <<'NFT' || { log_error "Failed to create nft table"; msg_err "Could not create the Fortify firewall table"; return 1; }
add table inet fortify
add chain inet fortify input { type filter hook input priority -10; policy accept; }
add chain inet fortify output { type filter hook output priority -10; policy accept; }
add chain inet fortify forward { type filter hook forward priority -10; policy accept; }
NFT
            ;;
        iptables)
            local v pair chain
            for v in 4 6; do
                [[ $v == 6 ]] && { _fw_has_ip6 || continue; }
                for pair in INPUT:in OUTPUT:out FORWARD:fwd; do
                    chain=$(_fw_ipt_chain "${pair#*:}")
                    "_ipt${v}" -S "$chain" &>/dev/null || "_ipt${v}" -N "$chain" 2>>"${FORTIFY_LOG}" || {
                        msg_err "Could not create firewall chain ${chain} (IPv${v})"; return 1; }
                    _fw_live "${pair#*:}" "$v" && continue
                    # Not there, or behind an ACCEPT for everything
                    "_ipt${v}" -D "${pair%%:*}" -j "$chain" &>/dev/null || true
                    "_ipt${v}" -I "${pair%%:*}" "$(_fw_jump_pos "$v" "${pair%%:*}")" -j "$chain" 2>>"${FORTIFY_LOG}" || return 1
                done
            done
            ;;
    esac

    # SSH first: nothing may be able to lock the admin out
    _fw_ensure_ssh_access || { msg_err "Could not add the SSH safety rule"; return 1; }
    # Local services talk to each other over loopback; per-IP limits must not hit 127.0.0.1
    _fw_rule in "fortify-loopback" both 'iifname "lo" accept' -i lo -j RETURN || return 1
    _fw_rule in "fortify-established" both "ct state established,related accept" \
        -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN || return 1
    _fw_rule fwd "fortify-established" both "ct state established,related accept" \
        -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN || return 1
    log_info "Firewall chains initialized"
}

# ── Port lists ──────────────────────────────────────────────
# Print a data/ports list as a compact comma list: 25,465,587 or 6881-6889,6969
fw_port_profile() {
    local file="${FORTIFY_DIR}/data/ports/${1}.list"
    [[ "$1" =~ ^[a-zA-Z0-9_-]+$ && -f "$file" ]] || { log_warn "Port profile not found: ${1}"; return 1; }
    { grep -oE '^[[:space:]]*[0-9]+' "$file" || true; } | sort -nu | awk '
        function flush() { if (a != "") { o = o s (a == b ? a : a "-" b); s = "," } }
        { p = $1 + 0; if (a != "" && p == b + 1) { b = p; next } flush(); a = b = p }
        END { flush(); if (o == "") exit 1; print o }'
}

# Comma list of ports and a-b ranges
is_valid_port_list() {
    local item lo hi
    [[ "${1:-}" =~ ^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$ ]] || return 1
    for item in ${1//,/ }; do
        lo="${item%-*}"; hi="${item#*-}"
        is_valid_port "$lo" && is_valid_port "$hi" && (( lo <= hi )) || return 1
    done
}

_fw_valid() {
    local caller="$1" ports="$2" proto="$3"
    is_valid_port_list "$ports" || { log_warn "${caller}: invalid port: ${ports}"; return 1; }
    [[ "$proto" == "tcp" || "$proto" == "udp" ]] || { log_warn "${caller}: invalid proto: ${proto}"; return 1; }
}

# Does a rule line cover this port?  _fw_line_has_port <line> <proto> <port>
_fw_line_has_port() {
    local line=" ${1//$'\t'/ } " proto="$2" port="$3" list item
    if [[ "$FW_BACKEND" == "nft" ]]; then
        if [[ "$line" =~ \ ${proto}\ dport\ \{\ ([^}]*)\ \} ]]; then list="${BASH_REMATCH[1]// /}"
        elif [[ "$line" =~ \ ${proto}\ dport\ ([0-9-]+)\  ]]; then list="${BASH_REMATCH[1]}"
        else return 1; fi
    else
        [[ "$line" == *" -p ${proto} "* ]] || return 1
        [[ "$line" =~ \ --dports?\ ([0-9:,]+)\  ]] || return 1
        list="${BASH_REMATCH[1]//:/-}"
    fi
    for item in ${list//,/ }; do
        (( port >= ${item%-*} && port <= ${item#*-} )) && return 0
    done
    return 1
}

# Ask the kernel, not our own bookkeeping: is every port of the list blocked/allowed?
# _fw_ports_have <in|out|fwd> <drop|accept> <proto> <ports> [outgoing interface]
_fw_ports_have() {
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend
    _fw_live "$1" || return 1
    _fw_ports_have_v 4 "$@" || return 1
    if [[ "$FW_BACKEND" == "iptables" ]] && _fw_has_ip6; then _fw_ports_have_v 6 "$@" || return 1; fi
}
_fw_ports_have_v() {
    local dir="$2" verdict="$3" proto="$4" ports="$5" dev="${6:-}" item port i ok line
    _fw_load "$dir" "$1" || return 1
    for item in ${ports//,/ }; do
        for port in "${item%-*}" "${item#*-}"; do
            ok=1
            for i in "${!_FW_LINES[@]}"; do
                # Only unconditional rules count, not rate or connection limits
                line="${_FW_LINES[$i]}"
                [[ "$line" == *limit* || "$line" == *" ct count "* || "$line" == *" ct state "* ]] && continue
                [[ "$line" == *" ${verdict} "* || "$line" == *"-j ${verdict^^}"* || ( "$verdict" == "accept" && "$line" == *"-j RETURN"* ) ]] || continue
                [[ -z "$dev" || "$line" == *"oifname \"${dev}\" "* || "$line" == *" -o ${dev} "* ]] || continue
                _fw_line_has_port "$line" "$proto" "$port" && { ok=0; break; }
            done
            [[ $ok -eq 0 ]] || return 1
        done
    done
    return 0
}
# Traffic of the server itself, and what it routes for VPN clients through every uplink it has now
fw_is_blocked_out() {
    local dev
    _fw_ports_have out drop "${2:-tcp}" "$1" || return 1
    while IFS= read -r dev; do
        _fw_ports_have fwd drop "${2:-tcp}" "$1" "$dev" || return 1
    done < <(_fw_wan_ifaces)
}
fw_is_allowed_in()  { _fw_ports_have in accept "${2:-udp}" "$1"; }

# Network interfaces that lead to the internet
_fw_wan_ifaces() {
    { ip -4 route show default 2>/dev/null; ip -6 route show default 2>/dev/null; } | \
        awk '{ for (i = 1; i < NF; i++) if ($i == "dev" && !s[$(i+1)]++) print $(i+1) }' || true
}

# ── Block outgoing traffic to ports ─────────────────────────
# Covers traffic of the server itself (proxies) and traffic it routes for VPN clients
# (WireGuard, OpenVPN), but not connections coming in to containers.
# fw_block_ports_out <port list> <tcp|udp> <base tag>
fw_block_port_out() { fw_block_ports_out "$@"; }
fw_block_ports_out() {
    local ports="$1" proto="${2:-tcp}" comment="${3:-fortify}" rc=0 dev
    _fw_valid "fw_block_ports_out" "$ports" "$proto" || return 1
    dry_run_guard "block outgoing ${proto}/${ports}" && return 0
    log_security "block_port_out" "firewall" "${proto}/${ports}" "$comment"

    # Only connections that start here: a client may use one of these numbers as its own port
    local nft="ct direction original ${proto} dport { ${ports} } drop" n=0
    local ipt=(-p "$proto" -m conntrack --ctdir ORIGINAL -m multiport --dports "${ports//-/:}" -j DROP)
    _fw_rule out "${comment}:${proto}/${ports}" both "oifname != \"lo\" ${nft}" ! -o lo "${ipt[@]}" || rc=1
    while IFS= read -r dev; do
        [[ "$dev" =~ ^[a-zA-Z0-9_.@-]+$ ]] || continue
        n=$((n + 1))
        _fw_rule fwd "${comment}:${dev}:${proto}/${ports}" both "oifname \"${dev}\" ${nft}" -o "$dev" "${ipt[@]}" || rc=1
    done < <(_fw_wan_ifaces)
    [[ $n -gt 0 ]] || msg_warn "This server has no internet route now. Block the ports again when it has one, so that VPN clients are covered too"
    return $rc
}

# Block one of the port lists for the whole server, with messages: fw_block_profile <smtp|torrent|...>
fw_block_profile() {
    local what="$1" ports
    ports=$(fw_port_profile "$what") || { msg_err "Port list missing: ${what}"; return 1; }
    fw_init_chains && fw_block_ports_out "$ports" tcp "fortify-antabuse-${what}" && \
        { [[ "$what" == "smtp" ]] || fw_block_ports_out "$ports" udp "fortify-antabuse-${what}"; } && fw_save || {
        msg_err "Ports could not be blocked — see ${FORTIFY_LOG}"; return 1; }
    msg_done "${what^^} ports blocked outbound (whole server)"
}
fw_profile_blocked() { local p; p=$(fw_port_profile "$1") && fw_is_blocked_out "$p"; }
fw_profile_status() {
    if fw_profile_blocked "$1"; then echo "${C_GREEN}blocked${C_RESET}"; else echo "${C_YELLOW}open${C_RESET}"; fi
}

# Clients of a VPN must not reach each other through the routing of this server.
# fw_isolate_nets <from> <to> <tag>     (networks in CIDR form)
fw_isolate_nets() {
    local v=4; [[ "$1" == *:* ]] && v=6
    if ! is_valid_cidr "$1" || ! is_valid_cidr "$2"; then log_error "fw_isolate_nets: invalid network: ${1} ${2}"; return 1; fi
    dry_run_guard "block connections from ${1} to ${2}" && return 0
    log_security "isolate_nets" "firewall" "${1} ${2}" "$3"
    _fw_rule fwd "${3}:${1}-${2}" "$v" "ip${v/4/} saddr ${1} ip${v/4/} daddr ${2} drop" -s "$1" -d "$2" -j DROP
}

# Open the port of a service, with messages: fw_open_service <port> <tcp|udp> <tag> <name>
fw_open_service() {
    if fw_init_chains && fw_allow_port_in "$1" "$2" "$3" && fw_save; then
        msg_done "Firewall: ${2^^} ${1} is open for ${4}"
    else
        msg_err "Port ${1} could not be opened — see ${FORTIFY_LOG}"
        return 1
    fi
}

# ── Incoming port rules ─────────────────────────────────────
fw_block_port_in() {
    local port="$1" proto="${2:-tcp}" comment="${3:-fortify}"
    _fw_valid "fw_block_port_in" "$port" "$proto" || return 1
    dry_run_guard "block incoming ${proto}/${port}" && return 0
    log_security "block_port_in" "firewall" "${proto}/${port}" "$comment"
    # Before every "open" rule for the same port
    _FW_FORCE_RANK=75 _fw_rule in "${comment}:closed-${proto}/${port}" both "${proto} dport { ${port} } drop" \
        -p "$proto" -m multiport --dports "${port//-/:}" -j DROP
}

fw_allow_port_in() {
    local port="$1" proto="${2:-tcp}" comment="${3:-fortify}"
    _fw_valid "fw_allow_port_in" "$port" "$proto" || return 1
    dry_run_guard "allow incoming ${proto}/${port}" && return 0
    log_security "allow_port_in" "firewall" "${proto}/${port}" "$comment"
    _fw_open_host_firewall "$port" "$proto" || msg_warn "Could not open ${proto}/${port} in ufw/firewalld — open it there yourself"
    _fw_rule in "${comment}:${proto}/${port}" both "${proto} dport { ${port} } accept" \
        -p "$proto" -m multiport --dports "${port//-/:}" -j ACCEPT
}

# ── Per-IP limits ───────────────────────────────────────────
# IPv6 is counted per /64: one customer has at least that many addresses.
# hashlimit (iptables) drops every new source when its table is full. A flood from invented
# addresses would fill it, so only the first 3000 packets per second are counted at all;
# more than that passes and is left to SYN cookies. (3000 x 60 seconds < table size)
readonly _FW_NET64="ffff:ffff:ffff:ffff::"
_fw_hashlimit() { # <name> <rate> <burst> <4|6>
    echo "-m limit --limit 3000/second --limit-burst 3000 -m hashlimit --hashlimit-above ${2} --hashlimit-burst ${3}" \
        "--hashlimit-mode srcip --hashlimit-name ${1}_${4} --hashlimit-htable-max 262144 --hashlimit-htable-expire 60000" \
        "--hashlimit-srcmask $([[ $4 == 6 ]] && echo 64 || echo 32)"
}

# _fw_limit_rule <set name> <base tag> <nft match> <rate> <burst> <iptables match...>
# Setting a limit again replaces the old value.
# Limits for all ports also count connections that are forwarded to containers.
_fw_limit_rule() {
    local name="$1" comment="$2" match="$3" rate="$4" burst="$5" rc=0 v dev src nft; shift 5
    is_dry_run && return 0
    # iptables' hashlimit accepts a burst of at most 10000
    (( burst > 10000 )) && burst=10000
    fw_remove_by_comment "$comment"
    _fw_limit_sets "$name" rate || return 1
    for v in 4 6; do
        src="ip saddr"; [[ $v == 6 ]] && src="ip6 saddr & ${_FW_NET64}"
        nft="${match} update @${name}_${v} { ${src} limit rate over ${rate} burst ${burst} packets } drop"
        # shellcheck disable=SC2046  # the options are words without spaces
        _fw_rule in "${comment}:v${v}" "$v" "$nft" "$@" $(_fw_hashlimit "$name" "$rate" "$burst" "$v") -j DROP || rc=1
        [[ " $* " == *" --dport "* ]] && continue
        while IFS= read -r dev; do
            [[ "$dev" =~ ^[a-zA-Z0-9_.@-]+$ ]] || continue
            # shellcheck disable=SC2046
            _fw_rule fwd "${comment}:v${v}:${dev}" "$v" "iifname \"${dev}\" ${nft}" -i "$dev" "$@" $(_fw_hashlimit "$name" "$rate" "$burst" "$v") -j DROP || rc=1
        done < <(_fw_wan_ifaces)
    done
    return $rc
}

# Packets per source IP to one port: fw_rate_limit <port> <proto> <N/second|N/minute> <tag>
fw_rate_limit() {
    local port="$1" proto="${2:-tcp}" rate="${3:-600/minute}" comment="${4:-fortify-ratelimit}"
    _fw_valid "fw_rate_limit" "$port" "$proto" && is_valid_port "$port" || return 1
    [[ "$rate" =~ ^([1-9][0-9]{0,5})/(second|minute)$ ]] || { log_warn "fw_rate_limit: invalid rate: ${rate}"; return 1; }
    local burst="${BASH_REMATCH[1]}"
    (( burst < 20 )) && burst=20
    dry_run_guard "limit ${proto}/${port} to ${rate} per IP" && return 0
    _fw_limit_rule "rl_${proto}${port}" "$comment" "${proto} dport ${port}" "$rate" "$burst" -p "$proto" --dport "$port"
}

# New TCP connections per source IP to any port: fw_new_conn_limit <N per minute> <tag>
fw_new_conn_limit() {
    local rate="$1" comment="$2"
    [[ "$rate" =~ ^[1-9][0-9]{0,5}$ ]] || return 1
    # The burst lets a browser behind the proxy open its connections at once
    local burst=$(( rate / 2 )); (( burst < 50 )) && burst=50
    dry_run_guard "limit new connections to ${rate}/minute per IP" && return 0
    _fw_limit_rule "newconn" "$comment" "tcp flags & (fin|syn|rst|ack) == syn" "${rate}/minute" "$burst" -p tcp --syn
}

# Concurrent connections per source IP
fw_conn_limit() {
    local port="$1" proto="${2:-tcp}" max="${3:-20}" comment="${4:-fortify-connlimit}" rc=0
    _fw_valid "fw_conn_limit" "$port" "$proto" && is_valid_port "$port" || return 1
    [[ "$max" =~ ^[1-9][0-9]{0,5}$ ]] || return 1
    dry_run_guard "limit ${proto}/${port} to ${max} connections per IP" && return 0

    local name="cl_${proto}${port}"
    fw_remove_by_comment "$comment"
    _fw_limit_sets "$name" count || return 1
    _fw_rule in "${comment}:v4" 4 "${proto} dport ${port} ct state new add @${name}_4 { ip saddr ct count over ${max} } drop" \
        -p "$proto" --dport "$port" -m conntrack --ctstate NEW -m connlimit --connlimit-above "$max" --connlimit-mask 32 -j DROP || rc=1
    _fw_rule in "${comment}:v6" 6 "${proto} dport ${port} ct state new add @${name}_6 { ip6 saddr & ${_FW_NET64} ct count over ${max} } drop" \
        -p "$proto" --dport "$port" -m conntrack --ctstate NEW -m connlimit --connlimit-above "$max" --connlimit-mask 64 -j DROP || rc=1
    return $rc
}

# ── Single IPs and ranges ───────────────────────────────────
_fw_ip_rule() {
    local ip="$1" comment="$2" verdict="$3" fam=4 kw="ip"
    [[ "$ip" == *:* ]] && { fam=6; kw="ip6"; }
    if [[ $fam == 6 && "$FW_BACKEND" == "iptables" ]] && ! _fw_has_ip6; then
        log_warn "ip6tables not available: ${ip}"
        return 1
    fi
    local target="DROP" dir rc=0
    [[ "$verdict" == "accept" ]] && target="RETURN"
    # "fwd" covers containers and routed networks behind this server
    for dir in in fwd; do
        _fw_rule "$dir" "${comment}:${ip,,}" "$fam" "${kw} saddr ${ip} ${verdict}" -s "$ip" -j "$target" || rc=1
    done
    return $rc
}

# IPv4 written as IPv6 (::ffff:1.2.3.4) reaches the firewall as IPv4
_fw_plain_ip() {
    local ip="${1,,}"
    if [[ "$ip" =~ ^::ffff:([0-9.]+)(/([0-9]+))?$ ]]; then
        if [[ -z "${BASH_REMATCH[3]}" ]]; then ip="${BASH_REMATCH[1]}"
        elif (( BASH_REMATCH[3] >= 96 )); then ip="${BASH_REMATCH[1]}/$(( BASH_REMATCH[3] - 96 ))"; fi
    fi
    echo "$ip"
}
# Is this address or range completely inside the other one?
_fw_ip_inside() {
    local a="$1" b="$2" full=32
    [[ "$a" == *:* ]] && full=128
    [[ "$a" == */* ]] || a+="/${full}"
    [[ "$b" == */* ]] || b+="/${full}"
    (( ${a#*/} >= ${b#*/} )) && _ip_in_cidr "${a%/*}" "$b"
}

fw_block_ip() {
    local ip comment="${2:-fortify-blocked}" admin tag
    ip=$(_fw_plain_ip "$1")
    # Validate IP/CIDR before injecting into firewall rules
    if ! is_valid_ip "$ip" && ! is_valid_cidr "$ip"; then
        log_warn "fw_block_ip: invalid IP/CIDR: ${ip}"
        return 1
    fi
    if [[ "$ip" == */0 ]]; then
        msg_err "Refusing to block the whole internet (${ip})"
        return 1
    fi
    for admin in $(_admin_ips); do
        if _ip_in_cidr "$admin" "$ip"; then
            msg_err "Refusing to block ${ip}: your own SSH session comes from ${admin}"
            log_warn "fw_block_ip: refused ${ip}, contains admin IP ${admin}"
            return 1
        fi
    done

    for tag in fortify-antabuse-whitelist fortify-allowed; do
        for admin in $(fw_list_ips "$tag"); do
            if _fw_ip_inside "$ip" "$admin"; then
                msg_err "${ip} is whitelisted (${admin}) — take that off the list first"
                return 1
            fi
        done
    done

    dry_run_guard "block IP ${ip}" && return 0
    log_security "block_ip" "firewall" "$ip" "$comment"
    # Blocked sources come before the SSH and "established" rules, so the block is complete
    _FW_FORCE_RANK=20 _fw_ip_rule "$ip" "$comment" drop
}

fw_allow_ip() {
    local ip comment="${2:-fortify-allowed}"
    ip=$(_fw_plain_ip "$1")
    if ! is_valid_ip "$ip" && ! is_valid_cidr "$ip"; then
        log_warn "fw_allow_ip: invalid IP/CIDR: ${ip}"
        return 1
    fi
    dry_run_guard "whitelist IP ${ip}" && return 0
    log_security "allow_ip" "firewall" "$ip" "$comment"
    _FW_FORCE_RANK=10 _fw_ip_rule "$ip" "$comment" accept
}

# IPs/ranges managed under a tag, one per line: fw_list_ips <base tag>
fw_list_ips() {
    local fam t
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend
    for fam in 4 6; do
        [[ "$FW_BACKEND" == "nft" && $fam == 6 ]] && break
        _fw_load in "$fam" || continue
        for t in "${_FW_TAGS[@]}"; do
            [[ "$t" == "${1}:"* ]] && echo "${t#*:}"
        done
    done
    return 0
}

# ── SYN flood protection ────────────────────────────────────
fw_syn_flood_protect() {
    dry_run_guard "enable SYN flood protection" && return 0
    log_security "syn_flood_protect" "firewall" "enable"
    local rc=0
    _fw_limit_rule "syn" "fortify-syn-limit" "tcp flags & (fin|syn|rst|ack) == syn" \
        "${FORTIFY_SYN_RATE}" "${FORTIFY_SYN_BURST}" -p tcp --syn || rc=1
    [[ $rc -eq 0 ]] && log_info "SYN flood protection enabled (IPv4+IPv6)"
    return $rc
}

# ── Drop packets with invalid TCP flag combinations ─────────
fw_drop_bad_flags() {
    dry_run_guard "drop bad TCP flag combinations" && return 0
    log_security "drop_bad_flags" "firewall" "enable"

    # name | flags to look at | flags that must be set
    local combos=("syn-fin|syn,fin|syn,fin" "syn-rst|syn,rst|syn,rst" "fin-rst|fin,rst|fin,rst"
                  "fin-only|fin,ack|fin" "urg-psh|urg,psh,ack|urg,psh"
                  "xmas|fin,syn,rst,psh,ack,urg|fin,syn,rst,psh,ack,urg" "null|fin,syn,rst,psh,ack,urg|none")
    local c name mask want nft_want rc=0
    for c in "${combos[@]}"; do
        IFS='|' read -r name mask want <<< "$c"
        nft_want="${want//,/|}"; [[ "$want" == "none" ]] && nft_want="0x0"
        _fw_rule in "fortify-bad-flags:${name}" both "tcp flags & (${mask//,/|}) == ${nft_want} drop" \
            -p tcp --tcp-flags "${mask^^}" "${want^^}" -j DROP || rc=1
    done
    return $rc
}

# ── Drop invalid packets ────────────────────────────────────
fw_drop_invalid() {
    dry_run_guard "drop invalid packets" && return 0
    log_security "drop_invalid" "firewall" "enable"
    _fw_rule in "fortify-drop-invalid" both "ct state invalid drop" -m conntrack --ctstate INVALID -j DROP
}

# ── Ping ────────────────────────────────────────────────────
# Only echo requests: other ICMP types are needed for path MTU and IPv6 to work
_fw_icmp_drop() {
    local rc=0
    _fw_rule in "fortify-icmp-drop" 4 "icmp type echo-request drop" -p icmp --icmp-type echo-request -j DROP || rc=1
    _fw_rule in "fortify-icmp6-drop" 6 "icmpv6 type echo-request drop" -p icmpv6 --icmpv6-type echo-request -j DROP || rc=1
    return $rc
}

fw_icmp_ratelimit() {
    dry_run_guard "rate limit ICMP" && return 0
    log_security "icmp_ratelimit" "firewall" "enable"
    local rc=0
    _fw_rule in "fortify-icmp-limit" 4 "icmp type echo-request limit rate 5/second burst 10 packets accept" \
        -p icmp --icmp-type echo-request -m limit --limit 5/second --limit-burst 10 -j RETURN || rc=1
    _fw_rule in "fortify-icmp6-limit" 6 "icmpv6 type echo-request limit rate 5/second burst 10 packets accept" \
        -p icmpv6 --icmpv6-type echo-request -m limit --limit 5/second --limit-burst 10 -j RETURN || rc=1
    _fw_icmp_drop || rc=1
    return $rc
}

fw_icmp_block() {
    dry_run_guard "block ping" && return 0
    log_security "icmp_block" "firewall" "enable"
    fw_remove_by_comment "fortify-icmp-limit"
    fw_remove_by_comment "fortify-icmp6-limit"
    _fw_icmp_drop
}

# ── BitTorrent payload matching (iptables only) ─────────────
fw_block_torrent_dpi() {
    if [[ "$FW_BACKEND" != "iptables" ]]; then
        return 2   # nftables cannot search packet payloads
    fi
    dry_run_guard "block BitTorrent payloads" && return 0
    log_security "block_torrent_dpi" "firewall" "enable"
    local rc=0 dir dev dirs=(out)
    local specs=("bt|BitTorrent protocol" "dht|d1:ad2:id20:" "announce|GET /announce") s
    # Before the "established" rule: the payload only shows up on open connections
    while IFS= read -r dev; do [[ -n "$dev" ]] && dirs+=("fwd:${dev}"); done < <(_fw_wan_ifaces)
    for s in "${specs[@]}"; do
        for dir in "${dirs[@]}"; do
            local match=(! -o lo) key=""
            [[ "$dir" == fwd:* ]] && { match=(-o "${dir#*:}"); key=":${dir#*:}"; }
            _fw_rule "${dir%%:*}" "fortify-antabuse-${s%%|*}-dpi${key}" both "" \
                "${match[@]}" -m string --string "${s#*|}" --algo bm -j DROP || rc=1
        done
    done
    return $rc
}

# ── Show fortify-managed rules ──────────────────────────────
fw_status() {
    msg_header "Fortify Firewall Rules"
    local v chain out
    case "${FW_BACKEND}" in
        nft)
            echo -e "  ${C_DIM}Backend: nftables${C_RESET}\n"
            out=$(nft list table inet fortify 2>/dev/null) || { msg_info "No Fortify rules yet"; return 0; }
            sed 's/^/    /' <<< "$out"
            ;;
        iptables)
            echo -e "  ${C_DIM}Backend: iptables${C_RESET}\n"
            for v in 4 6; do
                [[ $v == 6 ]] && { _fw_has_ip6 || continue; }
                for chain in IN OUT FWD; do
                    out=$("_ipt${v}" -L "${FORTIFY_CHAIN}_${chain}" -n --line-numbers 2>/dev/null) || continue
                    echo -e "  ${C_BOLD}IPv${v} ${FORTIFY_CHAIN}_${chain}:${C_RESET}"
                    sed 's/^/    /' <<< "$out"
                    echo ""
                done
            done
            ;;
        *) msg_warn "No firewall backend detected" ;;
    esac
}

# ── Remove rules by tag ─────────────────────────────────────
# Usage: fw_remove_by_comment "fortify-antabuse-smtp"   (also removes "…-smtp:<detail>")
#        fw_remove_by_comment "<complete tag>" exact
fw_remove_by_comment() {
    local comment="$1" exact="${2:-}" dir fam i chain
    [[ -z "$FW_BACKEND" ]] && fw_detect_backend
    dry_run_guard "remove firewall rules ${comment}" && return 0

    for dir in in out fwd; do
        for fam in 4 6; do
            if [[ "$FW_BACKEND" == "nft" ]]; then
                [[ $fam == 6 ]] && break
            elif [[ $fam == 6 ]] && ! _fw_has_ip6; then
                break
            fi
            _fw_load "$dir" "$fam" || continue
            # Last first, so iptables rule numbers stay valid
            for (( i=${#_FW_TAGS[@]}-1; i>=0; i-- )); do
                [[ "${_FW_TAGS[$i]}" == "$comment" || ( -z "$exact" && "${_FW_TAGS[$i]}" == "${comment}:"* ) ]] || continue
                if [[ "$FW_BACKEND" == "nft" ]]; then
                    chain=$(_fw_nft_chain "$dir")
                    nft delete rule inet fortify "$chain" handle "${_FW_REFS[$i]}" 2>>"${FORTIFY_LOG}" || true
                else
                    chain=$(_fw_ipt_chain "$dir")
                    "_ipt${fam}" -D "$chain" "${_FW_REFS[$i]}" 2>>"${FORTIFY_LOG}" || true
                fi
            done
        done
    done

    # Remove limiter sets that no rule uses any more (nft refuses while one is in use)
    if [[ "$FW_BACKEND" == "nft" ]]; then
        local s
        for s in $({ nft list table inet fortify 2>/dev/null || true; } | awk '$1 == "set" {print $2}'); do
            nft delete set inet fortify "$s" 2>/dev/null || true
        done
    fi
    log_info "Removed firewall rules with tag: ${comment}"
}

# ── Flush all fortify-managed rules (doesn't touch user rules) ──
fw_flush_fortify() {
    dry_run_guard "flush all Fortify firewall rules" && return 0
    log_security "flush_rules" "firewall" "all"
    _fw_delete_all
    # Start again with only the SSH safety, loopback and established rules
    fw_init_chains || return 1
    log_info "Flushed all Fortify firewall rules (SSH safety preserved)"
    msg_ok "All Fortify firewall rules removed (SSH access preserved)"
}

# Remove every trace from the kernel, whichever backend created it
_fw_delete_all() {
    local v pair chain
    if has_cmd nft; then nft delete table inet fortify 2>/dev/null || true; fi
    for v in 4 6; do
        if [[ $v == 4 ]]; then has_cmd iptables || continue; else has_cmd ip6tables || continue; fi
        for pair in INPUT:in OUTPUT:out FORWARD:fwd; do
            chain=$(_fw_ipt_chain "${pair#*:}")
            "_ipt${v}" -S "$chain" &>/dev/null || continue
            while "_ipt${v}" -D "${pair%%:*}" -j "$chain" 2>/dev/null; do :; done
            "_ipt${v}" -F "$chain" 2>/dev/null || true
            "_ipt${v}" -X "$chain" 2>/dev/null || true
        done
    done
}

# ── Save rules to persist across reboot ─────────────────────
# Only Fortify's own rules are saved and restored. Rules of Docker, ufw, fail2ban
# and the system's nftables.conf / rules.v4 are never read or written.
# The rules are active even when they cannot be scheduled for the next boot: then
# FW_PERSISTENT is 0, with a warning, and the return code is still 0.
FW_PERSISTENT=1
fw_save() {
    dry_run_guard "save firewall rules for the next boot" && return 0
    mkdir -p "$FW_STATE_DIR" || return 1
    local tmp v chain

    case "${FW_BACKEND}" in
        nft)
            tmp=$(mktemp "${FW_NFT_FILE}.XXXXXX") || return 1
            {
                echo "#!/usr/sbin/nft -f"
                echo "# Fortify firewall rules — auto-generated, do not edit"
                # "add" first: deleting a table that does not exist yet (fresh boot) is an error
                echo "add table inet fortify"
                echo "delete table inet fortify"
                # Leave out set elements: they are live counters, not configuration
                nft list table inet fortify 2>/dev/null | awk '
                    skip { if (/\}[[:space:]]*$/) skip = 0; next }
                    /^[[:space:]]*elements = \{/ { if (!/\}[[:space:]]*$/) skip = 1; next }
                    { print }'
            } > "$tmp" || true
            if ! grep -q 'fortify-ssh-safety' "$tmp" || ! nft -c -f "$tmp" 2>>"${FORTIFY_LOG}"; then
                rm -f "$tmp"
                log_error "Exported nft rules are not loadable — keeping the previous file"
                msg_warn "Failed to save firewall rules (see ${FORTIFY_LOG})"
                return 1
            fi
            chmod 600 "$tmp"; mv -f "$tmp" "$FW_NFT_FILE"
            rm -f "${FW_STATE_DIR}"/iptables.v[46]
            ;;
        iptables)
            for v in 4 6; do
                [[ $v == 6 ]] && { _fw_has_ip6 || continue; }
                tmp=$(mktemp "${FW_STATE_DIR}/iptables.v${v}.XXXXXX") || return 1
                {
                    echo "*filter"
                    for chain in IN OUT FWD; do echo ":${FORTIFY_CHAIN}_${chain} - [0:0]"; done
                    for chain in IN OUT FWD; do "_ipt${v}" -S "${FORTIFY_CHAIN}_${chain}" | grep '^-A ' || true; done
                    echo "COMMIT"
                } > "$tmp" 2>/dev/null
                if ! grep -q 'fortify-ssh-safety' "$tmp"; then
                    rm -f "$tmp"; msg_warn "Failed to save firewall rules (IPv${v})"; return 1
                fi
                chmod 600 "$tmp"; mv -f "$tmp" "${FW_STATE_DIR}/iptables.v${v}"
            done
            rm -f "$FW_NFT_FILE"
            ;;
        *)
            log_warn "fw_save: no firewall backend"
            return 1
            ;;
    esac

    FW_PERSISTENT=1
    if ! _fw_install_boot_service; then
        FW_PERSISTENT=0
        msg_warn "The rules are active, but they will be gone after a reboot: no boot service could be set up"
    fi
    log_info "Firewall rules saved"
}

_fw_install_boot_service() {
    cat > "${FW_RESTORE_SCRIPT}.tmp" <<'RESTORE'
#!/bin/sh
# Fortify — load the saved firewall rules (auto-generated, do not edit)
PATH=/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/usr/bin:/bin
dir=/etc/fortify
rc=0
if [ -f "$dir/nftables-fortify.nft" ]; then
    nft -f "$dir/nftables-fortify.nft" || rc=1
fi
restore() { # <iptables command> <file>
    [ -f "$2" ] || return 0
    command -v "$1" >/dev/null 2>&1 || return 1
    "$1-restore" -w --noflush < "$2" || "$1-restore" --noflush < "$2" || return 1
    for pair in INPUT:IN OUTPUT:OUT FORWARD:FWD; do
        "$1" -w -C "${pair%%:*}" -j "FORTIFY_${pair#*:}" 2>/dev/null ||
            "$1" -w -I "${pair%%:*}" 1 -j "FORTIFY_${pair#*:}" || return 1
    done
}
restore iptables "$dir/iptables.v4" || rc=1
restore ip6tables "$dir/iptables.v6" || rc=1
exit $rc
RESTORE
    chmod 755 "${FW_RESTORE_SCRIPT}.tmp" && mv -f "${FW_RESTORE_SCRIPT}.tmp" "$FW_RESTORE_SCRIPT" || return 1

    case "$INIT_SYSTEM" in
        systemd)
            # Older Fortify versions installed a unit whose rule file could not be loaded at boot
            if [[ -f /etc/systemd/system/fortify-nft.service ]]; then
                systemctl disable fortify-nft.service &>/dev/null || true
                rm -f /etc/systemd/system/fortify-nft.service
            fi
            # Start, reload and restart of nftables.service flush every table, also ours
            mkdir -p "$FW_NFT_DROPIN_DIR" && cat > "${FW_NFT_DROPIN_DIR}/fortify.conf.tmp" <<UNIT || return 1
# Fortify — nftables.service empties the whole firewall first; put our own table back
[Service]
ExecStartPost=-/bin/sh ${FW_RESTORE_SCRIPT}
ExecReload=-/bin/sh ${FW_RESTORE_SCRIPT}
UNIT
            if cmp -s "${FW_NFT_DROPIN_DIR}/fortify.conf.tmp" "${FW_NFT_DROPIN_DIR}/fortify.conf"; then rm -f "${FW_NFT_DROPIN_DIR}/fortify.conf.tmp"
            else mv -f "${FW_NFT_DROPIN_DIR}/fortify.conf.tmp" "${FW_NFT_DROPIN_DIR}/fortify.conf"; systemctl daemon-reload 2>/dev/null || true; fi
            cat > "${FW_UNIT}.tmp" <<UNIT
[Unit]
Description=Fortify firewall rules
DefaultDependencies=no
RequiresMountsFor=${FW_STATE_DIR}
After=nftables.service netfilter-persistent.service ufw.service systemd-modules-load.service
PartOf=nftables.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh ${FW_RESTORE_SCRIPT}
ExecReload=/bin/sh ${FW_RESTORE_SCRIPT}

[Install]
WantedBy=multi-user.target
UNIT
            if cmp -s "${FW_UNIT}.tmp" "$FW_UNIT"; then
                rm -f "${FW_UNIT}.tmp"
            else
                chmod 644 "${FW_UNIT}.tmp"; mv -f "${FW_UNIT}.tmp" "$FW_UNIT"
                systemctl daemon-reload 2>/dev/null || true
            fi
            systemctl is-enabled --quiet fortify-firewall.service 2>/dev/null || \
                systemctl enable fortify-firewall.service &>/dev/null || return 1
            # Mark it as started, so that restarting nftables.service also restarts it
            systemctl is-active --quiet fortify-firewall.service || systemctl start fortify-firewall.service 2>/dev/null || return 1
            ;;
        openrc)
            [[ -d /etc/local.d ]] || return 1
            ln -sf "$FW_RESTORE_SCRIPT" /etc/local.d/fortify-firewall.start
            rc-update add local default &>/dev/null || true
            ;;
        *) return 1 ;;
    esac
}

# Remove saved rules and boot service (uninstall)
fw_remove_persistence() {
    if has_cmd systemctl; then
        systemctl disable fortify-firewall.service fortify-nft.service &>/dev/null || true
    fi
    rm -f "${FW_NFT_DROPIN_DIR}/fortify.conf"; rmdir "$FW_NFT_DROPIN_DIR" 2>/dev/null || true
    rm -f "$FW_UNIT" /etc/systemd/system/fortify-nft.service /etc/local.d/fortify-firewall.start \
        "$FW_NFT_FILE" "$FW_RESTORE_SCRIPT" "${FW_STATE_DIR}"/iptables.v[46]
    if has_cmd systemctl; then systemctl daemon-reload 2>/dev/null || true; fi
}

# ── IPv6 switch ─────────────────────────────────────────────
# Turning IPv6 off cuts off everyone who reaches the server over IPv6 — maybe the admin
_fw_ipv6_may_go() {
    local admin
    for admin in $(_admin_ips); do
        if [[ "$admin" == *:* ]]; then
            msg_warn "IPv6 stays on: your SSH session uses it (${admin})"
            return 1
        fi
    done
    if [[ -z "$(ip -4 route show default 2>/dev/null)" ]]; then
        msg_warn "IPv6 stays on: this server has no IPv4 internet route"
        return 1
    fi
}
fw_disable_ipv6() {
    _fw_ipv6_may_go || return 1
    _sysctl_persist "net.ipv6.conf.all.disable_ipv6" "1" && \
        _sysctl_persist "net.ipv6.conf.default.disable_ipv6" "1"
}
