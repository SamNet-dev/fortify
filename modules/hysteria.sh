#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/hysteria.sh
# Hysteria / Hysteria2 security hardening

HY_BINARY=""
HY_CONFIG=""
HY_VERSION=""
HY_PID=""
HY_SERVICE=""
HY_PROTO=""   # "hysteria" or "hysteria2"
_HY_FLAT=""   # the config as "path.to.key=value" lines

# ── Metadata ────────────────────────────────────────────────

hysteria_name() { echo "Hysteria"; }
hysteria_describe() { echo "Auth and TLS checks, private network protection, firewall"; }

# ── Detection ───────────────────────────────────────────────

hysteria_detect() {
    local bin path out
    HY_BINARY=""; HY_CONFIG=""; HY_SERVICE="hysteria-server"
    for bin in /usr/local/bin/hysteria /usr/bin/hysteria /opt/hysteria/hysteria "$(command -v hysteria 2>/dev/null || true)"; do
        if [[ -n "$bin" && -x "$bin" && ! -d "$bin" ]]; then HY_BINARY="$bin"; break; fi
    done
    [[ -n "$HY_BINARY" ]] || return 1

    out=$("$HY_BINARY" version 2>/dev/null || "$HY_BINARY" -v 2>/dev/null || true)
    HY_VERSION=$({ grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' <<< "$out" || true; } | sed -n '1{s/^v//;p;}')
    [[ -n "$HY_VERSION" ]] || HY_VERSION="unknown"
    HY_PROTO="hysteria2"; [[ "$HY_VERSION" == [01].* ]] && HY_PROTO="hysteria"

    HY_PID=$(_host_pid hysteria)
    if [[ -n "$HY_PID" ]]; then
        path=$(_unit_of_pid "$HY_PID"); [[ -n "$path" ]] && HY_SERVICE="$path"
        path=$(_cmdline_opt "$HY_PID" 'c|config')
        [[ -n "$path" && "$path" != /* ]] && path="$(readlink "/proc/${HY_PID}/cwd" 2>/dev/null || true)/${path}"
        [[ -f "$path" ]] && HY_CONFIG="$path"
    fi
    if [[ -z "$HY_CONFIG" ]]; then
        for path in "$(_unit_opt hysteria-server 'c|config')" /etc/hysteria/config.{yaml,yml,json} /etc/hysteria2/config.{yaml,json} \
            /root/hysteria/config.yaml /root/hysteria2/config.yaml /opt/hysteria/config.yaml; do
            [[ "$path" == /* && -f "$path" ]] && { HY_CONFIG="$path"; break; }
        done
    fi
    [[ -n "$HY_CONFIG" ]] || return 1
    _hy_load
    return 0
}

hysteria_info() {
    local info="${HY_PROTO} v${HY_VERSION}" port
    if [[ -n "$HY_PID" ]]; then port=$(_hy_port); [[ -n "$port" ]] && info+=" :${port}"
    else info+=" ${C_RED}(stopped)${C_RESET}"; fi
    echo "$info"
}

# ── Reading the config ──────────────────────────────────────

# YAML or JSON to "a.b.c=value" lines. Entries of a list are "a.-=value"; if an entry has its own
# keys, it is "a.-:" and then "a.key=value".
_hy_load() {
    if _HY_FLAT=$(jq -r 'def flat($p): if type == "object" then to_entries[] | .key as $k | .value | flat(if $p == "" then $k else "\($p).\($k)" end)
            elif type == "array" then .[] | if type == "object" then "\($p).-:", flat($p) else flat("\($p).-") end
            else "\($p)=\(.)" end; flat("")' "$HY_CONFIG" 2>/dev/null) && [[ -n "$_HY_FLAT" ]]; then return 0; fi
    _HY_FLAT=$(awk '
        function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
        function plain(s,   q, i) {
            s = trim(s); q = substr(s, 1, 1)
            if (q != "\"" && q != "\047") return s
            s = substr(s, 2); i = index(s, q)
            return i ? substr(s, 1, i - 1) : s
        }
        # {a: 1, b: [x, y]} on one line
        function value(path, s,   map, i, c, q, depth, part, key, colon) {
            s = trim(s); c = substr(s, 1, 1)
            if ((c != "{" && c != "[") || s !~ /[]}]$/) { print path "=" plain(s); return }
            map = (c == "{"); s = substr(s, 2, length(s) - 2) ","
            for (i = 1; i <= length(s); i++) {
                c = substr(s, i, 1)
                if (q != "") { if (c == q) q = "" }
                else if (c == "\"" || c == "\047") q = c
                else if (c == "{" || c == "[") depth++
                else if (c == "}" || c == "]") depth--
                else if (c == ":" && map && !depth && !colon) { key = plain(part); part = ""; colon = 1; continue }
                else if (c == "," && !depth) {
                    if (map && colon) value(path "." key, part)
                    else if (!map && trim(part) ~ /^{/) { print path ".-:"; value(path, part) }
                    else if (!map && trim(part) != "") value(path ".-", part)
                    part = ""; colon = 0; continue
                }
                part = part c
            }
        }
        { sub(/\r$/, "") }
        /^[[:space:]]*(#|$)/ || /^---/ { next }
        { match($0, /^ */); ind = RLENGTH; line = substr($0, ind + 1); item = 0
          if (match(line, /^- +/)) { item = RLENGTH; line = substr(line, item + 1) }
          if (line !~ /^"/ && line !~ /^\047/) sub(/[[:space:]]+#.*$/, "", line)
          while (n > 0 && lvl[n] >= ind + (item > 0)) n--
          ind += item
          path = ""; for (i = 1; i <= n; i++) path = path name[i] "."
          if (match(line, /^("[^"]*"|\047[^\047]*\047|[^:"\047 {[]+)[[:space:]]*:([[:space:]]|$)/)) {
              key = substr(line, 1, RLENGTH); val = trim(substr(line, RLENGTH + 1))
              sub(/[[:space:]]*:[[:space:]]*$/, "", key); key = plain(key)
              if (item) print path "-:"
              if (val == "") { n++; lvl[n] = ind; name[n] = key; print path key "." } else value(path key, val)
          } else if (line ~ /^{/) { print path "-:"; value(substr(path, 1, length(path) - 1), line) }
          else value(path "-", line)
        }' "$HY_CONFIG" 2>/dev/null) || true
}

_hy_get() { awk -v k="$1=" 'index($0, k) == 1 { print substr($0, length(k) + 1); exit }' <<< "$_HY_FLAT"; }
_hy_has() { grep -E "^${1}" <<< "$_HY_FLAT" >/dev/null; }

_hy_port() {
    local port=""
    [[ -n "$HY_PID" ]] && port=$(_udp_port_of_pid "$HY_PID")
    [[ -n "$port" ]] || port=$(_hy_get listen | sed -n 's/^.*:\([0-9]\{1,5\}\).*$/\1/p')
    if is_valid_port "$port"; then echo "$port"; elif [[ -n "$_HY_FLAT" && "$HY_PROTO" == "hysteria2" ]] && ! _hy_has listen; then echo 443; fi
}

# none / weak / ok
_hy_auth_state() {
    local pass
    if [[ "$HY_PROTO" == "hysteria" ]]; then
        if _hy_has 'auth[.=]|obfs='; then echo ok; else echo none; fi
        return
    fi
    case "$(_hy_get auth.type)" in
        password)
            pass=$(_hy_get auth.password)
            if [[ -z "$pass" ]]; then echo none
            elif [[ ${#pass} -lt 10 || "${pass,,}" =~ ^(your|password|hysteria|changeme|123) ]]; then echo weak
            else echo ok; fi ;;
        userpass) if _hy_has 'auth\.userpass\..+='; then echo ok; else echo none; fi ;;
        http|command) echo ok ;;
        *) echo none ;;
    esac
}

# none / placeholder / missing / ok
_hy_tls_state() {
    local cert
    if [[ "$HY_PROTO" == "hysteria" ]]; then cert=$(_hy_get cert); else cert=$(_hy_get tls.cert); fi
    if [[ -n "$cert" ]]; then
        if [[ "$cert" == /* && ! -f "$cert" ]] || [[ "$cert" == *"/path/to/"* || "$cert" == your_cert* ]]; then echo missing; else echo ok; fi
    elif _hy_has 'acme\.'; then
        if grep -E '^acme\.domains\.-=([^=]*\.)?(your\.domain\.net|example\.(com|net|org)|your-domain\.[a-z]+)$' <<< "$_HY_FLAT" >/dev/null; then echo placeholder; else echo ok; fi
    else echo none; fi
}

_hy_is_disguised()      { _hy_has '(obfs|masquerade)[.=]'; }
_hy_has_bandwidth()     { _hy_has 'bandwidth\.(up|down)=|up_mbps=|down_mbps=|ignoreClientBandwidth=true'; }
# The ACL as "outbound(address)" lines
_hy_acl() {
    local file
    file=$(_hy_get acl.file); [[ -z "$file" || "$file" == /* ]] || file="${HY_CONFIG%/*}/${file}"
    {
        sed -n 's/^acl\.inline\.-=//p' <<< "$_HY_FLAT"
        [[ ! -f "$file" ]] || cat "$file"
        # Newer form: acl.rules with "outbound" and "match", for example cidr("10.0.0.0/8") || geoip("cn")
        awk '
            function flush(   i, m, k) {
                if (out == "") return
                if (cond == "") print out "(all)"
                else {
                    gsub(/[[:space:]]/, "", cond); k = split(cond, m, /\|\|/)
                    for (i = 1; i <= k; i++) if (m[i] ~ /^cidr\(["\047][^"\047]*["\047]\)$/) { gsub(/^cidr\(.|.\)$/, "", m[i]); print out "(" m[i] ")" }
                        else if (m[i] ~ /^geoip\(["\047][^"\047]*["\047]\)$/) { gsub(/^geoip\(.|.\)$/, "", m[i]); print out "(geoip:" m[i] ")" }
                }
                out = cond = ""
            }
            /^acl\.rules\.-:/ { flush() }
            index($0, "acl.rules.outbound=") == 1 { out = substr($0, 20) }
            index($0, "acl.rules.match=") == 1 { cond = substr($0, 17) }
            END { flush() }' <<< "$_HY_FLAT"
    } | sed 's/#.*//; s/[[:space:]]//g' | tr 'A-Z' 'a-z'
}

# Names of outbounds that lead to another server, not to our own network
_hy_other_outbounds() {
    awk '
        function flush() { if (name != "" && type != "" && type != "direct") print name; name = type = "" }
        /^outbounds\.-:/ { flush() }
        index($0, "outbounds.name=") == 1 { name = substr($0, 16) }
        index($0, "outbounds.type=") == 1 { type = substr($0, 16) }
        END { flush() }' <<< "$_HY_FLAT"
}

# The first rule that fits an address decides. Without a rule, everything is allowed.
_hy_blocks_private() {
    [[ "$HY_PROTO" == "hysteria2" ]] || return 1
    # Not only the usual networks: 0.0.0.0, :: and ::1 lead to this server too
    _hy_acl | awk -v nets="$PRIVATE_NETS" -v other="$(_hy_other_outbounds)" '
        BEGIN { n = split(nets, net, " "); k = split(other, o, "\n"); for (i = 1; i <= k; i++) away[tolower(o[i])] = 1 }
        match($0, /^[a-z0-9_.-]+\(/) {
            out = substr($0, 1, RLENGTH - 1); arg = substr($0, RLENGTH + 1); sub(/\)$/, "", arg)
            m = split(arg, a, ","); addr = a[1]; proto = (m > 1 ? a[2] : ""); all = (proto == "" || proto == "*" || proto == "*/*")
            # A block for one port is not enough. Everything else that ends on this server is a hole,
            # also for one port or for a name, except when it is about another address.
            if (out == "reject" ? !all : (out in away)) next
            name = (out != "reject" && addr !~ /^(geoip:|[0-9.]+(\/[0-9]+)?$|[0-9a-f:]*:[0-9a-f:.]*(\/[0-9]+)?$)/)
            for (i = 1; i <= n; i++) {
                if (i in done) continue
                six = (net[i] ~ /:/); host = net[i]; sub(/\/.*/, "", host)
                if (name || addr == "all" || addr == "*" || addr == "geoip:private" || addr == net[i] || addr == (six ? "::/0" : "0.0.0.0/0") || (host ~ /^(0\.0\.0\.0|::1?)$/ && addr == host))
                    done[i] = (out == "reject")
            }
        }
        END { for (i = 1; i <= n; i++) if (!done[i]) exit 1 }'
}

# ── Scoring ─────────────────────────────────────────────────

hysteria_score() {
    local score=100
    [[ -n "$_HY_FLAT" ]] || { echo "0"; return; }
    case "$(_hy_auth_state)" in none) score=$((score - 40)) ;; weak) score=$((score - 25)) ;; esac
    case "$(_hy_tls_state)" in ok) ;; *) score=$((score - 25)) ;; esac
    _hy_is_disguised || score=$((score - 10))
    _hy_has_bandwidth || score=$((score - 5))
    [[ "$HY_PROTO" != "hysteria2" ]] || _hy_blocks_private || score=$((score - 15))
    fw_profile_blocked smtp || score=$((score - 10))
    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

hysteria_findings() {
    [[ -n "$_HY_FLAT" ]] || { echo "CRITICAL:Hysteria config cannot be read (${HY_CONFIG})"; return; }
    case "$(_hy_auth_state)" in
        none) echo "CRITICAL:Hysteria: no authentication — open proxy" ;;
        weak) echo "CRITICAL:Hysteria: password is short or a default" ;;
        *)    echo "OK:Hysteria: authentication configured" ;;
    esac
    case "$(_hy_tls_state)" in
        none)        echo "CRITICAL:Hysteria: TLS not configured" ;;
        placeholder) echo "CRITICAL:Hysteria: the config still has the example domain" ;;
        missing)     echo "CRITICAL:Hysteria: the TLS certificate file is missing" ;;
        *)           echo "OK:Hysteria: TLS configured" ;;
    esac
    if _hy_is_disguised; then echo "OK:Hysteria: obfuscation or masquerade enabled"
    else echo "WARN:Hysteria: no obfuscation and no masquerade — easy to recognise"; fi
    if [[ "$HY_PROTO" == "hysteria2" ]]; then
        if _hy_blocks_private; then echo "OK:Hysteria: private IPs blocked"
        else echo "WARN:Hysteria: users can reach the internal network of this server"; fi
    fi
    _hy_has_bandwidth || echo "WARN:Hysteria: no bandwidth limits"
    fw_profile_blocked smtp || echo "WARN:Hysteria: SMTP not blocked (spam risk)"
}

# ── Menu ────────────────────────────────────────────────────

hysteria_menu() {
    set +e
    while true; do
        local priv="${C_YELLOW}not blocked${C_RESET}"
        _hy_blocks_private && priv="${C_GREEN}blocked${C_RESET}"
        local opts=(
            "View current config"
            "Block private IPs"
            "Block SMTP"
            "Block torrent ports"
            "Open the Hysteria port in the firewall"
            "Check TLS certificate"
            "Back"
        )
        local descs=(
            "Passwords are hidden"
            "${priv}"
            "$(fw_profile_status smtp) — whole server"
            "$(fw_profile_status torrent) — whole server"
            "Also in ufw/firewalld"
            ""
            ""
        )

        if tui_menu "Hysteria Security (${HY_PROTO} v${HY_VERSION})" opts descs; then
            case $MENU_RESULT in
                0) _hy_view_config ;;
                1) _hy_block_private ;;
                2) fw_block_profile smtp ;;
                3) fw_block_profile torrent ;;
                4) _hy_firewall_config ;;
                5) _hy_check_tls ;;
                6) return ;;
            esac
            tui_pause
        else
            return
        fi
    done
}

hysteria_backup_paths() {
    [[ -n "$HY_CONFIG" ]] && echo "$HY_CONFIG"
    return 0
}

hysteria_after_restore() {
    hysteria_detect || return 0
    [[ " $* " == *" ${HY_CONFIG} "* ]] || return 0
    service_restart_verified "$HY_SERVICE" || { msg_err "Hysteria does not start with the restored config"; return 1; }
    config_in_use Hysteria "$HY_PID" || return 1
    msg_ok "Hysteria uses the restored config"
}

# ── Actions ─────────────────────────────────────────────────

_hy_view_config() {
    msg_header "Hysteria Configuration"
    echo -e "  ${C_DIM}Config: ${HY_CONFIG}   Service: ${HY_SERVICE}${C_RESET}\n"
    # Everything below "userpass:" is user: password. Also hide logins in URLs.
    awk '
        { match($0, /^ */); ind = RLENGTH; low = tolower($0) }
        up != "" && $0 !~ /^[[:space:]]*(#|$)/ && ind <= up { up = "" }
        up != "" { sub(/:.*/, ": ********"); print; next }
        low ~ /^[[:space:]]*"?userpass"?[[:space:]]*:/ { sub(/:.*/, ":"); up = ind; print; next }
        low ~ /(password|secret|token|auth_str|api_key|apikey|key_id|eab|obfs"?[[:space:]]*:[[:space:]]*[^[:space:]{]|config"?[[:space:]]*:[[:space:]]*\[)/ && /:/ { sub(/:.*/, ": ********") }
        { gsub(/:\/\/[^\/@[:space:]]+@/, "://********@"); print }' "$HY_CONFIG" | sed 's/^/  /'
}

_hy_block_private() {
    local tmp net old_pid="$HY_PID"
    if _hy_blocks_private; then msg_ok "Private IPs are already blocked"; return 0; fi
    if [[ "$HY_PROTO" != "hysteria2" ]]; then msg_err "Only possible with Hysteria 2"; return 1; fi
    if _hy_has 'acl[.=]' || [[ "$HY_CONFIG" == *.json ]]; then
        msg_warn "Your config has its own ACL rules. Put these lines in front of them yourself (acl.inline):"
        for net in $PRIVATE_NETS; do echo "    - reject(${net})"; done
        return 1
    fi
    tui_confirm "Block access to private IPs through Hysteria? (restarts it)" || return 0
    tmp=$(umask 077; mktemp) || return 1
    {
        awk '{ print }' "$HY_CONFIG"
        printf '\n# Added by Fortify: no access to the internal network\nacl:\n  inline:\n'
        for net in $PRIVATE_NETS; do echo "    - reject(${net})"; done
        echo "    - direct(all)"
    } > "$tmp"
    config_swap "hysteria" "$HY_CONFIG" "$tmp" service_restart_verified "$HY_SERVICE" || return 1
    HY_PID=$(_host_pid hysteria); _hy_load
    is_dry_run || config_in_use Hysteria "$old_pid" || return 1
    msg_done "Private IPs are blocked"
}

_hy_firewall_config() {
    local port
    port=$(_hy_port)
    if [[ -z "$port" ]]; then msg_err "Could not find the listen port of Hysteria"; return 1; fi
    fw_open_service "$port" udp "fortify-hysteria" Hysteria
}

_hy_check_tls() {
    msg_header "Hysteria TLS Check"
    local cert until days now
    case "$(_hy_tls_state)" in
        none) msg_err "No TLS configuration found"; return 1 ;;
        placeholder) msg_err "The config still has the example domain — set your own domain under acme.domains"; return 1 ;;
        missing) msg_err "The certificate file in the config does not exist"; return 1 ;;
    esac
    cert=$(_hy_get tls.cert); [[ -n "$cert" ]] || cert=$(_hy_get cert)
    if [[ -z "$cert" ]]; then msg_ok "Automatic certificate (ACME): $(sed -n 's/^acme\.domains\.[^=]*=//p' <<< "$_HY_FLAT" | paste -sd' ')"; return 0; fi
    [[ "$cert" == /* ]] || cert="${HY_CONFIG%/*}/${cert}"
    msg_info "Certificate: ${cert}"
    if ! has_cmd openssl; then msg_warn "openssl is needed to check the date"; return 0; fi
    until=$(openssl x509 -enddate -noout -in "$cert" 2>/dev/null | cut -d= -f2-)
    until=$(date -d "$until" +%s 2>/dev/null || true)
    if [[ ! "$until" =~ ^[0-9]+$ ]]; then msg_err "The certificate cannot be read"; return 1; fi
    printf -v now '%(%s)T' -1
    days=$(( (until - now) / 86400 ))
    if [[ $until -le $now ]]; then msg_err "The certificate has expired"; return 1
    elif [[ $days -lt 30 ]]; then msg_warn "The certificate expires in ${days} days"
    else msg_ok "The certificate is valid for ${days} more days"; fi
}
