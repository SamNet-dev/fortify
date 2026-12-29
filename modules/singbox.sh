#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/singbox.sh
# sing-box standalone security hardening
#
# sing-box 1.11 replaced the "block" outbound and inbound sniffing with rule actions, and later
# versions refuse the old form. So this module writes what the installed version understands.
# Rules work from top to bottom: sniff first, then the blocks, then the user's own rules.

SB_BINARY=""
SB_CONFIG=""
SB_FILES=()        # all config files that sing-box reads
SB_SPLIT=""        # set when there are several: where they are
SB_WORKDIR=""
SB_VERSION=""
SB_PID=""
SB_SERVICE="sing-box"
SB_MODERN=1        # 1.11 or newer: rule actions
_SB_JSON=""
_SB_NEW=""

readonly SB_ADS="geosite-category-ads-all"

# ── Metadata ────────────────────────────────────────────────

singbox_name() { echo "sing-box"; }
singbox_describe() { echo "sing-box route rules, sniff, port/protocol blocking"; }

# ── Detection ───────────────────────────────────────────────

singbox_detect() {
    local bin path unit
    SB_BINARY=""; SB_CONFIG=""; SB_FILES=(); SB_SPLIT=""; SB_WORKDIR=""; SB_SERVICE="sing-box"
    local src=(_unit_opts sing-box) dir
    for bin in /usr/local/bin/sing-box /usr/bin/sing-box /opt/sing-box/sing-box "$(command -v sing-box 2>/dev/null || true)"; do
        if [[ -n "$bin" && -x "$bin" && ! -d "$bin" ]]; then SB_BINARY="$bin"; break; fi
    done
    [[ -n "$SB_BINARY" ]] || return 1

    SB_VERSION=$("$SB_BINARY" version 2>/dev/null | sed -n '1s/.*sing-box version \([0-9][0-9.]*\).*/\1/p') || true
    [[ -n "$SB_VERSION" ]] || SB_VERSION="unknown"
    SB_MODERN=1
    if [[ "$SB_VERSION" != "unknown" ]] && ! _ver_ge "$SB_VERSION" 1.11.0; then SB_MODERN=0; fi

    # The running process knows best which config is used, then the service
    SB_PID=$(_host_pid sing-box)
    if [[ -n "$SB_PID" ]]; then
        unit=$(_unit_of_pid "$SB_PID")
        [[ -n "$unit" ]] && SB_SERVICE="$unit"
        src=(_cmdline_opts "$SB_PID")
    fi
    SB_WORKDIR=$("${src[@]}" 'D|directory')
    [[ -n "$SB_WORKDIR" || -z "$SB_PID" ]] || SB_WORKDIR=$(readlink "/proc/${SB_PID}/cwd" 2>/dev/null || true)
    while IFS= read -r path; do
        [[ "$path" == /* ]] || path="${SB_WORKDIR%/}/${path}"
        [[ -f "$path" ]] && SB_FILES+=("$path")
    done < <("${src[@]}" 'c|config')
    dir=$("${src[@]}" 'C|config-directory'); [[ -z "$dir" || "$dir" == /* ]] || dir="${SB_WORKDIR%/}/${dir}"
    if [[ -n "$dir" ]]; then
        for path in "$dir"/*.json; do [[ -f "$path" ]] && SB_FILES+=("$path"); done
        [[ ${#SB_FILES[@]} -gt 0 ]] || return 1
    fi
    if [[ ${#SB_FILES[@]} -eq 1 ]]; then SB_CONFIG="${SB_FILES[0]}"
    elif [[ ${#SB_FILES[@]} -gt 1 ]]; then SB_SPLIT="${dir:-${SB_FILES[*]}}"
    else
        for path in /etc/sing-box/config.json /usr/local/etc/sing-box/config.json /root/sbox/sbconfig_server.json /opt/sing-box/config.json; do
            [[ -f "$path" ]] && { SB_CONFIG="$path"; break; }
        done
        [[ -n "$SB_CONFIG" ]] || return 1
    fi
    _sb_load
    return 0
}

singbox_info() {
    local info="sing-box v${SB_VERSION}"
    if [[ -n "$SB_PID" ]]; then info+=" (PID ${SB_PID})"; else info+=" ${C_RED}(stopped)${C_RESET}"; fi
    echo "$info"
}

# ── Reading the config ──────────────────────────────────────

_sb_read_json() { jq -c . "$1" 2>/dev/null || json_strip_comments "$1" | jq -c . 2>/dev/null; }

_sb_load() {
    _SB_JSON=""
    json_has_jq || return 0
    if [[ -n "$SB_SPLIT" ]]; then
        local f
        _SB_JSON=$(for f in "${SB_FILES[@]}"; do _sb_read_json "$f" || echo '"unreadable"'; done | jq -ces '
            if any(.[]; type != "object") then empty else reduce .[] as $f ({}; . as $o | $o + $f
                + {inbounds: (($o.inbounds // []) + ($f.inbounds // [])), outbounds: (($o.outbounds // []) + ($f.outbounds // []))}
                + {route: (($o.route // {}) + ($f.route // {}) + {rules: (($o.route.rules // []) + ($f.route.rules // []))})}) end') || true
    else
        _SB_JSON=$(_sb_read_json "$SB_CONFIG") || true
    fi
}

readonly _SB_JQ='
def lst: if . == null then [] elif type == "array" then . else [.] end;
def rules: (.route.rules // []);
def meta_keys: ["type", "action", "method", "no_drop", "outbound", "network"];
def is_block($c): .action == "reject" or ((.action // "route") == "route" and .outbound != null
    and (.outbound as $o | any($c.outbounds[]?; .type == "block" and .tag == $o)));
def tcp: (.network // "tcp") | lst | index("tcp") != null;
# The one condition of a rule for everybody ("" = none, null = more than one)
def cond: if .type == "logical" or .invert == true or (tcp | not) then null
    else (keys - meta_keys) | if length == 0 then "" elif length == 1 then .[0] else null end end;
# Conditions that look at the destination. A final rule without one ends the list for (some) users.
def has_target: .type == "logical" or any(keys[]; test("^(domain|ip_|geoip|geosite|port|protocol|rule_set|client$)"));
def is_final: (.action // "route") | IN("route", "reject", "bypass");
# A rule for everybody and for everything
def whole: cond as $k | $k == "" or ($k == "port_range" and (.port_range | lst | any(. as $r | ["0:65535", "1:65535", ":65535", "0:", "1:", ":"] | index($r) != null)));
# Does the first rule that fits block this? b looks at the block rules, a at the other ones.
# Exceptions for one user or one address do not count.
def hit(b; a): . as $c | reduce (rules[] | select(is_final)) as $r (null;
    if . != null then .
    elif ($r | is_block($c)) then (if ($r | whole or (cond != null and b)) then true else . end)
    elif ($r | (has_target | not) or whole or (cond != null and a)) then false
    else . end) == true;
def blocked($f): . as $c | [rules[] | select(is_final and is_block($c) and cond == $f) | .[$f] | lst[]] | unique
    | map(select(. as $v | $c | hit(cond == $f and (.[$f] | lst | index($v)) != null; cond == $f and (.[$f] | lst | index($v)) != null)));
def covers($p): cond as $k | ($k == "port" and (.port | lst | index($p)) != null)
    or ($k == "port_range" and (.port_range | lst | any(split(":") | ((.[0] | tonumber? // 0) <= $p) and ((.[1] | tonumber? // 65535) >= $p))));
def port_blocked($p): hit(covers($p); covers($p));
# ── private addresses ──
def broad: ["0.0.0.0/0", "::/0"];
def private_nets: ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10"];
def is_private: test("^(0|10|127)\\.[0-9./]+$|^192\\.168\\.|^169\\.254\\.|^172\\.(1[6-9]|2[0-9]|3[01])\\.|^100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.|^::1?(/128)?$|^f[cd][0-9a-f]{2}:|^fe[89ab][0-9a-f]:");
# Rules for one user or one source are a decision of the admin
def personal: any(keys[]; test("^(auth_user|user|user_id|source_ip_cidr|source_ip_is_private|source_geoip)$"));
# An outbound to another server does not lead into our own network
def stays($c): (.outbound // $c.route.final // $c.outbounds[0].tag) as $t | $t == null or any($c.outbounds[]?; .tag == $t and .type == "direct");
# Inbounds that always lead to one fixed address, which the admin chose
def fixed($c): [$c.inbounds[]? | select(.type == "direct" and (.override_address // "") != "" and .tag != null)];
def is_fixed($c): (.inbound | lst) as $i | ($i | length) > 0 and ($i - [fixed($c)[].tag]) == [];
# Single private addresses that the admin opened for clients
def exception($c): is_final and (is_block($c) | not) and .type != "logical" and ((.ip_cidr | lst) as $i |
    (($i | length) > 0 and .ip_is_private != true and all($i[]; . as $x | is_private and ((private_nets | index($x)) == null)))
    or (personal and (.ip_is_private == true or any($i[]; is_private))));
def has_net($n): cond as $k | ($k == "ip_is_private" and $n != "100.64.0.0/10") or ($k == "geoip" and (.geoip | lst | index("private")) != null)
    or ($k == "ip_cidr" and (.ip_cidr | lst | index($n) != null or index($n | split("/")[0]) != null));
def lets_in($c; $n; $names): (personal | not) and stays($c) and (is_fixed($c) | not) and
    (if .type == "logical" or .invert == true then $names
     elif .ip_is_private == true then true
     elif has("ip_cidr") then ((.ip_cidr | lst) as $i | any($i[]; . == $n or . as $x | broad | index($x) != null)) or ($names and any(keys[]; test("^(domain|geosite|rule_set)")))
     elif any(keys[]; test("^(domain|geosite|geoip|rule_set)")) then $names
     else true end);
def net_blocked($n; $names): . as $c | reduce (rules[] | select(is_final)) as $r (null;
    if . != null then .
    elif ($r | is_block($c)) then (if ($r | whole or has_net($n)) then true else . end)
    elif ($r | lets_in($c; $n; $names)) then false
    else . end) == true;
def private_blocked: . as $c | ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"] | all(. as $n | $c | net_blocked($n; false));
def nets_safe: . as $c | private_nets | all(. as $n | $c | net_blocked($n; true));
def opened: . as $c | [rules[] | select((personal | not) and (is_fixed($c) | not) and exception($c)) | .ip_cidr | lst[]] | unique;
# Number of the first rule like this, or null
def first_rule(f): rules | [range(length) as $i | select(.[$i] | f) | $i][0];
def ahead($a; $b): $a != null and ($b == null or $a < $b);
# Sniffing and name lookup must happen for every connection, and before the rule that needs the result
def sniffs: ahead(first_rule(.action == "sniff" and (keys - ["action", "sniffer", "timeout"]) == [] and (.sniffer | lst | . == [] or index("bittorrent") != null)); first_rule(.protocol != null))
    or ([.inbounds[]?] | length > 0 and all(.[]; .sniff == true));
def resolves: . as $c | ahead(first_rule(.action == "resolve" and (keys - ["action", "server", "strategy", "disable_cache", "disable_optimistic_cache", "rewrite_ttl", "timeout", "client_subnet"]) == []);
        first_rule(is_block($c) and (cond | IN("ip_is_private", "ip_cidr", "geoip"))))
    or ([.inbounds[]? | .domain_strategy // ""] | length > 0 and all(.[]; . != ""));
def private_safe: nets_safe and resolves;
# ── editing ──
def class($c): if .action == "sniff" then 0 elif .action == "hijack-dns" or .protocol == "dns" then 1
    elif is_final and (is_block($c) | not) then (if is_fixed($c) then 1.5 elif exception($c) then 5.5 else null end)
    elif .action == "resolve" then 5
    else cond as $k | if $k == "port" or $k == "port_range" then 2 elif $k == "protocol" then 3
        elif $k == "ip_is_private" or $k == "ip_cidr" then 6 elif $k == "rule_set" then (if (.rule_set | lst | all(startswith("geoip"))) then 6 else 4 end) else null end end;
# Put a rule into the leading group of sniff/block rules, joined with an equal one
# Exceptions of the admin go with it, so that they stay in front.
def insert($n): . as $c | ($n | cond) as $k | def front: is_final and (is_block($c) | not) and class($c) != null;
    (if $n.action == "sniff" then [] else [rules[] | select(front)] end) as $front
    | (if $n.action == "sniff" then rules else [rules[] | select(front | not)] end) as $r
    | ([range($r | length) | . as $i | select($r[$i] | ((class($c) == null) or ((class($c) | IN(2, 3, 4, 6)) and (is_block($c) | not))))][0] // ($r | length)) as $len
    | ($r[:$len] + $front) as $head
    | ([range($head | length) | . as $i | select($k != null and $k != "" and $k != "ip_is_private" and ($head[$i] | cond == $k and is_block($c) and class($c) == ($n | class($c))))][0]) as $same
    | .route.rules = ((if $same == null then $head + [$n]
        else $head | .[$same][$k] = ((.[$same][$k] | lst) as $o | $o + (($n[$k] | lst) - $o)) end) | sort_by(class($c))) + $r[$len:];
# Fixed inbounds with a private target that no rule of the admin covers: they keep their way
def let_fixed: . as $c | ([fixed($c)[] | select(.override_address | . == "localhost" or is_private) | .tag] - [rules[] | .inbound | lst[]]) as $t
    | (.route.final // .outbounds[0].tag) as $d
    | if $t == [] or $d == null then . else insert({inbound: $t, outbound: $d}) end;
def base($modern): .outbounds = (if ((.outbounds // []) | length) == 0 then [{type: "direct", tag: "direct"}] else .outbounds end)
    | .route = ((.route // {}) | .rules = (.rules // []))
    | if $modern or any(.outbounds[]; .type == "block") then . else .outbounds += [{type: "block", tag: "fortify-block"}] end;
def verdict($modern): if $modern then {action: "reject"} else {outbound: ([.outbounds[] | select(.type == "block") | .tag][0])} end;
def block($modern; $k; $v): base($modern) | insert({($k): $v} + verdict($modern));
def unblock($k; $v): . as $c | .route.rules = [rules[]
    | if is_block($c) and cond == $k then
        if $k == "ip_is_private" then empty
        else ((.[$k] | lst) - $v) as $rest | if $rest == (.[$k] | lst) then . elif $rest == [] then empty else .[$k] = $rest end end
      else . end];
'

_sb_q() {
    local expr="$1"; shift
    [[ -n "$_SB_JSON" ]] || return 1
    jq -er "${_SB_JQ} ${expr}" "$@" <<< "$_SB_JSON" 2>/dev/null
}

_sb_port_blocked()    { _sb_q "port_blocked(${1})" >/dev/null; }
_sb_smtp_blocked()    { _sb_port_blocked 25 && _sb_port_blocked 465 && _sb_port_blocked 587; }
_sb_private_blocked() { _sb_q 'private_blocked' >/dev/null; }
_sb_torrent_blocked() { _sb_q 'blocked("protocol") | index("bittorrent") != null' >/dev/null; }
_sb_ads_blocked()     { _sb_q '(blocked("rule_set") + blocked("geosite")) | any(test("category-ads"))' >/dev/null; }
_sb_sniffs()          { _sb_q 'sniffs' >/dev/null; }
_sb_private_safe()    { _sb_q 'private_safe' >/dev/null; }   # also not through names
_sb_has_route_rules() { _sb_q '(rules | length) > 0' >/dev/null; }

# ── Scoring ─────────────────────────────────────────────────

singbox_score() {
    local score=100
    [[ -n "$_SB_JSON" ]] || { echo "0"; return; }
    _sb_has_route_rules || { echo "10"; return; }
    if _sb_private_blocked; then _sb_private_safe || score=$((score - 5)); else score=$((score - 25)); fi
    _sb_smtp_blocked    || score=$((score - 25))
    _sb_torrent_blocked || score=$((score - 20))
    _sb_sniffs          || score=$((score - 10))
    _sb_port_blocked 3306 || score=$((score - 5))
    _sb_ads_blocked     || score=$((score - 5))
    echo "$score"
}

singbox_findings() {
    if ! json_has_jq; then echo "WARN:Install jq to let Fortify read the sing-box config"; return; fi
    if [[ -z "$_SB_JSON" ]]; then echo "CRITICAL:sing-box config cannot be read (${SB_CONFIG:-$SB_SPLIT})"; return; fi
    if ! _sb_has_route_rules; then echo "CRITICAL:sing-box: no route rules configured"; return; fi

    if ! _sb_private_blocked; then echo "CRITICAL:sing-box: private IPs not blocked"
    elif ! _sb_private_safe; then echo "WARN:sing-box: private IPs blocked, but not every name or address that leads to them"
    else echo "OK:sing-box: private IPs blocked"; fi
    local open; open=$(_sb_q 'opened | join(", ")' -r || true)
    if [[ -n "$open" ]]; then echo "WARN:sing-box: a rule in your config opens private addresses for clients: ${open}"; fi
    if _sb_smtp_blocked; then echo "OK:sing-box: SMTP blocked"; else echo "CRITICAL:sing-box: SMTP ports open"; fi
    if ! _sb_torrent_blocked; then echo "WARN:sing-box: BitTorrent not blocked"
    elif ! _sb_sniffs; then echo "WARN:sing-box: BitTorrent is blocked, but sniffing is off, so it is not recognised"
    else echo "OK:sing-box: BitTorrent blocked"; fi
    if _sb_sniffs; then echo "OK:sing-box: protocol sniffing enabled"; else echo "WARN:sing-box: sniffing not enabled"; fi
}

# ── Menu ────────────────────────────────────────────────────

_sb_tag() { if "$1"; then echo "${C_GREEN}${2:-blocked}${C_RESET}"; else echo "${C_YELLOW}${3:-not blocked}${C_RESET}"; fi; }

singbox_menu() {
    set +e
    while true; do
        local opts=(
            "Block private IPs"
            "Block dangerous ports (SMTP/DB/Remote)"
            "Block BitTorrent protocol"
            "Enable sniffing"
            "Block ad domains"
            "View current route rules"
            "Apply all recommended"
            "Back"
        )
        local descs=(
            "$(_sb_tag _sb_private_safe blocked "not or only partly blocked")"
            "SMTP: $(_sb_tag _sb_smtp_blocked)"
            "$(_sb_tag _sb_torrent_blocked)"
            "$(_sb_tag _sb_sniffs enabled disabled)"
            "$(_sb_tag _sb_ads_blocked)"
            ""
            ""
            ""
        )

        if tui_menu "sing-box Security (v${SB_VERSION})" opts descs; then
            case $MENU_RESULT in
                0) _sb_toggle "Private IPs" _sb_private_safe private ;;
                1) _sb_toggle "Dangerous ports" _sb_smtp_blocked ports ;;
                2) _sb_toggle "BitTorrent" _sb_torrent_blocked torrent ;;
                3) if _sb_sniffs; then msg_ok "Sniffing is already enabled"
                   else _sb_begin && _sb_add_sniff && _sb_commit "Sniffing enabled"; fi ;;
                4) _sb_toggle "Ad domains" _sb_ads_blocked ads ;;
                5) _sb_view_rules ;;
                6) _sb_apply_all ;;
                7) return ;;
            esac
            tui_pause
        else
            return
        fi
    done
}

singbox_backup_paths() {
    [[ -n "$SB_CONFIG" ]] && echo "$SB_CONFIG"
    return 0
}

singbox_after_restore() {
    singbox_detect || return 0
    [[ -n "$SB_CONFIG" && " $* " == *" ${SB_CONFIG} "* ]] || return 0
    if ! _sb_check "$SB_CONFIG"; then msg_err "The restored sing-box config is not valid — sing-box was not restarted"; return 1; fi
    service_restart_verified "$SB_SERVICE" || { msg_err "sing-box does not start with the restored config"; return 1; }
    config_in_use sing-box "$SB_PID" || return 1
    msg_ok "sing-box uses the restored config"
}

# ══════════════════════════════════════════════════════════════
# Changing the config: _sb_begin, any number of _sb_add_*, _sb_commit
# ══════════════════════════════════════════════════════════════

_sb_begin() {
    if ! ensure_pkg jq; then msg_err "jq is needed to change the sing-box config"; return 1; fi
    if [[ -n "$SB_SPLIT" ]]; then
        msg_err "sing-box runs from several files (${SB_SPLIT}) — Fortify can only check this setup, not change it"; return 1
    fi
    if [[ "$SB_VERSION" != "unknown" ]] && ! _ver_ge "$SB_VERSION" 1.8.0; then
        msg_err "sing-box ${SB_VERSION} is too old for these rules — update it first"; return 1
    fi
    _SB_NEW=$(_sb_read_json "$SB_CONFIG") && [[ -n "$_SB_NEW" ]] || { msg_err "The sing-box config is not valid JSON: ${SB_CONFIG}"; return 1; }
}

_sb_edit() {
    local expr="$1" out; shift
    out=$(jq -c "${_SB_JQ} ${expr}" --argjson m "$([[ $SB_MODERN -eq 1 ]] && echo true || echo false)" "$@" <<< "$_SB_NEW" 2>>"${FORTIFY_LOG}") && [[ -n "$out" ]] || {
        msg_err "The sing-box config has an unexpected structure — not changed"; return 1; }
    _SB_NEW="$out"
}

_sb_add_sniff() {
    if [[ $SB_MODERN -eq 1 ]]; then _sb_edit 'if sniffs then . else base($m) | insert({action: "sniff"}) end'
    else _sb_edit '.inbounds = [(.inbounds // [])[] | .sniff = true]'; fi
}

_sb_add_private() {
    # Without a lookup, a name like "localhost" gets past an IP rule
    # 100.64.0.0/10 (used by Tailscale and some clouds) is not in "ip_is_private"
    _sb_edit 'if nets_safe then . else block($m; "ip_is_private"; true) | block($m; "ip_cidr"; ["100.64.0.0/10"]) | let_fixed end
        | if resolves then . elif $m then insert({action: "resolve"})
          elif .inbounds then .inbounds |= map(if (.domain_strategy // "") == "" then .domain_strategy = "prefer_ipv4" else . end) else . end'
}

# Port lists in sing-box form: {"port": [...], "range": ["a:b"]}
_sb_ports_json() {
    local name list=""
    for name in "$@"; do list+=",$(fw_port_profile "$name")" || return 1; done
    jq -cn --arg l "${list#,}" '$l | split(",") | {port: map(select(contains("-") | not) | tonumber), range: map(select(contains("-")) | sub("-"; ":"))}'
}

_sb_add_ports() {
    local p
    p=$(_sb_ports_json "$@") || return 1
    _sb_edit '. as $c | [$p.port[] | . as $x | select($c | port_blocked($x) | not)] as $add
        | if $add == [] then . else block($m; "port"; $add) end
        | [$p.range[] | . as $r | (split(":") | map(tonumber)) as $n
            | select($c | (port_blocked($n[0]) and port_blocked($n[1])) | not)] as $add
        | if $add == [] then . else block($m; "port_range"; $add) end' --argjson p "$p"
}

_sb_add_torrent() {
    _sb_add_ports torrent || return 1
    # sniffing has to recognise the protocol first
    _sb_edit 'if blocked("protocol") | index("bittorrent") then . else block($m; "protocol"; ["bittorrent"]) end' && _sb_add_sniff
}

# Block a geosite-…/geoip-… rule set. Kept as a local file: a remote one that cannot be
# downloaded at start-up would stop sing-box.
_sb_add_ruleset() {
    local tag="$1" file="${SB_RULESET_DIR}/${1}.srs"
    if ! is_dry_run && [[ ! -s "$file" ]] && ! updater_fetch_ruleset "$tag"; then
        msg_err "Could not download the list ${tag}"
        return 1
    fi
    _sb_edit 'if blocked("rule_set") | index($t) then . else block($m; "rule_set"; [$t])
        | .route.rule_set = ([(.route.rule_set // [])[] | select(.tag != $t)] + [{type: "local", tag: $t, format: "binary", path: $f}]) end' \
        --arg t "$tag" --arg f "$file"
}

_sb_remove() {
    case "$1" in
        private) _sb_edit 'unblock("ip_is_private"; []) | unblock("ip_cidr"; $n | split(" "))' --arg n "$PRIVATE_NETS" ;;
        torrent) _sb_edit 'unblock("protocol"; ["bittorrent"]) | unblock("port"; $p.port) | unblock("port_range"; $p.range)' --argjson p "$(_sb_ports_json torrent)" ;;
        ports)   _sb_edit 'unblock("port"; $p.port) | unblock("port_range"; $p.range)' --argjson p "$(_sb_ports_json smtp database remote-access)" ;;
        ads)     _sb_edit 'unblock("rule_set"; [$t]) | unblock("geosite"; ["category-ads-all"])
                    | if any(rules[]; .rule_set | lst | index($t)) then . else .route.rule_set = [(.route.rule_set // [])[] | select(.tag != $t)] end
                    | if .route.rule_set == [] then del(.route.rule_set) else . end' --arg t "$SB_ADS" ;;
    esac
}

_sb_add() {
    case "$1" in
        private) _sb_add_private ;;
        torrent) _sb_add_torrent ;;
        ports)   _sb_add_ports smtp database remote-access ;;
        ads)     _sb_add_ruleset "$SB_ADS" ;;
    esac
}

_sb_check() {
    local out args=()
    [[ -d "$SB_WORKDIR" ]] && args=(-D "$SB_WORKDIR")
    if out=$("$SB_BINARY" check "${args[@]}" -c "$1" --disable-color 2>&1); then return 0; fi
    log_error "sing-box check: ${out}"
    msg_err "sing-box: $(printf '%s\n' "$out" | grep -v '^$' | tail -n1 | sed 's/^FATAL\[[0-9]*\] //' | cut -c1-200)"
    return 1
}

_sb_commit() {
    local text="$1" tmp rc=0 old_pid="$SB_PID"
    if [[ "$(jq -cS . <<< "$_SB_NEW")" == "$(_sb_read_json "$SB_CONFIG" | jq -cS .)" ]]; then msg_ok "${text} (already set)"; return 0; fi
    if dry_run_guard "change the sing-box config: ${text}"; then
        diff <(_sb_read_json "$SB_CONFIG" | jq '.route.rules') <(jq '.route.rules' <<< "$_SB_NEW") | sed -n 's/^[<>]/    &/p' || true
        return 0
    fi
    tmp=$(umask 077; mktemp) || return 1
    jq . <<< "$_SB_NEW" > "$tmp"
    if ! _sb_check "$tmp"; then
        rm -f "$tmp"
        msg_err "sing-box does not accept the new config — nothing was changed"
        return 1
    fi
    config_swap "singbox" "$SB_CONFIG" "$tmp" service_restart_verified "$SB_SERVICE" || rc=1
    SB_PID=$(_host_pid sing-box)
    _sb_load
    [[ $rc -eq 0 ]] || return 1
    config_in_use sing-box "$old_pid" || return 1
    msg_ok "$text"
}

# ── Menu actions ────────────────────────────────────────────

_sb_toggle() {
    local name="$1" check="$2" what="$3"
    _sb_begin || return 1
    if "$check"; then
        msg_ok "${name}: already blocked"
        tui_confirm "Remove this block?" || return 0
        _sb_remove "$what" || return 1
        if [[ -n "$(_SB_JSON="$_SB_NEW"; "$check" && echo still)" ]]; then
            msg_err "${name}: this block is part of another rule in your config — remove it there"
            return 1
        fi
        _sb_commit "${name} unblocked"
    else
        tui_confirm "Block ${name}?" || return 0
        _sb_add "$what" && _sb_commit "${name} blocked"
    fi
}

_sb_view_rules() {
    msg_header "sing-box Route Rules"
    echo -e "  ${C_DIM}Config: ${SB_CONFIG:-$SB_SPLIT}${C_RESET}\n"
    _sb_q '.route // {}' | sed 's/^/  /' || msg_warn "The config cannot be read"
}

_sb_apply_all() {
    tui_confirm "Apply all recommended sing-box security rules?" || return 0
    _sb_begin && _sb_add_sniff && _sb_add private && _sb_add ports && _sb_add torrent || return 1
    _sb_add ads || msg_warn "Ad blocking skipped"
    _sb_commit "All recommended sing-box rules applied"
}

# ── Profile support ─────────────────────────────────────────
# Uses the [singbox] section, or else [xray]: both describe what proxy users may do.
singbox_apply_profile() {
    local section rc=0 item value names=()
    section=$(_profile_section "$1" "singbox")
    [[ -n "$section" ]] || section=$(_profile_section "$1" "xray")
    [[ -n "$section" ]] || return 0
    _sb_begin || return 1
    # What the profile switches off comes first, so that a port list can switch parts on again
    _profile_is "$section" block_private_ips no && { _sb_remove private || rc=1; }
    _profile_is "$section" block_torrent no && { _sb_remove torrent || rc=1; }
    _profile_is "$section" block_ads no && { _sb_remove ads || rc=1; }
    _profile_is "$section" enable_sniffing yes && { _sb_add_sniff || rc=1; }
    _profile_is "$section" block_private_ips yes && { _sb_add private || rc=1; }
    _profile_is "$section" block_torrent yes && { _sb_add torrent || rc=1; }
    _profile_is "$section" block_ads yes && { _sb_add ads || rc=1; }
    value=$(_profile_val "$section" "block_ports")
    for item in ${value//,/ }; do names+=("$item"); done
    [[ ${#names[@]} -eq 0 ]] || _sb_add_ports "${names[@]}" || rc=1
    value=$(_profile_val "$section" "geoblock")
    for item in ${value//,/ }; do
        if ! is_valid_country_code "$item" || ! _sb_add_ruleset "geoip-${item,,}"; then rc=1; fi
    done
    _sb_commit "sing-box route rules of the profile are active" || rc=1
    return $rc
}
