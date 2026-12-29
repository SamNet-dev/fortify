#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/xray.sh
# Xray-core + 3X-UI + Marzban + Hiddify security hardening
#
# How it works:
#   * Status and score look at the rules the way Xray does: first match wins. A block rule
#     behind a catch-all rule does not count, and neither does one for a single user.
#   * Fortify's own rules carry a ruleTag ("fortify-ip", "fortify-port"...) and stand on top,
#     behind internal rules (API, metrics, reverse proxy).
#   * All changes are collected, tested by Xray itself, and written in one step.
#   * 3X-UI builds config.json from its database, so its template there is changed instead.

# ── State ───────────────────────────────────────────────────
XRAY_BINARY=""
XRAY_CONFIG=""        # file that Fortify edits (for 3X-UI: the generated file, read only)
XRAY_FILES=()         # all config files that Xray reads
XRAY_SPLIT=""         # set when there are several: where they are
XRAY_VERSION=""
XRAY_PANEL=""         # "3X-UI", "Marzban", "Hiddify", "standalone"
XRAY_PANEL_VERSION=""
XRAY_PID=""
XRAY_SERVICE=""       # systemd service name
XRAY_CONTAINER=""     # Docker container (Marzban)
_XRAY_JSON=""         # the config that Xray runs with, comments removed
_XRAY_NEW=""          # config that is being edited
_XRAY_OLD=""

readonly XUI_DIR="/usr/local/x-ui"
readonly XUI_DB="/etc/x-ui/x-ui.db"
readonly XUI_STATE="/var/lib/fortify/x-ui-routing.json"   # copy of the panel's template, for backups
readonly XRAY_ADS="geosite:category-ads-all"
readonly XRAY_PORN="geosite:category-porn"

# ── Metadata ────────────────────────────────────────────────

xray_name() { echo "Xray/Panel"; }
xray_describe() { echo "Xray routing, geo-block, port-block, torrent-block"; }

# ── Detection ───────────────────────────────────────────────

xray_detect() {
    XRAY_BINARY=""; XRAY_CONFIG=""; XRAY_FILES=(); XRAY_SPLIT=""; XRAY_VERSION=""; XRAY_PID=""; XRAY_CONTAINER=""; _XRAY_JSON=""
    _xray_detect_panel
    _xray_find_binary
    [[ -n "$XRAY_BINARY" || -n "$XRAY_CONTAINER" ]] || return 1
    _xray_find_pid
    _xray_find_config

    XRAY_VERSION=$(_xray_run version 2>/dev/null | sed -n '1s/.*Xray \([0-9.]*\).*/\1/p') || true
    [[ -n "$XRAY_VERSION" ]] || XRAY_VERSION="unknown"
    if [[ "$XRAY_PANEL" == "standalone" && -n "$XRAY_PID" ]]; then
        XRAY_SERVICE=$(_unit_of_pid "$XRAY_PID")
        [[ -n "$XRAY_SERVICE" ]] || XRAY_SERVICE="xray"
    fi
    [[ -n "$XRAY_CONFIG" || -n "$XRAY_SPLIT" ]] || return 1
    _xray_load
    return 0
}

xray_info() {
    local info="Xray v${XRAY_VERSION}"
    if [[ "$XRAY_PANEL" != "standalone" ]]; then
        info+=" (${XRAY_PANEL}${XRAY_PANEL_VERSION:+ v${XRAY_PANEL_VERSION}})"
    fi
    _xray_is_running || info+=" ${C_RED}(stopped)${C_RESET}"
    echo "$info"
}

_xray_detect_panel() {
    XRAY_PANEL="standalone"; XRAY_PANEL_VERSION=""; XRAY_SERVICE="xray"
    if [[ -x "${XUI_DIR}/x-ui" ]]; then
        XRAY_PANEL="3X-UI"; XRAY_SERVICE="x-ui"
        XRAY_PANEL_VERSION=$({ "${XUI_DIR}/x-ui" -v 2>&1 || true; } | grep -oE '^v?[0-9]+(\.[0-9]+)+' | sed -n '1{s/^v//;p;}' || true)
    elif [[ -f /opt/marzban/docker-compose.yml || -f /opt/marzban/.env ]]; then
        XRAY_PANEL="Marzban"; XRAY_SERVICE="marzban"
        if has_cmd docker; then
            XRAY_CONTAINER=$({ docker ps --format '{{.Names}} {{.Image}}' 2>/dev/null || true; } | awk '$2 ~ /marzban/ && $2 !~ /node/ { print $1; exit }')
        fi
    elif [[ -d /opt/hiddify-manager ]]; then
        XRAY_PANEL="Hiddify"; XRAY_SERVICE="hiddify-xray"
    fi
}

_xray_find_binary() {
    local bin candidates=()
    [[ "$XRAY_PANEL" == "3X-UI" ]] && candidates+=("${XUI_DIR}"/bin/xray-linux-*)
    candidates+=(/usr/local/bin/xray /usr/bin/xray /opt/xray/xray "$(command -v xray 2>/dev/null || true)")
    for bin in "${candidates[@]}"; do
        if [[ -n "$bin" && -x "$bin" && ! -d "$bin" ]]; then XRAY_BINARY="$bin"; return; fi
    done
}

_xray_find_pid() {
    local name="xray"
    [[ "$XRAY_PANEL" == "3X-UI" ]] && name=$(basename "$XRAY_BINARY")
    XRAY_PID=$(_host_pid "$name" "$([[ "$XRAY_PANEL" == "Marzban" ]] && echo container)")
}

_xray_find_config() {
    local path
    case "$XRAY_PANEL" in
        "3X-UI") XRAY_CONFIG="${XUI_DIR}/bin/config.json"; return ;;
        "Marzban")
            path=$(sed -n 's/^[[:space:]]*XRAY_JSON[[:space:]]*=[[:space:]]*//p' /opt/marzban/.env 2>/dev/null | tail -n1 | tr -d "\"' " || true)
            path="${path:-/var/lib/marzban/xray_config.json}"
            [[ -f "$path" ]] && XRAY_CONFIG="$path"
            return ;;
        "Hiddify")
            for path in /opt/hiddify-manager/xray/configs /opt/hiddify-manager/xray; do
                if compgen -G "${path}/*.json" >/dev/null; then _xray_use_files "$path" "$path"/*.json; XRAY_SPLIT="$path"; return; fi
            done
            return ;;
    esac
    # What the running process uses comes first
    local src=(_unit_opts xray) cwd="" files=() dir
    if [[ -n "$XRAY_PID" ]]; then src=(_cmdline_opts "$XRAY_PID"); cwd=$(readlink "/proc/${XRAY_PID}/cwd" 2>/dev/null || true); fi
    while IFS= read -r path; do
        [[ "$path" == /* ]] || path="${cwd%/}/${path}"
        [[ -f "$path" ]] && files+=("$path")
    done < <("${src[@]}" 'c|config')
    dir=$("${src[@]}" 'confdir'); [[ -z "$dir" || "$dir" == /* ]] || dir="${cwd%/}/${dir}"
    if [[ -d "$dir" ]]; then
        while IFS= read -r path; do files+=("$path"); done < <(find -L "$dir" -maxdepth 1 -type f -regex '.*\.\(jsonc?\|toml\|ya?ml\)' 2>/dev/null | LC_ALL=C sort)
    fi
    if [[ ${#files[@]} -gt 0 ]]; then _xray_use_files "${dir:-${files[*]}}" "${files[@]}"; return; fi
    for path in "${cwd:+${cwd%/}/config.json}" /usr/local/etc/xray/config.json /etc/xray/config.json; do
        [[ -n "$path" && -f "$path" ]] && { XRAY_CONFIG="$path"; return; }
    done
    return 0
}

# _xray_use_files <where they are> <file>...
_xray_use_files() {
    local where="$1"; shift
    XRAY_FILES=("$@")
    if [[ $# -eq 1 ]]; then XRAY_CONFIG="$1"; else XRAY_SPLIT="$where"; fi
}

_xray_is_running() {
    if [[ "$XRAY_PANEL" == "Marzban" ]]; then [[ -n "$XRAY_CONTAINER" ]]; return; fi
    [[ -n "$XRAY_PID" && -d "/proc/${XRAY_PID}" ]]
}

# Run the xray command of this installation
_xray_run() {
    if [[ -n "$XRAY_CONTAINER" ]]; then docker exec "$XRAY_CONTAINER" xray "$@"
    elif [[ -n "$XRAY_BINARY" ]]; then "$XRAY_BINARY" "$@"
    else return 1; fi
}

# ── Reading the config ──────────────────────────────────────

_xray_read_json() { jq -c . "$1" 2>/dev/null || json_strip_comments "$1" | jq -c . 2>/dev/null; }

_xray_load() {
    _XRAY_JSON=""
    json_has_jq || return 0
    if [[ -n "$XRAY_SPLIT" ]]; then
        # Like Xray: inbounds and outbounds of all files, but of "routing" and the rest only the last one
        local f
        _XRAY_JSON=$(for f in "${XRAY_FILES[@]}"; do _xray_read_json "$f" || echo '"unreadable"'; done | jq -ces '
            def join($a; $b): [$a[]? | select(.tag as $t | $t == null or all($b[]?; .tag != $t))] + ($b // []);
            if any(.[]; type != "object") then empty else
            reduce .[] as $f ({}; . as $o | $o + ($f | with_entries(select(.value != null)))
                + {inbounds: join($o.inbounds; $f.inbounds), outbounds: join($o.outbounds; $f.outbounds)}) end') || true
    elif [[ -f "$XRAY_CONFIG" ]]; then
        _XRAY_JSON=$(_xray_read_json "$XRAY_CONFIG") || true
    fi
    if [[ -z "$_XRAY_JSON" && "$XRAY_PANEL" == "3X-UI" ]]; then _XRAY_JSON=$(_xui_template 2>/dev/null) || true; fi
    _XRAY_TUN=$(jq -c '[.inbounds[]? | select((.protocol == "dokodemo-door" or .protocol == "tunnel") and .settings.followRedirect != true and .tag != null and .tag != "api")
        | {tag, address: (.settings.address // .settings.rewriteAddress // "")} | select(.address != "")]' <<< "${_XRAY_JSON:-{\}}" 2>/dev/null) || _XRAY_TUN="[]"
    return 0
}

readonly _XRAY_JQ='
def lst: if . == null then [] elif type == "array" then . else [.] end;
def rules: (.routing.rules // []);
# Built-in rules of a freedom outbound (newer Xray): "firewall", before that "finalRules"
def own_rules: (.settings.firewall // .settings.finalRules) | lst;
def unlimited: ((.port // "" | tostring) == "") and ((.ip | lst) == [])
    and ((.network | lst | join(",") | ascii_downcase) as $n | $n == "" or (($n | contains("tcp")) and ($n | contains("udp"))));
def blackholes: [(.outbounds // [])[]
    | select(.protocol == "blackhole" or (.protocol == "freedom" and ((own_rules[0] // {}) | .action == "block" and unlimited)))
    | .tag // empty];
# $tun: inbounds that always lead to one fixed address, which the admin chose: {tag, address}
def fixed: [$tun[].tag];
# Rules for the API, metrics, reverse proxies, fixed inbounds and for the DNS of Xray itself: they must stay in front of ours
def is_internal($c): . as $r
    | (.balancerTag == null and .outboundTag != null and ([$c.outbounds[]?.tag // empty] | index($r.outboundTag)) == null)
      or ((.inboundTag | lst) as $i | ($i | length) > 0 and ($i - [$c.reverse.bridges[]?.tag // empty, $c.dns.tag // empty] - fixed) == []);
def is_block($b): .outboundTag as $t | $t != null and ($b | index($t)) != null;
# Values of a field
def vals($f): .[$f] | if $f == "port" then (. // "" | tostring | split(",") | map(gsub("\\s"; "")) | map(select(. != ""))) else lst end;
# A rule for everybody, with this one condition only ("" = with none)
def only($f): ((keys - ["type", "outboundTag", "balancerTag", "ruleTag", "domainMatcher", "network", "enabled"]) == ([$f] - [""]))
    and ((.network // "tcp") | lst | join(",") | ascii_downcase | contains("tcp"));
def has_target: has("ip") or has("domain") or has("domains") or has("port") or has("protocol");
def only_in($f): (del(.inboundTag) | only($f));      # the same for the users of some inbounds
def whole: only("") or (only("port") and (vals("port") | any(. == "0-65535" or . == "1-65535")));
# Does the first rule that fits block this? The fields of a rule are checked with b (block rules)
# and a (other rules). Exceptions for one user or one address do not count.
def hit($f; b; a): . as $c | blackholes as $b
    | reduce (rules[] | select(.enabled != false)) as $r (null;
        if . != null or ($r | is_internal($c)) then .
        elif ($r | is_block($b)) then (if ($r | whole or (only($f) and (vals($f) | b))) then true else . end)
        elif ($r | (has_target | not) or (del(.inboundTag) | whole) or (only_in($f) and (vals($f) | a))) then false
        else . end) == true;
def blocked($f): . as $c | blackholes as $b
    | [rules[] | select(.enabled != false and is_block($b) and only($f)) | vals($f)[]] | unique
    | map(select(. as $v | $c | hit($f; index($v) != null; index($v) != null or index("0.0.0.0/0") != null)));
def covers($p): any(split("-") | map(tonumber? // -1) | .[0] <= $p and .[-1] >= $p);
def port_blocked($p): hit("port"; covers($p); covers($p));
# ── private addresses ──
def broad: ["geoip:private", "0.0.0.0/0", "::/0"];
def private_nets: ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10"];
def is_private: test("^(0|10|127)\\.[0-9./]+$|^192\\.168\\.|^169\\.254\\.|^172\\.(1[6-9]|2[0-9]|3[01])\\.|^100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.|^::1?(/128)?$|^f[cd][0-9a-f]{2}:|^fe[89ab][0-9a-f]:");
# Rules for one user or one source are a decision of the admin
def personal: has("user") or has("source") or has("sourceIP");
# So are single private addresses that the admin opened for clients
def exception($b): (is_block($b) | not) and (vals("ip") as $i | ($i | length) > 0 and
    (all($i[]; . as $x | is_private and ((private_nets | index($x)) == null)) or (personal and any($i[]; . == "geoip:private" or is_private))));
# An outbound to another server does not lead into our own network
def stays($c): .balancerTag != null or (.outboundTag as $t | any($c.outbounds[]?; .tag == $t and .protocol == "freedom"));
# Can a client get to this network through a rule in front of the block? $names: also through a name
def lets_in($c; $n; $names): (personal | not) and stays($c) and
    (if has("ip") then (vals("ip") | any(. == $n or . as $x | broad | index($x) != null))
     elif has("domain") or has("domains") then $names else true end);
def net_blocked($n; $names): . as $c | blackholes as $b
    | reduce (rules[] | select(.enabled != false)) as $r (null;
        if . != null or ($r | is_internal($c)) then .
        elif ($r | is_block($b)) then (if ($r | whole or (only("ip") and (vals("ip") | index("geoip:private") != null or index($n) != null or index($n | split("/")[0]) != null))) then true else . end)
        elif ($r | lets_in($c; $n; $names)) then false
        else . end) == true;
def private_blocked: . as $c | ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"] | all(. as $n | $c | net_blocked($n; false));
def opened: . as $c | blackholes as $b | [rules[] | select(.enabled != false and (personal | not) and (is_internal($c) | not) and exception($b)) | vals("ip")[]] | unique;
def countries: [blocked("ip")[] | select(test("^geoip:[a-zA-Z]{2}$")) | ascii_downcase[6:]] | unique;
def user_inbounds: [(.inbounds // [])[] | select(.tag != "api" and .protocol != "dokodemo-door" and .protocol != "tunnel")];
# ── private addresses behind names ──
# A name like "localhost" points to a private IP too, so names must be looked up for IP rules.
# Newer versions can do this in the freedom outbound.
def guards: (.streamSettings.sockopt.dialerProxy // "") == "" and (reduce own_rules[] as $r (null;
    if . != null then .
    elif $r.action == "block" then (if ($r | unlimited or (del(.ip) | unlimited) and (.ip | lst | index("geoip:private")) != null) then true else . end)
    elif ($r.ip | lst) as $i | $i == [] or $i - ["geoip:private", "0.0.0.0/0"] != $i then false
    else . end) == true);
def guarded_out: [(.outbounds // [])[] | select(.protocol == "freedom")] | length > 0 and all(.[]; guards);
# IPIfNonMatch looks up a name only when no rule fits it, so any other rule can get in the way
def names_ok: . as $c | blackholes as $b | ((.routing.domainStrategy // "AsIs") | ascii_downcase) as $s
    | $s == "ipondemand" or ($s == "ipifnonmatch" and all(rules[] | select(.enabled != false); is_internal($c) or is_block($b)));
# With routeOnly the rules see the name that the client claims, but Xray connects to another address
def route_only: type == "object" and .enabled == true and .routeOnly == true;
def is_fixed: .tag as $t | $t != null and (fixed | index($t)) != null;
def private_safe: . as $c | guarded_out or ((private_nets | all(. as $n | $c | net_blocked($n; true)))
    and names_ok and all(.inbounds[]? | select(is_fixed | not); .sniffing | route_only | not));
def no_route_only: if route_only then .routeOnly = false else . end;
def resolve_names: if guarded_out then . else
    (if names_ok then . else .routing.domainStrategy = "IPOnDemand" end)
    | if .inbounds then .inbounds |= map(if .sniffing and (is_fixed | not) then .sniffing |= no_route_only else . end) else . end end;
# The DNS server of Xray itself may have a private address
def private_dns: [.dns.servers[]? | (if type == "object" then .address else . end) | strings | select(test("^[a-z0-9]+\\+local://") | not)
    | sub("^[a-z0-9+]+://"; "") | sub("/.*$"; "")
    | if startswith("[") then ltrimstr("[") | sub("\\].*$"; "") elif test("^[0-9.]+:[0-9]+$") then sub(":[0-9]+$"; "") else . end
    | select(test("^(10|127)\\.[0-9.]+$|^192\\.168\\.|^169\\.254\\.|^172\\.(1[6-9]|2[0-9]|3[01])\\.|^100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.|^::1$|^f[cd][0-9a-f]{2}:|^fe[89ab][0-9a-f]:"))] | unique;
def let_dns: private_dns as $s | blackholes as $b
    | ([(.outbounds // [])[] | select(.protocol == "freedom") | .tag // empty] - $b)[0] as $d
    | if $s == [] or $d == null then . else
        (if (.dns.tag // "") == "" then .dns.tag = "fortify-dns" else . end) | .dns.tag as $t
        | if any(rules[]; .ruleTag != "fortify-dns" and (.inboundTag | lst) == [$t]) then . else
            .routing.rules = [{type: "field", ruleTag: "fortify-dns", inboundTag: [$t], ip: $s, outboundTag: $d}] + [rules[] | select(.ruleTag != "fortify-dns")] end end;
# Fixed inbounds with a private target that no rule of the admin covers: they keep their way
def let_fixed: ([$tun[] | select((.address | . == "localhost" or is_private)) | .tag] - [rules[] | select(.ruleTag != "fortify-fixed") | .inboundTag | lst[]]) as $t
    | (.outbounds[0].tag // "") as $d
    | if $t == [] or $d == "" then . else
        .routing.rules = [{type: "field", ruleTag: "fortify-fixed", inboundTag: $t, outboundTag: $d}] + [rules[] | select(.ruleTag != "fortify-fixed")] end;
# ── editing ──
def ensure_base: .outbounds = (if ((.outbounds // []) | length) == 0 then [{protocol: "freedom", tag: "direct"}] else .outbounds end)
    | if (blackholes | length) > 0 then . else
        (if any(.outbounds[]; .tag == "blocked") then "fortify-blocked" else "blocked" end) as $t
        | .outbounds += [{protocol: "blackhole", tag: $t}] end
    | .routing = ((.routing // {}) | .rules = (.rules // []));
def block($f; $add): ensure_base | . as $c | blackholes[0] as $t | ("fortify-" + $f) as $tag
    | ([rules[] | select(.ruleTag == $tag and .enabled != false)][0] // {type: "field", ruleTag: $tag}) as $mine
    | (($mine | vals($f)) as $old | $old + ($add - $old)) as $v
    | ($mine + {outboundTag: $t, ($f): (if $f == "port" then ($v | join(",")) else $v end)}) as $new
    | blackholes as $b | def front: is_internal($c) or ($f == "ip" and exception($b));
    .routing.rules = ([rules[] | select(front)] + [$new] + [rules[] | select((front | not) and .ruleTag != $tag)]);
# $own: only from the rules that Fortify made
def unblock($f; $del; $own): blackholes as $b
    | .routing.rules = [rules[]
        | if is_block($b) and only($f) and (($own | not) or .ruleTag == ("fortify-" + $f)) then
            (vals($f) - $del) as $v
            | if $v == vals($f) then . elif $v == [] then empty else .[$f] = (if $f == "port" then ($v | join(",")) else $v end) end
          else . end]
    | if private_blocked then . else .routing.rules |= map(select(.ruleTag != "fortify-dns" and .ruleTag != "fortify-fixed")) end;
def sniffs: .enabled == true and .metadataOnly != true;
def sniff: ((. // {}) | (type == "object" and .enabled == true)) as $on
    | if $on then .destOverride = ((.destOverride // []) as $d | $d + (["http", "tls", "quic"] - $d))
        | if .metadataOnly == true then .metadataOnly = false else . end
      else ((. // {}) + {enabled: true, destOverride: ["http", "tls", "quic"], metadataOnly: false, routeOnly: false}) end;
'

# jq with our functions: _xray_jq <-c|-er|...> <expression> [jq options]
_XRAY_TUN="[]"
_xray_jq() { local opt="$1" expr="$2"; shift 2; jq "$opt" --argjson tun "${_XRAY_TUN:-[]}" "${_XRAY_JQ} ${expr}" "$@"; }

# Ask something about the running config: _xray_q <jq expression> [jq options]
_xray_q() {
    local expr="$1"; shift
    [[ -n "$_XRAY_JSON" ]] || return 1
    _xray_jq -er "$expr" "$@" <<< "$_XRAY_JSON" 2>/dev/null
}

_xray_port_blocked()    { _xray_q "port_blocked(${1})" >/dev/null; }
_xray_ports_blocked()   { local p; for p in ${1//[,-]/ }; do _xray_port_blocked "$p" || return 1; done; }
_xray_domain_blocked()  { _xray_q '(blocked("domain") + blocked("domains")) | index($d) != null' --arg d "$1" >/dev/null; }
_xray_torrent_blocked() { _xray_q 'blocked("protocol") | index("bittorrent") != null' >/dev/null; }
_xray_private_blocked() { _xray_q 'private_blocked' >/dev/null; }
_xray_private_safe()    { _xray_q 'private_safe' >/dev/null; }   # also not through names
_xray_countries()       { _xray_q 'countries[]' || true; }
_xray_has_sniffing()    { _xray_q 'user_inbounds | all((.sniffing // {}) | sniffs)' >/dev/null; }
_xray_has_rules()       { _xray_q '(rules | length) > 0' >/dev/null; }

# ── Scoring ─────────────────────────────────────────────────

xray_score() {
    local score=100
    [[ -n "$_XRAY_JSON" ]] || { echo "0"; return; }
    _xray_has_rules || { echo "10"; return; }

    if _xray_private_blocked; then _xray_private_safe || score=$((score - 5)); else score=$((score - 20)); fi
    _xray_port_blocked 25 || score=$((score - 15))
    _xray_port_blocked 587 || score=$((score - 5))
    _xray_port_blocked 465 || score=$((score - 5))
    _xray_torrent_blocked || score=$((score - 20))
    _xray_has_sniffing || score=$((score - 10))
    [[ -n "$(_xray_countries)" ]] || score=$((score - 5))
    _xray_port_blocked 3306 || score=$((score - 5))
    _xray_domain_blocked "$XRAY_ADS" || score=$((score - 5))

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

xray_findings() {
    if ! json_has_jq; then echo "WARN:Install jq to let Fortify read the Xray config"; return; fi
    if [[ -z "$_XRAY_JSON" ]]; then echo "CRITICAL:Xray config cannot be read (${XRAY_CONFIG:-$XRAY_SPLIT})"; return; fi
    if ! _xray_has_rules; then echo "CRITICAL:No routing rules configured at all"; return; fi

    if ! _xray_private_blocked; then echo "CRITICAL:Private IPs not blocked (internal network exposure)"
    elif ! _xray_private_safe; then echo "WARN:Private IPs blocked, but not every name that points to them"
    else echo "OK:Private IPs blocked"; fi
    local open; open=$(_xray_q 'opened | join(", ")' -r || true)
    if [[ -n "$open" ]]; then echo "WARN:A rule in your config opens private addresses for clients: ${open}"; fi

    if _xray_ports_blocked "25,465,587"; then echo "OK:SMTP ports blocked"
    else echo "CRITICAL:SMTP ports open through Xray (spam/abuse risk)"; fi

    if ! _xray_torrent_blocked; then echo "WARN:BitTorrent not blocked (DMCA/abuse risk)"
    elif ! _xray_has_sniffing; then echo "WARN:BitTorrent is blocked, but sniffing is off, so it is not recognised"
    else echo "OK:BitTorrent blocked"; fi

    if _xray_has_sniffing; then echo "OK:Protocol sniffing enabled"; else echo "WARN:Sniffing is not enabled on every inbound"; fi
    if [[ -n "$(_xray_countries)" ]]; then echo "OK:Geo-blocking active"; else echo "WARN:No geo-blocking configured"; fi
    if _xray_domain_blocked "$XRAY_ADS"; then echo "OK:Ad blocking active"; fi
}

# ── Menu ────────────────────────────────────────────────────

_xray_tag() { if "${@:3}"; then echo "${C_GREEN}${1}${C_RESET}"; else echo "${C_YELLOW}${2}${C_RESET}"; fi; }

xray_menu() {
    set +e
    while true; do
        local svc_label="Start Xray" svc_desc="Service is stopped" geo
        if _xray_is_running; then svc_label="Stop / Restart Xray"; svc_desc="Service is running"; fi
        geo=$(_xray_countries | paste -sd, | tr '[:lower:]' '[:upper:]')

        local opts=(
            "Geo-Block Countries"
            "Block Dangerous Ports"
            "Block BitTorrent"
            "Block Private IPs"
            "Block Ads/Adult Sites"
            "Enable Protocol Sniffing"
            "$svc_label"
            "View Panel / Connection Info"
            "View Current Routing Rules"
            "Validate Config Safety"
            "Apply All Recommended"
            "Back"
        )
        local descs=(
            "Blocked: ${geo:-none}"
            "SMTP: $(_xray_tag blocked open _xray_ports_blocked 25,465,587), databases: $(_xray_tag blocked open _xray_port_blocked 3306)"
            "$(_xray_tag blocked "not blocked" _xray_torrent_blocked)"
            "$(_xray_tag blocked "not or only partly blocked" _xray_private_safe)"
            "Ads: $(_xray_tag blocked open _xray_domain_blocked "$XRAY_ADS"), adult: $(_xray_tag blocked open _xray_domain_blocked "$XRAY_PORN")"
            "$(_xray_tag enabled "not on every inbound" _xray_has_sniffing)"
            "$svc_desc"
            "Panel URL, config path, ports"
            ""
            "Check if config is safe for public sharing"
            "Apply all recommended security rules"
            ""
        )

        if tui_menu "Xray/Panel Security ($(xray_info))" opts descs; then
            case $MENU_RESULT in
                0) _xray_geoblock_menu ;;
                1) _xray_portblock_menu ;;
                2) _xray_toggle "BitTorrent" _xray_torrent_blocked protocol bittorrent ;;
                3) _xray_toggle "Private IPs" _xray_private_safe ip geoip:private ;;
                4) _xray_content_menu ;;
                5) _xray_enable_sniffing ;;
                6) _xray_service_control ;;
                7) _xray_show_panel_info ;;
                8) _xray_view_routing ;;
                9) _xray_validate_safety ;;
                10) _xray_apply_all ;;
                11) return ;;
            esac
            tui_pause
        else
            return
        fi
    done
}

# ── Backup ──────────────────────────────────────────────────

xray_backup_paths() {
    case "$XRAY_PANEL" in
        "3X-UI") _xui_export || true; [[ -f "$XUI_STATE" ]] && echo "$XUI_STATE" ;;
        *) [[ -n "$XRAY_CONFIG" ]] && echo "$XRAY_CONFIG" ;;
    esac
    return 0
}

xray_after_restore() {
    if [[ " $* " == *" ${XUI_STATE} "* && -x "${XUI_DIR}/x-ui" ]]; then
        xray_detect || true
        if _xui_import "$XUI_STATE" && _xray_restart; then _xray_load; msg_ok "3X-UI uses the restored routing rules"; return 0; fi
        msg_err "The routing rules could not be put back into 3X-UI"
        return 1
    fi
    xray_detect || return 0
    [[ -n "$XRAY_CONFIG" && " $* " == *" ${XRAY_CONFIG} "* ]] || return 0
    if ! _xray_test "$XRAY_CONFIG"; then msg_err "The restored Xray config is not valid — Xray was not restarted"; return 1; fi
    local old_pid="$XRAY_PID"
    _xray_restart || { msg_err "Xray does not start with the restored config"; return 1; }
    config_in_use Xray "$old_pid" || return 1
    msg_ok "Xray uses the restored config"
}

# ══════════════════════════════════════════════════════════════
# Changing the config
# ══════════════════════════════════════════════════════════════

# Start a change. Afterwards: any number of _xray_edit, then _xray_commit.
_xray_begin() {
    if ! ensure_pkg jq; then msg_err "jq is needed to change the Xray config"; return 1; fi
    if [[ "$XRAY_PANEL" == "Hiddify" ]]; then
        msg_err "Hiddify rebuilds its Xray config by itself — change this in the Hiddify panel"; return 1
    elif [[ -n "$XRAY_SPLIT" ]]; then
        msg_err "Xray runs from several files (${XRAY_SPLIT}) — Fortify can only check this setup, not change it"; return 1
    fi
    if [[ "$XRAY_PANEL" == "3X-UI" ]]; then
        _XRAY_OLD=$(_xui_template) && _XUI_SNIFF_OLD=$(_xui_sniffing) || { msg_err "The 3X-UI settings cannot be read (${XUI_DB})"; return 1; }
        _XUI_SNIFF_NEW="$_XUI_SNIFF_OLD"
    else
        _XRAY_OLD=$(_xray_read_json "$XRAY_CONFIG") || { msg_err "The Xray config is not valid JSON: ${XRAY_CONFIG}"; return 1; }
    fi
    _XRAY_NEW="$_XRAY_OLD"
}

_xray_edit() {
    local expr="$1" out; shift
    out=$(_xray_jq -c "$expr" "$@" <<< "$_XRAY_NEW" 2>>"${FORTIFY_LOG}") && [[ -n "$out" ]] || {
        msg_err "The Xray config has an unexpected structure — not changed"; return 1; }
    _XRAY_NEW="$out"
}

# _xray_block <ip|port|domain|protocol> <value>...     (also _xray_unblock)
_xray_block() {
    local field="$1"; shift
    [[ $# -gt 0 ]] || return 0
    _xray_edit 'block($f; $ARGS.positional)' --arg f "$field" --args -- "$@" || return 1
    [[ "$field" == "ip" ]] || return 0
    _xray_edit 'let_dns | let_fixed | resolve_names' || return 1
    # The inbounds of 3X-UI are not in the template
    if [[ "$XRAY_PANEL" == "3X-UI" ]] && ! _xray_jq -e guarded_out <<< "$_XRAY_NEW" &>/dev/null; then _xui_edit_sniffing no_route_only; fi
}
_xray_unblock() {
    local field="$1"; shift
    _xray_edit 'unblock($f; $ARGS.positional; false)' --arg f "$field" --args -- "$@"
}
# Only what Fortify itself has blocked, not the rules of the user
_xray_unblock_own() {
    local field="$1"; shift
    _xray_edit 'unblock($f; $ARGS.positional; true)' --arg f "$field" --args -- "$@"
}

_xray_sniff_all() {
    if [[ "$XRAY_PANEL" == "3X-UI" ]]; then _xui_edit_sniffing sniff; return; fi
    _xray_edit '.inbounds = [(.inbounds // [])[] | if .tag == "api" or .protocol == "dokodemo-door" or .protocol == "tunnel" then . else .sniffing |= sniff end]'
}

# Test, write, restart: _xray_commit "<what was done>"
_xray_commit() {
    local text="$1" tmpdir rc=0 old_pid="$XRAY_PID"
    if [[ "$_XRAY_NEW" == "$_XRAY_OLD" && "$_XUI_SNIFF_NEW" == "$_XUI_SNIFF_OLD" ]]; then
        msg_ok "${text} (already set)"
        return 0
    fi
    if dry_run_guard "change the Xray config: ${text}"; then
        diff <(jq '.routing.rules' <<< "$_XRAY_OLD") <(jq '.routing.rules' <<< "$_XRAY_NEW") | sed -n 's/^[<>]/    &/p' || true
        return 0
    fi

    if [[ "$XRAY_PANEL" == "3X-UI" ]]; then
        _xui_commit || rc=1
    else
        # Next to the config, because a Marzban container sees only its own directory
        tmpdir=$(mktemp -d "${XRAY_CONFIG%/*}/.fortify.XXXXXX") || { msg_err "Cannot write to ${XRAY_CONFIG%/*}"; return 1; }
        jq . <<< "$_XRAY_NEW" > "${tmpdir}/config.json"
        if _xray_test "${tmpdir}/config.json"; then
            [[ "$(jq -c . "$XRAY_CONFIG" 2>/dev/null)" ]] || msg_info "Comments in the config are removed; the backup still has them"
            config_swap "xray" "$XRAY_CONFIG" "${tmpdir}/config.json" _xray_restart || rc=1
        else
            msg_err "Xray does not accept the new config — nothing was changed"
            rc=1
        fi
        rm -rf "$tmpdir"
    fi
    _xray_load
    [[ $rc -eq 0 ]] || return 1
    config_in_use Xray "$old_pid" || return 1
    log_info "Xray: ${text}"
    msg_ok "$text"
}

# Let Xray check a config file; shows its error message
_xray_test() {
    local out
    if [[ -z "$XRAY_BINARY" && -z "$XRAY_CONTAINER" ]]; then
        msg_warn "Xray is not running, so the config cannot be tested by Xray itself"
        jq -e . "$1" >/dev/null
        return
    fi
    if out=$(_xray_run run -test -c "$1" 2>&1); then return 0; fi
    log_error "xray -test: ${out}"
    msg_err "Xray: $(printf '%s\n' "$out" | grep -v '^$' | tail -n1 | sed 's/.* > //' | cut -c1-200)"
    return 1
}

_xray_restart() {
    if [[ "$XRAY_PANEL" == "Marzban" ]]; then
        [[ -n "$XRAY_CONTAINER" ]] || return 0
        docker restart "$XRAY_CONTAINER" &>>"${FORTIFY_LOG}" || return 1
        # The panel starts Xray itself, some seconds later (the image has no ps or pgrep)
        local i up=0
        for i in $(seq 40); do
            sleep 1
            if grep -q 'xray run' <<< "$(docker top "$XRAY_CONTAINER" 2>/dev/null)"; then up=$((up + 1)); else up=0; fi
            [[ $up -ge 3 ]] && return 0
        done
        return 1
    fi
    service_restart_verified "$XRAY_SERVICE" || return 1
    if [[ "$XRAY_PANEL" == "3X-UI" ]] && service_is_active x-ui; then
        # The panel can run while its Xray does not, or starts it again and again
        local i up=0 last=""
        for i in $(seq 12); do
            XRAY_PID=""; _xray_find_pid
            if [[ -n "$XRAY_PID" && "$XRAY_PID" == "$last" ]]; then up=$((up + 1)); else up=0; fi
            [[ $up -ge 3 ]] && return 0
            last="$XRAY_PID"
            sleep 1
        done
        return 1
    fi
    XRAY_PID=""; _xray_find_pid
    return 0
}

# ── 3X-UI database ──────────────────────────────────────────

_xui_sql() {
    ensure_pkg sqlite3 "$([[ "$OS_FAMILY" == "debian" ]] && echo sqlite3 || echo sqlite)" &>/dev/null || { log_error "sqlite3 is missing"; return 1; }
    [[ -f "$XUI_DB" ]] || return 1
    sqlite3 -batch -bail -cmd ".timeout 5000" "$XUI_DB" 2>>"${FORTIFY_LOG}"
}
_sql_quote() { printf "'%s'" "${1//\'/\'\'}"; }

# The panel's config template. Without a saved one the panel uses a built-in default,
# which is what the generated file contains (minus the inbounds of the users).
_xui_template() {
    local t
    t=$(_xui_sql <<< "SELECT value FROM settings WHERE key='xrayTemplateConfig' LIMIT 1;") || return 1
    if [[ -n "$t" ]]; then jq -ce 'select(type == "object")' <<< "$t"; return; fi
    jq -ce '.inbounds = [(.inbounds // [])[] | select(.tag == "api")]' "${XUI_DIR}/bin/config.json" 2>/dev/null
}

# id and sniffing settings of all inbounds, as JSON
_xui_sniffing() {
    local rows
    rows=$(_xui_sql <<< "SELECT json_group_object(CAST(id AS TEXT), sniffing) FROM inbounds WHERE protocol NOT IN ('dokodemo-door', 'tunnel');") || return 1
    jq -ce 'map_values(. as $s | try fromjson catch {})' <<< "${rows:-{\}}"
}

_XUI_SNIFF_OLD=""; _XUI_SNIFF_NEW=""
_xui_edit_sniffing() { _XUI_SNIFF_NEW=$(_xray_jq -c "map_values(${1})" <<< "$_XUI_SNIFF_NEW"); }

_xui_export() {
    is_dry_run && return 0
    local t s tmp
    t=$(_xui_template) && s=$(_xui_sniffing) || return 1
    mkdir -p "${XUI_STATE%/*}" && tmp=$(umask 077; mktemp "${XUI_STATE}.XXXXXX") || return 1
    jq -n --argjson t "$t" --argjson s "$s" '{template: $t, sniffing: $s}' > "$tmp" && mv -f "$tmp" "$XUI_STATE"
}

# Write a template and sniffing settings into the database: _xui_import <state file>
_xui_import() {
    local sql t id s
    t=$(jq -e '.template' "$1") || return 1
    t=$(_sql_quote "$t")
    sql="BEGIN IMMEDIATE;
UPDATE settings SET value=${t} WHERE key='xrayTemplateConfig';
INSERT INTO settings(key, value) SELECT 'xrayTemplateConfig', ${t} WHERE NOT EXISTS (SELECT 1 FROM settings WHERE key='xrayTemplateConfig');"
    while IFS=$'\t' read -r id s; do
        [[ "$id" =~ ^[0-9]+$ ]] && sql+=$'\n'"UPDATE inbounds SET sniffing=$(_sql_quote "$s") WHERE id=${id};"
    done < <(jq -r '.sniffing | to_entries[] | "\(.key)\t\(.value | tojson)"' "$1")
    sql+=$'\nCOMMIT;'
    _xui_sql <<< "$sql" >/dev/null
}

_xui_commit() {
    local tmpdir rc=0
    tmpdir=$(umask 077; mktemp -d) || return 1

    # Test the way the panel will put it together: template + inbounds of the users
    jq --argjson t "$_XRAY_NEW" '. + $t + {inbounds: (.inbounds // [])}' "${XUI_DIR}/bin/config.json" > "${tmpdir}/config.json" 2>/dev/null || \
        jq . <<< "$_XRAY_NEW" > "${tmpdir}/config.json"
    if ! _xray_test "${tmpdir}/config.json"; then
        msg_err "Xray does not accept the new config — nothing was changed"
        rm -rf "$tmpdir"; return 1
    fi

    if _xui_export && backup_before_change "xray" "$XUI_STATE"; then
        cp "$XUI_STATE" "${tmpdir}/old.json"
        jq -n --argjson t "$_XRAY_NEW" --argjson s "$_XUI_SNIFF_NEW" '{template: $t, sniffing: $s}' > "${tmpdir}/new.json"
        tui_critical_begin
        if _xui_import "${tmpdir}/new.json" && _xray_restart; then
            _xui_export || true
        else
            rc=1
            msg_err "3X-UI does not run with the new rules — putting the old ones back"
            _xui_import "${tmpdir}/old.json" && SVC_FORCE=1 _xray_restart || msg_err "3X-UI is still down — check: systemctl status x-ui"
        fi
        tui_critical_end
    else
        msg_err "Backup failed — nothing was changed"; rc=1
    fi
    rm -rf "$tmpdir"
    return $rc
}

# ── Geo databases ───────────────────────────────────────────

# Print those geoip:/geosite: names that this Xray does not know. An unknown name stops Xray.
_xray_geo_missing() {
    local dir name file
    [[ -n "$XRAY_BINARY" || -n "$XRAY_CONTAINER" ]] || return 0
    dir=$(mktemp -d "$([[ -n "$XRAY_CONTAINER" ]] && echo "${XRAY_CONFIG%/*}" || echo "${TMPDIR:-/tmp}")/.fortify.XXXXXX") || return 1
    file="${dir}/geo.json"
    _xray_geo_config "$@" > "$file"
    if ! _xray_run run -test -c "$file" &>/dev/null; then
        for name in "$@"; do
            _xray_geo_config "$name" > "$file"
            _xray_run run -test -c "$file" &>/dev/null || echo "$name"
        done
    fi
    rm -rf "$dir"
}
_xray_geo_config() {
    jq -n '{outbounds: [{protocol: "freedom", tag: "a"}], routing: {rules: ($ARGS.positional
        | map({type: "field", outboundTag: "a"} + (if startswith("geoip:") then {ip: [.]} else {domain: [.]} end)))}}' --args -- "$@"
}

# Block geo names; brings the databases up to date when a name is missing.
# Unknown names are skipped with a warning and make this return 2.
_xray_block_geo() {
    local field="$1" missing name known=(); shift
    [[ $# -gt 0 ]] || return 0
    missing=$(_xray_geo_missing "$@")
    if [[ -n "$missing" ]]; then
        msg_info "The geo-databases of Xray do not know: ${missing//$'\n'/ } — updating them"
        if ! is_dry_run; then
            updater_update_geodat || true
            missing=$(_xray_geo_missing "$@")
        fi
    fi
    for name in "$@"; do
        if grep -qxF -- "$name" <<< "$missing"; then msg_warn "Skipped ${name}: not in the geo-databases"; else known+=("$name"); fi
    done
    _xray_block "$field" "${known[@]}" || return 1
    [[ -z "$missing" ]] || return 2
}

# ── Profile support ─────────────────────────────────────────

xray_apply_profile() {
    local section rc=0 item value geo=() ports
    section=$(_profile_section "$1" "xray")
    [[ -z "$section" ]] && return 0
    _xray_begin || return 1

    # What the profile switches off comes first, so that a port list can switch parts on again
    _profile_is "$section" block_private_ips no && { _xray_unblock_own ip geoip:private || rc=1; }
    _profile_is "$section" block_ads no && { _xray_unblock_own domain "$XRAY_ADS" || rc=1; }
    if _profile_is "$section" block_torrent no; then
        ports=$(fw_port_profile torrent) && _xray_unblock_own protocol bittorrent && _xray_unblock_own port ${ports//,/ } || rc=1
    fi

    value=$(_profile_val "$section" "geoblock")
    for item in ${value//,/ }; do
        if is_valid_country_code "$item"; then geo+=("geoip:${item,,}")
        else msg_warn "Profile: invalid country code ${item}"; rc=1; fi
    done
    _profile_is "$section" block_private_ips yes && geo+=("geoip:private")
    _xray_block_geo ip "${geo[@]}" || rc=1

    if _profile_is "$section" block_ads yes; then _xray_block_geo domain "$XRAY_ADS" || rc=1; fi

    value=$(_profile_val "$section" "block_ports")
    for item in ${value//,/ }; do
        if ports=$(fw_port_profile "$item"); then _xray_block port ${ports//,/ } || rc=1
        else msg_warn "Profile: unknown port list ${item}"; rc=1; fi
    done

    if _profile_is "$section" block_torrent yes; then
        _xray_block protocol bittorrent && _xray_sniff_all || rc=1
    fi
    if _profile_is "$section" enable_sniffing yes; then _xray_sniff_all || rc=1; fi

    _xray_commit "Xray routing rules of the profile are active" || rc=1
    return $rc
}

# ══════════════════════════════════════════════════════════════
# Interactive menu handlers
# ══════════════════════════════════════════════════════════════

# Switch one block rule on or off: _xray_toggle <name> <check> <field> <value>
_xray_toggle() {
    local name="$1" check="$2" field="$3" value="$4"
    _xray_begin || return 1
    if "$check"; then
        msg_ok "${name}: already blocked"
        tui_confirm "Remove this block?" || return 0
        local values=("$value")
        [[ "$value" != "geoip:private" ]] || values+=($PRIVATE_NETS)
        _xray_unblock "$field" "${values[@]}" || return 1
        if [[ -n "$(_XRAY_JSON="$_XRAY_NEW"; "$check" && echo still)" ]]; then
            msg_err "${name}: this block is part of another rule in your config — remove it there"
            return 1
        fi
        _xray_commit "${name} unblocked"
    else
        tui_confirm "Block ${name}?" || return 0
        _xray_block "$field" "$value" || return 1
        [[ "$value" == "bittorrent" ]] && { _xray_sniff_all || return 1; }   # needed to recognise it
        _xray_commit "${name} blocked"
    fi
}

_xray_geoblock_menu() {
    local -A names=([cn]="China" [ru]="Russia" [kp]="North Korea" [sy]="Syria" [cu]="Cuba" [ve]="Venezuela" [by]="Belarus" [mm]="Myanmar"
        [ir]="Iran" [tr]="Turkey" [de]="Germany" [in]="India" [pk]="Pakistan" [us]="United States" [gb]="United Kingdom" [fr]="France"
        [br]="Brazil" [sa]="Saudi Arabia" [ae]="UAE" [eg]="Egypt" [vn]="Vietnam" [th]="Thailand" [id]="Indonesia" [ph]="Philippines")
    local countries=(cn ru kp sy cu ve by mm) labels=() selected=() add=() del=() cc i now
    now=" $(_xray_countries | tr '\n' ' ')"
    for cc in $now; do
        [[ " ${countries[*]} " == *" ${cc} "* ]] || countries+=("$cc")
    done
    for cc in "${countries[@]}"; do
        labels+=("${names[$cc]:-${cc^^}}")
        if [[ "$now" == *" ${cc} "* ]]; then selected+=(1); else selected+=(0); fi
    done
    labels+=("Other country..."); selected+=(0)

    tui_multiselect "Geo-Block Countries (marked = blocked)" labels selected || return 0
    if [[ ${selected[${#countries[@]}]} -ne 0 ]]; then
        cc=$(tui_prompt "2-letter country codes, separated by commas (e.g. TR,DE)")
        for cc in ${cc//,/ }; do
            if is_valid_country_code "$cc"; then add+=("geoip:${cc,,}"); else msg_warn "Invalid country code: ${cc}"; fi
        done
    fi
    for i in "${!countries[@]}"; do
        if [[ ${selected[i]} -ne 0 ]]; then add+=("geoip:${countries[$i]}")
        elif [[ "$now" == *" ${countries[$i]} "* ]]; then del+=("geoip:${countries[$i]}" "geoip:${countries[$i]^^}"); fi
    done

    _xray_begin || return 1
    if [[ ${#del[@]} -gt 0 ]]; then _xray_unblock ip "${del[@]}" || return 1; fi
    _xray_block_geo ip "${add[@]}"
    [[ $? -ne 1 ]] || return 1
    _xray_commit "Geo-blocking updated (blocks connections TO these countries)"
}

_xray_portblock_menu() {
    local lists=(smtp remote-access database torrent) labels=() selected=() name ports custom="" i
    for name in "${lists[@]}"; do
        ports=$(fw_port_profile "$name") || ports=""
        labels+=("${name} (${ports})")
        if [[ -n "$ports" ]] && _xray_ports_blocked "$ports"; then selected+=(1); else selected+=(0); fi
    done
    labels+=("Other ports..."); selected+=(0)
    local before=("${selected[@]}")

    tui_multiselect "Block Ports Through Xray (marked = blocked)" labels selected || return 0
    if [[ ${selected[4]} -ne 0 ]]; then
        custom=$(tui_prompt "Ports to block (e.g. 8080,9000-9100)")
        custom="${custom//[[:space:]]/}"
        if [[ -n "$custom" ]] && ! is_valid_port_list "$custom"; then
            msg_err "Invalid port list: ${custom}"
            return 1
        fi
    fi

    _xray_begin || return 1
    for i in 0 1 2 3; do
        [[ ${selected[i]} -ne ${before[i]} ]] || continue
        ports=$(fw_port_profile "${lists[$i]}") || continue
        if [[ ${selected[i]} -ne 0 ]]; then _xray_block port ${ports//,/ } || return 1
        else _xray_unblock port ${ports//,/ } $(awk '/^[0-9]+/ {print $1}' "${FORTIFY_DIR}/data/ports/${lists[$i]}.list") || return 1; fi
    done
    if [[ -n "$custom" ]]; then _xray_block port ${custom//,/ } || return 1; fi
    _xray_commit "Port blocking updated"
}

_xray_content_menu() {
    local labels=("Ads (category-ads-all)" "Adult sites (category-porn)") values=("$XRAY_ADS" "$XRAY_PORN") selected=(0 0) i
    for i in 0 1; do _xray_domain_blocked "${values[$i]}" && selected[i]=1; done
    local before=("${selected[@]}")
    tui_multiselect "Block Content (marked = blocked)" labels selected || return 0

    _xray_begin || return 1
    for i in 0 1; do
        [[ ${selected[i]} -ne ${before[i]} ]] || continue
        if [[ ${selected[i]} -ne 0 ]]; then _xray_block_geo domain "${values[$i]}" || return 1
        else _xray_unblock domain "${values[$i]}" || return 1; fi
    done
    _xray_commit "Content blocking updated"
}

_xray_enable_sniffing() {
    if _xray_has_sniffing; then msg_ok "Sniffing is already enabled on every inbound"; return 0; fi
    tui_confirm "Enable protocol sniffing on all inbounds?" || return 0
    _xray_begin && _xray_sniff_all && _xray_commit "Protocol sniffing enabled on all inbounds"
}

_xray_service_control() {
    local action=start
    if _xray_is_running; then
        local svc_opts=("Restart" "Stop" "Back") svc_descs=("Restart ${XRAY_SERVICE}" "Stop ${XRAY_SERVICE} completely" "")
        tui_menu "Xray Service" svc_opts svc_descs || return 0
        case $MENU_RESULT in 0) action=restart ;; 1) action=stop ;; *) return 0 ;; esac
    fi
    dry_run_guard "${action} ${XRAY_SERVICE}" && return 0

    local ok=0
    if [[ "$XRAY_PANEL" == "Marzban" ]]; then
        if [[ "$action" == "start" ]]; then docker compose -f /opt/marzban/docker-compose.yml up -d &>>"${FORTIFY_LOG}" && ok=1
        else docker "$action" "$XRAY_CONTAINER" &>>"${FORTIFY_LOG}" && ok=1; fi
    elif [[ "$action" == "stop" ]]; then
        service_stop "$XRAY_SERVICE" && ok=1
    else
        service_restart "$XRAY_SERVICE" && sleep 2 && service_is_active "$XRAY_SERVICE" && ok=1
    fi 2>>"${FORTIFY_LOG}"
    xray_detect || true
    if [[ $ok -eq 1 ]]; then msg_ok "${XRAY_SERVICE}: ${action} done"
    else msg_err "${XRAY_SERVICE}: ${action} failed — see: journalctl -u ${XRAY_SERVICE}"; return 1; fi
}

_xray_show_panel_info() {
    msg_header "Xray / Panel Information"
    local ip status="${C_RED}stopped${C_RESET}" port path scheme="http"
    ip=$(_server_ip)
    _xray_is_running && status="${C_GREEN}running${C_RESET}${XRAY_PID:+ (PID ${XRAY_PID})}"

    echo -e "  ${C_BOLD}Server:${C_RESET}  ${ip}"
    echo -e "  ${C_BOLD}Xray:${C_RESET}    v${XRAY_VERSION}"
    echo -e "  ${C_BOLD}Status:${C_RESET}  ${status}"
    echo -e "  ${C_BOLD}Config:${C_RESET}  ${XRAY_CONFIG:-$XRAY_SPLIT}"
    echo ""
    case "$XRAY_PANEL" in
        "3X-UI")
            local show
            show=$("${XUI_DIR}/x-ui" setting -show 2>/dev/null || true)
            port=$(sed -n 's/^port: *//p' <<< "$show"); path=$(sed -n 's/^webBasePath: *//p' <<< "$show")
            grep -q 'not secure with SSL' <<< "$show" || scheme="https"
            echo -e "  ${C_GREEN}${C_BOLD}3X-UI panel${C_RESET}"
            echo -e "  ${C_BOLD}URL:${C_RESET}     ${scheme}://${ip}:${port:-?}${path:-/}"
            [[ "$scheme" == "http" ]] && msg_warn "The panel has no TLS: your password is sent in plain text. Set up a certificate with 'x-ui'"
            echo -e "  ${C_DIM}Change login: ${XUI_DIR}/x-ui setting -username <user> -password <pass>${C_RESET}"
            ;;
        "Marzban")
            port=$(sed -n 's/^[[:space:]]*UVICORN_PORT[[:space:]]*=[[:space:]]*//p' /opt/marzban/.env 2>/dev/null | tail -n1 | tr -d "\"' " || true)
            echo -e "  ${C_GREEN}${C_BOLD}Marzban panel${C_RESET}"
            if grep -qE '^[[:space:]]*UVICORN_SSL_CERTFILE[[:space:]]*=' /opt/marzban/.env 2>/dev/null; then
                echo -e "  ${C_BOLD}URL:${C_RESET}     https://${ip}:${port:-8000}/dashboard/"
            else
                echo -e "  ${C_BOLD}URL:${C_RESET}     http://127.0.0.1:${port:-8000}/dashboard/  (no certificate: only through an SSH tunnel)"
                echo -e "  ${C_DIM}ssh -L ${port:-8000}:127.0.0.1:${port:-8000} root@${ip}${C_RESET}"
            fi
            ;;
        "Hiddify") echo -e "  ${C_GREEN}${C_BOLD}Hiddify panel${C_RESET}" ;;
        *) echo -e "  ${C_DIM}No panel detected (standalone Xray-core)${C_RESET}" ;;
    esac

    echo ""
    echo -e "  ${C_BOLD}Inbound Ports:${C_RESET}"
    _xray_q '(.inbounds // [])[] | "    \(.protocol // "unknown")  \(.listen // "*"):\(.port // "?")"' || echo "    (none)"
}

_xray_view_routing() {
    msg_header "Current Xray Routing Rules"
    echo -e "  ${C_DIM}Config: ${XRAY_CONFIG:-$XRAY_SPLIT}${C_RESET}\n"
    _xray_q '.routing // {}' | sed 's/^/  /' || msg_warn "The config cannot be read"
}

_xray_validate_safety() {
    msg_header "Config Safety Check for Public Sharing"
    local line issues=0 warnings=0
    while IFS= read -r line; do
        case "$line" in
            CRITICAL:*) msg_err "${line#*:}"; issues=$((issues + 1)) ;;
            WARN:*)     msg_warn "${line#*:}"; warnings=$((warnings + 1)) ;;
            OK:*)       msg_ok "${line#*:}" ;;
        esac
    done < <(xray_findings)

    if [[ $issues -gt 0 ]]; then
        tui_alert "error" "Config is NOT safe for public sharing" "${issues} critical issue(s) and ${warnings} warning(s) found."
    elif [[ $warnings -gt 0 ]]; then
        tui_alert "warn" "Config is mostly safe" "${warnings} warning(s) — consider fixing before sharing publicly."
    else
        tui_alert "success" "Config is SAFE for public sharing" "All critical security rules are in place."
    fi
}

_xray_apply_all() {
    tui_confirm "Apply all recommended Xray security rules?" || return 0
    _xray_begin || return 1
    local name ports
    _xray_block_geo ip geoip:private; [[ $? -ne 1 ]] || return 1
    _xray_block_geo domain "$XRAY_ADS"; [[ $? -ne 1 ]] || return 1
    for name in smtp remote-access database torrent; do
        ports=$(fw_port_profile "$name") && { _xray_block port ${ports//,/ } || return 1; }
    done
    _xray_block protocol bittorrent && _xray_sniff_all && _xray_commit "All recommended Xray security rules applied"
}
