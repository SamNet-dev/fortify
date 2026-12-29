#!/usr/bin/env bash
# Pure functions: validators, parsers, port lists. Changes nothing, runs anywhere, no root needed.
source "$(dirname "$0")/lib/common.sh"
export NO_COLOR=1 FORTIFY_LOG
FORTIFY_LOG=$(mktemp)
load_fortify
T=$(mktemp -d); trap 'rm -rf "$T" "$FORTIFY_LOG"' EXIT

section "files"
while IFS= read -r f; do yes_ "syntax ${f#"$ROOT"/}" bash -n "$f"; done < <(find "$ROOT" -name '*.sh' -not -path '*/.git/*')
for f in "$ROOT"/core/*.sh "$ROOT"/modules/*.sh; do yes_ "strict mode in ${f##*/}" grep -q '^set -euo pipefail' "$f"; done
is "all modules load" "${#LOADED_MODULES[@]}" "$(ls "$ROOT"/modules/[a-z]*.sh | wc -l)"

section "ports, IPs, CIDRs"
for v in 1 22 80 65535; do yes_ "port $v" is_valid_port "$v"; done
for v in 0 65536 99999 080 -1 1.5 "" "80 " "80;id" abc 111111111111111111111; do no_ "port '$v'" is_valid_port "$v"; done
for v in 80 80,443 1-65535 6881-6889,6969; do yes_ "list $v" is_valid_port_list "$v"; done
for v in "" 80, ,80 80-  9-3 80,,81 0-5 80-70000 "80 443"; do no_ "list '$v'" is_valid_port_list "$v"; done
for v in 1.2.3.4 0.0.0.0 255.255.255.255 ::1 :: 2001:db8::1 fe80::1 ::ffff:192.0.2.1 1:2:3:4:5:6:7:8 1::8; do yes_ "ip $v" is_valid_ip "$v"; done
for v in "" 1.2.3 1.2.3.4.5 256.1.1.1 01.2.3.4 1.2.3.4/8 abc 1::2::3 ::: 12345::1 1:2:3:4:5:6:7 1:2:3:4:5:6:7:8:9 :1 1: '1.2.3.4;id' $'1.2.3.4\n5'; do no_ "ip '$v'" is_valid_ip "$v"; done
for v in 10.0.0.0/8 0.0.0.0/0 1.2.3.4/32 2001:db8::/32 ::/0 ::1/128; do yes_ "cidr $v" is_valid_cidr "$v"; done
for v in 10.0.0.0/33 10.0.0.0/ 10.0.0.0 /8 ::/129 10.0.0.0/08 10.0.0.0/8/8; do no_ "cidr '$v'" is_valid_cidr "$v"; done
yes_ "in cidr" _ip_in_cidr 10.1.2.3 10.0.0.0/8; no_ "not in cidr" _ip_in_cidr 11.1.2.3 10.0.0.0/8; yes_ "/0" _ip_in_cidr 9.9.9.9 0.0.0.0/0; yes_ "v6 in cidr" _ip_in_cidr 2001:db8:1::5 2001:db8::/33; no_ "v6 not in cidr" _ip_in_cidr 2001:db8:8000::5 2001:db8::/33; no_ "families" _ip_in_cidr 1.2.3.4 ::/0
for v in cn RU; do yes_ "country $v" is_valid_country_code "$v"; done; for v in "" c cnn c1 'c;'; do no_ "country '$v'" is_valid_country_code "$v"; done

section "text helpers"
yes_ "1.12 >= 1.9" _ver_ge 1.12.0 1.9.0; yes_ "equal" _ver_ge 1.8.0 1.8.0; no_ "1.9 < 1.10" _ver_ge 1.9.9 1.10.0
is "random length" "$(_random_string 24 | tr -d '\n' | wc -c)" 24
is "bytes" "$(_human_bytes 500)" 500; has "MB" "$(_human_bytes 1048576)" M
is "json text" "$(_json_string $'a"b\\c\nd\te' | jq -r .)" $'a"b\\c\nd\te'
printf '[a]\r\nx = 1 \r\ny=a b\r\n# z=3\n[b]\nx=2\n  [c]\nq=9' > "$T/p"
s=$(_profile_section "$T/p" a); is "profile: spaces and CRLF" "$(_profile_val "$s" x)" 1; is "value with space" "$(_profile_val "$s" y)" "a b"; is "comment" "$(_profile_val "$s" z)" ""; is "last line without newline" "$(_profile_val "$(_profile_section "$T/p" c)" q)" 9; is "no such section" "$(_profile_section "$T/p" zz)" ""
printf '[a]\nx=Yes   # my note\ny=true ; spam\nz=off\nw=maybe\nc=1,2#3\n' > "$T/q"; s=$(_profile_section "$T/q" a); PROFILE_PROBLEMS=0
yes_ "Yes with a comment" _profile_is "$s" x yes; yes_ "true" _profile_is "$s" y yes; yes_ "off" _profile_is "$s" z no; no_ "off is not yes" _profile_is "$s" z yes; no_ "missing is neither" _profile_is "$s" nope no; is "# inside a value stays" "$(_profile_val "$s" c)" "1,2#3"
_profile_is "$s" w yes 2>/dev/null; _profile_is "$s" w no 2>/dev/null; is "unknown value is one problem" "$PROFILE_PROBLEMS" 1
is "refused sysctl" "$(sysctl() { [[ $1 == -n ]] && echo 5; return 0; }; FORTIFY_SYSCTL_FILE="$T/sys"; _sysctl_persist a.b 7 >/dev/null 2>&1; echo $?)" 1
cat > "$T/c.json" <<'J'
{ // one
 "a": "x//y /* no */ # no", /* two
 three */ "b": "q\"//z", # four
 "u": "https://h/" }
J
is "comments removed" "$(json_strip_comments "$T/c.json" | jq -c .)" '{"a":"x//y /* no */ # no","b":"q\"//z","u":"https://h/"}'
is "grades" "$(for s in 100 90 89 80 70 60 40 39 0; do get_grade $s; done | paste -sd,)" "A+,A+,A,A,B,C,D,F,F"

section "data files"
for p in smtp database torrent remote-access; do yes_ "list $p" is_valid_port_list "$(fw_port_profile $p)"; done; no_ "unknown list" fw_port_profile nope; no_ "path in a name" fw_port_profile ../smtp
has "smtp ports" "$(fw_port_profile smtp)" "25,"; hasnt "https is in no list" ",$(for p in smtp database torrent remote-access; do fw_port_profile $p; done | paste -sd,)," ",443,"
for f in "$ROOT"/profiles/*.conf; do
  p=${f##*/}; for sec in ssh antabuse xray; do yes_ "$p [$sec]" test -n "$(_profile_section "$f" $sec)"; done
  for i in $(_profile_val "$(_profile_section "$f" xray)" block_ports | tr ',' ' '); do yes_ "$p: port list $i" fw_port_profile "$i"; done
  for i in $(_profile_val "$(_profile_section "$f" xray)" geoblock | tr ',' ' '); do yes_ "$p: country $i" is_valid_country_code "$i"; done
done

section "module template (the copy must work as described)"
mkdir -p "$T/m/modules" "$T/m/bk"; sed 's/template/demo/g; s/TEMPLATE/DEMO/g' "$ROOT/modules/_template.sh" > "$T/m/modules/demo.sh"
printf 'port = 1\ndebug = yes\n' > "$T/m/demo.conf"; chmod 644 "$T/m/demo.conf"; printf '[demo]\ndebug=off\nprivate_config=yes\n' > "$T/m/p.conf"
out=$(export DEMO_CONFIG="$T/m/demo.conf" FORTIFY_BACKUP_DIR="$T/m/bk"; FORTIFY_DIR="$T/m"; LOADED_MODULES=(); load_modules; echo "${LOADED_MODULES[*]}"
  service_restart_verified() { :; }; service_is_active() { return 1; }
  demo_detect && demo_info; demo_score; demo_findings | cut -d: -f1 | paste -sd,; demo_apply_profile "$T/m/p.conf" >/dev/null && demo_score; stat -c %a "$DEMO_CONFIG"; cat "$DEMO_CONFIG")
is "loads, scores, applies" "$(paste -sd'|' <<< "$out")" "demo|Template (stopped)|50|CRITICAL,WARN|100|600|port = 1|debug = off"
summary
