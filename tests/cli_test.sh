#!/usr/bin/env bash
# The whole program on the command line: dry-run, profiles, backup, restore, health check, notifications.  Sandbox only!
source "$(dirname "$0")/lib/common.sh"
require_sandbox
F="bash $ROOT/fortify.sh"; export TERM=xterm FORTIFY_DIR="$ROOT"
run() { timeout 90 $F "$@" </dev/null >/tmp/o 2>/tmp/e; }
# Everything Fortify could change
snap() { { find /etc /usr/local/etc /usr/local/x-ui /opt -xdev -type f -not -path '*/mtab' -exec md5sum {} + 2>/dev/null | sort -k2; nft list ruleset 2>/dev/null | sed 's/counter packets.*bytes [0-9]*//'; iptables-save 2>/dev/null | grep -v '^[#:]'; sysctl -a 2>/dev/null | grep -E 'syncookies|ipv6.conf.*disable|rp_filter|icmp|conntrack_max' | grep -v "$1"; ls /var/lib/fortify/backups 2>/dev/null; systemctl list-unit-files 2>/dev/null | grep -i fortify; } 2>/dev/null; }

section "arguments"
for a in "--version" "--help" "--status" "--json" "--scan" "--list-backups"; do run $a; is "$a rc" $? 0; is "$a: nothing on stderr" "$(cat /tmp/e)" ""; done
for a in "--nope" "--profile" "--restore" "--scan --json" "--profile ../x" "--profile nope" "--restore nope" "--restore 99" "--deploy" ""; do run $a; is "'$a' fails" $? 1; yes_ "'$a' says why" test -s /tmp/e -o -s /tmp/o; done
run --json; yes_ "valid JSON" jq -e '.overall_score >= 0 and (.modules | length) > 0' /tmp/o
run --status; yes_ "status line" grep -qE '^fortify score=[0-9]+ grade=[A-F][+]? modules=[0-9]+$' /tmp/o
run --scan; hasnt "no escape codes in a pipe" "$(cat /tmp/o)" $'\033'
(cd / && ln -sf "$ROOT/fortify.sh" /tmp/fl && env -u FORTIFY_DIR bash /tmp/fl --version >/dev/null); is "through a symlink" $? 0
(env -i bash "$ROOT/fortify.sh" --status >/tmp/o 2>/tmp/e </dev/null); is "empty environment (cron)" $? 0
su nobody -s /bin/bash -c "bash $ROOT/fortify.sh --scan" >/tmp/o 2>&1; is "not root" $? 1

section "dry-run changes nothing"
snap zzz > /tmp/s1
for a in "--harden-all" "--profile public-share" "--profile private-use" "--profile reseller" "--uninstall" "--backup" "--update" "--update-geodat"; do run --dry-run $a; is "$a rc" $? 0; done
snap zzz > /tmp/s2; is "system unchanged" "$(diff /tmp/s1 /tmp/s2 | head -5)" ""

section "profiles"
run --status; before=$(sed 's/.*score=\([0-9]*\).*/\1/' /tmp/o)
for p in private-use reseller public-share paranoid; do
  run --profile $p; is "$p rc" $? 0; [[ $FAIL -eq 0 ]] || cat /tmp/e
  rules() { { nft list ruleset; iptables-save | grep -v '^[#:]'; } 2>/dev/null | sed 's/counter packets.*bytes [0-9]*//;s/handle.*//'; }
  rules > /tmp/r1; run --profile $p; is "$p again rc" $? 0; rules > /tmp/r2; is "$p again: same rules" "$(diff /tmp/r1 /tmp/r2 | head -4)" ""
  run --verify; is "$p: health check" $? 0
  if [[ $p == paranoid ]]; then run --status; yes_ "score went up" test "$(sed 's/.*score=\([0-9]*\).*/\1/' /tmp/o)" -ge "$before"; fi
done
yes_ "ssh port still open" bash -c 'exec 3<>/dev/tcp/127.0.0.1/22 && read -t 3 l <&3 && [[ $l == SSH-* ]]'

section "backup and restore"
echo "# marker" >> /etc/ssh/sshd_config
run --backup; is "backup rc" $? 0; run --list-backups; n=$(grep -cE '^ +[0-9]+\)' /tmp/o); yes_ "listed" test "$n" -ge 1
sed -i '$d' /etc/ssh/sshd_config; run --restore "$n"; is "restore by number" $? 0; is "marker is back" "$(tail -1 /etc/ssh/sshd_config)" "# marker"; sed -i '$d' /etc/ssh/sshd_config
run --harden-all; is "--harden-all" $? 0

section "messages to webhooks"
cat > /tmp/hook.py <<'P'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    n = 0
    def do_POST(s):
        b = s.rfile.read(int(s.headers['Content-Length'])).decode(); H.n += 1
        open('/tmp/hook.log','a').write(s.path + ' ' + b + '\n')
        s.send_response(500 if s.path == '/bad' or (s.path == '/flaky' and H.n % 2) else 204); s.end_headers()
    def log_message(*a): pass
http.server.HTTPServer(('127.0.0.1', 8077), H).serve_forever()
P
python3 /tmp/hook.py & hook=$!; mkdir -p /etc/fortify; sleep 0.5
# Messages are sent in the background
runw() { run "$@"; sleep 3.5; }
conf() { : > /tmp/hook.log; printf 'NOTIFY_ENABLED=yes\n%s\n' "$1" > /etc/fortify/notify.conf; }
conf "CUSTOM_WEBHOOK_URL=http://127.0.0.1:8077/ok"; runw --profile private-use; has "profile message" "$(cat /tmp/hook.log)" "private-use"; yes_ "is JSON" jq -e . <(sed -n '1s/^[^ ]* //p' /tmp/hook.log)
conf "DISCORD_WEBHOOK_URL=http://127.0.0.1:8077/flaky"; runw --profile private-use; has "retry after an error" "$(tail -1 /tmp/hook.log)" "embeds"
conf 'CUSTOM_WEBHOOK_URL=http://127.0.0.1:8077/ok
NOTIFY_ON_PROFILE=no'; runw --profile private-use; is "switched off" "$(cat /tmp/hook.log)" ""
echo 100 > /var/lib/fortify/last-score; runw --status; has "score drop" "$(cat /tmp/hook.log)" core
: > /tmp/hook.log; runw --status; is "reported once" "$(cat /tmp/hook.log)" ""
printf 'NOTIFY_ENABLED=yes\nCUSTOM_WEBHOOK_URL=$(touch /tmp/pwned)\n' > /etc/fortify/notify.conf; runw --status; is "config is not executed: rc" $? 0; no_ "config is not executed" test -e /tmp/pwned
kill $hook; rm -f /etc/fortify/notify.conf

section "from one profile to another"
cp "$(command -v bash)" /tmp/xray; /tmp/xray -c 'sleep 600; :' & px=$!; sleep 0.3   # a proxy, so that anti-abuse is active
run --profile paranoid; has "paranoid blocks torrents" "$(rules)" fortify-antabuse-torrent; run --profile private-use; hasnt "a lighter profile takes the block off" "$(rules)" fortify-antabuse-torrent; hasnt "ping limit off" "$(rules)" icmp-drop; has "SMTP stays" "$(rules)" fortify-antabuse-smtp
printf '[antabuse]\nsmtp_block=maybe\n' > "$ROOT/profiles/tmp-bad.conf"; run --profile tmp-bad; is "a bad value is not 'success'" $? 1; has "it is named" "$(cat /tmp/e)" "smtp_block=maybe"; rm -f "$ROOT/profiles/tmp-bad.conf"
kill $px

summary
