#!/usr/bin/env bash
# Install, reinstall, upgrade from v0.9 (V09=<dir with the old version>), self-update, uninstall.  Sandbox only!
source "$(dirname "$0")/lib/common.sh"
require_sandbox
export TERM=xterm; cd /
yes_run() { yes y | timeout 60 fortify --uninstall >/tmp/o 2>&1; }
inst() { timeout 100 bash "$1/install.sh" </dev/null >/tmp/o 2>&1; }

section "fresh install"
rm -rf /opt/fortify* /usr/local/bin/fortify
find /etc /usr/local -xdev -type f 2>/dev/null | sort > /tmp/f1
inst "$ROOT"; is "rc" $? 0; is "command works" "$(fortify --version)" "$(FORTIFY_DIR=$ROOT bash "$ROOT/fortify.sh" --version)"
no_ "no writable files" sh -c 'find /opt/fortify ! -type l -perm /022 | grep .'; is "log mode" "$(stat -c %a /var/log/fortify.log)" 600; is "backup mode" "$(stat -c %a /var/lib/fortify/backups)" 700

section "reinstall"
echo "keep me" >> /var/log/fortify.log; printf 'description=Mine\n[ssh]\nmax_auth_tries=5\n' > /opt/fortify/profiles/mine.conf; echo junk > /opt/fortify/core/old.sh.txt
inst "$ROOT"; is "rc" $? 0; yes_ "own profile kept" test -f /opt/fortify/profiles/mine.conf; no_ "stale file gone" test -e /opt/fortify/core/old.sh.txt; has "log kept" "$(cat /var/log/fortify.log)" "keep me"; no_ "no nesting" test -e /opt/fortify/fortify
inst /opt/fortify; is "from its own directory" $? 0; yes_ "still there" fortify --version
cp -r /opt/fortify /tmp/broken; echo 'if then (' >> /tmp/broken/core/utils.sh; inst /tmp/broken; is "broken version refused" $? 1; yes_ "old one works" fortify --version; no_ "no leftovers" test -e /opt/fortify.new
rm -rf /tmp/broken

section "refuses to overwrite foreign files"
yes_run; mkdir -p /opt/fortify; echo x > /opt/fortify/mine; inst "$ROOT"; is "foreign directory" $? 1; yes_ "untouched" test -f /opt/fortify/mine; rm -rf /opt/fortify
echo x > /usr/local/bin/fortify; inst "$ROOT"; is "foreign command" $? 1; rm -f /usr/local/bin/fortify

section "self-update"
if has_cmd() { command -v "$1" >/dev/null; }; ! has_cmd git; then { apt-get update -qq; apt-get install -y -qq git || dnf install -y -q git; } &>/dev/null; fi
R=/tmp/repo; rm -rf $R $R.git; mkdir $R; cp -r "$ROOT"/. $R/; rm -rf $R/.git
git config --global user.email t@t; git config --global user.name t; git config --global init.defaultBranch main; git config --global --add safe.directory '*'
(cd $R && git init -q && git symbolic-ref HEAD refs/heads/main && git add -A && git commit -qm 1 && git clone -q --bare . $R.git && git remote add origin $R.git) 2>/tmp/e
export FORTIFY_REPO=$R
newver() { (cd $R && sed -i "s/^FORTIFY_VERSION=.*/FORTIFY_VERSION=\"$1\"/" core/utils.sh && eval "${2:-:}" && git commit -qam "$1" && git push -q origin main) 2>>/tmp/e; }
inst "$ROOT"; fortify --update >/tmp/o 2>&1; is "copy install: nothing new" $? 0; has "says so" "$(cat /tmp/o)" "up to date"
newver 9.1; echo "description=Mine" > /opt/fortify/profiles/mine.conf; fortify --update >/tmp/o 2>&1; is "copy install: update rc" $? 0; is "new version" "$(fortify --version)" "Fortify v9.1"; yes_ "own profile kept" test -f /opt/fortify/profiles/mine.conf
newver 9.2 'echo "if then" >> core/tui.sh'; fortify --update >/tmp/o 2>&1; is "broken update refused" $? 1; is "old version stays" "$(fortify --version)" "Fortify v9.1"
yes_run; (cd $R && git revert --no-edit HEAD && git push -q origin main) &>>/tmp/e
bash -s < "$ROOT/install.sh" >/tmp/o 2>&1; is "install through a pipe (git clone)" $? 0; yes_ "is a git checkout" test -d /opt/fortify/.git; is "clean checkout" "$(git -C /opt/fortify status --short)" ""
newver 9.3; fortify --update >/tmp/o 2>&1; is "git update" $? 0; is "version" "$(fortify --version)" "Fortify v9.3"
newver 9.4 'echo "if then" >> core/tui.sh'; fortify --update >/tmp/o 2>&1; is "broken git update refused" $? 1; is "went back" "$(fortify --version)" "Fortify v9.3"; yes_ "still starts" fortify --status
FORTIFY_REPO=/nowhere; git -C /opt/fortify remote set-url origin /nowhere; fortify --update >/tmp/o 2>&1; is "no connection" $? 1; yes_ "still works" fortify --version

section "uninstall"
export FORTIFY_REPO=
fortify --harden-all >/tmp/o 2>&1; echo n | fortify --uninstall >/tmp/o 2>&1; yes_ "'no' keeps it" fortify --version; fortify --uninstall </dev/null >/tmp/o 2>&1; yes_ "closed input keeps it" fortify --version
yes_run; is "rc" $? 0; no_ "directory gone" test -e /opt/fortify; no_ "command gone" test -e /usr/local/bin/fortify
no_ "no firewall rules" sh -c 'nft list ruleset 2>/dev/null | grep -i fortify; iptables-save 2>/dev/null | grep -i fortify; ip6tables-save 2>/dev/null | grep -i fortify'
no_ "no unit" sh -c 'systemctl list-unit-files | grep -i fortify'; yes_ "backups kept" test -d /var/lib/fortify/backups
find /etc /usr/local -xdev -type f 2>/dev/null | sort > /tmp/f2
is "nothing left behind" "$(comm -13 /tmp/f1 /tmp/f2 | grep -i fortify)" ""
yes_ "sshd fine" sshd -t

if [[ -n "${V09:-}" && -d "${V09:-}" ]]; then
  section "upgrade from v0.9"
  bash "$V09/install.sh" </dev/null >/tmp/o 2>&1; fortify --version >/tmp/o; yes_ "old version installed" test -s /tmp/o
  timeout 90 fortify --profile public-share </dev/null >/tmp/o 2>&1
  r=$({ nft list ruleset; iptables-save; } 2>/dev/null | grep -ci fortify); yes_ "old rules exist ($r)" test "$r" -gt 0
  inst "$ROOT"; is "upgrade rc" $? 0
  timeout 90 fortify --profile public-share </dev/null >/tmp/o 2>&1; is "profile with the new version" $? 0; [[ $FAIL -eq 0 ]] || tail -20 /tmp/o
  fortify --verify >/tmp/o 2>&1; is "health check" $? 0
  yes_run; no_ "uninstall removes old and new rules" sh -c 'nft list ruleset 2>/dev/null | grep -i fortify; iptables-save 2>/dev/null | grep -i fortify; systemctl list-unit-files | grep -i fortify'
fi
summary
