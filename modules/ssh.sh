#!/usr/bin/env bash
set -euo pipefail
# Fortify — modules/ssh.sh
# SSH hardening + fail2ban integration
#
# Rules this module follows:
#   * Read settings from `sshd -T` (what sshd really uses), not from the text of a file.
#   * Write settings to one place that sshd reads first: sshd_config.d/00-fortify.conf, or a
#     marked block at the top of sshd_config on systems without an Include.
#   * Every change is validated, checked for effect, and rolled back if anything is wrong.
#   * Never remove a login method unless another working admin login has been proven.

readonly SSH_CONFIG="/etc/ssh/sshd_config"
readonly SSH_CONFIG_DIR="/etc/ssh/sshd_config.d"
readonly SSH_DROPIN="${SSH_CONFIG_DIR}/00-fortify.conf"
readonly SSH_JAIL="/etc/fail2ban/jail.d/fortify-ssh.conf"
readonly SSH_BLOCK_BEGIN="# BEGIN Fortify (managed, first value wins)"
readonly SSH_BLOCK_END="# END Fortify"

# ── Metadata ────────────────────────────────────────────────

ssh_name() { echo "SSH"; }
ssh_describe() { echo "SSH hardening, fail2ban, key-only auth"; }

# ── Detection ───────────────────────────────────────────────

ssh_detect() {
    [[ -f "$SSH_CONFIG" ]] || return 1
    has_cmd sshd || return 1
    _pgrep_x sshd &>/dev/null || service_is_active sshd || service_is_active ssh || service_is_active ssh.socket
}

ssh_info() {
    local port info="SSH"
    port=$(_ssh_get_port)
    [[ "$port" != "22" ]] && info+=" :${port}" || info+=" :22 ${C_YELLOW}(default!)${C_RESET}"
    _ssh_password_login_on && info+=" ${C_YELLOW}password-auth${C_RESET}" || info+=" key-only"
    echo "$info"
}

# ── Scoring ─────────────────────────────────────────────────

ssh_score() {
    local score=100 root_login max_auth

    [[ "$(_ssh_get_port)" == "22" ]] && score=$((score - 10))
    _ssh_password_login_on && score=$((score - 25))

    root_login=$(_ssh_get_root_login)
    [[ "$root_login" == "yes" ]] && score=$((score - 20))

    max_auth=$(_ssh_get_value "MaxAuthTries" "6")
    [[ "$max_auth" =~ ^[0-9]+$ ]] || max_auth=6
    [[ $max_auth -gt 6 ]] && score=$((score - 10))

    { _ssh_has_fail2ban && _ssh_jail_ports_ok; } || score=$((score - 15))

    # Nobody could log in if passwords were switched off
    [[ -z "$(_ssh_admins_with_key)" ]] && score=$((score - 10))

    [[ "$(_ssh_get_value "X11Forwarding" "no")" == "yes" ]] && score=$((score - 5))

    [[ $score -lt 0 ]] && score=0
    echo "$score"
}

ssh_findings() {
    if _ssh_password_login_on; then
        echo "CRITICAL:SSH password authentication enabled (brute-force risk)"
    elif _ssh_match_enables_password; then
        echo "WARN:SSH passwords are off, but a Match block turns them on again"
    else
        echo "OK:SSH using key-only authentication"
    fi

    [[ "$(_ssh_get_port)" == "22" ]] && \
        echo "WARN:SSH using default port 22 (easy target for scanners)"

    [[ "$(_ssh_get_root_login)" == "yes" ]] && \
        echo "WARN:SSH root login permitted with password"

    if _ssh_has_fail2ban && ! _ssh_jail_ports_ok; then
        echo "WARN:fail2ban guards another port than the one sshd uses (run: Setup fail2ban)"
    elif _ssh_has_fail2ban; then
        echo "OK:fail2ban is guarding SSH"
    else
        echo "WARN:fail2ban is not guarding SSH (no brute-force protection)"
    fi
    return 0
}

# ── Menu ────────────────────────────────────────────────────

ssh_menu() {
    set +e
    while true; do
        local opts=(
            "Disable password authentication (key-only)"
            "Change SSH port"
            "Disable root login"
            "Set MaxAuthTries to 4"
            "Disable X11 forwarding"
            "Install & configure fail2ban"
            "Drop dead connections (10 min)"
            "Remove weak ciphers & key exchange"
            "View current SSH config"
            "Apply all recommended"
            "Back"
        )
        local pw="no"; _ssh_password_login_on && pw="yes"
        local descs=(
            "Password login: $(_ssh_status_tag "$pw" "no" "disabled" "enabled")"
            "Current: $(_ssh_get_ports | tr '\n' ' ')"
            "Root login: $(_ssh_status_tag "$(_ssh_get_root_login)" "no" "disabled" "$(_ssh_get_root_login)")"
            "Current: $(_ssh_get_value MaxAuthTries 6)"
            "$(_ssh_status_tag "$(_ssh_get_value X11Forwarding no)" "no" "disabled" "enabled")"
            "$(_ssh_fail2ban_status)"
            "ClientAliveInterval + ClientAliveCountMax"
            "Switches off SHA-1, CBC, MD5 and ssh-rsa"
            "Settings sshd is really using"
            "Everything above except the port change"
            ""
        )

        if tui_menu "SSH Hardening" opts descs; then
            case $MENU_RESULT in
                0) _ssh_disable_password_auth ;;
                1) _ssh_change_port ;;
                2) _ssh_disable_root_login ;;
                3) _ssh_change "MaxAuthTries set to 4" "MaxAuthTries 4"; tui_pause ;;
                4) _ssh_change "X11 forwarding disabled" "X11Forwarding no"; tui_pause ;;
                5) _ssh_setup_fail2ban; tui_pause ;;
                6) _ssh_change "Dead connections are closed after 10 minutes" "ClientAliveInterval 300" "ClientAliveCountMax 2"; tui_pause ;;
                7) _ssh_harden_ciphers; tui_pause ;;
                8) _ssh_view_config ;;
                9) _ssh_apply_all ;;
                10) return ;;
            esac
        else
            return
        fi
    done
}

# ── Backup ──────────────────────────────────────────────────

ssh_backup_paths() {
    echo "$SSH_CONFIG"
    local f
    for f in "$SSH_CONFIG_DIR"/*.conf; do
        [[ -f "$f" && "$f" != "$SSH_DROPIN" ]] && echo "$f"
    done
    # Listed even when missing: a restore then removes them again
    _ssh_has_include && echo "$SSH_DROPIN"
    [[ -d "${SSH_JAIL%/*}" ]] && echo "$SSH_JAIL"
    [[ -f /etc/fail2ban/jail.local ]] && echo "/etc/fail2ban/jail.local"
    return 0
}

_ssh_backup() {
    is_dry_run && return 0
    local paths=()
    mapfile -t paths < <(ssh_backup_paths)
    backup_before_change "ssh" "${paths[@]}" || { msg_err "Backup failed — SSH config not changed"; return 1; }
}

ssh_after_restore() {
    [[ " $* " == *" /etc/ssh/"* || " $* " == *" ${SSH_JAIL} "* ]] || return 0
    _ssh_forget
    if [[ " $* " == *" /etc/ssh/"* ]]; then
        local port why=""
        if ! _ssh_test; then why="is not valid"
        else
            # The restored config can have another port: open the way before sshd moves
            for port in $(_ssh_get_ports); do _fw_open_host_firewall "$port" tcp || why="needs port ${port}, which ufw/firewalld did not open"; done
            if [[ -z "$why" ]]; then
                _ssh_restart || true
                for port in $(_ssh_get_ports); do _ssh_answers_on "$port" || why="does not work: sshd does not answer on port ${port}"; done
            fi
        fi
        if [[ -n "$why" ]]; then
            msg_err "The restored SSH config ${why} — putting the config from before the restore back"
            _ssh_undo_restore "$@"
            return 1
        fi
        fw_init_chains &>/dev/null && fw_refresh_ssh_access && fw_save &>/dev/null
        msg_ok "SSH is using the restored config"
    fi
    if has_cmd fail2ban-client && service_is_active fail2ban; then service_restart fail2ban &>/dev/null || true; fi
    return 0
}

_ssh_undo_restore() {
    local f port
    for f in "$@"; do
        [[ "$f" == /etc/ssh/* ]] || continue
        if [[ -n "$BACKUP_UNDO_DIR" && -f "${BACKUP_UNDO_DIR}${f}" ]]; then _backup_put "${BACKUP_UNDO_DIR}${f}" "$f" || true
        elif [[ -n "$BACKUP_UNDO_DIR" && "$f" == *fortify* ]]; then rm -f "$f"; fi
    done
    _ssh_forget
    _ssh_restart || true
    for port in $(_ssh_get_ports); do
        _ssh_answers_on "$port" || msg_err "sshd is not answering on port ${port}! Keep this session open and check: systemctl status ssh"
    done
}

# ── Profile support ─────────────────────────────────────────

ssh_apply_profile() {
    local section
    section=$(_profile_section "$1" "ssh")
    [[ -z "$section" ]] && return 0

    local changes=() max_auth current rc=0 _SSH_ASSUME_KEYS=0
    _ssh_forget
    if _profile_is "$section" key_only yes && _ssh_password_login_on; then
        if _ssh_key_only_is_safe; then
            _ssh_password_off_settings changes
            _SSH_ASSUME_KEYS=1      # judge the root login with this change in mind
        else
            msg_warn "Password login stays on: ${_SSH_WHY}"
        fi
    fi

    # A profile only ever makes things stricter
    case "$(_profile_val "$section" "root_login"):$(_ssh_get_root_login)" in
        no:forced-commands-only)
            if _ssh_root_off_is_safe; then changes+=("PermitRootLogin no"); fi ;;
        no:no|prohibit-password:no|prohibit-password:prohibit-password|prohibit-password:forced-commands-only) ;;
        no:*)
            if _ssh_root_off_is_safe; then changes+=("PermitRootLogin no")
            elif _ssh_root_key_only_is_safe; then changes+=("PermitRootLogin prohibit-password")
            else msg_warn "Root password login stays on: ${_SSH_WHY}"; fi ;;
        prohibit-password:*)
            if _ssh_root_key_only_is_safe; then changes+=("PermitRootLogin prohibit-password")
            else msg_warn "Root password login stays on: ${_SSH_WHY}"; fi ;;
    esac

    # Never below 4: ssh offers its keys one by one, and each one counts as a try
    max_auth=$(_profile_val "$section" "max_auth_tries")
    current=$(_ssh_get_value "MaxAuthTries" "6")
    if [[ "$max_auth" =~ ^[0-9]{1,3}$ ]]; then
        (( 10#$max_auth < 4 )) && max_auth=4
        (( 10#$current > 10#$max_auth )) && changes+=("MaxAuthTries $((10#$max_auth))")
    fi

    _profile_is "$section" x11_forwarding no && [[ "$(_ssh_get_value X11Forwarding no)" == "yes" ]] && \
        changes+=("X11Forwarding no")

    if [[ ${#changes[@]} -gt 0 ]]; then
        _ssh_change "SSH settings applied (${#changes[@]})" "${changes[@]}" || rc=1
    else
        msg_ok "SSH settings already meet the profile"
    fi

    if _profile_is "$section" fail2ban yes; then _ssh_setup_fail2ban || rc=1; fi
    return $rc
}

# Undo everything Fortify set in sshd and fail2ban (uninstall)
ssh_remove_hardening() {
    _ssh_backup || return 1
    _ssh_snapshot || return 1
    local tmp port
    # The port stays where it is: people and firewalls rely on it
    port=$(_ssh_managed | grep -i '^Port ' || true)
    rm -f "$SSH_DROPIN"
    if grep -qF "$SSH_BLOCK_BEGIN" "$SSH_CONFIG"; then
        tmp=$(mktemp) || return 1
        awk -v b="$SSH_BLOCK_BEGIN" -v e="$SSH_BLOCK_END" '$0 == b { skip = 1 } !skip { print } $0 == e { skip = 0 }' "$SSH_CONFIG" > "$tmp"
        replace_file "$tmp" "$SSH_CONFIG" || { _ssh_rollback; return 1; }
    fi
    if [[ -n "$port" ]] && ! _ssh_write_managed <<< "$port"; then _ssh_rollback; return 1; fi
    _ssh_forget
    if ! _ssh_test || ! _ssh_reload; then _ssh_rollback; return 1; fi
    rm -rf "$_SSH_SNAP"
    if [[ -f "$SSH_JAIL" ]]; then
        rm -f "$SSH_JAIL"
        service_restart fail2ban &>/dev/null || true
    fi
    return 0
}

# ── What sshd really uses ───────────────────────────────────

_SSH_T=""        # cached `sshd -T`
_SSH_WHY=""      # reason of the last "not safe" answer
_SSH_OPTS=()     # "-o" options the running sshd was started with; they win over every file
_SSH_OPTS_READ=0
_SSH_OTHER_FILE=""   # set when sshd runs with "-f <another file>"
_ssh_forget() { _SSH_T=""; _SSH_OPTS_READ=0; }

# The sshd that waits for new connections, not one that serves an open session
_ssh_listener_pid() {
    local pid="" line
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then pid=$(systemctl show -p MainPID --value "$(_ssh_unit)" 2>/dev/null || true); fi
    if [[ ! "$pid" =~ ^[1-9][0-9]*$ ]]; then
        pid=""
        while read -r line; do
            # Sessions call themselves "sshd: user [priv]"
            [[ "$({ tr '\0' ' ' < "/proc/${line}/cmdline"; } 2>/dev/null)" =~ ^(sshd:\ )?/.*sshd(\ |$) ]] && { pid="$line"; break; }
        done < <(_pgrep_x sshd 2>/dev/null | sort -n || true)
    fi
    [[ -n "$pid" && "$(stat -c %u "/proc/${pid}" 2>/dev/null)" == "0" ]] && echo "$pid"
    return 0
}

_ssh_read_opts() {
    [[ $_SSH_OPTS_READ -eq 0 ]] || return 0
    _SSH_OPTS=(); _SSH_OPTS_READ=1; _SSH_OTHER_FILE=""
    local pid words=() i
    pid=$(_ssh_listener_pid)
    if [[ -n "$pid" ]]; then read -r -a words <<< "$({ tr '\0' ' ' < "/proc/${pid}/cmdline"; } 2>/dev/null)" || true
    else
        # systemd starts it with the next connection: these files have its options
        read -r -a words <<< "$(sed -n -E 's/^(SSHD_OPTS|OPTIONS)=//p' /etc/default/ssh /etc/sysconfig/sshd 2>/dev/null | tr -d "\"'" | tr '\n' ' ')" || true
    fi
    for (( i=0; i<${#words[@]}; i++ )); do
        case "${words[$i]}" in
            -o)  _SSH_OPTS+=(-o "${words[$((i + 1))]:-}") ;;
            -o*) _SSH_OPTS+=("${words[$i]}") ;;
            -p)  _SSH_OPTS+=(-p "${words[$((i + 1))]:-22}") ;;
            -f)  _SSH_OTHER_FILE="${words[$((i + 1))]:-}" ;;
        esac
    done
    if [[ -f "$_SSH_OTHER_FILE" && ! "$_SSH_OTHER_FILE" -ef "$SSH_CONFIG" ]]; then _SSH_OPTS+=(-f "$_SSH_OTHER_FILE"); else _SSH_OTHER_FILE=""; fi
}

_ssh_can_change() {
    _ssh_read_opts
    if [[ -n "$_SSH_OTHER_FILE" ]]; then msg_err "sshd runs with another config file (${_SSH_OTHER_FILE}) — Fortify only changes ${SSH_CONFIG}"; return 1; fi
    _ssh_test || { msg_err "The current SSH config is already invalid — fix it first (sshd -t)"; return 1; }
}

# What sshd uses. With _SSH_USER set: for that user, from the address of this session
# (Match blocks can give every user other settings).
_ssh_effective() {
    [[ -d /run/sshd ]] || mkdir -p -m 755 /run/sshd 2>/dev/null || true
    _ssh_read_opts
    if [[ -n "${_SSH_USER:-}" ]]; then
        if [[ -n "${_SSH_UT:-}" && "${_SSH_UT_USER:-}" == "$_SSH_USER" ]]; then printf '%s\n' "$_SSH_UT"; return 0; fi
        local from; from=$(_admin_ips | head -n1); from="${from:-192.0.2.1}"
        sshd -T "${_SSH_OPTS[@]}" -C "user=${_SSH_USER},host=${from},addr=${from},laddr=127.0.0.1,lport=22" 2>/dev/null || true
        return 0
    fi
    if [[ -z "$_SSH_T" ]]; then _SSH_T=$(sshd -T "${_SSH_OPTS[@]}" 2>/dev/null) || _SSH_T=""; fi
    printf '%s\n' "$_SSH_T"
}

# Read the settings of _SSH_USER once for a check that needs many of them.
# The caller declares "local _SSH_UT _SSH_UT_USER", so nothing outlives the check.
_ssh_load_user() { _ssh_read_opts; _SSH_UT=""; _SSH_UT=$(_ssh_effective); _SSH_UT_USER="$_SSH_USER"; }

# All values of a setting, one per line
_ssh_get_values() {
    local key="${1,,}" out
    out=$(_ssh_effective | awk -v k="$key" '$1 == k { sub(/^[^ ]+ /, ""); print }')
    if [[ -z "$out" && -z "$(_ssh_effective)" ]]; then
        # sshd -T failed (broken config): read the first value outside Match blocks
        out=$(cat "$SSH_CONFIG_DIR"/*.conf "$SSH_CONFIG" 2>/dev/null | awk -v k="$key" '
            { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]*=[[:space:]]*/, " ") }
            tolower($1) == "match" { exit }
            tolower($1) == k { print $2; exit }') || true
    fi
    printf '%s' "$out"
}

_ssh_get_value() {
    local value=""
    value=$(_ssh_get_values "$1" | head -n1) || true
    echo "${value:-${2:-}}"
}

_ssh_get_ports() { local p; p=$(_ssh_get_values "Port"); echo "${p:-22}"; }
_ssh_get_port()  { _ssh_get_ports | head -n1; }

_ssh_get_root_login() {
    local v
    v=$(_ssh_get_value "PermitRootLogin" "prohibit-password")
    [[ "$v" == "without-password" ]] && v="prohibit-password"
    echo "$v"
}

_ssh_kbd_on() {
    [[ "$(_ssh_get_value "UsePAM" "no")" == "yes" ]] || return 1
    [[ "$(_ssh_get_value "KbdInteractiveAuthentication" "no")" == "yes" || \
       "$(_ssh_get_value "ChallengeResponseAuthentication" "no")" == "yes" ]]
}

# Passwords can also be asked for through "keyboard-interactive" (PAM)
_ssh_password_login_on() {
    [[ "$(_ssh_get_value "PasswordAuthentication" "yes")" == "yes" ]] && return 0
    _ssh_kbd_on || return 1
    # Key + one-time code (2FA) is not a password login
    [[ "$(_ssh_get_value "AuthenticationMethods" "any")" != *publickey* ]]
}

_ssh_match_enables_password() {
    cat "$SSH_CONFIG_DIR"/*.conf "$SSH_CONFIG" 2>/dev/null | awk '
        tolower($1) == "match" { m = (tolower($2) != "all") }
        m && tolower($1) ~ /^passwordauthentication/ && tolower($0) ~ /yes/ { f = 1 }
        END { exit !f }'
}

_ssh_status_tag() {
    if [[ "$1" == "$2" ]]; then echo "${C_GREEN}${3}${C_RESET}"; else echo "${C_YELLOW}${4}${C_RESET}"; fi
}

# ── Who could still log in? ─────────────────────────────────

# Can this user log in with a key right now?  _ssh_key_ok <user>
# Judged with the settings that sshd uses for this user. When in doubt: no.
_ssh_key_ok() {
    local user="$1" home f file line tmp ok=1 uid m w good _SSH_USER="$1" _SSH_UT _SSH_UT_USER
    _ssh_load_user
    [[ "$(_ssh_get_values "PubkeyAuthentication")" == "yes" ]] || return 1
    _ssh_user_allowed "$user" && _ssh_account_open "$user" || return 1
    # A key must be enough, or a key plus a one-time code
    good=0
    for m in $(_ssh_get_value "AuthenticationMethods" "any"); do
        [[ "$m" == "any" ]] && { good=1; break; }
        [[ "$m" == *publickey* ]] || continue
        w=1; for f in ${m//,/ }; do [[ "$f" == publickey* ]] || { [[ "$f" == keyboard-interactive* ]] && _ssh_kbd_on; } || w=0; done
        [[ $w -eq 1 ]] && { good=1; break; }
    done
    [[ $good -eq 1 ]] || return 1
    home=$(getent passwd "$user" | cut -d: -f6); uid=$(id -u "$user" 2>/dev/null) || return 1
    [[ -d "$home" ]] || return 1

    tmp=$(mktemp) || return 1
    for f in $(_ssh_get_value "AuthorizedKeysFile" ".ssh/authorized_keys .ssh/authorized_keys2"); do
        file="${f//%h/$home}"; file="${file//%u/$user}"; file="${file//%U/$uid}"; file="${file//%%/%}"
        [[ "$file" == /* ]] || file="${home}/${file}"
        [[ -s "$file" ]] || continue
        _ssh_strict_modes_ok "$file" "$home" "$uid" || continue
        while IFS= read -r line || [[ -n "$line" ]]; do
            _ssh_key_line_ok "${line%$'\r'}" "$tmp" && { ok=0; break 2; }
        done < "$file"
    done
    rm -f "$tmp"
    return $ok
}

# Would sshd accept this line of authorized_keys from here, for a normal shell?
_ssh_key_line_ok() {
    local line="$1" tmp="$2" type opts until now list bits min
    [[ "$line" =~ ^(.*[[:space:]])?((ssh|ecdsa|sk)-[A-Za-z0-9@.-]+)[[:space:]]+AAAA ]] || return 1
    opts="${BASH_REMATCH[1],,}"; type="${BASH_REMATCH[2]}"
    [[ "$opts" =~ ^[[:space:]]*# ]] && return 1
    # Cloud images put a forced command ("please login as ubuntu") on root's key
    [[ "$opts" =~ (^|[,[:space:]])command= || "$opts" == *cert-authority* ]] && return 1
    if [[ "$opts" =~ from=\"([^\"]*)\" ]]; then _ssh_from_ok "${BASH_REMATCH[1]}" || return 1; fi
    if [[ "$opts" =~ expiry-time=\"([0-9]{8,14})(z?)\" ]]; then
        until="${BASH_REMATCH[1]}000000"; until="${until:0:14}"
        if [[ -n "${BASH_REMATCH[2]}" ]]; then now=$(date -u +%Y%m%d%H%M%S); else now=$(date +%Y%m%d%H%M%S); fi
        (( now < until )) || return 1
    fi
    printf '%s\n' "$line" > "$tmp"
    bits=$(ssh-keygen -l -f "$tmp" 2>/dev/null | awk 'NR == 1 { print $1 }') || return 1
    [[ "$bits" =~ ^[0-9]+$ ]] || return 1

    list=$(_ssh_get_value PubkeyAcceptedAlgorithms); [[ -n "$list" ]] || list=$(_ssh_get_value PubkeyAcceptedKeyTypes)
    case "$type" in
        ssh-dss) [[ ",${list}," == *",ssh-dss,"* ]] ;;
        ssh-rsa)
            min=$(_ssh_get_value RequiredRSASize); [[ -n "$min" ]] || min=$(_ssh_get_value RSAMinSize 1024)
            (( bits >= min )) && [[ -z "$list" || ",${list}," =~ ,(ssh-rsa|rsa-sha2-256|rsa-sha2-512), ]] ;;
        *) [[ -z "$list" || ",${list}," == *",${type},"* ]] ;;
    esac
}

# from="..." of a key: does the address of this session match?
_ssh_from_ok() {
    local ip pat hit=1
    ip=$(_admin_ips | head -n1)
    [[ -n "$ip" ]] || return 1
    set -f
    for pat in ${1//,/ }; do
        local neg=0; [[ "$pat" == !* ]] && { neg=1; pat="${pat#!}"; }
        if [[ "$pat" == */* ]]; then _ip_in_cidr "$ip" "$pat" 2>/dev/null || continue
        else [[ "$ip" == $pat ]] || continue; fi
        [[ $neg -eq 1 ]] && { hit=1; break; }
        hit=0
    done
    set +f
    return $hit
}

# Not expired, no forced password change, not locked for sshd, and gets a normal shell
_ssh_account_open() {
    local pw last max inactive expire today shell
    shell=$(getent passwd "$1" | cut -d: -f7)
    [[ -x "${shell:-/bin/sh}" ]] || return 1
    [[ "$(_ssh_get_value ForceCommand none)" == "none" && "$(_ssh_get_value ChrootDirectory none)" == "none" ]] || return 1
    IFS=: read -r _ pw last _ max _ inactive expire _ <<< "$(getent shadow "$1" 2>/dev/null)" || true
    today=$(( $(date +%s) / 86400 ))
    [[ "$expire" =~ ^[0-9]+$ ]] && (( expire <= today )) && return 1
    [[ "$last" == "0" ]] && return 1
    [[ "$last" =~ ^[0-9]+$ && "$max" =~ ^[0-9]+$ ]] && (( last + max < today )) && return 1
    [[ "$pw" == !* && "$(_ssh_get_value UsePAM no)" != "yes" ]] && return 1
    return 0
}
_ssh_has_password() {
    local pw; pw=$(getent shadow "$1" 2>/dev/null | cut -d: -f2)
    [[ -n "$pw" && ! "$pw" =~ ^[!*] ]]
}

# sshd ignores a key file when it, or a folder above it, is writable by others
_ssh_strict_modes_ok() {
    local path="$1" home="$2" uid="$3" owner mode
    [[ "$(_ssh_get_value "StrictModes" "yes")" == "yes" ]] || return 0
    path=$(readlink -f "$path") || return 1
    home=$(readlink -f "$home") || return 1
    while true; do
        read -r owner mode < <(stat -c '%u %a' "$path" 2>/dev/null) || return 1
        [[ "$owner" == "0" || "$owner" == "$uid" ]] || return 1
        (( (8#$mode & 8#022) == 0 )) || return 1
        [[ "$path" == "$home" || "$path" == "/" ]] && return 0
        path=$(dirname "$path")
    done
}

# AllowUsers / DenyUsers / AllowGroups / DenyGroups
_ssh_user_allowed() {
    local user="$1" groups p g hit
    groups=$(id -nG "$user" 2>/dev/null) || return 1
    for p in $(_ssh_get_values DenyUsers);  do [[ "$user" == ${p%%@*} ]] && return 1; done
    for p in $(_ssh_get_values DenyGroups); do for g in $groups; do [[ "$g" == $p ]] && return 1; done; done
    if [[ -n "$(_ssh_get_values AllowUsers)" ]]; then
        hit=1; for p in $(_ssh_get_values AllowUsers); do [[ "$user" == ${p%%@*} ]] && hit=0; done
        [[ $hit -eq 0 ]] || return 1
    fi
    if [[ -n "$(_ssh_get_values AllowGroups)" ]]; then
        hit=1; for p in $(_ssh_get_values AllowGroups); do for g in $groups; do [[ "$g" == $p ]] && hit=0; done; done
        [[ $hit -eq 0 ]] || return 1
    fi
    return 0
}

# Everything as root: without a password, or with the one that the account has
_ssh_can_sudo() {
    has_cmd sudo || return 1
    local out line re='\((ALL|root)[^)]*\) (([A-Z_]+: )*)ALL(,|$)'
    out=$(LC_ALL=C sudo -n -l -U "$1" 2>/dev/null) || return 1
    while IFS= read -r line; do
        [[ "$line" =~ $re ]] || continue
        [[ "${BASH_REMATCH[2]}" == *"NOPASSWD:"* ]] && return 0
        _ssh_has_password "$1" && return 0
    done <<< "$out"
    return 1
}

_ssh_login_users() {
    getent passwd | awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ && $7 != "" { print $1 }'
}

# Admins (root or full sudo) who can log in with a key
_ssh_admins_with_key() {
    local u root_login
    root_login=$(_ssh_get_root_login)
    while IFS= read -r u; do
        _ssh_key_ok "$u" || continue
        if [[ "$u" == "root" ]]; then
            [[ "$root_login" == "yes" || "$root_login" == "prohibit-password" ]] && echo "$u"
        else
            _ssh_can_sudo "$u" && echo "$u"
        fi
    done < <(_ssh_login_users)
    return 0
}

# Non-root users with full sudo who can log in at all.
# _SSH_ASSUME_KEYS=1: as if password logins were off already
_ssh_other_admins() {
    local u
    while IFS= read -r u; do
        [[ "$u" == "root" ]] && continue
        if ! _ssh_key_ok "$u"; then
            [[ "${_SSH_ASSUME_KEYS:-0}" -eq 0 ]] && _ssh_password_ok "$u" || continue
        fi
        _ssh_can_sudo "$u" && echo "$u"
    done < <(_ssh_login_users)
    return 0
}
_ssh_password_ok() {
    local _SSH_USER="$1" _SSH_UT _SSH_UT_USER m ok=1
    _ssh_load_user
    for m in $(_ssh_get_value "AuthenticationMethods" "any"); do
        [[ "$m" == "any" || "$m" == "password" || "$m" == keyboard-interactive* && "$m" != *,* ]] && ok=0
    done
    [[ $ok -eq 0 ]] && _ssh_password_login_on && _ssh_user_allowed "$1" && _ssh_account_open "$1" && _ssh_has_password "$1"
}

# Can this user log in, in any way?
_ssh_can_login() {
    if [[ "$1" == "root" ]]; then
        case "$(_SSH_USER=root; _ssh_get_root_login)" in
            yes) ;;
            prohibit-password) _ssh_key_ok root; return ;;
            *) return 1 ;;
        esac
    fi
    _ssh_key_ok "$1" || _ssh_password_ok "$1"
}
# You and all admins who can log in, one per line
_ssh_who_gets_in() {
    local u me; me=$(_ssh_login_user)
    while IFS= read -r u; do
        [[ "$u" == "$me" || "$u" == "root" ]] || _ssh_can_sudo "$u" || continue
        _ssh_can_login "$u" && echo "$u"
    done < <(_ssh_login_users)
    return 0
}

# The account the person logged in with (empty on a local console or from cron).
# In tmux and screen the parent is not sshd; there the environment has to do.
_ssh_login_user() {
    local pid=$$ ppid i user=""
    for (( i=0; i<20 && pid>1; i++ )); do
        ppid=$(awk '/^PPid:/ {print $2}' "/proc/${pid}/status" 2>/dev/null) || break
        [[ "$ppid" =~ ^[0-9]+$ ]] || break
        if [[ "$(cat "/proc/${ppid}/comm" 2>/dev/null)" == sshd* ]]; then
            user=$(tr '\0' '\n' < "/proc/${pid}/environ" 2>/dev/null | sed -n 's/^LOGNAME=//p' | head -n1) || true
            break
        fi
        pid=$ppid
    done
    [[ -n "$user" ]] || user="${SUDO_USER:-}"
    if [[ -z "$user" && -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}${TMUX:-}${STY:-}" ]]; then user="${LOGNAME:-$(id -un)}"; fi
    echo "$user"
}

_ssh_key_only_is_safe() {
    local me admins
    me=$(_ssh_login_user)
    admins=$(_ssh_admins_with_key | tr '\n' ' ')
    if [[ -z "$admins" ]]; then
        _SSH_WHY="no admin account has a working SSH key yet (add one with ssh-copy-id first)"
        return 1
    fi
    if [[ -n "$me" ]] && ! _ssh_key_ok "$me"; then
        _SSH_WHY="you are logged in as '${me}', and that account has no working SSH key"
        return 1
    fi
    return 0
}

_ssh_root_key_only_is_safe() {
    [[ -n "$(_ssh_key_ok root && echo y)" ]] && return 0
    if [[ "$(_ssh_login_user)" != "root" && -n "$(_ssh_other_admins)" ]]; then return 0; fi
    _SSH_WHY="root has no working SSH key"
    return 1
}

_ssh_root_off_is_safe() {
    if [[ -z "$(_ssh_other_admins)" ]]; then
        _SSH_WHY="there is no other user with sudo rights who can log in"
        return 1
    fi
    if [[ "$(_ssh_login_user)" == "root" ]]; then
        _SSH_WHY="you are logged in as root yourself"
        return 1
    fi
    return 0
}

# ── Changing settings ───────────────────────────────────────

_ssh_has_include() {
    # Only counts when it is read before anything else could end the global section
    awk 'tolower($1) == "match" { exit 1 }
         tolower($1) == "include" && $0 ~ /sshd_config\.d\/\*\.conf/ { f = 1; exit }
         END { exit !f }' "$SSH_CONFIG" 2>/dev/null
}

_ssh_test() {
    [[ -d /run/sshd ]] || mkdir -p -m 755 /run/sshd 2>/dev/null || true
    sshd -t 2>>"${FORTIFY_LOG}"
}

# Settings Fortify manages now, as "Key value" lines
_ssh_managed() {
    if [[ -f "$SSH_DROPIN" ]] && _ssh_has_include; then
        grep -vE '^[[:space:]]*(#|$)' "$SSH_DROPIN" || true
    else
        awk -v b="$SSH_BLOCK_BEGIN" -v e="$SSH_BLOCK_END" '$0 == e { on = 0 } on && !/^#/ && NF { print } $0 == b { on = 1 }' "$SSH_CONFIG"
    fi
}

# Write a complete list of managed settings (stdin)
_ssh_write_managed() {
    local new tmp
    new=$(cat)
    tmp=$(mktemp) || return 1
    if _ssh_has_include; then
        { echo "# Managed by Fortify — sshd uses the first value it finds, so this file wins"; printf '%s\n' "$new"; } > "$tmp"
        chmod 600 "$tmp"
        replace_file "$tmp" "$SSH_DROPIN"
    else
        {
            echo "$SSH_BLOCK_BEGIN"; printf '%s\n' "$new"; echo "$SSH_BLOCK_END"
            awk -v b="$SSH_BLOCK_BEGIN" -v e="$SSH_BLOCK_END" '$0 == b { skip = 1 } !skip { print } $0 == e { skip = 0 }' "$SSH_CONFIG"
        } > "$tmp"
        replace_file "$tmp" "$SSH_CONFIG"
    fi
}

# Comment out a setting everywhere outside our own block (global section only)
_ssh_comment_out() {
    local key="${1,,}" f tmp
    for f in "$SSH_CONFIG" "$SSH_CONFIG_DIR"/*.conf; do
        [[ -f "$f" && "$f" != "$SSH_DROPIN" ]] || continue
        tmp=$(mktemp) || return 1
        awk -v k="$key" -v b="$SSH_BLOCK_BEGIN" -v e="$SSH_BLOCK_END" '
            $0 == b { own = 1 } $0 == e { own = 0 }
            { line = $0; sub(/^[[:space:]]+/, "", line); split(line, a, /[[:space:]=]+/) }
            tolower(a[1]) == "match" { m = 1 }
            !own && !m && tolower(a[1]) == k { print "#" $0 "   # disabled by Fortify"; next }
            { print }' "$f" > "$tmp"
        if cmp -s "$tmp" "$f"; then rm -f "$tmp"; else replace_file "$tmp" "$f" || return 1; fi
    done
}

# The contents, also when the config is a symlink
_ssh_snapshot() {
    _SSH_SNAP=$(mktemp -d) || return 1
    cp -pL "$SSH_CONFIG" "$_SSH_SNAP/main" && [[ -s "$_SSH_SNAP/main" ]] || return 1
    if [[ -d "$SSH_CONFIG_DIR" ]]; then cp -rpL "$SSH_CONFIG_DIR" "$_SSH_SNAP/d" || return 1; fi
}
_ssh_rollback() {
    local f rc=0
    if [[ ! -s "$_SSH_SNAP/main" ]]; then msg_err "The saved SSH config is missing — restore a backup: fortify --list-backups"; return 1; fi
    _ssh_put_back "$_SSH_SNAP/main" "$SSH_CONFIG" || rc=1
    if [[ -d "$_SSH_SNAP/d" ]]; then
        [[ -e "$_SSH_SNAP/d/${SSH_DROPIN##*/}" ]] || rm -f "$SSH_DROPIN"
        for f in "$_SSH_SNAP"/d/*; do
            if [[ -f "$f" ]]; then _ssh_put_back "$f" "${SSH_CONFIG_DIR}/${f##*/}" || rc=1; fi
        done
    fi
    _ssh_forget
    if [[ $rc -ne 0 ]] || ! _ssh_test; then
        msg_err "The old SSH config could not be put back completely. It is saved in ${_SSH_SNAP} — fix this before you log out!"
        return 1
    fi
    rm -rf "$_SSH_SNAP"
    log_warn "SSH: change rolled back"
}
_ssh_put_back() { # <saved copy> <file>
    local tmp
    cmp -s "$1" "$2" && return 0
    tmp=$(mktemp) && cp -p "$1" "$tmp" && replace_file "$tmp" "$2"
}

# Put settings in place and prove that sshd accepts and uses them. Does not reload.
# _ssh_stage "Key value"...   (leaves a snapshot for _ssh_rollback)
_ssh_stage() {
    local kv key val managed got
    _ssh_snapshot || { msg_err "Could not save the current SSH config"; return 1; }
    managed=$(_ssh_managed)
    for kv in "$@"; do
        key="${kv%% *}"
        managed=$(awk -v k="${key,,}" 'tolower($1) != k' <<< "$managed")
        managed+=$'\n'"$kv"
    done
    managed=$(awk 'NF' <<< "$managed")
    _ssh_write_managed <<< "$managed" || { _ssh_rollback; msg_err "Could not write the SSH config"; return 1; }
    # "Port" is the one setting that adds up instead of first-wins
    for kv in "$@"; do
        [[ "${kv%% *}" == "Port" ]] && { _ssh_comment_out Port || true; }
    done

    _ssh_forget
    if ! _ssh_test; then
        msg_err "sshd rejects the new settings — nothing was changed (details in ${FORTIFY_LOG})"
        _ssh_rollback; return 1
    fi
    for kv in "$@"; do
        key="${kv%% *}"; val="${kv#* }"
        [[ "$val" == -* ]] && continue      # "remove from the default list" values, checked below
        got=$(_ssh_get_values "$key")
        [[ "$key" == "PermitRootLogin" ]] && got=$(_ssh_get_root_login)
        if [[ "${got,,}" != "${val,,}" ]]; then
            # Something in front of our settings wins (a line above the Include)
            _ssh_comment_out "$key"
            _ssh_forget
            got=$(_ssh_get_values "$key")
            [[ "$key" == "PermitRootLogin" ]] && got=$(_ssh_get_root_login)
        fi
        if [[ "${got,,}" != "${val,,}" ]]; then
            msg_err "SSH setting ${key} did not take effect (sshd still uses '${got//$'\n'/, }') — nothing was changed"
            _ssh_rollback; return 1
        fi
    done
    [[ " $* " == *" -"* ]] || return 0
    local left=()
    _ssh_algo_settings left
    for kv in "$@"; do
        for got in "${left[@]}"; do
            [[ "${kv%% *}" == "${got%% *}" && "${kv#* }" == -* ]] || continue
            msg_err "sshd still offers weak algorithms (${kv%% *}) — nothing was changed"
            _ssh_rollback; return 1
        done
    done
}

# Backup + stage + reload: _ssh_change "success message" "Key value"...
_ssh_change() {
    local done_msg="$1"; shift
    if dry_run_guard "set in sshd: $(printf '%s; ' "$@")"; then return 0; fi
    _ssh_can_change || return 1
    local before after me port answers=()
    me=$(_ssh_login_user); before=$(_ssh_who_gets_in)
    for port in $(_ssh_get_ports); do _ssh_answers_on "$port" && answers+=("$port"); done
    _ssh_backup || return 1
    tui_critical_begin
    if ! _ssh_stage "$@"; then tui_critical_end; return 1; fi
    # Whatever the setting was: ask sshd again who gets in now
    if [[ "${_SSH_FORCE:-0}" -eq 0 && -n "$before" ]]; then
        after=$(_ssh_who_gets_in)
        if [[ -z "$after" ]] || { [[ -n "$me" ]] && grep -qxF -- "$me" <<< "$before" && ! grep -qxF -- "$me" <<< "$after"; }; then
            _ssh_rollback; tui_critical_end
            msg_err "With this change $([[ -z "$after" ]] && echo "no admin" || echo "your account '${me}'") could log in any more — nothing was changed"
            return 1
        fi
    fi
    if ! _ssh_reload || ! _ssh_still_answers "${answers[@]}"; then
        _ssh_rollback; _ssh_reload && _ssh_still_answers "${answers[@]}" || _ssh_restart || true
        tui_critical_end
        msg_err "sshd did not accept the reload — the old config is back"
        return 1
    fi
    rm -rf "$_SSH_SNAP"
    tui_critical_end
    log_security "ssh_config" "ssh" "$(printf '%s; ' "$@")"
    msg_ok "$done_msg"
}

_ssh_unit() {
    local u
    for u in ssh sshd; do
        systemctl cat "${u}.service" &>/dev/null && { echo "$u"; return 0; }
    done
    echo sshd
}

# Load the new config. Existing sessions stay open.
_ssh_reload() {
    _ssh_test || return 1
    case "$INIT_SYSTEM" in
        systemd)
            local unit; unit=$(_ssh_unit)
            # Socket-activated and idle: the next connection reads the new config anyway
            systemctl is-active --quiet "$unit" || { systemctl is-active --quiet ssh.socket 2>/dev/null && return 0; }
            # reload, not restart: quick restarts in a row hit systemd's start limit
            systemctl reload "$unit" 2>/dev/null || { systemctl reset-failed "$unit" 2>/dev/null; systemctl restart "$unit" 2>/dev/null; }
            ;;
        openrc) rc-service sshd reload &>/dev/null || rc-service sshd restart &>/dev/null ;;
        *)  local pid; pid=$(cat /run/sshd.pid 2>/dev/null || pgrep -o -x sshd) && kill -HUP "$pid" ;;
    esac
}

# Full restart, needed to listen on another port
_ssh_restart() {
    case "$INIT_SYSTEM" in
        systemd)
            local unit; unit=$(_ssh_unit)
            systemctl daemon-reload 2>/dev/null
            systemctl reset-failed "$unit" ssh.socket 2>/dev/null
            if systemctl is-active --quiet ssh.socket 2>/dev/null || systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
                # systemd holds the port (Ubuntu 22.10+); the service must let go of it first
                systemctl stop "$unit" 2>/dev/null
                systemctl restart ssh.socket
            else
                systemctl restart "$unit"
            fi
            ;;
        *) _ssh_reload ;;
    esac
}

# Does an SSH server answer on this port, on every address where something listens?
# (Another program can hold the port for IPv4 while sshd only got IPv6.)
_ssh_answers_on() {
    local port="$1" i addr line ok
    for i in 1 2 3 4 5 6 7 8 9 10; do
        ok=1
        for addr in $(list_listeners | awk -v p="$port" '$1 == "tcp" && $3 == p { print $2 }'); do
            addr="${addr#[}"; addr="${addr%]}"; addr="${addr%%%*}"
            case "$addr" in 0.0.0.0|"*") addr=127.0.0.1 ;; ::) addr=::1; [[ -s /proc/net/if_inet6 ]] || addr=127.0.0.1 ;; esac
            line=$({ exec 3<>"/dev/tcp/${addr}/${port}" && IFS= read -r -t 3 line <&3 && echo "$line"; } 2>/dev/null) || true
            if [[ "$line" == SSH-* ]]; then ok=0; else ok=1; break; fi
        done
        [[ $ok -eq 0 ]] && return 0
        sleep 0.5
    done
    return 1
}

# After a reload sshd closes its ports for a moment: wait until they are open again
_ssh_still_answers() {
    local port
    sleep 0.2
    for port in "$@"; do _ssh_answers_on "$port" || return 1; done
}

# ── Actions ─────────────────────────────────────────────────

# Fill an array with the settings that switch off every kind of password login
_ssh_password_off_settings() {
    local -n _out="$1"
    local u
    [[ "$(_ssh_get_value PasswordAuthentication yes)" == "no" ]] || _out+=("PasswordAuthentication no")
    [[ "$(_ssh_get_value AuthenticationMethods any)" == *keyboard-interactive* ]] && return 0   # 2FA codes
    while IFS= read -r u; do
        [[ "$(_SSH_USER="$u"; _ssh_get_value AuthenticationMethods any)" == *publickey*keyboard-interactive* ]] || continue
        # A Match block wins over this, so that user keeps both steps and everybody else needs a key
        msg_info "keyboard-interactive stays on: '${u}' needs it for the second factor. All other users need a key"
        [[ "$(_ssh_get_value AuthenticationMethods any)" == "publickey" ]] || _out+=("AuthenticationMethods publickey")
        return 0
    done < <(_ssh_login_users)
    # Renamed in OpenSSH 8.7; use the name this sshd reports
    if [[ -n "$(_ssh_get_values KbdInteractiveAuthentication)" ]] && ! _ssh_effective | grep -q '^challengeresponseauthentication'; then
        _out+=("KbdInteractiveAuthentication no")
    else
        _out+=("ChallengeResponseAuthentication no")
    fi
}

_ssh_disable_password_auth() {
    _ssh_forget
    if ! _ssh_password_login_on; then msg_ok "Password authentication is already disabled"; tui_pause; return; fi
    if ! _ssh_key_only_is_safe; then
        tui_alert "warn" "This could lock you out" "Reason: ${_SSH_WHY}."
        if ! tui_confirm "Continue anyway? (DANGEROUS)"; then return; fi
        local _SSH_FORCE=1
    fi
    tui_confirm "Allow logins with an SSH key only?" || return 0
    local changes=()
    _ssh_password_off_settings changes
    if [[ ${#changes[@]} -eq 0 ]]; then tui_pause; return 0; fi
    if _ssh_change "Password authentication disabled" "${changes[@]}"; then
        _ssh_match_enables_password && msg_warn "A Match block in your SSH config still allows passwords for some users"
        msg_info "Test it: open a second terminal and log in before you close this one"
    fi
    tui_pause
}

_ssh_disable_root_login() {
    _ssh_forget
    local now; now=$(_ssh_get_root_login)
    if [[ "$now" == "no" ]]; then msg_ok "Root login is already disabled"
    elif _ssh_root_off_is_safe; then
        _ssh_change "Root login disabled — log in as: $(_ssh_other_admins | tr '\n' ' ')" "PermitRootLogin no"
    else
        msg_warn "Root login is not switched off completely: ${_SSH_WHY}"
        if [[ "$now" == "forced-commands-only" ]]; then msg_info "Root can only run the commands that are set for its keys"
        elif [[ "$now" == "prohibit-password" ]]; then msg_info "Root can already log in with an SSH key only"
        elif _ssh_root_key_only_is_safe; then
            _ssh_change "Root can now log in with an SSH key only" "PermitRootLogin prohibit-password"
        else
            msg_warn "Nothing changed: ${_SSH_WHY}. Add a key with ssh-copy-id first"
        fi
    fi
    tui_pause
}

# Weak algorithms, as patterns
_ssh_weak_algorithms=(
    "Ciphers *-cbc,arcfour*"
    "MACs *md5*,*ripemd*,hmac-sha1*,umac-64*"
    "KexAlgorithms *-sha1"
    "HostKeyAlgorithms ssh-rsa,ssh-rsa-cert-v01@openssh.com,ssh-dss*"
)
# Fill an array with the settings that take the weak ones out. Never adds an algorithm:
#   * sshd uses its own defaults → "-pattern", so that a later version can bring new ones
#   * somebody made a choice (admin, crypto policy of RHEL) → that list without the weak ones
_ssh_algo_settings() {
    local -n _aout="$1"
    local kv key weak now default algo pat keep bad
    default=$(sshd -T -f /dev/null 2>/dev/null || true)
    _ssh_read_opts
    for kv in "${_ssh_weak_algorithms[@]}"; do
        key="${kv%% *}"; weak="${kv#* }"
        now=$(_ssh_get_value "$key"); keep=""; bad=0
        set -f
        for algo in ${now//,/ }; do
            for pat in ${weak//,/ }; do
                [[ "$algo" == $pat ]] && { bad=1; continue 2; }
            done
            keep+="${keep:+,}${algo}"
        done
        set +f
        [[ $bad -eq 1 ]] || continue
        if [[ " ${_SSH_OPTS[*]}" == *"o${key}="* || " ${_SSH_OPTS[*]}" == *" ${key}="* ]]; then
            _SSH_WHY="the crypto policy of this system sets them when sshd starts (see: update-crypto-policies)"
            continue
        fi
        # Only weak ones in the list: back to the defaults of sshd, without the weak ones
        if [[ -z "$keep" || "$now" == "$(awk -v k="${key,,}" '$1 == k { print $2 }' <<< "$default")" ]]; then _aout+=("${key} -${weak}")
        else _aout+=("${key} ${keep}"); fi
    done
}
_ssh_harden_ciphers() {
    local changes=()
    _ssh_forget; _SSH_WHY=""
    _ssh_algo_settings changes
    if [[ ${#changes[@]} -gt 0 ]]; then _ssh_change "Weak ciphers, MACs and key exchange methods removed" "${changes[@]}" || return 1
    elif [[ -z "$_SSH_WHY" ]]; then msg_ok "sshd offers no weak algorithms"; fi
    if [[ -n "$_SSH_WHY" ]]; then msg_warn "Weak algorithms stay on: ${_SSH_WHY}"; fi
}

_ssh_change_port() {
    _ssh_forget
    local current new_port used
    current=$(_ssh_get_port)
    new_port=$(tui_prompt "New SSH port" "$current")
    if ! is_valid_port "$new_port"; then msg_err "Invalid port number"; tui_pause; return 1; fi
    if [[ "$(_ssh_get_ports)" == "$new_port" ]]; then msg_info "Port unchanged"; tui_pause; return 0; fi
    if ! _ssh_set_port "$new_port"; then tui_pause; return 1; fi
    msg_warn "Do NOT close this session yet. Open a second terminal and run:"
    echo -e "      ${C_BOLD}ssh -p ${new_port} <user>@<this server>${C_RESET}"
    msg_info "If your provider has its own firewall, open TCP ${new_port} there too"
    tui_critical_begin
    if is_dry_run || tui_confirm_timeout "Did the new login work? Without a yes the old port comes back" 180; then
        _ssh_commit_port
        msg_done "SSH port changed to ${new_port}"
    else
        _ssh_revert_port
        msg_warn "SSH is back on port ${current}"
    fi
    tui_critical_end
    tui_pause
}

# Move sshd to another port; leaves the snapshot for _ssh_commit_port / _ssh_revert_port
_ssh_set_port() {
    local port="$1" used
    used=$(list_listeners | awk -v p="$port" '$1 == "tcp" && $3 == p && $4 != "sshd" { print $4; exit }')
    if [[ -n "$used" ]] && ! _ssh_get_ports | grep -qx "$port"; then
        msg_err "Port ${port} is already used by ${used}"; return 1
    fi
    if _ssh_get_values ListenAddress | grep -qvE ":($(_ssh_get_ports | paste -sd'|'))\$"; then
        msg_err "Your SSH config sets ports in ListenAddress lines — change them there"; return 1
    fi
    dry_run_guard "move SSH to port ${port} and open it in the firewall" && return 0
    _ssh_can_change || return 1
    _ssh_backup || return 1

    # Open the way before sshd moves
    _fw_open_host_firewall "$port" tcp || { msg_err "Could not open port ${port} in ufw/firewalld — SSH port not changed"; return 1; }
    if has_cmd getenforce && [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]]; then
        ensure_pkg semanage policycoreutils-python-utils && \
            { semanage port -a -t ssh_port_t -p tcp "$port" 2>/dev/null || semanage port -m -t ssh_port_t -p tcp "$port" 2>/dev/null; } || {
            msg_err "SELinux would not let sshd use port ${port} — SSH port not changed"; return 1; }
    fi

    tui_critical_begin
    if ! _ssh_stage "Port ${port}"; then tui_critical_end; return 1; fi
    _ssh_restart
    if ! _ssh_answers_on "$port"; then
        msg_err "sshd does not answer on port ${port} — going back"
        _ssh_revert_port; tui_critical_end; return 1
    fi
    fw_init_chains && fw_save || true
    tui_critical_end
    return 0
}

_ssh_revert_port() {
    is_dry_run && return 0
    _ssh_rollback
    _ssh_restart
    _ssh_answers_on "$(_ssh_get_port)" || msg_err "sshd is not answering! Keep this session open and check: systemctl status ssh"
    fw_refresh_ssh_access && fw_save || true
}

_ssh_commit_port() {
    is_dry_run && return 0
    rm -rf "$_SSH_SNAP"
    fw_refresh_ssh_access && fw_save || true
    # The jail must ban on the new port
    if [[ -f "$SSH_JAIL" ]] || _ssh_has_fail2ban; then _ssh_setup_fail2ban || true; fi
    log_security "ssh_port" "ssh" "$(_ssh_get_port)"
}

_ssh_view_config() {
    msg_header "Current SSH Configuration"
    msg_info "What sshd is really using (sshd -T):"
    _ssh_effective | grep -E '^(port|listenaddress|permitrootlogin|passwordauthentication|pubkeyauthentication|kbdinteractiveauthentication|challengeresponseauthentication|maxauthtries|x11forwarding|allowusers|allowgroups|authenticationmethods|clientaliveinterval|clientalivecountmax|usepam|authorizedkeysfile) ' | sed 's/^/  /'
    msg_info "Managed by Fortify:"
    _ssh_managed | sed 's/^/  /'
    tui_pause
}

# ── fail2ban ────────────────────────────────────────────────

_ssh_has_fail2ban() {
    has_cmd fail2ban-client && fail2ban-client status sshd &>/dev/null
}

# The jail bans on fixed ports: are those the ports sshd uses?
_ssh_jail_ports_ok() {
    local ports p conf
    ports=$(_ssh_get_ports)
    if [[ -f "$SSH_JAIL" ]]; then conf=$(sed -n 's/^port *= *//p' "$SSH_JAIL")
    elif [[ "$ports" == "22" ]]; then return 0
    else conf=$({ fail2ban-client get sshd action 2>/dev/null || true; } | tail -n1 | tr -d ' '); conf=$({ fail2ban-client get sshd action "${conf##*,}" port 2>/dev/null || true; } | tail -n1); fi
    conf=",${conf//[[:space:]]/},"; conf="${conf//,ssh,/,22,}"
    [[ "$conf" == *",0:65535,"* || "$conf" == *",all,"* ]] && return 0
    for p in $ports; do [[ "$conf" == *",${p},"* ]] || return 1; done
}

_ssh_fail2ban_status() {
    if _ssh_has_fail2ban; then echo "${C_GREEN}active${C_RESET}"
    elif has_cmd fail2ban-client; then echo "${C_YELLOW}installed, SSH not guarded${C_RESET}"
    else echo "${C_RED}not installed${C_RESET}"; fi
}

_ssh_write_jail() {
    cat > "$SSH_JAIL" <<EOF
# Managed by Fortify
[sshd]
enabled  = true
port     = $(_ssh_get_ports | paste -sd,)
maxretry = 5
findtime = 600
bantime  = 3600
${1}
EOF
}

_ssh_setup_fail2ban() {
    dry_run_guard "install and configure fail2ban for SSH" && return 0
    if ! has_cmd fail2ban-client; then
        # RHEL family: fail2ban lives in EPEL
        if [[ "$OS_FAMILY" == "rhel" && "$OS_ID" != "fedora" ]]; then
            "$PKG_MANAGER" install -y -q epel-release &>/dev/null || true
        fi
        ensure_pkg fail2ban-client fail2ban || { msg_err "Could not install fail2ban"; return 1; }
    fi
    mkdir -p "${SSH_JAIL%/*}" || return 1
    _ssh_forget

    # Newer distros log to the journal only; a missing log file stops fail2ban completely
    local tries=() t log i
    for log in /var/log/auth.log /var/log/secure; do
        [[ -s "$log" ]] && tries+=("backend  = auto"$'\n'"logpath  = ${log}")
    done
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then
        if [[ ${#tries[@]} -eq 0 && "$PKG_MANAGER" == "apt" ]] && ! python3 -c 'import systemd.journal' 2>/dev/null; then
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-systemd &>/dev/null || true
        fi
        tries+=("backend  = systemd")
    fi

    for t in "${tries[@]}"; do
        _ssh_write_jail "$t" || { msg_err "Cannot write ${SSH_JAIL}"; return 1; }
        service_enable fail2ban || true
        if [[ "$INIT_SYSTEM" == "systemd" ]]; then systemctl reset-failed fail2ban 2>/dev/null || true; fi
        service_restart fail2ban &>/dev/null || continue
        for i in 1 2 3 4 5 6 7 8 9 10; do
            if _ssh_has_fail2ban; then
                msg_ok "fail2ban guards SSH on port $(_ssh_get_ports | paste -sd,)"
                log_info "fail2ban configured for SSH"
                return 0
            fi
            sleep 0.5
        done
    done
    rm -f "$SSH_JAIL"
    service_restart fail2ban &>/dev/null || true
    msg_err "fail2ban does not start with the SSH jail — see: journalctl -u fail2ban"
    return 1
}

# ── Apply everything ────────────────────────────────────────

_ssh_apply_all() {
    if ! tui_confirm "Apply all recommended SSH hardening settings?"; then return; fi
    _ssh_forget
    local _SSH_ASSUME_KEYS=0 changes=("X11Forwarding no" "ClientAliveInterval 300" "ClientAliveCountMax 2")
    _SSH_WHY=""; _ssh_algo_settings changes
    [[ -z "$_SSH_WHY" ]] || msg_info "Algorithms are not changed: ${_SSH_WHY}"

    if _ssh_password_login_on; then
        if _ssh_key_only_is_safe; then _ssh_password_off_settings changes; _SSH_ASSUME_KEYS=1
        else msg_warn "Password login stays on: ${_SSH_WHY}"; fi
    fi
    if [[ "$(_ssh_get_root_login)" == "yes" ]]; then
        if _ssh_root_key_only_is_safe; then changes+=("PermitRootLogin prohibit-password")
        else msg_warn "Root password login stays on: ${_SSH_WHY}"; fi
    fi
    [[ "$(_ssh_get_value MaxAuthTries 6)" -gt 6 ]] && changes+=("MaxAuthTries 6")

    local rc=0
    _ssh_change "SSH hardening applied" "${changes[@]}" || rc=1
    _ssh_setup_fail2ban || rc=1
    [[ $rc -eq 0 ]] || msg_warn "Not everything could be applied — see the messages above"
    tui_pause
}
