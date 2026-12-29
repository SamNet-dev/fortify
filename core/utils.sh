#!/usr/bin/env bash
# Fortify — core/utils.sh
# Colors, logging, OS detection, privilege checks, validators

# ── Strict mode ──────────────────────────────────────────────
set -euo pipefail

# ── Color & formatting ──────────────────────────────────────
if [[ -t 1 ]] && [[ "${TERM:-dumb}" != "dumb" ]] && [[ -z "${NO_COLOR:-}" ]] && [[ -z "${FORTIFY_NO_COLOR:-}" ]]; then
    readonly C_RESET='\033[0m'
    readonly C_BOLD='\033[1m'
    readonly C_DIM='\033[2m'
    readonly C_ITALIC='\033[3m'
    readonly C_UNDERLINE='\033[4m'

    readonly C_RED='\033[0;31m'
    readonly C_GREEN='\033[0;32m'
    readonly C_YELLOW='\033[0;33m'
    readonly C_BLUE='\033[0;34m'
    readonly C_MAGENTA='\033[0;35m'
    readonly C_CYAN='\033[0;36m'
    readonly C_WHITE='\033[0;37m'

    readonly C_BRED='\033[1;31m'
    readonly C_BGREEN='\033[1;32m'
    readonly C_BYELLOW='\033[1;33m'
    readonly C_BBLUE='\033[1;34m'
    readonly C_BMAGENTA='\033[1;35m'
    readonly C_BCYAN='\033[1;36m'
    readonly C_BWHITE='\033[1;37m'

    # Background colors
    readonly C_BG_RED='\033[41m'
    readonly C_BG_GREEN='\033[42m'
    readonly C_BG_YELLOW='\033[43m'
    readonly C_BG_BLUE='\033[44m'
else
    readonly C_RESET='' C_BOLD='' C_DIM='' C_ITALIC='' C_UNDERLINE=''
    readonly C_RED='' C_GREEN='' C_YELLOW='' C_BLUE='' C_MAGENTA='' C_CYAN='' C_WHITE=''
    readonly C_BRED='' C_BGREEN='' C_BYELLOW='' C_BBLUE='' C_BMAGENTA='' C_BCYAN='' C_BWHITE=''
    readonly C_BG_RED='' C_BG_GREEN='' C_BG_YELLOW='' C_BG_BLUE=''
fi

# ── Unicode symbols ─────────────────────────────────────────
readonly SYM_CHECK="✓"
readonly SYM_CROSS="✗"
readonly SYM_WARN="⚠"
readonly SYM_ARROW="→"
readonly SYM_BULLET="•"
readonly SYM_SHIELD="⚡"
readonly SYM_LOCK="🔒"
readonly SYM_FIRE="🔥"

# ── Globals ─────────────────────────────────────────────────
FORTIFY_VERSION="1.0"
FORTIFY_DIR="${FORTIFY_DIR:-/opt/fortify}"
FORTIFY_LOG="${FORTIFY_LOG:-/var/log/fortify.log}"
FORTIFY_BACKUP_DIR="/var/lib/fortify/backups"
FORTIFY_SYSCTL_FILE="/etc/sysctl.d/99-zz-fortify.conf"   # sorts after 99-sysctl.conf
FORTIFY_DRY_RUN="${FORTIFY_DRY_RUN:-0}"

# ── Tunable constants ──────────────────────────────────────
readonly FORTIFY_MAX_BACKUPS=10
readonly FORTIFY_NOTIFY_RETRIES=3
readonly FORTIFY_NOTIFY_RETRY_DELAY=2
readonly FORTIFY_CURL_TIMEOUT=10
readonly FORTIFY_GEODAT_MIN_SIZE=1000000
# Addresses that proxy users must not reach through this server
readonly PRIVATE_NETS="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 ::/128 ::1/128 fc00::/7 fe80::/10"
readonly FORTIFY_SYN_RATE="30/second"
readonly FORTIFY_SYN_BURST=200   # one page load through a proxy can open 100+ connections

# ── Logging ─────────────────────────────────────────────────
_log() {
    local level="$1"; shift
    local msg="$*"
    msg="${msg//$'\n'/ }"   # one event = one line (no forged log entries)
    # Use bash builtin printf %(...)T to avoid forking date (bash 4.2+)
    { printf '%(%Y-%m-%d %H:%M:%S)T [%s] %s\n' -1 "$level" "$msg" >> "${FORTIFY_LOG}"; } 2>/dev/null || true
}

log_info()  { _log "INFO"  "$@"; }
log_warn()  { _log "WARN"  "$@"; }
log_error() { _log "ERROR" "$@"; }
log_debug() { [[ "${FORTIFY_DEBUG:-0}" == "1" ]] && _log "DEBUG" "$@" || true; }

# Structured security audit log (module, action, target, detail)
log_security() {
    local action="$1" module="${2:-system}" target="${3:-}" detail="${4:-}"
    _log "SECURITY" "module=${module} action=${action} target=${target} detail=${detail}"
}

# ── Dry-run guard ──────────────────────────────────────────
# Returns 0 (true) if dry-run mode is active, meaning caller should skip the action.
# Usage: dry_run_guard "description of action" && return 0
dry_run_guard() {
    if is_dry_run; then
        msg_info "[DRY-RUN] Would: $1"
        log_info "[DRY-RUN] $1"
        return 0
    fi
    return 1
}

is_dry_run() { [[ "${FORTIFY_DRY_RUN:-0}" == "1" ]]; }

# Report a completed change. In dry-run mode nothing was changed, so say that instead.
msg_done() {
    if is_dry_run; then
        msg_info "[DRY-RUN] Would report: ${*}"
    else
        msg_ok "$@"
    fi
}

# ── Print helpers (to terminal) ─────────────────────────────
msg()      { echo -e "${C_WHITE}${*}${C_RESET}"; }
msg_ok()   { echo -e " ${C_GREEN}${SYM_CHECK}${C_RESET} ${*}"; }
msg_warn() { echo -e " ${C_YELLOW}${SYM_WARN}${C_RESET} ${*}" >&2; }
msg_err()  { echo -e " ${C_RED}${SYM_CROSS}${C_RESET} ${*}" >&2; }
msg_info() { echo -e " ${C_CYAN}${SYM_ARROW}${C_RESET} ${*}"; }

# Bold section header
msg_header() {
    local _title="$*" _hdr_line="" _i
    echo ""
    echo -e "${C_BOLD}${C_CYAN}  ${_title}${C_RESET}"
    for (( _i=0; _i<${#_title}; _i++ )); do _hdr_line+="─"; done
    echo -e "${C_DIM}  ${_hdr_line}${C_RESET}"
}

# ── OS Detection ────────────────────────────────────────────
detect_os() {
    OS_ID="unknown"
    OS_VERSION=""
    OS_FAMILY="unknown"
    INIT_SYSTEM="unknown"
    PKG_MANAGER="unknown"

    if [[ -f /etc/os-release ]]; then
        # Parse key=value safely without sourcing (avoids arbitrary code execution)
        OS_ID=$(grep -m1 '^ID=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d "\"'" || true)
        OS_ID="${OS_ID:-unknown}"
        OS_VERSION=$(grep -m1 '^VERSION_ID=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d "\"'" || true)
    elif [[ -f /etc/redhat-release ]]; then
        OS_ID="centos"
        OS_VERSION=$(grep -oE '[0-9]+' /etc/redhat-release | head -1)
    fi

    # Determine family
    case "${OS_ID}" in
        ubuntu|debian|linuxmint|pop|kali)
            OS_FAMILY="debian"
            PKG_MANAGER="apt"
            ;;
        centos|rhel|rocky|almalinux|fedora|ol)
            OS_FAMILY="rhel"
            if command -v dnf &>/dev/null; then
                PKG_MANAGER="dnf"
            else
                PKG_MANAGER="yum"
            fi
            ;;
        alpine)
            OS_FAMILY="alpine"
            PKG_MANAGER="apk"
            ;;
        arch|manjaro)
            OS_FAMILY="arch"
            PKG_MANAGER="pacman"
            ;;
    esac

    # Detect init system (most specific first)
    if command -v systemctl &>/dev/null && [[ -d /run/systemd/system ]]; then
        INIT_SYSTEM="systemd"
    elif command -v rc-service &>/dev/null && [[ -d /etc/runlevels ]]; then
        INIT_SYSTEM="openrc"
    elif [[ -d /etc/init.d ]] && [[ ! -d /run/systemd/system ]]; then
        INIT_SYSTEM="sysvinit"
    fi

    export OS_ID OS_VERSION OS_FAMILY INIT_SYSTEM PKG_MANAGER
}

# ── Privilege check ─────────────────────────────────────────
require_root() {
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        msg_err "Fortify must be run as root."
        msg_info "Try: ${C_BOLD}sudo fortify${C_RESET}"
        exit 1
    fi
}

# ── Dependency check ────────────────────────────────────────
check_bash_version() {
    local major="${BASH_VERSINFO[0]:-0}"
    local minor="${BASH_VERSINFO[1]:-0}"
    if [[ $major -lt 4 || ( $major -eq 4 && $minor -lt 4 ) ]]; then
        msg_err "Bash 4.4+ required (found ${BASH_VERSION})."
        exit 1
    fi
}

# Check if a command exists
has_cmd() {
    command -v "$1" &>/dev/null
}

# Host name without depending on the `hostname` package
_hostname() {
    hostname 2>/dev/null || uname -n 2>/dev/null || echo "unknown"
}

# Best-effort public IPv4 of this server (for display only)
_server_ip() {
    local ip=""
    has_cmd curl && ip=$(curl -s4 --max-time 5 https://ifconfig.me/ip 2>/dev/null) || true
    is_valid_ip "$ip" || ip=$({ ip -4 route get 1.1.1.1 2>/dev/null || true; } | sed -n 's/.* src \([0-9.]*\).*/\1/p')
    is_valid_ip "$ip" || ip="<server-ip>"
    echo "$ip"
}

# ── Portable tool wrappers (fallbacks for minimal systems) ──

# Human-readable byte sizes (no numfmt dependency)
_human_bytes() {
    local bytes="$1"
    if has_cmd numfmt; then
        numfmt --to=iec "$bytes" 2>/dev/null && return
    fi
    # Pure bash fallback
    if (( bytes >= 1073741824 )); then
        printf '%d.%dG' $((bytes/1073741824)) $(((bytes%1073741824)*10/1073741824))
    elif (( bytes >= 1048576 )); then
        printf '%d.%dM' $((bytes/1048576)) $(((bytes%1048576)*10/1048576))
    elif (( bytes >= 1024 )); then
        printf '%d.%dK' $((bytes/1024)) $(((bytes%1024)*10/1024))
    else
        printf '%d B' "$bytes"
    fi
}

# Portable pgrep -x (exact process name match)
_pgrep_x() {
    local name="$1"
    if has_cmd pgrep; then
        pgrep -x "$name" 2>/dev/null
    else
        ps -eo pid,comm 2>/dev/null | awk -v n="$name" '$2 == n {print $1}'
    fi
}

# Portable pgrep -f (pattern match on full command line)
_pgrep_f() {
    local pattern="$1"
    if has_cmd pgrep; then
        pgrep -f "$pattern" 2>/dev/null
    else
        ps -eo pid,args 2>/dev/null | awk -v p="$pattern" '$0 ~ p && !/awk/ {print $1}'
    fi
}

# BusyBox answers "This is not GNU sed version 4.0", so look at the start of the line only
_sed_is_gnu() { [[ "$(sed --version 2>/dev/null | sed -n 1p)" =~ ^(sed )?\(?GNU ]]; }

# Portable sed -i (works on GNU sed, BusyBox sed, and BSD sed)
_sed_inplace() {
    if _sed_is_gnu; then
        sed -i "$@"
    else
        # BusyBox/BSD: write to temp then move
        local file="${@: -1}"
        local args=("${@:1:$#-1}")
        sed "${args[@]}" "$file" > "${file}.fortify.tmp" && mv "${file}.fortify.tmp" "$file"
    fi
}

# ── Atomic sysctl.conf helper ──────────────────────────────
# Usage: _sysctl_persist "net.ipv4.tcp_syncookies" "1"
# Applies immediately via sysctl -w AND persists for the next boot.
# Own file in /etc/sysctl.d: newer Debian/Ubuntu no longer read /etc/sysctl.conf at boot.
_sysctl_persist() {
    local key="$1" value="$2"
    local file="${FORTIFY_SYSCTL_FILE}"
    dry_run_guard "set sysctl ${key}=${value}" && return 0

    local rc=0
    if ! sysctl -w "${key}=${value}" &>/dev/null; then
        log_warn "sysctl -w ${key}=${value} failed"
        rc=1
    # Some versions report success for a value that the kernel refused
    elif [[ "$(sysctl -n "$key" 2>/dev/null | tr -s ' \t' ' ')" != "$value" ]]; then
        log_warn "The kernel did not accept ${key}=${value}"
        rc=1
    fi

    mkdir -p "${file%/*}" || return 1
    local tmp
    tmp=$(mktemp "${file}.XXXXXX") || { log_error "Failed to create sysctl temp file"; return 1; }
    {
        echo "# Managed by Fortify"
        if [[ -f "$file" ]]; then
            awk -v k="$key" '/^#/ { next } { split($0, a, "="); gsub(/[[:space:]]/, "", a[1]); if (a[1] != "" && a[1] != k) print }' "$file"
        fi
        printf '%s = %s\n' "$key" "$value"
    } > "$tmp"
    chmod 644 "$tmp"
    mv "$tmp" "$file" || { log_error "Failed to update ${file}"; rm -f "$tmp"; return 1; }

    # /etc/sysctl.conf is not ours to edit. At boot our file (99-zz-...) is read after it.
    # Conntrack keys only exist once the module is loaded, which is later than sysctl at boot
    if [[ "$key" == net.netfilter.nf_conntrack* && -d /etc/modules-load.d ]]; then
        echo "nf_conntrack" > /etc/modules-load.d/fortify.conf
    fi
    return $rc
}

# Install a package if missing
ensure_pkg() {
    local cmd="$1"
    local pkg="${2:-$1}"
    has_cmd "$cmd" && return 0
    dry_run_guard "install package ${pkg}" && return 0
    msg_info "Installing ${pkg}..."
    case "${PKG_MANAGER}" in
        apt)
            # A single broken third-party repo must not block the install
            DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=60 update -qq &>/dev/null || true
            DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=60 install -y -qq "$pkg" >/dev/null 2>>"${FORTIFY_LOG}" ;;
        dnf|yum) "${PKG_MANAGER}" install -y -q "$pkg" >/dev/null 2>>"${FORTIFY_LOG}" ;;
        apk)     apk add --quiet "$pkg" ;;
        pacman)  pacman -S --noconfirm --quiet "$pkg" >/dev/null ;;
        *)       msg_err "Cannot install ${pkg}: unknown package manager"; return 1 ;;
    esac || { log_error "Package install failed: ${pkg}"; return 1; }
    hash -r
    has_cmd "$cmd"
}

# ── Service helpers ─────────────────────────────────────────
service_is_active() {
    local svc="$1"
    case "${INIT_SYSTEM}" in
        systemd)  systemctl is-active --quiet "$svc" 2>/dev/null ;;
        openrc)   rc-service "$svc" status &>/dev/null ;;
        *)        [[ -f "/var/run/${svc}.pid" ]] ;;
    esac
}

service_restart() {
    local svc="$1"
    dry_run_guard "restart service ${svc}" && return 0
    log_info "Restarting service: ${svc}"
    log_security "service_restart" "system" "$svc"
    case "${INIT_SYSTEM}" in
        systemd)  systemctl restart "$svc" ;;
        openrc)   rc-service "$svc" restart ;;
        *)        "/etc/init.d/${svc}" restart ;;
    esac
}

service_stop() {
    local svc="$1"
    dry_run_guard "stop service ${svc}" && return 0
    log_info "Stopping service: ${svc}"
    case "${INIT_SYSTEM}" in
        systemd)  systemctl stop "$svc" ;;
        openrc)   rc-service "$svc" stop ;;
        *)        "/etc/init.d/${svc}" stop ;;
    esac
}

service_enable() {
    local svc="$1"
    dry_run_guard "enable service ${svc} at boot" && return 0
    case "${INIT_SYSTEM}" in
        systemd)  systemctl enable "$svc" &>/dev/null ;;
        openrc)   rc-update add "$svc" default &>/dev/null ;;
        *)        return 1 ;;
    esac
}

# systemd service that a process belongs to: _unit_of_pid <pid>
_unit_of_pid() {
    # Not cron or rc.local: they only started the program, a restart of them does not restart it
    { sed -n 's#.*/\([^/]*\.service\)$#\1#p' "/proc/${1}/cgroup" 2>/dev/null || true; } | \
        sed -n '1{/^user@/d;/^docker/d;/^containerd/d;/^cron/d;/^atd\./d;/^rc-local\./d;p;}'
}

# First process with this name that is not inside a Docker/Podman container (those are not
# ours to manage), or with "container" as second argument: any process. _host_pid <name> [container]
_host_pid() {
    local pid
    # The kernel cuts process names at 15 characters
    for pid in $(_pgrep_x "${1:0:15}" 2>/dev/null || true); do
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        if [[ "${2:-}" != "container" ]] && grep -qE 'docker|containerd|libpod' "/proc/${pid}/cgroup" 2>/dev/null; then continue; fi
        echo "$pid"; return 0
    done
}

# Values of an option in a list of arguments, one per line: _opt_values <option names regex>
_opt_values() {
    awk -v re="^--?($1)(=|\$)" '
        want { print; want = 0; next }
        $0 ~ re { if (i = index($0, "=")) print substr($0, i + 1); else want = 1 }' || true
}

# All values of an option of a running process: _cmdline_opts <pid> <option names regex>
_cmdline_opts() {
    [[ -n "$1" ]] || return 0
    { tr '\0' '\n' < "/proc/${1}/cmdline"; } 2>/dev/null | _opt_values "$2"
}
_cmdline_opt() { _cmdline_opts "$@" | sed -n 1p; }

# Same, from the start command in a systemd unit: _unit_opts <unit> <option names regex>
_unit_opts() {
    [[ "$INIT_SYSTEM" == "systemd" ]] || return 0
    { systemctl cat "$1" 2>/dev/null || true; } | sed -n 's/^ExecStart=//p' | tail -n1 | tr -s ' \t' '\n' | tr -d "\"'" | _opt_values "$2"
}
_unit_opt() { _unit_opts "$@" | sed -n 1p; }

# Restart a service that is running, and make sure it stays up.
# A stopped service is left alone (it reads its config at the next start), unless SVC_FORCE=1.
service_restart_verified() {
    local svc="$1" i
    service_is_active "$svc" || [[ "${SVC_FORCE:-0}" == "1" ]] || return 0
    dry_run_guard "restart service ${svc}" && return 0
    if [[ "$INIT_SYSTEM" == "systemd" ]]; then systemctl reset-failed "$svc" 2>/dev/null || true; fi
    service_restart "$svc" &>>"${FORTIFY_LOG}" || return 1
    for i in 1 2 3; do
        sleep 0.8
        service_is_active "$svc" || return 1
    done
}

# After a change: did the process from before really end? If not, it was started by hand or by
# a program that we do not know, and it still uses the old config. config_in_use <name> <old pid>
config_in_use() {
    [[ -n "$2" && -d "/proc/${2}" ]] || return 0
    msg_warn "${1} (process ${2}) was not started by a service, so Fortify cannot restart it"
    msg_info "The new config is saved. Restart ${1} yourself — until then it uses the old one."
    return 1
}

# Version compare: _ver_ge 1.12.3 1.11
_ver_ge() { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]; }

# Random letters and digits: _random_string <length>
_random_string() {
    local s=""
    while [[ ${#s} -lt $1 ]]; do s+=$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9'); done
    echo "${s:0:$1}"
}

# ── Terminal helpers ────────────────────────────────────────
get_term_width() {
    # Use cached TUI dimensions if available (avoids tput fork)
    if [[ "${_TUI_COLS:-0}" -gt 0 ]]; then
        echo "$_TUI_COLS"
    else
        tput cols 2>/dev/null || echo 80
    fi
}

get_term_height() {
    local height
    height=$(tput lines 2>/dev/null || echo 24)
    echo "$height"
}

# ── Validation helpers ──────────────────────────────────────
is_valid_port() {
    local port="${1:-}"
    # No leading zeros: bash would read 010 as octal 8
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 ))
}

is_valid_ip() {
    local ip="${1:-}"
    if [[ "$ip" == *:* ]]; then
        _ip6_hex "$ip" >/dev/null
        return
    fi
    [[ "$ip" =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || return 1
    local i
    for i in 1 2 3 4; do
        (( BASH_REMATCH[i] <= 255 )) || return 1
    done
}

# Expand an IPv6 address to 32 hex digits. Returns 1 if it is not a valid address.
_ip6_hex() {
    local ip="${1,,}"
    [[ "$ip" =~ ^[0-9a-f:.]+$ && "$ip" == *:* ]] || return 1

    # Embedded IPv4 tail (::ffff:192.0.2.1)
    if [[ "$ip" == *.* ]]; then
        local v4="${ip##*:}" a b c d t4
        is_valid_ip "$v4" || return 1
        IFS=. read -r a b c d <<< "$v4"
        printf -v t4 '%02x%02x:%02x%02x' "$a" "$b" "$c" "$d"
        ip="${ip%:*}:${t4}"
    fi

    [[ "$ip" == *:::* ]] && return 1
    local head="$ip" tail="" gap=0
    if [[ "$ip" == *::* ]]; then
        head="${ip%%::*}"; tail="${ip#*::}"; gap=1
        [[ "$tail" == *::* ]] && return 1
    fi
    [[ "$head" == :* || "$head" == *: || "$tail" == :* || "$tail" == *: ]] && return 1

    local -a h=() t=()
    [[ -n "$head" ]] && IFS=: read -ra h <<< "$head"
    [[ -n "$tail" ]] && IFS=: read -ra t <<< "$tail"
    local n=$(( ${#h[@]} + ${#t[@]} )) g out="" i
    if [[ $gap -eq 1 ]]; then (( n <= 7 )) || return 1; else (( n == 8 )) || return 1; fi
    for g in "${h[@]}"; do
        [[ "$g" =~ ^[0-9a-f]{1,4}$ ]] || return 1
        printf -v g '%04x' "0x$g"; out+="$g"
    done
    for (( i=n; i<8; i++ )); do out+="0000"; done
    for g in "${t[@]}"; do
        [[ "$g" =~ ^[0-9a-f]{1,4}$ ]] || return 1
        printf -v g '%04x' "0x$g"; out+="$g"
    done
    printf '%s\n' "$out"
}

# _ip_in_cidr <ip> <ip-or-cidr>
_ip_in_cidr() {
    local ip="$1" net="${2%%/*}" bits=""
    [[ "$2" == */* ]] && bits="${2##*/}"
    if [[ "$ip" == *:* ]]; then
        [[ "$net" == *:* ]] || return 1
        local x y full rest
        x=$(_ip6_hex "$ip") || return 1
        y=$(_ip6_hex "$net") || return 1
        bits="${bits:-128}"; full=$((bits / 4)); rest=$((bits % 4))
        [[ "${x:0:full}" == "${y:0:full}" ]] || return 1
        (( rest == 0 )) && return 0
        (( (0x${x:full:1} >> (4 - rest)) == (0x${y:full:1} >> (4 - rest)) ))
    else
        [[ "$net" == *:* ]] && return 1
        is_valid_ip "$ip" && is_valid_ip "$net" || return 1
        bits="${bits:-32}"
        (( bits == 0 )) && return 0
        local a b c d e f g h
        IFS=. read -r a b c d <<< "$ip"
        IFS=. read -r e f g h <<< "$net"
        (( ((a<<24|b<<16|c<<8|d) >> (32 - bits)) == ((e<<24|f<<16|g<<8|h) >> (32 - bits)) ))
    fi
}

# Client IPs of the SSH session that is running Fortify. sudo removes SSH_CONNECTION,
# so look at the environment of the parent processes as well.
_admin_ips() {
    local conn="${SSH_CONNECTION:-${SSH_CLIENT:-}}" pid=$$ i
    for (( i=0; i<15 && pid>1; i++ )); do
        [[ -n "$conn" ]] && break
        conn=$({ tr '\0' '\n' < "/proc/${pid}/environ"; } 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p' | head -n1) || true
        pid=$({ awk '/^PPid:/ {print $2}' "/proc/${pid}/status"; } 2>/dev/null) || true
        [[ "$pid" =~ ^[0-9]+$ ]] || break
    done
    conn="${conn%% *}"
    conn="${conn#::ffff:}"
    [[ -z "$conn" ]] || echo "$conn"
}

is_valid_cidr() {
    local cidr="${1:-}"
    [[ "$cidr" =~ ^([^/]+)/(0|[1-9][0-9]{0,2})$ ]] || return 1
    local ip="${BASH_REMATCH[1]}" prefix="${BASH_REMATCH[2]}" max=32
    [[ "$ip" == *:* ]] && max=128
    (( prefix <= max )) || return 1
    is_valid_ip "$ip"
}

is_valid_country_code() {
    local code="${1:-}"
    [[ -n "$code" ]] || return 1
    [[ "$code" =~ ^[a-zA-Z]{2}$ ]]
}

# ── Process helpers ─────────────────────────────────────────
# Portable timeout wrapper (uses timeout if available, else background+kill)
run_with_timeout() {
    local secs="$1"; shift
    if has_cmd timeout; then
        timeout "$secs" "$@"
    else
        "$@" &
        local pid=$!
        ( sleep "$secs" && kill "$pid" 2>/dev/null ) &
        local watcher=$!
        wait "$pid" 2>/dev/null
        local rc=$?
        kill "$watcher" 2>/dev/null
        wait "$watcher" 2>/dev/null
        return $rc
    fi
}

# ── Network helpers (ss with netstat fallback) ─────────────
# List listening TCP sockets (portable: ss → netstat fallback)
# Output format: one line per listener, ss-compatible output
list_listen_tcp() {
    if has_cmd ss; then
        ss -tlnp 2>/dev/null
    elif has_cmd netstat; then
        netstat -tlnp 2>/dev/null
    else
        log_warn "Neither ss nor netstat available — cannot list listening sockets"
        return 1
    fi
}

# List listening UDP sockets
list_listen_udp() {
    if has_cmd ss; then
        ss -ulnp 2>/dev/null
    elif has_cmd netstat; then
        netstat -ulnp 2>/dev/null
    else
        log_warn "Neither ss nor netstat available"
        return 1
    fi
}

# Every listening socket as "proto address port process" (works with ss and netstat)
list_listeners() {
    local proto
    for proto in tcp udp; do
        { "list_listen_${proto}" 2>/dev/null || true; } | awk -v p="$proto" '
            function emit(a, proc,   n) {
                n = match(a, /:[0-9]+$/); if (!n) return
                print p, substr(a, 1, n - 1), substr(a, n + 1), proc
            }
            $1 == "LISTEN" || $1 == "UNCONN" {                     # ss
                proc = "unknown"
                if (match($0, /users:\(\("[^"]+/)) proc = substr($0, RSTART + 9, RLENGTH - 9)
                emit($4, proc); next
            }
            $1 ~ /^(tcp|udp)6?$/ {                                  # netstat
                proc = $NF; if (proc !~ /\//) proc = "unknown"; sub(/^[0-9]+\//, "", proc)
                emit($4, proc)
            }' || true
    done
}

# Number of distinct TCP ports reachable from outside (loopback-only listeners do not count)
count_listen_tcp() {
    list_listeners | awk '$1 == "tcp" && $2 !~ /^(127\.|\[::1\]|::1|\[::ffff:127\.)/ { seen[$3] = 1 } END { n = 0; for (i in seen) n++; print n }'
}

# UDP port a process listens on: _udp_port_of_pid <pid>
_udp_port_of_pid() {
    { list_listen_udp 2>/dev/null || true; } | awk -v pid="$1" '
        index($0, "pid=" pid ",") || index($0, " " pid "/") {
            n = match($4, /:[0-9]+$/); if (n) { print substr($4, n + 1); exit }
        }'
}

# ── Profile INI parsing helper ─────────────────────────────
# Extract a value from an INI section string. Returns empty string if key not found.
# Usage: val=$(_profile_val "$section" "key_name")
# Zero-fork: pure bash string matching (no grep/cut/tr)
_profile_val() {
    local val
    val=$(_profile_val_raw "$1" "$2")
    val="${val//$'\r'/}"
    # "yes   # my note" and "yes ; my note"
    [[ "$val" =~ ^(.*[^[:space:]])?[[:space:]]+[#\;] ]] && val="${BASH_REMATCH[1]}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    printf '%s' "$val"
}

# Is a yes/no setting of a profile "yes" (or "no")?  _profile_is <section text> <key> <yes|no>
# Fails for a missing setting. A value that is neither counts as a problem of the profile.
PROFILE_PROBLEMS=0
_profile_is() {
    local val; val=$(_profile_val "$1" "$2")
    case "${val,,}" in
        "") return 1 ;;
        yes|y|true|on|1|enable|enabled) [[ "$3" == "yes" ]] ;;
        no|n|false|off|0|disable|disabled) [[ "$3" == "no" ]] ;;
        *)  # Asked twice (yes? no?), reported once
            [[ "$3" == "yes" ]] && { msg_warn "Profile: ${2}=${val} is neither yes nor no — ignored"; PROFILE_PROBLEMS=$((PROFILE_PROBLEMS + 1)); }
            return 1 ;;
    esac
}

# Lines of one [section] of a profile file: _profile_section <file> <name>
_profile_section() {
    awk -v want="[$2]" '
        { sub(/\r$/, ""); line = $0; gsub(/^[[:space:]]+|[[:space:]]+$/, "", line) }
        line ~ /^\[.*\]$/ { on = (line == want); next }
        on && line != "" && line !~ /^#/ { print line }' "$1" 2>/dev/null
}

# Same but preserves spaces in value (for comma-separated lists, etc.)
_profile_val_raw() {
    local section="$1" key="$2" line
    while IFS= read -r line; do
        if [[ "$line" =~ ^[[:space:]]*"${key}"[[:space:]]*= ]]; then
            printf '%s' "${line#*=}"
            return
        fi
    done <<< "$section"
}

# Portable ISO 8601 timestamp (works on GNU, busybox, and BSD date)
_iso_timestamp() {
    date '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || date '+%Y-%m-%dT%H:%M:%S' 2>/dev/null
}

# ── JSON helpers (minimal, no jq required) ──────────────────
# Extract a simple string value from JSON (flat, no nesting)
# For complex JSON manipulation, we'll check for jq
json_has_jq() {
    has_cmd jq
}

json_get() {
    local file="$1"
    local key="$2"
    if json_has_jq; then
        jq -r --arg k "$key" '.[$k] // empty' "$file" 2>/dev/null
    else
        # Fallback: simple grep+sed extraction (limited to flat keys)
        grep -F "\"${key}\"" "$file" 2>/dev/null | sed -n '1s/.*"'"${key}"'"[[:space:]]*:[[:space:]]*"\{0,1\}\([^",}]*\).*/\1/p'
    fi
}

# Print a JSON file without // and /* */ and # comments (Xray and sing-box allow them, jq does not)
json_strip_comments() {
    awk '
    # A comma is held back until it is clear that no bracket follows
    function put(c) {
        if (c ~ /[[:space:]]/) { if (comma) space = space c; else out = out c; return }
        if (comma) { out = out (c == "]" || c == "}" ? "" : ",") space; comma = 0; space = "" }
        if (c == ",") comma = 1; else out = out c
    }
    { line = $0 "\n"; n = length(line); out = ""
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1); d = substr(line, i, 2)
        if (block) { if (d == "*/") { block = 0; i++ } continue }
        if (str) { out = out c; if (c == "\\") { i++; out = out substr(line, i, 1) } else if (c == "\"") str = 0; continue }
        if (c == "\"") { str = 1; put(c); continue }
        if (d == "/*") { block = 1; i++; continue }
        if (d == "//" || c == "#") { put("\n"); break }
        put(c)
      }
      printf "%s", out }' "$1"
}

# ── File helpers ────────────────────────────────────────────
# Move a prepared temp file over a config, keeping the target's owner, mode and SELinux label.
# Follows symlinks, so a linked config stays linked. replace_file <tmp> <target>
replace_file() {
    local tmp="$1" target="$2"
    target=$(readlink -f "$target" 2>/dev/null || echo "$target")
    if [[ -e "$target" ]]; then
        local staged
        staged=$(mktemp "${target}.fortify.XXXXXX") || return 1
        if ! cat "$tmp" > "$staged"; then rm -f "$staged"; return 1; fi
        local ref_mode ref_owner
        ref_mode=$(stat -c '%a' "$target") && ref_owner=$(stat -c '%u:%g' "$target") || { rm -f "$staged"; return 1; }
        chown "$ref_owner" "$staged" && chmod "$ref_mode" "$staged" || { rm -f "$staged"; return 1; }
        chcon --reference="$target" "$staged" 2>/dev/null || true
        mv -f "$staged" "$target" || { rm -f "$staged"; return 1; }
        rm -f "$tmp"
    else
        mv -f "$tmp" "$target" || return 1
        if has_cmd restorecon; then restorecon "$target" 2>/dev/null || true; fi
    fi
    log_info "Updated ${target}"
}

# ── Confirmation prompt ─────────────────────────────────────
confirm() {
    local prompt="${1:-Continue?}" default="${2:-n}" yn_hint="[y/N]" answer=""
    [[ "$default" == "y" ]] && yn_hint="[Y/n]"
    echo -ne " ${C_YELLOW}${prompt} ${yn_hint}${C_RESET} "
    # Closed input is never a "yes"
    read -r answer || { echo ""; [[ -n "$answer" ]] || return 1; }
    answer="${answer:-$default}"
    [[ "${answer,,}" == "y" || "${answer,,}" == "yes" ]]
}

# ── Init ────────────────────────────────────────────────────
utils_init() {
    # Create required directories
    mkdir -p "$(dirname "$FORTIFY_LOG")" 2>/dev/null || true
    ( umask 077; mkdir -p "${FORTIFY_BACKUP_DIR}" ) 2>/dev/null || true
    chmod 700 "${FORTIFY_BACKUP_DIR}" 2>/dev/null || true
    touch "${FORTIFY_LOG}" 2>/dev/null || true
    chmod 600 "${FORTIFY_LOG}" 2>/dev/null || true

    # Fortify runs as root: nobody else may be able to write its code
    if [[ -d "${FORTIFY_DIR}" ]]; then
        find "${FORTIFY_DIR}" -path '*/.git' -prune -o ! -type l -perm /022 -exec chmod go-w {} + 2>/dev/null || true
    fi

    detect_os
    check_bash_version
    log_info "Fortify ${FORTIFY_VERSION} starting on ${OS_ID} ${OS_VERSION} (${INIT_SYSTEM})"
}
