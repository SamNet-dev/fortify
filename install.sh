#!/usr/bin/env bash
# ╔══════════════════════════════════════════════════════════╗
# ║  Fortify Installer                                       ║
# ║  https://github.com/SamNet-dev/fortify                   ║
# ╚══════════════════════════════════════════════════════════╝

set -euo pipefail
export PATH="${PATH}:/usr/local/sbin:/usr/sbin:/sbin"

readonly INSTALL_DIR="${FORTIFY_INSTALL_DIR:-/opt/fortify}"
readonly BIN_LINK="/usr/local/bin/fortify"
readonly REPO_URL="${FORTIFY_REPO:-https://github.com/SamNet-dev/fortify}"

# The new copy is prepared next to the old one. The old one stays until the new one works.
readonly NEW="${INSTALL_DIR}.new"
readonly PREVIOUS="${INSTALL_DIR}.previous"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

msg()    { echo -e "${CYAN}[Fortify]${RESET} $*"; }
ok()     { echo -e "${GREEN}  ✓${RESET} $*"; }
warn()   { echo -e "${YELLOW}  ⚠${RESET} $*"; }
err()    { echo -e "${RED}  ✗${RESET} $*" >&2; }

# ── Checks before anything is changed ───────────────────────
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    err "Installer must be run as root"
    echo -e "  Try: ${BOLD}sudo bash install.sh${RESET}"
    exit 1
fi
if [[ "$INSTALL_DIR" != /*/* ]]; then
    err "Invalid install directory: ${INSTALL_DIR}"
    exit 1
fi
if [[ -e "${BIN_LINK}" && ! -L "${BIN_LINK}" ]]; then
    err "${BIN_LINK} already exists and is not a symlink. Refusing to overwrite."
    exit 1
fi
if [[ -e "${INSTALL_DIR}" && ! -f "${INSTALL_DIR}/fortify.sh" && -n "$(ls -A "${INSTALL_DIR}" 2>/dev/null)" ]]; then
    err "${INSTALL_DIR} exists, but it is not Fortify. Refusing to overwrite."
    exit 1
fi

# ── Banner ──────────────────────────────────────────────────
echo ""
echo -e "${CYAN}${BOLD}"
echo "  ╔═══════════════════════════════════════════╗"
echo "  ║     ⚡ Fortify Installer                  ║"
echo "  ║     Harden everything. Trust nothing.     ║"
echo "  ║     by Sam — SamNet Technologies          ║"
echo "  ╚═══════════════════════════════════════════╝"
echo -e "${RESET}"

# ── Detect OS ───────────────────────────────────────────────
msg "Detecting system..."

OS_ID="unknown"
PKG_MANAGER=""
if [[ -f /etc/os-release ]]; then
    # Parse safely without sourcing (avoids arbitrary code execution)
    OS_ID=$(grep -m1 '^ID=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d "\"'" || true)
    OS_ID="${OS_ID:-unknown}"
fi

case "${OS_ID}" in
    ubuntu|debian|linuxmint|pop|kali)  PKG_MANAGER="apt" ;;
    centos|rhel|rocky|almalinux|fedora|ol) PKG_MANAGER="dnf"
        command -v dnf &>/dev/null || PKG_MANAGER="yum" ;;
    alpine) PKG_MANAGER="apk" ;;
    arch|manjaro) PKG_MANAGER="pacman" ;;
esac

ok "OS: ${OS_ID} (${PKG_MANAGER:-unknown package manager})"

# ── Check bash version ──────────────────────────────────────
BASH_MAJOR="${BASH_VERSINFO[0]:-0}"
BASH_MINOR="${BASH_VERSINFO[1]:-0}"
if [[ $BASH_MAJOR -lt 4 || ( $BASH_MAJOR -eq 4 && $BASH_MINOR -lt 4 ) ]]; then
    err "Bash 4.4+ required (found ${BASH_VERSION})"
    exit 1
fi
ok "Bash ${BASH_VERSION}"

# ── Install dependencies ────────────────────────────────────
msg "Checking dependencies..."

install_pkg() {
    local cmd="$1"
    local pkg="${2:-$1}"
    if command -v "$cmd" &>/dev/null; then
        ok "${cmd} already installed"
        return
    fi
    msg "Installing ${pkg}..."
    local rc=0 out=""
    case "${PKG_MANAGER}" in
        apt)
            # A broken third-party repo must not stop the install, so ignore errors of "update"
            DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=60 update -qq &>/dev/null || true
            out=$(DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=60 install -y -qq "$pkg" 2>&1) || rc=$? ;;
        dnf|yum) out=$("${PKG_MANAGER}" install -y -q "$pkg" 2>&1) || rc=$? ;;
        apk)     out=$(apk add --quiet "$pkg" 2>&1) || rc=$? ;;
        pacman)  out=$(pacman -S --noconfirm --quiet "$pkg" 2>&1) || rc=$? ;;
        *)       rc=1; out="unsupported package manager" ;;
    esac
    hash -r
    if [[ $rc -ne 0 ]] || ! command -v "$cmd" &>/dev/null; then
        err "Failed to install ${pkg}: ${out##*$'\n'}"
        return 1
    fi
    ok "${pkg} installed"
}

case "${PKG_MANAGER}" in
    dnf|yum) PKG_IP="iproute";  PKG_PS="procps-ng" ;;
    pacman)  PKG_IP="iproute2"; PKG_PS="procps-ng" ;;
    *)       PKG_IP="iproute2"; PKG_PS="procps" ;;
esac
install_pkg jq || warn "jq not available — Xray and sing-box configs cannot be changed"
install_pkg curl || warn "curl not available — no notifications and updates"
install_pkg ss "$PKG_IP" || warn "ss not available — open ports cannot be listed"
install_pkg pgrep "$PKG_PS" || warn "pgrep not available — some services are not detected"

# ── Download / Copy files ───────────────────────────────────
msg "Installing Fortify to ${INSTALL_DIR}..."

# If running from cloned repo, copy files
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
    [[ -f "${SCRIPT_DIR}/fortify.sh" && -d "${SCRIPT_DIR}/core" ]] || SCRIPT_DIR=""
fi

check_copy() {
    local f
    [[ -f "$1/fortify.sh" && -d "$1/core" && -d "$1/modules" && -d "$1/profiles" && -d "$1/data" ]] || return 1
    while IFS= read -r f; do bash -n "$f" || return 1; done < <(find "$1" -name '*.sh' -not -path '*/.git/*')
    FORTIFY_DIR="$1" bash "$1/fortify.sh" --version >/dev/null
}

if [[ -n "$SCRIPT_DIR" && "$SCRIPT_DIR" == "$(readlink -f "$INSTALL_DIR" 2>/dev/null || true)" ]]; then
    msg "Already running from ${INSTALL_DIR} — only checking the installation"
    check_copy "$INSTALL_DIR" || { err "The files in ${INSTALL_DIR} are damaged"; exit 1; }
else
    mkdir -p "$(dirname "$INSTALL_DIR")"
    rm -rf "$NEW"
    trap 'rm -rf "$NEW"' EXIT
    if [[ -n "$SCRIPT_DIR" ]]; then
        msg "Installing from local source..."
        mkdir -p "$NEW"
        for item in fortify.sh install.sh core modules profiles data fail2ban tests README.md LICENSE; do
            if [[ -e "${SCRIPT_DIR}/${item}" ]]; then cp -r "${SCRIPT_DIR}/${item}" "${NEW}/"; fi
        done
    else
        msg "Downloading from GitHub..."
        install_pkg git || { err "git is required for remote install"; exit 1; }
        if ! GIT_TERMINAL_PROMPT=0 git clone --quiet --depth 1 "${REPO_URL}.git" "$NEW"; then
            err "Failed to download ${REPO_URL}"
            if [[ -d "$INSTALL_DIR" ]]; then msg "The installed version was not changed"; fi
            exit 1
        fi
        # Permission changes on this server are not local edits that block an update
        git -C "$NEW" config core.fileMode false
    fi
    # What belongs to Fortify. Everything else in these directories belongs to the user.
    ( cd "$NEW" && find core modules profiles data -type f | sort > .manifest )
    if [[ -d "${NEW}/.git" ]]; then echo ".manifest" >> "${NEW}/.git/info/exclude"; fi

    if ! check_copy "$NEW"; then
        err "The new version does not start — the installed version was not changed"
        exit 1
    fi

    # Keep profiles and modules that the user added
    if [[ -d "$INSTALL_DIR" ]]; then
        while IFS= read -r file; do
            if [[ ! -e "${NEW}/${file}" ]] && ! grep -qxF "$file" "${INSTALL_DIR}/.manifest" 2>/dev/null; then
                cp -p "${INSTALL_DIR}/${file}" "${NEW}/${file}"
                ok "Kept your own ${file}"
            fi
        done < <(cd "$INSTALL_DIR" && find profiles modules -maxdepth 1 -type f \( -name '*.conf' -o -name '*.sh' \) 2>/dev/null)
    fi

    chown -R 0:0 "$NEW"
    chmod -R u+rwX,go+rX,go-w "$NEW"
    chmod 755 "${NEW}/fortify.sh" "${NEW}/install.sh"

    if [[ -d "$INSTALL_DIR" ]]; then
        rm -rf "$PREVIOUS"
        mv "$INSTALL_DIR" "$PREVIOUS"
        if ! mv "$NEW" "$INSTALL_DIR"; then
            mv "$PREVIOUS" "$INSTALL_DIR"
            err "Could not replace ${INSTALL_DIR}"
            exit 1
        fi
        ok "Updated (old version kept in ${PREVIOUS})"
    else
        mv "$NEW" "$INSTALL_DIR"
        ok "Files installed"
    fi
fi
chmod 755 "${INSTALL_DIR}/fortify.sh"

# ── Create symlink ──────────────────────────────────────────
mkdir -p "$(dirname "$BIN_LINK")"
ln -sfn "${INSTALL_DIR}/fortify.sh" "${BIN_LINK}"
ok "Created symlink: ${BIN_LINK} → ${INSTALL_DIR}/fortify.sh"

# ── Create directories ──────────────────────────────────────
mkdir -p /var/log /var/lib/fortify/backups || { err "Failed to create the log and backup directories"; exit 1; }
chmod 700 /var/lib/fortify /var/lib/fortify/backups
# Never empty an existing log: it is the audit trail
touch /var/log/fortify.log
chmod 600 /var/log/fortify.log

ok "Log file: /var/log/fortify.log"
ok "Backups: /var/lib/fortify/backups/"

# ── Install logrotate config ─────────────────────────────
if [[ -d /etc/logrotate.d ]] && [[ -f "${INSTALL_DIR}/data/logrotate.d/fortify" ]]; then
    cp "${INSTALL_DIR}/data/logrotate.d/fortify" /etc/logrotate.d/fortify
    chmod 644 /etc/logrotate.d/fortify
    ok "Logrotate config installed"
fi

# ── Verify installation ────────────────────────────────────
msg "Verifying installation..."

if VERSION=$("${BIN_LINK}" --version 2>&1); then
    ok "${VERSION} installed successfully"
else
    err "Installation verification failed: ${VERSION}"
    exit 1
fi

# ── Done ────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}  ✓ Fortify installed successfully!${RESET}"
echo ""
echo -e "  ${BOLD}Usage:${RESET}"
echo -e "    ${CYAN}fortify${RESET}          Launch interactive TUI"
echo -e "    ${CYAN}fortify --scan${RESET}   Quick security scan"
echo -e "    ${CYAN}fortify --help${RESET}   Show all options"
echo ""
echo -e "  ${BOLD}Quick start:${RESET}"
echo -e "    ${CYAN}fortify --profile public-share${RESET}  Apply public sharing preset"
echo ""
