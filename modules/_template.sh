#!/usr/bin/env bash
set -euo pipefail
# Fortify — Module template
# ──────────────────────────────────────────────────────────
# This file is a small working module. To make your own:
#   1. cp modules/_template.sh modules/myproto.sh
#   2. Replace "template" with "myproto" everywhere (it must match the file name)
#   3. Change the functions below. Files that begin with "_" are not loaded; yours is found by itself.
#
# Good to know
#   - All functions and variables of all modules share one shell: begin their names with your module name.
#   - The code runs with "set -euo pipefail": use x=$((x + 1)), not ((x++)), and "cmd || true" where a
#     command may fail.
#   - score, findings, info and detect run at every start: keep them fast and never change anything there.
#   - Check what is really active on the server, not what you wrote into a file.
#   - A change that can cut off users gets a question first (tui_confirm).
#   - Firewall rules go through fw_* (core/firewall.sh) with a "fortify-<module>" tag.
#   - Every change must respect --dry-run: fw_* and config_swap do; guard your own with dry_run_guard.
# ──────────────────────────────────────────────────────────

TEMPLATE_CONFIG="${TEMPLATE_CONFIG:-/etc/myproto/config.conf}"
TEMPLATE_SERVICE="myproto"

# ── REQUIRED: name and one-line description ─────────────────

template_name()     { echo "Template"; }
template_describe() { echo "What this module protects, in a few words"; }

# ── REQUIRED: is the service on this server? (0 = yes) ──────

template_detect() {
    [[ -f "$TEMPLATE_CONFIG" ]]
}

# ── REQUIRED: one line for the dashboard ────────────────────

template_info() {
    if service_is_active "$TEMPLATE_SERVICE"; then echo "Template (running)"
    else echo "Template (stopped)"; fi
}

# ── REQUIRED: 0 (open) to 100 (hardened) ────────────────────

template_score() {
    local score=100
    _template_debug_is_on && score=$((score - 20))
    [[ -n "$(find "$TEMPLATE_CONFIG" -perm /077 2>/dev/null)" ]] && score=$((score - 30))
    echo "$score"
}

# ── REQUIRED: one finding per line ──────────────────────────
# CRITICAL:text (red)   WARN:text (yellow)   OK:text (green)

template_findings() {
    if [[ -n "$(find "$TEMPLATE_CONFIG" -perm /077 2>/dev/null)" ]]; then echo "CRITICAL:Template: other users can read the config"
    else echo "OK:Template: config is private"; fi
    if _template_debug_is_on; then echo "WARN:Template: debug mode is on"; fi
}

# ── REQUIRED: the menu ──────────────────────────────────────

template_menu() {
    local opts descs
    while true; do
        opts=("Turn off debug mode" "Make the config private" "Back")
        descs=("$(_template_debug_is_on && echo "on now" || echo "off")" "Only root can read ${TEMPLATE_CONFIG}" "Return to main menu")
        tui_menu "Template" opts descs || return 0
        case "$MENU_RESULT" in
            0) if tui_confirm "Turn off debug mode? (restarts the service)"; then _template_debug_off || true; fi; tui_pause ;;
            1) _template_make_private || true; tui_pause ;;
            *) return 0 ;;
        esac
    done
}

# ── OPTIONAL: profiles ──────────────────────────────────────
# $1 = profile file. Its [template] section holds "key=value" lines.
# Return 1 when something could not be applied. Do not ask questions here.

template_apply_profile() {
    local section failed=0
    section=$(_profile_section "$1" template)
    if _profile_is "$section" debug no; then _template_debug_off || failed=1; fi
    if _profile_is "$section" private_config yes; then _template_make_private || failed=1; fi
    return "$failed"
}

# ── OPTIONAL: weight in the total score (1-100, default 10) ─

template_weight() { echo "10"; }

# ── OPTIONAL: files for backups, one path per line ──────────

template_backup_paths() { echo "$TEMPLATE_CONFIG"; }

# ── OPTIONAL: runs after a restore of those files ───────────

template_after_restore() { service_restart_verified "$TEMPLATE_SERVICE"; }

# ── Own helpers: "_<module>_..." ────────────────────────────

_template_debug_is_on() { grep -Eq '^[[:space:]]*debug[[:space:]]*=[[:space:]]*(1|yes|true|on)' "$TEMPLATE_CONFIG" 2>/dev/null; }

_template_debug_off() {
    _template_debug_is_on || { msg_ok "Debug mode is already off"; return 0; }
    local new
    new=$(umask 077; mktemp) || return 1
    sed -E 's/^([[:space:]]*debug[[:space:]]*=).*/\1 off/' "$TEMPLATE_CONFIG" > "$new" || { rm -f "$new"; return 1; }
    # Backup, replace, restart; the old file comes back if the service does not start
    config_swap template "$TEMPLATE_CONFIG" "$new" service_restart_verified "$TEMPLATE_SERVICE" || return 1
    msg_done "Debug mode is off"
}

_template_make_private() {
    if dry_run_guard "chmod 600 ${TEMPLATE_CONFIG}"; then return 0; fi
    chmod 600 "$TEMPLATE_CONFIG" || return 1
    msg_done "Only root can read the config"
}

# A new service for the Deploy menu is added in run_deploy_menu() (fortify.sh) and core/deployer.sh.
