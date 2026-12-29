#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/updater.sh
# Self-update mechanism + geo-database auto-updater

readonly GEODAT_DIR_CANDIDATES=(
    "/usr/local/share/xray"
    "/usr/share/xray"
    "/usr/local/etc/xray"
    "/etc/xray"
    "/usr/local/x-ui/bin"
    "/var/lib/marzban/xray-core"
)

readonly GEODAT_RELEASE_URL="${FORTIFY_GEODAT_URL:-https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download}"
readonly FORTIFY_REPO="${FORTIFY_REPO:-https://github.com/SamNet-dev/fortify}"
readonly SB_RULESET_DIR="/etc/sing-box/fortify-rule-sets"
readonly SB_RULESET_URL="${FORTIFY_RULESET_URL:-https://raw.githubusercontent.com/SagerNet}"
readonly GEODAT_CRON="/etc/cron.d/fortify-geodat"

# ── Find geo-database directories ───────────────────────────

# Every directory that holds geo-databases, one per line (a server can have Xray and a panel)
_updater_geodat_dirs() {
    local dir bin
    {
        for dir in "${GEODAT_DIR_CANDIDATES[@]}"; do echo "$dir"; done
        bin=$(command -v xray 2>/dev/null || true)
        if [[ -n "$bin" ]]; then dirname "$(readlink -f "$bin")"; fi
    } | while IFS= read -r dir; do
        if [[ -f "${dir}/geoip.dat" || -f "${dir}/geosite.dat" ]]; then readlink -f "$dir"; fi
    done | awk '!s[$0]++'
}

_updater_find_geodat_dir() { _updater_geodat_dirs | sed -n 1p; }

# Only one update at a time
_updater_locked() {
    if ! has_cmd flock; then "$@"; return; fi
    {
        if ! flock -n 9; then msg_err "Another update is already running"; return 1; fi
        "$@"
    } 9>/run/fortify-update.lock
}

# ── Update geo-databases ───────────────────────────────────

updater_update_geodat() { _updater_locked _updater_all; }

_updater_all() {
    local rc=0
    _updater_geodat || rc=1
    _updater_rulesets || rc=1
    return $rc
}

# Lists that the sing-box module uses. sing-box notices a new file by itself.
_updater_rulesets() {
    local file rc=0
    for file in "$SB_RULESET_DIR"/*.srs; do
        [[ -f "$file" ]] || continue
        dry_run_guard "update ${file}" && continue
        file="${file##*/}"
        updater_fetch_ruleset "${file%.srs}" || { msg_err "Could not update the sing-box list ${file%.srs}"; rc=1; }
    done
    return $rc
}

# Download one rule set, for example geosite-category-ads-all or geoip-cn
updater_fetch_ruleset() {
    local tag="$1" file="${SB_RULESET_DIR}/${1}.srs"
    [[ "$tag" =~ ^geo(ip|site)-[a-z0-9@!-]+$ ]] || return 1
    ensure_pkg curl || return 1
    mkdir -p "$SB_RULESET_DIR" && chmod 755 "$SB_RULESET_DIR" || return 1
    msg_info "Downloading ${tag}..."
    curl -fsSL --retry 2 --connect-timeout 15 --max-time 60 "${SB_RULESET_URL}/sing-${tag%%-*}/rule-set/${tag}.srs" -o "${file}.part" 2>>"${FORTIFY_LOG}" || return 1
    [[ "$(head -c 3 "${file}.part")" == "SRS" ]] || { log_error "${tag}: not a rule set"; return 1; }
    chmod 644 "${file}.part" && mv -f "${file}.part" "$file"
}

# Download one database and check it against the published checksum.
# The file only gets its real name when it is good.
_updater_fetch() {
    local name="$1" dest="$2" want size part="${2}.part"
    msg_info "Downloading ${name}..."
    if ! curl -fsSL --retry 2 --connect-timeout 15 --max-time 180 "${GEODAT_RELEASE_URL}/${name}" -o "$part" 2>>"${FORTIFY_LOG}" || \
       ! want=$(curl -fsSL --retry 2 --connect-timeout 15 --max-time 60 "${GEODAT_RELEASE_URL}/${name}.sha256sum" 2>>"${FORTIFY_LOG}"); then
        msg_err "Failed to download ${name}"
        return 1
    fi
    size=$(stat -c%s "$part" 2>/dev/null || echo 0)
    if [[ $size -lt ${FORTIFY_GEODAT_MIN_SIZE} || "${want%% *}" != "$(sha256sum "$part" | cut -d' ' -f1)" ]]; then
        msg_err "Downloaded ${name} is damaged (${size} bytes) — not used"
        return 1
    fi
    mv "$part" "$dest"
}

_updater_geodat() {
    local dirs=() dir name tmp failed=0 changed=()
    mapfile -t dirs < <(_updater_geodat_dirs)
    if [[ ${#dirs[@]} -eq 0 ]]; then
        msg_info "No geo-databases found — nothing to update (they come with Xray)"
        return 0
    fi
    dry_run_guard "update geo-databases in ${dirs[*]}" && return 0
    if ! ensure_pkg curl; then
        msg_err "curl is required for downloading geo-databases"
        return 1
    fi

    msg_header "Updating Geo-Databases"
    tmp=$(mktemp -d) || return 1
    for name in geoip.dat geosite.dat; do
        _updater_fetch "$name" "${tmp}/${name}" || failed=1
    done

    for dir in "${dirs[@]}"; do
        local dir_changed=0
        for name in geoip.dat geosite.dat; do
            [[ -f "${tmp}/${name}" ]] || continue
            if cmp -s "${tmp}/${name}" "${dir}/${name}"; then
                msg_ok "${dir}/${name} already up to date"
                continue
            fi
            # Copy next to the target first: Xray must never see half a file
            if [[ -f "${dir}/${name}" ]] && ! cp -p "${dir}/${name}" "${dir}/${name}.bak"; then failed=1; continue; fi
            if cp "${tmp}/${name}" "${dir}/${name}.new" && chmod 644 "${dir}/${name}.new" && mv -f "${dir}/${name}.new" "${dir}/${name}"; then
                msg_ok "${dir}/${name} updated ($(_human_bytes "$(stat -c%s "${dir}/${name}")"))"
                dir_changed=1
            else
                msg_err "Could not write ${dir}/${name}"; failed=1
            fi
        done
        [[ $dir_changed -eq 1 ]] && changed+=("$dir")
    done
    rm -rf "$tmp"

    for dir in "${changed[@]}"; do _updater_restart_for "$dir" || failed=1; done
    if [[ $failed -ne 0 ]]; then
        notify_event NOTIFY_ON_UPDATE "Geo-database update failed" "See ${FORTIFY_LOG} on the server." "warn"
    elif [[ ${#changed[@]} -gt 0 ]]; then
        log_info "Geo-databases updated in ${changed[*]}"
        notify_event NOTIFY_ON_UPDATE "Geo-databases updated" "geoip.dat and geosite.dat were updated." "info"
    fi
    return $failed
}

# Restart the service that uses this directory; put the old files back if it does not start
_updater_restart_for() {
    local dir="$1" svc="xray" name
    case "$dir" in
        */x-ui/*) svc="x-ui" ;;
        */marzban/*) msg_info "Restart Marzban to use the new databases: marzban restart"; return 0 ;;
    esac
    service_is_active "$svc" || return 0
    msg_info "Restarting ${svc}..."
    if service_restart "$svc" &>/dev/null && sleep 2 && service_is_active "$svc"; then return 0; fi

    msg_err "${svc} does not start with the new databases — putting the old ones back"
    for name in geoip.dat geosite.dat; do
        if [[ -f "${dir}/${name}.bak" ]]; then cp -p "${dir}/${name}.bak" "${dir}/${name}"; fi
    done
    service_restart "$svc" &>/dev/null || true
    return 1
}

# ── Setup cron for auto-update ──────────────────────────────

updater_setup_cron() {
    local schedule="${1:-weekly}"  # daily, weekly, monthly
    local cron_expr
    case "$schedule" in
        daily)   cron_expr="0 4 * * *" ;;
        monthly) cron_expr="0 4 1 * *" ;;
        *)       schedule="weekly"; cron_expr="0 4 * * 0" ;;
    esac
    dry_run_guard "schedule geo-database updates (${schedule})" && return 0

    # Minimal servers have no cron; the file alone would do nothing
    if ! has_cmd cron && ! has_cmd crond; then
        case "$PKG_MANAGER" in
            apt) ensure_pkg cron cron || true ;;
            apk) : ;;
            *)   ensure_pkg crond cronie || true ;;
        esac
    fi
    if ! has_cmd cron && ! has_cmd crond; then
        msg_err "This server has no cron service — auto-update not scheduled"
        return 1
    fi
    # Installed is not the same as running
    local svc=cron; has_cmd cron || svc=crond
    service_enable "$svc" || true
    if ! service_is_active "$svc"; then service_restart "$svc" &>/dev/null || true; fi
    if [[ "$INIT_SYSTEM" == "systemd" ]] && ! service_is_active "$svc"; then
        msg_err "The cron service (${svc}) does not start — auto-update not scheduled"
        return 1
    fi

    mkdir -p "${GEODAT_CRON%/*}"
    cat > "$GEODAT_CRON" <<EOF || { msg_err "Cannot write ${GEODAT_CRON}"; return 1; }
# Fortify geo-database auto-update (${schedule})
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
${cron_expr} root /bin/bash "${FORTIFY_DIR}/fortify.sh" --update-geodat >> ${FORTIFY_LOG} 2>&1
EOF
    chmod 644 "$GEODAT_CRON"
    msg_ok "Auto-update scheduled: ${schedule} (${cron_expr})"
    log_info "Geo-database cron set: ${schedule}"
}

updater_remove_cron() {
    dry_run_guard "remove the auto-update schedule" && return 0
    rm -f /etc/cron.d/fortify-geodat
    msg_ok "Auto-update cron removed"
}

updater_cron_status() {
    local schedule
    schedule=$(sed -n 's/.*auto-update (\(.*\)).*/\1/p' "$GEODAT_CRON" 2>/dev/null || true)
    if [[ -n "$schedule" ]]; then echo "${C_GREEN}${schedule}${C_RESET}"
    else echo "${C_DIM}not scheduled${C_RESET}"; fi
}

# ── Self-update ─────────────────────────────────────────────

updater_self_update() { _updater_locked _updater_self; }

# Is this directory a complete Fortify that at least starts?
_updater_tree_ok() {
    local dir="$1" f
    for f in fortify.sh core/utils.sh core/firewall.sh modules/ssh.sh; do
        [[ -f "${dir}/${f}" ]] || return 1
    done
    while IFS= read -r f; do
        "$BASH" -n "$f" 2>>"${FORTIFY_LOG}" || return 1
    done < <(find "$dir" -name '*.sh' -not -path '*/.git/*')
    FORTIFY_DIR="$dir" "$BASH" "${dir}/fortify.sh" --version &>/dev/null
}

_updater_self() {
    msg_header "Updating Fortify"
    dry_run_guard "download the latest version from ${FORTIFY_REPO}" && return 0
    if ! ensure_pkg git; then
        msg_err "git is required for self-update"
        return 1
    fi
    local rc=0
    if [[ -d "${FORTIFY_DIR}/.git" ]]; then _updater_git_pull || rc=1; else _updater_reinstall || rc=1; fi
    if [[ $rc -ne 0 ]]; then
        notify_event NOTIFY_ON_UPDATE "Self-update failed" "Fortify could not be updated. The installed version was kept." "warn"
    fi
    return $rc
}

_updater_git_pull() {
    local old new git=(git -C "$FORTIFY_DIR" -c core.fileMode=false)
    old=$("${git[@]}" rev-parse HEAD 2>/dev/null) || { msg_err "Cannot read the git repository in ${FORTIFY_DIR}"; return 1; }
    msg_info "Pulling latest from git..."
    if ! GIT_TERMINAL_PROMPT=0 run_with_timeout 120 "${git[@]}" pull --ff-only --quiet 2>>"${FORTIFY_LOG}"; then
        msg_err "Git pull failed — no connection, or local changes in ${FORTIFY_DIR}"
        "${git[@]}" status --short 2>/dev/null | sed -n '1,5s/^/    /p' || true
        return 1
    fi
    new=$("${git[@]}" rev-parse HEAD)
    if [[ "$old" == "$new" ]]; then
        msg_ok "Already up to date (${old:0:7})"
        return 0
    fi
    if ! _updater_tree_ok "$FORTIFY_DIR"; then
        # --keep never throws away local edits
        "${git[@]}" reset --keep "$old" --quiet 2>>"${FORTIFY_LOG}" || true
        msg_err "The new version does not start — went back to ${old:0:7}"
        return 1
    fi
    _updater_done "${old:0:7} → ${new:0:7}"
}

# Same files as the installed version? Extra files of the user do not count.
_updater_same_tree() {
    local new="$1" file
    while IFS= read -r file; do
        cmp -s "${new}/${file}" "${FORTIFY_DIR}/${file}" || return 1
    done < <(cd "$new" && find fortify.sh install.sh core modules profiles data -type f)
}

_updater_reinstall() {
    local tmp rc=0
    tmp=$(mktemp -d) || return 1
    msg_info "Downloading latest version..."
    if ! GIT_TERMINAL_PROMPT=0 run_with_timeout 120 git clone --quiet --depth 1 "${FORTIFY_REPO}.git" "${tmp}/fortify" 2>>"${FORTIFY_LOG}"; then
        msg_err "Failed to download ${FORTIFY_REPO}"
        rc=1
    elif ! _updater_tree_ok "${tmp}/fortify"; then
        msg_err "The downloaded version does not start — nothing was changed"
        rc=1
    elif _updater_same_tree "${tmp}/fortify"; then
        msg_ok "Already up to date (v${FORTIFY_VERSION})"
        rc=2
    # The installer prepares the new copy next to the old one and swaps them in one step
    elif ! FORTIFY_INSTALL_DIR="$FORTIFY_DIR" "$BASH" "${tmp}/fortify/install.sh" >>"${FORTIFY_LOG}" 2>&1; then
        msg_err "Update failed — the installed version was kept (see ${FORTIFY_LOG})"
        rc=1
    fi
    rm -rf "$tmp"
    [[ $rc -eq 2 ]] && return 0
    [[ $rc -eq 0 ]] || return 1
    _updater_done "latest version"
}

_updater_done() {
    msg_ok "Fortify updated: ${1}"
    if [[ -z "${ACTION:-}" ]]; then msg_info "Close and start fortify again to use the new version"; fi
    log_security "self_update" "updater" "$1"
    notify_event NOTIFY_ON_UPDATE "Fortify updated" "Fortify was updated: ${1}" "success"
}

# ── Update menu ─────────────────────────────────────────────

updater_menu() {
    while true; do
        local geodat_dir
        geodat_dir=$(_updater_find_geodat_dir)

        local opts=(
            "Update geo-databases now"
            "Schedule auto-updates"
            "Remove auto-update schedule"
            "Update Fortify itself"
            "Back"
        )
        local descs=(
            "${geodat_dir:-(no Xray geo-databases on this server)}"
            "$(updater_cron_status)"
            ""
            "Installed: v${FORTIFY_VERSION}"
            ""
        )

        if tui_menu "Updates" opts descs; then
            case $MENU_RESULT in
                0) updater_update_geodat ;;
                1)
                    local sched_opts=("Daily (4 AM)" "Weekly (Sunday 4 AM)" "Monthly (1st, 4 AM)" "Back")
                    local sched_descs=("" "" "" "")
                    tui_menu "Auto-Update Schedule" sched_opts sched_descs || continue
                    case $MENU_RESULT in
                        0) updater_setup_cron "daily" ;;
                        1) updater_setup_cron "weekly" ;;
                        2) updater_setup_cron "monthly" ;;
                        *) continue ;;
                    esac
                    ;;
                2) updater_remove_cron ;;
                3) updater_self_update ;;
                4) return ;;
            esac
            tui_pause
        else
            return
        fi
    done
}
