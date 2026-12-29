#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/backup.sh
# Timestamped backup/restore engine for all managed configs
#
# A backup is a directory with the files in their full path, plus .fortify_backup:
#   files=a|b|c     files that were saved
#   absent=d|e      Fortify's own files that did not exist yet (a restore removes them again)

# Directories that a restore may write to
readonly BACKUP_SAFE_PREFIXES=(/etc /opt /usr/local /var/lib /root)

# ── Create a backup snapshot ────────────────────────────────
# backup_create <tag> <file1> [file2] [file3] ...
# The path of the new backup is left in $BACKUP_LAST_DIR
BACKUP_LAST_DIR=""
BACKUP_UNDO_DIR=""    # during a restore: the files as they were before it
backup_create() {
    local tag="$1"; shift
    local files=("$@")
    BACKUP_LAST_DIR=""

    if [[ ${#files[@]} -eq 0 ]]; then
        msg_warn "No files to backup"
        return 1
    fi
    dry_run_guard "back up ${#files[@]} file(s)" && return 0

    # Two backups in one second must not end up in the same directory
    local timestamp backup_dir n=1
    printf -v timestamp '%(%Y%m%d_%H%M%S)T' -1
    ( umask 077; mkdir -p "$FORTIFY_BACKUP_DIR" ) 2>/dev/null || true
    backup_dir="${FORTIFY_BACKUP_DIR}/${timestamp}_${tag}"
    while [[ -e "$backup_dir" ]]; do
        n=$((n + 1))
        backup_dir="${FORTIFY_BACKUP_DIR}/${timestamp}_${tag}-${n}"
    done
    if ! mkdir -m 700 "$backup_dir" 2>/dev/null; then
        log_error "Failed to create backup directory: ${backup_dir}"
        msg_err "Cannot create backup directory: ${backup_dir}"
        return 1
    fi

    local file saved=() absent=() errors=0
    local -A seen=()
    for file in "${files[@]}"; do
        [[ "$file" == /* && -z "${seen[$file]:-}" ]] || continue
        seen["$file"]=1
        if [[ "$file" == *"|"* || "$file" == *$'\n'* ]]; then
            msg_err "Failed to backup (unusual file name): ${file}"
            errors=$((errors + 1)); continue
        fi
        if [[ ! -e "$file" ]]; then
            absent+=("$file")
            continue
        fi
        # cp follows a link: the backup holds the content, a restore writes through the link
        if [[ -f "$file" ]] && mkdir -p "${backup_dir}${file%/*}" && cp -pL "$file" "${backup_dir}${file}"; then
            saved+=("$file")
        else
            log_error "Backup failed: ${file}"
            msg_err "Failed to backup: ${file}"
            errors=$((errors + 1))
        fi
    done 2>>"${FORTIFY_LOG}"

    if [[ $errors -gt 0 || $(( ${#saved[@]} + ${#absent[@]} )) -eq 0 ]]; then
        msg_err "Backup failed — nothing was changed"
        rm -rf "$backup_dir"
        return 1
    fi

    local ok=1
    if has_cmd sha256sum && [[ ${#saved[@]} -gt 0 ]]; then
        ( cd "$backup_dir" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + ) > "${backup_dir}/SHA256SUMS" || ok=0
    fi
    {
        echo "tag=${tag}"
        echo "timestamp=${timestamp}"
        printf 'date=%(%Y-%m-%d %H:%M:%S)T\n' -1
        echo "files=$(_backup_join "${saved[@]}")"
        echo "absent=$(_backup_join "${absent[@]}")"
        echo "count=${#saved[@]}"
        echo "fortify_version=${FORTIFY_VERSION}"
    } > "${backup_dir}/.fortify_backup" || ok=0
    if [[ $ok -ne 1 ]]; then
        msg_err "Backup could not be written completely (disk full?) — nothing was changed"
        rm -rf "$backup_dir"
        return 1
    fi

    BACKUP_LAST_DIR="$backup_dir"
    log_security "backup_create" "backup" "$backup_dir" "${#saved[@]} files"
    msg_ok "Backup created: ${C_DIM}${backup_dir}${C_RESET} (${#saved[@]} files)"

    # Automatic backups make room for new ones of the same kind. Manual ones are never touched.
    if [[ "$tag" == *_auto ]]; then _backup_rotate "$tag" "$FORTIFY_MAX_BACKUPS" "$backup_dir" >/dev/null || true; fi
    return 0
}

_backup_join() { local IFS='|'; echo "$*"; }

# ── List all backups ────────────────────────────────────────
# Directory names, oldest first
_backup_names() {
    local meta dir
    for meta in "${FORTIFY_BACKUP_DIR}"/*/.fortify_backup; do
        [[ -f "$meta" ]] || continue
        dir="${meta%/*}"
        echo "${dir##*/}"
    done | sort -V
}

_backup_meta() { sed -n "s/^${2}=//p" "${FORTIFY_BACKUP_DIR}/${1}/.fortify_backup" 2>/dev/null | head -n1 || true; }

backup_list() {
    local names=() name i=0
    mapfile -t names < <(_backup_names)
    if [[ ${#names[@]} -eq 0 ]]; then
        msg_info "No backups found"
        return 0
    fi
    msg_header "Available Backups"
    for name in "${names[@]}"; do
        i=$((i + 1))
        echo -e "  ${C_CYAN}${i})${C_RESET} ${C_BOLD}${name}${C_RESET}"
        echo -e "     ${C_DIM}Tag: $(_backup_meta "$name" tag) | Date: $(_backup_meta "$name" date) | Files: $(_backup_meta "$name" count)${C_RESET}"
    done
}

# Accept a name, or a number from the list. Prints the name.
_backup_resolve() {
    local want="$1" names=()
    if [[ "$want" =~ ^[0-9]{1,5}$ ]]; then
        mapfile -t names < <(_backup_names)
        if (( 10#$want >= 1 && 10#$want <= ${#names[@]} )); then
            echo "${names[$((10#$want - 1))]}"
            return 0
        fi
        msg_err "There is no backup number ${want}"
        return 1
    fi
    if [[ -z "$want" || "$want" == *"/"* || "$want" == *".."* ]]; then
        msg_err "Invalid backup name: ${want}"
        return 1
    fi
    if [[ ! -d "${FORTIFY_BACKUP_DIR}/${want}" ]]; then
        msg_err "Backup not found: ${want}"
        return 1
    fi
    if [[ ! -f "${FORTIFY_BACKUP_DIR}/${want}/.fortify_backup" ]]; then
        msg_err "Invalid backup: missing metadata"
        return 1
    fi
    echo "$want"
}

_BACKUP_KNOWN=""
_backup_path_ok() {
    local path="$1" prefix
    [[ "/${path}/" != *"/../"* && "/${path}/" != *"/./"* ]] || return 1
    for prefix in "${BACKUP_SAFE_PREFIXES[@]}"; do
        [[ "$path" == "${prefix}"/* ]] && return 0
    done
    # A service can have its config anywhere: files that a module works with now are fine too
    [[ -n "$_BACKUP_KNOWN" ]] || { [[ ${#LOADED_MODULES[@]} -gt 0 ]] || load_modules || true; scan_services &>/dev/null || true; _BACKUP_KNOWN=$'\n'"$(get_all_backup_paths 2>/dev/null || true)"$'\n'; }
    [[ "$_BACKUP_KNOWN" == *$'\n'"${path}"$'\n'* ]]
}

# ── Restore from a backup ──────────────────────────────────
# backup_restore <name or number from the list>
# Returns 1 when anything could not be restored.
backup_restore() {
    local name backup_dir
    name=$(_backup_resolve "$1") || return 1
    backup_dir="${FORTIFY_BACKUP_DIR}/${name}"

    local files=() absent=() file
    IFS='|' read -r -a files <<< "$(_backup_meta "$name" files)" || true
    IFS='|' read -r -a absent <<< "$(_backup_meta "$name" absent)" || true
    if [[ $(( ${#files[@]} + ${#absent[@]} )) -eq 0 ]]; then
        msg_err "Backup metadata is missing file list"
        return 1
    fi

    msg_header "Restoring backup: ${name}"

    if [[ -f "${backup_dir}/SHA256SUMS" ]] && has_cmd sha256sum; then
        if (cd "$backup_dir" && sha256sum --quiet -c SHA256SUMS &>/dev/null); then
            msg_ok "Checksum verification passed"
        else
            msg_err "Checksum verification FAILED — backup may be corrupted"
            if ! confirm "Continue restore despite checksum failure?" "n"; then
                msg_info "Restore cancelled"
                return 1
            fi
        fi
    fi

    # Find out what has to change before anything is touched
    local todo=() remove=() failed=0
    for file in "${files[@]}"; do
        [[ -n "$file" ]] || continue
        if ! _backup_path_ok "$file"; then
            msg_err "Skipping path outside the config directories: ${file}"; failed=$((failed + 1)); continue
        fi
        if [[ ! -f "${backup_dir}${file}" ]]; then
            # Older versions also listed files that did not exist
            log_warn "Not in the backup: ${file}"; continue
        fi
        if [[ -f "$file" ]] && cmp -s "${backup_dir}${file}" "$file" && \
           [[ "$(stat -Lc '%a %u %g' "$file")" == "$(stat -c '%a %u %g' "${backup_dir}${file}")" ]]; then
            msg_info "${file} (unchanged)"; continue
        fi
        todo+=("$file")
    done
    for file in "${absent[@]}"; do
        # Only files that Fortify itself creates
        [[ -n "$file" && "$file" == *fortify* && -f "$file" ]] && _backup_path_ok "$file" && remove+=("$file")
    done

    if [[ $(( ${#todo[@]} + ${#remove[@]} )) -eq 0 ]]; then
        [[ $failed -eq 0 ]] || { msg_err "Nothing restored, ${failed} file(s) skipped"; return 1; }
        msg_ok "Nothing to restore: all files already match this backup"
        return 0
    fi
    if is_dry_run; then
        for file in "${todo[@]}"; do msg_info "[DRY-RUN] Would restore: ${file}"; done
        for file in "${remove[@]}"; do msg_info "[DRY-RUN] Would remove: ${file} (did not exist when the backup was made)"; done
        return 0
    fi

    # The state before the restore can be restored too
    backup_create "before-restore_auto" "${todo[@]}" "${remove[@]}" >/dev/null || return 1
    BACKUP_UNDO_DIR="$BACKUP_LAST_DIR"
    msg_info "Current files saved as ${BACKUP_LAST_DIR##*/}"
    log_security "backup_restore" "backup" "$name"

    local changed=()
    tui_critical_begin
    for file in "${todo[@]}"; do
        if _backup_put "${backup_dir}${file}" "$file"; then
            changed+=("$file")
            msg_ok "Restored: ${file}"
            log_info "Restored from backup: ${file}"
        else
            failed=$((failed + 1))
            msg_err "Failed to restore: ${file}"
            log_error "Restore failed for: ${file}"
        fi
    done
    for file in "${remove[@]}"; do
        if rm -f "$file"; then
            changed+=("$file")
            msg_ok "Removed: ${file} (did not exist when the backup was made)"
        else
            failed=$((failed + 1)); msg_err "Failed to remove: ${file}"
        fi
    done

    # Let the services use the restored files
    local mod
    [[ ${#LOADED_MODULES[@]} -gt 0 ]] || load_modules || true
    if [[ ${#changed[@]} -gt 0 ]]; then
        for mod in firewall "${LOADED_MODULES[@]}"; do
            declare -f "${mod}_after_restore" &>/dev/null || continue
            "${mod}_after_restore" "${changed[@]}" || failed=$((failed + 1))
        done
    fi
    tui_critical_end

    if [[ $failed -gt 0 ]]; then
        msg_err "Restore finished with ${failed} problem(s), ${#changed[@]} file(s) restored"
        return 1
    fi
    msg_ok "Restore complete: ${#changed[@]} files restored"
}

# Put a saved file back with its own owner and mode
_backup_put() {
    local src="$1" dest tmp
    dest=$(readlink -m "$2" 2>/dev/null || echo "$2")
    mkdir -p "${dest%/*}" && tmp=$(mktemp "${dest}.fortify.XXXXXX") || return 1
    if cp -p "$src" "$tmp" 2>>"${FORTIFY_LOG}"; then
        if [[ -e "$dest" ]]; then chcon --reference="$dest" "$tmp" 2>/dev/null || true; fi
        if mv -f "$tmp" "$dest"; then
            if has_cmd restorecon; then restorecon "$dest" 2>/dev/null || true; fi
            return 0
        fi
    fi
    rm -f "$tmp"
    return 1
}

# ── Diff a backup against current state ─────────────────────
backup_diff() {
    local name backup_dir files=() file
    name=$(_backup_resolve "$1") || return 1
    backup_dir="${FORTIFY_BACKUP_DIR}/${name}"
    IFS='|' read -r -a files <<< "$(_backup_meta "$name" files)" || true

    msg_header "Diff: ${name} vs current"
    local same=1
    for file in "${files[@]}"; do
        [[ -f "${backup_dir}${file}" ]] || continue
        if [[ ! -f "$file" ]]; then
            msg_warn "${file} was deleted since backup"; same=0
        elif ! cmp -s "${backup_dir}${file}" "$file"; then
            echo -e "\n${C_BOLD}--- ${file} ---${C_RESET}"
            diff "${backup_dir}${file}" "$file" || true
            same=0
        fi
    done
    [[ $same -eq 0 ]] || msg_ok "No differences"
}

# ── Delete old backups ──────────────────────────────────────
# _backup_rotate <tag> <keep> [dir that must stay]
_backup_rotate() {
    local tag="$1" keep="$2" stay="${3:-}" names=() name removed=0 i
    while IFS= read -r name; do
        [[ "$(_backup_meta "$name" tag)" == "$tag" ]] && names+=("$name")
    done < <(_backup_names)
    for (( i=0; i < ${#names[@]} - keep; i++ )); do
        name="${names[$i]}"
        [[ -n "$name" && "${FORTIFY_BACKUP_DIR}/${name}" != "$stay" ]] || continue
        rm -rf "${FORTIFY_BACKUP_DIR:?}/${name}" && removed=$((removed + 1))
        log_info "Removed old backup: ${name}"
    done
    echo "$removed"
}

# Keep the newest N of every kind (manual, ssh, xray, ...)
backup_cleanup() {
    local keep="${1:-${FORTIFY_MAX_BACKUPS}}" tag removed=0 n
    [[ "$keep" =~ ^[1-9][0-9]*$ ]] || { msg_err "Invalid number of backups to keep: ${keep}"; return 1; }
    dry_run_guard "delete old backups, keeping ${keep} of every kind" && return 0
    while IFS= read -r tag; do
        [[ -n "$tag" ]] || continue
        n=$(_backup_rotate "$tag" "$keep")
        removed=$((removed + n))
    done < <(while IFS= read -r n; do _backup_meta "$n" tag; done < <(_backup_names) | sort -u)
    if [[ $removed -eq 0 ]]; then
        msg_info "Nothing to clean (at most ${keep} backups of every kind)"
    else
        msg_ok "Cleaned up ${removed} old backups (keeping ${keep} of every kind)"
    fi
}

# ── Quick backup before a module makes changes ──────────────
# Used by modules: backup_before_change "xray" "/path/to/config.json" || return 1
backup_before_change() {
    local module_tag="$1"; shift
    [[ $# -gt 0 ]] || return 0
    backup_create "${module_tag}_auto" "$@" >/dev/null
}

# ── Change one config file safely ───────────────────────────
# Backup → replace → restart → old file back if the service does not come up again.
# config_swap <tag> <target file> <temp file with the new content> <restart command...>
config_swap() {
    local tag="$1" target="$2" new="$3" old; shift 3
    if dry_run_guard "write ${target}"; then rm -f "$new"; return 0; fi
    backup_before_change "$tag" "$target" || { rm -f "$new"; return 1; }
    old=$(umask 077; mktemp) || { rm -f "$new"; return 1; }
    cat "$target" > "$old" || { rm -f "$new" "$old"; return 1; }

    tui_critical_begin
    if ! replace_file "$new" "$target"; then
        rm -f "$new" "$old"; tui_critical_end
        msg_err "Could not write ${target}"
        return 1
    fi
    if "$@"; then
        rm -f "$old"; tui_critical_end
        log_security "config_change" "$tag" "$target"
        return 0
    fi
    msg_err "The service does not run with the new config — putting the old one back"
    if replace_file "$old" "$target" && SVC_FORCE=1 "$@"; then msg_info "The old config is active again"
    else msg_err "The service is still down — check it now"; fi
    tui_critical_end
    return 1
}
