#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/loader.sh
# Module auto-discovery, interface validation, service detection

# ── Module registry ─────────────────────────────────────────
declare -ga LOADED_MODULES=()    # All modules that loaded successfully
declare -ga ACTIVE_MODULES=()    # Modules with detected services
declare -gA MODULE_SCORES=()     # Module name → score

# ── Required module interface functions ─────────────────────
readonly MODULE_REQUIRED_FNS=("name" "describe" "detect" "info" "score" "findings" "menu")
readonly MODULE_OPTIONAL_FNS=("apply_profile" "backup_paths" "after_restore" "weight")

# ── Load all modules from modules/ directory ────────────────
load_modules() {
    # Idempotent — skip if already loaded
    if [[ ${#LOADED_MODULES[@]} -gt 0 ]]; then
        log_debug "Modules already loaded (${#LOADED_MODULES[@]}), skipping"
        return 0
    fi

    local modules_dir="${FORTIFY_DIR}/modules"

    if [[ ! -d "$modules_dir" ]]; then
        msg_err "Modules directory not found: ${modules_dir}"
        return 1
    fi

    local mod_file prefix fn missing
    for mod_file in "${modules_dir}"/*.sh; do
        [[ ! -f "$mod_file" ]] && continue

        # Skip template and hidden files (no fork — pure param expansion)
        prefix="${mod_file##*/}"
        prefix="${prefix%.sh}"
        [[ "$prefix" == _* ]] && continue
        [[ "$prefix" == .* ]] && continue
        # Validate module name is safe (alphanumeric + underscore only)
        [[ "$prefix" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]] || { log_warn "Skipping invalid module name: ${prefix}"; continue; }

        # A syntax error in one module must not stop the others
        if ! "$BASH" -n "$mod_file" 2>>"${FORTIFY_LOG}"; then
            msg_warn "Module has a syntax error: ${prefix} — check ${FORTIFY_LOG}"
            continue
        fi

        # Source the module in current shell (NOT subshell — functions must persist)
        if ! source "$mod_file" 2>>"${FORTIFY_LOG}"; then
            log_warn "Failed to source module: ${mod_file}"
            msg_warn "Module load error: ${prefix} — check ${FORTIFY_LOG}"
            continue
        fi

        # Validate required interface functions
        missing=0
        for fn in "${MODULE_REQUIRED_FNS[@]}"; do
            if ! declare -f "${prefix}_${fn}" &>/dev/null; then
                log_warn "Module '${prefix}' missing required function: ${prefix}_${fn}()"
                missing=1
                break
            fi
        done

        if [[ $missing -ne 0 ]]; then
            log_warn "Skipping module '${prefix}' due to missing interface functions"
            continue
        fi

        LOADED_MODULES+=("$prefix")
        log_debug "Loaded module: ${prefix}"
    done

    log_info "Loaded ${#LOADED_MODULES[@]} modules"
}

# ── Detect active services ──────────────────────────────────
scan_services() {
    ACTIVE_MODULES=()
    local mod

    for mod in "${LOADED_MODULES[@]}"; do
        if "${mod}_detect" 2>/dev/null; then
            ACTIVE_MODULES+=("$mod")
            log_info "Detected active service: $("${mod}_name" 2>/dev/null || echo "$mod")"
        else
            log_debug "Service not detected: ${mod}"
        fi
    done

    log_info "Found ${#ACTIVE_MODULES[@]} active services"
}

# One line about a module. Never fails, whatever the module does.
module_info() {
    local info
    info=$({ "${1}_info" 2>/dev/null || true; } | sed -n 1p) || true
    [[ -n "$info" ]] || info=$("${1}_name" 2>/dev/null || echo "$1")
    printf '%s\n' "$info"
}

# ── Score all active modules (with TTL cache to avoid re-running fw queries) ──
_SCORE_CACHE_TIME=0
[[ -v SCORE_CACHE_TTL ]] 2>/dev/null || readonly SCORE_CACHE_TTL="${FORTIFY_SCORE_TTL:-30}"  # seconds

score_all_modules() {
    local now
    printf -v now '%(%s)T' -1
    # Return cached scores if still fresh
    if [[ ${#MODULE_SCORES[@]} -gt 0 && $((now - _SCORE_CACHE_TIME)) -lt $SCORE_CACHE_TTL ]]; then
        return 0
    fi

    MODULE_SCORES=()

    local mod score
    for mod in "${ACTIVE_MODULES[@]}"; do
        score=$("${mod}_score" 2>>"${FORTIFY_LOG}") || {
            log_warn "Score function failed for module: ${mod}: ${score}"
            score=0
        }
        # Validate numeric and clamp to 0-100
        [[ "$score" =~ ^-?[0-9]+$ ]] || score=0
        [[ $score -lt 0 ]] && score=0
        [[ $score -gt 100 ]] && score=100
        MODULE_SCORES["$mod"]=$score
    done

    printf -v _SCORE_CACHE_TIME '%(%s)T' -1
    notify_score_change || true
}

# Force score refresh (call after applying changes)
invalidate_scores() {
    _SCORE_CACHE_TIME=0
}

# ── Get all findings across modules ─────────────────────────
get_all_findings() {
    local mod
    for mod in "${ACTIVE_MODULES[@]}"; do
        "${mod}_findings" 2>/dev/null || {
            log_warn "Findings function failed for module: ${mod}"
        }
    done
}

# ── Get backup paths from all modules ───────────────────────
get_all_backup_paths() {
    local mod
    for mod in "${ACTIVE_MODULES[@]}"; do
        if declare -f "${mod}_backup_paths" &>/dev/null; then
            "${mod}_backup_paths" 2>/dev/null || {
                log_warn "backup_paths failed for module: ${mod}"
            }
        else
            log_info "Module '${mod}' has no backup_paths() — its configs won't be included in backups"
        fi
    done
}

# ── Apply profile to all active modules ─────────────────────
profile_names() {
    local f
    for f in "${FORTIFY_DIR}"/profiles/*.conf; do
        [[ -f "$f" ]] || continue
        f="${f##*/}"; echo "${f%.conf}"
    done
}

# Returns 1 if any part of the profile could not be applied
apply_profile_all() {
    local profile_name="$1" mod
    local profile_file="${FORTIFY_DIR}/profiles/${profile_name}.conf"

    if [[ ! "$profile_name" =~ ^[a-zA-Z0-9_-]+$ || ! -f "$profile_file" ]]; then
        msg_err "Profile not found: ${profile_name}"
        msg_info "Available: $(profile_names | paste -sd, | sed 's/,/, /g')"
        return 1
    fi

    msg_header "Applying profile: ${profile_name}"

    # One backup of everything, so the whole profile can be undone in one step
    local paths=()
    mapfile -t paths < <(get_all_backup_paths | awk 'NF && !s[$0]++')
    if [[ ${#paths[@]} -gt 0 ]]; then
        backup_create "profile_auto" "${paths[@]}" || return 1
    fi

    local failures=0 failed_names=()
    for mod in "${ACTIVE_MODULES[@]}"; do
        if declare -f "${mod}_apply_profile" &>/dev/null; then
            [[ -n "$(_profile_section "$profile_file" "$mod")" || "$mod" == "singbox" ]] || continue
            msg_info "Applying to $("${mod}_name")..."
            PROFILE_PROBLEMS=0
            { "${mod}_apply_profile" "$profile_file" && [[ $PROFILE_PROBLEMS -eq 0 ]]; } || {
                msg_warn "Not everything could be applied to $("${mod}_name")"
                failures=$((failures + 1)); failed_names+=("$("${mod}_name")")
            }
        elif [[ -n "$(_profile_section "$profile_file" "$mod")" ]]; then
            log_warn "Profile has [${mod}] section but module lacks apply_profile()"
        fi
    done
    invalidate_scores
    log_security "apply_profile" "system" "$profile_name" "${failures} failure(s)"

    if is_dry_run; then
        msg_info "[DRY-RUN] Preview finished — nothing was changed"
        return 0
    fi
    if [[ $failures -eq 0 ]]; then
        msg_ok "Profile applied successfully"
        notify_event NOTIFY_ON_PROFILE "Profile applied" "Security profile '${profile_name}' was applied." || true
        return 0
    fi
    msg_err "Profile applied with ${failures} failure(s): ${failed_names[*]}"
    notify_event NOTIFY_ON_PROFILE "Profile applied with problems" "Security profile '${profile_name}': problems in ${failed_names[*]}." || true
    return 1
}

# ── Print module list (for debugging) ───────────────────────
list_modules() {
    msg_header "Loaded Modules"
    local mod active
    for mod in "${LOADED_MODULES[@]}"; do
        local name desc active_marker=""
        name=$("${mod}_name")
        desc=$("${mod}_describe")

        # Check if active
        for active in "${ACTIVE_MODULES[@]}"; do
            [[ "$active" == "$mod" ]] && active_marker="${C_GREEN}(active)${C_RESET}"
        done

        echo -e "  ${C_BOLD}${name}${C_RESET} ${active_marker}"
        echo -e "    ${C_DIM}${desc}${C_RESET}"
    done
}

# ── Get module name by index in ACTIVE_MODULES ──────────────
get_active_module() {
    local idx="$1"
    [[ "$idx" =~ ^[0-9]+$ ]] || return 1
    if [[ "$idx" -ge 0 && "$idx" -lt ${#ACTIVE_MODULES[@]} ]]; then
        echo "${ACTIVE_MODULES[$idx]}"
    fi
}

# ── Check if a specific module is active ────────────────────
is_module_active() {
    local mod="$1" active
    for active in "${ACTIVE_MODULES[@]}"; do
        [[ "$active" == "$mod" ]] && return 0
    done
    return 1
}
