#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/notify.sh
# Telegram, Discord, and generic webhook notification engine

readonly NOTIFY_CONFIG="/etc/fortify/notify.conf"
readonly NOTIFY_SCORE_FILE="/var/lib/fortify/last-score"
readonly NOTIFY_SCORE_STEP=5     # report a score that dropped by at least this much

# ── Notification config structure ───────────────────────────
# /etc/fortify/notify.conf:
#   NOTIFY_ENABLED=yes
#   TELEGRAM_BOT_TOKEN=123456:ABC...
#   TELEGRAM_CHAT_ID=-100123456
#   DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
#   CUSTOM_WEBHOOK_URL=https://example.com/webhook
#   NOTIFY_ON_SCORE_DROP=yes     the score is lower than at the last scan
#   NOTIFY_ON_PROFILE=yes        a profile was applied
#   NOTIFY_ON_UPDATE=yes         Fortify or the geo-databases were updated

# ── Load config ─────────────────────────────────────────────

_notify_conf_loaded=0
TELEGRAM_BOT_TOKEN=""
TELEGRAM_CHAT_ID=""
DISCORD_WEBHOOK_URL=""
CUSTOM_WEBHOOK_URL=""
NOTIFY_ENABLED="no"
NOTIFY_ON_SCORE_DROP="yes"
NOTIFY_ON_PROFILE="yes"
NOTIFY_ON_UPDATE="yes"

notify_load_config() {
    [[ $_notify_conf_loaded -eq 1 ]] && return 0
    _notify_conf_loaded=1
    [[ -f "$NOTIFY_CONFIG" ]] || return 0

    # The file holds credentials
    if [[ "$(stat -c '%a' "$NOTIFY_CONFIG" 2>/dev/null)" != "600" ]]; then
        chmod 600 "$NOTIFY_CONFIG" 2>/dev/null || log_warn "Could not restrict permissions on ${NOTIFY_CONFIG}"
    fi

    # Parse key=value safely without sourcing (avoids arbitrary code execution)
    local line key value
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" == *=* && ! "$line" =~ ^[[:space:]]*# ]] || continue
        key="${line%%=*}"; key="${key//[[:space:]]/}"
        value="${line#*=}"; value="${value//$'\r'/}"
        value="${value#"${value%%[![:space:]]*}"}"
        value="${value%"${value##*[![:space:]]}"}"
        case "$key" in
            TELEGRAM_BOT_TOKEN|TELEGRAM_CHAT_ID|DISCORD_WEBHOOK_URL|CUSTOM_WEBHOOK_URL|NOTIFY_ENABLED|NOTIFY_ON_SCORE_DROP|NOTIFY_ON_PROFILE|NOTIFY_ON_UPDATE)
                printf -v "$key" '%s' "$value" ;;
        esac
    done < "$NOTIFY_CONFIG"
    return 0
}

# ── Check if notifications are configured ───────────────────

# Names of the channels that are set up
_notify_channels() {
    notify_load_config
    [[ -n "$TELEGRAM_BOT_TOKEN" && -n "$TELEGRAM_CHAT_ID" ]] && echo telegram
    [[ -n "$DISCORD_WEBHOOK_URL" ]] && echo discord
    [[ -n "$CUSTOM_WEBHOOK_URL" ]] && echo webhook
    return 0
}

notify_is_configured() {
    notify_load_config
    [[ "$NOTIFY_ENABLED" == "yes" && -n "$(_notify_channels)" ]]
}

# ── Send ────────────────────────────────────────────────────

# Send to all channels in the background, so a slow server never blocks Fortify
# notify_send <title> <message> [info|warn|critical|success]
notify_send() {
    local title="$1" message="$2" severity="${3:-info}" channel
    notify_is_configured || return 0
    is_dry_run && return 0
    for channel in $(_notify_channels); do
        # Close everything we inherited: an open pipe or lock would keep others waiting
        ( trap - INT TERM HUP EXIT; _notify_with_retry "$channel" "$title" "$message" "$severity" ) </dev/null &>/dev/null 9>&- &
    done
    return 0
}

# Same, but only when the user wants this kind of event: notify_event <config key> <title> <message> [severity]
notify_event() {
    local wanted="$1"; shift
    notify_load_config
    [[ "${!wanted:-yes}" == "yes" ]] || return 0
    notify_send "$@"
}

# Compare with the previous scan. Run `fortify --status` from cron to get this as an alert.
notify_score_change() {
    is_dry_run && return 0
    local now last=""
    [[ ${#MODULE_SCORES[@]} -gt 0 ]] || return 0
    now=$(calculate_overall_score)
    [[ -f "$NOTIFY_SCORE_FILE" ]] && last=$(cat "$NOTIFY_SCORE_FILE" 2>/dev/null || true)
    [[ "$now" == "$last" ]] && return 0
    ( umask 077; echo "$now" > "$NOTIFY_SCORE_FILE" ) 2>/dev/null || return 0
    if [[ "$last" =~ ^[0-9]{1,3}$ ]] && (( now <= last - NOTIFY_SCORE_STEP )); then
        notify_event NOTIFY_ON_SCORE_DROP "Security score dropped" \
            "The security score went from ${last} to ${now} (grade $(get_grade "$now")). Run 'fortify --scan' to see why." "warn"
    fi
    return 0
}

# ── Retry wrapper ──────────────────────────────────────────
# _notify_with_retry <channel> <title> <message> <severity>
_notify_with_retry() {
    local channel="$1" attempt delay="${FORTIFY_NOTIFY_RETRY_DELAY:-2}"
    for (( attempt=1; attempt<=FORTIFY_NOTIFY_RETRIES; attempt++ )); do
        if "_notify_${channel}" "${@:2}"; then
            log_info "Notification delivered (${channel}): ${2}"
            return 0
        fi
        if [[ $attempt -lt $FORTIFY_NOTIFY_RETRIES ]]; then
            sleep "$delay"
            delay=$((delay * 2))  # Exponential backoff
        fi
    done
    log_warn "Notification failed after ${FORTIFY_NOTIFY_RETRIES} attempts (${channel}): ${2}"
    return 1
}

# Quote text as a JSON string (works without jq)
_json_string() {
    local s="$1"
    s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"; s="${s//$'\t'/\\t}"; s="${s//$'\r'/\\r}"
    printf '"%s"' "$(printf '%s' "$s" | tr -d '\000-\037')"
}

# POST JSON (stdin). The URL holds a secret, so it goes through a config on a file
# descriptor and never shows up in the process list. Only 2xx means delivered: a redirect
# (for example http → https) does not carry the message on.
_notify_post() {
    local url="$1" out
    has_cmd curl || { log_warn "Notifications need curl"; return 1; }
    url="${url//\\/\\\\}"; url="${url//\"/\\\"}"
    if ! out=$(curl -sS -X POST -K <(printf 'url = "%s"\n' "$url") -H "Content-Type: application/json" \
        --data-binary @- --max-time "${FORTIFY_CURL_TIMEOUT}" -o /dev/null -w 'HTTP %{http_code}' 2>&1) || [[ "$out" != *"HTTP 2"[0-9][0-9] ]]; then
        log_warn "Notification request failed: ${out}"
        return 1
    fi
}

# ── Channels: <title> <message> <severity> ──────────────────

_notify_telegram() {
    local icon="ℹ️" text
    case "$3" in critical) icon="🚨" ;; warn) icon="⚠️" ;; success) icon="✅" ;; esac
    # Plain text: Markdown breaks on every "_" in a host name
    text="${icon} Fortify — ${1}"$'\n\n'"${2}"$'\n\n'"Server: $(_hostname)"$'\n'"Time: $(date '+%Y-%m-%d %H:%M:%S')"
    printf '{"chat_id":%s,"text":%s}' "$(_json_string "$TELEGRAM_CHAT_ID")" "$(_json_string "${text:0:4000}")" | \
        _notify_post "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage"
}

_notify_discord() {
    local color=3447003   # blue
    case "$3" in critical) color=15158332 ;; warn) color=15844367 ;; success) color=3066993 ;; esac
    printf '{"embeds":[{"title":%s,"description":%s,"color":%d,"footer":{"text":%s}}]}' \
        "$(_json_string "Fortify — ${1:0:200}")" "$(_json_string "${2:0:3500}")" "$color" \
        "$(_json_string "$(_hostname) | $(date '+%Y-%m-%d %H:%M:%S')")" | _notify_post "$DISCORD_WEBHOOK_URL"
}

_notify_webhook() {
    printf '{"source":"fortify","hostname":%s,"title":%s,"message":%s,"severity":%s,"timestamp":%s}' \
        "$(_json_string "$(_hostname)")" "$(_json_string "$1")" "$(_json_string "$2")" \
        "$(_json_string "$3")" "$(_json_string "$(_iso_timestamp)")" | _notify_post "$CUSTOM_WEBHOOK_URL"
}

# ── Interactive setup ───────────────────────────────────────

notify_setup_menu() {
    while true; do
        notify_load_config
        local toggle="Disable all notifications"
        [[ "$NOTIFY_ENABLED" == "yes" ]] || toggle="Enable notifications"
        local opts=(
            "Setup Telegram notifications"
            "Setup Discord notifications"
            "Setup custom webhook"
            "Test notifications"
            "$toggle"
            "View current config"
            "Back"
        )
        local descs=(
            "$(_notify_status "$TELEGRAM_BOT_TOKEN")"
            "$(_notify_status "$DISCORD_WEBHOOK_URL")"
            "$(_notify_status "$CUSTOM_WEBHOOK_URL")"
            "Send a test message to every channel"
            "Notifications are $([[ "$NOTIFY_ENABLED" == "yes" ]] && echo on || echo off)"
            ""
            ""
        )

        if tui_menu "Notification Settings" opts descs; then
            case $MENU_RESULT in
                0) _notify_setup_telegram ;;
                1) _notify_setup_url "Discord" discord DISCORD_WEBHOOK_URL "Server settings > Integrations > Webhooks: create one and copy its URL" ;;
                2) _notify_setup_url "Custom webhook" webhook CUSTOM_WEBHOOK_URL "POST requests with a JSON body will be sent to your URL" ;;
                3) _notify_test_all ;;
                4) _notify_toggle ;;
                5) _notify_view_config ;;
                6) return ;;
            esac
            tui_pause
        else
            return
        fi
    done
}

_notify_status() {
    if [[ -n "$1" ]]; then echo "${C_GREEN}configured${C_RESET}"; else echo "${C_DIM}not set${C_RESET}"; fi
}

_notify_save_config() {
    dry_run_guard "save notification settings" && return 0
    local tmp dir="${NOTIFY_CONFIG%/*}"
    mkdir -p "$dir" && tmp=$(umask 077 && mktemp "${NOTIFY_CONFIG}.XXXXXX") || { msg_err "Cannot write to ${dir}"; return 1; }
    {
        echo "# Fortify notification config"
        local key
        for key in NOTIFY_ENABLED TELEGRAM_BOT_TOKEN TELEGRAM_CHAT_ID DISCORD_WEBHOOK_URL CUSTOM_WEBHOOK_URL \
                   NOTIFY_ON_SCORE_DROP NOTIFY_ON_PROFILE NOTIFY_ON_UPDATE; do
            echo "${key}=${!key}"
        done
    } > "$tmp" && mv -f "$tmp" "$NOTIFY_CONFIG" || { msg_err "Config could not be saved"; return 1; }
    msg_ok "Config saved to ${NOTIFY_CONFIG}"
}

# Ask for a value without showing the old one: _notify_ask <prompt> <variable>
_notify_ask() {
    local answer hint=""
    [[ -n "${!2}" ]] && hint=" (Enter = keep the current one, - = remove)"
    answer=$(tui_prompt "${1}${hint}") || return 1
    answer="${answer//[[:space:]]/}"
    case "$answer" in
        "") ;;
        -)  printf -v "$2" '%s' "" ;;
        *)  printf -v "$2" '%s' "$answer" ;;
    esac
}

_notify_setup_telegram() {
    msg_header "Telegram Setup"
    echo -e "  ${C_DIM}1. Message @BotFather on Telegram, create a bot, copy the token${C_RESET}"
    echo -e "  ${C_DIM}2. Send your bot a message (or add it to a group)${C_RESET}"
    echo -e "  ${C_DIM}3. Get the chat ID, for example from @userinfobot${C_RESET}\n"

    local old_token="$TELEGRAM_BOT_TOKEN" old_chat="$TELEGRAM_CHAT_ID" problem=""
    _notify_ask "Bot token" TELEGRAM_BOT_TOKEN || return 0
    if [[ -z "$TELEGRAM_BOT_TOKEN" ]]; then
        [[ -n "$old_token" ]] && { TELEGRAM_CHAT_ID=""; _notify_save_config; }
        return 0
    fi
    [[ "$TELEGRAM_BOT_TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]{20,}$ ]] || problem="This is not a bot token (it looks like 123456789:AAE...)"
    if [[ -z "$problem" ]]; then
        _notify_ask "Chat ID" TELEGRAM_CHAT_ID
        [[ "$TELEGRAM_CHAT_ID" =~ ^(-?[0-9]+|@[A-Za-z0-9_]+)$ ]] || problem="This is not a chat ID (a number, or @channelname)"
    fi
    if [[ -n "$problem" ]]; then
        TELEGRAM_BOT_TOKEN="$old_token"; TELEGRAM_CHAT_ID="$old_chat"
        msg_err "$problem"
        return 1
    fi
    NOTIFY_ENABLED="yes"
    _notify_save_config && _notify_test_channel telegram
}

# _notify_setup_url <name> <channel> <variable> <hint>
_notify_setup_url() {
    local old="${!3}"
    msg_header "$1 Setup"
    echo -e "  ${C_DIM}${4}${C_RESET}\n"
    _notify_ask "Webhook URL" "$3" || return 0
    if [[ -n "${!3}" && ! "${!3}" =~ ^https?://[^[:space:]\"\\]+$ ]]; then
        printf -v "$3" '%s' "$old"
        msg_err "Invalid URL: it must start with https://"
        return 1
    fi
    [[ "${!3}" == http://* ]] && msg_warn "This URL does not use HTTPS — messages are sent in plain text"
    [[ -z "${!3}" && -z "$old" ]] && return 0
    [[ -n "${!3}" ]] && NOTIFY_ENABLED="yes"
    _notify_save_config || return 1
    if [[ -n "${!3}" ]]; then _notify_test_channel "$2"; fi
}

_notify_test_channel() {
    dry_run_guard "send a test message (${1})" && return 0
    msg_info "Sending a test message to ${1}..."
    if "_notify_${1}" "Test notification" "Notifications from this server are working. You will hear about score drops, applied profiles and updates." "success"; then
        msg_ok "${1}: delivered"
    else
        msg_err "${1}: not delivered — check the settings (details in ${FORTIFY_LOG})"
        return 1
    fi
}

_notify_test_all() {
    local channel channels
    channels=$(_notify_channels)
    if [[ -z "$channels" ]]; then
        msg_warn "No notification channel is set up yet"
        return 1
    fi
    [[ "$NOTIFY_ENABLED" == "yes" ]] || msg_warn "Notifications are switched off — this is only a test"
    for channel in $channels; do _notify_test_channel "$channel"; done
}

_notify_toggle() {
    if [[ "$NOTIFY_ENABLED" == "yes" ]]; then
        NOTIFY_ENABLED="no"
        _notify_save_config && msg_done "All notifications disabled"
    elif [[ -z "$(_notify_channels)" ]]; then
        msg_warn "Set up a channel first"
    else
        NOTIFY_ENABLED="yes"
        _notify_save_config && msg_done "Notifications enabled"
    fi
}

_notify_view_config() {
    msg_header "Notification Config"
    if [[ -f "$NOTIFY_CONFIG" ]]; then
        # Webhook URLs are secrets too: whoever has one can post
        sed -E 's/^([A-Z_]*(TOKEN|URL)=).+/\1********/; s/^/  /' "$NOTIFY_CONFIG"
    else
        msg_info "No notification config found"
    fi
}
