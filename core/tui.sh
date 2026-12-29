#!/usr/bin/env bash
set -euo pipefail
# Fortify — core/tui.sh
# Pure ANSI TUI framework: box drawing, menus, prompts, spinners, progress bars

# ── Box drawing characters (Unicode) ────────────────────────
readonly BOX_TL="╔" BOX_TR="╗" BOX_BL="╚" BOX_BR="╝"
readonly BOX_H="═" BOX_V="║"
readonly BOX_LT="╠" BOX_RT="╣"  # left/right T-junction
readonly BOX_THIN_TL="┌" BOX_THIN_TR="┐" BOX_THIN_BL="└" BOX_THIN_BR="┘"
readonly BOX_THIN_H="─" BOX_THIN_V="│"
readonly BOX_TREE_T="├" BOX_TREE_L="└" BOX_TREE_V="│"

# ── Cursor & screen control ─────────────────────────────────
_tui_esc()       { [[ -t 1 ]] && printf '%b' "$1"; return 0; }
cursor_hide()    { _tui_esc '\033[?25l'; }
cursor_show()    { _tui_esc '\033[?25h'; }
cursor_home()    { _tui_esc '\033[H'; }
cursor_goto()    { _tui_esc "\033[${1};${2}H"; }  # row, col
screen_clear()   { _tui_esc '\033[2J\033[H'; }
_TUI_ALT_SCREEN=0
screen_alt_on()  { _tui_esc '\033[?1049h'; _TUI_ALT_SCREEN=1; }
screen_alt_off() { [[ $_TUI_ALT_SCREEN -eq 1 ]] && _tui_esc '\033[?1049l'; _TUI_ALT_SCREEN=0; }
line_clear()     { _tui_esc '\033[2K\r'; }

# ── Cleanup & signals ───────────────────────────────────────
_TUI_SAVED_STTY=""
_TUI_READY=0          # tui_init ran
_TUI_CRITICAL=0       # inside a change that must not be cut in half
_TUI_PENDING=""       # exit code of a signal that waits for the end of it

_tui_cleanup() {
    spinner_stop 2>/dev/null || true
    cursor_show 2>/dev/null || true
    screen_alt_off 2>/dev/null || true
    # Restore original terminal state if saved
    if [[ -t 0 ]]; then
        if [[ -n "$_TUI_SAVED_STTY" ]]; then
            stty "$_TUI_SAVED_STTY" 2>/dev/null || true
        else
            stty echo 2>/dev/null || true
        fi
    fi
}

_tui_save_terminal() {
    _TUI_SAVED_STTY=""
    [[ -t 0 ]] && _TUI_SAVED_STTY=$(stty -g 2>/dev/null || true)
    return 0
}

# A signal must end the program. A trap that only cleans up would let the menu go on,
# and a menu without a terminal reads "Enter" forever.
_tui_on_signal() {
    if [[ $_TUI_CRITICAL -gt 0 ]]; then _TUI_PENDING="$1"; return 0; fi
    exit "$1"
}

_tui_set_traps() {
    trap '_tui_on_signal 130' INT
    trap '_tui_on_signal 143' TERM
    trap '_tui_on_signal 129' HUP
}

tui_init() {
    _tui_save_terminal
    _TUI_READY=1
    trap _tui_cleanup EXIT
    _tui_set_traps
    # Handle terminal resize — update cached dimensions
    trap '_tui_update_dims' WINCH 2>/dev/null || true
}

# Between these two, Ctrl-C and a lost connection cannot stop a half-made change.
# (Ignored signals are also ignored by the commands we start.)
tui_critical_begin() {
    _TUI_CRITICAL=$((_TUI_CRITICAL + 1))
    [[ $_TUI_CRITICAL -eq 1 ]] || return 0
    trap '' INT HUP
    trap '_tui_on_signal 143' TERM
}
tui_critical_end() {
    [[ $_TUI_CRITICAL -gt 0 ]] && _TUI_CRITICAL=$((_TUI_CRITICAL - 1))
    [[ $_TUI_CRITICAL -eq 0 ]] || return 0
    if [[ $_TUI_READY -eq 1 ]]; then _tui_set_traps; else trap - INT HUP TERM; fi
    if [[ -n "$_TUI_PENDING" ]]; then exit "$_TUI_PENDING"; fi
}

# Input is gone (terminal closed): stop the whole program, also from inside $( )
_tui_input_lost() {
    [[ $_TUI_READY -eq 1 && $_TUI_CRITICAL -eq 0 ]] && kill -HUP $$ 2>/dev/null
    return 1
}

# ── Terminal dimensions (cached, updated on resize) ───────
_TUI_COLS=0
_TUI_ROWS=0
_tui_update_dims() {
    _TUI_COLS=$(tput cols 2>/dev/null || echo 80)
    _TUI_ROWS=$(tput lines 2>/dev/null || echo 24)
}

tui_cols() {
    [[ $_TUI_COLS -eq 0 ]] && _tui_update_dims
    echo "$_TUI_COLS"
}

tui_rows() {
    [[ $_TUI_ROWS -eq 0 ]] && _tui_update_dims
    echo "$_TUI_ROWS"
}

# ── String repeat ───────────────────────────────────────────
str_repeat() {
    local char="$1"
    local count="$2"
    local i
    local result=""
    for (( i=0; i<count; i++ )); do
        result+="$char"
    done
    printf '%s' "$result"
}

# ── Calculate visible display width (strip ANSI, handle wide chars) ──
str_visible_len() {
    local str="$1"
    # Expand literal escape sequences, strip ANSI codes, measure display width
    # wc -L correctly handles wide Unicode chars (⚡⚠ = 2 columns each)
    printf '%b' "$str" | sed $'s/\x1b\[[0-9;?]*[a-zA-Z]//g' | wc -L
}

# ── Draw box ────────────────────────────────────────────────
# tui_box_top <width>
tui_box_top() {
    local w="$1"
    local inner=$((w - 2))
    printf '%b%s%s%s%b\n' "${C_CYAN}" "${BOX_TL}" "$(str_repeat "$BOX_H" "$inner")" "${BOX_TR}" "${C_RESET}"
}

# tui_box_bottom <width>
tui_box_bottom() {
    local w="$1"
    local inner=$((w - 2))
    printf '%b%s%s%s%b\n' "${C_CYAN}" "${BOX_BL}" "$(str_repeat "$BOX_H" "$inner")" "${BOX_BR}" "${C_RESET}"
}

# tui_box_separator <width>
tui_box_sep() {
    local w="$1"
    local inner=$((w - 2))
    printf '%b%s%s%s%b\n' "${C_CYAN}" "${BOX_LT}" "$(str_repeat "$BOX_H" "$inner")" "${BOX_RT}" "${C_RESET}"
}

# tui_box_line <width> <text> [align: left|center|right]
tui_box_line() {
    local w="$1"
    local text="$2"
    local align="${3:-left}"
    local inner=$((w - 2))
    local visible_len
    visible_len=$(str_visible_len "$text")
    local padding=$((inner - visible_len))

    if [[ $padding -lt 0 ]]; then
        # Truncate: expand escapes first, then walk visible chars
        local expanded
        expanded=$(printf '%b' "$text")
        local truncated="" vis_count=0 i=0 raw_len=${#expanded}
        local max_vis=$((inner - 1))  # Reserve 1 char for ellipsis
        while [[ $i -lt $raw_len && $vis_count -lt $max_vis ]]; do
            local ch="${expanded:$i:1}"
            if [[ "$ch" == $'\033' ]]; then
                local seq="$ch"
                i=$((i + 1))
                while [[ $i -lt $raw_len ]]; do
                    ch="${expanded:$i:1}"
                    seq+="$ch"
                    i=$((i + 1))
                    [[ "$ch" =~ [a-zA-Z] ]] && break
                done
                truncated+="$seq"
            else
                local ch_w=1
                [[ "$ch" == [[:ascii:]] ]] || ch_w=$(str_visible_len "$ch")
                [[ $((vis_count + ch_w)) -gt $max_vis ]] && break
                truncated+="$ch"
                vis_count=$((vis_count + ch_w))
                i=$((i + 1))
            fi
        done
        # Use already-expanded text (actual ESC bytes, not literal \033)
        text="${truncated}$(printf '%b' "${C_RESET}")…"
        padding=$((max_vis - vis_count))
    fi

    local lborder rborder
    lborder=$(printf '%b' "${C_CYAN}${BOX_V}${C_RESET}")
    rborder=$(printf '%b' "${C_CYAN}${BOX_V}${C_RESET}")
    local expanded_text
    expanded_text=$(printf '%b' "$text")
    local spaces
    spaces=$(str_repeat ' ' "$padding")

    case "$align" in
        center)
            local left_pad=$((padding / 2))
            local right_pad=$((padding - left_pad))
            printf '%s%s%s%s%s\n' "$lborder" "$(str_repeat ' ' "$left_pad")" "$expanded_text" "$(str_repeat ' ' "$right_pad")" "$rborder"
            ;;
        right)
            printf '%s%s%s%s\n' "$lborder" "$spaces" "$expanded_text" "$rborder"
            ;;
        *)  # left
            printf '%s%s%s%s\n' "$lborder" "$expanded_text" "$spaces" "$rborder"
            ;;
    esac
}

# Empty line inside box
tui_box_empty() {
    tui_box_line "$1" ""
}

# ── Thin box (for inner sections) ───────────────────────────
tui_thin_box_top() {
    local w="$1"
    local inner=$((w - 2))
    echo -e "  ${C_DIM}${BOX_THIN_TL}$(str_repeat "$BOX_THIN_H" "$inner")${BOX_THIN_TR}${C_RESET}"
}

tui_thin_box_bottom() {
    local w="$1"
    local inner=$((w - 2))
    echo -e "  ${C_DIM}${BOX_THIN_BL}$(str_repeat "$BOX_THIN_H" "$inner")${BOX_THIN_BR}${C_RESET}"
}

tui_thin_box_line() {
    local w="$1"
    local text="$2"
    local inner=$((w - 2))
    local visible_len
    visible_len=$(str_visible_len "$text")
    local padding=$((inner - visible_len - 1))  # -1 accounts for leading space before text
    [[ $padding -lt 0 ]] && padding=0
    echo -e "  ${C_DIM}${BOX_THIN_V}${C_RESET} ${text}$(str_repeat ' ' "$padding")${C_DIM}${BOX_THIN_V}${C_RESET}"
}

# ── Progress bar ────────────────────────────────────────────
# tui_progress_bar <current> <max> <width> [color]
tui_progress_bar() {
    local current="$1"
    local max="$2"
    local width="${3:-20}"
    local color="${4:-}"

    local pct=0
    if [[ $max -gt 0 ]]; then
        pct=$((current * 100 / max))
        [[ $pct -gt 100 ]] && pct=100
    fi
    local filled=0
    [[ $max -gt 0 ]] && filled=$((current * width / max))
    [[ $filled -gt $width ]] && filled=$width
    local empty=$((width - filled))

    # Color based on percentage if not specified
    if [[ -z "$color" ]]; then
        if [[ $pct -ge 80 ]]; then
            color="${C_GREEN}"
        elif [[ $pct -ge 60 ]]; then
            color="${C_YELLOW}"
        elif [[ $pct -ge 40 ]]; then
            color="${C_BYELLOW}"
        else
            color="${C_RED}"
        fi
    fi

    local bar="${color}"
    bar+=$(str_repeat "█" "$filled")
    bar+="${C_DIM}"
    bar+=$(str_repeat "░" "$empty")
    bar+="${C_RESET}"

    echo -e "${bar} ${current}/${max}"
}

# ── Security grade ──────────────────────────────────────────
tui_grade() {
    local score="$1"
    local grade color
    if [[ $score -ge 90 ]]; then
        grade="A+" color="${C_BGREEN}"
    elif [[ $score -ge 80 ]]; then
        grade="A"  color="${C_GREEN}"
    elif [[ $score -ge 70 ]]; then
        grade="B"  color="${C_YELLOW}"
    elif [[ $score -ge 60 ]]; then
        grade="C"  color="${C_BYELLOW}"
    elif [[ $score -ge 40 ]]; then
        grade="D"  color="${C_RED}"
    else
        grade="F"  color="${C_BRED}"
    fi
    echo -e "${color}[${grade}]${C_RESET}"
}

# ── Spinner ─────────────────────────────────────────────────
_SPINNER_FRAMES=("⠋" "⠙" "⠹" "⠸" "⠼" "⠴" "⠦" "⠧" "⠇" "⠏")
_SPINNER_PID=""

spinner_start() {
    local msg="${1:-Working...}"
    if [[ ! -t 2 ]]; then return 0; fi
    spinner_stop
    (
        trap - INT TERM HUP EXIT WINCH
        set +e  # Spinner: broken pipe on terminal disconnect is not an error
        local i=0
        while true; do
            echo -ne "\r ${C_CYAN}${_SPINNER_FRAMES[$i]}${C_RESET} ${msg} " >&2
            i=$(( (i + 1) % ${#_SPINNER_FRAMES[@]} ))
            sleep 0.1
        done
    ) </dev/null &
    _SPINNER_PID=$!
}

spinner_stop() {
    if [[ -n "$_SPINNER_PID" ]]; then
        kill "$_SPINNER_PID" 2>/dev/null || true
        wait "$_SPINNER_PID" 2>/dev/null || true
        _SPINNER_PID=""
        echo -ne '\033[2K\r' >&2
    fi
}

# ── Read single keypress ───────────────────────────────────
# Sets KEY: the character pressed, "" for Enter, UP/DOWN/LEFT/RIGHT/ESC, or "EOF" when the
# terminal is gone (the program then ends). It sets a variable instead of printing because
# "$(read_key)" would hold back signals until the next key.
KEY=""
read_key() {
    local key="" key2="" key3=""
    KEY=""
    if ! IFS= read -rn1 key; then
        KEY="EOF"
        _tui_input_lost || return 0
    fi
    if [[ "$key" != $'\x1b' ]]; then KEY="$key"; return 0; fi
    # Escape sequence (arrow keys)
    KEY="ESC"
    IFS= read -rsn1 -t 0.5 key2 2>/dev/null || true
    if [[ "$key2" == "[" || "$key2" == "O" ]]; then
        IFS= read -rsn1 -t 0.5 key3 2>/dev/null || true
        # Longer sequences (Delete, Page Up, F-keys) end in a letter or ~
        case "$key3" in
            A) KEY="UP" ;;
            B) KEY="DOWN" ;;
            C) KEY="RIGHT" ;;
            D) KEY="LEFT" ;;
        esac
    fi
    # Flush any remaining buffered input from fast key repeats
    while IFS= read -rsn1 -t 0.01 _ 2>/dev/null; do :; done
}

# ── Menu system ─────────────────────────────────────────────
# tui_menu <title> <options_array_name> <descriptions_array_name>
# Returns: selected index (0-based) in $MENU_RESULT
MENU_RESULT=""

# Keys for menu items: 1-9, then a-p (q is "quit")
readonly _MENU_KEYS="123456789abcdefghijklmnop"
_menu_key()   { local k="${_MENU_KEYS:$1:1}"; echo "${k:- }"; }
_menu_index() { local rest="${_MENU_KEYS%%"${1,,}"*}"; echo "${#rest}"; }

tui_menu() {
    local title="$1"
    local -n _menu_opts="$2"
    local -n _menu_descs="$3"
    local selected=0 i
    local count=${#_menu_opts[@]}

    local w
    w=$(get_term_width)
    [[ $w -gt 68 ]] && w=68

    while true; do
        # Full clean redraw each time (reliable across all terminals)
        _tui_esc '\033[H\033[J'  # cursor home + clear to end

        tui_box_top "$w"
        tui_box_line "$w" "  ${C_BOLD}${title}${C_RESET}" "left"
        tui_box_sep "$w"
        tui_box_empty "$w"

        for i in "${!_menu_opts[@]}"; do
            local prefix=" "
            local label="${_menu_opts[$i]}"
            local num_label=""
            # Quick access keys: 1-9, then a, b, c...
            num_label="${C_DIM}$(_menu_key "$i").${C_RESET} "

            if [[ $i -eq $selected ]]; then
                prefix="${C_CYAN}${C_BOLD}▸${C_RESET}"
                label="${C_CYAN}${C_BOLD}${_menu_opts[$i]}${C_RESET}"
            fi

            tui_box_line "$w" "  ${prefix} ${num_label}${label}"
        done

        tui_box_bottom "$w"

        # Show description of highlighted item
        local _sel_desc="${_menu_descs[$selected]:-}"
        if [[ -n "$_sel_desc" ]]; then
            local _clean_desc
            _clean_desc=$(printf '%b' "$_sel_desc" | sed $'s/\x1b\[[0-9;]*[a-zA-Z]//g')
            printf '\n  %b%s%b\n' "${C_DIM}" "$_clean_desc" "${C_RESET}"
        else
            printf '\n'
        fi

        # Input prompt
        cursor_show
        printf '  %bEnter choice:%b ' "${C_CYAN}" "${C_RESET}"

        local key
        read_key; key="$KEY"
        case "$key" in
            UP)
                [[ $selected -gt 0 ]] && selected=$((selected - 1))
                ;;
            DOWN)
                [[ $selected -lt $((count - 1)) ]] && selected=$((selected + 1))
                ;;
            ""|" ")  # Enter or Space
                MENU_RESULT=$selected
                cursor_hide
                return 0
                ;;
            q|Q|0|EOF)
                MENU_RESULT=-1
                cursor_hide
                return 1
                ;;
            [1-9a-pA-P])
                local adj
                adj=$(_menu_index "$key")
                if [[ $adj -lt $count ]]; then
                    MENU_RESULT=$adj
                    cursor_hide
                    return 0
                fi
                ;;
        esac
        cursor_hide
    done
}

# ── Simple prompt ───────────────────────────────────────────
tui_prompt() {
    local prompt="$1"
    local default="${2:-}"
    local max_len="${3:-512}"  # Max input length (prevents abuse)
    local result
    if [[ -n "$default" ]]; then
        echo -ne " ${C_CYAN}${prompt}${C_RESET} ${C_DIM}[${default}]${C_RESET}: " >&2
    else
        echo -ne " ${C_CYAN}${prompt}${C_RESET}: " >&2
    fi
    if ! read -r result && [[ -z "$result" ]]; then
        # No terminal any more: do not go on with default answers
        _tui_input_lost || return 1
    fi
    result="${result:-$default}"
    # Enforce max length and strip control characters (security)
    result="${result:0:$max_len}"
    # Remove control chars except tab (prevent terminal injection)
    result=$(printf '%s' "$result" | tr -d '\001-\010\013-\037\177')
    printf '%s\n' "$result"
}

# ── Validated prompt (retries on invalid input) ────────────
# tui_prompt_validated <prompt> <validator_func> [max_attempts] [default]
# validator_func receives the input and returns 0 (valid) or 1 (invalid)
tui_prompt_validated() {
    local prompt="$1" validator="$2" max_attempts="${3:-3}" default="${4:-}"
    local attempt result
    for (( attempt=1; attempt<=max_attempts; attempt++ )); do
        result=$(tui_prompt "$prompt" "$default") || return 1
        [[ -z "$result" && -z "$default" ]] && { msg_warn "Input required" >&2; continue; }
        if "$validator" "$result" 2>/dev/null; then
            printf '%s\n' "$result"
            return 0
        fi
        msg_warn "Invalid input: ${result} (attempt ${attempt}/${max_attempts})" >&2
    done
    msg_err "Max attempts reached" >&2
    return 1
}

# ── Multi-select (checkbox) ─────────────────────────────────
# tui_multiselect <title> <options_array_name> <selected_array_name>
# selected_array should be pre-filled with 0 or 1 for each option
# Modifies selected_array in place
tui_multiselect() {
    local title="$1"
    local -n ms_opts="$2"
    local -n ms_selected="$3"
    local cursor=0 i
    local count=${#ms_opts[@]}

    local w
    w=$(get_term_width)
    [[ $w -gt 68 ]] && w=68

    while true; do
        _tui_esc '\033[H\033[J'

        tui_box_top "$w"
        tui_box_line "$w" "  ${C_BOLD}${title}${C_RESET}"
        tui_box_sep "$w"
        tui_box_empty "$w"

        for i in "${!ms_opts[@]}"; do
            local checkbox
            if [[ ${ms_selected[i]:-0} -ne 0 ]]; then
                checkbox="${C_GREEN}[■]${C_RESET}"
            else
                checkbox="${C_DIM}[ ]${C_RESET}"
            fi

            local label="${ms_opts[$i]}"
            local key_label
            key_label="${C_DIM}$(_menu_key "$i").${C_RESET} "

            if [[ $i -eq $cursor ]]; then
                label="${C_CYAN}${C_BOLD}${ms_opts[$i]}${C_RESET}"
            fi

            tui_box_line "$w" "  ${checkbox} ${key_label}${label}"
        done

        tui_box_bottom "$w"

        printf '\n  %bSpace toggle  Enter confirm  0 cancel%b\n' "${C_DIM}" "${C_RESET}"
        printf '  %bEnter choice:%b ' "${C_CYAN}" "${C_RESET}"
        cursor_show

        local key
        read_key; key="$KEY"
        cursor_hide
        case "$key" in
            UP)    [[ $cursor -gt 0 ]] && cursor=$((cursor - 1)) ;;
            DOWN)  [[ $cursor -lt $((count - 1)) ]] && cursor=$((cursor + 1)) ;;
            " ")   ms_selected[$cursor]=$(( 1 - ${ms_selected[cursor]:-0} )) ;;
            "")    return 0 ;;  # Enter = confirm
            0|q|Q|EOF) return 1 ;;  # Cancel
            [1-9a-pA-P])
                local adj
                adj=$(_menu_index "$key")
                if [[ $adj -lt $count ]]; then
                    ms_selected[$adj]=$(( 1 - ${ms_selected[adj]:-0} ))
                    cursor=$adj
                fi
                ;;
        esac
    done
}

# ── Status line for dashboard ───────────────────────────────
tui_status_line() {
    local label="$1"
    local value="$2"
    local status="${3:-neutral}"  # green, yellow, red, neutral

    local color
    case "$status" in
        green)   color="${C_GREEN}" ;;
        yellow)  color="${C_YELLOW}" ;;
        red)     color="${C_RED}" ;;
        *)       color="${C_WHITE}" ;;
    esac

    local sym
    case "$status" in
        green)   sym="${C_GREEN}${SYM_CHECK}${C_RESET}" ;;
        yellow)  sym="${C_YELLOW}${SYM_WARN}${C_RESET}" ;;
        red)     sym="${C_RED}${SYM_CROSS}${C_RESET}" ;;
        *)       sym="${C_DIM}${SYM_BULLET}${C_RESET}" ;;
    esac

    echo -e "  ${sym} ${label}: ${color}${value}${C_RESET}"
}

# ── Tree display (for detected services) ────────────────────
tui_tree_item() {
    local is_last="$1"
    local label="$2"
    local status="${3:-neutral}"

    local connector
    if [[ "$is_last" == "1" ]]; then
        connector="${BOX_TREE_L}${BOX_THIN_H}${BOX_THIN_H}"
    else
        connector="${BOX_TREE_T}${BOX_THIN_H}${BOX_THIN_H}"
    fi

    local sym
    case "$status" in
        green)   sym="${C_GREEN}${SYM_CHECK}${C_RESET}" ;;
        yellow)  sym="${C_YELLOW}${SYM_WARN}${C_RESET}" ;;
        red)     sym="${C_RED}${SYM_CROSS}${C_RESET}" ;;
        *)       sym="${C_DIM}${SYM_BULLET}${C_RESET}" ;;
    esac

    echo -e "  ${C_DIM}${connector}${C_RESET} ${sym} ${label}"
}

# ── Pause / wait for key ────────────────────────────────────
tui_pause() {
    local msg="${1:-Press any key to continue...}"
    echo ""
    if [[ -t 0 ]]; then
        echo -ne " ${C_DIM}${msg}${C_RESET} "
        read -rsn1 || true
    fi
    echo ""
}

# ── Alert box ───────────────────────────────────────────────
tui_alert() {
    local type="$1"  # info, warn, error, success
    local title="$2"
    local body="$3"

    local color sym
    case "$type" in
        success) color="${C_GREEN}"  sym="${SYM_CHECK}" ;;
        warn)    color="${C_YELLOW}" sym="${SYM_WARN}" ;;
        error)   color="${C_RED}"    sym="${SYM_CROSS}" ;;
        *)       color="${C_CYAN}"   sym="${SYM_ARROW}" ;;
    esac

    echo ""
    echo -e " ${color}${sym} ${C_BOLD}${title}${C_RESET}"
    echo -e "   ${body}"
    echo ""
}

# ── Confirmation dialog ─────────────────────────────────────
tui_confirm() {
    local msg="$1"
    local default="${2:-n}"

    local hint
    [[ "$default" == "y" ]] && hint="${C_BOLD}Y${C_RESET}/n" || hint="y/${C_BOLD}N${C_RESET}"

    local answer="" got=0
    echo -ne "\n ${C_YELLOW}${SYM_WARN}${C_RESET} ${msg} [${hint}] "
    read -rsn1 answer && got=1
    [[ -t 0 ]] && { read -r -t 0.01 -n 10000 _ 2>/dev/null || true; }  # flush remaining input
    echo ""
    [[ $got -eq 1 ]] || return 1     # no terminal: never a yes
    answer="${answer:-$default}"
    [[ "${answer,,}" == "y" ]]
}

# Yes/no question that answers itself with "no" after some seconds.
# Used when silence means that the person has lost the connection.
# tui_confirm_timeout <question> <seconds>
tui_confirm_timeout() {
    local msg="$1" end=$((SECONDS + $2)) answer rc left
    while read -r -t 0.01 -n 10000 _ 2>/dev/null; do :; done
    echo ""
    while (( (left = end - SECONDS) > 0 )); do
        printf '\r %b%s%b %s [y/n] %b(%ds)%b  ' "$C_YELLOW" "$SYM_WARN" "$C_RESET" "$msg" "$C_DIM" "$left" "$C_RESET" 2>/dev/null
        answer=""
        if [[ -t 1 ]]; then read -rsn1 -t 1 answer; rc=$?; else read -rsn1 -t "$left" answer; rc=$?; fi
        case "${rc}:${answer,,}" in
            0:y) echo ""; return 0 ;;
            0:n) echo ""; return 1 ;;
            0:*) ;;                       # another key: ask again
            *)   [[ $rc -gt 128 ]] || { echo "" 2>/dev/null; return 1; } ;;   # >128 = this second is over
        esac
    done
    echo ""
    return 1
}
