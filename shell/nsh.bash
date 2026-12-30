# nsh — Natural Shell integration for bash
# Eval this: eval "$(nsh init bash)"

# Scripts, scp and rsync must not notice nsh, so everything up to the last line is for interactive
# shells only. A `return` here would also end the .bashrc that evaluates this text.
if [[ $- == *i* ]]; then

# Auto-wrap once so init and daemon share the same session identity.
if [[ -z "${NSH_PTY_ACTIVE:-}" && -z "${NSH_NO_WRAP:-}" ]] && [[ -t 0 && -t 1 ]]; then
    export NSH_WRAP_SESSION_ID="${NSH_WRAP_SESSION_ID:-__SESSION_ID__}"
    # Wrap this shell, not $SHELL. In a login shell $BASH can be the account's shell instead.
    for _nsh_shell in "$BASH" "${SHELL:-}" "$(type -P bash)"; do
        [[ "${_nsh_shell##*/}" == *bash* ]] && break
    done
    # The wrapped shell must read the same start-up files as this one
    _nsh_login=--no-login
    shopt -q login_shell && _nsh_login=""
    exec nsh wrap ${_nsh_shell:+--shell "$_nsh_shell" $_nsh_login}
    return 0
fi

# ── WSL detection ───────────────────────────────────────
if [[ -f /proc/version ]] && grep -qi microsoft /proc/version 2>/dev/null; then
    export NSH_IS_WSL=1
fi

__nsh_clear_pending_command() {
    [[ -z "${NSH_SESSION_ID:-}" ]] && return 0
    command rm -f "$HOME/.nsh/pending_${NSH_SESSION_ID}.json" 2>/dev/null
}

__nsh_load_suppressed_exit_codes() {
    local codes
    if codes="$(command nsh session suppressed-exit-codes 2>/dev/null)"; then
        export NSH_HINT_SUPPRESSED_EXIT_CODES="$codes"
    else
        export NSH_HINT_SUPPRESSED_EXIT_CODES="130 137 141 143"
    fi
}

__nsh_is_suppressed_exit_code() {
    local code="$1"
    local c
    for c in $NSH_HINT_SUPPRESSED_EXIT_CODES; do
        [[ "$c" == "$code" ]] && return 0
    done
    return 1
}

__nsh_query_ignore_exit_code() {
    # Only `ignore` and `ignore <number>`; anything else is a question
    local IFS=' '
    local question="$*" code=""
    case "$question" in
        ignore) code="${NSH_LAST_FAILED_EXIT_CODE:-}" ;;
        "ignore "|"ignore "*[!0-9]*) return 1 ;;
        "ignore "*) code="${question#ignore }" ;;
        *) return 1 ;;
    esac

    if [[ -z "$code" || "$code" == "0" ]]; then
        printf '\x1b[2m  nsh: no recent failed exit code to ignore\x1b[0m\n' >&2
        return 0
    fi

    if command nsh session ignore-exit-code --code "$code" >/dev/null 2>&1; then
        __nsh_load_suppressed_exit_codes
        printf '\x1b[2m  nsh: suppressed exit code %s for failure hints\x1b[0m\n' "$code" >&2
    else
        printf '\x1b[2m  nsh: failed to update suppressed exit codes\x1b[0m\n' >&2
    fi
    return 0
}

__nsh_emit_iterm2_cwd() {
    [[ "${NSH_NO_ITERM2_CWD:-}" == "1" ]] && return 0
    [[ -n "${TMUX:-}" || "${TERM:-}" == screen* ]] && return 0
    [[ "${TERM_PROGRAM:-}" == "iTerm.app" ]] || return 0
    local path="$PWD"
    path="${path//%/%25}"
    path="${path// /%20}"
    path="${path//#/%23}"
    path="${path//\?/%3F}"
    path="${path//;/%3B}"
    local host="${HOSTNAME:-localhost}"
    printf '\033]7;file://%s%s\033\\' "$host" "$path"
}

# ── CWD restore helper (definition only) ────────────────
__nsh_restore_last_cwd() {
    # A shell that was opened in a chosen folder stays there
    [[ "$PWD" -ef "$HOME" ]] || return 0
    local restore_cwd
    restore_cwd="$(command nsh session last-cwd --tty "$NSH_TTY" 2>/dev/null)" || return 0
    if [[ -n "$restore_cwd" && -d "$restore_cwd" && "$PWD" != "$restore_cwd" ]]; then
        builtin cd -- "$restore_cwd" 2>/dev/null || true
    fi
}

# ── Query functions ─────────────────────────────────────
nsh_query() { history -s -- "? $*"; __nsh_read_history; __nsh_clear_pending_command; __nsh_query_ignore_exit_code "$@" && return 0; __nsh_was_query=1; command nsh query -- "$@"; }
nsh_query_think() { history -s -- "?? $*"; __nsh_read_history; __nsh_clear_pending_command; __nsh_query_ignore_exit_code "$@" && return 0; __nsh_was_query=1; command nsh query --think -- "$@"; }
nsh_query_private() { history -s -- "?! $*"; __nsh_read_history; __nsh_clear_pending_command; __nsh_query_ignore_exit_code "$@" && return 0; __nsh_was_query=1; command nsh query --private -- "$@"; }

# ── State variables (non-clobbering on reload) ──────────
: "${__nsh_cmd:=}"
: "${__nsh_cmd_start:=}"
: "${__nsh_last_recorded_cmd:=}"
: "${__nsh_last_recorded_start:=}"
# Empty while a command line of the user runs, "-" while the prompt functions run. After that a
# number, which counts the checks for the next command line.
: "${__nsh_at_prompt:=}"
: "${__nsh_histcmd:=}"
: "${__nsh_history:=}"
: "${__nsh_history_number:=}"
: "${__nsh_history_text:=}"
: "${__nsh_first_command:=}" # of the newest history entry, "?" for a suggestion that has not run
: "${__nsh_trap_seen:=}"
: "${__nsh_prefill:=}"
: "${__nsh_reply_keys:=}"

# Newest history entry: whole, its number, and its text without indentation
__nsh_read_history() {
    __nsh_history="$(HISTTIMEFORMAT='' builtin history 1)"
    local text="${__nsh_history#"${__nsh_history%%[0-9]*}"}"
    __nsh_history_number="${text%%[!0-9]*}"
    text="${text#"$__nsh_history_number"??}"
    __nsh_history_text="${text#"${text%%[![:space:]]*}"}"
}

# Whether the command that is about to run is an entry in PROMPT_COMMAND. Bash prints commands with
# its own spacing, so this compares them without spaces.
__nsh_is_prompt_entry() {
    local LC_ALL=C IFS=$'\n' entries command="$BASH_COMMAND" char
    entries="${PROMPT_COMMAND[*]:-}"
    # Enough for most commands. The rest takes long for long texts in bash 3.2.
    [[ ${#command} -le ${#entries} && "$entries" == *"${command%%[[:space:]]*}"* ]] || return 1
    for char in $'\n' '&' '|'; do
        entries="${entries//$char/;}"
        command="${command//$char/;}"
    done
    for char in ' ' $'\t'; do
        entries="${entries//$char/}"
        command="${command//$char/}"
    done
    [[ ";$entries;" == *";$command;"* ]]
}

# Whether the user ran the newest history entry again and bash did not add it a second time
__nsh_is_same_line() {
    case "${HISTCONTROL:-}:${HISTIGNORE:-}" in
        *dups*|*both*|*"&"*) ;;
        *) return 1 ;; # bash adds every line that it does not hide
    esac
    if [[ "$__nsh_first_command" == "?" ]]; then
        [[ "$__nsh_history_text" == *"${BASH_COMMAND%%[[:space:]]*}"* ]] || return 1
    else
        [[ "$BASH_COMMAND" == "$__nsh_first_command" ]] || return 1
    fi
    # A signal trap that runs while readline waits for a key sees the old $BASH_COMMAND
    [[ "$(stty -a 2>/dev/null </dev/tty)" != *-icanon* ]]
}

# The first command of a line that the user entered
__nsh_command_start() {
    local last="$__nsh_history"
    __nsh_read_history
    # While a line of the user runs, $HISTCMD is the number of the newest entry. It is one higher
    # before that, for example in a function that PS0 calls. Old versions of bash always say 1.
    if ((__nsh_history_number && HISTCMD > __nsh_history_number)); then
        __nsh_history="$last"
        return
    fi
    __nsh_histcmd="$HISTCMD"
    if [[ -n "$__nsh_cmd" ]]; then
        # Bash 5 runs all lines of a pasted text before the next prompt. They are one command, as in
        # the other shells.
        if [[ "$__nsh_history" != "$last" ]]; then
            __nsh_first_command="$BASH_COMMAND"
            __nsh_cmd+=$'\n'"$__nsh_history_text"
        fi
        return
    fi
    # No new history entry: the same line again (ignoredups), or a line that bash keeps out of its
    # history, for example because it starts with a space. The latter is not for nsh either.
    if [[ "$__nsh_history" == "$last" ]] && ! __nsh_is_same_line; then
        # A loop must not repeat this check for each of its commands
        ((__nsh_at_prompt++ < 50)) || __nsh_at_prompt=""
        return
    fi
    __nsh_at_prompt=""
    __nsh_first_command="$BASH_COMMAND"
    __nsh_cmd_start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    __nsh_cmd_start_epoch=$(date +%s)
    __nsh_cmd="$__nsh_history_text"

    # Mark scrollback position for per-command output capture
    : "$(nsh daemon-send capture-mark --session "$NSH_SESSION_ID" 2>/dev/null)"

    # OSC 133;C — command output start marker for capture engine
    printf '\033]133;C\007'
}

# Bash runs this before every simple command, also for prompt functions, completions and key
# bindings. Only the first one after the prompt starts a command line of the user, or the first one
# of the next line. Bash 3.2 has no useful $HISTCMD, but shows a prompt before each line.
__nsh_debug_trap() {
    __nsh_trap_seen=1
    if [[ "$__nsh_at_prompt" == [1-9]* || (-n "$__nsh_cmd" && "$HISTCMD" != "$__nsh_histcmd") ]] &&
        [[ -z "${COMP_LINE+x}${READLINE_LINE+x}" && "$BASH_SUBSHELL" == 0 ]]; then
        case "$BASH_COMMAND" in
            ": nsh") ;; # ends each of our entries in PROMPT_COMMAND
            # With functrace the commands in our functions come here too
            __nsh_*) [[ -z "$__nsh_at_prompt" ]] || __nsh_at_prompt="-" ;;
            *) __nsh_is_prompt_entry || __nsh_command_start ;;
        esac
    fi
    # $? for the user's own trap code, when that follows. Otherwise 0, because with extdebug any
    # other status stops the command.
    [[ $# -lt 2 ]] || return "$1"
    return 0
}

# Our code in the traps and in PROMPT_COMMAND hands on the exit code of the user's command. The `&&`
# behind it keeps that from counting as one more failure: for the user's ERR trap, and for `set -e`,
# which would end the shell.

# These two put our code in front of what the user or another tool has in the trap.
# A trap prints as: trap -- '<code>' <signal>
__nsh_add_debug_trap() {
    local exit_code=$? current newline=$'\n'
    PROMPT_COMMAND="${PROMPT_COMMAND#__nsh_add_debug_trap && : nsh;}"
    current="$(trap -p DEBUG)"
    [[ "$current" == *__nsh_debug_trap* ]] && return $exit_code
    eval "set -- $current"
    # "$_" as the last argument keeps $_ for the user's next command
    if [[ -n "${3:-}" ]]; then
        trap "__nsh_debug_trap \$? \"\$_\" && : \"\$_\"$newline$3" DEBUG
    else
        trap '__nsh_debug_trap "$_"' DEBUG
    fi
    return $exit_code
}
__nsh_add_exit_trap() {
    local current newline=$'\n'
    current="$(trap -p EXIT)"
    [[ "$current" == *__nsh_cleanup* ]] && return
    eval "set -- $current"
    trap "__nsh_cleanup && :${3:+$newline$3}" EXIT
}

# Our last entry in PROMPT_COMMAND. The prompt functions of the user and of other tools come after
# it, because some of these tools take any command that runs after their own as the user's.
__nsh_prompt_done() {
    local exit_code=$?
    if [[ ${#FUNCNAME[@]} -eq 1 ]]; then
        __nsh_trap_seen=""
        # Our DEBUG trap runs before this test too, unless another one has replaced it
        [[ -n "$__nsh_trap_seen" ]] || __nsh_add_debug_trap
    elif [[ -z "$__nsh_trap_seen" && "$PROMPT_COMMAND" != __nsh_add_debug_trap* ]]; then
        # Another tool has replaced the trap and runs our entries inside a function of its own,
        # where the trap cannot be set. So do that once from outside, at the next prompt.
        PROMPT_COMMAND="__nsh_add_debug_trap && : nsh;$PROMPT_COMMAND"
    fi
    # Nothing may follow, it would count as the user's command
    __nsh_prompt_ready "$exit_code"
}
# Traced: otherwise the DEBUG trap of the shell does not exist inside a function
declare -ft __nsh_add_debug_trap __nsh_prompt_done

__nsh_prompt_ready() {
    __nsh_trap_seen=""
    [[ -z "$__nsh_prefill" ]] || __nsh_offer_prefill
    # Redact-next-command mechanism. Done here and not in the DEBUG trap, because that does not run
    # for a line that is only a subshell.
    local redact_next="$HOME/.nsh/redact_next_${NSH_SESSION_ID}"
    if [[ -f "$redact_next" ]]; then
        command touch "$HOME/.nsh/redact_active_${NSH_SESSION_ID}"
        command rm -f "$redact_next"
        # The output also needs a mark, because a slow terminal can take it after the command has ended
        printf '\033]133;A;nsh=hidden\007'
    fi
    __nsh_at_prompt=1
    return "$1"
}

__nsh_prompt_command() {
    local exit_code=$?

    # OSC 133;D — command finished with exit code
    printf '\033]133;D;%d\007' "$exit_code"
    # OSC 133;A — prompt start
    printf '\033]133;A\007'

    # Capture and clear state immediately
    local cmd="$__nsh_cmd"
    local start="$__nsh_cmd_start"
    local was_query="${__nsh_was_query:-}"
    __nsh_cmd=""
    __nsh_cmd_start=""
    __nsh_was_query=""

    # The DEBUG trap saw no command: nothing was run, or only a subshell such as (exit 7)
    if [[ -n "$__nsh_at_prompt" || -z "$__nsh_history" ]]; then
        local last="$__nsh_history"
        # First prompt: the user's start-up files can have replaced both traps
        [[ -n "$last" ]] || { __nsh_add_exit_trap; __nsh_trap_seen=""; }
        __nsh_read_history
        if [[ -n "$__nsh_at_prompt" && "$__nsh_history" != "$last" && "$__nsh_history_text" == \(* ]]; then
            cmd="$__nsh_history_text"
            start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
            __nsh_first_command=""
        fi
    fi

    # Empty for a line that is only a subshell. This tells nsh that there was no mark for its output
    local duration_ms=""
    if [[ -n "${__nsh_cmd_start_epoch:-}" ]]; then
        duration_ms=$(( ($(date +%s) - ${__nsh_cmd_start_epoch}) * 1000 ))
        __nsh_cmd_start_epoch=""
    fi

    # Remove redact_active flag, once a command has run
    local redact_active="$HOME/.nsh/redact_active_${NSH_SESSION_ID}"
    if [[ -e "$redact_active" && ( -z "$__nsh_at_prompt" || -n "$cmd" ) ]]; then
        command rm -f "$redact_active"
        printf '\033]133;A;nsh=shown\007'
    fi
    __nsh_at_prompt="-"
    # A late answer to the prefill request must not change this prompt's line
    [[ -z "$__nsh_reply_keys" ]] || __nsh_bind_reply ""

    # Synchronous CWD persist — atomic tmp+mv, no subprocess
    if [[ -n "$NSH_TTY" ]]; then
        local _tty_safe="${NSH_TTY//\//_}"
        local _cwd_tmp="$HOME/.nsh/cwd_${_tty_safe}.tmp"
        printf '%s' "$PWD" >| "$_cwd_tmp" 2>/dev/null && \
            command mv -f "$_cwd_tmp" "$HOME/.nsh/cwd_${_tty_safe}" 2>/dev/null
    fi

    if [[ -n "$cmd" ]]; then
        # Deduplication guard
        if [[ "$cmd" == "$__nsh_last_recorded_cmd" && "$start" == "$__nsh_last_recorded_start" ]]; then
            return $exit_code
        fi
        __nsh_last_recorded_cmd="$cmd"
        __nsh_last_recorded_start="$start"

        # Hint after failure. A failed query says itself what went wrong.
        if [[ $exit_code -ne 0 && -z "$was_query" ]]; then
            export NSH_LAST_FAILED_EXIT_CODE="$exit_code"
            if __nsh_is_suppressed_exit_code "$exit_code"; then
                :
            else
                case "$cmd" in
                    grep*|test*|"["*|diff*|cmp*|nsh*|ssh*|scp*|sftp*|rsync*|mosh*|ping*|curl*|wget*|ftp*|telnet*|nc*|exit*|logout*|fg*|bg*) ;;
                    *)
                        printf '\x1b[2m  nsh: command exited %d · ? fix · ? ignore\x1b[0m\n' "$exit_code" >&2
                        ;;
                esac
            fi
        fi

        # In a subshell, so that $! stays that of the user's own job
        (nsh daemon-send record \
            --session "$NSH_SESSION_ID" \
            --command "$cmd" \
            --cwd "$PWD" \
            --exit-code "$exit_code" \
            --started-at "$start" \
            ${duration_ms:+"--duration-ms=$duration_ms"} \
            --tty "$NSH_TTY" \
            --pid "$$" \
            --shell "bash" >/dev/null 2>&1 &)
    fi

    # Heartbeat for cross-TTY detection (~60s)
    local now
    now=$(date +%s)
    if (( now - ${__nsh_last_heartbeat:-0} > 60 )); then
        __nsh_last_heartbeat=$now
        (nsh daemon-send heartbeat --session "$NSH_SESSION_ID" >/dev/null 2>&1 &)
    fi

    # --- Update notifications ---
    local msg_file="$HOME/.nsh/nsh_msg_${NSH_SESSION_ID}"
    if [[ -f "$msg_file" ]]; then
        command cat "$msg_file" >&2
        command rm -f "$msg_file" 2>/dev/null
    fi
    # restart_needed and update_available markers are obsolete under shim/core split
    # If an update notice exists, atomically claim and auto-reload hooks once
    local notice_file="$HOME/.nsh/update_notice"
    if [[ -f "$notice_file" && -z "${_NSH_RELOADING:-}" ]]; then
        # Atomically claim the notice so only one shell processes it
        local _claimed="/tmp/.nsh_update_claimed.$$"
        if command mv -f "$notice_file" "$_claimed" 2>/dev/null; then
            # Ignore stale notices older than 5 minutes
            local _now _mtime _age
            _now=$(date +%s 2>/dev/null || printf '0')
            _mtime=$(stat -c %Y "$_claimed" 2>/dev/null || stat -f %m "$_claimed" 2>/dev/null || printf '0')
            _age=$((_now - _mtime))
            if (( _age <= 300 )); then
                _NSH_RELOADING=1
                NSH_NO_WRAP=1 eval "$(command nsh init bash)" 2>/dev/null || true
                # Immediately refresh in-memory hash to prevent re-detection
                NSH_HOOK_HASH="$(command nsh init bash --hash 2>/dev/null)"
                printf '\x1b[2m  nsh: shell hooks updated — hooks reloaded automatically.\x1b[0m\n' >&2
                unset _NSH_RELOADING
            fi
            command rm -f "$_claimed" 2>/dev/null
        fi
    fi

        # ── Project switch detection for memory system ────
    if [[ "$PWD" != "${_NSH_LAST_DIR:-}" ]]; then
        _NSH_LAST_DIR="$PWD"
        if [[ -f "$PWD/.git/HEAD" || -f "$PWD/Cargo.toml" || -f "$PWD/package.json" || -f "$PWD/go.mod" || -f "$PWD/pyproject.toml" ]]; then
            (nsh daemon-send record \
                --session "$NSH_SESSION_ID" \
                --command "__nsh_project_switch" \
                --cwd "$PWD" \
                --exit-code 0 \
                --started-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
                --tty "$NSH_TTY" \
                --pid "$$" \
                --shell "bash" >/dev/null 2>&1 &)
        fi
    fi

    __nsh_emit_iterm2_cwd
    # For the prompt functions that follow
    return $exit_code
}

# ── Prefill ─────────────────────────────────────────────
# Bash cannot fill in the next command line. So the text is bound to the terminal's answer to a
# status request (ESC [ 5 n, answered with ESC [ 0 n), as if the user typed it.
__nsh_bind_reply() {
    local map
    __nsh_reply_keys="$1"
    for map in emacs-standard vi-insert; do
        bind -m "$map" '"\C-x\C-^": kill-whole-line'
        bind -m "$map" '"\C-x\C-]": quoted-insert'
        bind -m "$map" "\"\\e[0n\": \"$1\""
    done 2>/dev/null
}

# The keys that type a text. Each character follows quoted-insert, so that a newline does not run
# the line, a tab does not complete, and no key binding of the user acts.
__nsh_quote_keys() {
    local LC_ALL=C
    local text="$1" keys="" char i
    for ((i = 0; i < ${#text}; i++)); do
        char="${text:i:1}"
        case "$char" in
            [\\\"]) keys+="\\C-x\\C-]\\$char" ;;
            [' '-'~']) keys+="\\C-x\\C-]$char" ;;
            [$'\001'-$'\037'$'\177'])
                printf -v char '\\%03o' "'$char"
                keys+="\\C-x\\C-]$char"
                ;;
            *) keys+="$char" ;; # a byte of a multibyte character
        esac
    done
    printf '%s' "$keys"
}

__nsh_offer_prefill() {
    local text="$__nsh_prefill" i
    local HISTCONTROL="" HISTIGNORE=""
    __nsh_prefill=""
    # For terminals that do not answer: the up arrow finds the command
    history -s -- "$text"
    __nsh_read_history
    __nsh_first_command="?"
    [[ -o emacs || -o vi ]] || return 0
    __nsh_bind_reply "\\C-x\\C-^$(__nsh_quote_keys "$text")"
    # Ask when readline has taken over the terminal. Before that, the answer would be printed.
    (
        for i in {1..200}; do
            if [[ "$(stty -a)" == *-icanon* ]]; then
                printf '\033[5n'
                break
            fi
            sleep 0.02
        done </dev/tty >/dev/tty 2>/dev/null &
    )
}

# ── Check for pending commands from nsh query ───────────
__nsh_check_pending() {
    local exit_code=$?
    # Atomic JSON payload file (new format)
    local payload_file="$HOME/.nsh/pending_${NSH_SESSION_ID}.json"
    if [[ -f "$payload_file" ]]; then
        local raw
        raw="$(command cat "$payload_file")"
        command rm -f "$payload_file"
        if [[ -n "$raw" ]]; then
            local cmd autorun pending
            cmd="$(printf '%s' "$raw" | command nsh parse-pending-json command 2>/dev/null)"
            autorun="$(printf '%s' "$raw" | command nsh parse-pending-json autorun 2>/dev/null)" || \
                autorun="false"
            pending="$(printf '%s' "$raw" | command nsh parse-pending-json pending 2>/dev/null)" || \
                pending="false"
            if [[ -z "$cmd" ]]; then return $exit_code; fi
            if [[ "$autorun" == "True" || "$autorun" == "true" ]]; then
                history -s -- "$cmd"
                __nsh_read_history
                builtin eval -- "$cmd"
                return
            fi
            printf '\x1b[2m  nsh: next step from previous task — Enter to continue, edit to modify, Ctrl-C to cancel, up arrow to get it back\x1b[0m\n' >&2
            __nsh_prefill="$cmd"
        fi
    fi
    # Time-based hook version check (~60s cooldown)
    local _now
    _now=$(date +%s 2>/dev/null || printf '0')
    if (( _now - ${__nsh_last_hook_check:-0} >= 60 )); then
        __nsh_last_hook_check="$_now"
        local _disk_hook_hash
        _disk_hook_hash="$(command nsh init bash --hash 2>/dev/null)"
        if [[ -n "$_disk_hook_hash" && "$_disk_hook_hash" != "$NSH_HOOK_HASH" && -z "${_NSH_RELOADING:-}" ]]; then
            _NSH_RELOADING=1
            NSH_NO_WRAP=1 eval "$(command nsh init bash)" 2>/dev/null || true
            NSH_HOOK_HASH="$_disk_hook_hash"
            printf '\x1b[2m  nsh: shell hooks updated — hooks reloaded automatically.\x1b[0m\n' >&2
            unset _NSH_RELOADING
        fi
    fi
    return $exit_code
}

# ── Cleanup (with session-owner guard) ──────────────────
__nsh_cleanup() {
    local exit_code=$?
    if [[ "$$" == "${__NSH_SESSION_OWNER_PID:-}" ]]; then
        nsh session end --session "$NSH_SESSION_ID" 2>/dev/null
        if [[ -n "$NSH_TTY" ]]; then
            local _tty_safe="${NSH_TTY//\//_}"
            command rm -f "$HOME/.nsh/cwd_${_tty_safe}" 2>/dev/null
        fi
    fi
    return $exit_code
}

# ── Always-run: exports, aliases, hooks ─────────────────
export NSH_HOOK_HASH="__HOOK_HASH__"
export NSH_HOOKS_VERSION="__NSH_VERSION__"
__nsh_load_suppressed_exit_codes

alias '?'='nsh_query'
alias '??'='nsh_query_think'
alias '?!'='nsh_query_private'

# Hook registration (idempotent)
_nsh_entries="__nsh_prompt_command && : nsh;__nsh_check_pending && : nsh;__nsh_prompt_done && : nsh"
case "${PROMPT_COMMAND[*]:-}" in
    *__nsh_prompt_done*) ;;
    *__nsh_check_pending*) # a reload from a version of these hooks without __nsh_prompt_done
        PROMPT_COMMAND=${PROMPT_COMMAND/__nsh_prompt_command;__nsh_check_pending/"$_nsh_entries"}
        __nsh_read_history
        __nsh_at_prompt=1
        ;;
    *) # A reload that finds nothing here: another tool holds our entries and runs them
        [[ -n "${_NSH_RELOADING:-}" ]] ||
            PROMPT_COMMAND="$_nsh_entries${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
esac
unset _nsh_entries
# A reload runs inside a prompt function, where the DEBUG trap cannot be seen
if [[ -z "${_NSH_RELOADING:-}" ]]; then __nsh_add_debug_trap; fi
# Earlier hooks left these set, which looks like a running key binding to __nsh_debug_trap
unset READLINE_LINE READLINE_POINT

# ── Session init (ONE TIME ONLY) ────────────────────────
if [[ -z "${NSH_SESSION_ID:-}" ]]; then
    export NSH_SESSION_ID="${NSH_WRAP_SESSION_ID:-__SESSION_ID__}"
    export NSH_TTY="${NSH_ORIG_TTY:-$(tty)}"
    export NSH_HISTFILE="${HISTFILE:-$HOME/.bash_history}"
    export __NSH_SESSION_OWNER_PID="$$"

    if [[ -f "$HOME/.nsh/update_notice" ]]; then
        command rm -f -- "$HOME/.nsh/update_notice" 2>/dev/null
    fi

    __nsh_restore_last_cwd

    (nsh session start --session "$NSH_SESSION_ID" --tty "$NSH_TTY" --shell "bash" --pid "$$" >/dev/null 2>&1 &)
fi

__nsh_add_exit_trap

# ── Post-init hook integrity check ──────────────────────
for _nsh_fn in __nsh_prompt_command __nsh_check_pending __nsh_prompt_done __nsh_debug_trap; do
    if ! declare -F "$_nsh_fn" >/dev/null 2>&1; then
        printf '\x1b[31mnsh: critical: hook function %s not defined after init — shell integration broken\x1b[0m\n' "$_nsh_fn" >&2
    fi
done
unset _nsh_fn

fi # interactive shell
