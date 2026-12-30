# nsh — Natural Shell integration for fish
# Source this: nsh init fish | source

# Fish reads config.fish for scripts too. They must not notice nsh, so everything up to the last
# line is for interactive shells only.
if status is-interactive

# Auto-wrap once so init and daemon share the same session identity.
# Only exec'd when the `nsh` shim is actually on PATH — a user who has
# only nsh-core installed (or a broken/partial install) is left unwrapped
# and still gets functions + hooks rather than a hung shell.
if not set -q NSH_PTY_ACTIVE; and not set -q NSH_NO_WRAP
    # `nsh init fish | source` gives this script the pipe as stdin, so test the
    # other two streams, and hand the wrapper the terminal through stdout.
    if test -t 1; and test -t 2; and command -q nsh
        if not set -q NSH_WRAP_SESSION_ID
            set -gx NSH_WRAP_SESSION_ID "__SESSION_ID__"
        end
        # Wrap this shell, not $SHELL. The new one must read the same start-up files.
        status is-login; or set -l _nsh_login --no-login
        exec nsh wrap --shell (status fish-path) $_nsh_login <&1
    end
end

# Another shell starts the process, so that $last_pid stays that of the user's own job.
function __nsh_in_background
    command sh -c '"$@" >/dev/null 2>&1 &' sh $argv
end

function __nsh_clear_pending_command
    if not set -q NSH_SESSION_ID
        return
    end
    command rm -f "$HOME/.nsh/pending_$NSH_SESSION_ID.json" 2>/dev/null
    set -g __nsh_pending_cmd ""
end

function __nsh_load_suppressed_exit_codes
    set -l codes (command nsh session suppressed-exit-codes 2>/dev/null)
    if test $status -eq 0
        set -gx NSH_HINT_SUPPRESSED_EXIT_CODES (string split ' ' -- $codes)
    else
        set -gx NSH_HINT_SUPPRESSED_EXIT_CODES 130 137 141 143
    end
end

function __nsh_is_suppressed_exit_code --argument code
    contains -- $code $NSH_HINT_SUPPRESSED_EXIT_CODES
end

function __nsh_query_ignore_exit_code
    # Only `ignore` and `ignore <number>`; anything else is a question
    set -l match (string match -r '^ignore(?: ([0-9]+))?$' -- "$argv")
    or return 1
    set -l code $match[2]
    if test -z "$code"
        if set -q NSH_LAST_FAILED_EXIT_CODE
            set code $NSH_LAST_FAILED_EXIT_CODE
        end
    end

    if test -z "$code" -o "$code" = "0"
        printf '\x1b[2m  nsh: no recent failed exit code to ignore\x1b[0m\n' >&2
        return 0
    end

    command nsh session ignore-exit-code --code $code >/dev/null 2>&1
    if test $status -eq 0
        __nsh_load_suppressed_exit_codes
        printf '\x1b[2m  nsh: suppressed exit code %s for failure hints\x1b[0m\n' $code >&2
    else
        printf '\x1b[2m  nsh: failed to update suppressed exit codes\x1b[0m\n' >&2
    end
    return 0
end

function __nsh_emit_iterm2_cwd
    if set -q NSH_NO_ITERM2_CWD; and test "$NSH_NO_ITERM2_CWD" = "1"
        return
    end
    if set -q TMUX; or string match -q 'screen*' -- "$TERM"
        return
    end
    if test "$TERM_PROGRAM" != "iTerm.app"
        return
    end

    set -l path "$PWD"
    set path (string replace -a "%" "%25" -- $path)
    set path (string replace -a " " "%20" -- $path)
    set path (string replace -a "#" "%23" -- $path)
    set path (string replace -a "?" "%3F" -- $path)
    set path (string replace -a ";" "%3B" -- $path)

    set -l host localhost
    if set -q hostname
        set host $hostname
    else if set -q HOSTNAME
        set host $HOSTNAME
    end

    printf '\033]7;file://%s%s\033\\' $host $path
end

# ── CWD restore helper (definition only) ────────────────
function __nsh_restore_last_cwd
    # A shell that was opened in a chosen folder stays there
    test "$PWD" = "$HOME"; or test "$PWD" = (builtin realpath "$HOME"); or return
    set -l restore_cwd (command nsh session last-cwd --tty "$NSH_TTY" 2>/dev/null)
    if test -n "$restore_cwd"; and test -d "$restore_cwd"; and test "$PWD" != "$restore_cwd"
        builtin cd -- "$restore_cwd" 2>/dev/null
    end
end

# ── Hook functions (ALWAYS defined unconditionally) ─────
function __nsh_preexec --on-event fish_preexec
    # Without this check fish prints an error for each call when nsh has left the PATH
    command -q nsh; or return
    set -g __nsh_cmd $argv[1]
    set -g __nsh_cmd_start (date -u +%Y-%m-%dT%H:%M:%SZ)
    set -g __nsh_cmd_start_epoch (date +%s)
    set -g __nsh_cwd $PWD

    # Mark scrollback position for per-command output capture
    nsh daemon-send capture-mark --session $NSH_SESSION_ID 2>/dev/null

    # OSC 133;C — command output start marker for capture engine
    printf '\033]133;C\007'

    # Redact-next-command mechanism
    set -l redact_next "$HOME/.nsh/redact_next_$NSH_SESSION_ID"
    if test -f $redact_next
        command rm -f $redact_next
        command touch "$HOME/.nsh/redact_active_$NSH_SESSION_ID"
        # The output also needs a mark, because a slow terminal can take it after the command has ended
        printf '\033]133;C;nsh=hidden\007'
    end
end

function __nsh_postexec --on-event fish_postexec
    set -l exit_code $status
    command -q nsh; or return

    # OSC 133;D — command finished with exit code
    printf '\033]133;D;%d\007' $exit_code
    # OSC 133;A — prompt start
    printf '\033]133;A\007'
    set -l cmd $__nsh_cmd
    set -l start $__nsh_cmd_start
    set -l cwd $PWD
    set -g __nsh_cmd ""
    set -g __nsh_cmd_start ""
    set -g __nsh_cwd ""

    set -l duration_ms 0
    if test -n "$__nsh_cmd_start_epoch"
        set duration_ms (math "( "(date +%s)" - $__nsh_cmd_start_epoch) * 1000")
        set -g __nsh_cmd_start_epoch ""
    end

    # Remove redact_active flag
    set -l redact_active "$HOME/.nsh/redact_active_$NSH_SESSION_ID"
    if test -e $redact_active
        command rm -f $redact_active
        printf '\033]133;A;nsh=shown\007'
    end

    # Synchronous CWD persist — atomic tmp+mv, no subprocess
    if set -q NSH_TTY
        set -l _tty_safe (string replace -a '/' '_' "$NSH_TTY")
        set -l _cwd_tmp "$HOME/.nsh/cwd_$_tty_safe.tmp"
        printf '%s' "$PWD" > "$_cwd_tmp" 2>/dev/null
        and command mv -f "$_cwd_tmp" "$HOME/.nsh/cwd_$_tty_safe" 2>/dev/null
    end

    if test -z "$cmd"
        return
    end

    # Deduplication guard
    if test "$cmd" = "$__nsh_last_recorded_cmd" -a "$start" = "$__nsh_last_recorded_start"
        return
    end
    set -g __nsh_last_recorded_cmd $cmd
    set -g __nsh_last_recorded_start $start

    # Hint after failure. A failed query says itself what went wrong.
    if test $exit_code -ne 0; and not string match -q 'nsh_query*' -- "$cmd"
        set -gx NSH_LAST_FAILED_EXIT_CODE $exit_code
        if __nsh_is_suppressed_exit_code $exit_code
            # Suppressed by configured exit-code list
        else
            switch "$cmd"
                case 'grep*' 'test*' '\[*' 'diff*' 'cmp*' 'nsh*' 'ssh*' 'scp*' 'sftp*' 'rsync*' 'mosh*' 'ping*' 'curl*' 'wget*' 'ftp*' 'telnet*' 'nc*' 'exit*' 'logout*' 'fg*' 'bg*'
                    # benign failures
                case '*'
                    printf '\x1b[2m  nsh: command exited %d · ? fix · ? ignore\x1b[0m\n' $exit_code >&2
            end
        end
    end

    __nsh_in_background nsh daemon-send record \
        --session $NSH_SESSION_ID \
        --command "$cmd" \
        --cwd "$cwd" \
        --exit-code $exit_code \
        --started-at "$start" \
        --duration-ms $duration_ms \
        --tty $NSH_TTY \
        --pid $fish_pid \
        --shell fish

    # Heartbeat for cross-TTY detection (~60s)
    set -l now (date +%s)
    if test (math "$now - $__nsh_last_heartbeat") -gt 60
        set -g __nsh_last_heartbeat $now
        __nsh_in_background nsh daemon-send heartbeat --session $NSH_SESSION_ID
    end

    # --- Update notifications ---
    set -l msg_file "$HOME/.nsh/nsh_msg_$NSH_SESSION_ID"
    if test -f $msg_file
        command cat $msg_file >&2
        command rm -f $msg_file 2>/dev/null
    end
    # restart_needed and update_available markers are obsolete under shim/core split
    # If an update notice exists, auto-reload hooks and inform the user once
    set -l notice_file "$HOME/.nsh/update_notice"
    if test -f $notice_file; and not set -q _NSH_RELOADING
        # Atomically claim notice and guard against stale (>5 min)
        set -l _claimed "/tmp/.nsh_update_claimed.$fish_pid"
        if command mv -f $notice_file $_claimed 2>/dev/null
            set -l now (date +%s)
            set -l mtime (stat -c %Y -- $_claimed 2>/dev/null; or stat -f %m -- $_claimed 2>/dev/null; or echo 0)
            set -l age (math "$now - $mtime")
            if test $age -le 300
                set -gx _NSH_RELOADING 1
                set -lx NSH_NO_WRAP 1
                command nsh init fish | source 2>/dev/null
                # Immediately refresh in-memory hash
                set -gx NSH_HOOK_HASH (command nsh init fish --hash 2>/dev/null)
                printf '\x1b[2m  nsh: shell hooks updated — hooks reloaded automatically.\x1b[0m\n' >&2
                set -e _NSH_RELOADING
            end
            command rm -f $_claimed 2>/dev/null
        end
    end

    # ── Project switch detection for memory system ────
    if test "$PWD" != "$_NSH_LAST_DIR"
        set -g _NSH_LAST_DIR "$PWD"
        if test -f "$PWD/.git/HEAD" -o -f "$PWD/Cargo.toml" -o -f "$PWD/package.json" -o -f "$PWD/go.mod" -o -f "$PWD/pyproject.toml"
            __nsh_in_background nsh daemon-send record \
                --session $NSH_SESSION_ID \
                --command "__nsh_project_switch" \
                --cwd "$PWD" \
                --exit-code 0 \
                --started-at (date -u +%Y-%m-%dT%H:%M:%SZ) \
                --tty $NSH_TTY \
                --pid $fish_pid \
                --shell fish
        end
    end

    __nsh_emit_iterm2_cwd
end

# ── Check for pending commands ──────────────────────────
function __nsh_fill_command_line
    bind -e \e\[0n
    bind -M insert -e \e\[0n
    commandline -r -- "$__nsh_pending_cmd"
    commandline -f repaint
end

function __nsh_check_pending --on-event fish_prompt
    command -q nsh; or return
    # Atomic JSON payload file (new format)
    set -l payload_file "$HOME/.nsh/pending_$NSH_SESSION_ID.json"
    if test -f $payload_file
        set -l raw (command cat $payload_file)
        command rm -f $payload_file
        if test -n "$raw"
            set -l cmd (printf '%s' "$raw" | command nsh parse-pending-json command 2>/dev/null | string collect)
            set -l autorun (printf '%s' "$raw" | command nsh parse-pending-json autorun 2>/dev/null)
            or set autorun "false"
            set -l pending (printf '%s' "$raw" | command nsh parse-pending-json pending 2>/dev/null)
            or set pending "false"
            if test -z "$cmd"; return; end
            set -g __nsh_pending_cmd $cmd
            if test "$autorun" = "True" -o "$autorun" = "true"
                builtin history append -- "$cmd" 2>/dev/null
                builtin eval "$cmd"
                return
            end
            printf '\x1b[2m  nsh: next step from previous task — Enter to continue, edit to modify, Ctrl-C to cancel\x1b[0m\n' >&2
            if string match -q '3.*' -- $version
                # The command line opens only after this event, so wait for the terminal's answer.
                bind \e\[0n __nsh_fill_command_line
                bind -M insert \e\[0n __nsh_fill_command_line
                printf '\e[5n'
            else
                __nsh_fill_command_line
            end
        end
        return
    end
    # Time-based hook check (~60s cooldown)
    set -l now (date +%s)
    set -q __nsh_last_hook_check; or set -g __nsh_last_hook_check 0
    if test (math "$now - $__nsh_last_hook_check") -ge 60
        set -g __nsh_last_hook_check $now
        set -l _disk_hook_hash (command nsh init fish --hash 2>/dev/null)
        if test -n "$_disk_hook_hash" -a "$_disk_hook_hash" != "$NSH_HOOK_HASH"; and not set -q _NSH_RELOADING
            set -gx _NSH_RELOADING 1
            set -lx NSH_NO_WRAP 1
            command nsh init fish | source 2>/dev/null
            set -gx NSH_HOOK_HASH $_disk_hook_hash
            printf '\x1b[2m  nsh: shell hooks updated — hooks reloaded automatically.\x1b[0m\n' >&2
            set -e _NSH_RELOADING
        end
    end
end

# ── Cleanup (with session-owner guard) ──────────────────
function __nsh_cleanup --on-event fish_exit
    if test "$fish_pid" = "$__NSH_SESSION_OWNER_PID"
        command -q nsh; and nsh session end --session $NSH_SESSION_ID 2>/dev/null
        if set -q NSH_TTY
            set -l _tty_safe (string replace -a '/' '_' "$NSH_TTY")
            command rm -f "$HOME/.nsh/cwd_$_tty_safe" 2>/dev/null
        end
    end
end

# ── Always-run: exports, abbreviations ──────────────────
set -gx NSH_HOOK_HASH "__HOOK_HASH__"
set -gx NSH_HOOKS_VERSION "__NSH_VERSION__"
set -g __nsh_last_restart_warn 0
set -g __nsh_last_update_notify 0
set -g __nsh_cmd_counter 0
__nsh_load_suppressed_exit_codes

function nsh_query --wraps='nsh query --'
    builtin history append -- "? $argv" 2>/dev/null
    __nsh_clear_pending_command
    __nsh_query_ignore_exit_code $argv; and return 0
    command nsh query -- $argv
end
function nsh_query_think --wraps='nsh query --think --'
    builtin history append -- "?? $argv" 2>/dev/null
    __nsh_clear_pending_command
    __nsh_query_ignore_exit_code $argv; and return 0
    command nsh query --think -- $argv
end
function nsh_query_private --wraps='nsh query --private --'
    builtin history append -- "?! $argv" 2>/dev/null
    __nsh_clear_pending_command
    __nsh_query_ignore_exit_code $argv; and return 0
    command nsh query --private -- $argv
end
abbr -a '?' -- 'nsh_query'
abbr -a '??' -- 'nsh_query_think'
abbr -a '?!' -- 'nsh_query_private'

# ── State variables ─────────────────────────────────────
set -g __nsh_cmd ""
set -g __nsh_cmd_start ""
set -g __nsh_cwd ""
set -g __nsh_last_recorded_cmd ""
set -g __nsh_last_recorded_start ""
set -g __nsh_pending_cmd ""
set -g __nsh_last_heartbeat 0

# ── Session init (ONE TIME ONLY) ────────────────────────
if not set -q NSH_SESSION_ID
    if set -q NSH_WRAP_SESSION_ID
        set -gx NSH_SESSION_ID "$NSH_WRAP_SESSION_ID"
    else
        set -gx NSH_SESSION_ID "__SESSION_ID__"
    end
    if set -q NSH_ORIG_TTY
        set -gx NSH_TTY "$NSH_ORIG_TTY"
    else
        set -gx NSH_TTY (tty)
    end
    set -gx NSH_HISTFILE ~/.local/share/fish/fish_history
    set -gx __NSH_SESSION_OWNER_PID $fish_pid

    if test -f "$HOME/.nsh/update_notice"
        command rm -f "$HOME/.nsh/update_notice" 2>/dev/null
    end

    __nsh_restore_last_cwd

    __nsh_in_background nsh session start --session $NSH_SESSION_ID --tty $NSH_TTY --shell fish --pid $fish_pid
end

# ── Post-init hook integrity check ──────────────────────
for _nsh_fn in __nsh_preexec __nsh_postexec __nsh_check_pending
    if not functions -q $_nsh_fn
        printf '\x1b[31mnsh: critical: hook function %s not defined after init — shell integration broken\x1b[0m\n' $_nsh_fn >&2
    end
end

end # interactive shell
