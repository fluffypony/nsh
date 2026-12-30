# nsh - Natural Shell integration for PowerShell
# Invoke with: Invoke-Expression ((nsh init powershell) | Out-String)

# Scripts must not notice nsh. PowerShell loads PSReadLine before the profile only when a person is
# going to type, so not for `pwsh -Command ...` or `pwsh script.ps1`.
if (-not (Get-Module PSReadLine) -or [Console]::IsInputRedirected -or [Console]::IsOutputRedirected) {
    return
}

# Auto-wrap once on non-Windows platforms so init and daemon share
# the same session identity. Native Windows currently has no PTY wrap.
# A saved copy of this script can outlive nsh. PowerShell as a .NET tool is `dotnet pwsh.dll`,
# which nsh cannot start. Windows PowerShell 5.1 has no $IsWindows.
if ($IsWindows -eq $false -and -not $env:NSH_PTY_ACTIVE -and -not $env:NSH_NO_WRAP -and (Get-Command nsh -ErrorAction Ignore) -and (Get-Process -Id $PID).Name -ne 'dotnet') {
    if (-not $env:NSH_WRAP_SESSION_ID) {
        $env:NSH_WRAP_SESSION_ID = "__SESSION_ID__"
    }
    # The user can make every exit code but 0 an error, which would end this script too early
    $PSNativeCommandUseErrorActionPreference = $false
    # Wrap this shell, not $SHELL
    & nsh wrap --shell (Get-Process -Id $PID).Path
    # Exit does not set the cursor keys back to normal, and `exit` would end only the profile
    [Console]::Write("`e[?1l")
    [Environment]::Exit($LASTEXITCODE)
}

# ── Always-run: exports, functions, prompt ──────────────
$env:NSH_HOOK_HASH = "__HOOK_HASH__"
$env:NSH_HOOKS_VERSION = "__NSH_VERSION__"

# Detect TTY for session tracking
if ($IsWindows) {
    $env:NSH_TTY = "console-$PID"
} else {
    $env:NSH_TTY = (tty 2>$null)
    if (-not $env:NSH_TTY) { $env:NSH_TTY = "pty-$PID" }
}

function global:? {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$args)
    nsh query -- @args
}

function global:?? {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$args)
    nsh query --think -- @args
}

function global:?! {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$args)
    nsh query --private -- @args
}

# Where nsh-core keeps its files. Windows PowerShell 5.1 (Desktop) has no $IsWindows.
$global:NshDir = if ($IsWindows -or $PSEdition -eq 'Desktop') { Join-Path $env:LOCALAPPDATA 'nsh' } else { Join-Path $HOME '.nsh' }
# A reload must not record the last command a second time
if (-not (Test-Path variable:global:NshLastHistoryId)) { $global:NshLastHistoryId = -1 }
# What the user or another tool shows as the prompt. A reload finds our own function there.
if (-not (Test-Path variable:global:NshUserPrompt)) { $global:NshUserPrompt = $function:prompt }
function global:prompt {
    # Read both first, every command below changes them. $LASTEXITCODE is that of the last program,
    # which can be older than the last command.
    $ok = $?
    $programExitCode = $global:LASTEXITCODE
    $ec = if ($ok) { 0 } elseif ($programExitCode) { $programExitCode } else { 1 }

    # OSC 133;D — command finished with exit code
    [Console]::Write("`e]133;D;$ec`a")
    # OSC 133;A — prompt start
    [Console]::Write("`e]133;A`a")

    try {
        $h = Get-History -Count 1 -ErrorAction SilentlyContinue
        if ($h -and $h.Id -ne $global:NshLastHistoryId) {
            $global:NshLastHistoryId = $h.Id
            nsh daemon-send record --session "$env:NSH_SESSION_ID" --command "$($h.CommandLine)" --cwd "$pwd" --exit-code $ec --started-at "$([DateTime]::UtcNow.ToString('o'))" --tty "$env:NSH_TTY" --pid $PID --shell "pwsh" 2>$null
            # Remove redact_active flag, once a command has run
            $redactActive = Join-Path $global:NshDir "redact_active_$env:NSH_SESSION_ID"
            if (Test-Path $redactActive) {
                Remove-Item $redactActive -Force -ErrorAction Ignore
                [Console]::Write("`e]133;A;nsh=shown`a")
            }
        }
    } catch {}

    # --- Check for pending commands from nsh query ---
    $pendingFile = Join-Path $global:NshDir "pending_$env:NSH_SESSION_ID.json"
    if (Test-Path $pendingFile) {
        $raw = Get-Content $pendingFile -Raw -ErrorAction SilentlyContinue
        Remove-Item $pendingFile -Force -ErrorAction SilentlyContinue
        if ($raw) {
            try {
                $parsed = $raw | ConvertFrom-Json
                if ($parsed.command) {
                    if ($parsed.autorun -eq $true) {
                        # Without Out-Host the output would become the prompt
                        Invoke-Expression $parsed.command | Out-Host
                        $programExitCode = $global:LASTEXITCODE
                    } else {
                        Write-Host "  nsh: next step from previous task - Enter to continue, edit to modify, Ctrl-C to cancel" -ForegroundColor DarkGray
                        # PSReadLine empties its line when it starts to read, so insert the text
                        # when it waits for a key, unless the user was faster.
                        $global:NshPrefill = $parsed.command
                        $null = Register-EngineEvent PowerShell.OnIdle -MaxTriggerCount 1 -Action {
                            $line = $null
                            $cursor = 0
                            [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
                            if (-not $line) { [Microsoft.PowerShell.PSConsoleReadLine]::Insert($global:NshPrefill) }
                        }
                    }
                }
            } catch {}
        }
    }

    # Redact-next-command mechanism. An autorun command above can ask for it too.
    $redactNext = Join-Path $global:NshDir "redact_next_$env:NSH_SESSION_ID"
    if (Test-Path $redactNext) {
        Move-Item $redactNext (Join-Path $global:NshDir "redact_active_$env:NSH_SESSION_ID") -Force -ErrorAction Ignore
        # The output also needs a mark, because a slow terminal can take it after the command has ended
        [Console]::Write("`e]133;A;nsh=hidden`a")
    }

    # --- Update notifications ---
    $msgFile = Join-Path $global:NshDir "nsh_msg_$env:NSH_SESSION_ID"
    if (Test-Path $msgFile) {
        Get-Content $msgFile | Write-Host
        Remove-Item $msgFile -Force -ErrorAction SilentlyContinue
    }
    # restart_needed and update_available markers are obsolete under shim/core split
    $noticeFile = Join-Path $global:NshDir "update_notice"
    if (Test-Path $noticeFile) {
        # Auto-reload hooks by re-evaluating init script
        $noWrap = $env:NSH_NO_WRAP
        try {
            $env:NSH_NO_WRAP = "1"
            Invoke-Expression ((& nsh init powershell 2>$null) | Out-String)
            $env:NSH_HOOK_HASH = (& nsh init powershell --hash 2>$null)
            # Only delete notice after successful reload
            Remove-Item $noticeFile -Force -ErrorAction SilentlyContinue
            Write-Host "  nsh: shell hooks updated - hooks reloaded automatically." -ForegroundColor DarkGray
        } catch {
            # Leave notice in place so reload is retried on next prompt
        } finally {
            $env:NSH_NO_WRAP = $noWrap
        }
    }
    $global:LASTEXITCODE = $programExitCode
    # This is how to set $? for the user's prompt
    if (-not $ok) { Write-Error '' -ErrorAction Ignore }
    & $global:NshUserPrompt
}

if (Get-Command Set-PSReadLineKeyHandler -ErrorAction SilentlyContinue) {
    Set-PSReadLineKeyHandler -Key Enter -ScriptBlock {
        $line = $null
        $cursor = 0
        [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
        # The output of a program that runs in this handler is lost, so make it the command line
        if ($line -match '(?s)^(\?\??)\s+(.*)') {
            $think = if ($Matches[1] -eq '??') { ' --think' }
            $question = [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Matches[2])
            [Microsoft.PowerShell.PSConsoleReadLine]::Replace(0, $line.Length, "nsh query$think -- '$question'")
        }
        [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
    }
}

# ── Session init (ONE TIME ONLY) ────────────────────────
if (-not $env:NSH_SESSION_ID) {
    $env:NSH_SESSION_ID = if ($env:NSH_WRAP_SESSION_ID) { $env:NSH_WRAP_SESSION_ID } else { "__SESSION_ID__" }
    $env:NSH_PTY_ACTIVE = "0"
    $env:__NSH_SESSION_OWNER_PID = $PID
    $global:NshLastRestartWarn = $null
    $global:NshLastUpdateNotify = $null
    $global:NshCmdCounter = 0

    Register-EngineEvent PowerShell.Exiting -Action {
        if ($PID -eq $env:__NSH_SESSION_OWNER_PID) {
            try {
                nsh session end --session "$env:NSH_SESSION_ID" 2>$null
            } catch {}
        }
    } | Out-Null
}
