//! Runs the hooks of `shell/` in every installed shell, each in a terminal of its own and with a
//! stub in place of `nsh`. A shell that is not installed is skipped.

use super::generate_init_script;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::FdFlags;
use rustix::termios::{self, LocalModes};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long to wait for a shell. That is long, because a busy machine can need a minute to start one.
const LIMIT: Duration = Duration::from_secs(120);

/// Notes its arguments in ~/calls and answers what the hooks ask. The first lines keep it from
/// starting itself again through the start-up file of a shell.
const STUB: &str = r#"#!/bin/sh
[ -z "$NSH_STUB" ] || exit 99
NSH_STUB=1
export NSH_STUB
unset BASH_ENV ENV
call=$(printf '%s\037' "$@")
printf '%s\036' "$call" >> "$HOME/calls"
case "$1 $2 $3" in
    "init "*" --hash") cat "$HOME/hash" 2>/dev/null || echo "$NSH_HOOK_HASH" ;;
    "init "*) cat "$HOME/hooks" ;;
    "session suppressed-exit-codes "*) echo "130 137 141 143" ;;
    "session last-cwd "*) echo "$HOME/last" ;;
    "parse-pending-json "*) cat "$HOME/$2" ;;
    "redact-next "*) : > "$HOME/.nsh/redact_next_test" ;;
    "wrap "*) exit 7 ;;
    "query -- fail") echo "no answer"; exit 5 ;;
    "query "*) echo "an answer" ;;
esac
"#;

/// Every installed copy of a shell: macOS has an old bash besides the one that users install.
fn installed(shell: &str) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    let bin = Path::new("/bin").join(shell);
    for path in which::which_all(shell).into_iter().flatten().chain([bin]) {
        let real = path.canonicalize().ok();
        if real.is_some() && found.iter().all(|other| other.canonicalize().ok() != real) {
            found.push(path);
        }
    }
    found
}

/// The line that loads the hooks, from the comment at their top
fn load_line(hooks: &str) -> &str {
    hooks.lines().nth(1).unwrap().split_once(": ").unwrap().1
}

/// A HOME with the stub, the hooks and a start-up file that loads them
fn prepare(program: &Path, before: &str, after: &str) -> (tempfile::TempDir, Command) {
    let home = tempfile::tempdir().unwrap();
    let name = program.file_name().unwrap().to_str().unwrap();
    let hooks = generate_init_script(name);
    let load = load_line(&hooks);
    let (file, prompt) = match name {
        "bash" => (".bashrc", "PS1='ready> '"),
        "zsh" => (".zshrc", "PROMPT='ready> '; unsetopt prompt_sp"),
        "fish" => (
            ".config/fish/config.fish",
            "function fish_prompt; echo -n 'ready> '; end; set -g fish_greeting",
        ),
        _ => (".config/powershell/profile.ps1", ""),
    };
    let write = |file: &str, text: &str| {
        let path = home.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(file, &format!("{prompt}\n{before}\n{load}\n{after}\n"));
    write("hooks", &hooks);
    write("bin/nsh", STUB);
    let stub = home.path().join("bin/nsh");
    std::fs::set_permissions(stub, PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::create_dir(home.path().join(".nsh")).unwrap();

    let path = std::env::var("PATH").unwrap_or_default();
    let locale = if cfg!(target_os = "macos") {
        "en_US.UTF-8"
    } else {
        "C.UTF-8"
    };
    let mut command = Command::new(program);
    command
        .env_clear()
        .current_dir(home.path())
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .env("PATH", format!("{}/bin:{path}", home.path().display()))
        .env("LANG", locale)
        .env("TERM", "xterm-256color")
        .env("NSH_NO_WRAP", "1")
        .env("NSH_WRAP_SESSION_ID", "test")
        .env("fish_features", "no-query-term")
        .env("POWERSHELL_UPDATECHECK", "Off")
        .env("POWERSHELL_TELEMETRY_OPTOUT", "1");
    (home, command)
}

struct Shell {
    home: tempfile::TempDir,
    process: Child,
    terminal: OwnedFd,
    display: vt100::Parser,
    output: Vec<u8>,
    answers_status_requests: bool,
}

impl Shell {
    fn open(program: &Path, before: &str, after: &str) -> Self {
        let mut shell = Self::spawn(prepare(program, before, after));
        shell.wait_for_prompt(0);
        shell
    }

    fn spawn((home, mut command): (tempfile::TempDir, Command)) -> Self {
        // macOS cannot open a terminal or a pipe and mark it as close-on-exec in one step, so a shell
        // that starts in between would keep it open. Therefore only one starts at a time.
        static STARTING: Mutex<()> = Mutex::new(());
        let _starting = STARTING.lock().unwrap_or_else(|e| e.into_inner());
        // macOS can fail to open a terminal when many are opened at once
        let pty = (0..20).find_map(|_| crate::shim::pty::create_pty().ok());
        let pty = pty.expect("no terminal");
        // A shell that holds its own terminal open cannot end
        for side in [&pty.master, &pty.slave] {
            rustix::io::fcntl_setfd(side, FdFlags::CLOEXEC).unwrap();
        }
        let size = termios::Winsize {
            ws_row: 50,
            ws_col: 200,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        termios::tcsetwinsize(&pty.master, size).unwrap();
        match command.get_program().to_str().unwrap().rsplit('/').next() {
            _ if command.get_args().len() > 0 => &mut command,
            Some("bash") => {
                let file = home.path().join(".bashrc");
                command
                    .args(["--noprofile", "--rcfile"])
                    .arg(file)
                    .arg("-i")
            }
            Some("zsh") => command.args(["-d", "-i"]),
            Some("fish") => command.arg("-i"),
            _ => command.arg("-NoLogo"),
        };
        let stream = || Stdio::from(pty.slave.try_clone().unwrap());
        command.stdin(stream()).stdout(stream()).stderr(stream());
        // SAFETY: these are plain system calls, which are allowed between fork and exec.
        unsafe {
            command.pre_exec(|| {
                // A test that runs in the background can have Ctrl-C ignored
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                rustix::process::setsid()?;
                Ok(rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())?)
            })
        };
        Self {
            home,
            process: command.spawn().unwrap(),
            terminal: pty.master,
            display: vt100::Parser::new(size.ws_row, size.ws_col, 0),
            output: Vec::new(),
            answers_status_requests: true,
        }
    }

    fn send(&mut self, keys: &str) {
        let _ = rustix::io::write(&self.terminal, keys.as_bytes());
    }

    /// Reads what the shell prints, answers as a terminal does, and says whether there was anything.
    fn read(&mut self) -> bool {
        let mut fds = [PollFd::new(&self.terminal, PollFlags::IN)];
        let timeout = Timespec::try_from(Duration::from_millis(20)).unwrap();
        let mut buffer = [0u8; 65536];
        let size = match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(_) => return false,
            Ok(_) => rustix::io::read(&self.terminal, &mut buffer[..]).unwrap_or(0),
        };
        if size == 0 {
            // The shell has closed the terminal
            std::thread::sleep(Duration::from_millis(5));
            return false;
        }
        let start = self.output.len().saturating_sub(3); // a request can come in two parts
        self.output.extend_from_slice(&buffer[..size]);
        self.display.process(&buffer[..size]);
        let new = String::from_utf8_lossy(&self.output[start..]).into_owned();
        if new.contains("\x1b[6n") {
            let (row, column) = self.display.screen().cursor_position();
            self.send(&format!("\x1b[{};{}R", row + 1, column + 1));
        }
        if self.answers_status_requests && new.contains("\x1b[5n") {
            self.send("\x1b[0n");
        }
        true
    }

    fn wait(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let end = Instant::now() + LIMIT;
        while !done(self) {
            let (screen, calls) = (self.screen(), self.calls());
            assert!(
                Instant::now() < end,
                "no {what}:\n{screen}\ncalls: {calls:?}"
            );
            self.read();
        }
    }

    /// Waits until a new line with a prompt was printed and the shell reads keys.
    fn wait_for_prompt(&mut self, start: usize) {
        self.wait("prompt", |shell| {
            let new = String::from_utf8_lossy(&shell.output[start..]);
            let new = if start == 0 {
                Some(&new[..])
            } else {
                new.find('\n').map(|end| &new[end..])
            };
            new.is_some_and(|new| new.contains("ready> ") || new.contains("PS /"))
                && termios::tcgetattr(&shell.terminal)
                    .is_ok_and(|modes| !modes.local_modes.contains(LocalModes::ICANON))
        });
        // Some shells draw their prompt again
        while self.read() {}
    }

    /// Types a line and returns what is printed until the next prompt.
    fn line(&mut self, text: &str) -> String {
        let start = self.output.len();
        self.send(&format!("{text}\r"));
        self.wait_for_prompt(start);
        String::from_utf8_lossy(&strip_ansi_escapes::strip(&self.output[start..])).into_owned()
    }

    /// Types a line, after which the hooks notice that nsh was updated and load themselves again.
    fn line_with_reload(&mut self, text: &str) {
        std::fs::write(self.path(".nsh/update_notice"), "").unwrap();
        let output = self.line(text);
        assert!(output.contains("hooks reloaded"), "{output}");
    }

    /// Types a line that ends the shell and returns the exit code.
    fn exit(&mut self, line: &str) -> Option<i32> {
        self.send(&format!("{line}\r"));
        self.wait_for_end()
    }

    /// Goes on reading: on macOS a shell cannot end while the terminal holds output.
    fn wait_for_end(&mut self) -> Option<i32> {
        let end = Instant::now() + LIMIT;
        while Instant::now() < end {
            if let Ok(Some(status)) = self.process.try_wait() {
                return status.code();
            }
            self.read();
        }
        None
    }

    /// The words of the call that wraps the shell
    fn wrap_call(&mut self) -> Vec<String> {
        self.wait("wrapper", |shell| !shell.called("wrap").is_empty());
        let mut calls = self.calls().into_iter();
        calls.find(|call| call[0] == "wrap").unwrap()
    }

    fn screen(&self) -> String {
        self.display.screen().contents()
    }

    fn path(&self, file: &str) -> PathBuf {
        self.home.path().join(file)
    }

    fn text(&self, file: &str) -> String {
        std::fs::read_to_string(self.path(file)).unwrap_or_default()
    }

    fn calls(&self) -> Vec<Vec<String>> {
        let calls = self.text("calls");
        let calls = calls.split_terminator('\x1e');
        calls
            .map(|call| call.split_terminator('\x1f').map(String::from).collect())
            .collect()
    }

    /// The stub calls that start with these words
    fn called(&self, words: &str) -> Vec<String> {
        let calls = self.calls().into_iter().map(|call| call.join(" "));
        calls.filter(|call| call.starts_with(words)).collect()
    }

    /// Waits until exactly these commands and exit codes are recorded. The order is that of the
    /// alphabet, because background processes record them.
    fn assert_recorded(&mut self, expected: &[(&str, &str)]) {
        let records = |shell: &Self| {
            let calls = shell.calls().into_iter();
            let mut records: Vec<_> = calls
                .filter(|call| call.join(" ").starts_with("daemon-send record "))
                .map(|call| (call[5].clone(), call[9].clone()))
                .collect();
            records.sort();
            records
        };
        let mut expected: Vec<_> = expected
            .iter()
            .map(|(command, code)| (command.to_string(), code.to_string()))
            .collect();
        expected.sort();
        let end = Instant::now() + Duration::from_secs(20);
        while records(self) != expected && Instant::now() < end {
            self.read();
        }
        assert_eq!(records(self), expected, "{}", self.screen());
    }

    /// Lets the next prompt find a command from nsh.
    fn suggest(&mut self, command: &str, autorun: bool) {
        std::fs::write(self.path("command"), command).unwrap();
        std::fs::write(self.path("autorun"), autorun.to_string()).unwrap();
        std::fs::write(self.path("pending"), "false").unwrap();
        let json = serde_json::json!({ "command": command, "autorun": autorun });
        std::fs::write(self.path(".nsh/pending_test.json"), json.to_string()).unwrap();
        self.line("");
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        let _ = self.process.kill();
        self.wait_for_end();
    }
}

#[test]
fn every_shell_wraps_itself() {
    for name in ["bash", "zsh", "fish", "pwsh"] {
        for program in installed(name) {
            // PowerShell can take an exit code for an error
            let before = match name {
                "pwsh" => "$PSNativeCommandUseErrorActionPreference = $true; $ErrorActionPreference = 'Stop'",
                _ => "",
            };
            let (home, mut command) = prepare(&program, before, "");
            command.env_remove("NSH_NO_WRAP").env("SHELL", "/bin/sh");
            let mut shell = Shell::spawn((home, command));
            let wrap = shell.wrap_call();
            assert_eq!(wrap[1], "--shell");
            let path = &wrap[2];
            if name == "pwsh" {
                // The pwsh of Homebrew is a script that starts the real one
                assert!(path.starts_with('/') && path.ends_with("/pwsh"), "{path}");
            } else {
                assert_eq!(
                    Path::new(path).canonicalize().ok(),
                    program.canonicalize().ok()
                );
                assert_eq!(wrap[3..], ["--no-login"], "{name}");
            }
            // Behind the wrapped shell there is no second one without hooks
            assert_eq!(shell.wait_for_end(), Some(7), "{name}:\n{}", shell.screen());
            while shell.read() {}
            assert!(!shell.display.screen().application_cursor(), "{name}");
        }
    }
}

/// A saved copy of the hooks can outlive nsh. It must not end every new shell.
#[test]
fn powershell_starts_when_nsh_is_gone() {
    for program in installed("pwsh") {
        let (home, mut command) = prepare(&program, "", "");
        let profile = home.path().join(".config/powershell/profile.ps1");
        std::fs::rename(home.path().join("hooks"), profile).unwrap();
        std::fs::remove_file(home.path().join("bin/nsh")).unwrap();
        command.env_remove("NSH_NO_WRAP").env("PATH", "/usr/bin:/bin");
        let mut shell = Shell::spawn((home, command));
        shell.wait_for_prompt(0);
    }
}

#[test]
fn powershell_starts_where_nsh_cannot_wrap_it() {
    for (here, there) in [("(Get-Process -Id $PID).Name", "'dotnet'"), ("$IsWindows", "$null")] {
        for program in installed("pwsh") {
            let (home, mut command) = prepare(&program, "", "");
            let hooks = home.path().join("hooks");
            let text = std::fs::read_to_string(&hooks).unwrap();
            std::fs::write(hooks, text.replace(here, there)).unwrap();
            command.env_remove("NSH_NO_WRAP");
            let mut shell = Shell::spawn((home, command));
            shell.wait_for_prompt(0);
            assert!(shell.line("? hello").contains("an answer"), "{}", shell.screen());
            assert!(shell.called("wrap").is_empty());
        }
    }
}

#[test]
fn a_login_shell_stays_one_in_the_wrapper() {
    for name in ["bash", "zsh", "fish"] {
        for program in installed(name) {
            // The system's files for login shells can put other folders in front
            let path = match name {
                "fish" => "set -gx PATH ~/bin $PATH",
                _ => "PATH=~/bin:$PATH",
            };
            let (home, mut command) = prepare(&program, path, "");
            if name == "bash" {
                let [file, login_file] = [".bashrc", ".bash_profile"].map(|f| home.path().join(f));
                std::fs::rename(file, login_file).unwrap();
            }
            command.env_remove("NSH_NO_WRAP").args(["-l", "-i"]);
            let mut shell = Shell::spawn((home, command));
            assert_eq!(shell.wrap_call().len(), 3, "{name}");
        }
    }
}

#[test]
fn a_failed_query_gives_no_hint() {
    for name in ["bash", "zsh", "fish"] {
        for program in installed(name) {
            let mut shell = Shell::open(&program, "", "");
            let output = shell.line("? fail");
            assert!(output.contains("no answer"), "{name}: {output}");
            assert!(!output.contains("command exited"), "{name}: {output}");
            let output = shell.line("sh -c 'exit 4'");
            assert!(output.contains("command exited 4"), "{name}: {output}");
        }
    }
}

#[test]
fn scripts_do_not_notice_nsh() {
    for name in ["bash", "zsh", "fish", "pwsh"] {
        for program in installed(name) {
            let after = match name {
                "fish" => "set after yes",
                "pwsh" => "$after = 'yes'",
                _ => "after=yes",
            };
            let (home, mut command) = prepare(&program, "", after);
            command.env_remove("NSH_NO_WRAP").stdin(Stdio::null());
            if name == "zsh" {
                std::fs::rename(home.path().join(".zshrc"), home.path().join(".zshenv")).unwrap();
            }
            if name == "bash" {
                // Only the first bash reads the file
                let file = home.path().join(".bashrc");
                let text = std::fs::read_to_string(&file).unwrap();
                let guard = "[ -z \"$LOADED\" ] || return 0\nexport LOADED=1\n";
                std::fs::write(&file, format!("{guard}{text}")).unwrap();
                command.env("BASH_ENV", file);
            }
            let output = command.args(["-c", "echo $after"]).output().unwrap();
            assert_eq!(String::from_utf8_lossy(&output.stdout), "yes\n", "{name}");
            assert_eq!(String::from_utf8_lossy(&output.stderr), "", "{name}");
            let calls = std::fs::read_to_string(home.path().join("calls")).unwrap();
            assert_eq!(calls.matches('\x1e').count(), 1, "{name}: {calls:?}");
        }
    }
}

#[test]
fn a_shell_that_starts_in_a_folder_stays_there() {
    for name in ["bash", "zsh", "fish"] {
        for program in installed(name) {
            for (folder, expected) in [("", "last"), ("project", "project")] {
                let (home, mut command) = prepare(&program, "", "");
                std::fs::create_dir(home.path().join("last")).unwrap();
                std::fs::create_dir(home.path().join("project")).unwrap();
                command.current_dir(home.path().join(folder));
                let mut shell = Shell::spawn((home, command));
                shell.wait_for_prompt(0);
                shell.line("pwd > ~/folder");
                let folder = shell.text("folder");
                assert_eq!(folder.trim().rsplit('/').next(), Some(expected), "{name}");
            }
        }
    }
}

#[test]
fn only_a_number_can_follow_ignore() {
    for name in ["bash", "zsh", "fish"] {
        for program in installed(name) {
            let mut shell = Shell::open(&program, "", "");
            shell.line("sh -c 'exit 4'");
            for line in ["? ignore", "? ignore 9", "? ignore spaces in my diff"] {
                shell.line(line);
            }
            let ignored = shell.called("session ignore-exit-code");
            let command = "session ignore-exit-code --code";
            assert_eq!(
                ignored,
                [format!("{command} 4"), format!("{command} 9")],
                "{name}"
            );
            assert_eq!(
                shell.called("query"),
                ["query -- ignore spaces in my diff"],
                "{name}"
            );
        }
    }
}

#[test]
fn bash_records_each_command_with_its_own_exit_code() {
    for program in installed("bash") {
        let mut shell = Shell::open(&program, "HISTCONTROL=ignoreboth", "");
        for line in [
            "false",
            "",
            "echo a; sh -c 'exit 3'",
            "(exit 7)",
            "# comment",
        ] {
            shell.line(line);
        }
        for line in [" sh -c 'exit 4'", "true | false", "sleep 1", "true"] {
            shell.line(line);
        }
        let mut expected = vec![
            ("false", "1"),
            ("echo a; sh -c 'exit 3'", "3"),
            ("(exit 7)", "7"),
            ("true | false", "1"),
            ("sleep 1", "0"),
            ("true", "0"),
        ];
        // Bash 3.2 does not know about pasting and shows a prompt after each line
        if String::from_utf8_lossy(&shell.output).contains("\x1b[?2004h") {
            shell.line("\x1b[200~false\necho b; sh -c 'exit 5'\x1b[201~");
            expected.push(("false\necho b; sh -c 'exit 5'", "5"));
        }
        shell.assert_recorded(&expected);
        let calls = shell.calls();
        let duration = |command: &str| -> Option<u64> {
            let mut calls = calls.iter();
            let call = calls.find(|call| call.contains(&command.into())).unwrap();
            let duration = call.iter().find_map(|word| word.strip_prefix("--duration-ms="));
            duration.map(|duration| duration.parse().unwrap())
        };
        assert!(duration("sleep 1") >= Some(1000), "{calls:?}");
        // The wrapper looks for no output then, because the line has set no mark
        assert_eq!(duration("(exit 7)"), None);
    }
}

#[test]
fn bash_does_not_take_a_function_in_ps0_for_the_command() {
    // Bash 5.3 runs this between a line and its first command
    let before = r#"HISTCONTROL=ignoreboth
hook() { :; }
((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] < 503)) || PS0='${ hook >&2; }'"#;
    for program in installed("bash") {
        let mut shell = Shell::open(&program, before, "");
        // The second line is hidden, not a repeat of the first
        for line in ["sleep 1", " sh -c 'exit 3'", "false"] {
            shell.line(line);
        }
        shell.assert_recorded(&[("sleep 1", "0"), ("false", "1")]);
    }
}

#[test]
fn bash_records_a_command_without_the_spaces_before_it() {
    for program in installed("bash") {
        let mut shell = Shell::open(&program, "", "");
        let output = shell.line("  test -e missing");
        assert!(!output.contains("? fix"), "{output}");
        shell.line("  (exit 7)");
        shell.assert_recorded(&[("test -e missing", "1"), ("(exit 7)", "7")]);
    }
}

#[test]
fn bash_redacts_only_the_command_after_redact_next() {
    let is_active = "[ -e ~/.nsh/redact_active_test ] && echo active";
    let active = |output: String| output.lines().any(|line| line.trim() == "active");
    for program in installed("bash") {
        let mut shell = Shell::open(&program, "", "");
        for command in [is_active.to_string(), format!("({is_active})")] {
            shell.line("nsh redact-next");
            shell.line("");
            assert!(active(shell.line(&command)), "{}", shell.screen());
            assert!(!shell.path(".nsh/redact_active_test").exists());
            assert!(!active(shell.line(is_active)));
        }
    }
}

// A slow terminal takes the output of a command when the file is already gone.
#[test]
fn hidden_output_is_between_two_marks() {
    for program in ["zsh", "bash", "fish", "pwsh"].into_iter().flat_map(installed) {
        let mut shell = Shell::open(&program, "", "");
        // The shells show these lines too, but only the programs print the words
        for line in ["nsh redact-next", "sh -c 'echo hid$@den'", "sh -c 'echo sho$@wn'"] {
            shell.line(line);
        }
        let output = String::from_utf8_lossy(&shell.output);
        let parts: Vec<&str> = output.split(";nsh=").collect();
        let [before, hidden, after] = parts[..] else {
            panic!("{}: {output:?}", program.display());
        };
        assert!(!before.contains("hidden\r\n"), "{}: {before:?}", program.display());
        assert!(hidden.starts_with("hidden\x07"), "{}: {hidden:?}", program.display());
        assert!(hidden.contains("hidden\r\n"), "{}: {hidden:?}", program.display());
        assert!(after.starts_with("shown\x07"), "{}: {after:?}", program.display());
        assert!(after.contains("shown\r\n"), "{}: {after:?}", program.display());
    }
}

#[test]
fn powershell_redacts_only_the_command_after_redact_next() {
    let is_active = "if (Test-Path ~/.nsh/redact_active_test) { 'act' + 'ive' }";
    for program in installed("pwsh") {
        let mut shell = Shell::open(&program, "", "");
        for autorun in [false, true] {
            if autorun {
                shell.suggest("nsh redact-next", true);
            } else {
                shell.line("nsh redact-next");
                shell.line("");
            }
            assert!(shell.line(is_active).contains("\nactive"), "{}", shell.screen());
            assert!(!shell.path(".nsh/redact_active_test").exists());
            assert!(!shell.line(is_active).contains("\nactive"));
        }
        shell.line("$Error.Count > ~/errors");
        assert_eq!(shell.text("errors"), "0\n", "{}", shell.screen());
    }
}

#[test]
fn bash_works_on_after_ctrl_c_in_the_hooks() {
    // The hooks call this before a command and before a prompt
    let before = r#"
date() {
    [ ! -e ~/slow ] || sh -c 'echo >> ~/slow; exec sleep 30'
    command date "$@"
}"#;
    let is_active = "[ -e ~/.nsh/redact_active_test ] && echo active";
    for program in installed("bash") {
        let mut shell = Shell::open(&program, before, "");
        shell.line("nsh redact-next");
        for (keys, next) in [("\x03", is_active), ("true\r", "false")] {
            let start = shell.output.len();
            std::fs::write(shell.path("slow"), "").unwrap();
            shell.send(keys);
            shell.wait("call of date", |shell| !shell.text("slow").is_empty());
            std::fs::remove_file(shell.path("slow")).unwrap();
            shell.send("\x03");
            shell.wait_for_prompt(start);
            shell.line(next);
        }
        shell.assert_recorded(&[("nsh redact-next", "0"), (is_active, "0"), ("false", "1")]);
    }
}

#[test]
fn bash_keeps_a_suspended_program() {
    for program in installed("bash") {
        let mut shell = Shell::open(&program, "", "");
        let start = shell.output.len();
        shell.send("sh -c 'echo started; read x'\r");
        shell.wait("program", |shell| shell.screen().contains("\nstarted"));
        shell.send("\x1a");
        shell.wait_for_prompt(start);
        shell.line("true");
        let jobs = shell.line("jobs");
        assert!(jobs.contains("[1]+  Stopped"), "{jobs}");
        shell.line("kill %1; fg");
    }
}

#[test]
fn the_hooks_work_when_an_unset_variable_is_an_error() {
    for name in ["bash", "zsh"] {
        for program in installed(name) {
            let mut shell = Shell::open(&program, "set -u", "");
            for line in ["true", "false", "true"] {
                shell.line(line);
            }
            shell.assert_recorded(&[("true", "0"), ("false", "1"), ("true", "0")]);
            let screen = shell.screen();
            assert!(
                !screen.contains("not set") && !screen.contains("unbound"),
                "{program:?}: {screen}"
            );
        }
    }
}

/// `kill $!` in the next line must reach the user's own background process.
#[test]
fn a_shell_keeps_the_process_id_of_the_last_background_process() {
    for (name, last) in [("bash", "$!"), ("zsh", "$!"), ("fish", "$last_pid")] {
        for program in installed(name) {
            let mut shell = Shell::open(&program, "", "");
            shell.line(&format!("sleep 60 & echo {last} > started"));
            shell.line("true");
            shell.line(&format!("echo {last} > later; kill {last}"));
            assert_eq!(shell.text("later"), shell.text("started"), "{program:?}");
        }
    }
}

#[test]
fn bash_keeps_the_traps_and_the_exit_status_of_the_user() {
    let before = r#"
PROMPT_COMMAND='echo $? >> ~/status'
trap 'echo "$? $BASH_COMMAND" >> ~/debug' DEBUG
trap 'echo "exit $?" >> ~/exit' EXIT"#;
    for program in installed("bash") {
        let mut shell = Shell::open(&program, before, "");
        for line in ["false", "(exit 3)", "true"] {
            shell.line(line);
        }
        assert_eq!(shell.text("status"), "0\n1\n3\n0\n");
        let debug = shell.text("debug");
        assert!(
            debug.contains("0 false\n") && debug.contains("3 true\n"),
            "{debug}"
        );
        assert_eq!(shell.exit("exit 5"), Some(5));
        assert_eq!(shell.text("exit"), "exit 5\n");
        assert_eq!(shell.called("session end").len(), 1);

        let mut shell = Shell::open(&program, "", "");
        shell.line("true a b");
        assert!(
            shell.line("echo \"[$_]\"").contains("\n[b]"),
            "{}",
            shell.screen()
        );
    }
}

#[test]
fn bash_hooks_never_count_as_a_failed_command() {
    let before = r#"
trap 'echo "$? $BASH_COMMAND" >> ~/errors' ERR
trap ':' DEBUG
trap 'echo "exit $?" >> ~/exit' EXIT"#;
    for program in installed("bash") {
        let mut shell = Shell::open(&program, before, "");
        shell.line("false");
        shell.line("set -e");
        // This does not end a shell with `set -e`, although the exit code is 1
        shell.line("false && true");
        shell.line("true");
        assert_eq!(shell.exit("exit 5"), Some(5));
        assert_eq!(shell.text("errors"), "1 false\n");
        assert_eq!(shell.text("exit"), "exit 5\n");
    }
}

#[test]
fn bash_records_on_after_a_reload() {
    for program in installed("bash") {
        let before = "shopt -s failglob; PROMPT_COMMAND='echo $? >> ~/status'";
        let mut shell = Shell::open(&program, before, "");
        let hooks = shell.text("hooks");
        let hooks = hooks.replace("\nunset _nsh_fn", "\nunset _nsh_fn; : > ~/loaded");
        std::fs::write(shell.path("hooks"), hooks).unwrap();
        // The hooks keep this line in variables, where bash must not look for files that match it
        shell.line_with_reload("echo 'a*'");
        assert!(shell.path("loaded").exists());
        shell.line("false");
        shell.line("true");
        shell.assert_recorded(&[("echo 'a*'", "0"), ("false", "1"), ("true", "0")]);
        assert_eq!(shell.text("status"), "0\n0\n1\n0\n");
        assert_eq!(shell.exit("exit"), Some(0));
        assert_eq!(shell.called("session end").len(), 1);
    }
}

/// Writes `a\tb\c`, `"x y"`, `;` and `é` with one command and `two` with a second one.
const SUGGESTION: &str =
    "printf '%s|' 'a\\tb\\c' \"\\\"x y\\\"\" \\; 'é' > ~/out\necho two >> ~/out";
const SUGGESTION_RESULT: &str = "a\\tb\\c|\"x y\"|;|é|two\n";

fn confirm_suggestion(shell: &mut Shell) {
    shell.wait("suggestion", |shell| {
        shell.screen().contains("two >> ~/out")
    });
    assert!(!shell.path("out").exists(), "ran without a confirmation");
    shell.line("");
    assert_eq!(shell.text("out"), SUGGESTION_RESULT, "{}", shell.screen());
}

#[test]
fn bash_offers_a_suggestion_at_the_prompt() {
    for program in installed("bash") {
        for mode in ["set -o emacs", "set -o vi"] {
            let mut shell = Shell::open(&program, mode, "");
            shell.suggest(SUGGESTION, false);
            confirm_suggestion(&mut shell);
        }
        // A terminal that does not answer: the arrow key finds the command
        let mut shell = Shell::open(&program, "", "");
        shell.answers_status_requests = false;
        shell.suggest("echo two >> ~/out", false);
        shell.send("\x1b[A");
        shell.wait("suggestion", |shell| {
            shell.screen().contains("ready> echo two")
        });
        shell.line("");
        assert_eq!(shell.text("out"), "two\n");
    }
}

/// `nsh query` and `nsh chat` write the next suggestion while the shell still knows the last one.
#[test]
fn a_suggestion_is_not_lost_after_another_one() {
    for name in ["bash", "zsh", "fish"] {
        for program in installed(name) {
            let mut shell = Shell::open(&program, "", "");
            for key in ["\x03", "\r"] {
                shell.suggest("echo one", false);
                shell.wait("suggestion", |shell| shell.screen().ends_with("ready> echo one"));
                shell.send(key);
                // Fish clears a cancelled line in its place
                shell.wait("empty prompt", |shell| shell.screen().ends_with("ready> "));
                while shell.read() {}

                std::fs::write(shell.path("command"), "echo two").unwrap();
                shell.line("echo {} > ~/.nsh/pending_test.json");
                shell.wait("suggestion", |shell| shell.screen().ends_with("ready> echo two"));
                shell.line("");
            }
        }
    }
}

#[test]
fn zsh_stays_in_its_session_after_a_reload() {
    for program in installed("zsh") {
        let mut shell = Shell::open(&program, "", "");
        shell.line_with_reload("true");
        shell.line("true");
        assert_eq!(shell.called("session end").len(), 0);
        assert_eq!(shell.exit("exit 5"), Some(5));
        assert_eq!(shell.called("session end").len(), 1);
    }
}

#[test]
fn zsh_stays_in_its_session_after_a_subshell() {
    for program in installed("zsh") {
        let mut shell = Shell::open(&program, "", "");
        shell.line("(exit 7); echo $(exit 3)");
        assert_eq!(shell.called("session end"), [] as [&str; 0]);
        shell.exit("exit");
        assert_eq!(shell.called("session end").len(), 1);
    }
}

#[test]
fn zsh_looks_for_new_hooks() {
    for program in installed("zsh") {
        let mut shell = Shell::open(&program, "", "");
        std::fs::write(shell.path("hash"), "new").unwrap();
        assert!(
            shell.line("true").contains("hooks reloaded"),
            "{}",
            shell.screen()
        );
    }
}

#[test]
fn zsh_keeps_the_backslashes_of_a_suggestion() {
    for program in installed("zsh") {
        let mut shell = Shell::open(&program, "", "");
        shell.suggest(SUGGESTION, false);
        confirm_suggestion(&mut shell);
        shell.line("? a\\tb");
        assert!(
            shell.line("fc -ln -1 -1").contains("? a\\tb"),
            "{}",
            shell.screen()
        );
    }
}

#[test]
fn zsh_tells_iterm2_the_exact_folder() {
    for program in installed("zsh") {
        let (home, mut command) = prepare(&program, "", "");
        command.env("TERM_PROGRAM", "iTerm.app");
        std::fs::create_dir(home.path().join("a%b c")).unwrap();
        let mut shell = Shell::spawn((home, command));
        shell.wait_for_prompt(0);
        shell.line("cd 'a%b c'");
        let output = String::from_utf8_lossy(&shell.output);
        assert!(output.contains("/a%25b%20c\x1b\\"), "{output:?}");
    }
}

#[test]
fn zsh_asks_nothing_for_a_line_of_a_heredoc() {
    for program in installed("zsh") {
        let mut shell = Shell::open(&program, "", "");
        shell.send("cat > ~/text <<END\r? kept\r");
        shell.line("END");
        assert_eq!(shell.text("text"), "? kept\n");
        shell.line("? a question");
        assert_eq!(shell.called("query"), ["query -- a question"]);
    }
}

#[test]
fn fish_keeps_the_lines_of_a_suggestion() {
    for program in installed("fish") {
        for mode in ["fish_default_key_bindings", "fish_vi_key_bindings"] {
            let mut shell = Shell::open(&program, mode, "");
            shell.suggest(SUGGESTION, false);
            confirm_suggestion(&mut shell);
        }
    }
}

#[test]
fn fish_runs_a_command_by_itself_when_that_is_allowed() {
    for program in installed("fish") {
        let mut shell = Shell::open(&program, "", "");
        shell.suggest(SUGGESTION, true);
        assert_eq!(shell.text("out"), SUGGESTION_RESULT, "{}", shell.screen());
    }
}

#[test]
fn fish_gives_no_hint_for_ignored_exit_codes() {
    for program in installed("fish") {
        let mut shell = Shell::open(&program, "", "");
        assert!(!shell.line("sh -c 'exit 130'").contains("command exited"));
        assert!(shell.line("sh -c 'exit 4'").contains("command exited 4"));
    }
}

#[test]
fn fish_prints_no_errors_when_nsh_is_gone() {
    for program in installed("fish") {
        let mut shell = Shell::open(&program, "", "");
        std::fs::remove_file(shell.path("bin/nsh")).unwrap();
        let start = shell.output.len();
        shell.line("true");
        shell.exit("exit");
        let output = String::from_utf8_lossy(&shell.output[start..]);
        assert!(!output.contains("nsh"), "{output}");
    }
}

#[test]
fn a_reload_keeps_nsh_no_wrap() {
    for (name, show) in [
        ("fish", "echo \"[$NSH_NO_WRAP]\""),
        ("pwsh", "\"[$env:NSH_NO_WRAP]\""),
    ] {
        for program in installed(name) {
            let mut shell = Shell::open(&program, "", "");
            shell.line_with_reload("true");
            assert!(shell.line(show).contains("\n[1]"), "{}", shell.screen());
        }
    }
}

#[test]
fn powershell_loads_the_hooks() {
    let hooks = generate_init_script("powershell");
    assert!(include_str!("../../../install.ps1").contains(load_line(&hooks)));
    for program in installed("pwsh") {
        let mut shell = Shell::open(&program, "", "");
        shell.line("(Get-Command prompt).Definition -match 'nsh' > ~/loaded");
        assert_eq!(shell.text("loaded"), "True\n", "{}", shell.screen());
    }
}

#[test]
fn powershell_reads_the_files_of_nsh() {
    for program in installed("pwsh") {
        let mut shell = Shell::open(&program, "", "");
        shell.line_with_reload("'a'");
        assert!(!shell.path(".nsh/update_notice").exists());
        shell.line("");
        assert_eq!(
            shell.called("daemon-send record").len(),
            1,
            "{:?}",
            shell.calls()
        );
        shell.line("$Error.Count > ~/errors");
        assert_eq!(shell.text("errors"), "0\n", "{}", shell.screen());
    }
}

#[test]
fn powershell_offers_a_suggestion_at_the_prompt() {
    for program in installed("pwsh") {
        let mut shell = Shell::open(&program, "", "");
        shell.suggest("'a\\b' > ~/out\n'two' >> ~/out", false);
        shell.wait("suggestion", |shell| {
            shell.screen().contains("'two' >> ~/out")
        });
        assert!(!shell.path("out").exists(), "ran without a confirmation");
        shell.line("");
        assert_eq!(shell.text("out"), "a\\b\ntwo\n");
        shell.suggest("'one'; 'two'; cd /", true);
        let screen = shell.screen();
        assert!(screen.trim_end().ends_with("one\ntwo\nPS />"), "{screen}");
    }
}

#[test]
fn powershell_shows_the_answer_to_a_question() {
    for program in installed("pwsh") {
        let mut shell = Shell::open(&program, "", "");
        for question in ["? it's 'a' question", "?? $HOME; ls"] {
            assert!(
                shell.line(question).contains("\nan answer"),
                "{}",
                shell.screen()
            );
        }
        let questions = ["query -- it's 'a' question", "query --think -- $HOME; ls"];
        assert_eq!(shell.called("query"), questions);
    }
}

#[test]
fn powershell_keeps_the_prompt_of_the_user() {
    let before = r#"function prompt { "$? $LASTEXITCODE" >> ~/prompts; "ready> " }"#;
    for program in installed("pwsh") {
        let mut shell = Shell::open(&program, before, "");
        shell.line("sh -c 'exit 3'");
        shell.line_with_reload("'a'");
        shell.line("Get-Item /none");
        assert!(!shell.screen().contains("PS /"), "{}", shell.screen());
        let prompts = "True 0\nFalse 3\nTrue 3\nFalse 3\n";
        assert_eq!(shell.text("prompts"), prompts);
    }
}

#[test]
fn powershell_keeps_and_records_exit_codes() {
    for program in installed("pwsh") {
        let mut shell = Shell::open(&program, "", "");
        for line in [
            "Get-Item /none",
            "sh -c 'exit 42'",
            "$LASTEXITCODE > ~/code",
        ] {
            shell.line(line);
        }
        assert_eq!(shell.text("code"), "42\n");
        shell.assert_recorded(&[
            ("Get-Item /none", "1"),
            ("sh -c 'exit 42'", "42"),
            ("$LASTEXITCODE > ~/code", "0"),
        ]);
    }
}
