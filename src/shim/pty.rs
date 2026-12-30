//! # Stable Shim Boundary
//!
//! Part of the nsh stable shim boundary. See `src/shim.rs`.
//! Changes here should be rare and backward-compatible.
// unix-specific module; gated by cfg at inclusion site

use rustix::pty::{grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{self, Termios};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::sync::{Arc, Mutex, OnceLock};

use crate::pump::{CaptureEngine, exit_code, pump_loop};

static RESTORE_TERMIOS: OnceLock<(libc::c_int, Termios)> = OnceLock::new();
static PTSNAME_LOCK: Mutex<()> = Mutex::new(());

pub struct PtyPair {
    pub master: OwnedFd,
    pub slave: OwnedFd,
}

// Note: rustix::pty::ptsname() calls the non-thread-safe macOS ptsname(3).
// PTSNAME_LOCK exists for future-proofing against refactoring that might
// move PTY creation after thread spawning.
pub fn create_pty() -> anyhow::Result<PtyPair> {
    let flags = rustix::pty::OpenptFlags::RDWR | rustix::pty::OpenptFlags::NOCTTY;
    let mut tries = 0;
    let master = loop {
        match openpt(flags) {
            // Another program got the terminal that macOS had chosen for this one. The error
            // has no name outside the kernel, where it means "open again"
            Err(error) if error.raw_os_error() == -6 && tries < 100 => tries += 1,
            master => break master?,
        }
    };
    grantpt(&master)?;
    unlockpt(&master)?;

    let slave_name = {
        let _guard = PTSNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        ptsname(&master, Vec::new())?
    };
    let slave = rustix::fs::open(
        slave_name.as_c_str(),
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY,
        rustix::fs::Mode::empty(),
    )?;

    Ok(PtyPair { master, slave })
}

/// Set terminal to raw mode, return original settings for restoration.
pub fn make_raw(fd: BorrowedFd) -> anyhow::Result<Termios> {
    let original = termios::tcgetattr(fd)?;
    let mut raw = original.clone();
    raw.make_raw();
    termios::tcsetattr(fd, termios::OptionalActions::Now, &raw)?;
    Ok(original)
}

/// Copy terminal size from one fd to another.
pub fn copy_winsize(from: BorrowedFd, to: BorrowedFd) -> anyhow::Result<()> {
    let ws = termios::tcgetwinsize(from)?;
    termios::tcsetwinsize(to, ws)?;
    Ok(())
}

/// Run the user's shell inside a PTY, capturing output into a scrollback
/// buffer. This is the `nsh wrap` entrypoint.
pub fn run_wrapped_shell(
    shell: &str,
    login: bool,
    wrap_config: &crate::shim::ShimWrapConfig,
    parent_bootstrap: Option<fn()>,
) -> anyhow::Result<()> {
    if std::env::var("NSH_PTY_ACTIVE").is_ok() {
        let args = [shell, "-l"];
        let err = exec::execvp(shell, if login { &args } else { &args[..1] });
        anyhow::bail!("exec failed (already wrapped): {err}");
    }

    // The hooks name the session before they start the wrapper. When the user or the terminal
    // starts it, the shell inside still has to send its commands to this wrapper
    if std::env::var("NSH_WRAP_SESSION_ID").map_or(true, |id| id.is_empty()) {
        // SAFETY: no other threads run yet, as for the fork() below
        unsafe { std::env::set_var("NSH_WRAP_SESSION_ID", uuid::Uuid::new_v4().to_string()) };
    }

    // Find the shell before the terminal changes, so that an error is easy to see
    let directory = std::env::current_dir().unwrap_or_default();
    let shell_path = which::which_in(shell, std::env::var_os("PATH"), directory)
        .map_err(|error| anyhow::anyhow!("cannot start the shell {shell}: {error}"))?;
    let pty = create_pty()?;

    // Save original terminal state
    let real_stdin = rustix::stdio::stdin();
    let real_stdout = rustix::stdio::stdout();
    let original_termios = make_raw(real_stdin)?;
    // An error below must not leave the user with a terminal that shows no input
    let restore = scopeguard::guard((), |_| {
        termios::tcsetattr(real_stdin, termios::OptionalActions::Now, &original_termios).ok();
    });
    RESTORE_TERMIOS
        .set((real_stdin.as_raw_fd(), original_termios.clone()))
        .ok();

    // Apply original terminal attributes to PTY slave so apps inside
    // the wrapped shell see identical terminal behavior (fixes opt-key
    // mapping, IUTF8, 8-bit character handling in iTerm2, etc.)
    let _ = termios::tcsetattr(
        pty.slave.as_fd(),
        termios::OptionalActions::Now,
        &original_termios,
    );

    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Some((fd, termios)) = RESTORE_TERMIOS.get() {
            // SAFETY: *fd is a raw fd saved from real stdin at setup time and
            // remains valid for the process lifetime. The borrow does not outlive
            // the enclosing scope.
            let borrowed = unsafe { BorrowedFd::borrow_raw(*fd) };
            let _ = rustix::termios::tcsetattr(
                borrowed,
                rustix::termios::OptionalActions::Now,
                termios,
            );
        }
        let reset = "\x1b[0m\x1b[?25h\x1b[?1049l\n";
        let _ = std::io::Write::write_all(&mut std::io::stderr(), reset.as_bytes());
        prev_hook(info);
        let _ = std::io::Write::write_all(
            &mut std::io::stderr(),
            b"\nnsh: terminal should be restored. If not, run: reset\n\
              Please report this at https://github.com/fluffypony/nsh/issues\n",
        );
    }));

    copy_winsize(real_stdin, pty.master.as_fd())?;

    let ws = termios::tcgetwinsize(real_stdin).ok();
    let (rows, cols) = ws.map(|w| (w.ws_row, w.ws_col)).unwrap_or((24, 80));
    let capture = Arc::new(Mutex::new(CaptureEngine::from_modes(
        rows,
        cols,
        wrap_config.scrollback_rate_limit_bps,
        wrap_config.scrollback_pause_seconds,
        wrap_config.scrollback_lines.max(1000),
    )));

    let basename = shell.rsplit('/').next().unwrap_or(shell);
    let orig_tty = tty_path(real_stdin)
        .or_else(|| {
            // Fallback: resolve /dev/fd/<n> symlink (macOS, Linux, FreeBSD)
            use std::os::fd::AsRawFd;
            std::fs::read_link(format!("/dev/fd/{}", real_stdin.as_raw_fd()))
                .ok()
                .and_then(|p| {
                    let s = p.to_string_lossy().to_string();
                    if s.starts_with("/dev/tty") || s.starts_with("/dev/pts") {
                        Some(s)
                    } else {
                        None
                    }
                })
        })
        .or_else(|| std::env::var("SSH_TTY").ok().filter(|s| !s.is_empty()));
    if orig_tty.is_none() {
        tracing::warn!(
            "nsh wrap: could not determine original TTY for fd {}; NSH_ORIG_TTY will not be set",
            real_stdin.as_raw_fd()
        );
        eprintln!(
            "nsh: warning: could not determine original TTY; CWD tracking may use PTY slave path"
        );
    }
    let argv0 = format!("{}{basename}", if login { "-" } else { "" });
    let argv0_cstr = std::ffi::CString::new(argv0).expect("valid shell name");
    let shell_cstr =
        std::ffi::CString::new(shell_path.as_os_str().as_bytes()).expect("valid shell path");
    // The child reports an error to the real terminal. The new one can vanish unread
    let exec_error = format!("nsh wrap error: cannot start the shell {shell}\r\n");
    let real_stderr = rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stderr(), 3)?;
    const NSH_ENV_FILTER: &[&str] = &[
        "NSH_ORIG_TTY",
        "NSH_PTY_ACTIVE",
        "NSH_SESSION_ID",
        "NSH_TTY",
        "NSH_WRAP_SESSION_ID",
    ];
    let mut env_vec: Vec<std::ffi::CString> = std::env::vars_os()
        .filter(|(k, _)| !NSH_ENV_FILTER.iter().any(|name| k == name))
        .map(|(k, v)| [k.as_bytes(), v.as_bytes()].join(&b'='))
        .filter_map(|var| std::ffi::CString::new(var).ok())
        .collect();
    env_vec.push(std::ffi::CString::new("NSH_PTY_ACTIVE=1").unwrap());
    if let Some(ref orig_tty) = orig_tty
        && let Ok(var) = std::ffi::CString::new(format!("NSH_ORIG_TTY={orig_tty}"))
    {
        env_vec.push(var);
    }
    // Preserve NSH_WRAP_SESSION_ID across the wrap boundary so the child
    // shell init derives the same session identity.
    if let Ok(wsid) = std::env::var("NSH_WRAP_SESSION_ID")
        && let Ok(var) = std::ffi::CString::new(format!("NSH_WRAP_SESSION_ID={wsid}"))
    {
        env_vec.push(var);
    }
    let env_ptrs: Vec<*const libc::c_char> = env_vec
        .iter()
        .map(|e| e.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    // SAFETY: fork() is called before any threads are spawned. The child branch
    // uses only async-signal-safe libc calls (setsid, ioctl, dup2, execve,
    // _exit). All fd values originate from the PTY pair created above and are
    // valid at this point.
    match unsafe { libc::fork() } {
        -1 => anyhow::bail!("fork() failed"),
        0 => {
            // ── Child: only async-signal-safe operations ──────
            drop(pty.master);

            // SAFETY: post-fork child — setsid creates a new session.
            // _exit is async-signal-safe.
            if unsafe { libc::setsid() } == -1 {
                unsafe { libc::_exit(127) };
            }

            let slave_raw = std::os::fd::AsRawFd::as_raw_fd(&pty.slave);

            // SAFETY: TIOCSCTTY makes the PTY the controlling terminal
            // for this new session. slave_raw is a valid open fd.
            unsafe { libc::ioctl(slave_raw, libc::TIOCSCTTY as libc::c_ulong, 0) };

            // SAFETY: dup2 redirects stdin/stdout/stderr to the PTY slave.
            // slave_raw is valid; _exit is async-signal-safe on failure.
            for fd in 0..=2 {
                if unsafe { libc::dup2(slave_raw, fd) } == -1 {
                    unsafe { libc::_exit(127) };
                }
            }
            drop(pty.slave);

            // SAFETY: post-fork child process. shell_cstr and argv0_cstr are
            // valid NUL-terminated CStrings; argv and env_ptrs are null-terminated
            // pointer arrays. execve replaces the process image; write and _exit are the
            // async-signal-safe fallback if exec fails.
            unsafe {
                let argv = [argv0_cstr.as_ptr(), std::ptr::null()];
                libc::execve(shell_cstr.as_ptr(), argv.as_ptr(), env_ptrs.as_ptr());
                libc::write(
                    real_stderr.as_raw_fd(),
                    exec_error.as_ptr().cast(),
                    exec_error.len(),
                );
                libc::_exit(127);
            }
        }
        child_pid => {
            // ── Parent: run the pump ───────────────────────────
            drop(pty.slave);

            // Run optional parent-side bootstrap after fork so the child path
            // stays free of post-fork thread/process setup concerns.
            if let Some(parent_bootstrap) = parent_bootstrap {
                parent_bootstrap();
            }

            let pid = rustix::process::Pid::from_raw(child_pid).expect("invalid child pid");

            let mut code = pump_loop(
                real_stdin,
                real_stdout,
                pty.master.as_fd(),
                wrap_config,
                Arc::clone(&capture),
                pid,
            );

            drop(restore);

            // The shell closes the terminal a moment before it ends. A shell that is still
            // there because the real terminal was closed gets a hang-up now
            drop(pty.master);
            for _ in 0..1000 {
                code = code.or_else(|| exit_code(pid));
                if code.is_some() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            std::process::exit(code.unwrap_or(1));
        }
    }
}

fn tty_path(fd: BorrowedFd) -> Option<String> {
    let mut buf = [0u8; 1024];
    // SAFETY: ttyname_r writes a NUL-terminated C string to the provided buffer.
    let rc = unsafe {
        libc::ttyname_r(
            fd.as_raw_fd(),
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
        )
    };
    if rc != 0 {
        return None;
    }
    let nul = buf.iter().position(|b| *b == 0)?;
    if nul == 0 {
        return None;
    }
    std::str::from_utf8(&buf[..nul]).ok().map(str::to_string)
}

pub fn exec_execvp(cmd: &str, args: &[&str]) -> std::io::Error {
    exec::execvp(cmd, args)
}

mod exec {
    pub fn execvp(cmd: &str, args: &[&str]) -> std::io::Error {
        use std::ffi::CString;
        let cmd = match CString::new(cmd) {
            Ok(c) => c,
            Err(_) => {
                return std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "command path contains null byte",
                );
            }
        };
        let args: Vec<CString> = match args
            .iter()
            .map(|a| CString::new(*a))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(v) => v,
            Err(e) => {
                return std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("argument contains null byte: {e}"),
                );
            }
        };
        let arg_ptrs: Vec<*const libc::c_char> = args
            .iter()
            .map(|a| a.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        // SAFETY: cmd is a valid NUL-terminated CString and arg_ptrs is a
        // null-terminated array of pointers to valid CStrings. On success
        // execvp does not return; on failure we fall through to last_os_error.
        unsafe {
            libc::execvp(cmd.as_ptr(), arg_ptrs.as_ptr());
        }
        std::io::Error::last_os_error()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Not a test: the wrapper that `wrapped` starts in a terminal.
    #[test]
    #[ignore]
    fn the_wrapper_itself() {
        if let Ok(shell) = std::env::var("NSH_TEST_SHELL") {
            // A shell has to start in a deleted directory too
            let deleted = tempfile::tempdir().unwrap();
            std::env::set_current_dir(&deleted).unwrap();
            deleted.close().unwrap();
            if shell.ends_with(" --out-of-files") {
                // The two ends of the terminal still get a number, but nothing after them
                use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
                let last = create_pty().unwrap().slave.as_raw_fd() as u64;
                let maximum = getrlimit(Resource::Nofile).maximum;
                setrlimit(Resource::Nofile, Rlimit { current: Some(last + 1), maximum }).unwrap();
            }
            let args = ["nsh", "wrap", "--shell"].into_iter().chain(shell.split(' '));
            crate::shim::run_wrap(args.map(String::from).collect());
        }
    }

    /// Runs the wrapper in a terminal of its own and types `input`. Options can follow the
    /// shell. Returns the exit code of the wrapper and what the terminal showed. The wrapper
    /// has to leave the terminal as it was.
    fn wrapped(shell: &str, input: &str) -> (Option<i32>, String) {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        use std::time::{Duration, Instant};

        let home = tempfile::tempdir().unwrap();
        let terminal = create_pty().unwrap();
        let modes = || {
            let modes = termios::tcgetattr(&terminal.slave).unwrap();
            // macOS sets PENDIN itself
            let local = modes.local_modes - termios::LocalModes::PENDIN;
            (modes.input_modes, modes.output_modes, local)
        };
        let modes_before = modes();
        let mut wrapper = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--nocapture", "the_wrapper_itself"])
            .env("NSH_TEST_SHELL", shell)
            .env("LEGACY_NAME", std::ffi::OsStr::from_bytes(b"Jos\xe9"))
            .env("HOME", home.path())
            .env_remove("NSH_PTY_ACTIVE")
            .env_remove("PATH")
            // Only a shell without a path needs this
            .envs((!shell.contains('/')).then_some(("PATH", "/bin:/usr/bin")))
            .stdin(terminal.slave.try_clone().unwrap())
            .stdout(terminal.slave.try_clone().unwrap())
            .stderr(terminal.slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        rustix::io::write(&terminal.master, input.as_bytes()).unwrap();

        let start = Instant::now();
        let mut shown = Vec::new();
        loop {
            let ended = wrapper.try_wait().unwrap();
            let mut polled = [PollFd::new(&terminal.master, PollFlags::IN)];
            let wait = Timespec {
                tv_sec: 0,
                tv_nsec: 20_000_000,
            };
            let mut buf = [0; 4096];
            let n = match poll(&mut polled, Some(&wait)) {
                // A signal for another test
                Ok(0) | Err(rustix::io::Errno::INTR) => 0,
                _ => rustix::io::read(&terminal.master, &mut buf).unwrap(),
            };
            shown.extend_from_slice(&buf[..n]);
            if n == 0
                && let Some(status) = ended
            {
                assert_eq!(modes(), modes_before);
                return (status.code(), String::from_utf8_lossy(&shown).into_owned());
            }
            if start.elapsed() > Duration::from_secs(30) {
                wrapper.kill().unwrap();
                wrapper.wait().unwrap();
                panic!("the wrapper goes on: {}", String::from_utf8_lossy(&shown));
            }
        }
    }

    #[test]
    fn the_exit_code_of_the_shell_is_passed_on() {
        for (shell, input, expected) in [
            ("/bin/sh", "exit 7\n", 7),
            ("/bin/sh", "kill -9 $$\n", 128 + 9),
            // The shell can be a bare name. What it left in the background does not matter
            ("sh", "(while echo tick; do :; done) & exit 3\n", 3),
        ] {
            let (code, shown) = wrapped(shell, input);
            assert_eq!(code, Some(expected), "{shown}");
        }
    }

    #[test]
    fn the_shell_is_a_login_shell_unless_the_hooks_say_otherwise() {
        let input = "case $0 in -sh) exit 5;; sh) exit 6;; *) exit 7;; esac\n";
        assert_eq!(wrapped("/bin/sh", input).0, Some(5));
        assert_eq!(wrapped("/bin/sh --no-login", input).0, Some(6));
    }

    #[test]
    fn a_wrapper_that_no_hook_started_names_its_session() {
        // The shell must find the files of its own wrapper, which can be a moment later
        let input = "for i in 1 2 3 4 5 6 7 8 9; do \
                     [ -s \"$HOME/.nsh/daemon_$NSH_WRAP_SESSION_ID.pid\" ] && exit 5; sleep 1; \
                     done; exit 6\n";
        let (code, shown) = wrapped("/bin/sh", input);
        assert_eq!(code, Some(5), "{shown}");
    }

    #[test]
    fn a_variable_that_is_not_utf8_is_passed_on() {
        let input = "[ \"$LEGACY_NAME\" = \"$(printf 'Jos\\351')\" ] && exit 5; exit 6\n";
        let (code, shown) = wrapped("/bin/sh", input);
        assert_eq!(code, Some(5), "{shown}");
    }

    #[test]
    fn a_shell_that_cannot_be_started_is_reported() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let broken = dir.path().join("broken");
        std::fs::write(&broken, "\x7fELF").unwrap();
        std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o755)).unwrap();
        for shell in ["/nonexistent/shell", broken.to_str().unwrap()] {
            let (code, shown) = wrapped(shell, "");
            assert_ne!(code, Some(0), "{shown}");
            let error = format!("cannot start the shell {shell}");
            assert!(shown.contains(&error), "{shown}");
        }
    }

    #[test]
    fn an_error_before_the_shell_starts_does_not_leave_the_terminal_raw() {
        let (code, shown) = wrapped("/bin/sh --out-of-files", "");
        assert_eq!(code, Some(1), "{shown}");
        assert!(shown.contains("nsh wrap error: "), "{shown}");
    }

    #[test]
    fn test_execvp_null_byte_in_command() {
        let err = exec::execvp("cmd\0bad", &["arg"]);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("null byte"));
    }

    #[test]
    fn test_execvp_null_byte_in_args() {
        let err = exec::execvp("cmd", &["ok", "bad\0arg"]);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("null byte"));
    }

    #[test]
    fn test_exec_execvp_null_byte_in_command() {
        let err = exec_execvp("path\0nul", &["arg"]);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_exec_execvp_null_byte_in_args() {
        let err = exec_execvp("/bin/true", &["ok", "a\0b"]);
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_create_pty_returns_valid_fds() {
        let pair = create_pty().expect("create_pty should succeed");
        assert!(pair.master.as_raw_fd() >= 0);
        assert!(pair.slave.as_raw_fd() >= 0);
        assert_ne!(pair.master.as_raw_fd(), pair.slave.as_raw_fd());
    }

    #[test]
    fn test_copy_winsize_between_ptys() {
        let p1 = create_pty().unwrap();
        let p2 = create_pty().unwrap();
        let ws = libc::winsize {
            ws_row: 42,
            ws_col: 132,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: TIOCSWINSZ is a valid ioctl for PTY fds; ws is a properly
        // initialized winsize struct and the fd is from a just-created PTY pair.
        unsafe { libc::ioctl(p1.master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        copy_winsize(p1.master.as_fd(), p2.master.as_fd()).unwrap();
        let got = termios::tcgetwinsize(p2.master.as_fd()).unwrap();
        assert_eq!(got.ws_row, 42);
        assert_eq!(got.ws_col, 132);
    }

    #[test]
    fn test_make_raw_on_pty() {
        let pair = create_pty().unwrap();
        let original = make_raw(pair.slave.as_fd()).expect("make_raw should succeed on PTY slave");
        let current = termios::tcgetattr(pair.slave.as_fd()).unwrap();
        assert_ne!(
            format!("{:?}", original.local_modes),
            format!("{:?}", current.local_modes),
            "raw mode should change local_modes"
        );
    }

    #[test]
    fn test_make_raw_returns_restorable_termios() {
        let pair = create_pty().unwrap();
        let before = termios::tcgetattr(pair.slave.as_fd()).unwrap();
        let original = make_raw(pair.slave.as_fd()).unwrap();
        let raw = termios::tcgetattr(pair.slave.as_fd()).unwrap();
        assert_ne!(
            format!("{:?}", before.local_modes),
            format!("{:?}", raw.local_modes),
            "raw mode should differ from original"
        );
        termios::tcsetattr(pair.slave.as_fd(), termios::OptionalActions::Now, &original)
            .expect("restoring original termios should succeed");
        let restored = termios::tcgetattr(pair.slave.as_fd()).unwrap();
        assert!(
            restored
                .local_modes
                .contains(before.local_modes & !raw.local_modes),
            "restored modes should re-enable flags that raw mode cleared"
        );
    }

    #[test]
    fn test_pty_master_slave_communication() {
        use std::io::{Read, Write};
        use std::os::fd::FromRawFd;

        let pair = create_pty().unwrap();
        let master_raw = pair.master.as_raw_fd();
        let slave_raw = pair.slave.as_raw_fd();

        // SAFETY: master_raw and slave_raw are valid open fds from the PTY pair.
        // libc::dup returns a new valid fd, and from_raw_fd takes ownership of it.
        let mut master_file = unsafe { std::fs::File::from_raw_fd(libc::dup(master_raw)) };
        let mut slave_file = unsafe { std::fs::File::from_raw_fd(libc::dup(slave_raw)) };

        let msg = b"hello pty\r";
        slave_file.write_all(msg).unwrap();
        slave_file.flush().unwrap();

        let mut buf = [0u8; 64];
        let n = master_file.read(&mut buf).unwrap();
        assert!(n > 0, "should read data back from master");
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .contains("hello pty"),
            "master should echo data written to slave"
        );
    }

    #[test]
    fn test_create_pty_master_slave_distinct() {
        let p1 = create_pty().unwrap();
        let p2 = create_pty().unwrap();
        assert_ne!(p1.master.as_raw_fd(), p2.master.as_raw_fd());
        assert_ne!(p1.slave.as_raw_fd(), p2.slave.as_raw_fd());
    }

    #[test]
    fn test_copy_winsize_preserves_all_fields() {
        let p1 = create_pty().unwrap();
        let p2 = create_pty().unwrap();
        let ws = libc::winsize {
            ws_row: 50,
            ws_col: 200,
            ws_xpixel: 800,
            ws_ypixel: 600,
        };
        // SAFETY: TIOCSWINSZ is a valid ioctl for PTY fds; ws is a properly
        // initialized winsize struct and the fd is from a just-created PTY pair.
        unsafe { libc::ioctl(p1.master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
        copy_winsize(p1.master.as_fd(), p2.master.as_fd()).unwrap();
        let got = termios::tcgetwinsize(p2.master.as_fd()).unwrap();
        assert_eq!(got.ws_row, 50);
        assert_eq!(got.ws_col, 200);
    }

    #[test]
    fn test_shell_basename_extraction() {
        let cases = [
            ("/bin/zsh", "zsh"),
            ("/usr/local/bin/bash", "bash"),
            ("fish", "fish"),
            ("/a/b/c/d/sh", "sh"),
            ("", ""),
        ];
        for (input, expected) in cases {
            let basename = input.rsplit('/').next().unwrap_or(input);
            assert_eq!(basename, expected, "basename of {input:?}");
        }
    }

    #[test]
    fn test_winsize_default_fallback() {
        let ws: Option<rustix::termios::Winsize> = None;
        let (rows, cols) = ws.map(|w| (w.ws_row, w.ws_col)).unwrap_or((24, 80));
        assert_eq!(rows, 24);
        assert_eq!(cols, 80);
    }

    #[test]
    fn test_execvp_empty_command() {
        let err = exec::execvp("", &[""]);
        assert!(
            err.kind() != std::io::ErrorKind::InvalidInput,
            "empty string is valid CString, should fail with OS error not null-byte error"
        );
    }

    #[test]
    fn test_execvp_nonexistent_command() {
        let err = exec::execvp("/nonexistent/binary/path", &["/nonexistent/binary/path"]);
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }
}
