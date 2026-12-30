use crate::cli::{DaemonReadAction, DaemonSendAction};

/// Build a `DaemonRequest::Record` from the individual field values.
#[allow(clippy::too_many_arguments)]
pub(super) fn record_request(
    session: String,
    command: String,
    cwd: String,
    exit_code: i32,
    started_at: String,
    duration_ms: Option<i64>,
    tty: String,
    pid: i32,
    shell: String,
) -> crate::daemon::DaemonRequest {
    crate::daemon::DaemonRequest::Record {
        session,
        command,
        cwd,
        exit_code,
        started_at,
        tty,
        pid,
        shell,
        duration_ms,
        output: None,
    }
}

/// False in a root shell that kept the HOME of the user, like `sudo -s` on macOS. A daemon
/// from there would hold the lock, and the user's own nsh could not talk to it.
fn is_ours(dir: &std::path::Path) -> bool {
    #[cfg(not(unix))]
    {
        let _ = dir;
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid is a read-only syscall with no preconditions.
        std::fs::metadata(dir).is_ok_and(|dir| dir.uid() == unsafe { libc::geteuid() })
    }
}

pub(super) fn handle_daemon_send_command(action: DaemonSendAction) -> anyhow::Result<()> {
    #[cfg(not(unix))]
    {
        let _ = action;
        eprintln!("Daemon is not supported on this platform.");
        return Ok(());
    }

    // The shell hooks send this next to the real command. The daemon has no use for it,
    // and if it arrives first, the wrapper gives the output of the real command away with it.
    if matches!(&action, DaemonSendAction::Record { command, .. } if command == "__nsh_project_switch")
    {
        return Ok(());
    }

    let session_id = match &action {
        DaemonSendAction::Record { session, .. } => session.clone(),
        DaemonSendAction::Heartbeat { session } => session.clone(),
        DaemonSendAction::CaptureMark { session } => session.clone(),
        DaemonSendAction::Status
        | DaemonSendAction::CliProxyEnsure
        | DaemonSendAction::CliProxyStatus
        | DaemonSendAction::CliProxyRestart
        | DaemonSendAction::CheckUpdates => {
            std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "default".into())
        }
    };

    if let DaemonSendAction::Record { tty, cwd, .. } = &action {
        let _ = crate::fast_cwd::update_tty_cwd(tty, cwd);
    }

    if matches!(
        &action,
        DaemonSendAction::Record { .. } | DaemonSendAction::Heartbeat { .. }
    ) {
        super::daemon_runtime::maybe_stage_hook_reload_notice(Some(&session_id));
    }

    let request = match &action {
        DaemonSendAction::Record {
            session,
            command,
            cwd,
            exit_code,
            started_at,
            duration_ms,
            tty,
            pid,
            shell,
        } => record_request(
            session.clone(),
            command.clone(),
            cwd.clone(),
            *exit_code,
            started_at.clone(),
            *duration_ms,
            tty.clone(),
            *pid,
            shell.clone(),
        ),
        DaemonSendAction::Heartbeat { session } => crate::daemon::DaemonRequest::Heartbeat {
            session: session.clone(),
        },
        DaemonSendAction::CaptureMark { session } => crate::daemon::DaemonRequest::CaptureMark {
            session: session.clone(),
        },
        DaemonSendAction::Status => crate::daemon::DaemonRequest::Status,
        DaemonSendAction::CliProxyEnsure => crate::daemon::DaemonRequest::EnsureCLIProxyApi,
        DaemonSendAction::CliProxyStatus => crate::daemon::DaemonRequest::CLIProxyApiStatus,
        DaemonSendAction::CliProxyRestart => crate::daemon::DaemonRequest::CLIProxyApiRestart,
        DaemonSendAction::CheckUpdates => crate::daemon::DaemonRequest::CheckForUpdates,
    };

    // The global daemon ends when nsh is idle for a while. Nothing else starts it again
    // for a shell that only records, so its commands would be lost.
    if matches!(
        &action,
        DaemonSendAction::Record { .. } | DaemonSendAction::Heartbeat { .. }
    ) && is_ours(&crate::config::Config::nsh_dir())
    {
        let _ = crate::daemon_client::ensure_global_daemon_running();
    }

    let response = match crate::daemon_client::send_request(&session_id, &request) {
        // The wrapper soon gives up on a daemon that is still starting. This is as good as
        // no answer: the way below waits longer.
        Ok(crate::daemon::DaemonResponse::Error { message })
            if message.starts_with("global daemon unavailable") =>
        {
            None
        }
        Ok(response) => Some(response),
        Err(error) if crate::daemon_client::can_send_again(&error) => None,
        Err(error) => Some(crate::daemon::DaemonResponse::error(error.to_string())),
    };
    match response {
        Some(response) => {
            if let crate::daemon::DaemonResponse::Error { message } = response {
                eprintln!("nsh: daemon error: {message}");
            }
        }
        None => match action {
            DaemonSendAction::Record {
                session,
                command,
                cwd,
                exit_code,
                started_at,
                duration_ms,
                tty,
                pid,
                shell,
            } => {
                let global_request = record_request(
                    session, command, cwd, exit_code, started_at, duration_ms, tty, pid, shell,
                );
                let _ = super::daemon_runtime::send_to_global_or_fallback(&global_request);
            }
            DaemonSendAction::Heartbeat { session } => {
                let _ = super::daemon_runtime::send_to_global_or_fallback(
                    &crate::daemon::DaemonRequest::Heartbeat { session },
                );
            }
            DaemonSendAction::CaptureMark { .. } => {}
            DaemonSendAction::Status
            | DaemonSendAction::CliProxyEnsure
            | DaemonSendAction::CliProxyStatus
            | DaemonSendAction::CliProxyRestart
            | DaemonSendAction::CheckUpdates => {
                eprintln!("nsh: daemon not running");
            }
        },
    }
    Ok(())
}

pub(super) fn handle_daemon_read_command(action: DaemonReadAction) -> anyhow::Result<()> {
    #[cfg(not(unix))]
    {
        let _ = action;
        eprintln!("Daemon is not supported on this platform.");
        return Ok(());
    }

    let session_id = match &action {
        DaemonReadAction::CaptureRead { session, .. } => session.clone(),
        DaemonReadAction::Scrollback { .. } => {
            std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "default".into())
        }
    };

    let request = match &action {
        DaemonReadAction::CaptureRead { session, max_lines } => {
            crate::daemon::DaemonRequest::CaptureRead {
                session: session.clone(),
                max_lines: *max_lines,
            }
        }
        DaemonReadAction::Scrollback { max_lines } => crate::daemon::DaemonRequest::Scrollback {
            max_lines: *max_lines,
        },
    };

    match &action {
        DaemonReadAction::CaptureRead { .. } => {
            if let Some(response) = crate::daemon_client::try_send_request(&session_id, &request) {
                match response.into_payload::<crate::daemon::CaptureOutputPayload>() {
                    Ok(payload) => print!("{}", payload.output),
                    Err(error) => eprintln!("nsh: daemon error: {error}"),
                }
            }
        }
        DaemonReadAction::Scrollback { .. } => {
            if let Some(response) = crate::daemon_client::try_send_request(&session_id, &request) {
                match response.into_payload::<crate::daemon::ScrollbackPayload>() {
                    Ok(payload) => print!("{}", payload.scrollback),
                    Err(error) => eprintln!("nsh: daemon error: {error}"),
                }
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::daemon::{DaemonRequest, DaemonResponse, daemon_socket_path};
    use crate::global_daemon::tests_lifecycle::{RUN_DAEMON, ask_daemon, temp_home, write_config};
    use crate::test_support::EnvVarGuard;
    use serial_test::serial;
    use std::sync::mpsc;

    fn record(command: &str) -> DaemonSendAction {
        DaemonSendAction::Record {
            session: "s1".into(),
            command: command.into(),
            cwd: "/tmp".into(),
            exit_code: 0,
            started_at: chrono::Utc::now().to_rfc3339(),
            duration_ms: Some(5),
            tty: "/dev/ttys999".into(),
            pid: 0,
            shell: "zsh".into(),
        }
    }

    /// Answers the requests on `socket`, each in a thread of its own, and reports them.
    fn serve(
        socket: std::path::PathBuf,
        answer: fn(&DaemonRequest) -> DaemonResponse,
    ) -> mpsc::Receiver<DaemonRequest> {
        let listener = std::os::unix::net::UnixListener::bind(socket).expect("bind socket");
        let (requests, received) = mpsc::channel();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let requests = requests.clone();
                std::thread::spawn(move || {
                    // Nothing to read: somebody only looked whether the socket is in use.
                    let Ok(request) = nsh_proto::sync_framing::read_message(&mut stream) else {
                        return;
                    };
                    let answer = answer(&request);
                    let _ = nsh_proto::sync_framing::write_message(&mut stream, &answer);
                    let _ = requests.send(request);
                });
            }
        });
        received
    }

    /// What the wrapper of every open shell does with a request for the global daemon.
    fn forward(request: &DaemonRequest) -> DaemonResponse {
        crate::daemon_client::send_to_global(request)
            .unwrap_or_else(|e| DaemonResponse::error(format!("global daemon unavailable: {e}")))
    }

    #[test]
    #[serial]
    fn project_switch_marker_is_not_sent() {
        let _home = temp_home();
        let wrapper = serve(daemon_socket_path("s1"), |_| DaemonResponse::ok());

        handle_daemon_send_command(record("__nsh_project_switch")).unwrap();

        assert!(
            wrapper.try_recv().is_err(),
            "the wrapper gives the output of the real command away with it"
        );
    }

    /// Lets nsh start daemons, and ends the last one.
    struct Daemons {
        _run_daemon: EnvVarGuard,
    }

    impl Daemons {
        fn allow() -> Self {
            write_config(1);
            Self {
                _run_daemon: EnvVarGuard::set(RUN_DAEMON, "1"),
            }
        }
    }

    impl Drop for Daemons {
        fn drop(&mut self) {
            if let Ok(pid) = std::fs::read_to_string(crate::daemon::global_daemon_pid_path()) {
                // SAFETY: the pid file is in the HOME of this test, so it names our daemon.
                unsafe { libc::kill(pid.trim().parse().expect("pid"), libc::SIGKILL) };
            }
        }
    }

    fn recorded_commands() -> Vec<String> {
        let found = ask_daemon(&DaemonRequest::RecentCommandsWithSummaries {
            session: "s1".into(),
            limit: 10,
            caller: crate::daemon::CallerContext {
                session: Some("s1".into()),
                ..Default::default()
            },
        });
        let Some(DaemonResponse::Ok { data: Some(data) }) = found else {
            panic!("no daemon answers: {found:?}");
        };
        data["commands"]
            .as_array()
            .expect("commands")
            .iter()
            .map(|command| command["command"].as_str().expect("command").to_string())
            .collect()
    }

    #[test]
    #[serial]
    fn recording_starts_the_daemon_again() {
        for wrapped in [false, true] {
            let _home = temp_home();
            let _daemons = Daemons::allow();
            if wrapped {
                serve(daemon_socket_path("s1"), forward);
            }

            handle_daemon_send_command(record("make all")).unwrap();

            assert_eq!(recorded_commands(), ["make all"], "wrapped: {wrapped}");
        }
    }

    #[test]
    #[serial]
    fn heartbeat_starts_the_daemon_again() {
        let _home = temp_home();
        let _daemons = Daemons::allow();

        let session = "s1".to_string();
        handle_daemon_send_command(DaemonSendAction::Heartbeat { session }).unwrap();

        assert!(ask_daemon(&DaemonRequest::Status).is_some());
    }

    #[test]
    fn folder_of_another_user_is_not_ours() {
        let own = tempfile::tempdir().unwrap();
        assert!(is_ours(own.path()));
        // SAFETY: geteuid is a read-only syscall with no preconditions.
        let is_root = unsafe { libc::geteuid() } == 0;
        assert_eq!(is_ours(std::path::Path::new("/")), is_root);
    }

    #[test]
    #[serial]
    fn command_is_recorded_although_the_wrapper_reaches_no_daemon() {
        let _home = temp_home();
        serve(daemon_socket_path("s1"), |_| {
            DaemonResponse::error("global daemon unavailable: No such file or directory")
        });
        let daemon = serve(crate::daemon::global_daemon_socket_path(), |_| {
            DaemonResponse::ok()
        });

        handle_daemon_send_command(record("make all")).unwrap();

        let received = daemon.recv_timeout(std::time::Duration::from_secs(5));
        assert!(
            matches!(&received, Ok(DaemonRequest::Record { command, .. }) if command == "make all"),
            "{received:?}"
        );
    }
}
