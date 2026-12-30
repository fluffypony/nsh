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

    match crate::daemon_client::try_send_request(&session_id, &request) {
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
    use crate::global_daemon::tests_lifecycle::temp_home;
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

    /// Gives the same answer to every request on `socket`, and reports the requests.
    fn serve(socket: std::path::PathBuf, answer: DaemonResponse) -> mpsc::Receiver<DaemonRequest> {
        let listener = std::os::unix::net::UnixListener::bind(socket).expect("bind socket");
        let (requests, received) = mpsc::channel();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                // Nothing to read: somebody only looked whether the socket is in use.
                let Ok(request) = nsh_proto::sync_framing::read_message(&mut stream) else {
                    continue;
                };
                let _ = requests.send(request);
                let _ = nsh_proto::sync_framing::write_message(&mut stream, &answer);
            }
        });
        received
    }

    #[test]
    #[serial]
    fn project_switch_marker_is_not_sent() {
        let _home = temp_home();
        let wrapper = serve(daemon_socket_path("s1"), DaemonResponse::ok());

        handle_daemon_send_command(record("__nsh_project_switch")).unwrap();

        assert!(
            wrapper.try_recv().is_err(),
            "the wrapper gives the output of the real command away with it"
        );
    }
}
