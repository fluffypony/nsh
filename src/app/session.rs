use crate::cli::SessionAction;

use super::daemon_runtime::{
    global_daemon_payload, optional_global_daemon_payload, send_to_global_or_fallback,
};

pub(super) fn handle_session_command(action: SessionAction) -> anyhow::Result<()> {
    match action {
        SessionAction::Start {
            session,
            tty,
            shell,
            pid,
        } => {
            let start_json =
                serde_json::json!({"session_id": session, "tty": tty, "shell": shell, "pid": pid})
                    .to_string();
            crate::debug_io::daemon_log("daemon.log", "session_start", &start_json);
            let request = crate::daemon::DaemonRequest::CreateSession {
                session,
                tty,
                shell,
                pid: pid as i64,
            };
            if let Err(error) = send_to_global_or_fallback(&request) {
                tracing::debug!("daemon unavailable for session start: {error}");
            }
        }
        SessionAction::End { session } => {
            let end_json = serde_json::json!({"session_id": session}).to_string();
            crate::debug_io::daemon_log("daemon.log", "session_end", &end_json);
            // The shell waits for this when it exits, so do not try again and again to reach
            // a daemon that does not run.
            if crate::daemon_client::is_global_daemon_running() {
                let _ = send_to_global_or_fallback(&crate::daemon::DaemonRequest::EndSession {
                    session: session.clone(),
                });
            }
            super::shell_hooks::cleanup_pending_files(&session);
        }
        SessionAction::Label { label, session } => {
            let session_id = session.unwrap_or_else(|| {
                std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "default".into())
            });
            let request = crate::daemon::DaemonRequest::SetSessionLabel {
                session: session_id,
                label: label.clone(),
                caller: crate::daemon::current_caller_context(),
            };
            let response =
                global_daemon_payload::<crate::daemon::SessionLabelUpdatePayload>(&request)?;
            if response.updated {
                eprintln!("nsh: session labeled \"{label}\"");
            } else {
                eprintln!("nsh: session not found");
            }
        }
        SessionAction::LastCwd { tty } => {
            let config = crate::config::Config::load().unwrap_or_default();
            if !config.context.restore_last_cwd_per_tty {
                return Ok(());
            }
            if let Some(cwd) = crate::fast_cwd::get_tty_cwd(&tty) {
                println!("{cwd}");
                return Ok(());
            }
            let request = crate::daemon::DaemonRequest::LatestCwdForTty { tty };
            if let Ok(Some(response)) =
                optional_global_daemon_payload::<crate::daemon::LatestCwdPayload>(&request)
                && let Some(cwd) = response.cwd
            {
                println!("{cwd}");
            }
        }
        SessionAction::SuppressedExitCodes => {
            let config = crate::config::Config::load().unwrap_or_default();
            let codes = config.hints.normalized_suppressed_exit_codes();
            if !codes.is_empty() {
                println!(
                    "{}",
                    codes
                        .iter()
                        .map(std::string::ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" ")
                );
            }
        }
        SessionAction::IgnoreExitCode { code } => {
            let updated = crate::config::add_suppressed_exit_code(code)?;
            let codes = updated
                .codes
                .iter()
                .map(std::string::ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            if updated.added {
                eprintln!("nsh: suppressed exit code {code} for failure hints [{codes}]");
            } else {
                eprintln!("nsh: exit code {code} is already suppressed [{codes}]");
            }
        }
    }
    Ok(())
}

pub(super) fn handle_reset_command() -> anyhow::Result<()> {
    let session_id = std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "default".into());
    let request = crate::daemon::DaemonRequest::ClearConversations {
        session: session_id,
        caller: crate::daemon::current_caller_context(),
    };
    // The conversations are in the database, so this starts the daemon if it does not run.
    optional_global_daemon_payload::<serde_json::Value>(&request)
        .map_err(|error| anyhow::anyhow!("failed to clear conversations: {error}"))?;
    eprintln!("nsh: conversation context cleared");
    Ok(())
}

pub(super) fn handle_heartbeat_command(session: String) {
    let _ = send_to_global_or_fallback(&crate::daemon::DaemonRequest::Heartbeat { session });
}

pub(super) fn handle_redact_next_command() -> anyhow::Result<()> {
    let session_id = std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "default".into());
    let flag_path = crate::config::Config::nsh_dir().join(format!("redact_next_{session_id}"));
    std::fs::write(&flag_path, "")?;
    eprintln!("nsh: next command output will not be captured");
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use crate::daemon::{DaemonRequest, DaemonResponse};

    #[test]
    #[serial_test::serial]
    fn a_session_ends_at_once_without_a_daemon() {
        let _home = crate::test_support::temp_home();
        let start = std::time::Instant::now();
        let session = "s1".to_string();

        super::handle_session_command(super::SessionAction::End { session }).unwrap();

        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    #[serial_test::serial]
    fn reset_succeeds_only_if_the_daemon_clears_the_conversations() {
        for (reply, cleared) in [
            (DaemonResponse::ok(), true),
            (DaemonResponse::error("database is locked"), false),
        ] {
            let _home = crate::test_support::temp_home();
            let requests = crate::test_support::fake_global_daemon(reply);

            assert_eq!(super::handle_reset_command().is_ok(), cleared);

            assert!(
                requests
                    .try_iter()
                    .any(|request| matches!(request, DaemonRequest::ClearConversations { .. }))
            );
        }
    }
}
