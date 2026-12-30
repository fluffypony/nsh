use crate::cli::DoctorAction;

pub(super) fn handle_doctor_command(
    action: Option<DoctorAction>,
    no_prune: bool,
    no_vacuum: bool,
    prune_days: Option<u32>,
) -> anyhow::Result<()> {
    if let Some(DoctorAction::Capture) = action {
        let session_id = std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "default".to_string());
        let daemon_socket = crate::daemon::daemon_socket_path(&session_id);
        let daemon_running = crate::daemon_client::wrapper_answers(&session_id);
        let wrapped = std::env::var("NSH_PTY_ACTIVE").is_ok();
        let output_capture_active = daemon_running && wrapped;

        if output_capture_active {
            eprintln!("nsh doctor capture: OK — command output capture is active");
        } else {
            eprintln!(
                "nsh doctor capture: NOT ACTIVE — command rows may be recorded without output"
            );
        }
        eprintln!("  session: {session_id}");
        eprintln!(
            "  daemon socket: {} ({})",
            daemon_socket.display(),
            if daemon_socket.exists() {
                "exists"
            } else {
                "missing"
            }
        );
        eprintln!(
            "  daemon reachable: {}",
            if daemon_running { "yes" } else { "no" }
        );
        eprintln!("  wrapped shell: {}", if wrapped { "yes" } else { "no" });
        if !wrapped {
            eprintln!("  hint: start your shell with `nsh wrap` (or keep it in your rc file)");
        }
        if wrapped && !daemon_running {
            eprintln!(
                "  hint: open a new terminal. If that does not help, the `nsh` program that wraps \
                 your shell is an old one: run the installer again, then open a new terminal"
            );
        }
        return Ok(());
    }

    let config = crate::config::Config::load();
    eprintln!("nsh doctor: checking system health...\n");
    // With default settings instead, the pruning would delete what the user wants to keep.
    let retention_unknown = prune_days.is_none() && config.is_err();
    let config = config.unwrap_or_default();
    if retention_unknown && !no_prune {
        eprintln!("  Old data stays, because the config file has a mistake.");
    }
    let no_prune = no_prune || retention_unknown;
    eprint!("  Global daemon... ");
    let daemon = super::daemon_runtime::bootstrap_global_daemon();
    match &daemon {
        Ok(()) => eprintln!("OK"),
        Err(error) => eprintln!("FAILED: {error}"),
    }
    eprint!("  Shell hooks version... ");
    match std::env::var("NSH_HOOK_HASH") {
        Ok(value) if value == env!("NSH_HOOK_HASH") => eprintln!("OK"),
        Ok(value) => eprintln!(
            "OUTDATED (hooks={}, binary={})",
            crate::util::truncate_bytes(&value, 8),
            &env!("NSH_HOOK_HASH")[..8]
        ),
        Err(_) => eprintln!("unknown (not in an nsh-wrapped shell)"),
    }
    // Not a check for the daemon: a key that the shell exports may be missing in its environment.
    let provider = &config.provider.default;
    eprint!("  API key ({provider})... ");
    let auth = config.provider.auth(provider);
    match auth.map(|auth| auth.resolve_api_key(provider)) {
        Some(Ok(_)) => eprintln!("OK"),
        _ if provider == "ollama" => eprintln!("not needed"),
        Some(Err(error)) => eprintln!("MISSING: {error}"),
        None => eprintln!("no auth configured"),
    }
    let retention = prune_days.unwrap_or(config.context.retention_days);
    let request = crate::daemon::DaemonRequest::RunDoctor {
        retention_days: retention,
        no_prune,
        no_vacuum,
    };
    let report: Option<crate::db::DoctorReport> = if daemon.is_ok() {
        super::daemon_runtime::optional_global_daemon_payload(&request)?
    } else {
        // The database can be the reason.
        let db = crate::db::Db::open()?;
        Some(db.run_doctor(retention, no_prune, no_vacuum, &config)?)
    };
    let mut failed = daemon.is_err();
    match report {
        Some(report) => {
            eprint!("{}", report.text);
            failed |= report.failed;
        }
        None => eprintln!(
            "  Database checks... done by an older daemon that does not say what it found \
             (run `nsh restart`, then `nsh doctor`)"
        ),
    }
    cleanup_staged_updates();
    if failed {
        anyhow::bail!("some checks failed, see above");
    }
    eprintln!("\nnsh doctor: done");
    Ok(())
}

fn cleanup_staged_updates() {
    let nsh_dir = crate::config::Config::nsh_dir();
    let updates_dir = nsh_dir.join("updates");
    if !updates_dir.exists() {
        return;
    }
    let pending_path = nsh_dir.join("update_pending");
    let pending_staged: Option<std::path::PathBuf> = std::fs::read_to_string(&pending_path)
        .ok()
        .and_then(|content| serde_json::from_str::<serde_json::Value>(&content).ok())
        .and_then(|value| value["staged_path"].as_str().map(std::path::PathBuf::from))
        .and_then(|path| std::fs::canonicalize(&path).ok());

    if let Ok(entries) = std::fs::read_dir(&updates_dir) {
        let mut removed = 0;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                let dominated = match &pending_staged {
                    Some(pending) => std::fs::canonicalize(&path).ok().as_ref() != Some(pending),
                    None => true,
                };
                if dominated {
                    let _ = std::fs::remove_file(&path);
                    removed += 1;
                }
            }
        }
        if removed > 0 {
            eprintln!("  Stale staged updates... {removed} removed");
        } else {
            eprintln!("  Stale staged updates... none");
        }
    }
}
