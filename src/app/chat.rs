use crate::daemon_db::DbAccess;

pub(super) async fn handle_chat_command() -> anyhow::Result<()> {
    use std::io::Write;

    super::daemon_runtime::bootstrap_global_daemon()?;
    let config = crate::config::Config::load()?;
    let db = crate::daemon_db::DaemonDb::new();
    let session_id = std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "default".into());
    eprintln!("nsh chat (type 'exit' or Ctrl-D to quit, 'reset' to clear context)");
    let mut last_config_mtime = std::fs::metadata(crate::config::Config::path())
        .and_then(|metadata| metadata.modified())
        .ok();
    let mut config = config;
    let mut version_warning_shown = false;
    crate::tools::command::NO_PROMPT.store(true, std::sync::atomic::Ordering::SeqCst);
    loop {
        eprint!("\x1b[1;36m?\x1b[0m ");
        std::io::stderr().flush()?;
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line)? == 0 {
            break;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !version_warning_shown {
            let notice = crate::config::Config::nsh_dir().join("update_notice");
            if notice.exists() {
                eprintln!("\x1b[2m⟳ nsh updated — exit and re-run for latest hooks\x1b[0m");
                version_warning_shown = true;
            }
        }
        match line {
            "exit" | "quit" => break,
            "reset" => {
                db.clear_conversations(&session_id)?;
                eprintln!("Context cleared.");
                continue;
            }
            _ => {}
        }
        if let Ok(metadata) = std::fs::metadata(crate::config::Config::path())
            && let Ok(mtime) = metadata.modified()
            && last_config_mtime.as_ref() != Some(&mtime)
        {
            last_config_mtime = Some(mtime);
            match crate::config::Config::load() {
                Ok(new_config) => config = new_config,
                Err(error) => eprintln!("nsh: {error}\nUntil then, the old settings stay in use."),
            }
        }
        if let Err(error) = crate::query::handle_query(
            line,
            &config,
            &db,
            &session_id,
            crate::query::QueryOptions::default(),
        )
        .await
        {
            eprintln!("\x1b[33mnsh: {error}\x1b[0m");
        }
    }
    Ok(())
}
