use crate::daemon_db::DbAccess;

/// Reads the next message, or gives `None` at the end of the input. The line mode of a terminal
/// takes no more than 1024 bytes on macOS, and makes a message of each line of a pasted text.
fn read_message(
    editor: Option<&mut rustyline::DefaultEditor>,
) -> anyhow::Result<Option<String>> {
    use rustyline::error::ReadlineError;

    let Some(editor) = editor else {
        let mut line = String::new();
        let bytes = std::io::stdin().read_line(&mut line)?;
        return Ok((bytes > 0).then_some(line));
    };
    match editor.readline("\x1b[1;36m?\x1b[0m ") {
        Ok(message) => Ok(Some(message)),
        Err(ReadlineError::Eof | ReadlineError::Interrupted) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) async fn handle_chat_command() -> anyhow::Result<()> {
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
    let mut editor = if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let settings = rustyline::Config::builder()
            .behavior(rustyline::Behavior::PreferTerm)
            .auto_add_history(true)
            .build();
        Some(rustyline::DefaultEditor::with_config(settings)?)
    } else {
        None
    };
    while let Some(message) = read_message(editor.as_mut())? {
        let line = message.trim();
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
                match db.clear_conversations(&session_id) {
                    Ok(()) => eprintln!("Context cleared."),
                    Err(error) => {
                        eprintln!("\x1b[33mnsh: cannot clear the context: {error}\x1b[0m")
                    }
                }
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
