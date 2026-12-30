use crate::json_display::emit;

pub(super) async fn handle_query_command(
    words: Vec<String>,
    think: bool,
    private: bool,
    json: bool,
) -> anyhow::Result<()> {
    if json {
        crate::json_display::turn_on();
    }
    let result = run_query(words, think, private, json).await;
    let interrupted = matches!(&result, Err(error) if error.to_string() == "interrupted");
    if let Err(error) = &result {
        let error = format!("{error:#}");
        if json {
            emit(&serde_json::json!({"type": "error", "message": error}));
        } else if interrupted {
            eprint!("\x1b[?25h\x1b[0m");
            std::io::Write::flush(&mut std::io::stderr()).ok();
        } else {
            eprintln!("\x1b[33mnsh: {error}\x1b[0m");
        }
    }
    if json {
        emit(&serde_json::json!({"type": "done"}));
    }
    if result.is_err() {
        std::process::exit(if interrupted { 130 } else { 1 });
    }
    Ok(())
}

async fn run_query(
    words: Vec<String>,
    think: bool,
    private: bool,
    json: bool,
) -> anyhow::Result<()> {
    let session_id = std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "(none)".into());
    let tty = std::env::var("NSH_TTY").unwrap_or_else(|_| "(none)".into());
    let query_json =
        serde_json::json!({"session_id": session_id, "tty": tty, "think": think, "private": private, "json": json}).to_string();
    crate::debug_io::daemon_log("daemon.log", "query_start", &query_json);
    if words.is_empty() {
        anyhow::bail!("Usage: ? <your question>");
    }

    super::daemon_runtime::bootstrap_global_daemon()?;

    if crate::history_import::import_in_progress() {
        eprintln!("\x1b[2m⏳ nsh is still indexing history; results may be incomplete.\x1b[0m");
    }

    let config = crate::config::Config::load()?;
    let mut query_text = words.join(" ");
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        use std::io::Read;

        let max_pipe_bytes: u64 = 33000;
        let mut piped = Vec::new();
        std::io::stdin()
            .take(max_pipe_bytes)
            .read_to_end(&mut piped)?;
        if !piped.is_empty() {
            // The limit can cut a character, and not every file is UTF-8.
            let text = String::from_utf8_lossy(&piped);
            let text = crate::redact::redact_secrets(&text, &config.redaction);
            let truncated = crate::util::truncate(&text, 32000);
            query_text = crate::util::with_piped_input(&truncated, &query_text);
        }
    }

    let (query_text, force_autorun) = if query_text.ends_with("!!") {
        (query_text[..query_text.len() - 2].trim().to_string(), true)
    } else {
        (query_text, false)
    };
    // The program that reads the events cannot answer a question on the terminal
    crate::tools::runtime::tty_prompts::UNATTENDED.store(json, std::sync::atomic::Ordering::SeqCst);
    let force_autorun = force_autorun || config.execution.mode == "autorun";
    let db = crate::daemon_db::DaemonDb::new();
    let session_id = std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "default".into());
    if session_id == "default" {
        crate::tools::command::NO_PROMPT.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    if private {
        if json {
            emit(&serde_json::json!({"type": "private_mode", "enabled": true}));
        } else {
            eprintln!("\x1b[2m🔒 private mode\x1b[0m");
        }
    }
    crate::query::handle_query(
        &query_text,
        &config,
        &db,
        &session_id,
        crate::query::QueryOptions {
            think,
            private,
            force_autorun,
            json_output: json,
        },
    )
    .await
}
