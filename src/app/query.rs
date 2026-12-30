use crate::json_display::emit;
use std::io::Read;
use std::time::Duration;

/// How much of a piped text the model gets.
const MAX_PIPED_CHARS: usize = 32_000;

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
        let (piped, total) = read_piped_patiently(std::io::stdin(), Duration::from_secs(3), || {
            eprintln!(
                "nsh: waiting for the end of the text on stdin (if there is none, start nsh with < /dev/null)"
            );
        })
        .await?;
        if total > MAX_PIPED_CHARS {
            let (first, last) = crate::util::shares(MAX_PIPED_CHARS);
            eprintln!(
                "nsh: the piped text has {total} characters; the model gets the first {first} and the last {last}"
            );
        }
        if !piped.is_empty() {
            let piped = crate::util::redact_and_keep_ends_of(
                &piped,
                total,
                MAX_PIPED_CHARS,
                &config.redaction,
            );
            query_text = crate::util::with_piped_input(&piped, &query_text);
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

/// Calls `notice` if the end of `input` does not come in time, and waits on: its writer can be slow,
/// but it can also run for ever, or be a program that started nsh and left its stdin open.
async fn read_piped_patiently(
    input: impl Read + Send + 'static,
    patience: Duration,
    notice: impl FnOnce(),
) -> anyhow::Result<(String, usize)> {
    let mut reading = tokio::task::spawn_blocking(|| read_piped(input));
    let read = match tokio::time::timeout(patience, &mut reading).await {
        Ok(read) => read,
        Err(_) => {
            notice();
            reading.await
        }
    };
    Ok(read??)
}

/// Reads `input` to its end, so that the program that writes it is not stopped. Returns the text
/// and its number of characters. A long text comes without its middle, because it can be endless.
fn read_piped(mut input: impl Read) -> std::io::Result<(String, usize)> {
    // `redact_and_keep_ends_of` needs so much of each end, and a character has up to four bytes
    const KEEP: usize = 4 * (MAX_PIPED_CHARS + crate::util::REDACTION_MARGIN);
    let mut kept = Vec::new();
    let mut total = 0;
    loop {
        let before = kept.len();
        if input.by_ref().take(KEEP as u64).read_to_end(&mut kept)? == 0 {
            break;
        }
        // All bytes but the second to fourth of a character
        total += kept[before..].iter().filter(|&byte| byte & 0xC0 != 0x80).count();
        if kept.len() > 2 * KEEP {
            kept.drain(KEEP..kept.len() - KEEP);
        }
    }
    // The gap can split a character, and not every text is UTF-8
    let text = String::from_utf8_lossy(&kept).into_owned();
    let total = total.max(text.chars().count());
    Ok((text, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_piped_text_is_read_to_its_end() {
        // The "x" makes every cut fall into a character
        let text = format!("x{}\nFATAL out of memory", "日".repeat(200_000));
        let (piped, total) = read_piped(text.as_bytes()).unwrap();
        assert_eq!(total, text.chars().count());
        assert!(piped.len() < text.len(), "the whole text is in memory");

        let redaction = Default::default();
        let sent =
            crate::util::redact_and_keep_ends_of(&piped, total, MAX_PIPED_CHARS, &redaction);
        assert!(sent.starts_with("x日日") && sent.ends_with("日\nFATAL out of memory"));
        assert!(sent.contains("\n[... 168021 characters left out ...]\n"));
        assert!(!sent.contains(char::REPLACEMENT_CHARACTER));
    }

    #[tokio::test]
    async fn a_slow_piped_text_is_awaited_with_a_notice() {
        use std::io::Write;
        for (patience, expected_notices) in [(20, 1), (60_000, 0)] {
            let (reader, mut writer) = std::io::pipe().unwrap();
            std::thread::spawn(move || {
                writer.write_all(b"first, ").unwrap();
                std::thread::sleep(Duration::from_millis(200));
                writer.write_all(b"last").unwrap();
            });
            let mut notices = 0;
            let patience = Duration::from_millis(patience);
            let read = read_piped_patiently(reader, patience, || notices += 1).await;
            assert_eq!(read.unwrap().0, "first, last");
            assert_eq!(notices, expected_notices);
        }
    }

    #[test]
    fn a_short_piped_text_stays_whole() {
        for bytes in ["".as_bytes(), "é\n".as_bytes(), b"caf\xe9"] {
            let (piped, total) = read_piped(bytes).unwrap();
            assert_eq!(piped, String::from_utf8_lossy(bytes));
            assert_eq!(total, piped.chars().count());
        }
    }
}
