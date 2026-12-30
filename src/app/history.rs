use crate::cli::HistoryAction;

use super::daemon_runtime::global_daemon_payload;

/// A reader such as `head` can stop before the end, which is no error.
fn print_text(text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    match stdout.write_all(text.as_bytes()).and_then(|()| stdout.flush()) {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}

pub(super) fn handle_history_command(action: HistoryAction) -> anyhow::Result<()> {
    match action {
        HistoryAction::Search { query, limit } => {
            let request = crate::daemon::DaemonRequest::SearchHistory { query, limit };
            let results =
                global_daemon_payload::<crate::daemon::HistorySearchPayload>(&request)?.results;
            if results.is_empty() {
                eprintln!("No results found.");
            }
            let mut text = String::new();
            for result in results {
                let code = result
                    .exit_code
                    .map(|exit| format!(" (exit {exit})"))
                    .unwrap_or_default();
                text += &format!("[{}]{code} {}\n", result.started_at, result.cmd_highlight);
                if let Some(highlight) = result.output_highlight {
                    let preview: String = highlight.chars().take(200).collect();
                    text += &format!("  {preview}\n");
                }
            }
            print_text(&text)?;
        }
    }
    Ok(())
}

pub(super) fn handle_cost_command(period: String) -> anyhow::Result<()> {
    let usage_period = match period.as_str() {
        "today" => crate::db::UsagePeriod::Today,
        "week" => crate::db::UsagePeriod::Week,
        "month" => crate::db::UsagePeriod::Month,
        "all" => crate::db::UsagePeriod::All,
        _ => anyhow::bail!("unknown period '{period}'"),
    };
    let request = crate::daemon::DaemonRequest::GetUsageStats { period: usage_period };
    let stats = global_daemon_payload::<crate::daemon::UsageStatsPayload>(&request)?.stats;
    if stats.is_empty() {
        eprintln!("No usage data recorded yet.");
        return Ok(());
    }
    eprintln!("Model                               Calls  Input Tok  Output Tok  Cost (USD)");
    eprintln!("─────────────────────────────────────────────────────────────────────────────");
    let cost = |usd: f64| {
        if usd > 0.0 {
            format!("${usd:.4}")
        } else {
            "not reported".to_string()
        }
    };
    let mut total_cost = 0.0_f64;
    let mut total_calls = 0_i64;
    for entry in &stats {
        eprintln!(
            "{:<35} {:>5}  {:>9}  {:>10}  {}",
            entry.model,
            entry.calls,
            entry.input_tokens,
            entry.output_tokens,
            cost(entry.cost_usd)
        );
        total_cost += entry.cost_usd;
        total_calls += entry.calls;
    }
    eprintln!("─────────────────────────────────────────────────────────────────────────────");
    eprintln!(
        "{:<35} {:>5}                         {}",
        "TOTAL",
        total_calls,
        cost(total_cost)
    );
    eprintln!(
        "Not counted: requests of the web_search and github tools, and those for memory and \
         command summaries."
    );
    Ok(())
}

pub(super) fn handle_export_command(
    format: Option<String>,
    session: Option<String>,
) -> anyhow::Result<()> {
    let session_id = session
        .or_else(|| std::env::var("NSH_SESSION_ID").ok())
        .unwrap_or_else(|| "default".into());
    let request = crate::daemon::DaemonRequest::GetConversations {
        session: session_id.clone(),
        limit: 1000,
        caller: crate::daemon::current_caller_context(),
    }
    .in_parts();
    let conversations =
        global_daemon_payload::<crate::daemon::ConversationsPayload>(&request)?.conversations;
    if conversations.is_empty() {
        eprintln!("No conversations found for session {session_id}");
    } else {
        let mut text = String::new();
        match format.as_deref().unwrap_or("markdown") {
            "json" => text = serde_json::to_string_pretty(&conversations)? + "\n",
            _ => {
                for conversation in &conversations {
                    let query = conversation.query.as_str();
                    let response_type = conversation.response_type.as_str();
                    let response = conversation.response.as_str();
                    let explanation = conversation.explanation.as_deref().unwrap_or("");
                    text += &format!("**Q:** {query}\n\n");
                    text += &match response_type {
                        "command" => format!("```bash\n{response}\n```\n{explanation}\n\n"),
                        _ => format!("{response}\n\n"),
                    };
                }
            }
        }
        print_text(&text)?;
    }
    Ok(())
}

pub(super) fn handle_history_import_run_command() {
    let result = crate::daemon_client::ensure_global_daemon_running();
    crate::history_import::clear_import_lock();
    if let Err(error) = result {
        tracing::debug!("background history import failed: {error}");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::daemon::{DaemonResponse, UsageStatsPayload};

    #[test]
    #[serial_test::serial]
    fn a_daemon_error_is_not_reported_as_an_empty_result() {
        let _home = crate::test_support::temp_home();
        let _requests =
            crate::test_support::fake_global_daemon(DaemonResponse::error("daemon shutting down"));

        let search = HistoryAction::Search {
            query: "make".into(),
            limit: 5,
        };
        assert!(handle_history_command(search).is_err());
        assert!(handle_cost_command("all".into()).is_err());
    }

    #[test]
    #[serial_test::serial]
    fn no_usage_data_is_not_an_error() {
        let _home = crate::test_support::temp_home();
        let empty = DaemonResponse::ok_with_payload(UsageStatsPayload { stats: vec![] });
        let _requests = crate::test_support::fake_global_daemon(empty);

        handle_cost_command("all".into()).unwrap();
    }
}
