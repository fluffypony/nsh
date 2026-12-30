use anyhow::Context;
use crate::config::Config;
use crate::daemon_db::DbAccess;

pub(crate) struct ToolConversationRecord<'a> {
    pub session_id: &'a str,
    pub original_query: &'a str,
    pub response_type: &'a str,
    pub response: &'a str,
    pub explanation: Option<&'a str>,
    pub executed: bool,
    pub pending: bool,
    pub audit_risk: Option<&'a str>,
}

/// Stores a step or an answer, and returns its id in the history. A failure is only shown, because
/// the step is done: as an error it would take the place of the result, and the model would do the
/// step again.
pub(crate) fn record_tool_conversation(
    db: &dyn DbAccess,
    config: &Config,
    private: bool,
    record: ToolConversationRecord<'_>,
) -> Option<i64> {
    let recorded = record_tool_conversation_with_audit(
        db,
        config,
        private,
        record,
        |session, query, tool, response, risk| {
            crate::audit::audit_log(session, query, tool, response, risk)
        },
    );
    recorded.unwrap_or_else(|error| {
        eprintln!("  \x1b[33m↳ cannot save this step in the history: {error:#}\x1b[0m");
        None
    })
}

fn record_tool_conversation_with_audit<F>(
    db: &dyn DbAccess,
    config: &Config,
    private: bool,
    record: ToolConversationRecord<'_>,
    audit_log: F,
) -> anyhow::Result<Option<i64>>
where
    F: FnOnce(&str, &str, &str, &str, &str) -> anyhow::Result<()>,
{
    if private {
        return Ok(None);
    }

    let redacted_query = crate::redact::redact_secrets(record.original_query, &config.redaction);
    let redacted_response = crate::redact::redact_secrets(record.response, &config.redaction);

    if let Some(risk) = record.audit_risk {
        audit_log(
            record.session_id,
            &redacted_query,
            record.response_type,
            &redacted_response,
            risk,
        )
        .context("failed to write audit log for tool conversation")?;
    }

    let redacted_explanation = record
        .explanation
        .map(|value| crate::redact::redact_secrets(value, &config.redaction));

    let id = db.insert_conversation(
        record.session_id,
        &redacted_query,
        record.response_type,
        &redacted_response,
        redacted_explanation.as_deref(),
        record.executed,
        record.pending,
    )?;

    Ok(Some(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> crate::db::Db {
        crate::db::Db::open_in_memory().expect("in-memory db")
    }

    #[test]
    fn a_tool_that_logs_itself_leaves_no_secret_in_the_audit_log() {
        let db = test_db();
        db.create_session("s1", "/dev/pts/0", "zsh", 1234)
            .expect("create session");
        let logged = std::cell::RefCell::new(String::new());

        record_tool_conversation_with_audit(
            &db,
            &Config::default(),
            false,
            ToolConversationRecord {
                session_id: "s1",
                original_query: "call it with API_KEY=k9XvQ2mZ81Lp",
                response_type: "command",
                response: "API_KEY=k9XvQ2mZ81Lp ./deploy",
                explanation: None,
                executed: true,
                pending: false,
                audit_risk: Some("safe"),
            },
            |_, query, _, response, _| {
                logged.replace(format!("{query}\n{response}"));
                Ok(())
            },
        )
        .unwrap();

        let logged = logged.into_inner();
        assert!(logged.contains("./deploy"), "{logged}");
        assert!(!logged.contains("k9Xv"), "{logged}");
    }

    #[test]
    fn record_tool_conversation_surfaces_audit_failures() {
        let db = test_db();
        db.create_session("s1", "/dev/pts/0", "zsh", 1234)
            .expect("create session");

        let result = record_tool_conversation_with_audit(
            &db,
            &Config::default(),
            false,
            ToolConversationRecord {
                session_id: "s1",
                original_query: "show logs",
                response_type: "chat",
                response: "ok",
                explanation: None,
                executed: false,
                pending: false,
                audit_risk: Some("safe"),
            },
            |_, _, _, _, _| Err(anyhow::anyhow!("disk full")),
        );

        let error = result.expect_err("audit failure should surface");
        assert!(error.to_string().contains("failed to write audit log"));
        assert!(
            db.get_conversations("s1", 10)
                .expect("load conversations")
                .is_empty()
        );
    }
}
