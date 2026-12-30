use crate::db::CommandForSummary;

pub fn trivial_summary(cmd: &str, exit_code: i32, output: &str) -> Option<String> {
    let first_word = cmd.split_whitespace().next().unwrap_or("");
    match first_word {
        "cd" => Some("Changed directory".into()),
        "clear" | "cls" => Some("Cleared terminal".into()),
        "exit" | "logout" => Some("Exited shell".into()),
        "pwd" => Some("Printed working directory".into()),
        "true" | "false" => Some(format!("Built-in returned {exit_code}")),
        _ if output.trim().is_empty() && exit_code == 0 => {
            Some(format!("Ran `{cmd}` (exit 0, no output)"))
        }
        _ => None,
    }
}

pub fn build_summary_prompt(cmd: &CommandForSummary) -> String {
    let output = cmd.output.as_deref().unwrap_or("");
    let truncated = crate::util::truncate(output, 20000);

    format!(
        "Summarize this shell command and its output in 1-2 sentences. Focus on: what \
         the command did, whether it succeeded or failed, and any key information in the \
         output (error messages, versions, counts, paths).\n\n\
         Command: {}\n\
         Exit code: {}\n\
         CWD: {}\n\n\
         Output (truncated):\n{}",
        cmd.command,
        cmd.exit_code.unwrap_or(-1),
        cmd.cwd.as_deref().unwrap_or("?"),
        truncated,
    )
}

pub async fn generate_llm_summary(
    cmd: &crate::db::CommandForSummary,
    config: &crate::config::Config,
) -> anyhow::Result<String> {
    let redact = |text: &str| crate::redact::redact_secrets(text, &config.redaction);
    let prompt = build_summary_prompt(&CommandForSummary {
        command: redact(&cmd.command),
        output: cmd.output.as_deref().map(redact),
        ..cmd.clone()
    });
    let provider = crate::provider::ActiveProvider::default_from_config(config)?;
    let model = config
        .models
        .fast
        .first()
        .cloned()
        .unwrap_or_else(|| config.provider.model.clone());
    let request = crate::provider::ChatRequest {
        model,
        system: "You are a concise command summarizer. Summarize in 1-2 sentences.".into(),
        messages: vec![crate::provider::Message {
            role: crate::provider::Role::User,
            content: vec![crate::provider::ContentBlock::Text { text: prompt }],
        }],
        tools: vec![],
        tool_choice: crate::provider::ToolChoice::None,
        max_tokens: 256,
        stream: false,
        extra_body: None,
        response_format: None,
    };
    let response = provider.complete(request).await?;
    let text = crate::provider::message_text_content(&response);
    if text.trim().is_empty() {
        anyhow::bail!("empty summary response");
    }
    Ok(text.trim().to_string())
}

/// Has the model summarise the newest commands that still wait for it. If that fails, they
/// go on waiting: most failures, like a missing connection, pass.
pub async fn backfill_llm_summaries(config: &crate::config::Config) -> anyhow::Result<()> {
    use crate::daemon_db::DbAccess;
    // The daemon runs for days, and the user can have added a pattern since its start.
    let config = &crate::config::Config {
        redaction: crate::config::Config::load().unwrap_or_default().redaction,
        ..config.clone()
    };
    let db = crate::daemon_db::DaemonDb::new();
    let mut outcome = Ok(());
    for cmd in db.commands_needing_llm_summary(3)? {
        match generate_llm_summary(&cmd, config).await {
            Ok(summary) => {
                db.update_summary(cmd.id, &summary)?;
            }
            // A command that the model refuses must not hold up the others.
            Err(error) => outcome = Err(error),
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn model_gets_no_secrets() {
        use wiremock::{matchers, Mock, MockServer, ResponseTemplate};
        let model = MockServer::start().await;
        let answer = serde_json::json!({
            "choices": [{"message": {"role": "assistant", "content": "Logged in."}}]
        });
        Mock::given(matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .mount(&model)
            .await;
        let config: crate::config::Config = toml::from_str(&format!(
            "[provider]\ndefault = \"ollama\"\n\
             [provider.ollama]\nbase_url = \"{}/v1\"\n\
             [redaction]\npatterns = [\"hunter[0-9]\"]\n",
            model.uri()
        ))
        .unwrap();
        let cmd = CommandForSummary {
            id: 1,
            command: "login hunter2".into(),
            cwd: Some("/tmp".into()),
            exit_code: Some(0),
            output: Some("welcome hunter3, your key is AKIAIOSFODNN7EXAMPLE".into()),
        };

        let summary = generate_llm_summary(&cmd, &config).await.unwrap();

        assert_eq!(summary, "Logged in.");
        let requests = model.received_requests().await.unwrap();
        let body = String::from_utf8_lossy(&requests[0].body);
        assert!(body.contains("welcome"), "{body}");
        for secret in ["hunter2", "hunter3", "AKIAIOSFODNN7EXAMPLE"] {
            assert!(!body.contains(secret), "{secret} in {body}");
        }
    }

    #[test]
    fn test_trivial_summary_cd() {
        assert_eq!(
            trivial_summary("cd /tmp", 0, ""),
            Some("Changed directory".into())
        );
    }

    #[test]
    fn test_trivial_summary_clear() {
        assert_eq!(
            trivial_summary("clear", 0, ""),
            Some("Cleared terminal".into())
        );
    }

    #[test]
    fn test_trivial_summary_no_output_success() {
        assert_eq!(
            trivial_summary("mkdir foo", 0, ""),
            Some("Ran `mkdir foo` (exit 0, no output)".into())
        );
    }

    #[test]
    fn test_trivial_summary_none_for_substantial_output() {
        let output = "Compiling nsh v0.1.0\nFinished in 5.2 seconds with 0 warnings";
        assert!(trivial_summary("cargo build", 0, output).is_none());
    }

    #[test]
    fn test_trivial_summary_short_output_returns_none() {
        assert!(trivial_summary("echo hi", 0, "hi").is_none());
    }

    #[test]
    fn test_build_summary_prompt() {
        let cmd = CommandForSummary {
            id: 1,
            command: "cargo test".into(),
            cwd: Some("/project".into()),
            exit_code: Some(0),
            output: Some("running 10 tests\ntest result: ok".into()),
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.contains("cargo test"));
        assert!(prompt.contains("Exit code: 0"));
        assert!(prompt.contains("running 10 tests"));
    }

    #[test]
    fn test_build_summary_prompt_truncates_long_output() {
        let long_output = "x".repeat(25000);
        let cmd = CommandForSummary {
            id: 2,
            command: "long-cmd".into(),
            cwd: Some("/tmp".into()),
            exit_code: Some(0),
            output: Some(long_output),
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.len() < 25000);
        assert!(prompt.contains("long-cmd"));
    }

    #[test]
    fn test_build_summary_prompt_preserves_short_output() {
        let lines: Vec<String> = (1..=50).map(|i| format!("line {i}")).collect();
        let output = lines.join("\n");
        let cmd = CommandForSummary {
            id: 3,
            command: "short-cmd".into(),
            cwd: Some("/tmp".into()),
            exit_code: Some(0),
            output: Some(output),
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.contains("line 1"));
        assert!(prompt.contains("line 50"));
    }

    #[test]
    fn test_build_summary_prompt_missing_fields() {
        let cmd = CommandForSummary {
            id: 4,
            command: "test".into(),
            cwd: None,
            exit_code: None,
            output: None,
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.contains("CWD: ?"));
        assert!(prompt.contains("Exit code: -1"));
    }

    #[test]
    fn test_trivial_summary_exit_logout() {
        assert_eq!(trivial_summary("exit", 0, ""), Some("Exited shell".into()));
        assert_eq!(
            trivial_summary("logout", 0, ""),
            Some("Exited shell".into())
        );
    }

    #[test]
    fn test_trivial_summary_pwd() {
        assert_eq!(
            trivial_summary("pwd", 0, "/home/user"),
            Some("Printed working directory".into())
        );
    }

    #[test]
    fn test_trivial_summary_true_false() {
        assert_eq!(
            trivial_summary("true", 0, ""),
            Some("Built-in returned 0".into())
        );
        assert_eq!(
            trivial_summary("false", 1, ""),
            Some("Built-in returned 1".into())
        );
    }

    #[test]
    fn test_trivial_summary_cls() {
        assert_eq!(
            trivial_summary("cls", 0, ""),
            Some("Cleared terminal".into())
        );
    }

    #[test]
    fn test_trivial_summary_with_nonzero_exit_no_output() {
        assert_eq!(
            trivial_summary("false", 1, ""),
            Some("Built-in returned 1".into())
        );
        assert!(trivial_summary("unknown_cmd", 1, "").is_none());
    }

    #[test]
    fn test_build_summary_prompt_with_no_output() {
        let cmd = CommandForSummary {
            id: 10,
            command: "silent-cmd".into(),
            cwd: Some("/home".into()),
            exit_code: Some(0),
            output: None,
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.contains("silent-cmd"));
        assert!(prompt.contains("Exit code: 0"));
        assert!(!prompt.contains("[...]"));
    }

    #[test]
    fn test_build_summary_prompt_exactly_50_lines() {
        let lines: Vec<String> = (1..=50).map(|i| format!("line {i}")).collect();
        let output = lines.join("\n");
        let cmd = CommandForSummary {
            id: 11,
            command: "fifty-lines".into(),
            cwd: Some("/tmp".into()),
            exit_code: Some(0),
            output: Some(output),
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.contains("line 1"));
        assert!(prompt.contains("line 50"));
    }

    #[test]
    fn test_trivial_summary_cd_with_arguments() {
        assert_eq!(
            trivial_summary("cd /home/user/projects", 0, ""),
            Some("Changed directory".into())
        );
        assert_eq!(
            trivial_summary("cd ..", 1, ""),
            Some("Changed directory".into())
        );
    }

    #[test]
    fn test_trivial_summary_output_with_failure() {
        let output = "error: package `foo` not found in registry";
        assert!(trivial_summary("cargo install foo", 1, output).is_none());
    }

    #[test]
    fn test_trivial_summary_whitespace_only_output_nonzero_exit() {
        assert!(trivial_summary("some_cmd", 1, "   \n\t\n  ").is_none());
    }

    #[test]
    fn test_trivial_summary_empty_command() {
        assert_eq!(
            trivial_summary("", 0, ""),
            Some("Ran `` (exit 0, no output)".into())
        );
    }

    #[test]
    fn test_build_summary_prompt_exactly_51_lines() {
        let lines: Vec<String> = (1..=51).map(|i| format!("line {i}")).collect();
        let output = lines.join("\n");
        let cmd = CommandForSummary {
            id: 20,
            command: "fifty-one".into(),
            cwd: Some("/tmp".into()),
            exit_code: Some(0),
            output: Some(output),
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.contains("line 1"));
        assert!(prompt.contains("line 51"));
    }

    #[test]
    fn test_trivial_summary_whitespace_output_success() {
        assert_eq!(
            trivial_summary("touch file", 0, "   \n\t  "),
            Some("Ran `touch file` (exit 0, no output)".into())
        );
    }

    #[test]
    fn test_trivial_summary_short_output_under_20_chars() {
        assert!(trivial_summary("echo a", 0, "a").is_none());
        assert!(trivial_summary("date", 0, "2025-02-11").is_none());
        assert!(trivial_summary("wc -l", 0, "42 lines").is_none());
    }

    #[test]
    fn test_trivial_summary_short_output_exactly_20_chars() {
        let output = "x".repeat(20);
        assert!(trivial_summary("cmd", 0, &output).is_none());
    }

    #[test]
    fn test_trivial_summary_unknown_cmd_nonzero_exit_with_short_output() {
        assert!(trivial_summary("bad_cmd", 127, "not found").is_none());
    }

    #[test]
    fn test_build_summary_prompt_empty_output_string() {
        let cmd = CommandForSummary {
            id: 100,
            command: "ls".into(),
            cwd: Some("/home".into()),
            exit_code: Some(0),
            output: Some("".into()),
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.contains("ls"));
        assert!(prompt.contains("Exit code: 0"));
        assert!(!prompt.contains("[...]"));
    }

    #[test]
    fn test_build_summary_prompt_single_line_output() {
        let cmd = CommandForSummary {
            id: 101,
            command: "echo hello".into(),
            cwd: Some("/tmp".into()),
            exit_code: Some(0),
            output: Some("hello".into()),
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.contains("hello"));
        assert!(!prompt.contains("[...]"));
    }

    #[test]
    fn test_build_summary_prompt_special_characters() {
        let cmd = CommandForSummary {
            id: 21,
            command: r#"echo "hello 'world'" | grep -E '\d+'"#.into(),
            cwd: Some("/tmp/path with spaces".into()),
            exit_code: Some(0),
            output: Some("résultat: <tag>&amp;</tag>\n\ttab\there".into()),
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(prompt.contains(r#"echo "hello 'world'" | grep -E '\d+'"#));
        assert!(prompt.contains("résultat"));
        assert!(prompt.contains("<tag>&amp;</tag>"));
    }

    #[test]
    fn test_build_summary_prompt_very_long_single_line() {
        let long_line = "x".repeat(10_000);
        let cmd = CommandForSummary {
            id: 22,
            command: "generate-data".into(),
            cwd: Some("/tmp".into()),
            exit_code: Some(0),
            output: Some(long_line.clone()),
        };
        let prompt = build_summary_prompt(&cmd);
        assert!(!prompt.contains("[...]"));
        assert!(prompt.contains(&long_line));
    }

}
