use crate::memory::types::ShellEvent;
use std::sync::{Mutex, PoisonError};

/// A pattern that names a folder also covers everything below that folder.
pub fn is_ignored_path(path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        let pattern = crate::tools::write_file::expand_tilde(pattern);
        // components() drops the slash that may end a folder name.
        let pattern = pattern.components().as_path().to_string_lossy();
        glob::Pattern::new(&pattern).is_ok_and(|pattern| {
            std::path::Path::new(path)
                .ancestors()
                .any(|folder| pattern.matches_path(folder))
        })
    })
}

pub fn load_ignore_patterns() -> Vec<String> {
    let ignore_path = crate::config::Config::nsh_dir().join("memory_ignore");
    if !ignore_path.exists() {
        return Vec::new();
    }
    match std::fs::read_to_string(&ignore_path) {
        Ok(content) => content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.to_string())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// The settings of the user as they are now, or as they were before a mistake in the file.
pub fn redaction_settings() -> crate::config::RedactionConfig {
    static LAST: Mutex<Option<crate::config::RedactionConfig>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if let Ok(config) = crate::config::Config::load() {
        *last = Some(config.redaction);
    }
    last.clone().unwrap_or_default()
}

pub fn redact_secrets_for_memory(text: &str) -> String {
    crate::redact::redact_secrets(text, &redaction_settings())
}

pub fn redact_event(
    event: &ShellEvent,
    redaction: &crate::config::RedactionConfig,
) -> ShellEvent {
    let redact = |text: &Option<String>| {
        text.as_deref()
            .map(|text| crate::redact::redact_secrets(text, redaction))
    };
    ShellEvent {
        command: redact(&event.command),
        output: redact(&event.output),
        instruction: redact(&event.instruction),
        ..event.clone()
    }
}

pub fn should_skip_output(output: &str) -> bool {
    // Skip binary-looking output
    if output.bytes().any(|b| b == 0) {
        return true;
    }
    // Skip very large output (>50KB)
    if output.len() > 50_000 {
        return true;
    }
    false
}

pub fn is_password_prompt(text: &str) -> bool {
    let lower = text.to_lowercase();
    let prompts = [
        "password:",
        "passphrase:",
        "enter pin:",
        "password for",
        "authentication required",
    ];
    prompts.iter().any(|p| lower.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemorySystem;
    use crate::memory::ingestion::{fast_path_episodic, make_test_event};
    use crate::memory::test_support::RecordingLlm;
    use crate::memory::types::{CoreLabel, RetrievedMemories};
    use crate::redact::samples;
    use crate::test_support::EnvVarGuard;

    /// A home folder in which this is the config of nsh.
    fn home_with_config(config: &str) -> (tempfile::TempDir, EnvVarGuard) {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join(".nsh")).unwrap();
        std::fs::write(home.path().join(".nsh/config.toml"), config).unwrap();
        let guard = EnvVarGuard::set("HOME", home.path());
        (home, guard)
    }

    fn event(command: &str, exit_code: i32, output: Option<&str>) -> ShellEvent {
        ShellEvent {
            output: output.map(str::to_string),
            ..make_test_event(command, exit_code)
        }
    }

    /// Every prompt that memory builds for a model when these events come in and
    /// when it later uses what it has stored.
    async fn all_prompts(memory: &MemorySystem, events: &[ShellEvent]) -> String {
        let llm = RecordingLlm {
            response: serde_json::json!([]),
            ..Default::default()
        };
        memory.ingest_batch(events, &llm).await.unwrap();
        let memories = {
            let conn = memory.db.lock().unwrap();
            let episodes = crate::memory::store::episodic::list_all(&conn).unwrap();
            RetrievedMemories {
                core: crate::memory::store::core::get_all(&conn).unwrap(),
                recent_episodic: episodes.clone(),
                relevant_episodic: episodes,
                semantic: crate::memory::store::semantic::list_all(&conn).unwrap(),
                ..Default::default()
            }
        };
        memory.run_reflection(&llm).await.unwrap();
        let prompts = llm.prompts.lock().unwrap();
        assert_eq!(prompts.len(), 2, "one for the events, one for the reflection");
        format!("{}\n{}", prompts.join("\n"), memory.build_memory_prompt(&memories))
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn secrets_in_events_reach_neither_the_store_nor_a_prompt() {
        let _home = home_with_config("");
        let mut secrets = samples::all();
        // Only the default patterns of the config find one this short.
        secrets.push(("mysql -u root --password=pw123".into(), "pw123"));
        for (text, secret) in secrets {
            let memory = MemorySystem::open_in_memory().unwrap();
            let events = [
                event("ls", 0, None),
                event(&text, 0, None),
                event(&text, 1, None),
                event("make deploy", 1, Some(&text)),
            ];
            let prompts = all_prompts(&memory, &events).await;
            assert_eq!(samples::leak(&prompts, secret), None, "{prompts}");
            let stored = memory.export_all().unwrap().to_string();
            assert_eq!(samples::leak(&stored, secret), None, "{stored}");
        }
    }

    /// Older versions stored commands as they were. A secret that is cut in half
    /// no longer looks like one, so it must be redacted before the cut.
    #[tokio::test]
    #[serial_test::serial]
    async fn stored_and_shortened_secrets_stay_out_of_prompts() {
        let _home = home_with_config("");
        let token = concat!("gh", "p_16C7e42F292c6912E7710c838347Ae178B4a");
        let memory = MemorySystem::open_in_memory().unwrap();
        {
            let conn = memory.db.lock().unwrap();
            let command = format!("GH_TOKEN={token} gh release list");
            let mut row = fast_path_episodic(&event(&command, 0, None));
            // Prompts show the first 200 bytes.
            row.details = Some(format!("{} {token}", "x".repeat(185)));
            crate::memory::store::episodic::insert(&conn, &row).unwrap();
            let fact = crate::memory::store::semantic::SemanticWrite {
                name: "gh login",
                category: "tools",
                summary: &command,
                details: row.details.as_deref(),
                search_keywords: "gh",
            };
            crate::memory::store::semantic::store(&conn, &fact).unwrap();
            crate::memory::store::core::append(&conn, CoreLabel::Environment, &command).unwrap();
        }
        // The model gets the first 500 and the last 1500 characters. Both cuts are inside a token.
        let output = format!("{token} is not valid, log in again\n").repeat(60);

        let prompts = all_prompts(&memory, &[event("gh api", 1, Some(&output))]).await;
        assert!(prompts.contains(" characters left out ...]"), "{prompts}");
        assert_eq!(samples::leak(&prompts, token), None, "{prompts}");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn memory_follows_the_redaction_settings_of_the_user() {
        let (home, _guard) =
            home_with_config("[redaction]\npatterns = ['ACME-\\d+']\nreplacement = '[HIDDEN]'\n");
        let memory = MemorySystem::open_in_memory().unwrap();
        let events = [
            event("open ACME-12345", 0, None),
            event("open ACME-12345", 1, Some("no such ticket: ACME-12345")),
        ];
        let prompts = all_prompts(&memory, &events).await;
        assert!(prompts.contains("open [HIDDEN]"), "{prompts}");
        assert!(prompts.contains("no such ticket: [HIDDEN]"), "{prompts}");
        assert!(!prompts.contains("ACME-12345"), "{prompts}");

        // The daemon keeps running when the user changes the settings.
        let config = home.path().join(".nsh/config.toml");
        // A mistake in the file leaves the last valid settings in place.
        for text in ["[redaction]\npatterns = ['EMCA-\\d+']\n", "[redaction"] {
            std::fs::write(&config, text).unwrap();
            let memory = MemorySystem::open_in_memory().unwrap();
            let events = [event("open EMCA-9", 0, None), event("open EMCA-9", 1, None)];
            let prompts = all_prompts(&memory, &events).await;
            assert!(prompts.contains("open [REDACTED]"), "{prompts}");
            assert!(!prompts.contains("EMCA-9"), "{prompts}");
        }
    }

    /// The prompt shows a marker in place of a secret, and the model can copy only that.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_redaction_marker_is_not_stored_as_a_secret() {
        let _home = home_with_config("");
        for (value, stored) in [
            ("[REDACTED:openai-key]", 0),
            ("[REDACTED]", 0),
            ("postgres://app:[REDACTED]@db/shop", 0),
            ("correct horse", 1),
        ] {
            let memory = MemorySystem::open_in_memory().unwrap();
            let llm = RecordingLlm {
                response: serde_json::json!([{
                    "op": "KnowledgeInsert",
                    "entry_type": "key",
                    "caption": "a key",
                    "secret_value": value,
                    "sensitivity": "high",
                    "search_keywords": "key"
                }]),
                ..Default::default()
            };
            memory.ingest_batch(&[event("make", 1, None)], &llm).await.unwrap();
            assert_eq!(memory.stats().unwrap().knowledge_count, stored, "{value}");
        }
    }

    #[test]
    fn ignore_pattern_matching() {
        let patterns = vec![
            "*.secret".to_string(),
            "/tmp/*".to_string(),
            "*.env".to_string(),
        ];
        assert!(is_ignored_path("config.secret", &patterns));
        assert!(is_ignored_path("/tmp/test", &patterns));
        assert!(is_ignored_path(".env", &patterns));
        assert!(!is_ignored_path("main.rs", &patterns));
    }

    #[test]
    fn should_skip_binary_output() {
        assert!(should_skip_output("hello\x00world"));
        assert!(!should_skip_output("hello world"));
    }

    #[test]
    fn should_skip_large_output() {
        let large = "x".repeat(60_000);
        assert!(should_skip_output(&large));
    }

    #[test]
    fn password_prompt_detection() {
        assert!(is_password_prompt("Password:"));
        assert!(is_password_prompt("Enter passphrase:"));
        assert!(is_password_prompt("[sudo] password for user:"));
        assert!(!is_password_prompt("Enter your name:"));
    }

    #[test]
    fn redact_secrets_detects_patterns() {
        let redacted = redact_secrets_for_memory("just normal text");
        assert_eq!(redacted, "just normal text");
    }

    #[test]
    fn is_ignored_with_multiple_patterns() {
        let patterns = vec!["/home/user/secret/**".to_string(), "*.key".to_string()];
        assert!(is_ignored_path("/home/user/secret/file.txt", &patterns));
        assert!(is_ignored_path("vault.key", &patterns));
        assert!(!is_ignored_path("/home/user/project/main.rs", &patterns));
    }

    #[test]
    fn ignore_paths_setting_keeps_folders_out_of_memory() {
        let config = crate::config::MemoryConfig {
            ignore_paths: vec![
                "/work/client-x".into(),
                "/work/client-y/".into(),
                "/srv/*/private".into(),
                "~/diary".into(),
            ],
            ..Default::default()
        };
        let memory = crate::memory::MemorySystem::open(config, ":memory:".into()).unwrap();
        let record_in = |dir: &str| {
            let mut event = crate::memory::ingestion::make_test_event("ls", 0);
            event.working_dir = Some(dir.into());
            memory.record_event(event);
            memory.ingestion_buffer.lock().unwrap().flush().len()
        };

        let diary = dirs::home_dir().unwrap().join("diary/2026");
        for ignored in [
            "/work/client-x",
            "/work/client-x/src/api",
            "/work/client-y",
            "/work/client-y/src",
            "/srv/web/private/keys",
            diary.to_str().unwrap(),
        ] {
            assert_eq!(record_in(ignored), 0, "{ignored}");
        }
        for recorded in ["/work", "/work/client-xyz", "/srv/web"] {
            assert_eq!(record_in(recorded), 1, "{recorded}");
        }
    }

    #[test]
    fn is_ignored_empty_patterns() {
        let patterns: Vec<String> = vec![];
        assert!(!is_ignored_path("/any/path", &patterns));
    }

    #[test]
    fn password_prompt_case_insensitive() {
        assert!(is_password_prompt("PASSWORD:"));
        assert!(is_password_prompt("Enter Passphrase:"));
        assert!(is_password_prompt("AUTHENTICATION REQUIRED"));
    }

    #[test]
    fn should_skip_output_normal_text() {
        assert!(!should_skip_output("normal output text\nwith lines\n"));
    }

    #[test]
    fn should_skip_output_at_boundary() {
        let exactly_50k = "x".repeat(50_000);
        assert!(!should_skip_output(&exactly_50k));
        let over_50k = "x".repeat(50_001);
        assert!(should_skip_output(&over_50k));
    }

    #[test]
    fn redact_preserves_non_secret_text() {
        let redacted = redact_secrets_for_memory("Hello, world! Just regular text.");
        assert_eq!(redacted, "Hello, world! Just regular text.");
    }
}
