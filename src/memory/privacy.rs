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

pub fn redact_secrets_for_memory(text: &str) -> String {
    let config = crate::config::RedactionConfig {
        enabled: true,
        patterns: vec![],
        replacement: String::new(),
        disable_builtin: false,
    };
    crate::redact::redact_secrets(text, &config)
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
