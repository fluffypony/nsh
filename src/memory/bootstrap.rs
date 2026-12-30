use std::sync::LazyLock;

use regex::Regex;
use rusqlite::Connection;

// no direct imports needed now; helpers below are used by MemorySystem

// Active bootstrap scan is orchestrated by MemorySystem::bootstrap_scan to avoid holding locks across awaits

pub fn parse_bootstrap_response(
    response: &serde_json::Value,
    default_desc: &str,
) -> (String, String) {
    if let Some(v) = response.as_object() {
        let summary = v
            .get("summary")
            .and_then(|s| s.as_str())
            .unwrap_or(default_desc)
            .to_string();
        let keywords = v
            .get("keywords")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        (summary, keywords)
    } else {
        (default_desc.to_string(), String::new())
    }
}

/// What a shell start-up file sets up, by name only. A value can be a secret in a
/// form that no redaction pattern knows, so no value is passed on.
pub fn shell_outline(content: &str) -> String {
    static KINDS: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
        [
            ("alias", r"^alias\s+(?:-\w+\s+)*([\w.+-]+)="),
            // `text=` without a value can be the last line of a base64 text
            (
                "variable",
                r#"^(?:(?:export|declare|typeset|readonly)\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)(?:\[[^\]]*\])?\+?=["']?[^=\s"'\\;,)]"#,
            ),
            ("function", r"^function\s+([\w.-]+)"),
            ("function", r"^([\w.-]+)\s*\(\)"),
            (
                "",
                r"^((?:un)?setopt(?:\s+\w+)+|shopt\s+-[su](?:\s+\w+)+|set\s+[-+]o\s+\w+|bindkey\s+-[ev])$",
            ),
            (
                "runs",
                r#"^(?:eval\s+"?(?:\$\(|`)|(?:source|\.)\s+<\()\s*([\w./~-]+)[\s)`]"#,
            ),
            (
                "source",
                r#"(?:^|[;&|]\s*|\bthen\s+)(?:source|\\?\.)\s+["']?([^\s"'`;&|<>()=]+)"#,
            ),
        ]
        .map(|(kind, pattern)| (kind, Regex::new(pattern).unwrap()))
        .into()
    });
    let mut seen = std::collections::HashSet::new();
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            KINDS.iter().find_map(|(kind, pattern)| {
                let name = pattern.captures(line)?.get(1)?.as_str();
                Some(format!("{kind} {name}").trim_start().to_string())
            })
        })
        .filter(|name| seen.insert(name.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// In a git or cargo config, the name of a setting or its place in a URL says that
/// a value is secret, whatever the value looks like. A comment can hold an old one.
pub fn hide_secret_settings(content: &str) -> String {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*[#;].*$").unwrap());
    // The name can also stand in quotes, in an inline table or in the command of an alias
    static SETTING: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?im)^(.*?(?:token|secret|pass|auth|header|cookie|key)[\w.-]*["']?\s*[=:]).*$"#,
        )
        .unwrap()
    });
    // Git takes a proxy without `http://` in front of the user name too
    static URL_USER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(://|[^\s/@"'=]+:)[^/\s@"']+@"#).unwrap());
    let content = COMMENT.replace_all(content, "");
    let content = SETTING.replace_all(&content, "$1 [REDACTED]");
    URL_USER.replace_all(&content, "$1[REDACTED]@").into_owned()
}

pub fn detect_installed_tools() -> Vec<String> {
    let tools_to_check = [
        "git",
        "cargo",
        "rustc",
        "node",
        "npm",
        "python3",
        "pip3",
        "docker",
        "kubectl",
        "terraform",
        "go",
        "java",
        "ruby",
        "brew",
        "apt",
        "dnf",
        "vim",
        "nvim",
        "code",
        "tmux",
    ];

    tools_to_check
        .iter()
        .filter(|tool| which::which(tool).is_ok())
        .map(|t| t.to_string())
        .collect()
}

pub fn compute_hash(content: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    format!("{:x}", hasher.finalize())
}

pub fn has_bootstrapped(conn: &Connection) -> bool {
    let last: Option<String> = conn
        .query_row(
            "SELECT value FROM memory_config WHERE key = 'last_bootstrap_at'",
            [],
            |r| r.get(0),
        )
        .ok();
    matches!(last, Some(ts) if !ts.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bootstrap_response_valid() {
        let resp =
            serde_json::json!({"summary": "Uses git with aliases", "keywords": "git alias config"});
        let (summary, keywords) = parse_bootstrap_response(&resp, "default");
        assert_eq!(summary, "Uses git with aliases");
        assert_eq!(keywords, "git alias config");
    }

    #[test]
    fn parse_bootstrap_response_invalid() {
        let resp = serde_json::json!("not json");
        let (summary, keywords) = parse_bootstrap_response(&resp, "default desc");
        assert_eq!(summary, "default desc");
        assert!(keywords.is_empty());
    }

    #[test]
    fn detect_installed_tools_runs() {
        let tools = detect_installed_tools();
        // At minimum, we should find some common tools
        // This test just verifies it doesn't panic and returns valid strings
        assert!(tools.iter().all(|t| !t.is_empty()));
    }

    #[test]
    fn compute_hash_deterministic() {
        let h1 = compute_hash("hello");
        let h2 = compute_hash("hello");
        assert_eq!(h1, h2);
        assert_ne!(compute_hash("hello"), compute_hash("world"));
    }

    #[test]
    fn has_bootstrapped_false_initially() {
        let conn = Connection::open_in_memory().unwrap();
        crate::memory::schema::create_memory_tables(&conn).unwrap();
        assert!(!has_bootstrapped(&conn));
    }

    #[test]
    fn has_bootstrapped_true_after_marking() {
        let conn = Connection::open_in_memory().unwrap();
        crate::memory::schema::create_memory_tables(&conn).unwrap();

        conn.execute(
            "INSERT OR REPLACE INTO memory_config (key, value) VALUES ('last_bootstrap_at', datetime('now'))",
            [],
        ).unwrap();

        assert!(has_bootstrapped(&conn));
    }

    #[test]
    fn parse_bootstrap_response_partial() {
        let resp = serde_json::json!({"summary": "has aliases"});
        let (summary, keywords) = parse_bootstrap_response(&resp, "default");
        assert_eq!(summary, "has aliases");
        assert!(keywords.is_empty());
    }

    #[test]
    fn compute_hash_different_inputs() {
        let h1 = compute_hash("hello world");
        let h2 = compute_hash("hello world!");
        assert_ne!(h1, h2);
    }

    #[test]
    fn compute_hash_empty() {
        let h = compute_hash("");
        assert!(!h.is_empty());
        assert_eq!(h.len(), 64); // SHA-256 hex is 64 chars
    }

    #[test]
    fn compute_hash_unicode() {
        let h = compute_hash("こんにちは");
        assert!(!h.is_empty());
        assert_eq!(h.len(), 64);
    }
}
