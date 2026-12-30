use crate::tools::ToolInvocationOutcome;
#[cfg(test)]
use crate::tools::write_file::trash_dir;
use crate::tools::write_file::{
    backup_to_trash, expand_tilde, validate_path_with_access, write_nofollow,
};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

#[cfg(test)]
fn is_root() -> bool {
    #[cfg(windows)]
    {
        return false;
    }
    // SAFETY: geteuid is a read-only syscall with no preconditions.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(test)]
fn validate_path(path: &Path) -> anyhow::Result<()> {
    validate_path_with_access(path, crate::config::SensitiveFileAccess::Block)
}

#[derive(Debug, Clone)]
pub(crate) struct PatchApplication {
    pub path: PathBuf,
    pub original: String,
    pub modified: String,
    pub occurrences: usize,
}

pub(crate) fn apply_patch_with_access(
    raw_path: &str,
    search: &str,
    replace: &str,
    sensitive_file_access: crate::config::SensitiveFileAccess,
) -> anyhow::Result<PatchApplication> {
    if raw_path.is_empty() {
        anyhow::bail!("path is required");
    }
    if search.is_empty() {
        anyhow::bail!("search is required");
    }

    let path = expand_tilde(raw_path);
    validate_path_with_access(&path, sensitive_file_access)?;
    let original = std::fs::read_to_string(&path)
        .map_err(|e| anyhow::anyhow!("cannot read '{}': {e}", path.display()))?;
    if !original.contains(search) {
        anyhow::bail!("search text not found in '{}'", path.display());
    }
    let occurrences = original.matches(search).count();
    let modified = original.replacen(search, replace, 1);
    Ok(PatchApplication {
        path,
        original,
        modified,
        occurrences,
    })
}

pub fn execute(
    input: &serde_json::Value,
    ctx: &crate::tools::ToolInvocationContext<'_>,
) -> anyhow::Result<ToolInvocationOutcome> {
    let (db, session_id) = ctx.conversation_state()?;
    let original_query = ctx.original_query;
    let private = ctx.private;
    let config = ctx.config;
    let force_autorun = ctx.force_autorun;
    let raw_path = input["path"].as_str().unwrap_or("");
    let search = input["search"].as_str().unwrap_or("");
    let replace = input["replace"].as_str().unwrap_or("");

    if let Some(marker) = crate::redact::find_marker(search, &config.redaction) {
        return Ok(ToolInvocationOutcome::failure(format!(
            "search text contains redaction markers ({marker}). \
             Use a different edit anchor that doesn't span redacted content."
        )));
    }
    if let Some(marker) = crate::redact::find_marker(replace, &config.redaction) {
        return Ok(ToolInvocationOutcome::failure(format!(
            "replacement text contains redaction markers ({marker}). \
             Cannot write redacted content. Use the actual values."
        )));
    }

    let reason = input["reason"].as_str().unwrap_or("");

    let prepared = match apply_patch_with_access(
        raw_path,
        search,
        replace,
        config.tools.sensitive_file_access,
    ) {
        Ok(p) => p,
        Err(e) => return Ok(ToolInvocationOutcome::failure(e.to_string())),
    };
    let path = prepared.path;
    let occurrences = prepared.occurrences;
    let modified = prepared.modified;

    let cyan_italic = "\x1b[3;36m";
    let red = "\x1b[31m";
    let green = "\x1b[32m";
    let bold_yellow = "\x1b[1;33m";
    let dim = "\x1b[2m";
    let reset = "\x1b[0m";

    if !reason.is_empty() {
        eprintln!("{cyan_italic}{}{reset}", crate::util::visible(reason));
    }

    let shown_path = crate::util::visible_line(path.display());
    eprintln!("{dim}--- {shown_path}{reset}");
    eprintln!("{dim}+++ {shown_path}{reset}");

    for line in search.lines() {
        eprintln!("{red}-{}{reset}", crate::util::visible(line));
    }
    for line in replace.lines() {
        eprintln!("{green}+{}{reset}", crate::util::visible(line));
    }

    if occurrences > 1 {
        eprintln!(
            "{bold_yellow}warning:{reset} search text appears \
             {occurrences} times; only the first occurrence \
             will be replaced"
        );
    }

    eprintln!();
    let auto_approve = force_autorun && config.tools.sensitive_file_access != crate::config::SensitiveFileAccess::Block;
    if auto_approve {
        eprintln!("\x1b[2m(auto-approved in autorun mode)\x1b[0m");
    } else {
        if !crate::tools::prompt_tty_confirmation(&format!(
            "{bold_yellow}Apply this patch? [y/N]{reset} "
        ))? {
            eprintln!("{dim}patch declined{reset}");
            let declined = format!("declined: {}", path.display());
            crate::tools::record_tool_conversation(
                db,
                config,
                private,
                crate::tools::ToolConversationRecord {
                    session_id,
                    original_query,
                    response_type: "patch_file",
                    response: &declined,
                    explanation: Some(reason),
                    executed: false,
                    pending: false,
                    audit_risk: None,
                },
            )?;
            return Ok(ToolInvocationOutcome::failure("Patch declined."));
        }
    }

    let backup = backup_to_trash(&path)?;
    eprintln!("  Backup: {}", backup.display());

    if path.exists() {
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("target is a symlink (refusing to follow)");
        }
    }
    write_nofollow(&path, &modified)?;
    eprintln!("{green}✓ patched {}{reset}", path.display());

    let patched = format!("patched: {}", path.display());
    crate::tools::record_tool_conversation(
        db,
        config,
        private,
        crate::tools::ToolConversationRecord {
            session_id,
            original_query,
            response_type: "patch_file",
            response: &patched,
            explanation: Some(reason),
            executed: true,
            pending: false,
            audit_risk: None,
        },
    )?;

    Ok(ToolInvocationOutcome::success(format!(
        "Patch applied successfully. Backup of the old file: {}",
        backup.display()
    )))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;

    use crate::test_support::EnvVarGuard;
    use tempfile::NamedTempFile;

    use super::{
        backup_to_trash, execute, expand_tilde, is_root, trash_dir, validate_path,
        validate_path_with_access, write_nofollow,
    };
    use crate::tools::ToolInvocationOutcome;

    fn temp_home_env() -> (tempfile::TempDir, EnvVarGuard, EnvVarGuard, EnvVarGuard) {
        let home = tempfile::tempdir().unwrap();
        let home_guard = EnvVarGuard::set("HOME", home.path());
        let xdg_data_guard = EnvVarGuard::remove("XDG_DATA_HOME");
        let xdg_config_guard = EnvVarGuard::remove("XDG_CONFIG_HOME");
        (home, home_guard, xdg_data_guard, xdg_config_guard)
    }

    #[test]
    fn test_expand_tilde_with_subpath() {
        let result = expand_tilde("~/foo");
        let home = dirs::home_dir().unwrap();
        assert_eq!(result, home.join("foo"));
    }

    #[test]
    fn test_expand_tilde_bare() {
        let result = expand_tilde("~");
        let home = dirs::home_dir().unwrap();
        assert_eq!(result, home);
    }

    #[test]
    fn test_expand_tilde_absolute_path() {
        let result = expand_tilde("/abs/path");
        assert_eq!(result, PathBuf::from("/abs/path"));
    }

    #[test]
    fn test_validate_path_normal() {
        let tmp = std::env::temp_dir().join("nsh_test_patch_validate_ok.txt");
        assert!(validate_path(&tmp).is_ok());
    }

    #[test]
    fn test_validate_path_traversal() {
        let bad = PathBuf::from("/tmp/foo/../bar");
        let err = validate_path(&bad).unwrap_err();
        assert!(
            err.to_string().contains("path traversal"),
            "expected path traversal error, got: {err}"
        );
    }

    #[test]
    fn test_validate_path_blocked_ssh() {
        let home = dirs::home_dir().unwrap();
        let ssh = home.join(".ssh/test_key");
        let err = validate_path(&ssh).unwrap_err();
        assert!(
            err.to_string().contains("blocked"),
            "expected blocked error, got: {err}"
        );
    }

    #[test]
    fn test_validate_path_blocked_nsh() {
        let home = dirs::home_dir().unwrap();
        let nsh = home.join(".nsh/something");
        let err = validate_path(&nsh).unwrap_err();
        assert!(
            err.to_string().contains("blocked"),
            "expected blocked error, got: {err}"
        );
    }

    #[test]
    fn test_is_root_returns_false() {
        assert!(!is_root());
    }

    #[test]
    fn test_trash_dir_contains_trash() {
        let td = trash_dir();
        let s = td.to_string_lossy();
        assert!(
            s.contains("Trash") || s.contains("trash"),
            "expected Trash in path, got: {s}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn test_backup_to_trash() {
        let (_home, _home_guard, _xdg_data_guard, _xdg_config_guard) = temp_home_env();
        let mut tmp = NamedTempFile::new().unwrap();
        writeln!(tmp, "patch backup test").unwrap();

        let backup_path = backup_to_trash(tmp.path()).unwrap();
        assert!(backup_path.exists(), "backup file should exist");
        assert!(
            backup_path.to_string_lossy().contains("nsh_backup"),
            "backup filename should contain nsh_backup"
        );

        let _ = std::fs::remove_file(&backup_path);
    }

    #[test]
    fn test_validate_path_blocked_aws() {
        let home = dirs::home_dir().unwrap();
        let aws = home.join(".aws/credentials");
        let err = validate_path(&aws).unwrap_err();
        assert!(err.to_string().contains("blocked"));
    }

    #[test]
    fn test_validate_path_etc_blocked_non_root() {
        let etc = PathBuf::from("/etc/passwd");
        let err = validate_path(&etc).unwrap_err();
        assert!(err.to_string().contains("/etc"));
    }

    #[test]
    fn test_validate_path_relative_ok() {
        let rel = PathBuf::from("test_file.txt");
        assert!(validate_path(&rel).is_ok());
    }

    #[test]
    fn test_expand_tilde_relative() {
        let result = expand_tilde("relative/path");
        assert_eq!(result, PathBuf::from("relative/path"));
    }

    #[test]
    fn test_write_nofollow_creates_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("test.txt");
        write_nofollow(&path, "hello world").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello world");
    }

    #[test]
    fn test_validate_path_blocked_gnupg() {
        let home = dirs::home_dir().unwrap();
        let gnupg = home.join(".gnupg/pubring.kbx");
        let err = validate_path(&gnupg).unwrap_err();
        assert!(err.to_string().contains("blocked"));
    }

    #[test]
    fn test_validate_path_blocked_gpg() {
        let home = dirs::home_dir().unwrap();
        let gpg = home.join(".gpg/keyring");
        let err = validate_path(&gpg).unwrap_err();
        assert!(err.to_string().contains("blocked"));
    }

    #[test]
    fn test_validate_path_blocked_gcloud() {
        let home = dirs::home_dir().unwrap();
        let gcloud = home.join(".config/gcloud/credentials");
        let err = validate_path(&gcloud).unwrap_err();
        assert!(err.to_string().contains("blocked"));
    }

    #[test]
    fn test_validate_path_blocked_azure() {
        let home = dirs::home_dir().unwrap();
        let azure = home.join(".azure/config");
        let err = validate_path(&azure).unwrap_err();
        assert!(err.to_string().contains("blocked"));
    }

    #[test]
    fn test_validate_path_allow_bypasses_sensitive_dirs() {
        let home = dirs::home_dir().unwrap();
        let ssh = home.join(".ssh/test_key");
        assert!(validate_path_with_access(&ssh, crate::config::SensitiveFileAccess::Allow).is_ok());

        let aws = home.join(".aws/credentials");
        assert!(validate_path_with_access(&aws, crate::config::SensitiveFileAccess::Allow).is_ok());

        let nsh = home.join(".nsh/something");
        assert!(validate_path_with_access(&nsh, crate::config::SensitiveFileAccess::Allow).is_ok());
    }

    #[test]
    fn test_validate_path_directory_target() {
        let dir = tempfile::TempDir::new().unwrap();
        let err = validate_path_with_access(dir.path(), crate::config::SensitiveFileAccess::Block).unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "expected not a regular file error, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_validate_path_symlink_to_sensitive_dir() {
        let home = dirs::home_dir().unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let sensitive = home.join(".ssh");
        if sensitive.exists() {
            let link = dir.path().join("link_dir");
            std::os::unix::fs::symlink(&sensitive, &link).unwrap();
            let target = link.join("test_file");
            let err = validate_path_with_access(&target, crate::config::SensitiveFileAccess::Block).unwrap_err();
            assert!(
                err.to_string().contains("blocked"),
                "expected blocked error through symlink, got: {err}"
            );
        }
    }

    #[test]
    fn test_validate_path_nul_byte() {
        let bad = PathBuf::from("foo\0bar");
        let err = validate_path_with_access(&bad, crate::config::SensitiveFileAccess::Block).unwrap_err();
        assert!(
            err.to_string().contains("NUL"),
            "expected NUL byte error, got: {err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn test_backup_to_trash_name_with_spaces() {
        let (_home, _home_guard, _xdg_data_guard, _xdg_config_guard) = temp_home_env();
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("file with spaces.txt");
        std::fs::write(&path, "content").unwrap();

        let backup_path = backup_to_trash(&path).unwrap();
        assert!(backup_path.exists());
        let name = backup_path.file_name().unwrap().to_string_lossy();
        assert!(name.contains("file with spaces"));
        assert!(name.contains("nsh_backup"));

        let _ = std::fs::remove_file(&backup_path);
    }

    #[test]
    #[serial_test::serial]
    fn test_backup_to_trash_long_name() {
        let (_home, _home_guard, _xdg_data_guard, _xdg_config_guard) = temp_home_env();
        let dir = tempfile::TempDir::new().unwrap();
        let long_name = "a".repeat(200) + ".txt";
        let path = dir.path().join(&long_name);
        std::fs::write(&path, "content").unwrap();

        let backup_path = backup_to_trash(&path).unwrap();
        assert!(backup_path.exists());
        assert!(backup_path.to_string_lossy().contains("nsh_backup"));

        let _ = std::fs::remove_file(&backup_path);
    }

    #[test]
    fn test_write_nofollow_unicode_content() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("unicode.txt");
        let content = "こんにちは世界 🌍 é à ü ñ «»";
        write_nofollow(&path, content).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
    }

    #[test]
    fn test_write_nofollow_empty_string() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("empty.txt");
        write_nofollow(&path, "").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn test_expand_tilde_deeply_nested() {
        let result = expand_tilde("~/a/b/c/d");
        let home = dirs::home_dir().unwrap();
        assert_eq!(result, home.join("a/b/c/d"));
    }

    #[test]
    fn test_validate_path_etc_non_existent_requires_root() {
        let etc = PathBuf::from("/etc/nsh_nonexistent_test_file");
        let err = validate_path_with_access(&etc, crate::config::SensitiveFileAccess::Block).unwrap_err();
        assert!(
            err.to_string().contains("require root"),
            "expected require root error, got: {err}"
        );
    }

    #[test]
    fn test_validate_path_blocked_kube() {
        let home = dirs::home_dir().unwrap();
        let kube = home.join(".kube/config");
        let err = validate_path(&kube).unwrap_err();
        assert!(err.to_string().contains("blocked"));
    }

    #[test]
    fn test_validate_path_blocked_docker() {
        let home = dirs::home_dir().unwrap();
        let docker = home.join(".docker/config.json");
        let err = validate_path(&docker).unwrap_err();
        assert!(err.to_string().contains("blocked"));
    }

    fn test_db() -> crate::db::Db {
        crate::db::Db::open_in_memory().unwrap()
    }

    fn test_config() -> crate::config::Config {
        crate::config::Config::default()
    }

    fn assert_failure_contains(outcome: ToolInvocationOutcome, expected: &str) {
        match outcome {
            ToolInvocationOutcome::Failure(msg) => assert!(
                msg.contains(expected),
                "expected failure containing '{expected}', got: {msg}"
            ),
            ToolInvocationOutcome::Success(msg) => {
                panic!("expected Failure containing '{expected}', got Success: {msg}")
            }
        }
    }

    #[test]
    fn test_execute_redaction_marker_in_search() {
        let input = serde_json::json!({
            "path": "/tmp/test.txt",
            "search": "before [REDACTED:api-key] after",
            "replace": "new text",
        });
        let db = test_db();
        let config = test_config();
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "search text contains redaction markers");
    }

    #[test]
    fn test_execute_redaction_marker_in_replace() {
        let input = serde_json::json!({
            "path": "/tmp/test.txt",
            "search": "normal search",
            "replace": "value [REDACTED:github_pat] here",
        });
        let db = test_db();
        let config = test_config();
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "replacement text contains redaction markers");
    }

    #[test]
    fn test_execute_rejects_the_plain_redaction_marker() {
        let db = test_db();
        let config = test_config();
        let ctx =
            crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
        for (search, replace, expected) in [
            ("DB_[REDACTED]", "x", "search text contains redaction markers"),
            ("x", "DB_[REDACTED]", "replacement text contains redaction markers"),
        ] {
            let input =
                serde_json::json!({"path": "/tmp/test.txt", "search": search, "replace": replace});
            assert_failure_contains(execute(&input, &ctx).unwrap(), expected);
        }
    }

    #[test]
    fn test_execute_empty_path() {
        let input = serde_json::json!({
            "path": "",
            "search": "something",
            "replace": "other",
        });
        let db = test_db();
        let config = test_config();
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "path is required");
    }

    #[test]
    fn test_execute_missing_path_field() {
        let input = serde_json::json!({
            "search": "something",
            "replace": "other",
        });
        let db = test_db();
        let config = test_config();
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "path is required");
    }

    #[test]
    fn test_execute_empty_search() {
        let input = serde_json::json!({
            "path": "/tmp/test.txt",
            "search": "",
            "replace": "other",
        });
        let db = test_db();
        let config = test_config();
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "search is required");
    }

    #[test]
    fn test_execute_path_validation_failure() {
        let input = serde_json::json!({
            "path": "/tmp/foo/../bar",
            "search": "something",
            "replace": "other",
        });
        let db = test_db();
        let config = test_config();
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "path traversal");
    }

    #[test]
    fn test_execute_file_not_found() {
        let input = serde_json::json!({
            "path": "/tmp/nsh_nonexistent_file_for_test_12345.txt",
            "search": "something",
            "replace": "other",
        });
        let db = test_db();
        let config = test_config();
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "cannot read");
    }

    #[test]
    fn test_execute_search_text_not_found() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("test.txt");
        std::fs::write(&path, "hello world").unwrap();

        let input = serde_json::json!({
            "path": path.to_str().unwrap(),
            "search": "nonexistent text",
            "replace": "other",
        });
        let db = test_db();
        let config = test_config();
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "search text not found");
    }

    #[test]
    fn test_execute_redaction_marker_variations() {
        let db = test_db();
        let config = test_config();

        let input = serde_json::json!({
            "path": "/tmp/test.txt",
            "search": "[REDACTED:some_token-123]",
            "replace": "x",
        });
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("q", &db, "s", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "search text contains redaction markers");

        let input = serde_json::json!({
            "path": "/tmp/test.txt",
            "search": "ok",
            "replace": "[REDACTED:A]",
        });
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("q", &db, "s", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "replacement text contains redaction markers");
    }

    #[test]
    #[serial_test::serial]
    fn test_execute_sensitive_path_blocked() {
        let home = dirs::home_dir().unwrap();
        let input = serde_json::json!({
            "path": home.join(".ssh/id_rsa").to_str().unwrap(),
            "search": "something",
            "replace": "other",
        });
        let db = test_db();
        let config = test_config();
        let result = {
            let ctx = crate::tools::ToolInvocationContext::query("query", &db, "sess", false, &config, false);
            execute(&input, &ctx)
        }.unwrap();
        assert_failure_contains(result, "blocked");
    }
}
