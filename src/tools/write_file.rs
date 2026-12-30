use crate::tools::ToolInvocationOutcome;
use crate::tools::runtime::invocation::ToolInvocationContext;
#[cfg(test)]
use std::io::Write;
use std::path::{Path, PathBuf};

pub(crate) fn trash_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir().unwrap().join(".Trash")
    }
    #[cfg(not(target_os = "macos"))]
    {
        #[cfg(target_os = "windows")]
        {
            return dirs::data_local_dir().unwrap().join("nsh").join("trash");
        }
        dirs::data_dir()
            .unwrap_or_else(|| dirs::home_dir().unwrap().join(".local/share"))
            .join("Trash/files")
    }
}

fn is_root() -> bool {
    #[cfg(windows)]
    {
        return false;
    }
    // SAFETY: geteuid is a read-only syscall with no preconditions.
    unsafe { libc::geteuid() == 0 }
}

pub(crate) fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        dirs::home_dir().unwrap().join(rest)
    } else if p == "~" {
        dirs::home_dir().unwrap()
    } else {
        PathBuf::from(p)
    }
}

#[cfg(test)]
fn validate_path(path: &Path) -> anyhow::Result<()> {
    validate_path_with_access(path, crate::config::SensitiveFileAccess::Block)
}

pub(crate) fn validate_path_with_access(
    path: &Path,
    sensitive_file_access: crate::config::SensitiveFileAccess,
) -> anyhow::Result<()> {
    validate_path_asking(path, sensitive_file_access, crate::tools::prompt_tty_confirmation)
}

fn validate_path_asking(
    path: &Path,
    sensitive_file_access: crate::config::SensitiveFileAccess,
    confirm: impl Fn(&str) -> std::io::Result<bool>,
) -> anyhow::Result<()> {
    let s = path.to_string_lossy();

    if s.as_bytes().contains(&0) {
        anyhow::bail!("path contains NUL byte");
    }

    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        anyhow::bail!("path traversal (..) not allowed");
    }

    let home = dirs::home_dir().unwrap();
    // Note: TOCTOU race between validation and open is acknowledged but
    // impractical to fix without openat-style path resolution, and is
    // also impractical to abuse or attack.
    let canonical_target = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let real_target = resolve_folder_links(&canonical_target)?;

    let sensitive_dirs = crate::security::sensitive_dirs_write(&home);
    let sensitive_dir = |path: &Path| {
        sensitive_dirs.iter().find(|dir| {
            path.starts_with(dir) || real_folder(dir).is_ok_and(|real| path.starts_with(real))
        })
    };
    let named_dir = sensitive_dir(&canonical_target);
    if sensitive_file_access != crate::config::SensitiveFileAccess::Allow
        && (named_dir.is_some() || sensitive_dir(&real_target).is_some())
    {
        let approved = sensitive_file_access == crate::config::SensitiveFileAccess::Ask && {
            // A yes allows the write to the real path, so the question has to show it
            let real_path = if real_target == canonical_target {
                String::new()
            } else {
                format!("\n  Its real path is {real_target:?}")
            };
            confirm(&format!(
                "\x1b[1;33m⚠ {canonical_target:?} is in a sensitive directory{real_path}\n\
                 Allow write? [y/N]\x1b[0m "
            ))
            .unwrap_or(false)
        };
        if !approved {
            match named_dir {
                Some(dir) => anyhow::bail!("writes to {} are blocked", dir.display()),
                None => anyhow::bail!(
                    "path resolves to a blocked sensitive directory: {}",
                    real_target.display()
                ),
            }
        }
    }
    if canonical_target.starts_with("/etc") && !is_root() {
        anyhow::bail!("writes to /etc/ require root");
    }

    if path.exists() {
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() {
            anyhow::bail!("target exists but is not a regular file");
        }
    }

    if real_target.starts_with("/etc") && !is_root() {
        anyhow::bail!("symlink resolves to /etc/ (requires root)");
    }

    Ok(())
}

/// Where a write to `target` goes once the links among its folders are followed.
fn resolve_folder_links(target: &Path) -> std::io::Result<PathBuf> {
    match (target.parent(), target.file_name()) {
        (Some(folder), Some(name)) => Ok(real_folder(folder)?.join(name)),
        _ => Ok(target.to_path_buf()),
    }
}

/// Follows the links in the path of a folder. The folder need not exist.
fn real_folder(folder: &Path) -> std::io::Result<PathBuf> {
    let Some(existing) = folder.ancestors().find(|folder| folder.exists()) else {
        return Ok(folder.to_path_buf());
    };
    let rest = folder.strip_prefix(existing).unwrap_or(folder);
    Ok(existing.canonicalize()?.join(rest))
}

pub(crate) fn backup_to_trash(path: &Path) -> anyhow::Result<PathBuf> {
    let trash = trash_dir();
    std::fs::create_dir_all(&trash)?;

    let filename = path.file_name().unwrap_or_default().to_string_lossy();
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    let backup_name = format!("{filename}.{stamp}.nsh_backup");
    let dest = trash.join(&backup_name);

    std::fs::copy(path, &dest)?;
    Ok(dest)
}

pub(crate) fn print_diff(old: &str, new: &str) {
    eprint!("{}", diff_text(old, new));
}

/// The changed lines with three lines around them, and how much of a long diff is left out.
fn diff_text(old: &str, new: &str) -> String {
    const MAX_LINES: usize = 100;

    // TextDiff::from_lines would also split at a lone carriage return and hide it.
    let old: Vec<&str> = old.split_inclusive('\n').collect();
    let new: Vec<&str> = new.split_inclusive('\n').collect();
    let diff = similar::TextDiff::from_slices(&old, &new);
    let mut lines = Vec::new();
    for (i, group) in diff.grouped_ops(3).iter().enumerate() {
        if i > 0 {
            lines.push("  ...".to_string());
        }
        for change in group.iter().flat_map(|op| diff.iter_changes(op)) {
            let (color, sign) = match change.tag() {
                similar::ChangeTag::Delete => ("\x1b[31m", "- "),
                similar::ChangeTag::Insert => ("\x1b[32m", "+ "),
                similar::ChangeTag::Equal => ("\x1b[0m", "  "),
            };
            let line = change.value().trim_end_matches(['\r', '\n']);
            lines.push(format!("{color}{sign}{}\x1b[0m", crate::util::visible(line)));
        }
    }
    let left_out = lines.len().saturating_sub(MAX_LINES);
    lines.truncate(MAX_LINES);
    if left_out > 0 {
        lines.push(format!("  ... ({left_out} more lines)"));
    }
    lines.iter().map(|line| format!("{line}\n")).collect()
}

fn print_preview(content: &str) {
    let green = "\x1b[32m";
    let reset = "\x1b[0m";

    for (i, line) in content.lines().enumerate() {
        if i >= 50 {
            let total = content.lines().count();
            eprintln!("  ... ({} more lines)", total - 50);
            break;
        }
        eprintln!("{green}+ {}{reset}", crate::util::visible(line));
    }
}

#[cfg(unix)]
pub(crate) fn write_nofollow(path: &Path, content: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(content.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn write_nofollow(path: &Path, content: &str) -> anyhow::Result<()> {
    std::fs::write(path, content)?;
    Ok(())
}

pub fn execute(
    input: &serde_json::Value,
    ctx: &ToolInvocationContext,
) -> anyhow::Result<ToolInvocationOutcome> {
    execute_asking(input, ctx, crate::tools::prompt_tty_confirmation)
}

fn execute_asking(
    input: &serde_json::Value,
    ctx: &ToolInvocationContext,
    confirm: impl Fn(&str) -> std::io::Result<bool>,
) -> anyhow::Result<ToolInvocationOutcome> {
    let (db, session_id) = ctx.conversation_state()?;
    let config = ctx.config;
    let force_autorun = ctx.force_autorun;
    let private = ctx.private;
    let original_query = ctx.original_query;
    let raw_path = input["path"].as_str().unwrap_or("");
    let content = input["content"].as_str().unwrap_or("");

    if let Some(marker) = crate::redact::find_marker(content, &config.redaction) {
        anyhow::bail!(
            "write_file: content contains redaction markers ({marker}). \
             Cannot write redacted content to disk. Identify the actual values needed."
        );
    }

    let reason = input["reason"].as_str().unwrap_or("");

    if raw_path.is_empty() {
        anyhow::bail!("write_file: path is required");
    }

    let path = expand_tilde(raw_path);
    validate_path_asking(&path, config.tools.sensitive_file_access, &confirm)?;

    let cyan_italic = "\x1b[3;36m";
    let bold = "\x1b[1m";
    let reset = "\x1b[0m";

    if !reason.is_empty() {
        eprintln!("{cyan_italic}{}{reset}", crate::util::visible(reason));
    }

    eprintln!("{bold}File:{reset} {}", crate::util::visible_line(path.display()));
    eprintln!();

    let existing = if path.exists() {
        Some(String::from_utf8_lossy(&std::fs::read(&path)?).into_owned())
    } else {
        None
    };

    if let Some(ref old) = existing {
        eprintln!("{bold}Diff:{reset}");
        print_diff(old, content);
    } else {
        eprintln!("{bold}New file:{reset}");
        print_preview(content);
    }

    eprintln!();
    let auto_approve = force_autorun && config.tools.sensitive_file_access != "block";
    if auto_approve {
        eprintln!("\x1b[2m(auto-approved in autorun mode)\x1b[0m");
    } else {
        if !confirm("Write this file? [y/N] ")? {
            eprintln!("Aborted.");
            return Ok(ToolInvocationOutcome::failure("Write declined by user."));
        }
    }

    let mut outcome = "File written successfully.".to_string();
    if existing.is_some() {
        let backup = backup_to_trash(&path)?;
        eprintln!("  Backup: {}", backup.display());
        outcome.push_str(&format!(" Backup of the old file: {}", backup.display()));
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    if path.exists() {
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            anyhow::bail!("target is a symlink (refusing to follow)");
        }
    }
    write_nofollow(&path, content)?;
    eprintln!("  Written: {}", path.display());

    let written_path = path.to_string_lossy().into_owned();
    crate::tools::record_tool_conversation(
        db,
        config,
        private,
        crate::tools::ToolConversationRecord {
            session_id,
            original_query,
            response_type: "write_file",
            response: &written_path,
            explanation: Some(reason),
            executed: true,
            pending: false,
            audit_risk: None,
        },
    )?;

    Ok(ToolInvocationOutcome::success(outcome))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::EnvVarGuard;
    use tempfile::NamedTempFile;

    #[test]
    fn the_diff_shows_the_change_and_not_the_start_of_the_file() {
        let old: String = (1..=300).map(|i| format!("line {i}\n")).collect();
        let new = old.replace("line 200\n", "line 200\r\u{1b}[2Kls\n");

        let diff = diff_text(&old, &new);

        assert_eq!(diff.lines().count(), 8, "{diff}");
        assert!(diff.contains("- line 200\x1b[0m\n"), "{diff}");
        assert!(diff.contains(r"+ line 200\u{d}\u{1b}[2Kls"), "{diff}");
        assert!(!diff.contains("line 196"), "{diff}");
    }

    #[test]
    fn a_long_diff_says_how_much_it_leaves_out() {
        let new: String = (1..=130).map(|i| format!("line {i}\n")).collect();
        let diff = diff_text("", &new);
        assert_eq!(diff.lines().count(), 101);
        assert!(diff.ends_with("  ... (30 more lines)\n"), "{diff}");
    }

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
        let tmp = std::env::temp_dir().join("nsh_test_validate_ok.txt");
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
    fn test_print_diff_no_panic() {
        print_diff("", "");
        print_diff("hello\nworld", "hello\nrust");
        print_diff("a", "");
        print_diff("", "b");
        let long = "line\n".repeat(200);
        print_diff(&long, &long);
    }

    #[test]
    fn test_print_preview_no_panic() {
        print_preview("");
        print_preview("single line");
        let long = "line\n".repeat(100);
        print_preview(&long);
    }

    #[test]
    #[serial_test::serial]
    fn test_backup_to_trash() {
        let (_home, _home_guard, _xdg_data_guard, _xdg_config_guard) = temp_home_env();
        let mut tmp = NamedTempFile::new().unwrap();
        writeln!(tmp, "backup test content").unwrap();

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
    fn test_write_nofollow_overwrites_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("test.txt");
        std::fs::write(&path, "old").unwrap();
        write_nofollow(&path, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
    }

    #[test]
    fn test_print_diff_identical() {
        print_diff("same\nlines", "same\nlines");
    }

    #[test]
    fn test_print_diff_different_lengths() {
        print_diff("a\nb\nc", "a\nb");
        print_diff("a\nb", "a\nb\nc");
    }

    #[test]
    fn test_print_diff_identical_multiline() {
        let content = "line1\nline2\nline3\nline4\nline5";
        print_diff(content, content);
    }

    #[test]
    fn test_print_diff_empty_old_nonempty_new() {
        print_diff("", "new line1\nnew line2\nnew line3");
    }

    #[test]
    fn test_print_diff_nonempty_old_empty_new() {
        print_diff("old line1\nold line2\nold line3", "");
    }

    #[test]
    fn test_print_diff_exactly_100_lines() {
        let content = (1..=100)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        print_diff(&content, &content);
    }

    #[test]
    fn test_print_diff_truncation_over_100_lines() {
        let old = (1..=101)
            .map(|i| format!("old {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let new = (1..=101)
            .map(|i| format!("new {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        print_diff(&old, &new);
    }

    #[test]
    fn test_print_preview_exactly_50_lines() {
        let content = (1..=50)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        print_preview(&content);
    }

    #[test]
    fn test_print_preview_51_lines_truncates() {
        let content = (1..=51)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        print_preview(&content);
    }

    #[test]
    fn test_validate_path_allow_sensitive() {
        let home = dirs::home_dir().unwrap();
        let ssh = home.join(".ssh/test_key");
        assert!(validate_path_with_access(&ssh, crate::config::SensitiveFileAccess::Allow).is_ok());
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
    fn test_validate_path_directory_target() {
        let dir = tempfile::TempDir::new().unwrap();
        let err = validate_path_with_access(dir.path(), crate::config::SensitiveFileAccess::Block).unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "expected not a regular file error, got: {err}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn test_backup_to_trash_filename_format() {
        let (_home, _home_guard, _xdg_data_guard, _xdg_config_guard) = temp_home_env();
        let mut tmp = NamedTempFile::new().unwrap();
        writeln!(tmp, "content").unwrap();

        let backup_path = backup_to_trash(tmp.path()).unwrap();
        let name = backup_path.file_name().unwrap().to_string_lossy();
        assert!(
            name.contains("nsh_backup"),
            "should contain nsh_backup: {name}"
        );
        assert!(
            regex::Regex::new(r"\d{8}_\d{6}").unwrap().is_match(&name),
            "should contain timestamp YYYYMMDD_HHMMSS: {name}"
        );

        let _ = std::fs::remove_file(&backup_path);
    }

    #[test]
    fn test_write_nofollow_empty_content() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("empty.txt");
        write_nofollow(&path, "").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn test_write_nofollow_unicode_content() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("unicode.txt");
        let content = "こんにちは世界 🌍 é à ü ñ";
        write_nofollow(&path, content).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
    }

    #[test]
    fn test_expand_tilde_nested_path() {
        let result = expand_tilde("~/a/b/c");
        let home = dirs::home_dir().unwrap();
        assert_eq!(result, home.join("a/b/c"));
    }

    #[test]
    fn test_print_diff_100_lines_boundary_no_truncation() {
        let content = (1..=100)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let modified = (1..=100)
            .map(|i| format!("mod {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        print_diff(&content, &modified);
    }

    #[test]
    fn test_print_diff_101_lines_boundary_truncation() {
        let old = (1..=101)
            .map(|i| format!("old {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let new = (1..=101)
            .map(|i| format!("new {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        print_diff(&old, &new);
    }

    #[test]
    fn test_print_preview_50_lines_boundary_no_truncation() {
        let content = (1..=50)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        print_preview(&content);
    }

    #[test]
    fn test_print_preview_unicode() {
        let content = "日本語テスト\nこんにちは\n🌍🌎🌏\néàüñ\n«test»";
        print_preview(content);
    }

    #[test]
    fn test_validate_path_allow_bypasses_all_sensitive_dirs() {
        let home = dirs::home_dir().unwrap();
        let ssh = home.join(".ssh/test_key");
        assert!(validate_path_with_access(&ssh, crate::config::SensitiveFileAccess::Allow).is_ok());

        let gnupg = home.join(".gnupg/keyring");
        assert!(validate_path_with_access(&gnupg, crate::config::SensitiveFileAccess::Allow).is_ok());

        let docker = home.join(".docker/config.json");
        assert!(validate_path_with_access(&docker, crate::config::SensitiveFileAccess::Allow).is_ok());
    }

    #[test]
    fn test_write_nofollow_unicode() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("unicode.txt");
        let content = "日本語 中文 한국어 🎉🎊 àèìòù";
        write_nofollow(&path, content).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
    }

    #[test]
    fn test_write_nofollow_empty() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("empty.txt");
        write_nofollow(&path, "").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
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
    #[serial_test::serial]
    fn test_backup_to_trash_special_chars_in_name() {
        let (_home, _home_guard, _xdg_data_guard, _xdg_config_guard) = temp_home_env();
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("file (1) [test] & stuff.txt");
        std::fs::write(&path, "special content").unwrap();

        let backup_path = backup_to_trash(&path).unwrap();
        assert!(backup_path.exists());
        let name = backup_path.file_name().unwrap().to_string_lossy();
        assert!(name.contains("nsh_backup"));
        assert!(name.contains("file (1) [test] & stuff"));

        let _ = std::fs::remove_file(&backup_path);
    }

    fn test_db() -> crate::db::Db {
        crate::db::Db::open_in_memory().unwrap()
    }

    fn test_config() -> crate::config::Config {
        crate::config::Config::default()
    }

    #[test]
    fn test_execute_rejects_redaction_markers() {
        let db = test_db();
        let config = test_config();
        let ctx = ToolInvocationContext::query("test query", &db, "sess1", false, &config, false);
        let input = serde_json::json!({
            "path": "/tmp/nsh_test_redact.txt",
            "content": "secret = [REDACTED:api-key]",
        });
        let err = execute(&input, &ctx).unwrap_err();
        assert!(
            err.to_string().contains("redaction markers"),
            "expected redaction markers error, got: {err}"
        );
    }

    #[test]
    fn test_execute_rejects_redaction_marker_variants() {
        let db = test_db();
        let config = test_config();
        let ctx = ToolInvocationContext::query("q", &db, "s", false, &config, false);
        for marker in &[
            "[REDACTED:token]",
            "[REDACTED:github-pat]",
            "[REDACTED:my_secret_123]",
            "[REDACTED]",
        ] {
            let input = serde_json::json!({
                "path": "/tmp/nsh_test_redact2.txt",
                "content": format!("value = {marker}"),
            });
            let err = execute(&input, &ctx).unwrap_err();
            assert!(
                err.to_string().contains("redaction markers"),
                "marker {marker} should be rejected, got: {err}"
            );
        }
    }

    #[test]
    fn test_execute_rejects_the_configured_replacement() {
        let db = test_db();
        let mut config = test_config();
        config.redaction.replacement = "<hidden>".into();
        let ctx = ToolInvocationContext::query("q", &db, "s", false, &config, false);
        let input = serde_json::json!({
            "path": "/tmp/nsh_test_redact3.txt",
            "content": "DB_<hidden>\nPORT=8080\n",
        });
        let err = execute(&input, &ctx).unwrap_err();
        assert!(err.to_string().contains("(<hidden>)"), "{err}");
    }

    #[test]
    #[serial_test::serial]
    fn test_execute_writes_only_after_a_yes() {
        let (home, _home_guard, _xdg_data_guard, _xdg_config_guard) = temp_home_env();
        let path = home.path().join("notes.txt");
        std::fs::write(&path, "original").unwrap();
        let db = test_db();
        let config = test_config();
        let ctx = ToolInvocationContext::query("q", &db, "s", false, &config, false);
        let input = serde_json::json!({ "path": path.to_string_lossy(), "content": "new" });

        let declined = execute_asking(&input, &ctx, |_| Ok(false)).unwrap();
        assert_eq!(declined.into_parts(), ("Write declined by user.".to_string(), true));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");

        let (outcome, is_error) = execute_asking(&input, &ctx, |_| Ok(true)).unwrap().into_parts();
        assert!(!is_error);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
        // The model can undo it
        let backup = outcome.split_once("Backup of the old file: ").unwrap().1;
        assert_eq!(std::fs::read_to_string(backup).unwrap(), "original");
    }

    #[test]
    #[serial_test::serial]
    fn test_ask_mode_writes_to_a_sensitive_folder_only_after_a_yes() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let _home_guard = EnvVarGuard::set("HOME", &home);
        let file = home.join(".aws/config");
        std::fs::create_dir(home.join(".aws")).unwrap();
        let db = test_db();
        let mut config = test_config();
        config.tools.sensitive_file_access = crate::config::SensitiveFileAccess::Ask;
        let ctx = ToolInvocationContext::query("q", &db, "s", false, &config, false);
        let input = serde_json::json!({ "path": "~/.aws/config", "content": "region = x" });

        let questions = std::cell::Cell::new(0);
        let declined = execute_asking(&input, &ctx, |_| {
            questions.set(questions.get() + 1);
            Ok(false)
        });
        assert!(declined.unwrap_err().to_string().contains("are blocked"));
        assert_eq!(questions.get(), 1);
        assert!(!file.exists());

        let written = execute_asking(&input, &ctx, |_| Ok(true)).unwrap();
        assert_eq!(written.into_parts(), ("File written successfully.".to_string(), false));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "region = x");
    }

    /// The question about `path` in ask mode, and whether a yes allows the write.
    #[cfg(unix)]
    fn ask_about(path: &Path) -> (String, anyhow::Result<()>) {
        let question = std::cell::RefCell::new(String::new());
        let access = crate::config::SensitiveFileAccess::Ask;
        let result = validate_path_asking(path, access, |text| {
            question.borrow_mut().push_str(text);
            Ok(true)
        });
        (question.into_inner(), result)
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn test_the_sensitive_question_shows_where_the_write_goes() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let _home_guard = EnvVarGuard::set("HOME", &home);
        std::fs::create_dir(home.join(".ssh")).unwrap();
        std::fs::create_dir(home.join("dotfiles")).unwrap();
        for (link, target) in [("link", ".ssh"), (".aws", ".ssh"), (".kube", "dotfiles")] {
            std::os::unix::fs::symlink(home.join(target), home.join(link)).unwrap();
        }

        for (named, real) in [
            ("link/new/config", ".ssh/new/config"),
            (".aws/config", ".ssh/config"),
            (".kube/config", "dotfiles/config"),
        ] {
            let (question, result) = ask_about(&home.join(named));
            assert!(result.is_ok(), "{named}: {result:?}");
            for path in [named, real] {
                assert!(question.contains(home.join(path).to_str().unwrap()), "{question}");
            }
        }

        // The home folder can be a link too
        let linked_home = tempfile::tempdir().unwrap();
        let linked_home = linked_home.path().join("home");
        std::os::unix::fs::symlink(&home, &linked_home).unwrap();
        {
            let _home_guard = EnvVarGuard::set("HOME", &linked_home);
            for folder in [&home, &linked_home] {
                assert_ne!(ask_about(&folder.join(".gnupg/new")).0, "", "{folder:?}");
            }
        }

        // The usual case has no second path, and a path cannot hide a part of itself
        let (question, _) = ask_about(&home.join(".ssh/a\r\u{1b}[2Kb"));
        assert!(question.contains(r"/.ssh/a\r\u{1b}[2Kb"), "{question:?}");
        assert_eq!(question.matches("/.ssh/").count(), 1, "{question:?}");

        // Nothing changes for other files, and block mode never asks
        assert_eq!(ask_about(&home.join("other/x")).0, "");
        for named in ["link/config", ".aws/config", ".kube/config", "dotfiles/config"] {
            let error = validate_path(&home.join(named)).unwrap_err().to_string();
            assert!(error.contains("blocked"), "{named}: {error}");
        }
    }

    #[test]
    fn test_execute_rejects_empty_path() {
        let db = test_db();
        let config = test_config();
        let ctx = ToolInvocationContext::query("test query", &db, "sess1", false, &config, false);
        let input = serde_json::json!({
            "path": "",
            "content": "hello",
        });
        let err = execute(&input, &ctx).unwrap_err();
        assert!(
            err.to_string().contains("path is required"),
            "expected 'path is required' error, got: {err}"
        );
    }

    #[test]
    fn test_execute_rejects_missing_path() {
        let db = test_db();
        let config = test_config();
        let ctx = ToolInvocationContext::query("test query", &db, "sess1", false, &config, false);
        let input = serde_json::json!({
            "content": "hello",
        });
        let err = execute(&input, &ctx).unwrap_err();
        assert!(
            err.to_string().contains("path is required"),
            "expected 'path is required' error, got: {err}"
        );
    }

    #[test]
    fn test_execute_rejects_sensitive_path() {
        let db = test_db();
        let config = test_config();
        let ctx = ToolInvocationContext::query("test query", &db, "sess1", false, &config, false);
        let home = dirs::home_dir().unwrap();
        let ssh_path = home.join(".ssh/test_key_file");
        let input = serde_json::json!({
            "path": ssh_path.to_string_lossy(),
            "content": "key data",
        });
        let err = execute(&input, &ctx).unwrap_err();
        assert!(
            err.to_string().contains("blocked"),
            "expected blocked error for sensitive path, got: {err}"
        );
    }

    #[test]
    fn test_execute_rejects_path_traversal() {
        let db = test_db();
        let config = test_config();
        let ctx = ToolInvocationContext::query("test query", &db, "sess1", false, &config, false);
        let input = serde_json::json!({
            "path": "/tmp/foo/../bar",
            "content": "data",
        });
        let err = execute(&input, &ctx).unwrap_err();
        assert!(
            err.to_string().contains("path traversal"),
            "expected path traversal error, got: {err}"
        );
    }

    #[test]
    fn test_print_diff_both_empty() {
        print_diff("", "");
    }

    #[test]
    fn test_print_preview_empty_content() {
        print_preview("");
    }

    #[test]
    fn test_print_preview_single_line() {
        print_preview("only one line");
    }
}
