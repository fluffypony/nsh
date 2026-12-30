use crate::config::{Config, SensitiveFileAccess};
use crate::redact;
use crate::tools::ToolInvocationOutcome;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn is_shell_operator_token(token: &str) -> bool {
    matches!(
        token,
        "&&" | "||" | "|" | ";" | "&" | ">" | "<" | ">>" | "<<"
    )
}

fn expand_tilde_token(token: &str) -> String {
    if token == "~" {
        return dirs::home_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| token.to_string());
    }

    if let Some(rest) = token.strip_prefix("~/") {
        return dirs::home_dir()
            .map(|p| p.join(rest).to_string_lossy().to_string())
            .unwrap_or_else(|| token.to_string());
    }

    token.to_string()
}

/// The user's setting for sensitive files, if the command names one.
fn sensitive_access(cmd: &str, config: &Config) -> Option<SensitiveFileAccess> {
    let lower = cmd.to_lowercase();
    let sensitive = crate::security::mentions_sensitive_dir(cmd)
        || lower.contains("/id_rsa")
        || lower.contains("/id_ed25519");
    sensitive.then_some(config.tools.sensitive_file_access)
}

/// An allowlisted command runs without a question, unless it names a sensitive file and
/// the user wants to be asked about those.
fn must_ask(cmd: &str, config: &Config) -> bool {
    !config.tools.is_command_allowed(cmd)
        || sensitive_access(cmd, config) == Some(SensitiveFileAccess::Ask)
}

/// `can_ask` is false in the MCP server. Its terminal belongs to the client, so a question would
/// stop the server and take the next line typed there as the answer. `abandoned` is set when
/// nobody waits for the result any more.
pub fn execute_outcome(
    cmd: &str,
    config: &Config,
    can_ask: bool,
    abandoned: &AtomicBool,
) -> anyhow::Result<ToolInvocationOutcome> {
    #[cfg(not(windows))]
    let mut parsed_argv = {
        let trimmed = cmd.trim();
        if trimmed.is_empty() {
            return Ok(ToolInvocationOutcome::failure("DENIED: empty command"));
        }

        let parsed = shell_words::split(trimmed)
            .map_err(|e| anyhow::anyhow!("failed to parse command: {e}"))?;
        if parsed.iter().any(|token| is_shell_operator_token(token)) {
            return Ok(ToolInvocationOutcome::failure(
                "DENIED: run_command does not support shell operators (&&, ||, |, ;, redirects). Use the `command` tool with pending=true instead.",
            ));
        }
        parsed
    };

    if sensitive_access(cmd, config) == Some(SensitiveFileAccess::Block) {
        return Ok(ToolInvocationOutcome::failure(
            "DENIED: command references a sensitive path",
        ));
    }

    let asks = must_ask(cmd, config);
    if asks && (!can_ask || crate::tools::ensure_somebody_can_answer().is_err()) {
        return Ok(ToolInvocationOutcome::failure(
            "DENIED: only commands in tools.run_command_allowlist in config.toml run here. Nobody can be asked to approve this one.",
        ));
    }

    // Guard: reject known-interactive commands that should use the `command` tool
    let padded_cmd = format!(" {} ", cmd.split_whitespace().collect::<Vec<_>>().join(" "));
    let interactive_commands = [
        "sudo",
        "doas",
        "su",
        "brew install",
        "brew upgrade",
        "brew reinstall",
        "apt install",
        "apt-get install",
        "dnf install",
        "yum install",
        "pacman -S",
        "pip install",
        "pip3 install",
        "cargo install",
        "npm install",
        "pnpm install",
        "yarn add",
    ];
    if interactive_commands
        .iter()
        .any(|command| padded_cmd.contains(&format!(" {command} ")))
    {
        return Ok(ToolInvocationOutcome::failure(format!(
            "DENIED: '{}' may require interactive input or shell state. Use the `command` tool with pending=true instead.",
            cmd.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
        )));
    }

    if asks {
        // Assess risk and prompt the user for approval when not allowlisted
        let (risk, reason) = crate::security::assess_command(cmd);
        let th = crate::tui::theme::current_theme();
        let (warning, reset) = (th.warning, th.reset);
        let shown = crate::util::visible(cmd);
        let approved = match risk {
            crate::security::RiskLevel::Dangerous => {
                crate::tools::prompt_tty_yes_confirmation(&format!(
                    "\n  {}⚠ DANGEROUS background command requested:{reset} {}\n  $ {shown}\n  {}Type 'yes' to proceed: {reset}",
                    th.error,
                    reason.unwrap_or(""),
                    th.error,
                ))
            }
            crate::security::RiskLevel::Elevated => {
                crate::tools::prompt_tty_confirmation(&format!(
                    "\n  {warning}⚡ Agent wants to run a background command:{reset}\n  $ {shown}\n  {warning}Allow? [y/N]{reset} "
                ))
            }
            crate::security::RiskLevel::Safe => {
                crate::tools::prompt_tty_confirmation_default_yes(&format!(
                    "\n  {}Agent wants to run:{reset} $ {shown}\n  {warning}Allow? [Y/n]{reset} ",
                    th.dim
                ))
            }
        };
        if !approved.unwrap_or(false) {
            return Ok(ToolInvocationOutcome::failure("DENIED: command not approved"));
        }
    }

    #[cfg(windows)]
    let (stdout_str, stderr_str, exit_code) = {
        let output = Command::new("cmd").args(["/C", cmd]).output()?;
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            output.status.code().unwrap_or(-1),
        )
    };

    #[cfg(not(windows))]
    let (stdout_str, stderr_str, exit_code) = {
        for token in &mut parsed_argv {
            *token = expand_tilde_token(token);
        }

        let (exe, args) = parsed_argv
            .split_first()
            .ok_or_else(|| anyhow::anyhow!("empty command"))?;

        let child = Command::new(exe)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut pumped = crate::tools::process_pump::attach_output_pumps(
            child,
            &config.redaction,
            !crate::json_display::is_on(),
        );

        // The query has a time limit of its own, and asks the user about it
        let limit = Duration::from_secs(config.execution.tool_timeout_seconds.max(30));
        let start = Instant::now();
        let status = loop {
            if let Some(status) = pumped.child.try_wait()? {
                break status;
            }
            let is_late = !can_ask && start.elapsed() >= limit;
            if is_late || abandoned.load(Ordering::Relaxed) {
                pumped.kill_tree();
                return Ok(ToolInvocationOutcome::failure(format!(
                    "Command timed out after {}s and was stopped.",
                    start.elapsed().as_secs()
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        };

        let (stdout_str, stderr_str) = pumped.finish();

        (stdout_str, stderr_str, status.code().unwrap_or(-1))
    };

    let max_chars = 8000;
    let mut result = String::new();
    if !stdout_str.is_empty() {
        let stdout = crate::util::redact_and_keep_ends(&stdout_str, max_chars, &config.redaction);
        result.push_str(&stdout);
    }
    if !stderr_str.is_empty() {
        result.push_str("\n--- stderr ---\n");
        let limit = max_chars / 4;
        let stderr = crate::util::redact_and_keep_ends(&stderr_str, limit, &config.redaction);
        result.push_str(&stderr);
    }
    result.push_str(&format!("\n[exit code: {}]", exit_code));

    Ok(ToolInvocationOutcome::success(redact::redact_secrets(
        &result,
        &config.redaction,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config_with_allowlist(allowlist: Vec<String>) -> Config {
        let mut config = Config::default();
        config.tools.run_command_allowlist = allowlist;
        config
    }

    fn execute_content(cmd: &str, config: &Config) -> String {
        execute_outcome(cmd, config, true, &AtomicBool::new(false)).unwrap().into_content()
    }

    #[test]
    fn test_run_command_denied() {
        let config = test_config_with_allowlist(vec!["echo".into()]);
        let result = execute_content("rm -rf /", &config);
        assert!(result.contains("DENIED"));
    }

    #[test]
    fn test_run_command_allowed() {
        let config = test_config_with_allowlist(vec!["echo".into()]);
        let result = execute_content("echo hello", &config);
        assert!(result.contains("hello"));
        assert!(result.contains("[exit code: 0]"));
    }

    #[test]
    fn only_whole_names_count_as_interactive_programs() {
        let config = test_config_with_allowlist(vec!["echo".into(), "sudo".into()]);
        for cmd in ["echo summary.txt", "echo support.log", "echo sudoku", "echo pip installs"] {
            assert!(execute_content(cmd, &config).contains("[exit code: 0]"), "{cmd}");
        }
        // The last one is not on the list, but a question about it would be useless
        for cmd in ["sudo ls", "echo x  sudo", "echo pip  install x", "npm install x"] {
            assert!(execute_content(cmd, &config).contains("may require interactive"), "{cmd}");
        }
    }

    #[test]
    fn test_run_command_sensitive_path_denied() {
        let config = test_config_with_allowlist(vec!["cat".into()]);
        let result = execute_content("cat ~/.ssh/id_rsa", &config);
        assert!(result.contains("DENIED"));
        assert!(result.contains("sensitive path"));
    }

    #[test]
    fn test_run_command_follows_the_sensitive_file_setting() {
        let home = tempfile::tempdir().unwrap();
        let key = home.path().join(".ssh/id_rsa");
        std::fs::create_dir(home.path().join(".ssh")).unwrap();
        std::fs::write(&key, "a line of the key").unwrap();
        let mut config = test_config_with_allowlist(vec!["cat".into()]);
        let cmd = format!("cat {}", key.display());

        assert!(execute_content(&cmd, &config).contains("DENIED: command references a sensitive"));
        config.tools.sensitive_file_access = SensitiveFileAccess::Ask;
        assert!(must_ask(&cmd, &config));
        assert!(!must_ask("cat README.md", &config));
        config.tools.sensitive_file_access = SensitiveFileAccess::Allow;
        assert!(!must_ask(&cmd, &config));
        assert!(execute_content(&cmd, &config).contains("a line of the key"));
    }

    #[cfg(unix)]
    #[test]
    fn the_end_of_a_long_output_is_in_the_result() {
        let config = test_config_with_allowlist(vec!["seq".into()]);
        let result = execute_content("seq 1 5000", &config);
        assert!(result.starts_with("1\n2\n") && result.len() < 8100, "{result}");
        assert!(result.ends_with("\n4999\n5000\n\n[exit code: 0]"), "{result}");
    }

    #[test]
    fn test_run_command_with_stderr() {
        let config = test_config_with_allowlist(vec!["ls".into()]);
        let result = execute_content("ls /nonexistent_path_xyz_12345", &config);
        assert!(result.contains("--- stderr ---"));
    }

    #[test]
    fn test_run_command_shell_operators_denied() {
        let config = test_config_with_allowlist(vec!["*".into()]);
        let result = execute_content("mkdir -p ~/tmp/nsh-test && echo ok", &config);
        assert!(result.contains("DENIED"));
        assert!(result.contains("does not support shell operators"));
    }
}
