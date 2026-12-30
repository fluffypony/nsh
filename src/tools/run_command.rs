use crate::config::{Config, SensitiveFileAccess};
use crate::redact;
use crate::tools::ToolInvocationOutcome;
use std::process::{Command, Stdio};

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
/// stop the server and take the next line typed there as the answer.
pub fn execute_outcome(
    cmd: &str,
    config: &Config,
    can_ask: bool,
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

    if must_ask(cmd, config) {
        if !can_ask {
            return Ok(ToolInvocationOutcome::failure(
                "DENIED: only commands in tools.run_command_allowlist in config.toml run here. Nobody can be asked to approve this one.",
            ));
        }
        // Assess risk and prompt the user for approval when not allowlisted
        let (risk, reason) = crate::security::assess_command(cmd);
        match risk {
            crate::security::RiskLevel::Dangerous => {
                let th = crate::tui::theme::current_theme();
                eprintln!(
                    "\n  {}⚠ DANGEROUS background command requested:{} {}",
                    th.error,
                    th.reset,
                    reason.unwrap_or("")
                );
                eprintln!("  $ {}", crate::util::visible(cmd));
                eprint!("  {}Type 'yes' to proceed: {}", th.error, th.reset);
                let _ = std::io::Write::flush(&mut std::io::stderr());
                if !crate::tools::read_tty_yes_confirmation() {
                    return Ok(ToolInvocationOutcome::failure(
                        "DENIED: dangerous command not approved",
                    ));
                }
            }
            crate::security::RiskLevel::Elevated => {
                let th = crate::tui::theme::current_theme();
                eprintln!(
                    "\n  {}⚡ Agent wants to run a background command:{}",
                    th.warning, th.reset
                );
                eprintln!("  $ {}", crate::util::visible(cmd));
                eprint!("  {}Allow? [y/N]{} ", th.warning, th.reset);
                let _ = std::io::Write::flush(&mut std::io::stderr());
                if !crate::tools::read_tty_confirmation() {
                    return Ok(ToolInvocationOutcome::failure(
                        "DENIED: command not approved",
                    ));
                }
            }
            crate::security::RiskLevel::Safe => {
                let th = crate::tui::theme::current_theme();
                eprintln!(
                    "\n  {}Agent wants to run:{} $ {}",
                    th.dim,
                    th.reset,
                    crate::util::visible(cmd)
                );
                eprint!("  {}Allow? [Y/n]{} ", th.warning, th.reset);
                let _ = std::io::Write::flush(&mut std::io::stderr());
                if !crate::tools::read_tty_confirmation_default_yes() {
                    return Ok(ToolInvocationOutcome::failure(
                        "DENIED: command not approved",
                    ));
                }
            }
        }
    }

    // Guard: reject known-interactive commands that should use the `command` tool
    let lower_cmd = cmd.to_lowercase();
    let interactive_prefixes = [
        "sudo ",
        "doas ",
        "su ",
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
    if interactive_prefixes
        .iter()
        .any(|p| lower_cmd.starts_with(p) || lower_cmd.contains(&format!(" {}", p.trim())))
    {
        return Ok(ToolInvocationOutcome::failure(format!(
            "DENIED: '{}' may require interactive input or shell state. Use the `command` tool with pending=true instead.",
            cmd.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
        )));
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

        let timeout_secs = config.execution.tool_timeout_seconds.max(30);
        let mut start = std::time::Instant::now();
        let status = loop {
            match pumped.child.try_wait()? {
                Some(status) => break status,
                None => {
                    if start.elapsed().as_secs() >= timeout_secs {
                        if !can_ask {
                            let _ = pumped.child.kill();
                            let _ = pumped.child.wait();
                            return Ok(ToolInvocationOutcome::failure(format!(
                                "Command timed out after {timeout_secs}s and was stopped."
                            )));
                        }
                        eprint!(
                            "\x1b[1;33mCommand running > {}s. Continue waiting? [Y/n]\x1b[0m ",
                            timeout_secs
                        );
                        let _ = std::io::Write::flush(&mut std::io::stderr());
                        if !crate::tools::read_tty_confirmation_default_yes() {
                            let _ = pumped.child.kill();
                            let _ = pumped.child.wait();
                            return Ok(ToolInvocationOutcome::failure(format!(
                                "Command timed out after {}s. User cancelled.",
                                timeout_secs
                            )));
                        } else {
                            start = std::time::Instant::now();
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        };

        let (stdout_str, stderr_str) = pumped.finish();

        (stdout_str, stderr_str, status.code().unwrap_or(-1))
    };

    let max_chars = 8000;
    let mut result = String::new();
    if !stdout_str.is_empty() {
        result.push_str(&crate::util::truncate(&stdout_str, max_chars));
    }
    if !stderr_str.is_empty() {
        result.push_str("\n--- stderr ---\n");
        result.push_str(&crate::util::truncate(&stderr_str, max_chars / 4));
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
        execute_outcome(cmd, config, true).unwrap().into_content()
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
