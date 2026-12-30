use crate::cli::ConfigAction;

pub(super) fn handle_config_command(action: Option<ConfigAction>) -> anyhow::Result<()> {
    match action {
        Some(ConfigAction::Path) | None => {
            println!("{}", crate::config::Config::path().display());
        }
        Some(ConfigAction::Show { raw }) => {
            let path = crate::config::Config::path();
            if path.exists() {
                let content = std::fs::read_to_string(&path)?;
                if raw {
                    print!("{content}");
                } else {
                    print!("{}", redacted_config(&content)?);
                }
            } else {
                eprintln!("No config file found at {}", path.display());
                eprintln!("Run with defaults or create one.");
            }
        }
        Some(ConfigAction::Edit) => {
            let editor = std::env::var("EDITOR").unwrap_or_else(|_| "vi".into());
            let path = crate::config::Config::path();
            let dir = path.parent().unwrap();
            std::fs::create_dir_all(dir)?;
            // EDITOR can hold arguments, such as `code --wait`.
            #[cfg(unix)]
            let status = std::process::Command::new("sh")
                .args(["-c", &format!("{editor} \"$@\""), &editor])
                .arg(&path)
                .status()?;
            #[cfg(not(unix))]
            let status = std::process::Command::new(&editor).arg(&path).status()?;
            anyhow::ensure!(status.success(), "{editor} ended with {status}");
            crate::config::Config::load()?;
        }
    }
    Ok(())
}

fn redacted_config(content: &str) -> anyhow::Result<String> {
    let mut value: toml::Value = crate::config::parse_config_text(content)
        .map_err(|e| anyhow::anyhow!("{e}\nUse --raw to see the file, with its keys, as it is."))?;
    redact_config_keys(&mut value);
    Ok(toml::to_string_pretty(&value)?)
}

fn redact_config_keys(value: &mut toml::Value) {
    match value {
        toml::Value::Table(table) => {
            for (key, child) in table.iter_mut() {
                match key.as_str() {
                    // MCP headers and environment variables often hold tokens too.
                    "api_key" | "bearer_token" | "headers" | "env" => mask_strings(child),
                    _ => redact_config_keys(child),
                }
            }
        }
        toml::Value::Array(array) => array.iter_mut().for_each(redact_config_keys),
        _ => {}
    }
}

fn mask_strings(value: &mut toml::Value) {
    match value {
        toml::Value::String(string) => {
            let chars: Vec<char> = string.chars().collect();
            *string = if chars.len() >= 20 {
                let prefix: String = chars[..4].iter().collect();
                let suffix: String = chars[chars.len() - 4..].iter().collect();
                format!("{prefix}...{suffix}")
            } else {
                "****".into()
            };
        }
        toml::Value::Table(table) => table.iter_mut().for_each(|(_, child)| mask_strings(child)),
        toml::Value::Array(array) => array.iter_mut().for_each(mask_strings),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shown_config_hides_every_kind_of_secret() {
        let shown = redacted_config(
            r#"
[provider]
default = "openrouter"

[provider.openrouter]
api_key = "sk-or-v1-FAKEFAKEFAKEFAKE1234567890"

[mcp.servers.files]
command = "npx"
env = { PASSWORD = "hunter2hunter" }

[mcp.servers.remote]
bearer_token = "abcd-FAKE-TOKEN-0123456789"

[mcp.servers.remote.headers]
Authorization = "Bearer FAKE-TOKEN-abcdef"
"#,
        )
        .unwrap();
        for secret in ["FAKE", "hunter2"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
        assert!(shown.contains(r#"default = "openrouter""#));
        assert!(shown.contains(r#"command = "npx""#));
        assert!(shown.contains("sk-o...7890"));
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn config_edit_fails_when_the_editor_does() {
        let _home = crate::test_support::temp_home();
        for (editor, works) in [("true", true), ("false", false), ("no-such-editor", false)] {
            let _editor = crate::test_support::EnvVarGuard::set("EDITOR", editor);
            assert_eq!(handle_config_command(Some(ConfigAction::Edit)).is_ok(), works, "{editor}");
        }
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn config_edit_reports_a_mistake() {
        let _home = crate::test_support::temp_home();
        let _editor = crate::test_support::EnvVarGuard::set(
            "EDITOR",
            r#"printf '[context]\nhistory_limit = "many"\n' > "$1"; true"#,
        );
        let error = handle_config_command(Some(ConfigAction::Edit)).unwrap_err();
        assert!(error.to_string().contains("line 2"), "{error}");
    }

    #[test]
    fn broken_config_is_not_shown_unredacted() {
        let error = redacted_config("api_key = \"sk-FAKE").unwrap_err();
        assert!(error.to_string().contains("--raw"));
        assert!(!error.to_string().contains("FAKE"), "{error}");
    }
}
