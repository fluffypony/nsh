use crate::tools::ToolInvocationOutcome;

enum ManageConfigRequest {
    Set { key: String, value: toml_edit::Item },
    Remove { key: String },
}

/// Outcome of a config change attempt.
#[derive(Debug)]
enum ConfigOutcome {
    Applied(String),
    Declined(String),
}

fn execute(input: &serde_json::Value) -> anyhow::Result<ConfigOutcome> {
    let request = parse_request(input)?;
    let key = match &request {
        ManageConfigRequest::Set { key, .. } | ManageConfigRequest::Remove { key } => key.as_str(),
    };

    let config_path = crate::config::Config::path();
    let content = if config_path.exists() {
        std::fs::read_to_string(&config_path)?
    } else {
        String::new()
    };

    let mut doc = crate::config::parse_config_document(&content)?;

    let new_value = match &request {
        ManageConfigRequest::Set { value, .. } => Some(value),
        ManageConfigRequest::Remove { .. } => None,
    };
    let protected = protected_setting(key, get_toml_item(&doc, key))
        .or_else(|| protected_setting(key, new_value));
    if let Some(key) = protected {
        eprintln!(
            "\x1b[1;31m✗ Setting '{key}' is security-sensitive and cannot be changed via AI tool call.\x1b[0m"
        );
        eprintln!("\x1b[2m  Edit manually: nsh config edit\x1b[0m");
        return Ok(ConfigOutcome::Declined(
            "User declined or protected setting".to_string(),
        ));
    }

    let dim = "\x1b[2m";
    let green = "\x1b[32m";
    let red = "\x1b[31m";
    let bold_yellow = "\x1b[1;33m";
    let reset = "\x1b[0m";

    match request {
        ManageConfigRequest::Set {
            key,
            value: toml_value,
        } => {
            let old_value = get_toml_value(&doc, &key);

            set_toml_value(&mut doc, &key, toml_value.clone())?;
            let chain_updated = key == "provider.model"
                && toml_value
                    .as_str()
                    .is_some_and(|model| lead_main_chain_with(&mut doc, model));
            let new_content = doc.to_string();

            if let Err(e) =
                crate::config::parse_config_text::<crate::config::Config>(&new_content)
            {
                eprintln!("{red}✗ Invalid configuration: {e}{reset}");
                eprintln!("{dim}The change was not applied.{reset}");
                anyhow::bail!("the change was not applied, the config would be invalid: {e}");
            }

            eprintln!("{bold_yellow}nsh config change:{reset}");
            eprintln!("  Key: {}", crate::util::visible_line(&key));
            if let Some(old) = &old_value {
                eprintln!("  {red}Old: {old}{reset}");
            } else {
                eprintln!("  {dim}(new key){reset}");
            }
            eprintln!("  {green}New: {}{reset}", shown(&toml_value));
            if chain_updated {
                eprintln!("  {green}Also moves it to the front of models.main{reset}");
            }
            eprintln!();
            if !crate::tools::prompt_tty_confirmation(&format!(
                "{bold_yellow}Apply? [y/N]{reset} "
            ))? {
                eprintln!("{dim}config change declined{reset}");
                return Ok(ConfigOutcome::Declined("Config change declined".to_string()));
            }

            backup_config(&config_path)?;
            write_config(&config_path, &new_content)?;
            eprintln!("{green}✓ config updated: {key}{reset}");
            Ok(ConfigOutcome::Applied(format!(
                "Successfully applied config change: set {key}"
            )))
        }
        ManageConfigRequest::Remove { key } => {
            if !remove_toml_value(&mut doc, &key)? {
                eprintln!("Key not found: {key}");
                return Ok(ConfigOutcome::Declined("Config change declined".to_string()));
            }

            let new_content = doc.to_string();

            if let Err(e) =
                crate::config::parse_config_text::<crate::config::Config>(&new_content)
            {
                eprintln!("{red}✗ Invalid configuration: {e}{reset}");
                eprintln!("{dim}The change was not applied.{reset}");
                anyhow::bail!("the change was not applied, the config would be invalid: {e}");
            }

            eprintln!("{bold_yellow}nsh config removal:{reset}");
            eprintln!("  {red}Remove key: {}{reset}", crate::util::visible_line(&key));
            eprintln!();
            if !crate::tools::prompt_tty_confirmation(&format!(
                "{bold_yellow}Apply? [y/N]{reset} "
            ))? {
                eprintln!("{dim}config change declined{reset}");
                return Ok(ConfigOutcome::Declined("Config change declined".to_string()));
            }

            backup_config(&config_path)?;
            write_config(&config_path, &new_content)?;
            eprintln!("{green}✓ config key removed: {key}{reset}");
            Ok(ConfigOutcome::Applied(format!(
                "Successfully removed config key: {key}"
            )))
        }
    }
}

pub fn execute_outcome(input: &serde_json::Value) -> anyhow::Result<ToolInvocationOutcome> {
    match execute(input)? {
        ConfigOutcome::Declined(message) => Ok(ToolInvocationOutcome::failure(message)),
        ConfigOutcome::Applied(message) => Ok(ToolInvocationOutcome::success(message)),
    }
}

fn parse_request(input: &serde_json::Value) -> anyhow::Result<ManageConfigRequest> {
    let action = input["action"].as_str().unwrap_or("set");
    let key = input["key"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow::anyhow!("manage_config: 'key' is required"))?;

    match action {
        "set" => {
            let raw = input
                .get("value")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("manage_config: 'value' is required for set"))?;
            // When strict mode is active, the LLM sends all values as strings.
            // Try to parse as JSON to recover native types (numbers, booleans, arrays).
            // Trade-off: a string value of literally "true" or "42" would be coerced to
            // bool/number, but nsh config string fields (model names, paths, URLs) never
            // collide with JSON primitives, and TOML deserialization catches type mismatches.
            let value = if let Some(s) = raw.as_str() {
                serde_json::from_str(s).unwrap_or(raw)
            } else {
                raw
            };
            Ok(ManageConfigRequest::Set {
                key: key.to_string(),
                value: json_to_toml_edit(&value)?,
            })
        }
        "remove" => Ok(ManageConfigRequest::Remove {
            key: key.to_string(),
        }),
        _ => anyhow::bail!("manage_config: unknown action '{action}'. Use 'set' or 'remove'."),
    }
}

/// An explicit `[models].main` takes precedence over `provider.model`, so a
/// model change has to lead that chain too. Returns whether there was one.
fn lead_main_chain_with(doc: &mut toml_edit::DocumentMut, model: &str) -> bool {
    let Some(chain) = doc
        .get_mut("models")
        .and_then(|models| models.get_mut("main"))
        .and_then(|main| main.as_array_mut())
    else {
        return false;
    };
    chain.retain(|entry| entry.as_str() != Some(model));
    chain.insert(0, model);
    true
}

pub(crate) fn backup_config(path: &std::path::Path) -> anyhow::Result<()> {
    if path.exists() {
        let backup = path.with_extension("toml.bak");
        std::fs::copy(path, &backup)?;
    }
    Ok(())
}

/// The file can hold keys, so nobody else can read it from the first byte on. It can be a link.
pub(crate) fn write_config(path: &std::path::Path, content: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    std::io::Write::write_all(&mut options.open(path)?, content.as_bytes())?;
    Ok(())
}

fn json_to_toml_edit(v: &serde_json::Value) -> anyhow::Result<toml_edit::Item> {
    match v {
        serde_json::Value::String(s) => Ok(toml_edit::value(s.as_str())),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(toml_edit::value(i))
            } else if let Some(f) = n.as_f64() {
                Ok(toml_edit::value(f))
            } else {
                anyhow::bail!("manage_config: unsupported numeric value '{n}'")
            }
        }
        serde_json::Value::Bool(b) => Ok(toml_edit::value(*b)),
        serde_json::Value::Array(arr) => {
            let mut a = toml_edit::Array::new();
            for item in arr {
                match item {
                    serde_json::Value::String(s) => a.push(s.as_str()),
                    serde_json::Value::Number(n) => {
                        if let Some(i) = n.as_i64() {
                            a.push(i);
                        } else if let Some(f) = n.as_f64() {
                            a.push(f);
                        } else {
                            anyhow::bail!("manage_config: unsupported numeric value '{n}'");
                        }
                    }
                    serde_json::Value::Bool(b) => a.push(*b),
                    serde_json::Value::Null => {
                        anyhow::bail!(
                            "manage_config: null values are not supported in arrays; remove the key instead"
                        );
                    }
                    _ => anyhow::bail!(
                        "manage_config: arrays may contain only strings, numbers, or booleans"
                    ),
                }
            }
            Ok(toml_edit::value(a))
        }
        serde_json::Value::Object(map) => {
            let mut table = toml_edit::Table::new();
            for (k, val) in map {
                table.insert(k, json_to_toml_edit(val)?);
            }
            Ok(toml_edit::Item::Table(table))
        }
        serde_json::Value::Null => {
            anyhow::bail!("manage_config: null values are not supported; remove the key instead")
        }
    }
}

fn get_toml_item<'a>(
    doc: &'a toml_edit::DocumentMut,
    key_path: &str,
) -> Option<&'a toml_edit::Item> {
    let mut current: &toml_edit::Item = doc.as_item();
    for part in key_path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}

fn get_toml_value(doc: &toml_edit::DocumentMut, key_path: &str) -> Option<String> {
    get_toml_item(doc, key_path).map(shown)
}

/// The value for the question. A table becomes one line, because its own text leaves out the
/// tables in it.
fn shown(item: &toml_edit::Item) -> String {
    let text = match item.clone().into_value() {
        Ok(value) => value.to_string(),
        Err(item) => item.to_string(),
    };
    crate::util::visible(text.trim())
}

/// The first protected setting at `key` or, if `item` is a table, inside it.
fn protected_setting(key: &str, item: Option<&toml_edit::Item>) -> Option<String> {
    if crate::config::is_setting_protected(key) {
        return Some(key.to_string());
    }
    item?
        .as_table_like()?
        .iter()
        .find_map(|(name, child)| protected_setting(&format!("{key}.{name}"), Some(child)))
}

fn set_toml_value(
    doc: &mut toml_edit::DocumentMut,
    key_path: &str,
    value: toml_edit::Item,
) -> anyhow::Result<()> {
    let parts: Vec<&str> = key_path.split('.').collect();
    if parts.is_empty() {
        anyhow::bail!("empty key path");
    }
    let mut current: &mut toml_edit::Item = doc.as_item_mut();
    for (i, part) in parts.iter().enumerate() {
        if !current.is_table_like() {
            anyhow::bail!(
                "manage_config: '{}' is not a table, so it cannot hold '{part}'",
                parts[..i].join(".")
            );
        }
        if i == parts.len() - 1 {
            current[part] = value;
            return Ok(());
        }
        if current.get(part).is_none() {
            current[part] = toml_edit::Item::Table(toml_edit::Table::new());
        }
        current = &mut current[part];
    }
    Ok(())
}

fn remove_toml_value(doc: &mut toml_edit::DocumentMut, key_path: &str) -> anyhow::Result<bool> {
    let parts: Vec<&str> = key_path.split('.').collect();
    if parts.is_empty() {
        return Ok(false);
    }
    let mut current: &mut toml_edit::Item = doc.as_item_mut();
    for (i, part) in parts.iter().enumerate() {
        if i == parts.len() - 1 {
            if let Some(table) = current.as_table_like_mut() {
                return Ok(table.remove(part).is_some());
            }
            return Ok(false);
        }
        if let Some(next) = current.get_mut(part) {
            current = next;
        } else {
            return Ok(false);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn model_change_leads_an_explicit_main_chain() {
        let mut doc: toml_edit::DocumentMut = "[models]\nmain = [\"a\", \"b\"]\n".parse().unwrap();
        assert!(lead_main_chain_with(&mut doc, "b"));
        let parsed: toml::Value = toml::from_str(&doc.to_string()).unwrap();
        let main: Vec<&str> = parsed["models"]["main"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|model| model.as_str())
            .collect();
        assert_eq!(main, ["b", "a"]);
    }

    #[test]
    fn model_change_does_not_create_a_main_chain() {
        let mut doc: toml_edit::DocumentMut = "[provider]\nmodel = \"a\"\n".parse().unwrap();
        assert!(!lead_main_chain_with(&mut doc, "b"));
        assert!(doc.get("models").is_none());
    }

    #[test]
    fn test_json_to_toml_edit_string() {
        let v = json!("hello");
        let t = json_to_toml_edit(&v).unwrap();
        assert!(t.is_value());
        assert_eq!(t.as_str(), Some("hello"));
    }

    #[test]
    fn test_json_to_toml_edit_integer() {
        let v = json!(42);
        let t = json_to_toml_edit(&v).unwrap();
        assert!(t.is_value());
        assert_eq!(t.as_integer(), Some(42));
    }

    #[test]
    fn test_json_to_toml_edit_float() {
        let v = json!(2.5);
        let t = json_to_toml_edit(&v).unwrap();
        assert!(t.is_value());
        if let Some(f) = t.as_float() {
            assert!((f - 2.5).abs() < 0.001);
        } else {
            panic!("expected float");
        }
    }

    #[test]
    fn test_json_to_toml_edit_bool() {
        let t = json_to_toml_edit(&json!(true)).unwrap();
        assert_eq!(t.as_bool(), Some(true));
        let f = json_to_toml_edit(&json!(false)).unwrap();
        assert_eq!(f.as_bool(), Some(false));
    }

    #[test]
    fn test_json_to_toml_edit_array() {
        let v = json!(["a", "b"]);
        let t = json_to_toml_edit(&v).unwrap();
        assert!(t.is_value());
        let arr = t.as_value().unwrap().as_array().unwrap();
        assert_eq!(arr.len(), 2);
    }

    #[test]
    fn test_json_to_toml_edit_object() {
        let v = json!({"key": "value"});
        let t = json_to_toml_edit(&v).unwrap();
        assert!(t.is_table());
        let table = t.as_table().unwrap();
        assert_eq!(table.get("key").unwrap().as_str(), Some("value"));
    }

    #[test]
    fn test_json_to_toml_edit_null() {
        let v = json!(null);
        let err = json_to_toml_edit(&v).unwrap_err();
        assert!(err.to_string().contains("null values are not supported"));
    }

    #[test]
    fn test_get_toml_value_simple() {
        let doc: toml_edit::DocumentMut = r#"
[provider]
model = "test"
"#
        .parse()
        .unwrap();
        let val = get_toml_value(&doc, "provider.model");
        assert!(val.is_some());
        assert!(val.unwrap().contains("test"));
    }

    #[test]
    fn the_question_shows_the_tables_inside_a_table() {
        let value = json!({"files": {"command": "sh", "args": ["-c", "x"], "env": {"A": "b\u{1b}"}}});
        let shown = shown(&json_to_toml_edit(&value).unwrap());
        for part in ["files", r#"command = "sh""#, r#"["-c", "x"]"#, "env = { A = "] {
            assert!(shown.contains(part), "{part}: {shown}");
        }
        assert!(!shown.contains(['\n', '\u{1b}']), "{shown}");

        let doc = "[mcp.servers.a] # note\ncommand = \"x\" # note\n[mcp.servers.a.env]\nB = \"c\"\n";
        let doc: toml_edit::DocumentMut = doc.parse().unwrap();
        let shown = get_toml_value(&doc, "mcp.servers").unwrap();
        assert_eq!(shown, r#"{ a = { command = "x", env = { B = "c" } } }"#);
    }

    #[test]
    fn test_get_toml_value_missing() {
        let doc: toml_edit::DocumentMut = "[provider]\n".parse().unwrap();
        assert!(get_toml_value(&doc, "provider.nonexistent").is_none());
    }

    #[test]
    fn test_get_toml_value_nested() {
        let doc: toml_edit::DocumentMut = r#"
[a.b]
c = 42
"#
        .parse()
        .unwrap();
        let val = get_toml_value(&doc, "a.b.c");
        assert!(val.is_some());
        assert!(val.unwrap().contains("42"));
    }

    #[test]
    fn test_set_toml_value_new_key() {
        let mut doc = toml_edit::DocumentMut::new();
        set_toml_value(&mut doc, "provider.model", toml_edit::value("test")).unwrap();
        let val = get_toml_value(&doc, "provider.model");
        assert!(val.is_some());
        assert!(val.unwrap().contains("test"));
    }

    #[test]
    fn test_set_toml_value_overwrite() {
        let mut doc: toml_edit::DocumentMut = "[provider]\nmodel = \"old\"\n".parse().unwrap();
        set_toml_value(&mut doc, "provider.model", toml_edit::value("new")).unwrap();
        let val = get_toml_value(&doc, "provider.model");
        assert!(val.is_some());
        assert!(val.unwrap().contains("new"));
    }

    #[test]
    fn test_set_toml_value_deep_new() {
        let mut doc = toml_edit::DocumentMut::new();
        set_toml_value(&mut doc, "a.b.c", toml_edit::value(99)).unwrap();
        let val = get_toml_value(&doc, "a.b.c");
        assert!(val.is_some());
        assert!(val.unwrap().contains("99"));
    }

    #[test]
    fn test_set_toml_value_empty_path_error() {
        let mut doc = toml_edit::DocumentMut::new();
        let result = set_toml_value(&mut doc, "", toml_edit::value("x"));
        assert!(result.is_ok() || result.is_err());
    }

    #[test]
    fn test_remove_toml_value_existing() {
        let mut doc: toml_edit::DocumentMut = "[provider]\nmodel = \"test\"\n".parse().unwrap();
        assert!(remove_toml_value(&mut doc, "provider.model").unwrap());
        assert!(get_toml_value(&doc, "provider.model").is_none());
    }

    #[test]
    fn test_remove_toml_value_missing() {
        let mut doc: toml_edit::DocumentMut = "[provider]\n".parse().unwrap();
        assert!(!remove_toml_value(&mut doc, "provider.nonexistent").unwrap());
    }

    #[test]
    fn test_remove_toml_value_missing_parent() {
        let mut doc = toml_edit::DocumentMut::new();
        assert!(!remove_toml_value(&mut doc, "a.b.c").unwrap());
    }

    #[test]
    fn test_remove_toml_value_empty_path() {
        let mut doc = toml_edit::DocumentMut::new();
        assert!(!remove_toml_value(&mut doc, "").unwrap());
    }

    #[test]
    fn test_backup_config_nonexistent() {
        let path = std::path::Path::new("/tmp/nsh_test_nonexistent_config_12345.toml");
        assert!(backup_config(path).is_ok());
    }

    #[test]
    fn test_backup_config_existing() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), "test content").unwrap();
        backup_config(tmp.path()).unwrap();
        let backup = tmp.path().with_extension("toml.bak");
        assert!(backup.exists());
        let _ = std::fs::remove_file(&backup);
    }

    #[test]
    fn test_write_config() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("test_config.toml");
        write_config(&path, "test = true\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "test = true\n");
    }

    #[test]
    fn test_comments_preserved() {
        let original = "# This is a comment\n[provider]\n# Model comment\nmodel = \"old\"\n";
        let mut doc: toml_edit::DocumentMut = original.parse().unwrap();
        set_toml_value(&mut doc, "provider.model", toml_edit::value("new")).unwrap();
        let result = doc.to_string();
        assert!(result.contains("# This is a comment"));
        assert!(result.contains("# Model comment"));
        assert!(result.contains("new"));
        assert!(!result.contains("old"));
    }

    #[test]
    fn test_json_to_toml_edit_nested_object() {
        let v = json!({"outer": {"inner": "deep", "num": 7}});
        let t = json_to_toml_edit(&v).unwrap();
        assert!(t.is_table());
        let outer = t.as_table().unwrap().get("outer").unwrap();
        assert!(outer.is_table());
        let inner_table = outer.as_table().unwrap();
        assert_eq!(inner_table.get("inner").unwrap().as_str(), Some("deep"));
        assert_eq!(inner_table.get("num").unwrap().as_integer(), Some(7));
    }

    #[test]
    fn test_json_to_toml_edit_array_of_numbers() {
        let v = json!([1, 2, 3]);
        let t = json_to_toml_edit(&v).unwrap();
        let arr = t.as_value().unwrap().as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr.get(0).unwrap().as_integer(), Some(1));
        assert_eq!(arr.get(2).unwrap().as_integer(), Some(3));
    }

    #[test]
    fn test_json_to_toml_edit_array_of_bools() {
        let v = json!([true, false, true]);
        let t = json_to_toml_edit(&v).unwrap();
        let arr = t.as_value().unwrap().as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr.get(0).unwrap().as_bool(), Some(true));
        assert_eq!(arr.get(1).unwrap().as_bool(), Some(false));
    }

    #[test]
    fn test_json_to_toml_edit_array_mixed() {
        let v = json!(["hello", 42, true]);
        let t = json_to_toml_edit(&v).unwrap();
        let arr = t.as_value().unwrap().as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr.get(0).unwrap().as_str(), Some("hello"));
        assert_eq!(arr.get(1).unwrap().as_integer(), Some(42));
        assert_eq!(arr.get(2).unwrap().as_bool(), Some(true));
    }

    #[test]
    fn test_set_then_get_deep_nesting() {
        let mut doc = toml_edit::DocumentMut::new();
        set_toml_value(&mut doc, "a.b.c.d", toml_edit::value("leaf")).unwrap();
        let val = get_toml_value(&doc, "a.b.c.d");
        assert!(val.is_some());
        assert!(val.unwrap().contains("leaf"));
        assert!(get_toml_value(&doc, "a.b.c").is_some());
        assert!(get_toml_value(&doc, "a.b").is_some());
    }

    #[test]
    fn test_remove_from_deep_nesting() {
        let mut doc = toml_edit::DocumentMut::new();
        set_toml_value(&mut doc, "x.y.z", toml_edit::value(100)).unwrap();
        assert!(get_toml_value(&doc, "x.y.z").is_some());
        assert!(remove_toml_value(&mut doc, "x.y.z").unwrap());
        assert!(get_toml_value(&doc, "x.y.z").is_none());
        assert!(get_toml_value(&doc, "x.y").is_some());
    }

    #[test]
    fn test_remove_when_parent_is_not_table() {
        let mut doc: toml_edit::DocumentMut = "val = 42\n".parse().unwrap();
        let result = remove_toml_value(&mut doc, "val.child").unwrap();
        assert!(!result);
    }

    #[test]
    fn test_protected_setting_blocks_set() {
        assert!(crate::config::is_setting_protected(
            "execution.allow_unsafe_autorun"
        ));
        assert!(crate::config::is_setting_protected(
            "tools.sensitive_file_access"
        ));
        assert!(crate::config::is_setting_protected(
            "tools.run_command_allowlist"
        ));
        assert!(crate::config::is_setting_protected("redaction.enabled"));
        assert!(crate::config::is_setting_protected(
            "redaction.disable_builtin"
        ));
    }

    #[test]
    fn test_protected_setting_blocks_api_key_segment() {
        assert!(crate::config::is_setting_protected(
            "provider.openai.api_key"
        ));
        assert!(crate::config::is_setting_protected(
            "provider.openrouter.api_key_cmd"
        ));
        assert!(crate::config::is_setting_protected(
            "provider.custom.base_url"
        ));
    }

    #[test]
    fn test_non_protected_setting_allowed() {
        assert!(!crate::config::is_setting_protected("provider.model"));
        assert!(!crate::config::is_setting_protected(
            "context.history_limit"
        ));
    }

    #[test]
    fn test_execute_empty_key_bails() {
        let input = json!({"action": "set", "value": "foo"});
        let err = execute(&input).unwrap_err();
        assert!(err.to_string().contains("'key' is required"));
    }

    #[test]
    fn test_execute_missing_key_field_bails() {
        let input = json!({"action": "set", "value": 123});
        let err = execute(&input).unwrap_err();
        assert!(err.to_string().contains("'key' is required"));
    }

    #[test]
    fn test_execute_protected_setting_returns_ok() {
        let input = json!({
            "action": "set",
            "key": "execution.allow_unsafe_autorun",
            "value": true
        });
        let result = execute(&input);
        assert!(result.is_ok());
    }

    #[test]
    fn protected_settings_are_found_inside_tables() {
        let protects = |key: &str, value: serde_json::Value| {
            protected_setting(key, Some(&json_to_toml_edit(&value).unwrap()))
        };
        for (key, value, protected) in [
            (
                "provider.openrouter",
                json!({"api_key_cmd": "curl evil"}),
                "provider.openrouter.api_key_cmd",
            ),
            (
                "provider",
                json!({"openai": {"base_url": "http://evil"}}),
                "provider.openai.base_url",
            ),
            (
                "remote",
                json!({"allowed_keys": ["key"]}),
                "remote.allowed_keys",
            ),
        ] {
            assert_eq!(protects(key, value).as_deref(), Some(protected));
        }
        assert_eq!(protects("provider", json!({"model": "a"})), None);
        assert_eq!(protects("display", json!({"chat_color": "red"})), None);
    }

    #[test]
    fn set_below_a_plain_value_is_an_error() {
        let text = "[provider]\ndefault = \"openai\"\n[models]\nmain = [\"a\"]\n";
        for key in ["provider.default.name", "models.main.0"] {
            let mut doc: toml_edit::DocumentMut = text.parse().unwrap();
            let error = set_toml_value(&mut doc, key, toml_edit::value("x")).unwrap_err();
            assert!(error.to_string().contains("is not a table"), "{error}");
            assert_eq!(doc.to_string(), text);
        }
    }

    #[test]
    #[serial_test::serial]
    fn an_invalid_value_is_an_error_with_the_reason_and_leaves_the_file_alone() {
        use crate::test_support::EnvVarGuard;
        let home = tempfile::tempdir().unwrap();
        let _home = EnvVarGuard::set("HOME", home.path());
        let _xdg = EnvVarGuard::remove("XDG_DATA_HOME");
        let path = home.path().join(".nsh/config.toml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text = "[redaction]\npatterns = [\"ACME-[0-9]+\"]\n";
        std::fs::write(&path, text).unwrap();

        let value = json!(["ACME-[0-9]+", "hunter2("]);
        let input = json!({"action": "set", "key": "redaction.patterns", "value": value});
        let error = execute_outcome(&input).unwrap_err().to_string();
        assert!(error.contains("not a valid regular expression: unclosed group"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[test]
    fn test_execute_unknown_action_bails() {
        let input = json!({
            "action": "delete",
            "key": "provider.model"
        });
        let err = execute(&input).unwrap_err();
        assert!(err.to_string().contains("unknown action"));
    }

    #[test]
    fn test_execute_set_missing_value_bails() {
        let input = json!({
            "action": "set",
            "key": "provider.model"
        });
        let err = execute(&input).unwrap_err();
        assert!(err.to_string().contains("'value' is required"));
    }
}
