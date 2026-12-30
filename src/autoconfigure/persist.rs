use anyhow::Result;

use super::detect::password_manager_command;
use super::options::{CLIPROXY_BACKED, ProviderKind, ProviderModels, ProviderOption};

/// Without an `execution_mode`, nobody chose anything, so what the user set up by hand stays.
pub(crate) fn save_config_routing(
    chosen_provider: &str,
    chosen_key: &str,
    models: &ProviderModels,
    execution_mode: Option<&str>,
    all_options: &[ProviderOption],
) -> Result<()> {
    let config_path = crate::config::Config::path();
    let content = if config_path.exists() {
        std::fs::read_to_string(&config_path)?
    } else {
        String::new()
    };
    let mut doc = crate::config::parse_config_document(&content)?;

    ensure_table(&mut doc, "provider");
    ensure_table(&mut doc, "models");
    // The names of the models depend on the provider.
    if doc["provider"].get("default").and_then(|name| name.as_str()) != Some(chosen_provider) {
        doc["provider"]["default"] = toml_edit::value(chosen_provider);
        doc["provider"]["model"] = toml_edit::value(&models.default_model);
        doc["models"]["main"] = toml_edit::value(to_toml_array(&models.main));
        doc["models"]["fast"] = toml_edit::value(to_toml_array(&models.fast));
        doc["models"]["coding"] = toml_edit::value(to_toml_array(&models.coding));
    }

    if let Some(mode) = execution_mode {
        ensure_table(&mut doc, "execution");
        doc["execution"]["mode"] = toml_edit::value(mode);
    }

    ensure_table(&mut doc, "provider_routing");
    let via_sidecar = CLIPROXY_BACKED.contains(&chosen_provider);
    doc["provider_routing"]["active"] = toml_edit::value(chosen_provider);
    doc["provider_routing"]["via_cliproxy"] = toml_edit::value(via_sidecar);

    if via_sidecar {
        ensure_table(&mut doc, "cliproxyapi");
        doc["cliproxyapi"]["enabled"] = toml_edit::value(true);
        doc["cliproxyapi"]["auto_start"] = toml_edit::value(true);
        doc["cliproxyapi"]["auto_update"] = toml_edit::value(true);
    }

    if doc["provider"].get(chosen_provider).is_none() {
        doc["provider"][chosen_provider] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    if via_sidecar {
        let base_url = crate::provider::bootstrap::cliproxy_base_url();
        doc["provider"][chosen_provider]["base_url"] = toml_edit::value(base_url);
        doc["provider"][chosen_provider]["api_key"] = toml_edit::value("nsh-internal");
    } else if !chosen_key.is_empty() {
        let option = all_options.iter().find(|option| option.id == chosen_provider);
        let public_url = option.and_then(|option| option.native_base_url.as_deref());
        let entry = &mut doc["provider"][chosen_provider];
        let url = entry.get("base_url").and_then(|url| url.as_str());
        // The key for a gateway or a local server is not the one that the search finds first.
        let own_setup = entry.get("api_key_cmd").is_some() || url.is_some_and(|url| Some(url) != public_url);
        if execution_mode.is_some() || !own_setup {
            entry["api_key"] = toml_edit::value(chosen_key);
        }
        if let Some(url) = public_url
            && entry.get("base_url").is_none()
        {
            entry["base_url"] = toml_edit::value(url);
        }
    }

    let mut configured = vec![chosen_provider.to_string()];
    for option in all_options {
        if option.id == chosen_provider || option.kind == ProviderKind::Manual {
            continue;
        }
        if option.detected_key.is_none() && !option.requires_cliproxyapi {
            continue;
        }
        configured.push(option.id.clone());
        if doc["provider"].get(&option.id).is_none() {
            doc["provider"][&option.id] = toml_edit::Item::Table(toml_edit::Table::new());
        }
        let entry = &mut doc["provider"][&option.id];
        let is_set_up = ["api_key", "api_key_cmd", "base_url"].iter().any(|name| entry.get(name).is_some());
        if option.requires_cliproxyapi {
            let base_url = crate::provider::bootstrap::cliproxy_base_url();
            entry["base_url"] = toml_edit::value(base_url);
            entry["api_key"] = toml_edit::value("nsh-internal");
        } else if let Some(key) = &option.detected_key
            && !is_set_up
            && password_manager_command(&key.source).is_none()
        {
            entry["api_key"] = toml_edit::value(&key.key);
            if let Some(url) = &option.native_base_url {
                entry["base_url"] = toml_edit::value(url.as_str());
            }
        }
    }

    let mut configured_array = toml_edit::Array::new();
    for configured_provider in configured {
        configured_array.push(configured_provider.as_str());
    }
    doc["provider_routing"]["configured_providers"] = toml_edit::value(configured_array);

    crate::tools::manage_config::backup_config(&config_path)?;
    crate::tools::manage_config::write_config(&config_path, &doc.to_string())
}

pub(crate) fn ensure_table(doc: &mut toml_edit::DocumentMut, key: &str) {
    if doc.get(key).is_none() {
        doc[key] = toml_edit::Item::Table(toml_edit::Table::new());
    }
}

pub(crate) fn to_toml_array(items: &[String]) -> toml_edit::Array {
    let mut array = toml_edit::Array::new();
    for item in items {
        array.push(item.as_str());
    }
    array
}

#[cfg(test)]
mod tests {
    use super::super::detect::DetectedKey;
    use super::super::options::build_provider_options;
    use super::*;
    use crate::test_support::EnvVarGuard;
    use serial_test::serial;

    fn temp_home_env() -> (tempfile::TempDir, EnvVarGuard, EnvVarGuard, EnvVarGuard) {
        let home = tempfile::tempdir().unwrap();
        let home_guard = EnvVarGuard::set("HOME", home.path());
        let xdg_config_guard = EnvVarGuard::remove("XDG_CONFIG_HOME");
        let xdg_data_guard = EnvVarGuard::remove("XDG_DATA_HOME");
        (home, home_guard, xdg_config_guard, xdg_data_guard)
    }

    #[test]
    fn ensure_table_creates_missing_table() {
        let mut doc = toml_edit::DocumentMut::new();

        ensure_table(&mut doc, "provider");

        assert!(doc["provider"].is_table());
    }

    #[test]
    fn to_toml_array_preserves_order() {
        let array = to_toml_array(&["a".into(), "b".into(), "c".into()]);

        assert_eq!(
            array
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );
    }

    #[test]
    #[serial]
    fn save_config_writes_provider_and_models() {
        let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
        let models = crate::autoconfigure::options::models_for_provider("openrouter");
        let options = build_provider_options(&[]);

        save_config_routing("openrouter", "test-key", &models, Some("normal"), &options).unwrap();

        let content = std::fs::read_to_string(crate::config::Config::path()).unwrap();
        assert!(content.contains("default = \"openrouter\""));
        assert!(content.contains("api_key = \"test-key\""));
        assert!(content.contains("mode = \"normal\""));
        assert!(content.contains("provider_routing"));
    }

    fn key(provider: &str, key: &str, source: &str) -> DetectedKey {
        DetectedKey {
            provider: provider.into(),
            key: key.into(),
            source: source.into(),
        }
    }

    #[test]
    #[serial]
    fn the_wizard_keeps_what_the_user_set_up_by_hand() {
        let (home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
        let old = r#"
[provider]
default = "anthropic"
model = "claude-own"
timeout_seconds = 300
[provider.anthropic]
api_key = "corp-key-1234"
base_url = "https://llm.corp.example/anthropic"
[provider.openai]
base_url = "http://127.0.0.1:8080/v1"
[provider.gemini]
api_key_cmd = "pass show gemini"
[models]
fast = ["claude-small"]
[execution]
mode = "confirm"
"#;
        let path = home.path().join(".nsh/config.toml");
        std::fs::create_dir(path.parent().unwrap()).unwrap();
        std::fs::write(&path, old).unwrap();
        let options = build_provider_options(&[
            key("anthropic", "sk-ant-public", "env:ANTHROPIC_API_KEY"),
            key("openai", "sk-public", "env:OPENAI_API_KEY"),
            key("gemini", "AIza-public", "env:GEMINI_API_KEY"),
            key("openrouter", "sk-or-vault", "1password:OpenRouter"),
        ]);
        let save = |provider: &str, key: &str, mode: Option<&str>| {
            let models = crate::autoconfigure::options::models_for_provider(provider);
            save_config_routing(provider, key, &models, mode, &options).unwrap();
            crate::config::Config::load().unwrap()
        };

        let config = save("anthropic", "sk-ant-public", None);

        let entry = config.provider.anthropic.as_ref().unwrap();
        assert_eq!(entry.api_key.as_deref(), Some("corp-key-1234"));
        assert_eq!(entry.base_url.as_deref(), Some("https://llm.corp.example/anthropic"));
        assert_eq!(config.provider.model, "claude-own");
        assert_eq!(config.provider.timeout_seconds, 300);
        assert_eq!(config.models.main[0], "claude-own");
        assert_eq!(config.models.fast, ["claude-small"]);
        assert_eq!(config.execution.mode, crate::config::ExecutionMode::Confirm);
        assert_eq!(config.provider.openai.as_ref().unwrap().api_key, None);
        assert_eq!(config.provider.gemini.as_ref().unwrap().api_key, None);
        assert_eq!(config.provider.openrouter.as_ref().unwrap().api_key, None);
        let backup = std::fs::read_to_string(path.with_extension("toml.bak")).unwrap();
        assert_eq!(backup, old);

        // Another provider needs other models, and the key that the user chose counts
        let config = save("gemini", "AIza-public", Some("prefill"));
        assert_eq!(config.provider.default, "gemini");
        assert!(config.models.fast[0].contains("gemini"));
        assert_eq!(config.execution.mode, crate::config::ExecutionMode::Prefill);
        assert_eq!(config.provider.gemini.unwrap().api_key.as_deref(), Some("AIza-public"));
        let entry = config.provider.anthropic.unwrap();
        assert_eq!(entry.api_key.as_deref(), Some("corp-key-1234"));
    }

    #[test]
    #[serial]
    fn a_new_key_in_the_environment_replaces_the_one_that_the_wizard_wrote() {
        let (_home, _home_guard, _xdg_config_guard, _xdg_data_guard) = temp_home_env();
        for new_key in ["sk-or-first", "sk-or-second"] {
            let models = crate::autoconfigure::options::models_for_provider("openrouter");
            let options = build_provider_options(&[key("openrouter", new_key, "env:X")]);
            save_config_routing("openrouter", new_key, &models, None, &options).unwrap();
            let config = crate::config::Config::load().unwrap();
            assert_eq!(config.provider.openrouter.unwrap().api_key.as_deref(), Some(new_key));
        }
    }
}
