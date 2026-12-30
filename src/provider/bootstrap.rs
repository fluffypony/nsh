pub const DEFAULT_CLIPROXY_BASE_URL: &str = "http://127.0.0.1:8317/v1";

pub fn cliproxy_base_url() -> String {
    crate::cliproxyapi::base_url().unwrap_or_else(|| DEFAULT_CLIPROXY_BASE_URL.to_string())
}

/// Whether nsh has to start the sidecar for the providers in this config.
pub fn needs_sidecar(config: &crate::config::Config) -> bool {
    config.cliproxyapi.enabled && config.cliproxyapi.auto_start && has_sidecar_provider(config)
}

/// Whether nsh may download the sidecar, or a newer version of it, without a question.
/// People who do not use it get no program that they do not know about.
pub fn may_update_sidecar(config: &crate::config::Config) -> bool {
    config.cliproxyapi.enabled
        && config.cliproxyapi.auto_update
        && (has_sidecar_provider(config) || crate::cliproxyapi::is_installed())
}

fn has_sidecar_provider(config: &crate::config::Config) -> bool {
    [&config.provider.default, &config.web_search.provider]
        .into_iter()
        .any(|name| crate::provider::routing::uses_sidecar(name, &config.provider))
}

pub fn provider_factory_config(
    config: &crate::config::Config,
) -> crate::provider::ProviderFactoryConfig {
    crate::provider::ProviderFactoryConfig {
        default: config.provider.default.clone(),
        provider: config.provider.clone(),
        cliproxy_base_url: cliproxy_base_url(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_CLIPROXY_BASE_URL, cliproxy_base_url, may_update_sidecar, needs_sidecar,
        provider_factory_config,
    };
    use crate::config::Config;
    use crate::test_support::EnvVarGuard;
    use serial_test::serial;

    #[test]
    #[serial]
    fn cliproxy_base_url_falls_back_when_no_state_exists() {
        let home = tempfile::tempdir().expect("tempdir");
        let _home_guard = EnvVarGuard::set("HOME", home.path());
        let _xdg_config_guard = EnvVarGuard::remove("XDG_CONFIG_HOME");
        let _xdg_data_guard = EnvVarGuard::remove("XDG_DATA_HOME");

        assert_eq!(cliproxy_base_url(), DEFAULT_CLIPROXY_BASE_URL);
    }

    #[test]
    fn needs_sidecar_if_a_provider_uses_it() {
        let mut config = Config::default();
        assert!(!needs_sidecar(&config), "no provider uses it");

        config.provider.default = "claude_sub".into();
        assert!(needs_sidecar(&config));

        config.provider.default = "openrouter".into();
        config.web_search.provider = "gemini_sub".into();
        assert!(needs_sidecar(&config));

        config.cliproxyapi.auto_start = false;
        assert!(!needs_sidecar(&config), "the user turned it off");
    }

    #[test]
    #[serial]
    fn only_people_who_use_the_sidecar_get_its_updates() {
        let home = tempfile::tempdir().expect("tempdir");
        let _home_guard = EnvVarGuard::set("HOME", home.path());
        let mut config = Config::default();
        assert!(!may_update_sidecar(&config), "nothing uses it");

        config.provider.default = "claude_sub".into();
        assert!(may_update_sidecar(&config), "a provider needs it");

        config.provider.default = "openrouter".into();
        std::fs::create_dir_all(crate::cliproxyapi::bin_dir()).unwrap();
        std::fs::write(crate::cliproxyapi::exe_path(), "").unwrap();
        assert!(may_update_sidecar(&config), "it is installed");

        config.cliproxyapi.auto_update = false;
        assert!(!may_update_sidecar(&config), "the user turned it off");
        config.cliproxyapi.auto_update = true;
        config.cliproxyapi.enabled = false;
        assert!(!may_update_sidecar(&config), "the user turned it off");
    }

    #[test]
    fn provider_factory_config_carries_default_and_sidecar_transport() {
        let config = Config::default();
        let factory = provider_factory_config(&config);

        assert_eq!(factory.default, config.provider.default);
        assert!(!factory.cliproxy_base_url.is_empty());
    }
}
