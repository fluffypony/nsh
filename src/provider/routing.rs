use super::openai_compat::OpenAICompatProviderConfig;
use crate::config::ProviderAuth;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportHint {
    pub base_url: String,
    pub strip_provider_prefix: bool,
}

pub const GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com/v1beta/openai";

pub fn model_name_for_transport(original_model: &str, strip_provider_prefix: bool) -> String {
    if strip_provider_prefix && let Some((_, plain)) = original_model.split_once('/') {
        return plain.to_string();
    }
    original_model.to_string()
}

pub fn transport_hint_from_openai_config(config: &OpenAICompatProviderConfig) -> TransportHint {
    TransportHint {
        base_url: config.base_url.clone(),
        strip_provider_prefix: config.strip_provider_prefix,
    }
}

/// Whether `resolve_openai_compat_config` sends this provider's requests to the
/// CLIProxyAPI sidecar. It does not run an `api_key_cmd` to find out.
pub fn uses_sidecar(provider_name: &str, config: &crate::config::ProviderConfig) -> bool {
    match provider_name {
        "copilot" | "kiro" | "qwen" | "iflow" | "claude_sub" | "codex_sub" | "gemini_sub" => true,
        "z_ai" | "minimax" | "kimi" | "deepseek" => config.auth(provider_name).is_none(),
        _ => false,
    }
}

pub fn resolve_openai_compat_config(
    provider_name: &str,
    config: &super::ProviderFactoryConfig,
) -> anyhow::Result<Option<OpenAICompatProviderConfig>> {
    let cfg = match provider_name {
        "openrouter" => {
            return Ok(Some(super::openrouter::build_openrouter_compat_config(
                &config.provider,
            )?));
        }
        "requesty" => {
            return Ok(Some(super::requesty::build_requesty_compat_config(
                &config.provider,
            )?));
        }
        "martllm" => {
            return Ok(Some(super::martllm::build_martllm_compat_config(
                &config.provider,
            )?));
        }
        "opper" => {
            return Ok(Some(super::opper::build_opper_compat_config(
                &config.provider,
            )?));
        }
        "quicksilverpro" => {
            return Ok(Some(super::quicksilverpro::build_quicksilverpro_compat_config(
                &config.provider,
            )?));
        }
        "openai" => {
            return Ok(Some(super::openai::build_openai_compat_config(
                &config.provider,
            )?));
        }
        "gemini" => {
            let auth = config
                .provider
                .gemini
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Gemini not configured"))?;
            OpenAICompatProviderConfig {
                api_key: auth.resolve_api_key("gemini")?,
                base_url: auth
                    .base_url
                    .clone()
                    .unwrap_or_else(|| GEMINI_BASE_URL.into()),
                strip_provider_prefix: false,
                fallback_model: None,
                extra_headers: vec![],
                timeout_seconds: config.provider.timeout_seconds,
                debug_provider_name: "gemini".to_string(),
            }
        }
        "ollama" => {
            let auth = config.provider.ollama.as_ref();
            let base_url = auth
                .and_then(|a| a.base_url.clone())
                .unwrap_or_else(|| "http://localhost:11434/v1".into());
            let api_key = auth
                .and_then(|a| a.resolve_api_key("ollama").ok())
                .unwrap_or_else(|| zeroize::Zeroizing::new("ollama".into()));
            OpenAICompatProviderConfig {
                api_key,
                base_url,
                strip_provider_prefix: false,
                fallback_model: config.provider.fallback_model.clone(),
                extra_headers: vec![],
                timeout_seconds: config.provider.timeout_seconds,
                debug_provider_name: "ollama".to_string(),
            }
        }
        "copilot" | "kiro" | "qwen" | "iflow" | "claude_sub" | "codex_sub" | "gemini_sub" => {
            OpenAICompatProviderConfig {
                api_key: zeroize::Zeroizing::new(crate::cliproxyapi::api_key()),
                base_url: config.cliproxy_base_url.clone(),
                strip_provider_prefix: true,
                fallback_model: config.provider.fallback_model.clone(),
                extra_headers: vec![],
                timeout_seconds: config.provider.timeout_seconds,
                debug_provider_name: provider_name.to_string(),
            }
        }
        "z_ai" | "minimax" | "kimi" | "deepseek" => {
            let auth = config.provider.auth(provider_name);
            let (transport, api_key) =
                resolve_byok_or_sidecar(provider_name, auth, &config.cliproxy_base_url)?;
            OpenAICompatProviderConfig {
                api_key,
                base_url: transport.base_url,
                strip_provider_prefix: transport.strip_provider_prefix,
                fallback_model: config.provider.fallback_model.clone(),
                extra_headers: vec![],
                timeout_seconds: config.provider.timeout_seconds,
                debug_provider_name: provider_name.to_string(),
            }
        }
        _ => return Ok(None),
    };

    Ok(Some(cfg))
}

fn resolve_byok_or_sidecar(
    provider_name: &str,
    auth: Option<&ProviderAuth>,
    cliproxy_base_url: &str,
) -> anyhow::Result<(TransportHint, zeroize::Zeroizing<String>)> {
    if let Some(a) = auth {
        let k = a.resolve_api_key(provider_name)?;
        let url = a.base_url.clone().unwrap_or_else(|| match provider_name {
            "z_ai" => "https://api.x.ai/v1".into(),
            "minimax" => "https://api.minimaxi.chat/v1".into(),
            "kimi" => "https://api.moonshot.cn/v1".into(),
            "deepseek" => "https://api.deepseek.com/v1".into(),
            _ => "https://api.openai.com/v1".into(),
        });
        return Ok((
            TransportHint {
                base_url: url,
                strip_provider_prefix: false,
            },
            k,
        ));
    }
    Ok((
        TransportHint {
            base_url: cliproxy_base_url.to_string(),
            strip_provider_prefix: true,
        },
        zeroize::Zeroizing::new(crate::cliproxyapi::api_key()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_from(config: crate::config::Config) -> crate::provider::ProviderFactoryConfig {
        crate::provider::bootstrap::provider_factory_config(&config)
    }

    #[test]
    fn resolve_openai_compat_config_returns_none_for_anthropic() {
        let mut config = crate::config::Config::default();
        config.provider.anthropic = Some(crate::config::ProviderAuth {
            api_key: Some("test-key".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let cfg = cfg_from(config);

        let resolved =
            resolve_openai_compat_config("anthropic", &cfg).expect("resolve should succeed");
        assert!(resolved.is_none());
    }

    #[test]
    fn resolve_openai_compat_config_returns_none_for_unknown() {
        let cfg = cfg_from(crate::config::Config::default());
        let resolved =
            resolve_openai_compat_config("unknown-provider", &cfg).expect("resolve should succeed");
        assert!(resolved.is_none());
    }

    #[test]
    fn gemini_uses_the_configured_base_url() {
        let resolve = |base_url: Option<&str>| {
            let mut config = crate::config::Config::default();
            config.provider.gemini = Some(crate::config::ProviderAuth {
                api_key: Some("key".into()),
                api_key_cmd: None,
                base_url: base_url.map(Into::into),
            });
            let resolved = resolve_openai_compat_config("gemini", &cfg_from(config));
            resolved.unwrap().unwrap().base_url
        };
        assert_eq!(resolve(Some("http://proxy/v1")), "http://proxy/v1");
        assert_eq!(resolve(None), GEMINI_BASE_URL);
    }

    #[test]
    fn resolve_openai_compat_config_requesty_uses_default_base_url() {
        let mut config = crate::config::Config::default();
        config.provider.requesty = Some(crate::config::ProviderAuth {
            api_key: Some("rqsty-sk-test".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let cfg = cfg_from(config);

        let resolved = resolve_openai_compat_config("requesty", &cfg)
            .expect("resolve should succeed")
            .expect("config should resolve");
        assert_eq!(resolved.base_url, "https://router.requesty.ai/v1");
        assert_eq!(resolved.debug_provider_name, "requesty");
    }

    #[test]
    fn resolve_openai_compat_config_martllm_uses_default_base_url() {
        let mut config = crate::config::Config::default();
        config.provider.martllm = Some(crate::config::ProviderAuth {
            api_key: Some("ull_test".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let cfg = cfg_from(config);

        let resolved = resolve_openai_compat_config("martllm", &cfg)
            .expect("resolve should succeed")
            .expect("config should resolve");
        assert_eq!(resolved.base_url, "https://api.martllm.com/v1");
        assert_eq!(resolved.debug_provider_name, "martllm");
    }

    #[test]
    fn resolve_openai_compat_config_opper_uses_default_base_url() {
        let mut config = crate::config::Config::default();
        config.provider.opper = Some(crate::config::ProviderAuth {
            api_key: Some("opper-test-key".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let cfg = cfg_from(config);

        let resolved = resolve_openai_compat_config("opper", &cfg)
            .expect("resolve should succeed")
            .expect("config should resolve");
        assert_eq!(resolved.base_url, "https://api.opper.ai/v3/compat");
        assert_eq!(resolved.debug_provider_name, "opper");
    }

    #[test]
    fn resolve_openai_compat_config_quicksilverpro_uses_default_base_url() {
        let mut config = crate::config::Config::default();
        config.provider.quicksilverpro = Some(crate::config::ProviderAuth {
            api_key: Some("quicksilverpro-test-key".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let cfg = cfg_from(config);

        let resolved = resolve_openai_compat_config("quicksilverpro", &cfg)
            .expect("resolve should succeed")
            .expect("config should resolve");
        assert_eq!(resolved.base_url, "https://api.quicksilverpro.io/v1");
        assert_eq!(resolved.debug_provider_name, "quicksilverpro");
    }

    #[test]
    fn resolve_openai_compat_config_byok_with_api_key_uses_provider_url() {
        let mut config = crate::config::Config::default();
        config.provider.z_ai = Some(crate::config::ProviderAuth {
            api_key: Some("zai-key".into()),
            api_key_cmd: None,
            base_url: Some("https://custom.zai/v1".into()),
        });
        let cfg = cfg_from(config);

        let resolved = resolve_openai_compat_config("z_ai", &cfg)
            .expect("resolve should succeed")
            .expect("config should resolve");
        assert_eq!(resolved.base_url, "https://custom.zai/v1");
    }

    #[test]
    fn resolve_openai_compat_config_byok_without_auth_falls_back_to_sidecar() {
        let mut config = crate::config::Config::default();
        config.provider.deepseek = None;
        let cfg = cfg_from(config);

        let resolved = resolve_openai_compat_config("deepseek", &cfg)
            .expect("resolve should succeed")
            .expect("config should resolve");
        assert_eq!(resolved.base_url, cfg.cliproxy_base_url);
        assert!(resolved.strip_provider_prefix);
    }

    #[test]
    #[serial_test::serial]
    fn sidecar_requests_use_the_key_in_the_sidecar_config() {
        let home = tempfile::tempdir().unwrap();
        let _home = crate::test_support::EnvVarGuard::set("HOME", home.path());
        crate::cliproxyapi::generate_config(8317).unwrap();
        let config = std::fs::read_to_string(crate::cliproxyapi::config_file()).unwrap();
        let cfg = cfg_from(crate::config::Config::default());

        for name in ["claude_sub", "deepseek"] {
            let resolved = resolve_openai_compat_config(name, &cfg).unwrap().unwrap();
            assert_ne!(resolved.api_key.as_str(), "nsh-internal", "{name}");
            assert!(config.contains(resolved.api_key.as_str()), "{name}");
        }
    }

    #[test]
    fn uses_sidecar_agrees_with_the_routing() {
        let mut config = crate::config::Config::default();
        config.provider.kimi = Some(crate::config::ProviderAuth {
            api_key: Some("kimi-key".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let cfg = cfg_from(config);

        for (name, expected) in [
            ("openrouter", false),
            ("anthropic", false),
            ("ollama", false),
            ("kimi", false), // it has a key
            ("z_ai", true),
            ("minimax", true),
            ("deepseek", true),
            ("copilot", true),
            ("kiro", true),
            ("qwen", true),
            ("iflow", true),
            ("claude_sub", true),
            ("codex_sub", true),
            ("gemini_sub", true),
        ] {
            let routed = resolve_openai_compat_config(name, &cfg)
                .ok()
                .flatten()
                .is_some_and(|resolved| resolved.base_url == cfg.cliproxy_base_url);
            assert_eq!(routed, expected, "{name}");
            assert_eq!(uses_sidecar(name, &cfg.provider), expected, "{name}");
        }
    }

    #[test]
    fn resolve_openai_compat_config_byok_with_invalid_key_errors() {
        let mut config = crate::config::Config::default();
        config.provider.kimi = Some(crate::config::ProviderAuth {
            api_key: Some("".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let cfg = cfg_from(config);

        let err = match resolve_openai_compat_config("kimi", &cfg) {
            Ok(_) => panic!("invalid configured BYOK auth should error"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("not configured")
                || err.to_string().contains("empty")
                || err.to_string().contains("API key"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn model_name_for_transport_strips_prefix_for_sidecar() {
        assert_eq!(
            model_name_for_transport("anthropic/claude-sonnet-4.6", true),
            "claude-sonnet-4.6"
        );
    }

    #[test]
    fn model_name_for_transport_keeps_model_for_non_sidecar_base() {
        assert_eq!(
            model_name_for_transport("anthropic/claude-sonnet-4.6", false),
            "anthropic/claude-sonnet-4.6"
        );
    }
}
