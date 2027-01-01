use super::openai_compat::OpenAICompatProviderConfig;
use crate::config::ProviderConfig;
pub fn build_quicksilverpro_compat_config(
    provider: &ProviderConfig,
) -> anyhow::Result<OpenAICompatProviderConfig> {
    let auth = provider
        .quicksilverpro
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("QuickSilver Pro not configured"))?;
    Ok(OpenAICompatProviderConfig {
        api_key: auth.resolve_api_key("quicksilverpro")?,
        base_url: auth
            .base_url
            .clone()
            .unwrap_or_else(|| "https://api.quicksilverpro.io/v1".into()),
        strip_provider_prefix: false,
        fallback_model: provider.fallback_model.clone(),
        extra_headers: vec![],
        timeout_seconds: provider.timeout_seconds,
        debug_provider_name: "quicksilverpro".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_config_fails_when_quicksilverpro_not_configured() {
        let provider = crate::config::ProviderConfig {
            quicksilverpro: None,
            ..Default::default()
        };
        let result = build_quicksilverpro_compat_config(&provider);
        let err = result
            .err()
            .expect("should fail when quicksilverpro is None");
        assert!(err.to_string().contains("QuickSilver Pro not configured"));
    }

    #[test]
    fn build_config_uses_custom_base_url_when_provided() {
        let provider = crate::config::ProviderConfig {
            quicksilverpro: Some(crate::config::ProviderAuth {
                api_key: Some("test-key".into()),
                api_key_cmd: None,
                base_url: Some("https://custom.example.com/v1".into()),
            }),
            ..Default::default()
        };
        let cfg = build_quicksilverpro_compat_config(&provider).expect("config should build");
        assert_eq!(cfg.base_url, "https://custom.example.com/v1");
        assert_eq!(cfg.debug_provider_name, "quicksilverpro");
    }

    #[test]
    fn build_config_uses_default_base_url() {
        let provider = crate::config::ProviderConfig {
            quicksilverpro: Some(crate::config::ProviderAuth {
                api_key: Some("test-key".into()),
                api_key_cmd: None,
                base_url: None,
            }),
            ..Default::default()
        };
        let cfg = build_quicksilverpro_compat_config(&provider).expect("config should build");
        assert_eq!(cfg.base_url, "https://api.quicksilverpro.io/v1");
        assert_eq!(cfg.debug_provider_name, "quicksilverpro");
    }
}
