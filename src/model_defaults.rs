/// Shared model defaults used by config defaults and autoconfigure.
///
/// Keep provider model choices centralized here so updates stay consistent
/// across all entry points.
pub struct ProviderModelDefaults {
    pub default_model: &'static str,
    pub main: &'static [&'static str],
    pub fast: &'static [&'static str],
    pub coding: &'static [&'static str],
}

pub const DEFAULT_PROVIDER: &str = "openrouter";
pub const DEFAULT_FALLBACK_MODEL: &str = "anthropic/claude-sonnet-4.6";
pub const DEFAULT_WEB_SEARCH_PROVIDER: &str = "openrouter";
pub const DEFAULT_WEB_SEARCH_MODEL: &str = "perplexity/sonar";

#[cfg(test)]
pub const GEMINI_25_PRO_OPENROUTER: &str = "google/gemini-2.5-pro";
#[cfg(test)]
pub const GEMINI_3_PRO_OPENROUTER: &str = "google/gemini-3-pro";

const OPENROUTER_MAIN: &[&str] = &[
    "google/gemini-3-flash-preview",
    "google/gemini-3.5-flash-lite",
    "anthropic/claude-sonnet-4.6",
];
const OPENROUTER_FAST: &[&str] = &["google/gemini-3.5-flash-lite", "anthropic/claude-haiku-4.5"];
const OPENROUTER_CODING: &[&str] = &["anthropic/claude-opus-4.6", "anthropic/claude-sonnet-4.6"];

// Anthropic's own API spells versions with hyphens; OpenRouter uses dots.
const ANTHROPIC_MAIN: &[&str] = &["claude-sonnet-4-6"];
const ANTHROPIC_FAST: &[&str] = &["claude-haiku-4-5"];
const ANTHROPIC_CODING: &[&str] = &["claude-opus-4-6", "claude-sonnet-4-6"];

const OPENAI_MAIN: &[&str] = &["gpt-5.2", "gpt-5.4"];
const OPENAI_FAST: &[&str] = &["gpt-5.4-mini"];
const OPENAI_CODING: &[&str] = &["gpt-5.4", "gpt-5.2"];

const GEMINI_MAIN: &[&str] = &["gemini-3.5-flash-lite", "gemini-3-flash-preview"];
const GEMINI_FAST: &[&str] = &["gemini-3.5-flash-lite"];
const GEMINI_CODING: &[&str] = &["gemini-3.1-pro-preview", "gemini-3-flash-preview"];

const OPENROUTER_DEFAULTS: ProviderModelDefaults = ProviderModelDefaults {
    default_model: "google/gemini-3-flash-preview",
    main: OPENROUTER_MAIN,
    fast: OPENROUTER_FAST,
    coding: OPENROUTER_CODING,
};

const ANTHROPIC_DEFAULTS: ProviderModelDefaults = ProviderModelDefaults {
    default_model: "claude-sonnet-4-6",
    main: ANTHROPIC_MAIN,
    fast: ANTHROPIC_FAST,
    coding: ANTHROPIC_CODING,
};

const OPENAI_DEFAULTS: ProviderModelDefaults = ProviderModelDefaults {
    default_model: "gpt-5.2",
    main: OPENAI_MAIN,
    fast: OPENAI_FAST,
    coding: OPENAI_CODING,
};

const GEMINI_DEFAULTS: ProviderModelDefaults = ProviderModelDefaults {
    default_model: "gemini-3.5-flash-lite",
    main: GEMINI_MAIN,
    fast: GEMINI_FAST,
    coding: GEMINI_CODING,
};

/// Models for a provider nsh ships defaults for, or `None` for any other.
pub fn builtin_provider_models(provider: &str) -> Option<ProviderModelDefaults> {
    match provider {
        "openrouter" => Some(OPENROUTER_DEFAULTS),
        "anthropic" => Some(ANTHROPIC_DEFAULTS),
        "openai" => Some(OPENAI_DEFAULTS),
        "gemini" => Some(GEMINI_DEFAULTS),
        _ => None,
    }
}

pub fn provider_models(provider: &str) -> ProviderModelDefaults {
    builtin_provider_models(provider).unwrap_or(OPENAI_DEFAULTS)
}

pub fn to_vec(models: &[&str]) -> Vec<String> {
    models.iter().map(|m| (*m).to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::{OPENAI_DEFAULTS, provider_models};

    #[test]
    fn every_default_model_leads_its_main_chain() {
        for provider in ["openrouter", "anthropic", "openai", "gemini"] {
            let defaults = provider_models(provider);
            assert_eq!(defaults.main.first(), Some(&defaults.default_model));
        }
    }

    #[test]
    fn anthropic_ids_use_hyphens() {
        let defaults = provider_models("anthropic");
        for model in [defaults.main, defaults.fast, defaults.coding].concat() {
            assert!(!model.contains('.'), "{model} is an OpenRouter id");
        }
    }

    #[test]
    fn provider_models_fall_back_to_openai_for_unknown_provider() {
        let defaults = provider_models("unknown-provider");

        assert_eq!(defaults.default_model, OPENAI_DEFAULTS.default_model);
        assert_eq!(defaults.main, OPENAI_DEFAULTS.main);
        assert_eq!(defaults.fast, OPENAI_DEFAULTS.fast);
        assert_eq!(defaults.coding, OPENAI_DEFAULTS.coding);
    }
}
