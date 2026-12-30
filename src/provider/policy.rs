use serde_json::json;

/// The request fields that set the reasoning effort: high in thinking mode, if the API of
/// the provider has a control for the model.
pub fn reasoning_params(provider: &str, model: &str, think: bool) -> Option<serde_json::Value> {
    if !think {
        let low = json!({"reasoning": {"effort": "low"}});
        return model.starts_with("google/gemini-3").then_some(low);
    }
    match provider {
        "anthropic" => (claude_version(model) >= Some((4, 6))).then(|| {
            json!({
                "thinking": {"type": "adaptive"},
                "output_config": {"effort": "high"},
            })
        }),
        "openai" | "gemini" | "requesty" if takes_effort(model) => {
            Some(json!({"reasoning_effort": "high"}))
        }
        // OpenRouter ignores the field for models that do not reason.
        _ if provider == "openrouter" || model.starts_with("google/gemini-") => {
            Some(json!({"reasoning": {"effort": "high"}}))
        }
        _ => None,
    }
}

/// From GPT-5.4 on, OpenAI refuses an effort in a chat completion that has tools.
fn takes_effort(model: &str) -> bool {
    let id = model.strip_prefix("openai/").unwrap_or(model);
    let families = ["o1", "o3", "o4", "gpt-5", "gpt-5.1", "gpt-5.2", "gpt-5.3"];
    let openai = families.iter().any(|family| {
        id.strip_prefix(family)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
    });
    id.contains("gemini-") || openai && !id.contains("chat")
}

/// 4.6 for `anthropic/claude-sonnet-4.6`, 4.0 for `claude-opus-4-20250514`.
fn claude_version(model: &str) -> Option<(u32, u32)> {
    let (_, claude) = model.split_once("claude-")?;
    // Longer digit runs are release dates.
    let mut version = claude
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| part.len() <= 2)
        .filter_map(|part| part.parse::<u32>().ok());
    Some((version.next()?, version.next().unwrap_or(0)))
}

/// Whether a model accepts a request that forces a tool call.
///
/// Claude models after Opus 5, Sonnet 5 and Haiku 5.5 answer one with a 400.
/// Newer or unversioned Claude ids count as refusing, since every model accepts
/// an automatic tool choice.
pub fn accepts_forced_tool_use(model: &str) -> bool {
    let model = model.to_lowercase();
    let Some((_, claude)) = model.split_once("claude-") else {
        return true;
    };
    let last_accepting = if claude.starts_with("haiku") {
        (5, 5)
    } else {
        (5, 0)
    };
    claude_version(&model).is_some_and(|version| version <= last_accepting)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasoning_params_follow_the_provider_and_the_model() {
        let routed = json!({"reasoning": {"effort": "high"}});
        let openai = json!({"reasoning_effort": "high"});
        let claude = json!({
            "thinking": {"type": "adaptive"},
            "output_config": {"effort": "high"},
        });
        for (provider, model, expected) in [
            ("openrouter", "google/gemini-2.5-pro", Some(&routed)),
            ("openrouter", "anthropic/claude-opus-5.6", Some(&routed)),
            ("opper", "google/gemini-4-neon", Some(&routed)),
            ("gemini", "gemini-3-flash-preview", Some(&openai)),
            ("requesty", "google/gemini-2.5-pro", Some(&openai)),
            ("openai", "gpt-5.2", Some(&openai)),
            ("openai", "openai/o3-mini", Some(&openai)),
            ("openai", "gpt-5.4-mini", None),
            ("openai", "gpt-5-chat-latest", None),
            ("openai", "gpt-4.1", None),
            ("anthropic", "claude-opus-5-6", Some(&claude)),
            ("anthropic", "anthropic/claude-sonnet-4.6", Some(&claude)),
            ("anthropic", "claude-haiku-4-5", None),
            ("ollama", "qwen3", None),
        ] {
            let params = reasoning_params(provider, model, true);
            assert_eq!(params.as_ref(), expected, "{provider} {model}");
        }
    }

    #[test]
    fn only_gemini_3_gets_an_effort_without_thinking_mode() {
        let low = json!({"reasoning": {"effort": "low"}});
        let params = |model| reasoning_params("openrouter", model, false);
        assert_eq!(params("google/gemini-3-pro"), Some(low));
        assert_eq!(params("google/gemini-2.5-pro"), None);
    }

    #[test]
    fn forced_tool_use_follows_the_claude_version() {
        for model in [
            "google/gemini-3-flash-preview",
            "gpt-5.2",
            "anthropic/claude-sonnet-4.6",
            "claude-opus-4-20250514",
            "claude-3-5-sonnet-20241022",
            "anthropic/claude-sonnet-5",
            "claude-haiku-5-5",
        ] {
            assert!(accepts_forced_tool_use(model), "{model}");
        }
        for model in [
            "anthropic/claude-sonnet-5.6",
            "claude-opus-5-5",
            "anthropic/claude-fable-5.2:batch",
            "bedrock/claude-sonnet-5-6@eu-west-1",
            "~anthropic/claude-sonnet-latest",
        ] {
            assert!(!accepts_forced_tool_use(model), "{model}");
        }
    }
}
