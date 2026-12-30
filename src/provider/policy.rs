use serde_json::json;

/// Apply provider-specific "thinking" knobs into an OpenAI-compatible request body.
pub fn apply_thinking_mode(body: &mut serde_json::Value, model: &str, think: bool) {
    if !think {
        if model.starts_with("google/gemini-3") {
            body["reasoning"] = json!({"effort": "low"});
        }
        return;
    }
    if model.starts_with("google/gemini-") {
        body["reasoning"] = json!({"effort": "high"});
    } else if model.contains("claude") && model.contains("sonnet") {
        body["reasoning"] = json!({"enabled": true, "budget_tokens": 32768});
    }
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
    // Longer digit runs are release dates, as in "opus-4-20250514".
    let mut version = claude
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| part.len() <= 2)
        .filter_map(|part| part.parse::<u32>().ok());
    let Some(major) = version.next() else {
        return false;
    };
    (major, version.next().unwrap_or(0)) <= last_accepting
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_thinking_mode_gemini3_no_think() {
        let mut body = json!({});
        apply_thinking_mode(&mut body, "google/gemini-3-pro", false);
        assert_eq!(body["reasoning"]["effort"], "low");
    }

    #[test]
    fn apply_thinking_mode_gemini3_think() {
        let mut body = json!({});
        apply_thinking_mode(&mut body, "google/gemini-3-pro", true);
        assert_eq!(body["reasoning"]["effort"], "high");
    }

    #[test]
    fn apply_thinking_mode_uses_effort_for_every_gemini() {
        for model in ["google/gemini-2.5-pro", "google/gemini-4-neon"] {
            let mut body = json!({});
            apply_thinking_mode(&mut body, model, true);
            assert_eq!(body["reasoning"]["effort"], "high", "{model}");
        }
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

    #[test]
    fn apply_thinking_mode_claude_sonnet_think() {
        let mut body = json!({});
        apply_thinking_mode(&mut body, "claude-3.5-sonnet", true);
        assert_eq!(body["reasoning"]["enabled"], true);
        assert_eq!(body["reasoning"]["budget_tokens"], 32768);
    }
}
