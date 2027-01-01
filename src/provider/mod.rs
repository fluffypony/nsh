pub mod anthropic;
pub(crate) mod bootstrap;
pub mod chain;
pub mod openai;
pub mod openai_compat;
pub mod openrouter;
pub mod opper;
pub mod policy;
pub mod quicksilverpro;
pub mod requesty;
pub mod routing;
pub mod martllm;

use serde::{Deserialize, Serialize};

/// Unified message format — providers translate to their wire format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: Vec<ContentBlock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ContentBlock {
    #[serde(rename = "text")]
    Text { text: String },
    #[serde(rename = "tool_use")]
    ToolUse {
        id: String,
        name: String,
        input: serde_json::Value,
    },
    #[serde(rename = "tool_result")]
    ToolResult {
        tool_use_id: String,
        content: String,
        is_error: bool,
    },
}

pub fn message_text_content(message: &Message) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

pub fn last_nonempty_text_content(message: &Message) -> Option<String> {
    message.content.iter().rev().find_map(|block| match block {
        ContentBlock::Text { text } if !text.trim().is_empty() => Some(text.clone()),
        _ => None,
    })
}

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub model: String,
    pub system: String,
    pub messages: Vec<Message>,
    pub tools: Vec<crate::tools::ToolDefinition>,
    pub tool_choice: ToolChoice,
    pub max_tokens: u32,
    pub stream: bool,
    pub extra_body: Option<serde_json::Value>,
    /// Provider-native JSON Schema enforcement for structured output.
    pub response_format: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
pub enum ToolChoice {
    Auto,
    Required,
    None,
}

#[derive(Debug)]
pub enum StreamEvent {
    TextDelta(String),
    ToolUseStart {
        id: String,
        name: String,
    },
    ToolUseDelta(String),
    ToolUseEnd,
    GenerationId(String),
    /// The token limit cut the reply.
    Truncated,
    Done {
        usage: Option<Usage>,
    },
    /// The model or a content filter refused to answer. The text is for the user.
    Refused(String),
    Error(ProviderError),
}

#[derive(Debug, Clone)]
pub struct Usage {
    pub input_tokens: u32,
    pub output_tokens: u32,
    /// In US dollars, if the provider reports it.
    pub cost_usd: Option<f64>,
}

/// What went wrong at the provider, with the HTTP status if it sent one.
#[derive(Debug, Clone)]
pub struct ProviderError {
    pub status: Option<u16>,
    pub message: String,
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProviderError {}

/// For a stream that ends without the mark that every complete reply has.
fn ended_early() -> ProviderError {
    ProviderError {
        status: None,
        message: "the reply ended early".into(),
    }
}

/// The error for a reply stream that broke. The text of the outer error hides the cause.
fn broken_stream(error: eventsource_stream::EventStreamError<reqwest::Error>) -> ProviderError {
    let message = match error {
        eventsource_stream::EventStreamError::Transport(error) => {
            format!("{:#}", anyhow::Error::from(error))
        }
        error => error.to_string(),
    };
    ProviderError {
        status: None,
        message,
    }
}

pub fn error_status(error: &anyhow::Error) -> Option<u16> {
    error.downcast_ref::<ProviderError>()?.status
}

/// The error for a reply without streaming that the model or a filter refused to give. It
/// has the status that OpenRouter uses for this.
fn declined(message: String) -> anyhow::Error {
    let status = Some(403);
    ProviderError { status, message }.into()
}

#[async_trait::async_trait]
pub trait LlmProvider: Send + Sync {
    async fn complete(&self, request: ChatRequest) -> anyhow::Result<Message>;

    async fn stream(
        &self,
        request: ChatRequest,
    ) -> anyhow::Result<tokio::sync::mpsc::Receiver<StreamEvent>>;

    /// See `policy::reasoning_params`.
    fn reasoning_params(&self, _model: &str, _think: bool) -> Option<serde_json::Value> {
        None
    }
}

/// The client limits connecting and silence, not the length of a stream that still
/// brings data. A request without streaming needs its own total limit.
fn http_client(timeout: std::time::Duration) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(timeout)
        .read_timeout(timeout)
        .build()
}

#[derive(Debug, Clone)]
pub struct ProviderFactoryConfig {
    pub default: String,
    pub provider: crate::config::ProviderConfig,
    pub cliproxy_base_url: String,
}

pub struct ActiveProvider {
    provider: Box<dyn LlmProvider>,
    transport: Option<routing::TransportHint>,
}

struct ProviderBootstrap {
    provider: Box<dyn LlmProvider>,
    transport: Option<routing::TransportHint>,
}

impl ActiveProvider {
    pub fn new(provider: Box<dyn LlmProvider>, transport: Option<routing::TransportHint>) -> Self {
        Self {
            provider,
            transport,
        }
    }

    pub fn from_factory<F>(
        provider_name: &str,
        config: &ProviderFactoryConfig,
        provider_factory: F,
    ) -> anyhow::Result<Self>
    where
        F: Fn(&str, &ProviderFactoryConfig) -> anyhow::Result<Box<dyn LlmProvider>>,
    {
        let bootstrap = build_provider_bootstrap(provider_name, config, provider_factory)?;
        Ok(Self::new(bootstrap.provider, bootstrap.transport))
    }

    pub fn from_config(
        provider_name: &str,
        config: &crate::config::Config,
    ) -> anyhow::Result<Self> {
        let provider_cfg = crate::provider::bootstrap::provider_factory_config(config);
        Self::from_factory(provider_name, &provider_cfg, create_provider)
    }

    pub fn default_from_config(config: &crate::config::Config) -> anyhow::Result<Self> {
        let provider_cfg = crate::provider::bootstrap::provider_factory_config(config);
        Self::from_factory(&provider_cfg.default, &provider_cfg, create_provider)
    }

    pub fn prepare_request(&self, request: ChatRequest) -> ChatRequest {
        if let Some(transport) = self.transport.as_ref() {
            with_transport_hint(&request, transport)
        } else {
            request
        }
    }

    pub fn effective_model_name(&self, model: &str) -> String {
        if let Some(transport) = self.transport.as_ref() {
            routing::model_name_for_transport(model, transport.strip_provider_prefix)
        } else {
            model.to_string()
        }
    }

    pub fn provider(&self) -> &dyn LlmProvider {
        self.provider.as_ref()
    }

    pub async fn complete(&self, request: ChatRequest) -> anyhow::Result<Message> {
        self.provider.complete(self.prepare_request(request)).await
    }

    pub async fn stream(
        &self,
        request: ChatRequest,
    ) -> anyhow::Result<tokio::sync::mpsc::Receiver<StreamEvent>> {
        self.provider.stream(self.prepare_request(request)).await
    }
}

/// Factory: create a provider by name.
pub fn create_provider(
    provider_name: &str,
    config: &ProviderFactoryConfig,
) -> anyhow::Result<Box<dyn LlmProvider>> {
    Ok(build_provider_bootstrap(provider_name, config, create_base_provider)?.provider)
}

fn create_base_provider(
    provider_name: &str,
    config: &ProviderFactoryConfig,
) -> anyhow::Result<Box<dyn LlmProvider>> {
    match provider_name {
        "anthropic" => Ok(Box::new(anthropic::AnthropicProvider::new(
            &config.provider,
        )?)),
        _ => anyhow::bail!("Unknown provider: {provider_name}"),
    }
}

fn build_provider_bootstrap<F>(
    provider_name: &str,
    config: &ProviderFactoryConfig,
    provider_factory: F,
) -> anyhow::Result<ProviderBootstrap>
where
    F: Fn(&str, &ProviderFactoryConfig) -> anyhow::Result<Box<dyn LlmProvider>>,
{
    if let Some(openai_cfg) = routing::resolve_openai_compat_config(provider_name, config)? {
        let transport = routing::transport_hint_from_openai_config(&openai_cfg);
        return Ok(ProviderBootstrap {
            provider: Box::new(openai_compat::OpenAICompatProvider::new(openai_cfg)?),
            transport: Some(transport),
        });
    }

    Ok(ProviderBootstrap {
        provider: provider_factory(provider_name, config)?,
        transport: None,
    })
}

pub fn with_transport_hint(
    request: &ChatRequest,
    transport: &routing::TransportHint,
) -> ChatRequest {
    let mut out = request.clone();
    let mut extra = out
        .extra_body
        .take()
        .unwrap_or_else(|| serde_json::json!({}));
    if let serde_json::Value::Object(map) = &mut extra {
        map.insert(
            "_transport_base_url".to_string(),
            serde_json::Value::String(transport.base_url.clone()),
        );
        map.insert(
            "_transport_strip_provider_prefix".to_string(),
            serde_json::Value::Bool(transport.strip_provider_prefix),
        );
        out.extra_body = Some(extra);
    }
    out
}

/// The error in a reply or in a part of one, which had the HTTP status 200. OpenRouter
/// puts it at the top or into the choice.
fn reported_error(json: &serde_json::Value) -> Option<ProviderError> {
    let choice = &json["choices"][0];
    let error = match &json["error"] {
        serde_json::Value::Null => &choice["error"],
        error => error,
    };
    if error.is_null() && choice["finish_reason"] != "error" {
        return None;
    }
    let text = error["message"].as_str().or(error.as_str());
    Some(ProviderError {
        status: error["code"].as_u64().and_then(|code| code.try_into().ok()),
        message: text.unwrap_or("the reply ended with an error").to_string(),
    })
}

/// The text of a message or of a part of one. A refusal has a field of its own, and the
/// content next to it is null or empty.
fn text_or_refusal(message: &serde_json::Value) -> Option<&str> {
    [&message["content"], &message["refusal"]]
        .into_iter()
        .filter_map(|text| text.as_str())
        .find(|text| !text.is_empty())
}

/// What to tell the user if a content filter ended the reply.
fn filtered(choice: &serde_json::Value) -> Option<&'static str> {
    // Gemini adds the cause after a colon.
    let filtered = choice["finish_reason"].as_str()?.starts_with("content_filter");
    filtered.then_some("the content filter of the provider stopped the reply")
}

/// Parse an OpenAI-format JSON response into our Message type.
pub fn parse_openai_response(json: &serde_json::Value) -> anyhow::Result<Message> {
    if let Some(error) = reported_error(json) {
        return Err(error.into());
    }
    let choice = json["choices"]
        .get(0)
        .ok_or_else(|| anyhow::anyhow!("No choices in response"))?;
    let msg = &choice["message"];
    let text = text_or_refusal(msg);
    if let Some(reason) = filtered(choice) {
        let text = text.map(|text| format!(": {text}")).unwrap_or_default();
        return Err(declined(format!("{reason}{text}")));
    }

    let mut content = Vec::new();

    // Text content
    if let Some(text) = text {
        content.push(ContentBlock::Text {
            text: text.to_string(),
        });
    }

    // Tool calls
    if let Some(tool_calls) = msg["tool_calls"].as_array() {
        for tc in tool_calls {
            let id = tc["id"].as_str().unwrap_or("").to_string();
            let name = tc["function"]["name"].as_str().unwrap_or("").to_string();
            let args_str = tc["function"]["arguments"].as_str().ok_or_else(|| {
                anyhow::anyhow!(
                    "Tool call arguments for tool '{name}' (id '{id}') must be a JSON string"
                )
            })?;
            let input: serde_json::Value = serde_json::from_str(args_str).map_err(|e| {
                let preview: String = args_str.chars().take(200).collect();
                anyhow::anyhow!(
                    "Failed to parse tool call arguments for tool '{name}' (id '{id}'): {e}; raw: {preview}"
                )
            })?;
            content.push(ContentBlock::ToolUse { id, name, input });
        }
    }

    Ok(Message {
        role: Role::Assistant,
        content,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_openai_response_text_content() {
        let resp = json!({
            "choices": [{"message": {"content": "Hello world", "role": "assistant"}}]
        });
        let msg = parse_openai_response(&resp).unwrap();
        assert!(matches!(msg.role, Role::Assistant));
        assert_eq!(msg.content.len(), 1);
        match &msg.content[0] {
            ContentBlock::Text { text } => assert_eq!(text, "Hello world"),
            _ => panic!("expected Text block"),
        }
    }

    #[test]
    fn parse_openai_response_tool_calls() {
        let resp = json!({
            "choices": [{"message": {
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "function": {"name": "run_command", "arguments": "{\"cmd\":\"ls\"}"}
                }]
            }}]
        });
        let msg = parse_openai_response(&resp).unwrap();
        assert_eq!(msg.content.len(), 1);
        match &msg.content[0] {
            ContentBlock::ToolUse { id, name, input } => {
                assert_eq!(id, "call_1");
                assert_eq!(name, "run_command");
                assert_eq!(input, &json!({"cmd": "ls"}));
            }
            _ => panic!("expected ToolUse block"),
        }
    }

    #[test]
    fn parse_openai_response_text_and_tool_calls() {
        let resp = json!({
            "choices": [{"message": {
                "content": "Let me run that",
                "tool_calls": [{
                    "id": "call_2",
                    "function": {"name": "read_file", "arguments": "{\"path\":\"/tmp/f\"}"}
                }]
            }}]
        });
        let msg = parse_openai_response(&resp).unwrap();
        assert_eq!(msg.content.len(), 2);
        assert!(
            matches!(&msg.content[0], ContentBlock::Text { text } if text == "Let me run that")
        );
        assert!(
            matches!(&msg.content[1], ContentBlock::ToolUse { name, .. } if name == "read_file")
        );
    }

    #[test]
    fn message_text_content_joins_text_blocks() {
        let message = Message {
            role: Role::Assistant,
            content: vec![
                ContentBlock::Text {
                    text: "hello".into(),
                },
                ContentBlock::ToolUse {
                    id: "t1".into(),
                    name: "search".into(),
                    input: json!({"q": "x"}),
                },
                ContentBlock::Text {
                    text: " world".into(),
                },
            ],
        };

        assert_eq!(message_text_content(&message), "hello world");
    }

    #[test]
    fn last_nonempty_text_content_skips_blank_blocks() {
        let message = Message {
            role: Role::Assistant,
            content: vec![
                ContentBlock::Text { text: "".into() },
                ContentBlock::Text {
                    text: "done".into(),
                },
                ContentBlock::ToolUse {
                    id: "t1".into(),
                    name: "search".into(),
                    input: json!({"q": "x"}),
                },
                ContentBlock::Text { text: "   ".into() },
            ],
        };

        assert_eq!(
            last_nonempty_text_content(&message).as_deref(),
            Some("done")
        );
    }

    #[test]
    fn parse_openai_response_empty_choices() {
        let resp = json!({"choices": []});
        assert!(parse_openai_response(&resp).is_err());
    }

    #[test]
    fn parse_openai_response_invalid_arguments_is_error() {
        let resp = json!({
            "choices": [{"message": {
                "content": null,
                "tool_calls": [{
                    "id": "call_3",
                    "function": {"name": "test", "arguments": "not json{{{"}
                }]
            }}]
        });
        let err = parse_openai_response(&resp)
            .expect_err("invalid tool-call arguments should fail parser");
        assert!(
            err.to_string()
                .contains("Failed to parse tool call arguments for tool 'test'"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parse_openai_response_non_string_arguments_is_error() {
        let resp = json!({
            "choices": [{"message": {
                "content": null,
                "tool_calls": [{
                    "id": "call_4",
                    "function": {"name": "test", "arguments": {"cmd": "ls"}}
                }]
            }}]
        });
        let err = parse_openai_response(&resp)
            .expect_err("non-string tool-call arguments should fail parser");
        assert!(
            err.to_string().contains(
                "Tool call arguments for tool 'test' (id 'call_4') must be a JSON string"
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parse_openai_response_missing_arguments_is_error() {
        let resp = json!({
            "choices": [{"message": {
                "content": null,
                "tool_calls": [{
                    "id": "call_5",
                    "function": {"name": "test"}
                }]
            }}]
        });
        let err = parse_openai_response(&resp)
            .expect_err("missing tool-call arguments should fail parser");
        assert!(
            err.to_string().contains(
                "Tool call arguments for tool 'test' (id 'call_5') must be a JSON string"
            ),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn message_serialization_roundtrip() {
        let msg = Message {
            role: Role::User,
            content: vec![ContentBlock::Text { text: "hi".into() }],
        };
        let serialized = serde_json::to_string(&msg).unwrap();
        let deserialized: Message = serde_json::from_str(&serialized).unwrap();
        assert!(matches!(deserialized.role, Role::User));
        assert_eq!(deserialized.content.len(), 1);
    }

    #[test]
    fn role_serialization_roundtrip() {
        for (role, expected) in [
            (Role::System, "\"system\""),
            (Role::User, "\"user\""),
            (Role::Assistant, "\"assistant\""),
            (Role::Tool, "\"tool\""),
        ] {
            let s = serde_json::to_string(&role).unwrap();
            assert_eq!(s, expected);
            let back: Role = serde_json::from_str(&s).unwrap();
            assert_eq!(std::mem::discriminant(&role), std::mem::discriminant(&back));
        }
    }

    #[test]
    fn create_provider_unknown_name_returns_error() {
        let config =
            crate::provider::bootstrap::provider_factory_config(&crate::config::Config::default());
        let result = create_provider("nonexistent", &config);
        let err = result.err().expect("should be an error");
        assert!(err.to_string().contains("Unknown provider"));
    }

    #[test]
    fn create_provider_openrouter_with_api_key() {
        let mut config = crate::config::Config::default();
        config.provider.openrouter = Some(crate::config::ProviderAuth {
            api_key: Some("test-key".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let provider_config = crate::provider::bootstrap::provider_factory_config(&config);
        let result = create_provider("openrouter", &provider_config);
        assert!(result.is_ok());
    }

    #[test]
    fn create_provider_anthropic_with_api_key() {
        let mut config = crate::config::Config::default();
        config.provider.anthropic = Some(crate::config::ProviderAuth {
            api_key: Some("test-key".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let provider_config = crate::provider::bootstrap::provider_factory_config(&config);
        let result = create_provider("anthropic", &provider_config);
        assert!(result.is_ok());
    }

    #[test]
    fn create_provider_openai_with_api_key() {
        let mut config = crate::config::Config::default();
        config.provider.openai = Some(crate::config::ProviderAuth {
            api_key: Some("test-key".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let provider_config = crate::provider::bootstrap::provider_factory_config(&config);
        let result = create_provider("openai", &provider_config);
        assert!(result.is_ok());
    }

    #[test]
    fn create_provider_gemini_without_config_returns_error() {
        let mut config = crate::config::Config::default();
        config.provider.gemini = None;
        let provider_config = crate::provider::bootstrap::provider_factory_config(&config);
        let result = create_provider("gemini", &provider_config);
        let err = result.err().expect("should be an error");
        assert!(err.to_string().contains("Gemini not configured"));
    }

    #[test]
    fn create_provider_ollama_without_config_uses_defaults() {
        let mut config = crate::config::Config::default();
        config.provider.ollama = None;
        let provider_config = crate::provider::bootstrap::provider_factory_config(&config);
        let result = create_provider("ollama", &provider_config);
        assert!(result.is_ok());
    }

    #[test]
    fn create_provider_gemini_with_api_key() {
        let mut config = crate::config::Config::default();
        config.provider.gemini = Some(crate::config::ProviderAuth {
            api_key: Some("test-key".into()),
            api_key_cmd: None,
            base_url: None,
        });
        let provider_config = crate::provider::bootstrap::provider_factory_config(&config);
        let result = create_provider("gemini", &provider_config);
        assert!(result.is_ok());
    }

    #[test]
    fn create_provider_sidecar_provider_uses_openai_compat_path() {
        let config = crate::config::Config::default();
        let provider_config = crate::provider::bootstrap::provider_factory_config(&config);
        let result = create_provider("copilot", &provider_config);
        assert!(result.is_ok());
    }

    #[test]
    fn with_transport_hint_adds_markers_without_removing_existing_extra_body() {
        let request = ChatRequest {
            model: "m".into(),
            system: "s".into(),
            messages: vec![],
            tools: vec![],
            tool_choice: ToolChoice::Auto,
            max_tokens: 1,
            stream: false,
            extra_body: Some(json!({"existing": true})),
            response_format: None,
        };

        let out = with_transport_hint(
            &request,
            &routing::TransportHint {
                base_url: "http://127.0.0.1:8317/v1".into(),
                strip_provider_prefix: true,
            },
        );
        assert_eq!(out.extra_body.as_ref().unwrap()["existing"], json!(true));
        assert_eq!(
            out.extra_body.as_ref().unwrap()["_transport_base_url"],
            json!("http://127.0.0.1:8317/v1")
        );
        assert_eq!(
            out.extra_body.as_ref().unwrap()["_transport_strip_provider_prefix"],
            json!(true)
        );
    }

    #[test]
    fn content_block_serialization_roundtrip() {
        let blocks = vec![
            ContentBlock::Text {
                text: "hello".into(),
            },
            ContentBlock::ToolUse {
                id: "id1".into(),
                name: "fn1".into(),
                input: json!({"key": "val"}),
            },
            ContentBlock::ToolResult {
                tool_use_id: "id1".into(),
                content: "result".into(),
                is_error: false,
            },
        ];
        for block in &blocks {
            let s = serde_json::to_string(block).unwrap();
            let back: ContentBlock = serde_json::from_str(&s).unwrap();
            let s2 = serde_json::to_string(&back).unwrap();
            assert_eq!(s, s2);
        }
    }
}
