use crate::config::Config;
use crate::provider::{self, ChatRequest, ContentBlock, Message, Role, ToolChoice};
use crate::tools::{ToolInvocationContext, ToolInvocationResult};
use serde_json::json;
use std::time::Duration;

/// Parallel's hosted search answers without an account or an API key.
const PARALLEL_URL: &str = "https://mcp.parallel.ai/mcp?tools=web_search";
const PARALLEL_TIMEOUT: Duration = Duration::from_secs(30);
/// Keeps a page of results small enough for the model that reads it.
const MAX_EXCERPT_CHARS: usize = 1500;
const NO_RESULTS: &str = "No results returned.";

/// Async because it makes an outgoing HTTP request to the web search provider API.
pub async fn invoke(
    input: &serde_json::Value,
    ctx: &ToolInvocationContext<'_>,
) -> anyhow::Result<ToolInvocationResult> {
    let query = input["query"].as_str().unwrap_or("");
    Ok(ToolInvocationResult::from_result(
        execute(query, ctx.config, PARALLEL_URL).await,
    ))
}

async fn execute(query: &str, config: &Config, parallel_url: &str) -> anyhow::Result<String> {
    if config.web_search.provider == "parallel" {
        let arguments = json!({ "objective": query, "search_queries": [query] });
        let reply =
            crate::mcp::call_http_tool(parallel_url, PARALLEL_TIMEOUT, "web_search", arguments)
                .await?;
        return Ok(format_parallel_reply(&reply));
    }
    execute_with_provider_factory(query, config, provider::create_provider).await
}

/// Title, URL, date and excerpts of each result, without the JSON around them.
fn format_parallel_reply(reply: &str) -> String {
    let parsed: serde_json::Value = serde_json::from_str(reply).unwrap_or_default();
    let Some(results) = parsed["results"].as_array() else {
        return crate::util::truncate(reply, 10 * MAX_EXCERPT_CHARS);
    };
    if results.is_empty() {
        return NO_RESULTS.into();
    }
    let format_result = |result: &serde_json::Value| {
        let field = |name: &str| result[name].as_str().unwrap_or_default().to_string();
        let excerpts: Vec<&str> = result["excerpts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|excerpt| excerpt.as_str())
            .collect();
        let excerpts = crate::util::truncate(&excerpts.join("\n"), MAX_EXCERPT_CHARS);
        let mut parts = vec![
            field("title"),
            field("url"),
            field("publish_date"),
            excerpts,
        ];
        parts.retain(|part| !part.is_empty());
        parts.join("\n")
    };
    let results: Vec<String> = results.iter().map(format_result).collect();
    results.join("\n\n")
}

fn build_request(query: &str, config: &Config) -> anyhow::Result<ChatRequest> {
    let ws_provider_name = &config.web_search.provider;
    let ws_model = &config.web_search.model;
    // The model name alone cannot tell: the default search model looks capable everywhere.
    if ws_provider_name == "ollama" {
        anyhow::bail!(
            "Web search not available with provider ollama. \
             Set [web_search] provider to \"parallel\" (no API key needed), openrouter \
             or another search-capable provider."
        );
    }
    let model_caps = crate::config::model_capabilities(ws_provider_name, ws_model);
    if !model_caps.supports_web_search {
        anyhow::bail!(
            "Web search requires a search-capable provider/model. \
             Set [web_search] provider to \"parallel\" (no API key needed) or use a \
             supported combination instead of {}/{}.",
            ws_provider_name,
            ws_model
        );
    }

    Ok(ChatRequest {
        model: ws_model.clone(),
        system:
            "Provide a concise factual answer with sources. If web retrieval is available, use it and cite URLs."
                .into(),
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::Text {
                text: query.to_string(),
            }],
        }],
        tools: vec![],
        tool_choice: ToolChoice::None,
        max_tokens: 1024,
        stream: false,
        extra_body: Some(json!({ "web_search_options": {} })),
        response_format: None,
    })
}

fn response_text(response: &Message) -> String {
    response
        .content
        .iter()
        .filter_map(|b| {
            if let ContentBlock::Text { text } = b {
                Some(text.as_str())
            } else {
                None
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

async fn execute_request(
    request: ChatRequest,
    provider: &provider::ActiveProvider,
) -> anyhow::Result<String> {
    let response = provider.complete(request).await?;
    let text = response_text(&response);

    if text.is_empty() {
        Ok(NO_RESULTS.into())
    } else {
        Ok(text)
    }
}

async fn execute_with_provider_builder<F>(
    query: &str,
    config: &Config,
    build_provider: F,
) -> anyhow::Result<String>
where
    F: FnOnce() -> anyhow::Result<provider::ActiveProvider>,
{
    let request = build_request(query, config)?;
    let provider = build_provider()?;
    execute_request(request, &provider).await
}

#[cfg(test)]
async fn execute_with_active_provider(
    query: &str,
    config: &Config,
    provider: &provider::ActiveProvider,
) -> anyhow::Result<String> {
    let request = build_request(query, config)?;
    execute_request(request, provider).await
}

async fn execute_with_provider_factory<F>(
    query: &str,
    config: &Config,
    provider_factory: F,
) -> anyhow::Result<String>
where
    F: Fn(&str, &provider::ProviderFactoryConfig) -> anyhow::Result<Box<dyn provider::LlmProvider>>,
{
    let ws_provider_name = &config.web_search.provider;
    let provider_cfg = crate::provider::bootstrap::provider_factory_config(config);
    execute_with_provider_builder(query, config, || {
        provider::ActiveProvider::from_factory(ws_provider_name, &provider_cfg, provider_factory)
            .map_err(|e| {
                anyhow::anyhow!(
                    "{e}. Set [web_search] provider to \"parallel\" to search without an API key."
                )
            })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct StubProvider {
        message: Message,
        captured_request: Option<Arc<Mutex<Option<ChatRequest>>>>,
    }

    #[async_trait::async_trait]
    impl provider::LlmProvider for StubProvider {
        async fn complete(&self, request: ChatRequest) -> anyhow::Result<Message> {
            if let Some(captured) = &self.captured_request {
                *captured.lock().expect("lock captured request") = Some(request);
            }
            Ok(self.message.clone())
        }

        async fn stream(
            &self,
            _request: ChatRequest,
        ) -> anyhow::Result<tokio::sync::mpsc::Receiver<provider::StreamEvent>> {
            anyhow::bail!("stream not used in web_search tool")
        }
    }

    fn config_without_search_model() -> Config {
        let mut config = Config::default();
        config.web_search.model = "google/gemini-3-flash-preview".into();
        config
    }

    // Issue #14: search without a key, whatever credentials the config holds.
    #[tokio::test]
    async fn parallel_search_returns_sources_and_sends_no_credentials() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::body_partial_json};
        let config: Config = toml::from_str(
            r#"
            [provider.openrouter]
            api_key = "sk-saved"
            [web_search]
            provider = "parallel"
            [mcp.servers.parallel]
            url = "https://mcp.parallel.ai/mcp"
            bearer_token = "sk-saved"
            headers = { "x-api-key" = "sk-saved" }
            "#,
        )
        .unwrap();
        let results = json!({"results": [
            {"title": "Rust 1.97", "url": "https://blog.rust-lang.org/1.97", "publish_date": "2026-12-01",
             "excerpts": ["Rust 1.97 is out.", "x".repeat(5000)]},
            {"title": null, "url": "https://example.com/b", "publish_date": null, "excerpts": null},
        ]});
        let result = json!({"isError": false,
            "content": [{"type": "text", "text": results.to_string()}]});
        let event = json!({"jsonrpc": "2.0", "id": 2, "result": result});

        let server = MockServer::start().await;
        Mock::given(body_partial_json(json!({"method": "initialize"})))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("mcp-session-id", "s1")
                    .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": {}})),
            )
            .mount(&server)
            .await;
        Mock::given(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
        let arguments = json!({"objective": "latest rust", "search_queries": ["latest rust"]});
        Mock::given(body_partial_json(json!({"method": "tools/call",
            "params": {"name": "web_search", "arguments": arguments}})))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            format!("event: message\ndata: {event}\n\n"),
            "text/event-stream",
        ))
        .expect(1)
        .mount(&server)
        .await;

        let output = execute("latest rust", &config, &server.uri())
            .await
            .unwrap();

        assert!(output.starts_with(
            "Rust 1.97\nhttps://blog.rust-lang.org/1.97\n2026-12-01\nRust 1.97 is out.\nxxx"
        ));
        assert!(output.ends_with("[... truncated]\n\nhttps://example.com/b"));
        assert!(output.len() < 2000, "{}", output.len());
        for request in server.received_requests().await.unwrap() {
            assert!(!format!("{:?}", request.headers).contains("sk-saved"));
            assert!(!request.headers.contains_key("authorization"));
            assert!(!String::from_utf8_lossy(&request.body).contains("sk-saved"));
        }
    }

    #[test]
    fn parallel_replies_without_results_stay_readable() {
        assert_eq!(format_parallel_reply(r#"{"results": []}"#), NO_RESULTS);
        assert_eq!(format_parallel_reply("plain text"), "plain text");
    }

    #[tokio::test]
    async fn execute_returns_provider_specific_ollama_message() {
        let mut config = Config::default();
        config.web_search.provider = "ollama".into();

        let err = execute_with_provider_factory("latest rust release", &config, |_name, _cfg| {
            anyhow::bail!("factory failed")
        })
        .await
        .expect_err("expected error");

        assert!(
            err.to_string()
                .contains("Web search not available with provider ollama"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn execute_joins_text_blocks_and_sets_request_fields() {
        let mut config = Config::default();
        config.web_search.provider = "openai".into();
        config.web_search.model = "gpt-5.2".into();
        let captured_request: Arc<Mutex<Option<ChatRequest>>> = Arc::new(Mutex::new(None));
        let captured_request_for_provider = Arc::clone(&captured_request);
        let provider = provider::ActiveProvider::new(
            Box::new(StubProvider {
                captured_request: Some(Arc::clone(&captured_request_for_provider)),
                message: Message {
                    role: Role::Assistant,
                    content: vec![
                        ContentBlock::Text {
                            text: "line 1".into(),
                        },
                        ContentBlock::ToolUse {
                            id: "ignored".into(),
                            name: "tool".into(),
                            input: serde_json::json!({}),
                        },
                        ContentBlock::Text {
                            text: "line 2".into(),
                        },
                    ],
                },
            }),
            None,
        );

        let output = execute_with_active_provider("find docs", &config, &provider)
            .await
            .expect("execute should succeed");

        assert_eq!(output, "line 1\nline 2");
        let request = captured_request
            .lock()
            .expect("lock captured request")
            .clone()
            .expect("request should be captured");
        assert_eq!(request.model, config.web_search.model);
        assert!(matches!(request.tool_choice, ToolChoice::None));
        assert!(!request.stream);
        assert_eq!(request.max_tokens, 1024);
        assert!(
            request
                .extra_body
                .as_ref()
                .and_then(|extra| extra.get("web_search_options"))
                .is_some()
        );
        assert_eq!(request.messages.len(), 1);
        assert!(matches!(request.messages[0].role, Role::User));
        assert!(matches!(
            request.messages[0].content.as_slice(),
            [ContentBlock::Text { text }] if text == "find docs"
        ));
    }

    #[tokio::test]
    async fn execute_sets_web_search_options_for_supported_models() {
        let mut config = Config::default();
        config.web_search.provider = "openai".into();
        config.web_search.model = "gpt-5.2".into();
        let captured_request: Arc<Mutex<Option<ChatRequest>>> = Arc::new(Mutex::new(None));
        let captured_request_for_provider = Arc::clone(&captured_request);
        let provider = provider::ActiveProvider::new(
            Box::new(StubProvider {
                captured_request: Some(Arc::clone(&captured_request_for_provider)),
                message: Message {
                    role: Role::Assistant,
                    content: vec![ContentBlock::Text {
                        text: "result".into(),
                    }],
                },
            }),
            None,
        );

        let _ = execute_with_active_provider("latest rust release", &config, &provider)
            .await
            .expect("execute should succeed");

        let request = captured_request
            .lock()
            .expect("lock captured request")
            .clone()
            .expect("request should be captured");
        assert_eq!(
            request.extra_body,
            Some(json!({ "web_search_options": {} }))
        );
    }

    #[tokio::test]
    async fn execute_returns_default_when_provider_returns_no_text() {
        let mut config = Config::default();
        config.web_search.provider = "openai".into();
        config.web_search.model = "gpt-5.2".into();
        let provider = provider::ActiveProvider::new(
            Box::new(StubProvider {
                captured_request: None,
                message: Message {
                    role: Role::Assistant,
                    content: vec![ContentBlock::ToolUse {
                        id: "id".into(),
                        name: "noop".into(),
                        input: serde_json::json!({}),
                    }],
                },
            }),
            None,
        );
        let output = execute_with_active_provider("find docs", &config, &provider)
            .await
            .expect("execute should succeed");

        assert_eq!(output, "No results returned.");
    }

    #[tokio::test]
    async fn execute_propagates_non_ollama_factory_errors() {
        let mut config = Config::default();
        config.web_search.provider = "openai".into();
        config.web_search.model = "gpt-5.2".into();

        let err = execute_with_provider_builder("find docs", &config, || {
            anyhow::bail!("provider init failed")
        })
        .await
        .expect_err("expected error");

        assert!(err.to_string().contains("provider init failed"));
    }

    #[tokio::test]
    async fn execute_rejects_non_search_capable_provider_model() {
        let config = config_without_search_model();

        let err = execute_with_provider_factory("find docs", &config, |_name, _cfg| {
            anyhow::bail!("provider factory should not be called")
        })
        .await
        .expect_err("expected unsupported capability error");

        assert!(
            err.to_string()
                .contains("Web search requires a search-capable provider/model"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn invoke_wraps_unsupported_config_as_failure_outcome() {
        let config = config_without_search_model();
        let ctx = ToolInvocationContext::standalone(&config, false);
        let outcome = invoke(&serde_json::json!({"query": "find docs"}), &ctx)
            .await
            .expect("invoke should succeed");

        let (content, is_error) = outcome.into_outcome_or_failure("web_search").into_parts();
        assert!(is_error);
        assert!(content.contains("search-capable provider/model"));
    }
}
