use std::time::Duration;
use tokio::sync::mpsc;

use crate::provider::{
    ChatRequest, ContentBlock, LlmProvider, ProviderError, StreamEvent, ToolChoice, error_status,
};

pub fn is_retryable_error(e: &anyhow::Error) -> bool {
    if let Some(status) = error_status(e) {
        return status == 429 || status >= 500;
    }
    let msg = e.to_string();
    msg.contains("timeout") || msg.contains("timed out")
}

fn exhausted_chain_error(
    chain: &[String],
    failures: Vec<(String, anyhow::Error)>,
) -> anyhow::Error {
    let attempted_models = if chain.is_empty() {
        "no models configured".to_string()
    } else {
        format!("attempted models: {}", chain.join(", "))
    };

    let mut message = format!("All models in chain exhausted ({attempted_models})");
    if !failures.is_empty() {
        let failures: Vec<_> = failures.iter().map(|(at, e)| format!("{at}: {e}")).collect();
        message += &format!(". Failures: {}", failures.join(" | "));
    }
    // One failure that can pass makes the whole request worth another try.
    let deciding = failures
        .iter()
        .find(|(_, e)| is_retryable_error(e))
        .or(failures.last());
    let status = deciding.and_then(|(_, e)| error_status(e));
    ProviderError { status, message }.into()
}

pub async fn stream_with_complete_fallback(
    provider: &dyn LlmProvider,
    request: ChatRequest,
) -> anyhow::Result<mpsc::Receiver<StreamEvent>> {
    match provider.stream(request.clone()).await {
        Ok(rx) => Ok(rx),
        Err(e) => {
            tracing::warn!("Streaming failed, falling back to non-streaming: {e}");
            let response = provider.complete(request).await?;
            let (tx, rx) = mpsc::channel(8);
            tokio::spawn(async move {
                for block in &response.content {
                    match block {
                        ContentBlock::Text { text } => {
                            let _ = tx.send(StreamEvent::TextDelta(text.clone())).await;
                        }
                        ContentBlock::ToolUse { id, name, input } => {
                            let _ = tx
                                .send(StreamEvent::ToolUseStart {
                                    id: id.clone(),
                                    name: name.clone(),
                                })
                                .await;
                            let _ = tx.send(StreamEvent::ToolUseDelta(input.to_string())).await;
                            let _ = tx.send(StreamEvent::ToolUseEnd).await;
                        }
                        _ => {}
                    }
                }
                let _ = tx.send(StreamEvent::Done { usage: None }).await;
            });
            Ok(rx)
        }
    }
}

pub async fn call_chain_with_fallback_think(
    provider: &dyn LlmProvider,
    request: ChatRequest,
    chain: &[String],
    think: bool,
) -> anyhow::Result<(mpsc::Receiver<StreamEvent>, String)> {
    let mut failures = Vec::new();
    for (i, model) in chain.iter().enumerate() {
        let mut req = request.clone();
        req.model = effective_model_name_for_request(model, &request);
        let params = provider.reasoning_params(&req.model, think);
        // Claude does not think before a forced tool call.
        let claude_thinks = params.is_some() && req.model.contains("claude");
        if matches!(req.tool_choice, ToolChoice::Required)
            && (claude_thinks || !super::policy::accepts_forced_tool_use(&req.model))
        {
            req.tool_choice = ToolChoice::Auto;
        }
        if let Some(serde_json::Value::Object(params)) = params {
            let extra = req.extra_body.get_or_insert_with(|| serde_json::json!({}));
            for (field, value) in params {
                extra[field] = value;
            }
        }
        for attempt in 0..2 {
            match stream_with_complete_fallback(provider, req.clone()).await {
                Ok(rx) => return Ok((rx, model.clone())),
                Err(e) if is_retryable_error(&e) && attempt == 0 => {
                    tracing::warn!("Model {model} attempt {}: {e}, retrying...", attempt + 1);
                    failures.push((format!("{model} attempt {}", attempt + 1), e));
                    tokio::time::sleep(Duration::from_millis(500 * (attempt as u64 + 1))).await;
                    continue;
                }
                Err(e) if i < chain.len() - 1 => {
                    tracing::warn!(
                        "Model {model} failed: {e}, falling back to {}",
                        chain[i + 1]
                    );
                    failures.push((format!("{model} attempt {}", attempt + 1), e));
                    break;
                }
                Err(e) => {
                    failures.push((format!("{model} attempt {}", attempt + 1), e));
                    return Err(exhausted_chain_error(chain, failures));
                }
            }
        }
    }
    Err(exhausted_chain_error(chain, failures))
}

fn effective_model_name_for_request(model: &str, request: &ChatRequest) -> String {
    let Some(serde_json::Value::Object(extra)) = &request.extra_body else {
        return model.to_string();
    };
    let strip_provider_prefix = extra
        .get("_transport_strip_provider_prefix")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    super::routing::model_name_for_transport(model, strip_provider_prefix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_defaults;
    use crate::provider::{
        ChatRequest, ContentBlock, LlmProvider, Message, Role, StreamEvent, ToolChoice,
    };
    use serde_json::json;
    use std::sync::Arc;

    struct MockProvider {
        complete_result: Arc<dyn Fn() -> anyhow::Result<Message> + Send + Sync>,
        stream_result: Arc<dyn Fn() -> anyhow::Result<mpsc::Receiver<StreamEvent>> + Send + Sync>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for MockProvider {
        async fn complete(&self, _request: ChatRequest) -> anyhow::Result<Message> {
            (self.complete_result)()
        }
        async fn stream(
            &self,
            _request: ChatRequest,
        ) -> anyhow::Result<mpsc::Receiver<StreamEvent>> {
            (self.stream_result)()
        }
    }

    #[derive(Default)]
    struct FailingRecorder(std::sync::Mutex<Vec<(String, String)>>);

    #[async_trait::async_trait]
    impl LlmProvider for FailingRecorder {
        async fn complete(&self, _request: ChatRequest) -> anyhow::Result<Message> {
            anyhow::bail!("HTTP 400")
        }
        async fn stream(
            &self,
            request: ChatRequest,
        ) -> anyhow::Result<mpsc::Receiver<StreamEvent>> {
            let choice = format!("{:?}", request.tool_choice);
            self.0.lock().unwrap().push((request.model, choice));
            anyhow::bail!("HTTP 400")
        }
    }

    #[tokio::test]
    async fn chain_fits_the_request_to_each_model() {
        let provider = FailingRecorder::default();
        let chain = [
            "google/gemini-3-flash-preview",
            "anthropic/claude-sonnet-5.6",
            "anthropic/claude-sonnet-4.6",
        ]
        .map(String::from);
        let mut request = dummy_request();
        request.tool_choice = ToolChoice::Required;
        let result = call_chain_with_fallback_think(&provider, request, &chain, true).await;
        assert!(result.is_err());

        let seen = provider.0.into_inner().unwrap();
        let models: Vec<&str> = seen.iter().map(|(model, _)| model.as_str()).collect();
        assert_eq!(models, chain);
        let choices: Vec<&str> = seen.iter().map(|(_, choice)| choice.as_str()).collect();
        assert_eq!(choices, ["Required", "Auto", "Required"]);
    }

    fn dummy_request() -> ChatRequest {
        ChatRequest {
            model: "test".into(),
            system: "test".into(),
            messages: vec![],
            tools: vec![],
            tool_choice: ToolChoice::Auto,
            max_tokens: 100,
            stream: true,
            extra_body: None,
            response_format: None,
        }
    }

    #[tokio::test]
    async fn stream_with_complete_fallback_stream_ok() {
        let provider = MockProvider {
            complete_result: Arc::new(|| unreachable!("complete should not be called")),
            stream_result: Arc::new(|| {
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    let _ = tx.send(StreamEvent::TextDelta("hello".into())).await;
                    let _ = tx.send(StreamEvent::Done { usage: None }).await;
                });
                Ok(rx)
            }),
        };
        let mut rx = stream_with_complete_fallback(&provider, dummy_request())
            .await
            .unwrap();
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "hello"));
        let done = rx.recv().await.unwrap();
        assert!(matches!(done, StreamEvent::Done { .. }));
    }

    #[tokio::test]
    async fn stream_with_complete_fallback_falls_back() {
        let provider = MockProvider {
            complete_result: Arc::new(|| {
                Ok(Message {
                    role: Role::Assistant,
                    content: vec![ContentBlock::Text {
                        text: "fallback".into(),
                    }],
                })
            }),
            stream_result: Arc::new(|| Err(anyhow::anyhow!("stream not supported"))),
        };
        let mut rx = stream_with_complete_fallback(&provider, dummy_request())
            .await
            .unwrap();
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "fallback"));
        let done = rx.recv().await.unwrap();
        assert!(matches!(done, StreamEvent::Done { .. }));
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_first_succeeds() {
        let provider = MockProvider {
            complete_result: Arc::new(|| unreachable!("complete should not be called")),
            stream_result: Arc::new(|| {
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    let _ = tx.send(StreamEvent::TextDelta("ok".into())).await;
                    let _ = tx.send(StreamEvent::Done { usage: None }).await;
                });
                Ok(rx)
            }),
        };
        let chain = vec!["model-a".to_string(), "model-b".to_string()];
        let (mut rx, model) =
            call_chain_with_fallback_think(&provider, dummy_request(), &chain, false)
                .await
                .unwrap();
        assert_eq!(model, "model-a");
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "ok"));
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_falls_back_to_second() {
        let call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cc = call_count.clone();
        let provider = MockProvider {
            complete_result: Arc::new(|| Err(anyhow::anyhow!("complete also fails"))),
            stream_result: Arc::new(move || {
                let n = cc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n < 1 {
                    Err(anyhow::anyhow!("model not available"))
                } else {
                    let (tx, rx) = mpsc::channel(8);
                    tokio::spawn(async move {
                        let _ = tx.send(StreamEvent::TextDelta("from-b".into())).await;
                        let _ = tx.send(StreamEvent::Done { usage: None }).await;
                    });
                    Ok(rx)
                }
            }),
        };
        let chain = vec!["model-a".to_string(), "model-b".to_string()];
        let (mut rx, model) =
            call_chain_with_fallback_think(&provider, dummy_request(), &chain, false)
                .await
                .unwrap();
        assert_eq!(model, "model-b");
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "from-b"));
    }

    #[test]
    fn retryable_timeout() {
        let e = anyhow::anyhow!("connection timed out");
        assert!(is_retryable_error(&e));
    }

    #[test]
    fn retryable_timeout_keyword() {
        let e = anyhow::anyhow!("request timeout reached");
        assert!(is_retryable_error(&e));
    }

    #[test]
    fn not_retryable_generic() {
        let e = anyhow::anyhow!("something went wrong");
        assert!(!is_retryable_error(&e));
    }

    #[tokio::test]
    async fn stream_with_complete_fallback_tool_use_content() {
        let provider = MockProvider {
            complete_result: Arc::new(|| {
                Ok(Message {
                    role: Role::Assistant,
                    content: vec![ContentBlock::ToolUse {
                        id: "t1".into(),
                        name: "search".into(),
                        input: serde_json::json!({"q": "test"}),
                    }],
                })
            }),
            stream_result: Arc::new(|| Err(anyhow::anyhow!("stream fail"))),
        };
        let mut rx = stream_with_complete_fallback(&provider, dummy_request())
            .await
            .unwrap();
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::ToolUseStart { name, .. } if name == "search"));
        let delta = rx.recv().await.unwrap();
        assert!(matches!(delta, StreamEvent::ToolUseDelta(_)));
        let end = rx.recv().await.unwrap();
        assert!(matches!(end, StreamEvent::ToolUseEnd));
        let done = rx.recv().await.unwrap();
        assert!(matches!(done, StreamEvent::Done { .. }));
    }

    #[tokio::test]
    async fn stream_with_complete_fallback_both_fail() {
        let provider = MockProvider {
            complete_result: Arc::new(|| Err(anyhow::anyhow!("complete also fails"))),
            stream_result: Arc::new(|| Err(anyhow::anyhow!("stream fails"))),
        };
        let result = stream_with_complete_fallback(&provider, dummy_request()).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_all_fail() {
        let provider = MockProvider {
            complete_result: Arc::new(|| Err(anyhow::anyhow!("nope"))),
            stream_result: Arc::new(|| Err(anyhow::anyhow!("also nope"))),
        };
        let chain = vec!["model-a".to_string()];
        let result =
            call_chain_with_fallback_think(&provider, dummy_request(), &chain, false).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("model-a attempt 1"));
        assert!(err_msg.contains("also nope") || err_msg.contains("nope"));
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_empty_chain() {
        let provider = MockProvider {
            complete_result: Arc::new(|| unreachable!()),
            stream_result: Arc::new(|| unreachable!()),
        };
        let chain: Vec<String> = vec![];
        let result =
            call_chain_with_fallback_think(&provider, dummy_request(), &chain, false).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("exhausted"));
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_retries_on_retryable() {
        let call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cc = call_count.clone();
        let provider = MockProvider {
            complete_result: Arc::new(|| Err(http_error(503))),
            stream_result: Arc::new(move || {
                let n = cc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    Err(http_error(503))
                } else {
                    let (tx, rx) = mpsc::channel(8);
                    tokio::spawn(async move {
                        let _ = tx.send(StreamEvent::TextDelta("ok".into())).await;
                        let _ = tx.send(StreamEvent::Done { usage: None }).await;
                    });
                    Ok(rx)
                }
            }),
        };
        let chain = vec!["model-a".to_string()];
        let (mut rx, model) =
            call_chain_with_fallback_think(&provider, dummy_request(), &chain, false)
                .await
                .unwrap();
        assert_eq!(model, "model-a");
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "ok"));
    }

    #[tokio::test]
    async fn stream_with_complete_fallback_mixed_content() {
        let provider = MockProvider {
            complete_result: Arc::new(|| {
                Ok(Message {
                    role: Role::Assistant,
                    content: vec![
                        ContentBlock::Text {
                            text: "thinking".into(),
                        },
                        ContentBlock::ToolUse {
                            id: "t1".into(),
                            name: "search".into(),
                            input: serde_json::json!({"q": "test"}),
                        },
                    ],
                })
            }),
            stream_result: Arc::new(|| Err(anyhow::anyhow!("stream fail"))),
        };
        let mut rx = stream_with_complete_fallback(&provider, dummy_request())
            .await
            .unwrap();
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "thinking"));
        let tool_start = rx.recv().await.unwrap();
        assert!(matches!(tool_start, StreamEvent::ToolUseStart { name, .. } if name == "search"));
        let tool_delta = rx.recv().await.unwrap();
        assert!(matches!(tool_delta, StreamEvent::ToolUseDelta(_)));
        let tool_end = rx.recv().await.unwrap();
        assert!(matches!(tool_end, StreamEvent::ToolUseEnd));
        let done = rx.recv().await.unwrap();
        assert!(matches!(done, StreamEvent::Done { .. }));
    }

    #[tokio::test]
    async fn stream_with_complete_fallback_empty_content() {
        let provider = MockProvider {
            complete_result: Arc::new(|| {
                Ok(Message {
                    role: Role::Assistant,
                    content: vec![],
                })
            }),
            stream_result: Arc::new(|| Err(anyhow::anyhow!("no stream"))),
        };
        let mut rx = stream_with_complete_fallback(&provider, dummy_request())
            .await
            .unwrap();
        let done = rx.recv().await.unwrap();
        assert!(matches!(done, StreamEvent::Done { .. }));
    }

    #[tokio::test]
    async fn stream_with_complete_fallback_tool_result_block_ignored() {
        let provider = MockProvider {
            complete_result: Arc::new(|| {
                Ok(Message {
                    role: Role::Assistant,
                    content: vec![
                        ContentBlock::ToolResult {
                            tool_use_id: "tr1".into(),
                            content: "ignored".into(),
                            is_error: false,
                        },
                        ContentBlock::Text {
                            text: "after".into(),
                        },
                    ],
                })
            }),
            stream_result: Arc::new(|| Err(anyhow::anyhow!("no stream"))),
        };
        let mut rx = stream_with_complete_fallback(&provider, dummy_request())
            .await
            .unwrap();
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "after"));
        let done = rx.recv().await.unwrap();
        assert!(matches!(done, StreamEvent::Done { .. }));
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_with_thinking_enabled() {
        let provider = MockProvider {
            complete_result: Arc::new(|| unreachable!()),
            stream_result: Arc::new(|| {
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    let _ = tx.send(StreamEvent::TextDelta("thought".into())).await;
                    let _ = tx.send(StreamEvent::Done { usage: None }).await;
                });
                Ok(rx)
            }),
        };
        let chain = vec![model_defaults::GEMINI_25_PRO_OPENROUTER.to_string()];
        let (mut rx, model) =
            call_chain_with_fallback_think(&provider, dummy_request(), &chain, true)
                .await
                .unwrap();
        assert_eq!(model, model_defaults::GEMINI_25_PRO_OPENROUTER);
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "thought"));
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_extra_body_preserved() {
        let provider = MockProvider {
            complete_result: Arc::new(|| unreachable!()),
            stream_result: Arc::new(|| {
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    let _ = tx.send(StreamEvent::Done { usage: None }).await;
                });
                Ok(rx)
            }),
        };
        let chain = vec![model_defaults::GEMINI_3_PRO_OPENROUTER.to_string()];
        let mut req = dummy_request();
        req.extra_body = Some(serde_json::json!({"temperature": 0.5}));
        let (_, model) = call_chain_with_fallback_think(&provider, req, &chain, true)
            .await
            .unwrap();
        assert_eq!(model, model_defaults::GEMINI_3_PRO_OPENROUTER);
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_retries_on_retryable_then_succeeds() {
        let stream_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sc = stream_count.clone();
        let complete_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cc2 = complete_count.clone();
        let provider = MockProvider {
            complete_result: Arc::new(move || {
                cc2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(http_error(429))
            }),
            stream_result: Arc::new(move || {
                let n = sc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    Err(http_error(429))
                } else {
                    let (tx, rx) = mpsc::channel(8);
                    tokio::spawn(async move {
                        let _ = tx.send(StreamEvent::TextDelta("recovered".into())).await;
                        let _ = tx.send(StreamEvent::Done { usage: None }).await;
                    });
                    Ok(rx)
                }
            }),
        };
        let chain = vec!["model-a".to_string()];
        let (mut rx, model) =
            call_chain_with_fallback_think(&provider, dummy_request(), &chain, false)
                .await
                .unwrap();
        assert_eq!(model, "model-a");
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "recovered"));
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_retryable_exhausts_then_falls_back() {
        let call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cc = call_count.clone();
        let provider = MockProvider {
            complete_result: Arc::new(|| Err(anyhow::anyhow!("complete also fails"))),
            stream_result: Arc::new(move || {
                let n = cc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n < 1 {
                    Err(anyhow::anyhow!("non-retryable model error"))
                } else {
                    let (tx, rx) = mpsc::channel(8);
                    tokio::spawn(async move {
                        let _ = tx.send(StreamEvent::TextDelta("from-b".into())).await;
                        let _ = tx.send(StreamEvent::Done { usage: None }).await;
                    });
                    Ok(rx)
                }
            }),
        };
        let chain = vec!["model-a".to_string(), "model-b".to_string()];
        let (mut rx, model) =
            call_chain_with_fallback_think(&provider, dummy_request(), &chain, false)
                .await
                .unwrap();
        assert_eq!(model, "model-b");
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "from-b"));
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_no_extra_body() {
        let provider = MockProvider {
            complete_result: Arc::new(|| unreachable!()),
            stream_result: Arc::new(|| {
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    let _ = tx.send(StreamEvent::Done { usage: None }).await;
                });
                Ok(rx)
            }),
        };
        let chain = vec!["model-x".to_string()];
        let mut req = dummy_request();
        req.extra_body = None;
        let (_, model) = call_chain_with_fallback_think(&provider, req, &chain, false)
            .await
            .unwrap();
        assert_eq!(model, "model-x");
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_retryable_exhausts_both_attempts_then_falls_back() {
        let call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cc = call_count.clone();
        let provider = MockProvider {
            complete_result: Arc::new(|| Err(http_error(429))),
            stream_result: Arc::new(move || {
                let n = cc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n < 2 {
                    Err(http_error(429))
                } else {
                    let (tx, rx) = mpsc::channel(8);
                    tokio::spawn(async move {
                        let _ = tx.send(StreamEvent::TextDelta("from-b".into())).await;
                        let _ = tx.send(StreamEvent::Done { usage: None }).await;
                    });
                    Ok(rx)
                }
            }),
        };
        let chain = vec!["model-a".to_string(), "model-b".to_string()];
        let (mut rx, model) =
            call_chain_with_fallback_think(&provider, dummy_request(), &chain, false)
                .await
                .unwrap();
        assert_eq!(model, "model-b");
        let first = rx.recv().await.unwrap();
        assert!(matches!(first, StreamEvent::TextDelta(t) if t == "from-b"));
    }

    #[tokio::test]
    async fn call_chain_with_fallback_think_with_think_and_no_extra_body() {
        let provider = MockProvider {
            complete_result: Arc::new(|| unreachable!()),
            stream_result: Arc::new(|| {
                let (tx, rx) = mpsc::channel(8);
                tokio::spawn(async move {
                    let _ = tx.send(StreamEvent::Done { usage: None }).await;
                });
                Ok(rx)
            }),
        };
        let chain = vec![model_defaults::GEMINI_25_PRO_OPENROUTER.to_string()];
        let mut req = dummy_request();
        req.extra_body = None;
        let (_, model) = call_chain_with_fallback_think(&provider, req, &chain, true)
            .await
            .unwrap();
        assert_eq!(model, model_defaults::GEMINI_25_PRO_OPENROUTER);
    }

    #[test]
    fn effective_model_name_for_request_strips_prefix_when_transport_is_sidecar() {
        let request = ChatRequest {
            model: "unused".into(),
            system: "unused".into(),
            messages: vec![],
            tools: vec![],
            tool_choice: ToolChoice::Auto,
            max_tokens: 1,
            stream: false,
            extra_body: Some(json!({
                "_transport_base_url": crate::provider::bootstrap::cliproxy_base_url(),
                "_transport_strip_provider_prefix": true
            })),
            response_format: None,
        };

        let effective = effective_model_name_for_request("anthropic/claude-sonnet-4.6", &request);
        assert_eq!(effective, "claude-sonnet-4.6");
    }

    #[test]
    fn effective_model_name_for_request_keeps_model_without_transport_marker() {
        let request = ChatRequest {
            model: "unused".into(),
            system: "unused".into(),
            messages: vec![],
            tools: vec![],
            tool_choice: ToolChoice::Auto,
            max_tokens: 1,
            stream: false,
            extra_body: None,
            response_format: None,
        };

        let effective = effective_model_name_for_request("anthropic/claude-sonnet-4.6", &request);
        assert_eq!(effective, "anthropic/claude-sonnet-4.6");
    }

    #[test]
    fn is_retryable_error_timed_out() {
        let e = anyhow::anyhow!("request timed out after 30s");
        assert!(is_retryable_error(&e));
    }

    #[test]
    fn is_retryable_error_non_retryable() {
        let e = anyhow::anyhow!("invalid API key");
        assert!(!is_retryable_error(&e));
    }

    #[tokio::test]
    async fn stream_with_complete_fallback_complete_also_fails() {
        let provider = MockProvider {
            complete_result: Arc::new(|| Err(anyhow::anyhow!("complete broken"))),
            stream_result: Arc::new(|| Err(anyhow::anyhow!("stream broken"))),
        };
        let result = stream_with_complete_fallback(&provider, dummy_request()).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("complete broken"));
    }

    fn http_error(status: u16) -> anyhow::Error {
        ProviderError {
            status: Some(status),
            message: format!("API error {status}"),
        }
        .into()
    }

    #[test]
    fn the_status_decides_whether_to_retry() {
        for status in [429, 500, 502, 503, 504, 529] {
            assert!(is_retryable_error(&http_error(status)), "{status}");
        }
        for status in [400, 401, 403, 404] {
            assert!(!is_retryable_error(&http_error(status)), "{status}");
        }
    }

    /// Sends a request through the chain to a server that always gives this answer.
    async fn ask_failing_server(status: u16, text: &str) -> (anyhow::Error, usize) {
        use crate::provider::openai_compat::{OpenAICompatProvider, OpenAICompatProviderConfig};
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers};
        let server = MockServer::start().await;
        Mock::given(matchers::any())
            .respond_with(ResponseTemplate::new(status).set_body_string(text))
            .mount(&server)
            .await;
        let provider = OpenAICompatProvider::new(OpenAICompatProviderConfig {
            api_key: zeroize::Zeroizing::new("key".into()),
            base_url: server.uri(),
            strip_provider_prefix: false,
            fallback_model: None,
            extra_headers: vec![],
            timeout_seconds: 10,
            debug_provider_name: "test".into(),
        })
        .unwrap();
        let chain = ["model-a".to_string()];
        let error = call_chain_with_fallback_think(&provider, dummy_request(), &chain, false)
            .await
            .unwrap_err();
        (error, server.received_requests().await.unwrap().len())
    }

    #[tokio::test]
    async fn digits_in_the_text_do_not_make_an_error_retryable() {
        let (error, requests) =
            ask_failing_server(400, "maximum context length is 150000 tokens").await;
        assert!(!is_retryable_error(&error), "{error}");
        // One with streaming and one without.
        assert_eq!(requests, 2);
    }

    #[tokio::test]
    async fn a_failed_chain_keeps_the_status() {
        let (error, requests) = ask_failing_server(500, "boom").await;
        assert_eq!(error_status(&error), Some(500));
        assert!(error.to_string().contains("boom"), "{error}");
        // Both ways again after a pause.
        assert_eq!(requests, 4);
    }

    #[test]
    fn one_passing_failure_makes_the_chain_retryable() {
        let chain = ["a".to_string(), "b".to_string()];
        let failures = [("a attempt 1", 429), ("b attempt 1", 404)]
            .map(|(at, status)| (at.to_string(), http_error(status)));
        let error = exhausted_chain_error(&chain, failures.into());
        assert_eq!(error_status(&error), Some(429));
    }

    /// The body that a provider gets for a request, without and with thinking mode.
    async fn bodies(provider: &str, model: &str) -> [serde_json::Value; 2] {
        use crate::provider::{ActiveProvider, ProviderFactoryConfig};
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers};
        let server = MockServer::start().await;
        Mock::given(matchers::any())
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let mut config = crate::config::Config::default();
        let auth = Some(crate::config::ProviderAuth {
            api_key: Some("key".into()),
            api_key_cmd: None,
            base_url: Some(server.uri()),
        });
        match provider {
            "anthropic" => config.provider.anthropic = auth,
            "openai" => config.provider.openai = auth,
            _ => config.provider.openrouter = auth,
        }
        let config: ProviderFactoryConfig =
            crate::provider::bootstrap::provider_factory_config(&config);
        let active =
            ActiveProvider::from_factory(provider, &config, crate::provider::create_provider)
                .unwrap();
        for think in [false, true] {
            let mut request = dummy_request();
            request.tool_choice = ToolChoice::Required;
            request.tools = vec![crate::tools::ToolDefinition {
                name: "done".into(),
                description: "d".into(),
                parameters: json!({"type": "object", "properties": {}}),
            }];
            let request = active.prepare_request(request);
            let chain = [model.to_string()];
            call_chain_with_fallback_think(active.provider(), request, &chain, think)
                .await
                .unwrap();
        }
        let requests = server.received_requests().await.unwrap();
        [0, 1].map(|at| requests[at].body_json().unwrap())
    }

    #[tokio::test]
    async fn thinking_mode_changes_the_request() {
        for (provider, model, expected) in [
            (
                "anthropic",
                "claude-sonnet-4-6",
                vec!["output_config", "thinking", "tool_choice"],
            ),
            ("anthropic", "claude-haiku-4-5", vec![]),
            ("openai", "gpt-5.2", vec!["reasoning_effort"]),
            (
                "openrouter",
                "anthropic/claude-opus-4.6",
                vec!["reasoning", "tool_choice"],
            ),
        ] {
            let [plain, think] = bodies(provider, model).await;
            let fields = think.as_object().unwrap().iter();
            let changed: Vec<_> = fields
                .filter(|(field, value)| plain.get(field.as_str()) != Some(value))
                .map(|(field, _)| field)
                .collect();
            assert_eq!(changed, expected, "{provider} {model}");
        }
    }
}
