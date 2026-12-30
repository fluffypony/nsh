mod coding_agent;
mod prompt;
mod tool_health;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::json_display::emit;
use crate::stream_consumer::wait_for_cancel;
use crate::{config::Config, context, daemon_db::DbAccess, provider::*, streaming, tools};
use std::collections::{HashMap, HashSet};

pub use prompt::build_system_prompt;

type ToolFuture = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = (String, String, Result<tools::ToolInvocationOutcome, String>),
            >,
    >,
>;

/// The text of a tool that ends the query, in JSON mode.
fn emit_result(text: &str) {
    emit(&serde_json::json!({"type": "result", "result": text}));
}

fn display_tool_error(error: &str, json_output: bool) {
    if json_output {
        let event = serde_json::json!({
            "type": "tool_error",
            "error": error,
            "report_url": "https://github.com/fluffypony/nsh/issues/new"
        });
        emit(&event);
    } else {
        eprintln!(
            "  \x1b[31m↳ tool error: {}\x1b[0m",
            crate::util::visible(&crate::util::truncate(error, 300))
        );
        eprintln!(
            "  \x1b[2m↳ if this persists, report at: https://github.com/fluffypony/nsh/issues/new\x1b[0m"
        );
    }
}

/// The results of the tool calls in one reply. Each call gets its entry in the audit log
/// together with its result, so that a query that is cut off leaves a trace too.
struct ToolResults<'a> {
    blocks: Vec<ContentBlock>,
    /// The calls without an entry so far
    open_calls: Vec<&'a ContentBlock>,
    ctx: &'a tools::ToolInvocationContext<'a>,
}

impl<'a> ToolResults<'a> {
    fn new(reply: &'a Message, ctx: &'a tools::ToolInvocationContext<'a>) -> Self {
        crate::audit::forget_own_entry();
        Self {
            blocks: Vec::new(),
            open_calls: reply.content.iter().collect(),
            ctx,
        }
    }

    fn push(&mut self, result: ContentBlock) {
        if let ContentBlock::ToolResult { tool_use_id, is_error, .. } = &result {
            self.log(tool_use_id, *is_error);
        }
        self.blocks.push(result);
    }

    fn has_error(&self) -> bool {
        self.blocks
            .iter()
            .any(|result| matches!(result, ContentBlock::ToolResult { is_error: true, .. }))
    }

    /// For `push`, and for the tools that end the loop without a result.
    fn log(&mut self, call_id: &str, is_error: bool) {
        let is_call = |block: &&ContentBlock| {
            matches!(block, ContentBlock::ToolUse { id, .. } if id == call_id)
        };
        if let Some(position) = self.open_calls.iter().position(is_call)
            && let ContentBlock::ToolUse { name, input, .. } = self.open_calls.remove(position)
            && let Err(error) = crate::audit::log_tool_call(self.ctx, name, input, is_error)
        {
            display_tool_error(&format!("{error:#}"), self.ctx.json_output);
        }
    }
}

fn push_wrapped_tool_result(
    tool_results: &mut ToolResults<'_>,
    tool_use_id: String,
    tool_name: &str,
    content: &str,
    is_error: bool,
    boundary: &str,
) {
    let wrapped = crate::security::wrap_tool_result(tool_name, content, boundary);
    tool_results.push(ContentBlock::ToolResult {
        tool_use_id,
        content: wrapped,
        is_error,
    });
}

fn build_relevant_history_xml(hits: &[crate::db::HistoryMatch], config: &Config) -> String {
    let mut xml = String::new();
    if hits.is_empty() {
        return xml;
    }
    let clean = |text: &str| {
        crate::util::xml_escape(&crate::redact::redact_secrets(text, &config.redaction))
    };
    xml.push_str("<relevant_history_from_db>\n");
    for hit in hits {
        xml.push_str("  <entry>\n");
        xml.push_str(&format!(
            "    <historical_command>{}</historical_command>\n",
            clean(&hit.command)
        ));
        if let Some(summary) = &hit.summary {
            xml.push_str(&format!("    <summary>{}</summary>\n", clean(summary)));
        }
        xml.push_str("  </entry>\n");
    }
    xml.push_str("</relevant_history_from_db>\n");
    xml
}

/// Apply the standard redact → sanitize pipeline to tool output content.
fn finalize_tool_content(content: &str, config: &Config) -> String {
    let redacted = crate::redact::redact_secrets(content, &config.redaction);
    crate::security::sanitize_tool_output(&redacted)
}

/// Push a tool result from a `Result<ToolInvocationOutcome>`, handling
/// the Ok/Err conversion, redaction, sanitization, wrapping with boundary,
/// and appending to results.
fn push_outcome_tool_result(
    tool_results: &mut ToolResults<'_>,
    tool_use_id: String,
    tool_name: &str,
    result: anyhow::Result<tools::ToolInvocationOutcome>,
    boundary: &str,
    config: &Config,
) {
    let (content, is_error) = match result {
        Ok(outcome) => outcome.into_parts(),
        Err(e) => (format!("Error: {e}"), true),
    };
    let finalized = finalize_tool_content(&content, config);
    push_wrapped_tool_result(tool_results, tool_use_id, tool_name, &finalized, is_error, boundary);
}

/// Wraps a tool future with timeout handling.
/// When nobody can answer: auto-extends once, then returns timeout error.
/// In interactive mode: prompts user to continue waiting.
async fn execute_with_timeout<F, T>(
    fut: F,
    tool_name: &str,
    timeout_secs: u64,
    extension_secs: u64,
    unattended: bool,
) -> Result<T, String>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    let mut total_elapsed = 0u64;
    let initial_timeout = timeout_secs.max(1);
    let extension_timeout = extension_secs.max(1);
    let mut current_timeout = initial_timeout;
    let mut used_auto_extension = false;

    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(current_timeout), &mut fut).await
        {
            Ok(result) => return Ok(result),
            Err(_) => {
                total_elapsed = total_elapsed.saturating_add(current_timeout);

                // The user thinks about a question, so the tool is not slow
                if tools::runtime::tty_prompts::is_waiting_for_an_answer() {
                    continue;
                }

                if unattended {
                    // Auto-extend once, then fail fast with diagnostics.
                    if !used_auto_extension {
                        used_auto_extension = true;
                        current_timeout = extension_timeout;
                        eprintln!(
                            "\x1b[2m  ↳ {} still running ({}s), auto-extending by {}s...\x1b[0m",
                            tool_name, total_elapsed, extension_timeout
                        );
                        continue;
                    }
                    return Err(format!(
                        "Tool '{}' timed out after {}s (including one extension). Try a different approach.",
                        tool_name, total_elapsed
                    ));
                }

                // Interactive: ask user
                let question = format!(
                    "\n  \x1b[1;33m⏱ Tool '{tool_name}' has been running for {total_elapsed}s\n  \
                     Continue waiting? [Y/n] \x1b[0m"
                );
                let keep_waiting = tokio::task::spawn_blocking(move || {
                    crate::tools::prompt_tty_confirmation_default_yes(&question)
                })
                .await;
                if !matches!(keep_waiting, Ok(Ok(true))) {
                    return Err(format!(
                        "Tool '{}' cancelled by user after {}s timeout. Try a different approach.",
                        tool_name, total_elapsed
                    ));
                }
                // Continue waiting with extension window to avoid repeated prompts.
                current_timeout = extension_timeout;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct QueryOptions {
    pub think: bool,
    pub private: bool,
    pub force_autorun: bool,
    pub json_output: bool,
}

impl QueryOptions {
    /// Whether nsh must decide by itself when it would ask the user to wait or to try again.
    fn unattended(&self) -> bool {
        self.force_autorun || self.json_output
    }

    fn max_reply_tokens(&self) -> u32 {
        if self.think {
            MAX_THINKING_REPLY_TOKENS
        } else {
            MAX_REPLY_TOKENS
        }
    }
}

struct QueryPromptState {
    query: String,
    original_query: String,
    boundary: String,
    xml_context: String,
    system: String,
    messages: Vec<Message>,
}

struct QueryToolRuntime {
    skills: Vec<crate::skills::Skill>,
    mcp_client: Arc<tokio::sync::Mutex<crate::mcp::McpClient>>,
    tool_defs: Vec<tools::ToolDefinition>,
    class_tools: HashMap<String, Vec<tools::ToolDefinition>>,
    loaded_classes: HashSet<String>,
    mcp_tool_names: HashSet<String>,
}

struct QueryLlmRuntime {
    cancelled: Arc<AtomicBool>,
    provider: ActiveProvider,
    chain: Vec<String>,
}

struct QuerySession<'a> {
    config: &'a Config,
    db: &'a dyn DbAccess,
    session_id: &'a str,
    opts: QueryOptions,
    display: streaming::StreamDisplay,
    prompt: QueryPromptState,
    llm: QueryLlmRuntime,
    tools: QueryToolRuntime,
}

impl<'a> QuerySession<'a> {
    fn primary_model(&self) -> String {
        self.llm
            .chain
            .first()
            .cloned()
            .unwrap_or_else(|| self.config.provider.model.clone())
    }

    fn build_request(&self, tool_defs: &[tools::ToolDefinition]) -> ChatRequest {
        ChatRequest {
            model: self.primary_model(),
            system: self.prompt.system.clone(),
            messages: self.prompt.messages.clone(),
            tools: tool_defs.to_vec(),
            tool_choice: ToolChoice::Required,
            max_tokens: self.opts.max_reply_tokens(),
            stream: true,
            extra_body: None,
            response_format: None,
        }
    }
}

/// Providers refuse a higher limit to some accounts.
const MAX_REPLY_TOKENS: u32 = 8192;
/// In thinking mode, the thoughts of the model count too.
const MAX_THINKING_REPLY_TOKENS: u32 = 16384;

struct QueryLoopState {
    tool_health: tool_health::ToolHealthTracker,
    /// The time limit counts from here.
    limit_start: std::time::Instant,
    max_query_duration: std::time::Duration,
    warned_of_limit: bool,
    /// The user has ended the query, so the next reply is the last one.
    last_reply: bool,
    /// Length of the chat texts since the last other call. They are saved, and can be the answer.
    saved_answer: usize,
    repeat_guard: RepeatGuard,
    abort_tool_loop: bool,
    empty_replies: u32,
    failures_in_a_row: u32,
    cut_replies: u32,
    refused_replies: u32,
}

impl QueryLoopState {
    fn new(config: &Config) -> Self {
        Self {
            tool_health: tool_health::ToolHealthTracker::new(),
            limit_start: std::time::Instant::now(),
            max_query_duration: std::time::Duration::from_secs(
                config.execution.max_query_duration_seconds,
            ),
            warned_of_limit: false,
            last_reply: false,
            saved_answer: 0,
            repeat_guard: RepeatGuard::default(),
            abort_tool_loop: false,
            empty_replies: 0,
            failures_in_a_row: 0,
            cut_replies: 0,
            refused_replies: 0,
        }
    }
}

fn normalize_query_input(query: &str) -> String {
    let query = if query == "__NSH_CONTINUE__" {
        "Continue the previous pending task. The latest output is in the context above."
    } else {
        query
    };

    match query.trim().to_lowercase().as_str() {
        "fix" | "fix it" | "fix this" | "fix last" | "wtf" | "why" | "what happened" | "help" => {
            "The previous command failed. Analyze the error output from the terminal context, \
             diagnose the problem, and suggest a corrected command. The error is already in your \
             terminal context — respond directly with the fix."
                .to_string()
        }
        "again" | "retry" => {
            "Re-run the last command that failed, applying any obvious fixes if the error is clear."
                .to_string()
        }
        "try again" | "that's wrong" | "wrong" | "no" | "nope" | "not that" => {
            "The previous response was wrong or didn't solve the problem. Review what you \
             suggested before (visible in the conversation context) and provide a DIFFERENT \
             solution. Do not repeat the same command or approach."
                .to_string()
        }
        _ => query.to_string(),
    }
}

async fn initialize_query_session<'a>(
    query: &str,
    config: &'a Config,
    db: &'a dyn DbAccess,
    session_id: &'a str,
    opts: QueryOptions,
) -> anyhow::Result<QuerySession<'a>> {
    // One flag for all queries, so that the signal handler is registered only once
    // (another one for every query would leak memory).
    static SIGINT_HANDLER: std::sync::Once = std::sync::Once::new();
    let cancelled = Arc::clone(&tools::runtime::tty_prompts::INTERRUPTED);
    SIGINT_HANDLER.call_once(|| {
        #[cfg(unix)]
        signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&cancelled)).ok();
    });
    // Reset the flag for this new query session
    cancelled.store(false, std::sync::atomic::Ordering::SeqCst);

    let boundary = crate::security::generate_boundary();
    let query = normalize_query_input(query);
    let original_query = query.clone();
    let display = streaming::StreamDisplay::new(&config.display, opts.json_output);

    // Before the provider is set up, because that reads the port of the sidecar.
    if crate::provider::bootstrap::needs_sidecar(config)
        && let Ok(crate::daemon::DaemonResponse::Error { message }) =
            crate::daemon_client::send_to_global(&crate::daemon::DaemonRequest::EnsureCLIProxyApi)
    {
        eprintln!("\x1b[33mnsh: {message}\x1b[0m");
    }
    let provider = ActiveProvider::default_from_config(config)?;
    let chain = if config.models.main.is_empty() {
        vec![config.provider.model.clone()]
    } else {
        config.models.main.clone()
    };

    // ── Skills + MCP ───────────────────────────────────
    let skills = crate::skills::load_skills();

    let mcp_client = Arc::new(tokio::sync::Mutex::new(crate::mcp::McpClient::new()));
    {
        let mut mc = mcp_client.lock().await;
        mc.start_servers(&config.mcp).await;
    }

    let mut tool_defs = tools::all_tool_definitions();
    let skill_tool_defs = crate::skills::skill_tool_definitions(&skills);
    let mcp_tool_defs_all = mcp_client.lock().await.tool_definitions();
    tool_defs.extend(skill_tool_defs.clone());
    tool_defs.extend(mcp_tool_defs_all.clone());

    // Build tool classes for JIT loading
    let mut class_tools: HashMap<String, Vec<tools::ToolDefinition>> = HashMap::new();
    // Skill classes: one tool per skill
    for sk in &skills {
        let class = format!("skill:{}", sk.name);
        let defs = crate::skills::skill_tool_definitions(std::slice::from_ref(sk));
        class_tools.insert(class, defs);
    }
    // MCP classes: group by server name (prefix mcp_<server>_)
    let mcp_info = mcp_client.lock().await.server_info();
    for (server, _count) in mcp_info {
        let prefix = format!("mcp_{}_", server);
        let mut defs = Vec::new();
        for d in &mcp_tool_defs_all {
            if d.name.starts_with(&prefix) {
                defs.push(d.clone());
            }
        }
        class_tools.insert(format!("mcp:{}", server), defs);
    }

    // Track which classes are already loaded (skills and MCP tools are preloaded initially)
    let loaded_classes: HashSet<String> = class_tools.keys().cloned().collect();

    // Add meta-tools for JIT discovery/loading
    tool_defs.push(tools::ToolDefinition {
        name: "list_tools".into(),
        description: "Load tools from a specific class into the active toolset. Classes look like 'skill:<name>' or 'mcp:<server>'.".into(),
        parameters: serde_json::json!({
            "type": "object",
            "properties": {"class_name": {"type": "string", "description": "Class name: skill:<name> or mcp:<server>"}},
            "required": ["class_name"]
        }),
    });
    tool_defs.push(tools::ToolDefinition {
        name: "find_tools".into(),
        description: "Search installed tool classes that can help with a goal. Returns suggestions and how to load them via list_tools.".into(),
        parameters: serde_json::json!({
            "type": "object",
            "properties": {"goal": {"type": "string", "description": "What you want to accomplish"}},
            "required": ["goal"]
        }),
    });

    let mcp_tool_names: std::collections::HashSet<String> = mcp_client
        .lock()
        .await
        .tool_definitions()
        .iter()
        .map(|t| t.name.clone())
        .collect();

    // ── Context ────────────────────────────────────────
    let ctx = context::build_context(db, session_id, config)?;
    let xml_context = context::build_xml_context(&ctx, config);

    let mcp_info = mcp_client.lock().await.server_info();
    let config_xml = crate::config::build_config_xml(config, &skills, &mcp_info);

    let mut relevant_history_xml = String::new();
    let should_search_history = original_query.len() >= 4
        && original_query.chars().any(|c| c.is_alphanumeric())
        && !original_query.starts_with("The previous command failed")
        && !original_query.starts_with("Re-run the last command")
        && !original_query.starts_with("Continue the previous pending");
    if should_search_history {
        let search_term = crate::util::truncate_bytes(&original_query, 200);
        let history_hits = db.search_history(search_term, 5).unwrap_or_default();
        relevant_history_xml = build_relevant_history_xml(&history_hits, config);
    }

    // ── Active Memory Retrieval ──────────────────────
    let memory_prompt =
        if config.memory.enabled && !config.memory.incognito && config.memory.inject_prompt {
            let memory_ctx = crate::memory::types::MemoryQueryContext {
                query: query.to_string(),
                cwd: Some(ctx.terminal.cwd.clone()),
                session_id: Some(session_id.to_string()),
                interaction_mode: if query.starts_with("The previous command failed") {
                    crate::memory::types::InteractionMode::ErrorFix
                } else {
                    crate::memory::types::InteractionMode::NaturalLanguage
                },
                error_context: None,
            };
            match db.memory_retrieve_prompt(&memory_ctx) {
                Ok(prompt) => prompt,
                Err(e) => {
                    tracing::debug!("Memory retrieval failed: {e}");
                    String::new()
                }
            }
        } else {
            String::new()
        };

    let system = build_system_prompt(
        &ctx,
        &xml_context,
        &boundary,
        &config_xml,
        &relevant_history_xml,
        &memory_prompt,
    );
    let mut messages = Vec::new();

    // Conversation history from this session
    let exchanges = &ctx.history.conversation_history;
    for (index, exchange) in exchanges.iter().enumerate() {
        let tool_id = uuid::Uuid::new_v4().to_string();
        let mut question = exchange.to_user_message();
        // The next question is mostly about the newest file, so only that one stays whole
        if index + 1 < exchanges.len()
            && let [ContentBlock::Text { text }] = question.content.as_mut_slice()
        {
            *text = crate::util::shorten_piped_input(text, 2000);
        }
        messages.push(question);
        messages.push(exchange.to_assistant_message(&tool_id));
        let mut tool_msg = exchange.to_tool_result_message(&tool_id);
        for block in &mut tool_msg.content {
            if let ContentBlock::ToolResult { content, .. } = block {
                *content = crate::redact::redact_secrets(content, &config.redaction);
            }
        }
        messages.push(tool_msg);
    }

    messages.push(Message {
        role: Role::User,
        content: vec![ContentBlock::Text {
            text: query.to_string(),
        }],
    });

    Ok(QuerySession {
        config,
        db,
        session_id,
        opts,
        display,
        prompt: QueryPromptState {
            query,
            original_query,
            boundary,
            xml_context,
            system,
            messages,
        },
        llm: QueryLlmRuntime {
            cancelled,
            provider,
            chain,
        },
        tools: QueryToolRuntime {
            skills,
            mcp_client,
            tool_defs,
            class_tools,
            loaded_classes,
            mcp_tool_names,
        },
    })
}

async fn finalize_query_session(session: QuerySession<'_>) {
    session.tools.mcp_client.lock().await.shutdown().await;
}

pub async fn handle_query(
    query: &str,
    config: &Config,
    db: &dyn DbAccess,
    session_id: &str,
    opts: QueryOptions,
) -> anyhow::Result<()> {
    let mut session = initialize_query_session(query, config, db, session_id, opts).await?;
    let result = run_agent_tool_loop(&mut session).await;
    finalize_query_session(session).await;
    result
}

enum IterationDecision {
    Continue,
    Response(crate::stream_consumer::Reply),
}

/// Tells the model when little of the time limit is left, and asks the user once it is over.
fn update_time_budget(session: &mut QuerySession<'_>, loop_state: &mut QueryLoopState) {
    let limit = loop_state.max_query_duration;
    if limit.is_zero() || session.opts.unattended() {
        return;
    }
    let left = limit.saturating_sub(loop_state.limit_start.elapsed());
    let note = if left.is_zero() {
        let question = format!(
            "\x1b[33mnsh: time budget of {}s reached\nContinue? [Y/n] \x1b[0m",
            limit.as_secs()
        );
        if crate::tools::prompt_tty_confirmation_default_yes(&question).unwrap_or(false) {
            loop_state.limit_start = std::time::Instant::now();
            loop_state.warned_of_limit = false;
            return;
        }
        loop_state.last_reply = true;
        "Time budget exceeded. Respond NOW with 'chat' tool summarizing progress and remaining steps."
            .to_string()
    } else if left <= limit / 5 && !loop_state.warned_of_limit {
        loop_state.warned_of_limit = true;
        let left = left.as_secs();
        eprintln!("\x1b[2m  ⏱ {left}s of the time budget left\x1b[0m");
        format!(
            "[SYSTEM: You have approximately {left}s remaining in your time budget. Wrap up your current approach. If incomplete, summarize progress and remaining steps.]"
        )
    } else {
        return;
    };
    session.prompt.messages.push(Message {
        role: Role::User,
        content: vec![ContentBlock::Text { text: note }],
    });
}

fn ensure_query_not_cancelled(cancelled: &AtomicBool) -> anyhow::Result<()> {
    if cancelled.load(Ordering::SeqCst) {
        eprint!("\x1b[0m");
        eprintln!("\nnsh: interrupted");
        anyhow::bail!("interrupted");
    }
    Ok(())
}

/// Decides what follows a failed request or a broken reply. `Ok` means: send it again.
async fn retry_or_fail(
    session: &QuerySession<'_>,
    loop_state: &mut QueryLoopState,
    error: anyhow::Error,
    retryable: bool,
) -> anyhow::Result<()> {
    let provider = &session.config.provider.default;
    let text = crate::util::truncate(&error.to_string(), 1000);
    match error_status(&error) {
        Some(401) => anyhow::bail!(
            "{provider} refused the request. Check your API key with `nsh config edit`: {text}"
        ),
        // OpenRouter sends this for a refusal of the model, a content filter or a region,
        // and never for a wrong key.
        Some(403) => anyhow::bail!("{provider} refused the request: {text}"),
        _ => {}
    }
    let backoff = std::time::Duration::from_secs(1 << loop_state.failures_in_a_row.min(4));
    loop_state.failures_in_a_row += 1;
    if retryable && !session.opts.unattended() {
        let question = format!("\x1b[33mnsh: provider error: {text}\nRetry? [Y/n] \x1b[0m");
        if !crate::tools::prompt_tty_confirmation_default_yes(&question).unwrap_or(false) {
            anyhow::bail!("no answer from {provider}");
        }
    } else if retryable && loop_state.failures_in_a_row <= 5 {
        eprintln!(
            "\x1b[33mnsh: provider error, retrying in {}s: {}\x1b[0m",
            backoff.as_secs(),
            crate::util::truncate(&text, 100)
        );
    } else {
        anyhow::bail!(
            "the request to {provider} failed: {text}\n  If this persists, report at: https://github.com/fluffypony/nsh/issues/new"
        );
    }
    tokio::select! {
        () = tokio::time::sleep(backoff) => {}
        () = wait_for_cancel(&session.llm.cancelled) => {}
    }
    Ok(())
}

async fn stream_iteration_response(
    session: &mut QuerySession<'_>,
    tool_defs: &[tools::ToolDefinition],
    loop_state: &mut QueryLoopState,
) -> anyhow::Result<IterationDecision> {
    let request = session
        .llm
        .provider
        .prepare_request(session.build_request(tool_defs));

    // The chain passes over a model that refuses the request, but not one that fails in the
    // middle of its reply. So a new try begins with the next model.
    let mut models = session.llm.chain.clone();
    let next = loop_state.failures_in_a_row as usize % models.len().max(1);
    models.rotate_left(next);

    let _spinner = session.display.spinner_guard();
    let call = chain::call_chain_with_fallback_think(
        session.llm.provider.provider(),
        request,
        &models,
        session.opts.think,
    );
    let chain_result = tokio::select! {
        result = call => result,
        // The loop looks at the interrupt before anything else
        () = wait_for_cancel(&session.llm.cancelled) => return Ok(IterationDecision::Continue),
    };
    drop(_spinner);

    let (mut rx, used_model) = match chain_result {
        Ok(result) => result,
        Err(error) => {
            let retryable = chain::is_retryable_error(&error);
            retry_or_fail(session, loop_state, error, retryable).await?;
            return Ok(IterationDecision::Continue);
        }
    };

    let response = match session
        .display
        .consume_stream(&mut rx, &session.llm.cancelled)
        .await
    {
        Ok(response) => response,
        Err(error) if error.is::<ProviderError>() => {
            // Without a status the connection broke, or the provider gave no code.
            let retryable = error_status(&error).is_none() || chain::is_retryable_error(&error);
            retry_or_fail(session, loop_state, error, retryable).await?;
            return Ok(IterationDecision::Continue);
        }
        Err(error) => {
            if error.to_string() == "interrupted" {
                eprintln!("\nnsh: interrupted");
            }
            return Err(error);
        }
    };
    loop_state.failures_in_a_row = 0;
    record_usage(
        session.db,
        session.session_id,
        session.config,
        &used_model,
        &response,
    );

    Ok(IterationDecision::Response(response))
}

/// Stores what a reply used, for `nsh cost`.
fn record_usage(
    db: &dyn DbAccess,
    session_id: &str,
    config: &Config,
    model: &str,
    reply: &crate::stream_consumer::Reply,
) {
    if let Some(usage) = &reply.usage
        && let Err(error) = db.insert_usage(session_id, model, &config.provider.default, usage)
    {
        tracing::warn!("cannot store the token usage: {error}");
    }
}

/// Shows what arrived of an answer that the token limit cut, and tells the model. None of
/// the calls in such a reply run. Returns whether there was an answer to show.
fn handle_cut_reply(
    messages: &mut Vec<Message>,
    reply: Message,
    ctx: &tools::ToolInvocationContext<'_>,
    boundary: &str,
) -> anyhow::Result<bool> {
    let note = "Your reply was cut at the token limit. The user saw its text up to the cut, but no tool call in it ran. Go on after that text, and send a large tool call in smaller parts.";
    let mut answered = false;
    let mut results = ToolResults::new(&reply, ctx);
    for block in &reply.content {
        if let ContentBlock::ToolUse { id, name, input } = block {
            if name == "chat" && !input["response"].as_str().unwrap_or("").trim().is_empty() {
                tools::chat::invoke(input, &ctx.with_render_output(true))?;
                answered = true;
            }
            push_wrapped_tool_result(&mut results, id.clone(), name, note, true, boundary);
        }
    }
    let results = results.blocks;
    if !results.is_empty() {
        messages.push(reply);
        messages.push(Message {
            role: Role::Tool,
            content: results,
        });
        return Ok(answered);
    }
    let text = message_text_content(&reply);
    if !text.trim().is_empty() {
        // The user saw this text while it arrived.
        let answer = serde_json::json!({"response": text});
        tools::chat::invoke(&answer, &ctx.with_render_output(ctx.json_output))?;
        messages.push(reply);
        answered = true;
    }
    messages.push(Message {
        role: Role::User,
        content: vec![ContentBlock::Text { text: note.into() }],
    });
    Ok(answered)
}

/// Some models write a tool call as JSON text. JSON that names no offered tool, or lacks
/// a field that the tool needs, is part of an answer.
fn tool_call_from_text(text: &str, tool_defs: &[tools::ToolDefinition]) -> Option<ContentBlock> {
    let json = crate::json_extract::extract_json(text)?;
    let (name, input) = if let Some(name) = json.get("tool").or(json.get("name")) {
        let input = json.get("input").or(json.get("arguments")).unwrap_or(&json);
        (name.as_str()?, input)
    } else if json.get("command").is_some() {
        ("command", &json)
    } else if json["response"].is_string() {
        ("chat", &json)
    } else {
        return None;
    };
    let offered = tool_defs.iter().any(|tool| tool.name == name);
    (offered && validate_tool_input(name, input).is_ok()).then(|| ContentBlock::ToolUse {
        id: uuid::Uuid::new_v4().to_string(),
        name: name.to_string(),
        input: input.clone(),
    })
}

/// A command without `pending` goes to the prompt, which has room for one, and ends the query.
/// Another command after it, or a question beside it, would get lost.
fn loses_a_call(reply: &Message) -> bool {
    let calls: Vec<_> = reply
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::ToolUse { name, input, .. } => Some((name.as_str(), input)),
            _ => None,
        })
        .collect();
    let last = calls
        .iter()
        .position(|(name, input)| *name == "command" && input["pending"] != true);
    last.is_some_and(|last| {
        let command = &calls[last].1["command"];
        calls.iter().any(|(name, _)| *name == "ask_user")
            || calls[last..]
                .iter()
                .any(|(name, input)| *name == "command" && input["command"] != *command)
    })
}

/// Runs a call of the tool `command`. True if it ends the query.
fn call_command_tool(
    tool_results: &mut ToolResults<'_>,
    id: &str,
    input: &serde_json::Value,
    boundary: &str,
) -> bool {
    let ctx = tool_results.ctx;
    let (content, is_error) = match tools::command::invoke(input, ctx) {
        Err(e) => {
            let err_msg = format!("Command tool error: {e}");
            display_tool_error(&err_msg, ctx.json_output);
            (err_msg, true)
        }
        Ok(tools::ToolInvocationResult::Terminal) => {
            tool_results.log(id, false);
            return true;
        }
        Ok(result) => result.into_outcome_or_failure("command").into_parts(),
    };
    let finalized = finalize_tool_content(&content, ctx.config);
    push_wrapped_tool_result(tool_results, id.to_string(), "command", &finalized, is_error, boundary);
    false
}

async fn run_agent_tool_loop(session: &mut QuerySession<'_>) -> anyhow::Result<()> {
    let config = session.config;
    let db = session.db;
    let session_id = session.session_id;
    let opts = session.opts;
    let _query = session.prompt.query.clone();
    let original_query = session.prompt.original_query.clone();
    let boundary = session.prompt.boundary.clone();
    let boundary = boundary.as_str();
    let cancelled = Arc::clone(&session.llm.cancelled);
    let public_tool_ctx = tools::ToolInvocationContext::query(
        original_query.as_str(),
        db,
        session_id,
        opts.private,
        config,
        opts.force_autorun,
    )
    .with_json_output(session.display.json_output_enabled());
    let skills = session.tools.skills.clone();
    let mcp_client = Arc::clone(&session.tools.mcp_client);
    let class_tools = session.tools.class_tools.clone();
    let mcp_tool_names = session.tools.mcp_tool_names.clone();
    let xml_context = session.prompt.xml_context.clone();

    // ── Agentic tool loop ──────────────────────────────
    let max_iterations = config.execution.effective_max_tool_iterations();
    let mut loop_state = QueryLoopState::new(config);
    let model = session.primary_model();
    let provider = session.llm.provider.provider();
    if opts.think && provider.reasoning_params(&model, true).is_none() {
        eprintln!("\x1b[2mnsh: thinking mode has no effect for {model}\x1b[0m");
    }
    for _ in 0..max_iterations {
        if loop_state.last_reply {
            return Ok(());
        }

        update_time_budget(session, &mut loop_state);
        if let Err(error) = ensure_query_not_cancelled(&cancelled) {
            mcp_client.lock().await.shutdown().await;
            return Err(error);
        }
        let current_tool_defs = session.tools.tool_defs.clone();

        let reply =
            match stream_iteration_response(session, &current_tool_defs, &mut loop_state).await? {
                IterationDecision::Continue => continue,
                IterationDecision::Response(reply) => reply,
            };
        let mut response = reply.message;
        let messages = &mut session.prompt.messages;

        if reply.truncated {
            let answered = handle_cut_reply(messages, response, &public_tool_ctx, boundary)?;
            let limit = opts.max_reply_tokens();
            let note = format!("the reply was cut at the token limit ({limit} for one reply)");
            if opts.json_output {
                emit(&serde_json::json!({"type": "notice", "message": note}));
            } else {
                eprintln!("\x1b[33mnsh: {note}\x1b[0m");
            }
            loop_state.cut_replies += 1;
            if loop_state.cut_replies < 2 {
                continue;
            }
            anyhow::ensure!(
                answered,
                "the token limit ({limit} for one reply) cut two replies in a row"
            );
            return Ok(());
        }
        loop_state.cut_replies = 0;

        let has_tool_call = response
            .content
            .iter()
            .any(|block| matches!(block, ContentBlock::ToolUse { .. }));
        if !has_tool_call {
            let text = message_text_content(&response);
            if let Some(call) = tool_call_from_text(&text, &current_tool_defs) {
                response.content = vec![call];
            } else if !text.trim().is_empty() {
                // The user saw this answer while it arrived.
                let answer = serde_json::json!({"response": text});
                let ctx = public_tool_ctx.with_render_output(opts.json_output);
                tools::chat::invoke(&answer, &ctx)?;
                return Ok(());
            } else {
                loop_state.empty_replies += 1;
                if loop_state.empty_replies >= 8 {
                    anyhow::bail!("the model sent {} empty replies", loop_state.empty_replies);
                }
                messages.push(Message {
                    role: Role::User,
                    content: vec![ContentBlock::Text {
                        text: "Your response was empty. Please respond with a tool call or explanation.".into(),
                    }],
                });
                continue;
            }
        }
        loop_state.empty_replies = 0;
        messages.push(response.clone());

        if loses_a_call(&response) {
            let note = "None of the calls in this reply ran. A command without pending=true goes to \
                the prompt and ends the query, so it must be the last command of the reply, without \
                a question beside it. Send the commands before it with pending=true, and ask \
                questions in an earlier reply.";
            let mut tool_results = ToolResults::new(&response, &public_tool_ctx);
            for block in &response.content {
                if let ContentBlock::ToolUse { id, name, .. } = block {
                    push_wrapped_tool_result(&mut tool_results, id.clone(), name, note, true, boundary);
                }
            }
            messages.push(Message {
                role: Role::Tool,
                content: tool_results.blocks,
            });
            loop_state.refused_replies += 1;
            anyhow::ensure!(
                loop_state.refused_replies < 3,
                "the model sent three replies in a row with several commands for the prompt, \
                 or with a question beside one"
            );
            continue;
        }
        loop_state.refused_replies = 0;

        // ── Classify tool calls ────────────────────────
        let mut has_terminal_tool = false;
        let mut prompt_is_taken = false;
        let mut tool_results = ToolResults::new(&response, &public_tool_ctx);
        let mut parallel_calls: Vec<(String, String, serde_json::Value)> = Vec::new();
        let mut ask_user_calls: Vec<(String, String, serde_json::Value)> = Vec::new();
        let mut done_calls: Vec<(String, String)> = Vec::new();
        let mut last_commands: Vec<(&String, &serde_json::Value)> = Vec::new();
        // A command or skill that failed without an error result
        let mut command_failed = false;
        let mut skill_error: Option<anyhow::Error> = None;

        for block in &response.content {
            if let ContentBlock::ToolUse { id, name, input } = block {
                if let Err(mut msg) = validate_tool_input(name, input) {
                    // If the model repeats the same invalid tool call inputs, inject correction and continue; abort after 5
                    if loop_state.repeat_guard.note_invalid(name, input) {
                        eprintln!(
                            "\x1b[33mnsh: model repeated an invalid tool call — injecting correction\x1b[0m"
                        );
                        msg = format!(
                            "{msg}\nCRITICAL: You have made the same invalid tool call for '{}' multiple times with the same bad input. You MUST either: (1) fix the input to match the required schema, (2) use a completely different tool, or (3) use the 'chat' tool to explain what you're trying to do and why you're stuck. Do NOT repeat the same call again.",
                            name
                        );
                        // Abort after 5 consecutive repeat failures (correction at 4 didn't help)
                        if loop_state.repeat_guard.repeat_fail_count >= 5 {
                            loop_state.abort_tool_loop = true;
                        }
                    }
                    push_wrapped_tool_result(
                        &mut tool_results,
                        id.clone(),
                        name,
                        &msg,
                        true,
                        boundary,
                    );
                    continue;
                }

                // Additional semantic guard: if model insists on store_memory semantic with empty data, abort sooner
                if name == "store_memory" {
                    let mt = input["memory_type"].as_str().unwrap_or("");
                    if mt == "semantic"
                        && let Some(data) = input.get("data")
                    {
                        let validation = (|| -> anyhow::Result<()> {
                            let pt = crate::memory::types::MemoryType::parse(mt)?;
                            crate::tools::memory::validate_store_memory_input(pt, data)
                        })();
                        if let Err(e) = validation {
                            let msg = e.to_string();
                            let wrapped = crate::security::wrap_tool_result(name, &msg, boundary);
                            tool_results.push(ContentBlock::ToolResult {
                                tool_use_id: id.clone(),
                                content: wrapped,
                                is_error: true,
                            });
                            if loop_state.repeat_guard.note_invalid(name, input) {
                                eprintln!(
                                    "\x1b[33mnsh: repeated invalid semantic store_memory; aborting tool loop\x1b[0m"
                                );
                                loop_state.abort_tool_loop = true;
                            }
                            continue;
                        }
                    }
                }

                // Tool call passed validation; reset the repeat guard
                loop_state.repeat_guard.reset();

                match name.as_str() {
                    // It ends the query, so the other calls come first. Only the same
                    // command can stand behind it.
                    "command" if input["pending"] != true || !last_commands.is_empty() => {
                        last_commands.push((id, input));
                    }
                    // A step that the user did not let run waits there
                    "command" if prompt_is_taken => tool_results.log(id, true),
                    "command" => {
                        if call_command_tool(&mut tool_results, id, input, boundary) {
                            has_terminal_tool = true;
                            prompt_is_taken = !opts.json_output;
                        }
                    }
                    "chat" => {
                        let chat_ctx = public_tool_ctx.with_render_output(true);
                        tools::chat::invoke(input, &chat_ctx)?;
                        loop_state.saved_answer += input["response"].as_str().map_or(0, str::len);
                        push_wrapped_tool_result(
                            &mut tool_results,
                            id.clone(),
                            name,
                            "Message displayed.",
                            false,
                            boundary,
                        );
                    }
                    "write_file" => {
                        let result = tools::write_file::execute(
                            input,
                            &public_tool_ctx,
                        );
                        push_outcome_tool_result(&mut tool_results, id.clone(), name, result, boundary, config);
                    }
                    "patch_file" => {
                        let result = tools::patch_file::execute(
                            input,
                            &public_tool_ctx,
                        );
                        push_outcome_tool_result(&mut tool_results, id.clone(), name, result, boundary, config);
                    }
                    "manage_config" => {
                        let result = tools::manage_config::execute_outcome(input);
                        push_outcome_tool_result(&mut tool_results, id.clone(), name, result, boundary, config);
                    }
                    "install_skill" => {
                        let result = tools::install_skill::execute_outcome(input);
                        push_outcome_tool_result(&mut tool_results, id.clone(), name, result, boundary, config);
                    }
                    "skill_exists" => {
                        let result = crate::tools::skill_exists::execute(input);
                        let outcome = result.map(crate::tools::ToolInvocationOutcome::success);
                        push_outcome_tool_result(&mut tool_results, id.clone(), name, outcome, boundary, config);
                    }
                    "uninstall_skill" => {
                        let result = crate::tools::uninstall_skill::execute(input);
                        let outcome = result.map(|msg| {
                            if msg == "Uninstall declined" || msg.starts_with("No skill files") {
                                crate::tools::ToolInvocationOutcome::failure(msg)
                            } else {
                                crate::tools::ToolInvocationOutcome::success(msg)
                            }
                        });
                        push_outcome_tool_result(&mut tool_results, id.clone(), name, outcome, boundary, config);
                    }
                    "install_mcp_server" => {
                        let result = tools::install_mcp::execute_outcome(input, config);
                        push_outcome_tool_result(&mut tool_results, id.clone(), name, result, boundary, config);
                    }
                    "done" => {
                        let result = input["result"].as_str().unwrap_or("Task completed.");
                        done_calls.push((id.clone(), result.to_string()));
                    }

                    "ask_user" => {
                        ask_user_calls.push((id.clone(), name.clone(), input.clone()));
                    }
                    "list_tools" => {
                        let class_name = input["class_name"].as_str().unwrap_or("");
                        let th = crate::tui::theme::current_theme();
                        if let Some(defs) = class_tools.get(class_name) {
                            // Only add if not already loaded
                            if !session.tools.loaded_classes.contains(class_name) {
                                for d in defs {
                                    // Avoid duplicate insertion of identical tool names
                                    if !session.tools.tool_defs.iter().any(|t| t.name == d.name) {
                                        session.tools.tool_defs.push(d.clone());
                                    }
                                }
                                session.tools.loaded_classes.insert(class_name.to_string());
                            }
                            let summary = defs
                                .iter()
                                .map(|d| format!("- {}", d.name))
                                .collect::<Vec<_>>()
                                .join("\n");
                            eprintln!(
                                "\n  {}✓{} loaded tools from class '{}':\n{}",
                                th.success, th.reset, class_name, summary
                            );
                            let wrapped = crate::security::wrap_tool_result(
                                name,
                                &format!(
                                    "Loaded {} tool(s) from class '{}'",
                                    defs.len(),
                                    class_name
                                ),
                                boundary,
                            );
                            tool_results.push(ContentBlock::ToolResult {
                                tool_use_id: id.clone(),
                                content: wrapped,
                                is_error: false,
                            });
                        } else {
                            let wrapped = crate::security::wrap_tool_result(
                                name,
                                &format!("Class '{}' not found", class_name),
                                boundary,
                            );
                            tool_results.push(ContentBlock::ToolResult {
                                tool_use_id: id.clone(),
                                content: wrapped,
                                is_error: true,
                            });
                        }
                    }
                    "find_tools" => {
                        let goal = input["goal"].as_str().unwrap_or("");
                        let mut suggestions: Vec<(String, usize)> = Vec::new();
                        let goal_lc = goal.to_lowercase();
                        for (class, defs) in &class_tools {
                            // Simple heuristic: match by class name or tool names
                            let hay = format!(
                                "{} {}",
                                class,
                                defs.iter()
                                    .map(|d| &d.name)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            );
                            if hay.to_lowercase().contains(&goal_lc) {
                                suggestions.push((class.clone(), defs.len()));
                            }
                        }
                        if suggestions.is_empty() {
                            suggestions = class_tools
                                .keys()
                                .take(10)
                                .map(|c| (c.clone(), class_tools[c].len()))
                                .collect();
                        }
                        let mut body = if suggestions.is_empty() {
                            "No matching tool classes found. Use list_tools(class_name) after reviewing available classes.".to_string()
                        } else {
                            let list = suggestions
                                .iter()
                                .map(|(c, n)| format!("- {} ({} tools)", c, n))
                                .collect::<Vec<_>>()
                                .join("\n");
                            format!(
                                "Tool classes that may help:\n{}\nUse list_tools(class_name) to load one.",
                                list
                            )
                        };
                        // If limited/no suggestions, perform a quick web discovery to enrich results
                        if suggestions.len() < 2 {
                            let query = format!("{} tool OR MCP server OR skill", goal);
                            let search_input = serde_json::json!({ "query": query });
                            match crate::tools::web_search::invoke(&search_input, &public_tool_ctx)
                                .await
                            {
                                Ok(tools::ToolInvocationResult::Continue(
                                    tools::ToolInvocationOutcome::Success(text),
                                )) if !text.trim().is_empty() => {
                                    body.push_str("\n\nWeb discovery hints:\n");
                                    body.push_str(&text);
                                }
                                _ => {}
                            }
                        }
                        let finalized = finalize_tool_content(&body, config);
                        push_wrapped_tool_result(&mut tool_results, id.clone(), name, &finalized, false, boundary);
                    }
                    "code" => {
                        let task = input["task"].as_str().unwrap_or("");
                        let extra_context = input["context"].as_str().unwrap_or("");

                        let approved = if opts.force_autorun {
                            Ok(true)
                        } else {
                            eprintln!("  {}", crate::util::visible(task));
                            if !extra_context.trim().is_empty() {
                                eprintln!("  {}", crate::util::visible(extra_context));
                            }
                            crate::tools::prompt_tty_confirmation(
                                "\x1b[1;33mAllow coding agent to work on this? [y/N]\x1b[0m ",
                            )
                        };
                        let refusal = match approved {
                            Ok(true) => None,
                            Ok(false) => Some("User declined coding agent delegation.".to_string()),
                            Err(error) => Some(error.to_string()),
                        };

                        if let Some(msg) = refusal {
                            let wrapped = crate::security::wrap_tool_result(name, &msg, boundary);
                            tool_results.push(ContentBlock::ToolResult {
                                tool_use_id: id.clone(),
                                content: wrapped,
                                is_error: true,
                            });
                        } else {
                            let result = coding_agent::run_coding_agent(
                                coding_agent::CodingAgentRequest {
                                    task,
                                    context: extra_context,
                                    config,
                                    db,
                                    tool_ctx: &public_tool_ctx,
                                    project_context_xml: &xml_context,
                                    cancelled: &cancelled,
                                    force_autorun: opts.force_autorun,
                                },
                            )
                            .await;
                            let (content, is_error) = match result {
                                Ok(summary) => {
                                    tools::record_tool_conversation(
                                        db,
                                        config,
                                        opts.private,
                                        tools::ToolConversationRecord {
                                            session_id,
                                            original_query: &original_query,
                                            response_type: "code_agent",
                                            response: &summary,
                                            explanation: None,
                                            executed: true,
                                            pending: false,
                                            audit_risk: None,
                                        },
                                    );
                                    has_terminal_tool = true;
                                    if opts.json_output {
                                        emit_result(&summary);
                                    }
                                    (summary, false)
                                }
                                Err(e) => {
                                    if !cancelled.load(Ordering::SeqCst) {
                                        eprintln!("\x1b[31m✗ Coding agent failed: {e}\x1b[0m");
                                    }
                                    (format!("Coding agent error: {e}"), true)
                                }
                            };
                            let finalized = finalize_tool_content(&content, config);
                            push_wrapped_tool_result(
                                &mut tool_results,
                                id.clone(),
                                name,
                                &finalized,
                                is_error,
                                boundary,
                            );
                        }
                    }
                    _ => {
                        // Check for terminal skills
                        let terminal_skill = skills
                            .iter()
                            .find(|skill| skill.terminal && crate::skills::tool_name(skill) == *name);
                        if let Some(skill) = terminal_skill {
                            has_terminal_tool = true;
                            let result =
                                crate::skills::execute_skill_async(skill.clone(), input.clone())
                                    .await;
                            tool_results.log(id, result.is_err());
                            match result {
                                Ok(output) if output.is_empty() => {}
                                Ok(output) if opts.json_output => emit_result(&output),
                                Ok(output) => eprintln!("{output}"),
                                Err(e) => {
                                    command_failed = true;
                                    // The last one ends the query, and is shown there
                                    let error = anyhow::anyhow!("Skill error: {e}");
                                    if let Some(earlier) = skill_error.replace(error) {
                                        eprintln!("{earlier}");
                                    }
                                }
                            }
                        } else {
                            parallel_calls.push((id.clone(), name.clone(), input.clone()));
                        }
                    }
                }
            }
        }

        // Before or beside other calls, a chat text only says what comes next
        if response.content.iter().any(|block| {
            matches!(block, ContentBlock::ToolUse { name, .. } if name != "chat" && name != "done")
        }) {
            loop_state.saved_answer = 0;
        }

        // ── Execute intermediate tools ─────────────────
        if !parallel_calls.is_empty() {
            let mut futs: Vec<ToolFuture> = Vec::new();
            let mut input_map: HashMap<String, serde_json::Value> = HashMap::new();

            for (id, name, input) in parallel_calls {
                input_map.insert(id.clone(), input.clone());
                let memory_refusal = refused_memory_call(&name, config, opts.private);
                // The line would say that a memory is stored
                if memory_refusal.is_none() {
                    let status = describe_tool_action(&name, &input);
                    crate::tui::tool_status(&crate::util::visible_line(status));
                }
                match name.as_str() {
                    "search_history" => {
                        let outcome = match tools::search_history::invoke(&input, &public_tool_ctx)
                        {
                            Ok(result) => result.into_outcome_or_failure(&name),
                            Err(e) => {
                                let err_msg = format!("{e}");
                                display_tool_error(&err_msg, opts.json_output);
                                tools::ToolInvocationOutcome::failure(err_msg)
                            }
                        };
                        let (content, is_error) = outcome.into_parts();
                        let finalized = finalize_tool_content(&content, config);
                        push_wrapped_tool_result(
                            &mut tool_results,
                            id,
                            &name,
                            &finalized,
                            is_error,
                            boundary,
                        );
                    }
                    "web_search" => {
                        let ws_config = config.clone();
                        let ws_input = input.clone();
                        let timeout = tool_timeout(&input, "web_search", config);
                        let extension_timeout = config.execution.tool_timeout_extension_seconds;
                        let unattended = opts.unattended();
                        futs.push(Box::pin(async move {
                            let ctx = tools::ToolInvocationContext::standalone(
                                &ws_config,
                                opts.force_autorun,
                            );
                            let fut = async {
                                tools::web_search::invoke(&ws_input, &ctx)
                                    .await
                                    .map(|result| result.into_outcome_or_failure("web_search"))
                            };
                            let result = flatten_timeout_result(
                                execute_with_timeout(
                                    fut,
                                    "web_search",
                                    timeout,
                                    extension_timeout,
                                    unattended,
                                )
                                .await,
                            );
                            (id, name, result)
                        }));
                    }
                    "github" => {
                        let input_clone = input.clone();
                        let github_config = config.clone();
                        let timeout = tool_timeout(&input, "github", config);
                        let extension_timeout = config.execution.tool_timeout_extension_seconds;
                        let unattended = opts.unattended();
                        futs.push(Box::pin(async move {
                            let fut = async {
                                Ok::<crate::tools::ToolInvocationOutcome, anyhow::Error>(
                                    crate::tools::ToolInvocationOutcome::from_result(
                                        crate::tools::github::execute(&input_clone, &github_config)
                                            .await,
                                    ),
                                )
                            };
                            let result = flatten_timeout_result(
                                execute_with_timeout(
                                    fut,
                                    "github",
                                    timeout,
                                    extension_timeout,
                                    unattended,
                                )
                                .await,
                            );
                            (id, name, result)
                        }));
                    }
                    // ── Memory tools (non-terminal) ──────────
                    "search_memory"
                    | "core_memory_append"
                    | "core_memory_rewrite"
                    | "store_memory"
                    | "retrieve_secret" => {
                        if let Some(refusal) = memory_refusal {
                            let wrapped =
                                crate::security::wrap_tool_result(&name, refusal, boundary);
                            tool_results.push(ContentBlock::ToolResult {
                                tool_use_id: id,
                                content: wrapped,
                                is_error: true,
                            });
                        } else if let Err(e) =
                            crate::security::assess_memory_tool_call(&name, &input, messages)
                        {
                            let wrapped = crate::security::wrap_tool_result(
                                &name,
                                &format!("Security check failed: {e}"),
                                boundary,
                            );
                            tool_results.push(ContentBlock::ToolResult {
                                tool_use_id: id,
                                content: wrapped,
                                is_error: true,
                            });
                        } else {
                            let (content, is_error) = match name.as_str() {
                                "search_memory" => {
                                    let mt = input["memory_type"]
                                        .as_str()
                                        .filter(|s| *s != "all")
                                        .map(crate::memory::types::MemoryType::parse)
                                        .transpose()
                                        .map_err(anyhow::Error::from);
                                    let q = input["query"].as_str().unwrap_or("");
                                    let lim =
                                        (input["limit"].as_u64().unwrap_or(10) as usize).min(50);
                                    match mt.and_then(|mt| {
                                        crate::tools::memory::execute_search_memory(db, mt, q, lim)
                                    }) {
                                        Ok(results) => (results, false),
                                        Err(e) => (format!("Error: {e}"), true),
                                    }
                                }
                                "core_memory_append" => {
                                    let label = input["label"].as_str().unwrap_or("");
                                    let content = input["content"].as_str().unwrap_or("");
                                    match crate::tools::memory::execute_core_memory_append(
                                        db, label, content,
                                    ) {
                                        Ok(msg) => (msg, false),
                                        Err(e) => (format!("Error: {e}"), true),
                                    }
                                }
                                "core_memory_rewrite" => {
                                    let label = input["label"].as_str().unwrap_or("");
                                    let content = input["content"].as_str().unwrap_or("");
                                    match crate::tools::memory::execute_core_memory_rewrite(
                                        db, label, content,
                                    ) {
                                        Ok(msg) => (msg, false),
                                        Err(e) => (format!("Error: {e}"), true),
                                    }
                                }
                                "store_memory" => {
                                    let memory_type = crate::memory::types::MemoryType::parse(
                                        input["memory_type"].as_str().unwrap_or(""),
                                    )
                                    .map_err(anyhow::Error::from);
                                    let data =
                                        input.get("data").cloned().unwrap_or(serde_json::json!({}));
                                    match memory_type.and_then(|memory_type| {
                                        crate::tools::memory::execute_store_memory(
                                            db,
                                            memory_type,
                                            &data,
                                        )
                                    }) {
                                        Ok(msg) => (msg, false),
                                        Err(e) => (format!("Error: {e}"), true),
                                    }
                                }
                                "retrieve_secret" => {
                                    let caption_query =
                                        input["caption_query"].as_str().unwrap_or("");
                                    match crate::tools::memory::execute_retrieve_secret(
                                        db,
                                        caption_query,
                                        Some(original_query.as_str()),
                                    ) {
                                        Ok(secret) => (secret, false),
                                        Err(e) => (format!("Error: {e}"), true),
                                    }
                                }
                                _ => unreachable!(),
                            };
                            let finalized = finalize_tool_content(&content, config);
                            push_wrapped_tool_result(
                                &mut tool_results,
                                id,
                                &name,
                                &finalized,
                                is_error,
                                boundary,
                            );
                        }
                    }
                    _ => {
                        // MCP tools
                        if mcp_tool_names.contains(&name) {
                            let mcp = Arc::clone(&mcp_client);
                            let name_exec = name.clone();
                            let id_ret = id;
                            let name_ret = name;
                            let timeout = tool_timeout(&input, "mcp", config);
                            let extension_timeout = config.execution.tool_timeout_extension_seconds;
                            let unattended = opts.unattended();
                            futs.push(Box::pin(async move {
                                let fut_call = async {
                                    let mut mc = mcp.lock().await;
                                    mc.call_tool(&name_exec, input).await
                                };
                                let result = flatten_timeout_result(
                                    execute_with_timeout(
                                        fut_call,
                                        &name_ret,
                                        timeout,
                                        extension_timeout,
                                        unattended,
                                    )
                                    .await
                                    .map(|r| r.map(tools::ToolInvocationOutcome::success)),
                                );
                                (id_ret, name_ret, result)
                            }));
                        } else {
                            let cfg_clone = config.clone();
                            let name_for_exec = name.clone();
                            let id_ret = id;
                            let name_ret = name;
                            let timeout = tool_timeout(&input, &name_for_exec, config);
                            let skill = find_matching_skill(&name_for_exec, &skills);
                            if let Some(skill) = &skill
                                && crate::skills::tool_name(skill) != name_ret
                            {
                                // Another skill can do something else, so the model has to decide
                                let error = format!(
                                    "Unknown tool: {name_ret}. Did you mean {}?",
                                    crate::skills::tool_name(skill)
                                );
                                futs.push(Box::pin(async move { (id_ret, name_ret, Err(error)) }));
                            } else if let Some(skill) = skill {
                                let timeout = tool_timeout(&input, "skill", config);
                                let extension_timeout =
                                    config.execution.tool_timeout_extension_seconds;
                                let unattended = opts.unattended();
                                futs.push(Box::pin(async move {
                                    let fut = crate::skills::execute_skill_async(skill, input);
                                    let result = flatten_timeout_result(
                                        execute_with_timeout(
                                            fut,
                                            &name_ret,
                                            timeout,
                                            extension_timeout,
                                            unattended,
                                        )
                                        .await
                                        .map(|r| r.map(tools::ToolInvocationOutcome::success)),
                                    );
                                    (id_ret, name_ret, result)
                                }));
                            } else {
                                let unattended = opts.unattended();
                                let extension_timeout =
                                    config.execution.tool_timeout_extension_seconds;
                                futs.push(Box::pin(async move {
                                    let abandoned = Arc::new(AtomicBool::new(false));
                                    // Dropping this future does not stop a blocking task,
                                    // so tell it
                                    let _guard = scopeguard::guard(Arc::clone(&abandoned), |flag| {
                                        flag.store(true, Ordering::Relaxed);
                                    });
                                    let task = tokio::task::spawn_blocking(move || {
                                        execute_sync_tool_outcome(
                                            &name_for_exec,
                                            &input,
                                            &cfg_clone,
                                            &abandoned,
                                        )
                                    });
                                    let result = match execute_with_timeout(
                                        task,
                                        &name_ret,
                                        timeout,
                                        extension_timeout,
                                        unattended,
                                    )
                                    .await
                                    {
                                        Ok(Ok(inner)) => inner.map_err(|e| format!("{e}")),
                                        Ok(Err(e)) => Err(format!("task panicked: {e}")),
                                        Err(msg) => Err(msg),
                                    };
                                    (id_ret, name_ret, result)
                                }));
                            }
                        }
                    }
                }
            }

            // An interrupt drops the calls, and that stops them
            let results = tokio::select! {
                results = futures::future::join_all(futs) => results,
                () = wait_for_cancel(&cancelled) => {
                    for id in input_map.keys() {
                        tool_results.log(id, true);
                    }
                    Vec::new()
                }
            };
            if let Err(error) = ensure_query_not_cancelled(&cancelled) {
                mcp_client.lock().await.shutdown().await;
                return Err(error);
            }
            for (id, name, result) in results {
                let (content, is_error) = match result {
                    Ok(outcome) => {
                        let (content, is_error) = outcome.into_parts();
                        if is_error {
                            display_tool_error(&content, opts.json_output);
                            let enriched = if let Some(inp) = input_map.get(&id) {
                                loop_state.tool_health.enrich_error(&name, inp, &content)
                            } else {
                                content
                            };
                            (enriched, true)
                        } else {
                            (content, false)
                        }
                    }
                    Err(e) => {
                        display_tool_error(&e, opts.json_output);
                        let enriched = if let Some(inp) = input_map.get(&id) {
                            loop_state.tool_health.enrich_error(&name, inp, &e)
                        } else {
                            e.clone()
                        };
                        (enriched, true)
                    }
                };
                loop_state.tool_health.record(&name, !is_error);
                command_failed |= name == "run_command" && !content.ends_with("[exit code: 0]");
                let finalized = finalize_tool_content(&content, config);
                let finalized = crate::util::keep_ends(&finalized, 32000);
                let wrapped = crate::security::wrap_tool_result(&name, &finalized, boundary);
                tool_results.push(ContentBlock::ToolResult {
                    tool_use_id: id,
                    content: wrapped,
                    is_error,
                });
            }
        }

        // On a prompt the last command waits for the other calls, so it does the same without one.
        // When nobody is asked, it does not run after a failure.
        let unasked =
            !opts.json_output && (opts.force_autorun || config.execution.mode == "autorun");
        for (id, input) in last_commands {
            if prompt_is_taken {
                tool_results.log(id, true);
            } else if unasked && (command_failed || tool_results.has_error()) {
                let note = "Not run: another call of this reply failed. Read its result first.";
                push_wrapped_tool_result(
                    &mut tool_results,
                    id.clone(),
                    "command",
                    note,
                    true,
                    boundary,
                );
            } else if call_command_tool(&mut tool_results, id, input, boundary) {
                has_terminal_tool = true;
                prompt_is_taken = !opts.json_output;
            }
        }

        // The model must see an answer of the user or a failure before it is done.
        let more_to_do =
            command_failed || !ask_user_calls.is_empty() || tool_results.has_error();
        if !more_to_do && let Some((_, result)) = done_calls.last() {
            for (id, _) in &done_calls {
                tool_results.log(id, false);
            }
            // The next question can refer to what the user saw. A longer chat text was the answer.
            let text = message_text_content(&response);
            let answer = if text.trim().is_empty() { result } else { &text };
            if answer.len() > loop_state.saved_answer {
                let answer = serde_json::json!({ "response": answer });
                tools::chat::invoke(&answer, &public_tool_ctx.with_render_output(false))?;
            }
            if opts.json_output {
                emit_result(result);
            } else {
                let th = crate::tui::theme::current_theme();
                let shown = crate::util::without_controls(result);
                eprintln!("\n  {}✓ {shown}{}", th.success, th.reset);
            }
            return Ok(());
        }
        if has_terminal_tool {
            if let Some(error) = skill_error {
                ensure_query_not_cancelled(&cancelled)?;
                return Err(error);
            }
            return Ok(());
        }
        for (id, _) in done_calls {
            let note = "Not done yet: read the results of the other calls first.";
            push_wrapped_tool_result(&mut tool_results, id, "done", note, true, boundary);
        }

        // Execute ask_user sequentially
        for (id, name, input) in ask_user_calls {
            eprintln!("  \x1b[2m↳ asking for input...\x1b[0m");
            let (content, is_error) = match tools::ask_user::invoke(&input, &public_tool_ctx) {
                Ok(result) => result.into_outcome_or_failure(&name).into_parts(),
                Err(e) => (format!("Error: {e}"), true),
            };
            let finalized = finalize_tool_content(&content, config);
            push_wrapped_tool_result(&mut tool_results, id, &name, &finalized, is_error, boundary);
        }

        messages.push(Message {
            role: Role::Tool,
            content: tool_results.blocks,
        });
        if loop_state.abort_tool_loop {
            // Inject a correction and continue the outer loop per plan 11g
            loop_state.abort_tool_loop = false;
            messages.push(Message {
                role: Role::User,
                content: vec![ContentBlock::Text { text: "Your previous tool calls repeatedly failed with invalid inputs. Try a COMPLETELY DIFFERENT approach. If you cannot proceed, call 'done' with a reason explaining what went wrong.".into() }],
            });
        }
    }

    anyhow::bail!("stopped after {max_iterations} steps, the limit in execution.max_tool_iterations")
}

/// Extract timeout from tool input, falling back to the tool-specific default.
fn tool_timeout(input: &serde_json::Value, tool_name: &str, config: &Config) -> u64 {
    let expected = input.get("expected_timeout_seconds");
    expected.and_then(|v| v.as_u64()).unwrap_or_else(|| match tool_name {
        "run_command" => config.execution.tool_timeout_seconds.max(30),
        _ => crate::tools::default_timeout_for_tool(tool_name),
    })
}

/// Flatten the nested Ok(Ok)/Ok(Err)/Err pattern from execute_with_timeout.
fn flatten_timeout_result<E: std::fmt::Display>(
    result: Result<Result<tools::ToolInvocationOutcome, E>, String>,
) -> Result<tools::ToolInvocationOutcome, String> {
    match result {
        Ok(Ok(outcome)) => Ok(outcome),
        Ok(Err(e)) => Err(format!("{e}")),
        Err(msg) => Err(msg),
    }
}

/// The skill with this tool name or, if there is none, the one that was probably meant. That uses
/// suffix trimming heuristics, substring proximity, and Levenshtein distance.
fn find_matching_skill(
    tool_name: &str,
    skills: &[crate::skills::Skill],
) -> Option<crate::skills::Skill> {
    // Try exact match first
    if let Some(skill) = skills
        .iter()
        .find(|skill| crate::skills::tool_name(skill) == tool_name)
    {
        return Some(skill.clone());
    }

    // Fuzzy match only for skill_* tool names
    if !tool_name.starts_with("skill_") {
        return None;
    }
    let req = tool_name.trim_start_matches("skill_");

    // Heuristic: try common suffix trims and then minimal edit distance <= 2
    let trims = ["er", "or", "r", "s", "ing", "izer", "ise", "ize"];
    let mut bases = vec![req.to_string()];
    for t in &trims {
        if let Some(base) = req.strip_suffix(t) {
            bases.push(base.to_string());
        }
    }

    // Prefer substring proximity
    if let Some(s) = skills.iter().find(|s| {
        bases
            .iter()
            .any(|b| s.name == *b || s.name.starts_with(b) || b.starts_with(&s.name))
    }) {
        return Some(s.clone());
    }

    // Fallback: minimal edit distance
    let mut best: Option<(&crate::skills::Skill, usize)> = None;
    for s in skills {
        let d = crate::util::levenshtein_distance(req, &s.name);
        if best.map(|(_, bd)| d < bd).unwrap_or(true) {
            best = Some((s, d));
        }
    }
    if let Some((s, d)) = best
        && d <= 2
    {
        return Some(s.clone());
    }

    None
}

fn execute_sync_tool_outcome(
    name: &str,
    input: &serde_json::Value,
    config: &Config,
    abandoned: &AtomicBool,
) -> anyhow::Result<tools::ToolInvocationOutcome> {
    let sfa_read = config.tools.sensitive_file_access;
    match name {
        "grep_file" => {
            tools::grep_file::execute_outcome_with_access(input, sfa_read, &config.redaction)
        }
        "read_file" => {
            tools::read_file::execute_outcome_with_access(input, sfa_read, &config.redaction)
        }
        "list_directory" => tools::list_directory::execute_outcome_with_access(input, sfa_read),
        "glob" => tools::glob::execute_outcome_with_access(input, sfa_read),
        "run_command" => {
            let cmd = input["command"].as_str().unwrap_or("");
            tools::run_command::execute_outcome(cmd, config, true, abandoned)
        }
        "man_page" => {
            let cmd = input["command"].as_str().unwrap_or("");
            let section = input["section"].as_u64().map(|s| s as u8);
            Ok(tools::ToolInvocationOutcome::from_result(
                tools::man_page::execute(cmd, section),
            ))
        }
        unknown => Ok(tools::ToolInvocationOutcome::failure(format!(
            "Unknown tool: {unknown}"
        ))),
    }
}

/// Why a memory tool must not run, for the model.
fn refused_memory_call(name: &str, config: &Config, private: bool) -> Option<&'static str> {
    let stores = matches!(name, "core_memory_append" | "core_memory_rewrite" | "store_memory");
    let reads = matches!(name, "search_memory" | "retrieve_secret");
    if (stores || reads) && (!config.memory.enabled || config.memory.incognito) {
        Some("Memory system is disabled or in incognito mode")
    } else if stores && private {
        Some("Nothing is stored in private mode")
    } else {
        None
    }
}

fn describe_tool_action(name: &str, input: &serde_json::Value) -> String {
    // Use shared descriptions for common tools (read_file, write_file, grep_file, etc.)
    if let Some(desc) = crate::tools::runtime::describe::describe_common_tool(name, input) {
        return desc;
    }
    match name {
        "search_history" => {
            if let Some(q) = input["query"].as_str()
                && !q.trim().is_empty()
            {
                return format!("searching history for \"{q}\"");
            }
            if let Some(cmd) = input["command"].as_str() {
                if let Some(entity) = input["entity"].as_str() {
                    return format!("searching history for `{cmd}` targets matching \"{entity}\"");
                }
                return format!("searching history for `{cmd}` targets");
            }
            if let Some(entity) = input["entity"].as_str() {
                return format!("searching history for target \"{entity}\"");
            }
            "searching history for \"...\"".to_string()
        }
        "code" => {
            let task = input["task"].as_str().unwrap_or("...");
            let preview: String = task.chars().take(60).collect();
            format!("coding: {preview}")
        }
        "run_command" => {
            let cmd = input["command"].as_str().unwrap_or("...");
            // Present in a consistent, literal style so users see what is being executed.
            // Also hint that output will be shown and interpreted.
            format!("↳ running `{cmd}`")
        }
        "web_search" => {
            let q = input["query"].as_str().unwrap_or("...");
            format!("searching \"{q}\"")
        }
        "github" => {
            let action = input["action"].as_str().unwrap_or("?");
            let repo = input["repo"].as_str().unwrap_or("?");
            let goal = input["goal"].as_str().unwrap_or("");
            if goal.is_empty() {
                format!("github {action} on {repo}")
            } else {
                format!("github {action} on {repo} (goal: {goal})")
            }
        }
        "man_page" => {
            let cmd = input["command"].as_str().unwrap_or("?");
            format!("reading man page: {cmd}")
        }
        "manage_config" => {
            let action = input["action"].as_str().unwrap_or("set");
            let key = input["key"].as_str().unwrap_or("...");
            format!("config {action}: {key}")
        }
        "install_skill" => {
            if let Some(repo) = input["repo"].as_str() {
                format!("installing skill from repo: {repo}")
            } else {
                let name = input["name"].as_str().unwrap_or("...");
                format!("installing skill: {name}")
            }
        }
        "skill_exists" => {
            let name = input["name"].as_str().unwrap_or("...");
            format!("checking skill: {name}")
        }
        "uninstall_skill" => {
            let name = input["name"].as_str().unwrap_or("...");
            format!("uninstalling skill: {name}")
        }
        "install_mcp_server" => {
            let name = input["name"].as_str().unwrap_or("...");
            format!("installing MCP server: {name}")
        }
        "search_memory" => {
            let q = input["query"].as_str().unwrap_or("...");
            let mt = input["memory_type"].as_str().unwrap_or("all");
            format!("searching {mt} memory for \"{q}\"")
        }
        "core_memory_append" => {
            let label = input["label"].as_str().unwrap_or("...");
            format!("appending to core memory: {label}")
        }
        "core_memory_rewrite" => {
            let label = input["label"].as_str().unwrap_or("...");
            format!("rewriting core memory: {label}")
        }
        "store_memory" => {
            let mt = input["memory_type"].as_str().unwrap_or("...");
            format!("storing to {mt} memory")
        }
        "retrieve_secret" => {
            let q = input["caption_query"].as_str().unwrap_or("...");
            format!("retrieving secret: \"{q}\"")
        }
        other => other.to_string(),
    }
}

fn validate_tool_input(name: &str, input: &serde_json::Value) -> Result<(), String> {
    if name == "install_skill" {
        let has_str = |key: &str| {
            input
                .get(key)
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        };
        // Repo mode: just needs a repo/url — skip all other validation
        let have_repo = has_str("repo") || has_str("url");
        // Also detect URLs passed in name field
        let name_is_url = input
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| {
                s.contains("github.com")
                    || s.contains("gitlab.com")
                    || s.starts_with("https://")
                    || s.starts_with("http://")
            })
            .unwrap_or(false);
        if have_repo || name_is_url {
            return Ok(());
        }
        // Manual mode: require name + description + (command OR runtime+script OR docs)
        if !has_str("name") || !has_str("description") {
            return Err(
                "Missing required field 'name' or 'description' for tool 'install_skill'. \
                        To install from a Git repo, pass repo=URL instead."
                    .to_string(),
            );
        }
        if !(has_str("command") || (has_str("runtime") && has_str("script")) || has_str("docs")) {
            return Err("Provide either 'command', both 'runtime' and 'script', or 'docs' for 'install_skill'".to_string());
        }
        return Ok(());
    }

    let required_fields: &[&str] = match name {
        "command" => &["command", "explanation"],
        "chat" => &["response"],
        "grep_file" | "read_file" => &["path"],
        "write_file" => &["path", "content", "reason"],
        "patch_file" => &["path", "search", "replace", "reason"],
        "glob" => &["pattern"],
        "code" => &["task"],
        "run_command" => &["command", "reason"],
        "web_search" => &["query"],
        "github" => &["action", "repo"],
        "ask_user" => &["question"],
        "man_page" => &["command"],
        "manage_config" => &["action", "key"],
        "install_mcp_server" => &["name"],
        "skill_exists" => &["name"],
        "uninstall_skill" => &["name"],
        "search_memory" => &["memory_type", "query"],
        "core_memory_append" => &["label", "content"],
        "core_memory_rewrite" => &["label", "content"],
        "store_memory" => &["memory_type", "data"],
        "retrieve_secret" => &["caption_query"],
        _ => &[],
    };
    for field in required_fields {
        if input.get(field).is_none() {
            return Err(format!(
                "Missing required field '{field}' for tool '{name}'"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod query_loop_tests {
    use super::{
        initialize_query_session, retry_or_fail, run_agent_tool_loop, streaming, QueryLlmRuntime,
        QueryLoopState, QueryOptions, QueryPromptState, QuerySession, QueryToolRuntime,
    };
    use crate::config::Config;
    use crate::provider::openai_compat::{OpenAICompatProvider, OpenAICompatProviderConfig};
    use crate::provider::{
        ActiveProvider, ChatRequest, ContentBlock, LlmProvider, Message, Role, StreamEvent,
    };
    use serde_json::json;
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::sync::mpsc;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct MockProvider {
        streams: Mutex<VecDeque<Vec<StreamEvent>>>,
    }

    #[async_trait::async_trait]
    impl LlmProvider for MockProvider {
        async fn complete(&self, _request: ChatRequest) -> anyhow::Result<Message> {
            anyhow::bail!("complete should not be called in query loop tests")
        }

        async fn stream(
            &self,
            _request: ChatRequest,
        ) -> anyhow::Result<mpsc::Receiver<StreamEvent>> {
            let events = self
                .streams
                .lock()
                .expect("lock mock streams")
                .pop_front()
                .expect("stream script");
            let (tx, rx) = mpsc::channel(16);
            tokio::spawn(async move {
                for event in events {
                    let _ = tx.send(event).await;
                }
            });
            Ok(rx)
        }
    }

    fn build_test_session<'a>(
        config: &'a Config,
        db: &'a crate::db::Db,
        session_id: &'a str,
        streams: Vec<Vec<StreamEvent>>,
    ) -> QuerySession<'a> {
        QuerySession {
            config,
            db,
            session_id,
            opts: QueryOptions {
                json_output: true,
                ..Default::default()
            },
            display: streaming::StreamDisplay::new(&config.display, true),
            prompt: QueryPromptState {
                query: "solve it".into(),
                original_query: "solve it".into(),
                boundary: "test-boundary".into(),
                xml_context: "<context />".into(),
                system: "system".into(),
                messages: vec![Message {
                    role: Role::User,
                    content: vec![ContentBlock::Text {
                        text: "solve it".into(),
                    }],
                }],
            },
            llm: QueryLlmRuntime {
                cancelled: Arc::new(AtomicBool::new(false)),
                provider: ActiveProvider::new(
                    Box::new(MockProvider {
                        streams: Mutex::new(VecDeque::from(streams)),
                    }),
                    None,
                ),
                chain: vec!["test-model".into()],
            },
            tools: QueryToolRuntime {
                skills: Vec::new(),
                mcp_client: Arc::new(tokio::sync::Mutex::new(crate::mcp::McpClient::new())),
                tool_defs: Vec::new(),
                class_tools: HashMap::new(),
                loaded_classes: HashSet::new(),
                mcp_tool_names: HashSet::new(),
            },
        }
    }

    fn done_tool_events(result: &str) -> Vec<StreamEvent> {
        vec![
            StreamEvent::ToolUseStart {
                id: "done-1".into(),
                name: "done".into(),
            },
            StreamEvent::ToolUseDelta(format!(r#"{{"result":"{result}"}}"#)),
            StreamEvent::ToolUseEnd,
            StreamEvent::Done { usage: None },
        ]
    }

    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn a_query_through_the_sidecar_asks_the_daemon_to_start_it() {
        let _home = crate::test_support::temp_home();
        let requests = crate::test_support::fake_global_daemon(crate::daemon::DaemonResponse::ok());
        let mut config = Config::default();
        config.provider.default = "claude_sub".into();
        let db = crate::db::Db::open_in_memory().unwrap();

        initialize_query_session("list files", &config, &db, "s1", QueryOptions::default())
            .await
            .unwrap();

        assert!(matches!(
            requests.try_recv(),
            Ok(crate::daemon::DaemonRequest::EnsureCLIProxyApi)
        ));
    }

    #[test]
    fn history_in_the_system_prompt_has_no_secrets() {
        let hit = |command: &str, summary: Option<&str>| crate::db::HistoryMatch {
            id: 1,
            session_id: "s".into(),
            command: command.into(),
            cwd: None,
            exit_code: Some(0),
            started_at: String::new(),
            output: None,
            summary: summary.map(str::to_string),
            cmd_highlight: command.into(),
            output_highlight: None,
        };
        let hits = [
            hit("mysql --password=pw123 shop > shop.sql", None),
            hit("psql", Some("Logged in to postgres://app:s3cretPw@db/app")),
        ];
        let xml = super::build_relevant_history_xml(&hits, &crate::config::Config::default());
        assert!(xml.contains("mysql --"), "{xml}");
        assert!(xml.contains("Logged in to"), "{xml}");
        assert!(!xml.contains("pw123") && !xml.contains("s3cretPw"), "{xml}");

        assert_eq!(super::build_relevant_history_xml(&[], &crate::config::Config::default()), "");
    }

    #[test]
    fn the_config_limits_run_command() {
        let mut config = Config::default();
        config.execution.tool_timeout_seconds = 300;
        let none = serde_json::json!({});
        assert_eq!(super::tool_timeout(&none, "run_command", &config), 300);
        assert_eq!(super::tool_timeout(&none, "read_file", &config), 15);
        let input = serde_json::json!({"expected_timeout_seconds": 7});
        assert_eq!(super::tool_timeout(&input, "run_command", &config), 7);
    }

    #[tokio::test]
    async fn run_agent_tool_loop_handles_done_tool_response() {
        let config = Config::default();
        let db = crate::db::Db::open_in_memory().expect("in-memory db");
        db.create_session("s1", "tty0", "zsh", 1234)
            .expect("create session");
        let mut session =
            build_test_session(&config, &db, "s1", vec![done_tool_events("finished")]);

        run_agent_tool_loop(&mut session)
            .await
            .expect("query loop should finish");
    }

    fn tool_events(calls: &[(&str, serde_json::Value)]) -> Vec<StreamEvent> {
        let mut events = Vec::new();
        for (index, (name, input)) in calls.iter().enumerate() {
            events.push(StreamEvent::ToolUseStart {
                id: format!("{name}-{index}"),
                name: name.to_string(),
            });
            events.push(StreamEvent::ToolUseDelta(input.to_string()));
            events.push(StreamEvent::ToolUseEnd);
        }
        events.push(StreamEvent::Done { usage: None });
        events
    }

    /// Runs the calls in one round, then `done`. Returns the text and the error flag of each result.
    async fn tool_results(
        config: &Config,
        session_id: &str,
        calls: &[(&str, serde_json::Value)],
    ) -> anyhow::Result<Vec<(String, bool)>> {
        let db = crate::db::Db::open_in_memory()?;
        db.create_session(session_id, "tty0", "zsh", 1234)?;
        let streams = vec![tool_events(calls), done_tool_events("finished")];
        let mut session = build_test_session(config, &db, session_id, streams);
        run_agent_tool_loop(&mut session).await?;
        let results = session.prompt.messages.iter().flat_map(|m| &m.content);
        Ok(results
            .filter_map(|block| match block {
                ContentBlock::ToolResult {
                    content, is_error, ..
                } => Some((content.clone(), *is_error)),
                _ => None,
            })
            .collect())
    }

    /// Runs the calls in one round, then `done`. Returns tool, arguments and outcome of each
    /// audit entry.
    async fn audit_entries(
        config: &Config,
        private: bool,
        calls: &[(&str, serde_json::Value)],
    ) -> Vec<(String, serde_json::Value, String)> {
        let db = crate::db::Db::open_in_memory().unwrap();
        db.create_session("audit", "tty0", "zsh", 1234).unwrap();
        let streams = vec![tool_events(calls), done_tool_events("finished")];
        let mut session = build_test_session(config, &db, "audit", streams);
        session.opts.private = private;
        session.opts.force_autorun = true;
        run_agent_tool_loop(&mut session).await.unwrap();

        let text = |value: &serde_json::Value| value.as_str().unwrap().to_string();
        let entries = crate::audit::TEST_ENTRIES.take();
        assert!(entries.iter().all(|entry| entry["session"] == "audit"), "{entries:?}");
        assert!(entries.iter().all(|entry| entry["query"] == "solve it"), "{entries:?}");
        entries
            .iter()
            .map(|entry| (text(&entry["tool"]), entry["args"].clone(), text(&entry["outcome"])))
            .collect()
    }

    #[tokio::test]
    async fn every_tool_call_gets_one_audit_entry() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("notes.txt");
        let mut config = Config::default();
        config.tools.sensitive_file_access = crate::config::SensitiveFileAccess::Allow;
        let calls = [
            ("chat", serde_json::json!({"response": "hello"})),
            ("command", serde_json::json!({"command": "please list files", "explanation": "x"})),
            ("write_file", serde_json::json!({"path": file, "content": "hunter2", "reason": "r"})),
            ("read_file", serde_json::json!({"path": dir.path().join("missing")})),
            ("run_command", serde_json::json!({"command": "echo hi", "reason": "r"})),
            ("grep_file", serde_json::json!({})),
            ("skill_none", serde_json::json!({})),
        ];

        let entries = audit_entries(&config, false, &calls).await;

        let mut seen: Vec<_> = entries.iter().map(|(tool, _, how)| format!("{tool} {how}")).collect();
        seen.sort();
        // `chat` writes its own entry, and so does a `command` that is not rejected
        assert_eq!(
            seen,
            [
                "command error",
                "done ok",
                "grep_file error",
                "read_file error",
                "run_command ok",
                "skill_none error",
                "write_file ok",
            ]
        );
        let args = |tool: &str| &entries.iter().find(|entry| entry.0 == tool).unwrap().1;
        assert_eq!(args("run_command"), &calls[4].1);
        assert_eq!(args("write_file")["path"], calls[2].1["path"]);
        assert_eq!(args("write_file")["content"], "(7 bytes)");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "hunter2");

        assert_eq!(audit_entries(&config, true, &calls[4..]).await, []);
    }

    #[tokio::test]
    async fn the_call_after_an_answer_in_plain_text_gets_its_audit_entry() {
        let config = Config::default();
        let db = crate::db::Db::open_in_memory().unwrap();
        db.create_session("chat", "tty0", "zsh", 1234).unwrap();
        let answer = vec![StreamEvent::TextDelta("hi".into()), StreamEvent::Done { usage: None }];
        let mut session = build_test_session(&config, &db, "chat", vec![answer]);
        run_agent_tool_loop(&mut session).await.unwrap();

        let call = ("run_command", serde_json::json!({"command": "echo hi", "reason": "r"}));
        let entries = audit_entries(&config, false, &[call]).await;

        assert_eq!(entries[0].0, "run_command", "{entries:?}");
    }

    #[tokio::test]
    async fn a_repeated_invalid_call_gets_one_audit_entry_each_time() {
        // The last of them gets a second result, which tells the model to stop
        let calls = vec![("grep_file", serde_json::json!({})); 4];

        let entries = audit_entries(&Config::default(), false, &calls).await;

        let count = entries.iter().filter(|(tool, ..)| tool == "grep_file").count();
        assert_eq!(count, calls.len(), "{entries:?}");
    }

    #[tokio::test]
    async fn an_unknown_memory_type_is_a_tool_error() {
        let results = tool_results(
            &Config::default(),
            "memory_type",
            &[
                ("search_memory", serde_json::json!({"query": "x", "memory_type": "facts"})),
                ("store_memory", serde_json::json!({"memory_type": "facts", "data": {}})),
            ],
        )
        .await
        .expect("the query goes on");

        assert_eq!(results.len(), 2, "{results:?}");
        for (content, is_error) in results {
            assert!(is_error && content.contains("unknown memory type: 'facts'"), "{content}");
        }
    }

    #[tokio::test]
    async fn a_private_query_stores_no_memories() {
        let append = serde_json::json!({"label": "human", "content": "likes quince jam"});
        let calls = [("core_memory_append", append)];
        for (private, incognito) in [(true, false), (false, true), (false, false)] {
            let stored = !private && !incognito;
            let db = crate::db::Db::open_in_memory().unwrap();
            let mut config = Config::default();
            config.memory.incognito = incognito;
            let streams = vec![tool_events(&calls), done_tool_events("finished")];
            let mut session = build_test_session(&config, &db, "s1", streams);
            session.opts.private = private;
            crate::json_display::TEST_STDERR.take();
            run_agent_tool_loop(&mut session).await.unwrap();

            let core = format!("{:?}", db.core_memory().unwrap());
            assert_eq!(core.contains("quince"), stored, "{core}");
            let shown = crate::json_display::TEST_STDERR.take();
            assert_eq!(shown.contains("appending to core memory"), stored, "{shown}");
        }
    }

    #[tokio::test]
    async fn the_time_limit_does_not_ask_while_the_tool_waits_for_an_answer() {
        let tool = tokio::task::spawn_blocking(|| {
            // This user needs longer than the limit
            crate::tools::read_terminal_line_with("", false, || {
                std::thread::sleep(std::time::Duration::from_millis(1500));
                Err(std::io::Error::other("no answer"))
            })
            .is_err()
        });

        let result = super::execute_with_timeout(tool, "read_file", 1, 1, false).await;

        assert!(matches!(result, Ok(Ok(true))), "{result:?}");
    }

    #[tokio::test]
    async fn run_agent_tool_loop_records_chat_tool_before_done() {
        let config = Config::default();
        let db = crate::db::Db::open_in_memory().expect("in-memory db");
        db.create_session("s1", "tty0", "zsh", 1234)
            .expect("create session");
        let mut session = build_test_session(
            &config,
            &db,
            "s1",
            vec![
                vec![
                    StreamEvent::ToolUseStart {
                        id: "chat-1".into(),
                        name: "chat".into(),
                    },
                    StreamEvent::ToolUseDelta(r#"{"response":"hello from tool"}"#.into()),
                    StreamEvent::ToolUseEnd,
                    StreamEvent::Done { usage: None },
                ],
                done_tool_events("wrapped up"),
            ],
        );

        run_agent_tool_loop(&mut session)
            .await
            .expect("query loop should finish");

        let conversations = db.get_conversations("s1", 10).expect("load conversations");
        assert_eq!(conversations.len(), 1);
        assert_eq!(conversations[0].response_type, "chat");
        assert_eq!(conversations[0].response, "hello from tool");
    }

    #[tokio::test]
    async fn the_text_of_a_chat_is_shown_before_the_next_call() {
        let config = Config::default();
        let db = crate::db::Db::open_in_memory().unwrap();
        let calls = [
            ("chat", json!({"response": "Two folders are empty."})),
            ("command", json!({"command": "echo hi", "explanation": "x", "pending": true})),
        ];
        let streams = vec![tool_events(&calls), done_tool_events("finished")];
        let mut session = build_test_session(&config, &db, "s1", streams);
        session.opts.force_autorun = true;
        run_agent_tool_loop(&mut session).await.unwrap();

        let mut shown = crate::json_display::TEST_EVENTS.take();
        shown.retain(|event| event["type"] == "chat" || event["type"] == "command");
        assert_eq!(shown.len(), 2, "{shown:?}");
        assert_eq!(shown[0]["response"], "Two folders are empty.");
        assert_eq!(shown[1]["command"], "echo hi");
    }

    /// One reply as a server sends it: text, tool calls as (name, arguments), finish reason.
    fn reply(text: &str, calls: &[(&str, &str)], finish: &str) -> ResponseTemplate {
        let calls: Vec<_> = calls
            .iter()
            .enumerate()
            .map(|(index, (name, arguments))| {
                json!({
                    "index": index,
                    "id": uuid::Uuid::new_v4().to_string(),
                    "function": {"name": name, "arguments": arguments},
                })
            })
            .collect();
        sse(&[json!({
            "id": "gen-1",
            "choices": [{
                "delta": {"content": text, "tool_calls": calls},
                "finish_reason": finish,
            }],
        })])
    }

    fn sse(chunks: &[serde_json::Value]) -> ResponseTemplate {
        let body: String = chunks.iter().map(|c| format!("data: {c}\n\n")).collect();
        ResponseTemplate::new(200).set_body_raw(body + "data: [DONE]\n\n", "text/event-stream")
    }

    fn provider_at(base_url: &str) -> ActiveProvider {
        let provider = OpenAICompatProvider::new(OpenAICompatProviderConfig {
            api_key: zeroize::Zeroizing::new("key".into()),
            base_url: base_url.into(),
            strip_provider_prefix: false,
            fallback_model: None,
            extra_headers: vec![],
            timeout_seconds: 10,
            debug_provider_name: "test".into(),
        });
        ActiveProvider::new(Box::new(provider.unwrap()), None)
    }

    /// Runs one query against a server that gives these replies in order and then
    /// repeats the last one. Returns the outcome and the requests it received.
    async fn run_script(
        db: &crate::db::Db,
        replies: Vec<ResponseTemplate>,
    ) -> (anyhow::Result<()>, Vec<serde_json::Value>) {
        run_script_with(db, &["test-model"], replies).await
    }

    async fn run_script_with(
        db: &crate::db::Db,
        models: &[&str],
        replies: Vec<ResponseTemplate>,
    ) -> (anyhow::Result<()>, Vec<serde_json::Value>) {
        let server = MockServer::start().await;
        let replies = Mutex::new(VecDeque::from(replies));
        Mock::given(wiremock::matchers::any())
            .respond_with(move |_: &wiremock::Request| {
                let mut replies = replies.lock().unwrap();
                if replies.len() > 1 {
                    replies.pop_front().unwrap()
                } else {
                    replies[0].clone()
                }
            })
            .mount(&server)
            .await;
        db.create_session("s1", "tty0", "zsh", 1234).unwrap();
        let mut config = Config::default();
        config.execution.max_tool_iterations = 10;
        let mut session = build_test_session(&config, db, "s1", vec![]);
        session.opts.json_output = false;
        session.opts.force_autorun = true;
        session.tools.tool_defs = crate::tools::all_tool_definitions();
        session.display = streaming::StreamDisplay::new(&config.display, false);
        session.llm.chain = models.iter().map(|model| model.to_string()).collect();
        session.llm.provider = provider_at(&server.uri());
        let result = run_agent_tool_loop(&mut session).await;
        let requests = server.received_requests().await.unwrap();
        (
            result,
            requests.iter().map(|r| r.body_json().unwrap()).collect(),
        )
    }

    fn test_db() -> crate::db::Db {
        crate::db::Db::open_in_memory().expect("in-memory db")
    }

    #[tokio::test]
    async fn an_interrupt_ends_the_wait_for_a_reply_and_for_a_retry() {
        let db = test_db();
        let config = Config::default();
        let silent = MockServer::start().await;
        let slow = ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(60));
        Mock::given(wiremock::matchers::any()).respond_with(slow).mount(&silent).await;
        let mut session = build_test_session(&config, &db, "s1", vec![]);
        session.opts.force_autorun = true;
        session.llm.provider = provider_at(&silent.uri());
        let cancelled = Arc::clone(&session.llm.cancelled);
        let start = std::time::Instant::now();
        let interrupt = async {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            cancelled.store(true, Ordering::SeqCst);
        };
        let (result, ()) = tokio::join!(run_agent_tool_loop(&mut session), interrupt);
        assert_eq!(result.unwrap_err().to_string(), "interrupted");

        let mut loop_state = QueryLoopState::new(&config);
        loop_state.failures_in_a_row = 4;
        let error = anyhow::anyhow!("Bad upstream");
        retry_or_fail(&session, &mut loop_state, error, true).await.unwrap();
        assert!(start.elapsed().as_secs() < 8, "{:?}", start.elapsed());
    }

    #[tokio::test]
    async fn a_refused_request_fails_the_query() {
        for (status, text) in [
            (401, "no such key"),
            (403, "flagged by a content filter"),
            (400, "about 214031 tokens"),
        ] {
            let error = ResponseTemplate::new(status).set_body_string(text);
            let (result, _) = run_script(&test_db(), vec![error]).await;
            let message = result.unwrap_err().to_string();
            assert!(message.contains(text), "{message}");
            assert_eq!(message.contains("API key"), status == 401, "{message}");
        }
    }

    #[tokio::test]
    async fn a_query_that_reaches_the_step_limit_fails() {
        let look = reply("", &[("list_directory", r#"{"path":"."}"#)], "tool_calls");
        let (result, requests) = run_script(&test_db(), vec![look]).await;
        let message = result.unwrap_err().to_string();
        assert!(message.contains("10 steps"), "{message}");
        assert_eq!(requests.len(), 10);
    }

    /// Checks what providers demand of a history: one result for each tool call, no
    /// empty assistant message, and no assistant message at the end.
    fn check_history(request: &serde_json::Value) {
        let messages = request["messages"].as_array().unwrap();
        assert_ne!(messages.last().unwrap()["role"], "assistant");
        for (at, message) in messages.iter().enumerate() {
            if message["role"] != "assistant" {
                continue;
            }
            let calls = message["tool_calls"].as_array().cloned().unwrap_or_default();
            assert!(!calls.is_empty() || message["content"].is_string());
            let mut results: Vec<_> = messages[at + 1..]
                .iter()
                .take_while(|m| m["role"] == "tool")
                .map(|m| m["tool_call_id"].as_str().unwrap())
                .collect();
            let mut calls: Vec<_> = calls.iter().map(|c| c["id"].as_str().unwrap()).collect();
            calls.sort();
            results.sort();
            assert_eq!(calls, results, "message {at} of {}", messages.len());
        }
    }

    #[tokio::test]
    async fn text_without_a_tool_call_is_the_answer() {
        // The JSON is part of the answer: no tool has the name `demo`.
        for text in ["Paris.", "Write {\"name\": \"demo\", \"input\": {}} there."] {
            let db = test_db();
            let (result, requests) = run_script(&db, vec![reply(text, &[], "stop")]).await;
            result.unwrap();
            assert_eq!(requests.len(), 1, "{text}");
            let stored = db.get_conversations("s1", 10).unwrap();
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].response_type, "chat");
            assert_eq!(stored[0].response, text);
        }
    }

    #[tokio::test]
    async fn what_the_user_sees_at_the_end_is_remembered() {
        for (text, stored) in [("22 GB are free.", "22 GB are free."), ("", "Cleaned up.")] {
            let db = test_db();
            let done = reply(text, &[("done", r#"{"result":"Cleaned up."}"#)], "tool_calls");
            let (result, _) = run_script(&db, vec![done]).await;
            result.unwrap();
            let exchanges = db.get_conversations("s1", 10).unwrap();
            let responses: Vec<_> = exchanges.iter().map(|c| c.response.as_str()).collect();
            assert_eq!(responses, [stored]);
        }
    }

    #[tokio::test]
    async fn a_status_text_does_not_take_the_place_of_the_answer() {
        let look = ("list_directory", r#"{"path":"."}"#);
        for (text, works, result, stored) in [
            ("I look at both disks first.", true, "22 GB.", vec!["I look at both disks first.", "22 GB."]),
            ("One moment.", false, "22 GB are free.", vec!["One moment.", "22 GB are free."]),
            ("22 GB are free.", false, "Answered.", vec!["22 GB are free."]),
        ] {
            let chat = json!({"response": text}).to_string();
            let mut calls = vec![("chat", chat.as_str())];
            if works {
                calls.push(look);
            }
            let done = json!({"result": result}).to_string();
            let done = reply("", &[("done", done.as_str())], "tool_calls");
            let db = test_db();
            let (outcome, _) = run_script(&db, vec![reply("", &calls, "tool_calls"), done]).await;
            outcome.unwrap();
            let exchanges = db.get_conversations("s1", 10).unwrap();
            let responses: Vec<_> = exchanges.iter().map(|c| c.response.as_str()).collect();
            assert_eq!(responses, stored);
        }
    }

    #[tokio::test]
    async fn a_reply_that_ends_early_is_not_an_answer() {
        let chunk = json!({"choices": [{"delta": {"content": "But do not delete the disk, becau"}}]});
        let half = ResponseTemplate::new(200)
            .set_body_raw(format!("data: {chunk}\n\n"), "text/event-stream");
        let db = test_db();
        let (result, requests) = run_script(&db, vec![half, reply("Keep it.", &[], "stop")]).await;
        result.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(db.get_conversations("s1", 10).unwrap()[0].response, "Keep it.");
    }

    #[tokio::test]
    async fn a_tool_call_in_json_text_still_runs() {
        let db = test_db();
        let call = r#"```json {"tool": "chat", "input": {"response": "hi"}} ```"#;
        let done = reply("", &[("done", r#"{"result":"ok"}"#)], "tool_calls");
        let (result, requests) = run_script(&db, vec![reply(call, &[], "stop"), done]).await;
        result.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(db.get_conversations("s1", 10).unwrap()[0].response, "hi");
    }

    #[tokio::test]
    async fn empty_replies_end_the_query_at_the_limit() {
        let (result, requests) = run_script(&test_db(), vec![reply("", &[], "stop")]).await;
        result.unwrap_err();
        assert_eq!(requests.len(), 8);
        for request in &requests {
            check_history(request);
        }
    }

    #[tokio::test]
    async fn an_error_in_the_stream_ends_the_query_like_a_failed_request() {
        let error = sse(&[json!({
            "id": "gen-1",
            "error": {"code": 400, "message": "Upstream said no"},
            "choices": [{"delta": {"content": ""}, "finish_reason": "error"}],
        })]);
        let (result, requests) = run_script(&test_db(), vec![error]).await;
        let message = result.unwrap_err().to_string();
        assert!(message.contains("Upstream said no"), "{message}");
        assert_eq!(requests.len(), 1);
    }

    #[tokio::test]
    async fn a_server_error_in_the_stream_is_tried_again() {
        let error = sse(&[json!({"error": {"code": 502, "message": "Bad upstream"}})]);
        let done = reply("", &[("done", r#"{"result":"ok"}"#)], "tool_calls");
        let (result, requests) = run_script(&test_db(), vec![error, done]).await;
        result.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
    }

    #[tokio::test]
    async fn a_model_that_fails_in_the_stream_gives_way_to_the_next_one() {
        let error = sse(&[json!({"error": {"code": 502, "message": "Bad upstream"}})]);
        let step = ("read_file", r#"{"path":"/nope/none.txt"}"#);
        let step = reply("", &[step], "tool_calls");
        let done = reply("", &[("done", r#"{"result":"ok"}"#)], "tool_calls");
        let replies = vec![error, step, done];
        let (result, requests) = run_script_with(&test_db(), &["one", "two"], replies).await;
        result.unwrap();
        let models: Vec<_> = requests.iter().map(|request| &request["model"]).collect();
        assert_eq!(models, ["one", "two", "one"]);
    }

    #[tokio::test]
    async fn a_filtered_reply_ends_the_query() {
        let filtered = reply("", &[], "content_filter");
        let (result, requests) = run_script(&test_db(), vec![filtered]).await;
        let message = result.unwrap_err().to_string();
        assert!(message.contains("content filter"), "{message}");
        assert_eq!(requests.len(), 1);
    }

    #[tokio::test]
    async fn a_refusal_next_to_empty_text_is_the_answer() {
        let db = test_db();
        let refusal = sse(&[json!({"choices": [{
            "delta": {"content": "", "refusal": "I cannot help with that."},
            "finish_reason": "stop",
        }]})]);
        let (result, requests) = run_script(&db, vec![refusal]).await;
        result.unwrap();
        assert_eq!(requests.len(), 1);
        let stored = db.get_conversations("s1", 10).unwrap();
        assert_eq!(stored[0].response, "I cannot help with that.");
    }

    #[tokio::test]
    async fn a_failure_in_a_reply_without_streaming_ends_the_query() {
        let error = json!({"code": 400, "message": "Upstream said no"});
        let half = json!({"message": {"content": "Half"}, "finish_reason": "error", "error": error});
        let refusal = json!({"content": null, "refusal": "Not allowed."});
        let filtered = json!({"message": refusal, "finish_reason": "content_filter"});
        for (reply, reason) in [
            (json!({"error": error}), "Upstream said no"),
            (json!({"choices": [half]}), "Upstream said no"),
            (json!({"choices": [filtered]}), "Not allowed."),
        ] {
            let no_stream = ResponseTemplate::new(400);
            let reply = ResponseTemplate::new(200).set_body_json(reply);
            let (result, requests) = run_script(&test_db(), vec![no_stream, reply]).await;
            let message = result.unwrap_err().to_string();
            assert!(message.contains(reason), "{message}");
            assert_eq!(requests.len(), 2);
        }
    }

    #[tokio::test]
    async fn a_cut_answer_is_shown_and_not_requested_for_ever() {
        let db = test_db();
        let cut = |arguments| reply("", &[("chat", arguments)], "length");
        let replies = vec![cut(r#"{"response":"First part \u00"#), cut(r#"{"response":"Second"#)];
        let (result, requests) = run_script(&db, replies).await;
        result.unwrap();
        assert_eq!(requests.len(), 2);
        check_history(&requests[1]);
        assert!(requests[1]["messages"].to_string().contains("was cut"));
        let stored = db.get_conversations("s1", 10).unwrap();
        let mut texts: Vec<_> = stored.iter().map(|c| c.response.as_str()).collect();
        texts.sort();
        assert_eq!(texts, ["First part ", "Second"]);
    }

    #[tokio::test]
    async fn a_cut_tool_call_does_not_run() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.md");
        let arguments = json!({"path": path, "reason": "asked", "content": "half a file"});
        // The arguments are whole, but the reply that holds them was cut.
        let cut = reply("", &[("write_file", &arguments.to_string())], "length");
        let (result, requests) = run_script(&test_db(), vec![cut]).await;
        let message = result.unwrap_err().to_string();
        assert!(message.contains("8192"), "{message}");
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["max_tokens"], 8192);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn calls_sent_with_done_run_before_the_query_ends() {
        let done = ("done", r#"{"result":"ok"}"#);
        let fact = json!({
            "name": "staging",
            "category": "project",
            "summary": "in eu-west-1",
            "search_keywords": "staging region",
        });
        let fact = json!({"memory_type": "semantic", "data": fact}).to_string();
        let store = ("store_memory", fact.as_str());
        let db = test_db();
        let (result, requests) =
            run_script(&db, vec![reply("", &[store, done], "tool_calls")]).await;
        result.unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(db.list_all_semantic().unwrap().len(), 1);

        // A failed call or command goes back to the model, with one result for each call.
        for bad in [
            ("read_file", r#"{"path":"/nope/none.txt"}"#),
            ("run_command", r#"{"command":"ls /nope/none","reason":"look"}"#),
        ] {
            let replies = vec![
                reply("", &[bad, done], "tool_calls"),
                reply("", &[done], "tool_calls"),
            ];
            let (result, requests) = run_script(&test_db(), replies).await;
            result.unwrap();
            assert_eq!(requests.len(), 2, "{bad:?}");
            check_history(&requests[1]);
        }
    }

    #[tokio::test]
    async fn every_call_has_one_result_when_the_model_repeats_a_bad_one() {
        let bad_memory = r#"{"memory_type":"semantic","data":{}}"#;
        for bad in [("run_command", r#"{"reason":"x"}"#), ("store_memory", bad_memory)] {
            let good = ("list_directory", r#"{"path":"."}"#);
            let mut replies = vec![reply("", &[bad], "tool_calls"); 5];
            replies.push(reply("", &[bad, good], "tool_calls"));
            replies.push(reply("", &[("done", r#"{"result":"ok"}"#)], "tool_calls"));
            let (result, requests) = run_script(&test_db(), replies).await;
            result.unwrap();
            assert_eq!(requests.len(), 7);
            for request in &requests {
                check_history(request);
            }
        }
    }

    #[tokio::test]
    async fn a_reply_that_would_lose_a_command_or_a_question_goes_back_to_the_model() {
        let step = ("command", r#"{"command":"echo step","explanation":"x","pending":true}"#);
        let last = ("command", r#"{"command":"echo last","explanation":"x"}"#);
        let other = ("command", r#"{"command":"echo other","explanation":"x"}"#);
        let question = ("ask_user", r#"{"question":"echo which?"}"#);
        let done = reply("", &[("done", r#"{"result":"ok"}"#)], "tool_calls");
        for calls in [[last, other], [last, step], [question, last], [last, question]] {
            let db = test_db();
            crate::json_display::TEST_STDERR.take();
            let replies = vec![reply("", &calls, "tool_calls"), done.clone()];
            let (result, requests) = run_script(&db, replies).await;
            result.unwrap();
            assert_eq!(requests.len(), 2);
            check_history(&requests[1]);
            assert!(requests[1]["messages"].to_string().contains("None of the calls"));
            let shown = crate::json_display::TEST_STDERR.take();
            assert!(!shown.contains("echo"), "{shown}");
            let stored = db.get_conversations("s1", 10).unwrap();
            assert!(stored.iter().all(|c| c.response_type == "chat"), "{calls:?}");
        }

        let stubborn = reply("", &[last, other], "tool_calls");
        let (result, requests) = run_script(&test_db(), vec![stubborn]).await;
        let message = result.unwrap_err().to_string();
        assert!(message.contains("several commands"), "{message}");
        assert_eq!(requests.len(), 3);
    }

    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn a_step_that_waits_on_the_prompt_stays_there() {
        let _home = crate::test_support::temp_home();
        let last = ("command", r#"{"command":"echo last","explanation":"x"}"#);
        // The first one needs a yes, which it does not get here
        for (step, on_prompt) in [("rm -f /nope/none", "rm -f"), ("echo step", "echo last")] {
            let step = json!({"command": step, "explanation": "x", "pending": true}).to_string();
            let calls = [("command", step.as_str()), last];
            let replies = vec![reply("", &calls, "tool_calls")];
            let (result, requests) = run_script(&test_db(), replies).await;
            result.unwrap();
            assert_eq!(requests.len(), 1);
            let file = Config::nsh_dir().join("pending_s1.json");
            let file = std::fs::read_to_string(file).unwrap();
            assert!(file.contains(on_prompt), "{file}");
        }

        // Some models send a call twice, and then nothing gets lost
        crate::json_display::TEST_STDERR.take();
        let twice = vec![reply("", &[last, last], "tool_calls")];
        let (result, requests) = run_script(&test_db(), twice).await;
        result.unwrap();
        assert_eq!(requests.len(), 1);
        let shown = crate::json_display::TEST_STDERR.take();
        assert_eq!(shown.matches("$ echo last").count(), 1, "{shown}");
    }

    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn the_last_command_waits_for_the_other_calls() {
        use crate::tools::command::NO_PROMPT;
        let (home, _guard) = crate::test_support::temp_home();
        NO_PROMPT.store(true, Ordering::SeqCst);
        let _reset = scopeguard::guard((), |()| NO_PROMPT.store(false, Ordering::SeqCst));
        let mut config = Config::default();
        config.tools.run_command_allowlist = vec!["cp".into()];
        let [data, copy] = ["data", "copy"].map(|name| home.path().join(name));
        let last = format!("echo new >> {}", data.display());
        let last = ("command", json!({"command": last, "explanation": "x"}));

        // The model sends it twice, and it runs once, or not at all without the backup
        let nowhere = home.path().join("nope/copy");
        for (target, expected, results) in [(&copy, "oldnew\n", 0), (&nowhere, "old", 3)] {
            let backup = format!("cp {} {}", data.display(), target.display());
            for backup in [
                ("run_command", json!({"command": backup, "reason": "x"})),
                ("command", json!({"command": backup, "explanation": "x", "pending": true})),
            ] {
                std::fs::write(&data, "old").unwrap();
                let db = test_db();
                db.create_session("s1", "tty0", "zsh", 1234).unwrap();
                let calls = [backup, last.clone(), last.clone()];
                let streams = vec![tool_events(&calls), done_tool_events("finished")];
                let mut session = build_test_session(&config, &db, "s1", streams);
                session.opts.json_output = false;
                session.opts.force_autorun = true;
                session.display = streaming::StreamDisplay::new(&config.display, false);
                run_agent_tool_loop(&mut session).await.unwrap();

                assert_eq!(std::fs::read_to_string(&data).unwrap(), expected, "{calls:?}");
                let copied = std::fs::read_to_string(target).ok();
                assert_eq!(copied.as_deref(), (target == &copy).then_some("old"), "{calls:?}");
                let blocks = session.prompt.messages.iter().flat_map(|message| &message.content);
                let is_result = |block: &&ContentBlock| matches!(block, ContentBlock::ToolResult { .. });
                assert_eq!(blocks.filter(is_result).count(), results, "{calls:?}");
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_terminal_skill_fails_the_query() {
        let config = Config::default();
        let db = test_db();
        for (command, ctrl_c, expected) in [
            ("echo all", false, None),
            ("echo half; false", false, Some("Skill error: half")),
            ("sleep 1; false", true, Some("interrupted")),
        ] {
            let call = tool_events(&[("skill_deploy", json!({}))]);
            let mut session = build_test_session(&config, &db, "s1", vec![call]);
            session.tools.skills = vec![crate::skills::Skill {
                name: "deploy".into(),
                description: String::new(),
                command: command.into(),
                runtime: None,
                script: None,
                timeout_seconds: 30,
                terminal: true,
                parameters: HashMap::new(),
                is_project: false,
                docs: None,
                source_dir: None,
            }];
            let cancelled = Arc::clone(&session.llm.cancelled);
            let user = async {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                cancelled.store(ctrl_c, Ordering::SeqCst);
            };
            let (result, ()) = tokio::join!(run_agent_tool_loop(&mut session), user);

            let message = result.err().map(|error| error.to_string());
            assert_eq!(message.as_deref().and_then(|text| text.lines().next()), expected);
        }
    }

    #[tokio::test]
    async fn reported_usage_is_recorded() {
        let db = test_db();
        let call = json!({"index": 0, "id": "c1", "function": {
            "name": "done", "arguments": r#"{"result":"ok"}"#,
        }});
        let done = sse(&[
            json!({"id": "gen-1", "choices": [{"delta": {"tool_calls": [call]}}]}),
            json!({"id": "gen-1", "choices": [{"delta": {}, "finish_reason": "tool_calls"}]}),
            json!({"id": "gen-1", "choices": [], "usage": {
                "prompt_tokens": 100, "completion_tokens": 20, "cost": 0.5,
            }}),
        ]);
        run_script(&db, vec![done]).await.0.unwrap();
        let rows = db.get_usage_stats(crate::db::UsagePeriod::All).unwrap();
        assert_eq!(rows, [("test-model".to_string(), 1, 100, 20, 0.5)]);
    }
}

#[cfg(test)]
mod repeat_guard_tests {
    use super::RepeatGuard;

    #[test]
    fn repeat_guard_triggers_on_third_repeat() {
        let mut guard = RepeatGuard::default();
        let name = "store_memory";
        let payload = serde_json::json!({"memory_type":"semantic","data":{}});
        assert!(!guard.note_invalid(name, &payload));
        assert!(!guard.note_invalid(name, &payload));
        assert!(!guard.note_invalid(name, &payload));
        // Fourth identical invalid should trigger
        assert!(guard.note_invalid(name, &payload));
    }

    #[test]
    fn repeat_guard_resets_on_different_payload() {
        let mut guard = RepeatGuard::default();
        let name = "store_memory";
        let p1 = serde_json::json!({"data":{}});
        let p2 = serde_json::json!({"data":{"x":1}});
        assert!(!guard.note_invalid(name, &p1));
        assert!(!guard.note_invalid(name, &p1));
        // different input hash resets counter
        assert!(!guard.note_invalid(name, &p2));
        // repeating new payload now accumulates again
        assert!(!guard.note_invalid(name, &p2));
        assert!(!guard.note_invalid(name, &p2));
        assert!(guard.note_invalid(name, &p2));
    }
}
#[derive(Default)]
struct RepeatGuard {
    last_tool_signature: Option<(String, String)>,
    repeat_fail_count: u8,
}

impl RepeatGuard {
    fn reset(&mut self) {
        self.last_tool_signature = None;
        self.repeat_fail_count = 0;
    }

    fn note_invalid(&mut self, name: &str, input: &serde_json::Value) -> bool {
        // Pending commands are part of multi-step workflows; don't penalize repetition
        // but don't reset the counter either, to prevent infinite loops.
        if name == "command"
            && input
                .get("pending")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        {
            return false;
        }
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(input.to_string().as_bytes());
        let hex = format!("{:x}", hasher.finalize());
        let sig = (name.to_string(), hex);
        if self.last_tool_signature.as_ref() == Some(&sig) {
            self.repeat_fail_count = self.repeat_fail_count.saturating_add(1);
        } else {
            self.repeat_fail_count = 1;
        }
        self.last_tool_signature = Some(sig);
        self.repeat_fail_count >= 4
    }
}
