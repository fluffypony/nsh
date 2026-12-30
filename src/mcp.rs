use crate::config::{McpConfig, McpServerConfig};
use crate::tools::ToolDefinition;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_MCP_BUFFER_SIZE: usize = 10 * 1024 * 1024;
/// Ends the tool list of a server that always names a next page.
const MAX_MCP_TOOL_PAGES: usize = 50;
/// How long a server gets to stop after the end of its input, and again after SIGTERM.
const MCP_STOP_TIME: Duration = Duration::from_millis(300);

#[derive(Serialize)]
struct JsonRpcRequest {
    jsonrpc: &'static str,
    id: u64,
    method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct JsonRpcNotification {
    jsonrpc: &'static str,
    method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct JsonRpcResponse {
    id: Option<u64>,
    method: Option<String>,
    result: Option<serde_json::Value>,
    error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// A server can send requests of its own before the reply, and their ids can equal ours.
    fn answers(&self, id: u64) -> bool {
        self.id == Some(id) && self.method.is_none()
    }
}

#[derive(Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

struct McpToolInfo {
    name: String,
    description: String,
    input_schema: serde_json::Value,
}

enum McpTransport {
    Stdio {
        process: ServerProcess,
        stdin: tokio::process::ChildStdin,
        stdout: BufReader<tokio::process::ChildStdout>,
    },
    Http {
        client: reqwest::Client,
        url: String,
        session_id: Option<String>,
        headers: Vec<(String, String)>,
    },
}

/// A stdio server and everything it started. The command is often a wrapper such as npx, and
/// killing only the wrapper leaves the server running, so each server has its own process group.
struct ServerProcess(Child);

/// The process groups of the running servers.
#[cfg(unix)]
static SERVER_GROUPS: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());

impl ServerProcess {
    fn spawn(cmd: &mut Command) -> std::io::Result<Self> {
        #[cfg(unix)]
        let mut groups = {
            static WATCH: std::sync::Once = std::sync::Once::new();
            WATCH.call_once(watch_signals);
            cmd.process_group(0);
            // A signal that comes now waits for this lock, so it finds the new server too.
            SERVER_GROUPS.lock().unwrap()
        };
        let child = cmd.kill_on_drop(true).spawn()?;
        #[cfg(unix)]
        groups.extend(child.id().map(|id| id as i32));
        Ok(Self(child))
    }

    /// Stops the server in the order that the protocol gives: end of input, SIGTERM, SIGKILL.
    async fn stop(
        self,
        stdin: tokio::process::ChildStdin,
        mut stdout: BufReader<tokio::process::ChildStdout>,
    ) {
        drop(stdin);
        // The output ends when the last process that holds it is gone.
        let mut sink = tokio::io::sink();
        let mut end = std::pin::pin!(tokio::io::copy(&mut stdout, &mut sink));
        if tokio::time::timeout(MCP_STOP_TIME, &mut end).await.is_ok() {
            return;
        }
        #[cfg(unix)]
        {
            self.signal_group(libc::SIGTERM);
            let _ = tokio::time::timeout(MCP_STOP_TIME, &mut end).await;
        }
    }

    #[cfg(unix)]
    fn signal_group(&self, signal: i32) {
        if let Some(id) = self.0.id() {
            // SAFETY: nothing waited for the process yet, so its id still names its group.
            unsafe { libc::killpg(id as i32, signal) };
        }
    }
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            self.signal_group(libc::SIGKILL);
            let id = self.0.id().map(|id| id as i32);
            SERVER_GROUPS
                .lock()
                .unwrap()
                .retain(|group| Some(*group) != id);
        }
    }
}

/// The servers are not in the process group of the terminal, so a signal reaches only nsh.
/// Passes Ctrl-C on to them, and kills them before a signal ends nsh.
#[cfg(unix)]
fn watch_signals() {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    // nohup starts a program with SIGHUP ignored, and that must stay so.
    let caught = [SIGHUP, SIGINT, SIGQUIT, SIGTERM]
        .into_iter()
        .filter(|signal| {
            // SAFETY: without a new action, sigaction only fills in the current one.
            unsafe {
                let mut current: libc::sigaction = std::mem::zeroed();
                libc::sigaction(*signal, std::ptr::null(), &mut current);
                current.sa_sigaction != libc::SIG_IGN
            }
        });
    let Ok(mut signals) = signal_hook::iterator::Signals::new(caught) else {
        return;
    };
    std::thread::spawn(move || {
        for signal in signals.forever() {
            let groups = SERVER_GROUPS.lock().unwrap();
            let passed = if signal == SIGINT {
                SIGINT
            } else {
                libc::SIGKILL
            };
            for group in groups.iter() {
                // SAFETY: a server leaves the list before anything waits for it.
                unsafe { libc::killpg(*group, passed) };
            }
            if signal != SIGINT {
                let _ = signal_hook::low_level::emulate_default_handler(signal);
            }
        }
    });
}

struct McpServer {
    transport: McpTransport,
    tools: Vec<McpToolInfo>,
    next_id: u64,
    timeout: Duration,
}

fn find_event_boundary(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, 4));
    }
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some((pos, 2));
    }
    None
}

impl McpServer {
    async fn send_request(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> anyhow::Result<serde_json::Value> {
        let id = self.next_id;
        self.next_id += 1;

        match &mut self.transport {
            McpTransport::Stdio { stdin, stdout, .. } => {
                let request = JsonRpcRequest {
                    jsonrpc: "2.0",
                    id,
                    method: method.to_string(),
                    params,
                };
                let mut line = serde_json::to_string(&request)?;
                line.push('\n');
                stdin.write_all(line.as_bytes()).await?;
                stdin.flush().await?;

                let response = tokio::time::timeout(self.timeout, read_stdio_response(stdout, id))
                    .await
                    .map_err(|_| anyhow::anyhow!("MCP stdio request '{method}' timed out"))??;

                if let Some(err) = response.error {
                    anyhow::bail!("MCP error {}: {}", err.code, err.message);
                }
                Ok(response.result.unwrap_or(serde_json::Value::Null))
            }
            McpTransport::Http {
                client,
                url,
                session_id,
                headers,
            } => {
                let request = JsonRpcRequest {
                    jsonrpc: "2.0",
                    id,
                    method: method.to_string(),
                    params,
                };

                let mut req = client
                    .post(url.as_str())
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, text/event-stream")
                    .json(&request);

                if let Some(sid) = session_id {
                    req = req.header("Mcp-Session-Id", sid.as_str());
                }
                for (k, v) in headers.iter() {
                    req = req.header(k.as_str(), v.as_str());
                }

                // The client's own timer covers the whole exchange, body included.
                let explain = |e: reqwest::Error| {
                    if e.is_timeout() {
                        anyhow::anyhow!("MCP HTTP request '{method}' timed out")
                    } else {
                        e.into()
                    }
                };
                let resp = req.send().await.map_err(explain)?.error_for_status()?;

                // Capture session ID
                if let Some(sid) = resp.headers().get("mcp-session-id")
                    && let Ok(s) = sid.to_str()
                {
                    *session_id = Some(s.to_string());
                }

                let content_type = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();

                if content_type.contains("text/event-stream") {
                    use futures::StreamExt;
                    let mut body_stream = resp.bytes_stream();
                    let mut raw_buffer: Vec<u8> = Vec::new();
                    while let Some(chunk) = body_stream.next().await {
                        let chunk = chunk.map_err(explain)?;
                        raw_buffer.extend_from_slice(&chunk);
                        if raw_buffer.len() > MAX_MCP_BUFFER_SIZE {
                            anyhow::bail!(
                                "MCP server sent event data exceeding {MAX_MCP_BUFFER_SIZE} byte limit"
                            );
                        }

                        while let Some((pos, delim_len)) = find_event_boundary(&raw_buffer) {
                            let event_bytes = raw_buffer[..pos].to_vec();
                            raw_buffer = raw_buffer[pos + delim_len..].to_vec();

                            let event_block = String::from_utf8_lossy(&event_bytes);
                            for line in event_block.lines() {
                                if let Some(data) = line
                                    .strip_prefix("data:")
                                    .map(|d| d.strip_prefix(' ').unwrap_or(d))
                                {
                                    let data = data.trim();
                                    if data.is_empty() {
                                        continue;
                                    }
                                    if let Ok(resp) = serde_json::from_str::<JsonRpcResponse>(data)
                                        && resp.answers(id)
                                    {
                                        if let Some(err) = resp.error {
                                            anyhow::bail!(
                                                "MCP error {}: {}",
                                                err.code,
                                                err.message
                                            );
                                        }
                                        return Ok(resp.result.unwrap_or(serde_json::Value::Null));
                                    }
                                }
                            }
                        }
                    }
                    anyhow::bail!("No JSON-RPC response found in SSE stream")
                } else {
                    let rpc_resp: JsonRpcResponse = resp.json().await.map_err(explain)?;
                    if let Some(err) = rpc_resp.error {
                        anyhow::bail!("MCP error {}: {}", err.code, err.message);
                    }
                    Ok(rpc_resp.result.unwrap_or(serde_json::Value::Null))
                }
            }
        }
    }

    async fn send_notification(
        &mut self,
        method: &str,
        params: Option<serde_json::Value>,
    ) -> anyhow::Result<()> {
        let notification = JsonRpcNotification {
            jsonrpc: "2.0",
            method: method.to_string(),
            params,
        };

        match &mut self.transport {
            McpTransport::Stdio { stdin, .. } => {
                let mut line = serde_json::to_string(&notification)?;
                line.push('\n');
                stdin.write_all(line.as_bytes()).await?;
                stdin.flush().await?;
            }
            McpTransport::Http {
                client,
                url,
                session_id,
                headers,
            } => {
                let mut req = client
                    .post(url.as_str())
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, text/event-stream")
                    .json(&notification);
                if let Some(sid) = session_id {
                    req = req.header("Mcp-Session-Id", sid.as_str());
                }
                for (k, v) in headers.iter() {
                    req = req.header(k.as_str(), v.as_str());
                }
                req.send().await?.error_for_status()?;
            }
        }
        Ok(())
    }

    async fn call_tool(
        &mut self,
        tool: &str,
        arguments: serde_json::Value,
    ) -> anyhow::Result<String> {
        let result = self
            .send_request(
                "tools/call",
                Some(json!({ "name": tool, "arguments": arguments })),
            )
            .await?;

        let texts: Vec<&str> = result["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|item| item["text"].as_str())
            .collect();
        let text = if texts.is_empty() {
            serde_json::to_string_pretty(&result)?
        } else {
            texts.join("\n")
        };
        if result["isError"].as_bool() == Some(true) {
            anyhow::bail!("{text}");
        }
        Ok(text)
    }
}

/// Call one tool on an HTTP server that has no `[mcp.servers]` entry.
/// Nothing from the config is sent: no headers, no token.
pub async fn call_http_tool(
    url: &str,
    timeout: Duration,
    tool: &str,
    arguments: serde_json::Value,
) -> anyhow::Result<String> {
    let mut server = McpServer {
        transport: McpTransport::Http {
            client: reqwest::Client::builder().timeout(timeout).build()?,
            url: url.to_string(),
            session_id: None,
            headers: vec![],
        },
        tools: vec![],
        next_id: 1,
        timeout,
    };
    McpClient::initialize_protocol(&mut server).await?;
    server.call_tool(tool, arguments).await
}

/// Removes the nulls that stand for an argument the model left out. Models with strict schemas
/// must send every argument, but many servers reject a null for an optional one.
fn drop_nulls(value: &mut serde_json::Value, schema: &serde_json::Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items {
            drop_nulls(item, &schema["items"]);
        }
    } else if let Some(object) = value.as_object_mut() {
        object.retain(|name, value| {
            let property = &schema["properties"][name];
            drop_nulls(value, property);
            let required = schema["required"]
                .as_array()
                .is_some_and(|r| r.contains(&json!(name)));
            !value.is_null() || required || !forbids_null(property)
        });
    }
}

/// False also for a schema that does not say which values it takes.
fn forbids_null(schema: &serde_json::Value) -> bool {
    if schema["nullable"] == true {
        return false;
    }
    match &schema["type"] {
        serde_json::Value::String(name) => name != "null",
        serde_json::Value::Array(names) => !names.contains(&json!("null")),
        _ => {
            let options = schema["anyOf"].as_array().or(schema["oneOf"].as_array());
            options.is_some_and(|o| o.iter().all(forbids_null))
                || schema["enum"]
                    .as_array()
                    .is_some_and(|v| !v.contains(&json!(null)))
                // Servers use these for objects and lists of values, which do not take null.
                || schema["$ref"].is_string()
                || schema["allOf"].is_array()
        }
    }
}

async fn read_stdio_response(
    stdout: &mut BufReader<tokio::process::ChildStdout>,
    expected_id: u64,
) -> anyhow::Result<JsonRpcResponse> {
    loop {
        let mut line = String::new();
        let n = stdout.read_line(&mut line).await?;
        if n == 0 {
            anyhow::bail!("MCP server closed stdout");
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(resp) = serde_json::from_str::<JsonRpcResponse>(trimmed)
            && resp.answers(expected_id)
        {
            return Ok(resp);
        }
    }
}

pub struct McpClient {
    servers: HashMap<String, McpServer>,
    config: McpConfig,
}

impl McpClient {
    pub fn new() -> Self {
        Self {
            servers: HashMap::new(),
            config: McpConfig::default(),
        }
    }

    pub async fn start_servers(&mut self, config: &McpConfig) {
        self.config = config.clone();
        for (name, server_config) in &config.servers {
            match Self::start_server(name, server_config).await {
                Ok(server) => {
                    tracing::debug!(
                        "MCP server '{name}' started with {} tools",
                        server.tools.len()
                    );
                    self.servers.insert(name.clone(), server);
                }
                Err(e) => {
                    eprintln!("\x1b[33m{}\x1b[0m", start_failure(name, e));
                }
            }
        }
    }

    async fn start_server(name: &str, config: &McpServerConfig) -> anyhow::Result<McpServer> {
        let timeout = Duration::from_secs(config.timeout_seconds);
        let transport = Self::build_transport(name, config, timeout)?;

        let mut server = McpServer {
            transport,
            tools: Vec::new(),
            next_id: 1,
            timeout,
        };

        Self::initialize_protocol(&mut server).await?;
        Self::discover_tools(&mut server).await?;

        Ok(server)
    }

    fn build_transport(
        name: &str,
        config: &McpServerConfig,
        timeout: Duration,
    ) -> anyhow::Result<McpTransport> {
        match config.effective_transport() {
            "http" => Self::build_http_transport(name, config, timeout),
            _ => Self::build_stdio_transport(name, config),
        }
    }

    fn build_http_transport(
        name: &str,
        config: &McpServerConfig,
        timeout: Duration,
    ) -> anyhow::Result<McpTransport> {
        let url = config
            .url
            .as_ref()
            .ok_or_else(|| {
                anyhow::anyhow!("MCP server '{name}': url required for http transport")
            })?
            .clone();
        let client = reqwest::Client::builder().timeout(timeout).build()?;
        let mut headers: Vec<(String, String)> = config
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if let Some(tok) = &config.bearer_token {
            let value = if let Some(env_var) = tok.strip_prefix('$') {
                std::env::var(env_var).unwrap_or_default()
            } else {
                tok.clone()
            };
            if !value.is_empty() {
                headers.push(("Authorization".into(), format!("Bearer {}", value)));
            }
        }
        Ok(McpTransport::Http {
            client,
            url,
            session_id: None,
            headers,
        })
    }

    fn build_stdio_transport(
        name: &str,
        config: &McpServerConfig,
    ) -> anyhow::Result<McpTransport> {
        let cmd_str = config.command.as_ref().ok_or_else(|| {
            anyhow::anyhow!("MCP server '{name}': command required for stdio transport")
        })?;

        let mut cmd = Command::new(cmd_str);
        cmd.args(&config.args)
            .envs(&config.env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());

        let mut process = ServerProcess::spawn(&mut cmd)
            .map_err(|e| anyhow::anyhow!("Failed to spawn MCP server '{name}' ({cmd_str}): {e}"))?;

        let stdin = process.0.stdin.take().unwrap();
        let stdout = BufReader::new(process.0.stdout.take().unwrap());

        Ok(McpTransport::Stdio {
            process,
            stdin,
            stdout,
        })
    }

    async fn initialize_protocol(server: &mut McpServer) -> anyhow::Result<()> {
        server
            .send_request(
                "initialize",
                Some(json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {
                        "name": "nsh",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                })),
            )
            .await?;

        server
            .send_notification("notifications/initialized", None)
            .await?;

        Ok(())
    }

    async fn discover_tools(server: &mut McpServer) -> anyhow::Result<()> {
        let mut params = None;
        for _ in 0..MAX_MCP_TOOL_PAGES {
            let page = server.send_request("tools/list", params).await?;
            Self::add_tools(server, &page);
            match page["nextCursor"].as_str() {
                Some(cursor) if !cursor.is_empty() => params = Some(json!({"cursor": cursor})),
                _ => break,
            }
        }
        Ok(())
    }

    fn add_tools(server: &mut McpServer, tools_result: &serde_json::Value) {
        if let Some(tools) = tools_result.get("tools").and_then(|t| t.as_array()) {
            for tool in tools {
                let tool_name = tool
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .to_string();
                let description = tool
                    .get("description")
                    .and_then(|d| d.as_str())
                    .unwrap_or("")
                    .to_string();
                let input_schema = tool
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or(json!({"type": "object", "properties": {}}));

                // Providers refuse a request that names a tool twice.
                let is_known = server.tools.iter().any(|t| t.name == tool_name);
                if !tool_name.is_empty() && !is_known {
                    server.tools.push(McpToolInfo {
                        name: tool_name,
                        description,
                        input_schema,
                    });
                }
            }
        }
    }

    pub fn tool_definitions(&self) -> Vec<ToolDefinition> {
        let mut defs = Vec::new();
        for (server_name, server) in &self.servers {
            for tool in &server.tools {
                if let Some(name) = self.exposed_name(server_name, &tool.name) {
                    defs.push(ToolDefinition {
                        name,
                        description: tool.description.clone(),
                        parameters: tool.input_schema.clone(),
                    });
                }
            }
        }
        defs
    }

    /// The name by which the model knows a tool, or None if the config disables the tool.
    fn exposed_name(&self, server_name: &str, tool_name: &str) -> Option<String> {
        let mut exposed = tool_name;
        if let Some(config) = self.config.servers.get(server_name) {
            let disabled = config.disable_tools.iter().any(|s| {
                if s.is_empty() {
                    return false;
                }
                // Support both substring and glob patterns
                if tool_name.contains(s) {
                    return true;
                }
                glob::Pattern::new(s)
                    .map(|p| p.matches(tool_name))
                    .unwrap_or(false)
            });
            if disabled {
                return None;
            }
            if let Some(new_name) = config.rename_tools.get(tool_name) {
                exposed = new_name;
            }
        }
        Some(format!("mcp_{server_name}_{exposed}"))
    }

    #[cfg(test)]
    pub fn has_tool(&self, prefixed_name: &str) -> bool {
        self.parse_tool_name(prefixed_name).is_some()
    }

    /// The server that a tool belongs to, and the name by which that server knows it.
    fn parse_tool_name(&self, prefixed_name: &str) -> Option<(&str, &str)> {
        self.servers.iter().find_map(|(server_name, server)| {
            let tool = server.tools.iter().find(|tool| {
                self.exposed_name(server_name, &tool.name).as_deref() == Some(prefixed_name)
            })?;
            Some((server_name.as_str(), tool.name.as_str()))
        })
    }

    pub fn server_info(&self) -> Vec<(String, usize)> {
        self.servers
            .iter()
            .map(|(name, server)| (name.clone(), server.tools.len()))
            .collect()
    }

    pub async fn call_tool(
        &mut self,
        prefixed_name: &str,
        mut input: serde_json::Value,
    ) -> anyhow::Result<String> {
        let (server_name, tool_name) = self
            .parse_tool_name(prefixed_name)
            .ok_or_else(|| anyhow::anyhow!("Unknown MCP tool: {prefixed_name}"))?;

        let server_name = server_name.to_string();
        let tool_name = tool_name.to_string();

        let server = self
            .servers
            .get_mut(&server_name)
            .ok_or_else(|| anyhow::anyhow!("MCP server '{server_name}' not found"))?;

        if let Some(tool) = server.tools.iter().find(|t| t.name == tool_name) {
            drop_nulls(&mut input, &tool.input_schema);
        }
        server.call_tool(&tool_name, input).await
    }

    pub async fn shutdown(&mut self) {
        for (name, mut server) in self.servers.drain() {
            if let McpTransport::Stdio {
                process,
                stdin,
                stdout,
            } = server.transport
            {
                process.stop(stdin, stdout).await;
            } else if let Err(e) = server.send_request("shutdown", None).await {
                tracing::debug!("MCP server '{name}' shutdown error: {e}");
            }
        }
    }
}

impl Default for McpClient {
    fn default() -> Self {
        Self::new()
    }
}

/// One line for the user, who otherwise only sees that the tools of the server are missing.
fn start_failure(name: &str, error: anyhow::Error) -> String {
    let reason = match error.downcast::<reqwest::Error>() {
        // The URL can hold a key.
        Ok(error) => format!("{:#}", anyhow::Error::from(error.without_url())),
        Err(error) => format!("{error:#}"),
    };
    let reason: String = reason
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(300)
        .collect();
    format!("nsh: MCP server '{name}' did not start: {reason}")
}

#[cfg(test)]
mod tests {
    use super::{
        call_http_tool, find_event_boundary, start_failure, JsonRpcNotification, JsonRpcRequest,
        JsonRpcResponse, McpClient, McpServer, McpToolInfo, McpTransport, MCP_PROTOCOL_VERSION,
    };
    use serde_json::json;
    use std::time::Duration;

    /// An MCP server that answers `initialize`, and every tool call with `reply`. Like a strict
    /// server, it refuses a notification without the Accept header.
    async fn mock_server(reply: wiremock::ResponseTemplate) -> wiremock::MockServer {
        use wiremock::{matchers::body_partial_json, Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(body_partial_json(json!({"method": "initialize"})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": {}})),
            )
            .mount(&server)
            .await;
        Mock::given(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .and(|request: &wiremock::Request| {
            request
                .headers
                .get("accept")
                .is_some_and(|accept| accept == "application/json, text/event-stream")
        })
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
        Mock::given(body_partial_json(json!({"method": "tools/call"})))
            .respond_with(reply)
            .mount(&server)
            .await;
        server
    }

    /// A client of `server`, which answers `tools/list` with `list`. `options` are more lines of
    /// its config entry.
    async fn start_client(
        server: &wiremock::MockServer,
        list: serde_json::Value,
        options: &str,
    ) -> McpClient {
        use wiremock::{matchers::body_partial_json, Mock, ResponseTemplate};
        Mock::given(body_partial_json(json!({"method": "tools/list"})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"jsonrpc": "2.0", "id": 2, "result": list})),
            )
            .mount(server)
            .await;
        let config = format!("[servers.srv]\nurl = \"{}\"\n{options}", server.uri());
        let mut client = McpClient::new();
        client
            .start_servers(&toml::from_str(&config).unwrap())
            .await;
        client
    }

    fn text_reply(text: &str) -> wiremock::ResponseTemplate {
        let result = json!({"content": [{"type": "text", "text": text}]});
        wiremock::ResponseTemplate::new(200)
            .set_body_json(json!({"jsonrpc": "2.0", "id": 3, "result": result}))
    }

    /// The params of the tool calls that reached `server`.
    async fn received_calls(server: &wiremock::MockServer) -> Vec<serde_json::Value> {
        let requests = server.received_requests().await.unwrap();
        let bodies = requests
            .iter()
            .map(|r| r.body_json::<serde_json::Value>().unwrap());
        bodies
            .filter(|b| b["method"] == "tools/call")
            .map(|b| b["params"].clone())
            .collect()
    }

    /// The names of the tools that the model gets.
    fn tool_names(client: &McpClient) -> Vec<String> {
        let mut names: Vec<String> = client
            .tool_definitions()
            .into_iter()
            .map(|d| d.name)
            .collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn a_renamed_tool_is_called_by_its_own_name() {
        let server = mock_server(text_reply("two zones")).await;
        let mut client = start_client(
            &server,
            json!({"tools": [{"name": "list_zones"}, {"name": "delete_zone"}]}),
            "disable_tools = [\"delete\"]\nrename_tools = { list_zones = \"zones\" }",
        )
        .await;

        assert_eq!(tool_names(&client), ["mcp_srv_zones"]);
        let text = client.call_tool("mcp_srv_zones", json!({})).await.unwrap();
        assert_eq!(text, "two zones");
        assert!(
            client
                .call_tool("mcp_srv_delete_zone", json!({}))
                .await
                .is_err()
        );
        assert_eq!(
            received_calls(&server).await,
            [json!({"name": "list_zones", "arguments": {}})]
        );
    }

    #[tokio::test]
    async fn nulls_for_optional_arguments_do_not_reach_the_server() {
        let schema = json!({"type": "object", "required": ["name", "parent"], "properties": {
            "name": {"type": "string"},
            "parent": {"type": "string"},
            "limit": {"type": "integer"},
            "order": {"enum": ["asc", "desc"]},
            "owner": {"anyOf": [{"type": "string"}, {"type": "integer"}]},
            "color": {"$ref": "#/$defs/color", "default": "red"},
            "shade": {"allOf": [{"$ref": "#/$defs/color"}], "default": "red"},
            "filter": {"type": "object", "properties": {"tag": {"type": "string"}}},
            "rows": {"type": "array", "items":
                {"type": "object", "properties": {"size": {"type": "number"}}}},
            "note": {"type": ["string", "null"]},
            "since": {"anyOf": [{"$ref": "#/$defs/date"}, {"type": "null"}]},
            "until": {"type": "string", "nullable": true},
            "extra": {"description": "anything"},
        }});
        let server = mock_server(text_reply("ok")).await;
        let list = json!({"tools": [{"name": "find", "inputSchema": schema}]});
        let mut client = start_client(&server, list, "").await;

        let arguments = json!({
            "name": "a", "parent": null, "limit": null, "order": null, "owner": null,
            "color": null, "shade": null,
            "filter": {"tag": null}, "rows": [{"size": null}, {"size": 2}],
            "note": null, "since": null, "until": null, "extra": null, "unknown": null,
        });
        client.call_tool("mcp_srv_find", arguments).await.unwrap();

        let expected = json!({
            "name": "a", "parent": null, "filter": {}, "rows": [{}, {"size": 2}],
            "note": null, "since": null, "until": null, "extra": null, "unknown": null,
        });
        assert_eq!(
            received_calls(&server).await,
            [json!({"name": "find", "arguments": expected})]
        );
    }

    #[tokio::test]
    async fn a_request_from_an_http_server_is_not_the_reply() {
        let result = json!({"content": [{"type": "text", "text": "the reply"}]});
        let events: String = [
            json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 2, "result": result}),
        ]
        .iter()
        .map(|message| format!("event: message\ndata: {message}\n\n"))
        .collect();
        let reply = wiremock::ResponseTemplate::new(200).set_body_raw(events, "text/event-stream");
        let server = mock_server(reply).await;

        let text = call_http_tool(&server.uri(), Duration::from_secs(5), "lookup", json!({})).await;

        assert_eq!(text.unwrap(), "the reply");
    }

    /// A client of the stdio server that `script` implements.
    #[cfg(unix)]
    async fn start_stdio_client(script: &str) -> McpClient {
        let config = json!({"servers": {"srv":
            {"command": "/bin/sh", "args": ["-c", script], "timeout_seconds": 1}}});
        let mut client = McpClient::new();
        client
            .start_servers(&serde_json::from_value(config).unwrap())
            .await;
        client
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_request_from_a_stdio_server_is_not_the_reply() {
        let client = start_stdio_client(
            r#"
            read request
            echo '{"jsonrpc": "2.0", "id": 1, "method": "ping"}'
            echo '{"jsonrpc": "2.0", "id": 1, "result": {}}'
            read notification
            read request
            echo '{"jsonrpc": "2.0", "id": 2, "method": "ping"}'
            echo '{"jsonrpc": "2.0", "id": 2, "result": {"tools": [{"name": "zones"}]}}'
            "#,
        )
        .await;

        assert_eq!(tool_names(&client), ["mcp_srv_zones"]);
    }

    #[tokio::test]
    async fn every_page_of_the_tool_list_is_read() {
        use wiremock::{matchers::body_partial_json, Mock, ResponseTemplate};
        let server = mock_server(text_reply("ok")).await;
        // Its last page names itself as the next one, so the list never ends.
        for (cursor, name) in [("p2", "get"), ("p3", "put")] {
            let page = json!({"tools": [{"name": name}, {"name": "list"}], "nextCursor": "p3"});
            Mock::given(body_partial_json(json!({"params": {"cursor": cursor}})))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"jsonrpc": "2.0", "id": 2, "result": page})),
                )
                .mount(&server)
                .await;
        }
        let first = json!({"tools": [{"name": "list"}], "nextCursor": "p2"});
        let client = start_client(&server, first, "").await;

        assert_eq!(
            tool_names(&client),
            ["mcp_srv_get", "mcp_srv_list", "mcp_srv_put"]
        );
    }

    #[tokio::test]
    async fn a_refused_notification_is_an_error() {
        use wiremock::{matchers::body_partial_json, Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(406))
        .mount(&server)
        .await;
        Mock::given(wiremock::matchers::any())
            .respond_with(text_reply("ok"))
            .mount(&server)
            .await;

        let error = call_http_tool(&server.uri(), Duration::from_secs(5), "lookup", json!({}))
            .await
            .unwrap_err();

        assert!(error.to_string().contains("406"), "{error}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn no_process_of_a_stdio_server_outlives_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pids");
        let start = format!("trap '' TERM; sleep 30 & echo $$ $! > '{}'", file.display());
        let hangs = format!("{start}; wait");
        let works = format!(
            r#"{start}
            read request
            echo '{{"jsonrpc": "2.0", "id": 1, "result": {{}}}}'
            read notification
            read request
            echo '{{"jsonrpc": "2.0", "id": 2, "result": {{"tools": [{{"name": "zones"}}]}}}}'
            wait
            "#
        );

        for (script, starts) in [(hangs, false), (works, true)] {
            let mut client = start_stdio_client(&script).await;
            assert_eq!(tool_names(&client).len(), usize::from(starts));
            client.shutdown().await;

            let pids = std::fs::read_to_string(&file).unwrap();
            for pid in pids.split_whitespace() {
                let mut tries = 0;
                // SAFETY: signal 0 only asks whether the process exists.
                while unsafe { libc::kill(pid.parse().unwrap(), 0) } == 0 {
                    assert!(
                        tries < 100,
                        "process {pid} still runs, server started: {starts}"
                    );
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    #[tokio::test]
    async fn a_failed_start_is_reported_in_one_line_without_the_url() {
        let long = format!("MCP error 5: no\n\x1b[31mtoken {}", "x".repeat(1000));
        let line = start_failure("notes", anyhow::anyhow!(long));
        assert!(line.starts_with("nsh: MCP server 'notes' did not start: MCP error 5: no"));
        assert!(
            !line.contains(char::is_control) && line.len() < 400,
            "{line}"
        );

        let refused = reqwest::get("http://127.0.0.1:1/?key=hunter2")
            .await
            .unwrap_err();
        let line = start_failure("notes", refused.into());
        assert!(
            line.contains("'notes'") && !line.contains("hunter2"),
            "{line}"
        );
    }

    #[tokio::test]
    async fn failed_tool_calls_are_errors() {
        use wiremock::ResponseTemplate;
        let result = json!({"isError": true, "content": [{"type": "text", "text": "no such row"}]});
        let refused = ResponseTemplate::new(200)
            .set_body_json(json!({"jsonrpc": "2.0", "id": 2, "result": result}));
        let slow = refused.clone().set_delay(Duration::from_secs(5));

        for (reply, timeout, expected) in [
            (refused, Duration::from_secs(5), "no such row"),
            (ResponseTemplate::new(429), Duration::from_secs(5), "429"),
            (slow, Duration::from_millis(200), "timed out"),
        ] {
            let server = mock_server(reply).await;
            let err = call_http_tool(&server.uri(), timeout, "lookup", json!({}))
                .await
                .unwrap_err();
            assert!(err.to_string().contains(expected), "{expected}: {err}");
        }
    }

    #[test]
    fn find_event_boundary_crlf() {
        let buf = b"data: hello\r\n\r\ndata: world";
        assert_eq!(find_event_boundary(buf), Some((11, 4)));
    }

    #[test]
    fn find_event_boundary_lf() {
        let buf = b"data: hello\n\ndata: world";
        assert_eq!(find_event_boundary(buf), Some((11, 2)));
    }

    #[test]
    fn find_event_boundary_none() {
        let buf = b"data: hello\ndata: world";
        assert_eq!(find_event_boundary(buf), None);
    }

    #[test]
    fn find_event_boundary_at_start() {
        let buf = b"\r\n\r\ndata: hello";
        assert_eq!(find_event_boundary(buf), Some((0, 4)));
    }

    #[test]
    fn find_event_boundary_prefers_crlf() {
        let buf = b"data: hello\r\n\r\nmore\n\nend";
        let result = find_event_boundary(buf);
        assert_eq!(result, Some((11, 4)));
    }

    #[test]
    fn mcp_client_new_creates_empty() {
        let client = McpClient::new();
        assert!(client.servers.is_empty());
    }

    #[test]
    fn mcp_client_tool_definitions_empty() {
        let client = McpClient::new();
        assert!(client.tool_definitions().is_empty());
    }

    #[test]
    fn mcp_client_has_tool_returns_false() {
        let client = McpClient::new();
        assert!(!client.has_tool("mcp_server_tool"));
    }

    #[test]
    fn mcp_client_server_info_empty() {
        let client = McpClient::new();
        assert!(client.server_info().is_empty());
    }

    #[test]
    fn find_event_boundary_empty_buffer() {
        assert_eq!(find_event_boundary(b""), None);
    }

    #[test]
    fn find_event_boundary_single_newline() {
        assert_eq!(find_event_boundary(b"\n"), None);
    }

    #[test]
    fn find_event_boundary_single_crlf() {
        assert_eq!(find_event_boundary(b"\r\n"), None);
    }

    #[test]
    fn find_event_boundary_three_bytes() {
        assert_eq!(find_event_boundary(b"\n\n\n"), Some((0, 2)));
    }

    fn make_populated_client() -> McpClient {
        let mut client = McpClient::new();
        let server = McpServer {
            transport: McpTransport::Http {
                client: reqwest::Client::new(),
                url: "http://localhost".into(),
                session_id: None,
                headers: vec![],
            },
            tools: vec![
                McpToolInfo {
                    name: "search".into(),
                    description: "Search files".into(),
                    input_schema: serde_json::json!({"type": "object", "properties": {"q": {"type": "string"}}}),
                },
                McpToolInfo {
                    name: "read".into(),
                    description: "Read a file".into(),
                    input_schema: serde_json::json!({"type": "object", "properties": {}}),
                },
            ],
            next_id: 1,
            timeout: Duration::from_secs(30),
        };
        client.servers.insert("myserver".into(), server);
        client
    }

    #[test]
    fn parse_tool_name_with_populated_client() {
        let client = make_populated_client();
        let result = client.parse_tool_name("mcp_myserver_search");
        assert_eq!(result, Some(("myserver", "search")));
    }

    #[test]
    fn parse_tool_name_no_prefix() {
        let client = make_populated_client();
        assert!(client.parse_tool_name("myserver_search").is_none());
    }

    #[test]
    fn parse_tool_name_wrong_server() {
        let client = make_populated_client();
        assert!(client.parse_tool_name("mcp_other_search").is_none());
    }

    #[test]
    fn has_tool_populated() {
        let client = make_populated_client();
        assert!(client.has_tool("mcp_myserver_search"));
        assert!(client.has_tool("mcp_myserver_read"));
        assert!(!client.has_tool("mcp_myserver_write"));
        assert!(!client.has_tool("mcp_other_search"));
        assert!(!client.has_tool("no_prefix"));
    }

    #[test]
    fn tool_definitions_populated() {
        let client = make_populated_client();
        let defs = client.tool_definitions();
        assert_eq!(defs.len(), 2);
        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"mcp_myserver_search"));
        assert!(names.contains(&"mcp_myserver_read"));
        let search_def = defs
            .iter()
            .find(|d| d.name == "mcp_myserver_search")
            .unwrap();
        assert_eq!(search_def.description, "Search files");
    }

    #[test]
    fn server_info_populated() {
        let client = make_populated_client();
        let info = client.server_info();
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].0, "myserver");
        assert_eq!(info[0].1, 2);
    }

    #[test]
    fn jsonrpc_request_serializes_with_params() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 1,
            method: "initialize".to_string(),
            params: Some(serde_json::json!({"key": "value"})),
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["jsonrpc"], "2.0");
        assert_eq!(json["id"], 1);
        assert_eq!(json["method"], "initialize");
        assert_eq!(json["params"]["key"], "value");
    }

    #[test]
    fn jsonrpc_request_serializes_without_params() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 42,
            method: "shutdown".to_string(),
            params: None,
        };
        let json = serde_json::to_value(&req).unwrap();
        assert!(json.get("params").is_none());
        assert_eq!(json["id"], 42);
        assert_eq!(json["method"], "shutdown");
    }

    #[test]
    fn jsonrpc_notification_serializes_without_id() {
        let notif = JsonRpcNotification {
            jsonrpc: "2.0",
            method: "notifications/initialized".to_string(),
            params: None,
        };
        let json = serde_json::to_value(&notif).unwrap();
        assert!(json.get("id").is_none());
        assert!(json.get("params").is_none());
        assert_eq!(json["method"], "notifications/initialized");
    }

    #[test]
    fn jsonrpc_notification_serializes_with_params() {
        let notif = JsonRpcNotification {
            jsonrpc: "2.0",
            method: "progress".to_string(),
            params: Some(serde_json::json!({"token": 1, "value": 50})),
        };
        let json = serde_json::to_value(&notif).unwrap();
        assert!(json.get("id").is_none());
        assert_eq!(json["params"]["token"], 1);
    }

    #[test]
    fn jsonrpc_response_deserializes_success() {
        let json = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.id, Some(1));
        assert!(resp.result.is_some());
        assert!(resp.error.is_none());
    }

    #[test]
    fn jsonrpc_response_deserializes_error() {
        let json =
            r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"Method not found"}}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.id, Some(2));
        assert!(resp.result.is_none());
        let err = resp.error.unwrap();
        assert_eq!(err.code, -32601);
        assert_eq!(err.message, "Method not found");
    }

    #[test]
    fn jsonrpc_response_deserializes_notification_no_id() {
        let json = r#"{"jsonrpc":"2.0","method":"log","params":{}}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert!(resp.id.is_none());
        assert!(resp.result.is_none());
        assert!(resp.error.is_none());
    }

    #[test]
    fn jsonrpc_response_deserializes_null_result() {
        let json = r#"{"jsonrpc":"2.0","id":5,"result":null}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.id, Some(5));
        assert!(resp.result.is_none());
        assert!(resp.error.is_none());
    }

    #[test]
    fn jsonrpc_request_roundtrip() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 7,
            method: "tools/call".to_string(),
            params: Some(serde_json::json!({"name": "search", "arguments": {"q": "test"}})),
        };
        let serialized = serde_json::to_string(&req).unwrap();
        let resp: JsonRpcResponse = serde_json::from_str(&serialized).unwrap();
        assert_eq!(resp.id, Some(7));
    }

    #[test]
    fn find_event_boundary_only_crlf_available() {
        let buf = b"event: message\r\n\r\n";
        assert_eq!(find_event_boundary(buf), Some((14, 4)));
    }

    #[test]
    fn find_event_boundary_multiple_lf_events() {
        let buf = b"data: first\n\ndata: second\n\n";
        let (pos, len) = find_event_boundary(buf).unwrap();
        assert_eq!(pos, 11);
        assert_eq!(len, 2);
        let rest = &buf[pos + len..];
        let (pos2, len2) = find_event_boundary(rest).unwrap();
        assert_eq!(pos2, 12);
        assert_eq!(len2, 2);
    }

    #[test]
    fn find_event_boundary_at_end() {
        let buf = b"data: hello\n\n";
        assert_eq!(find_event_boundary(buf), Some((11, 2)));
    }

    #[test]
    fn parse_tool_name_empty_string() {
        let client = McpClient::new();
        assert!(client.parse_tool_name("").is_none());
    }

    #[test]
    fn parse_tool_name_just_prefix() {
        let client = make_populated_client();
        assert!(client.parse_tool_name("mcp_").is_none());
    }

    #[test]
    fn parse_tool_name_server_no_tool() {
        let client = make_populated_client();
        assert!(client.parse_tool_name("mcp_myserver").is_none());
    }

    #[test]
    fn parse_tool_name_server_trailing_underscore() {
        let client = make_populated_client();
        assert!(client.parse_tool_name("mcp_myserver_").is_none());
    }

    #[test]
    fn tool_definitions_have_correct_schema() {
        let client = make_populated_client();
        let defs = client.tool_definitions();
        let search_def = defs
            .iter()
            .find(|d| d.name == "mcp_myserver_search")
            .unwrap();
        assert_eq!(search_def.parameters["type"], "object");
        assert!(search_def.parameters["properties"]["q"].is_object());
    }

    fn make_multi_server_client() -> McpClient {
        let mut client = McpClient::new();
        let make_server = |tools: Vec<(&str, &str)>| McpServer {
            transport: McpTransport::Http {
                client: reqwest::Client::new(),
                url: "http://localhost".into(),
                session_id: None,
                headers: vec![],
            },
            tools: tools
                .into_iter()
                .map(|(n, d)| McpToolInfo {
                    name: n.into(),
                    description: d.into(),
                    input_schema: serde_json::json!({"type": "object", "properties": {}}),
                })
                .collect(),
            next_id: 1,
            timeout: Duration::from_secs(30),
        };
        client.servers.insert(
            "alpha".into(),
            make_server(vec![("list", "List items"), ("get", "Get item")]),
        );
        client.servers.insert(
            "beta".into(),
            make_server(vec![("create", "Create item"), ("delete", "Delete item")]),
        );
        client
    }

    #[test]
    fn tool_definitions_multiple_servers() {
        let client = make_multi_server_client();
        let defs = client.tool_definitions();
        assert_eq!(defs.len(), 4);
        let names: Vec<String> = defs.iter().map(|d| d.name.clone()).collect();
        assert!(names.contains(&"mcp_alpha_list".to_string()));
        assert!(names.contains(&"mcp_alpha_get".to_string()));
        assert!(names.contains(&"mcp_beta_create".to_string()));
        assert!(names.contains(&"mcp_beta_delete".to_string()));
    }

    #[test]
    fn tool_definitions_multiple_servers_descriptions() {
        let client = make_multi_server_client();
        let defs = client.tool_definitions();
        let list_def = defs.iter().find(|d| d.name == "mcp_alpha_list").unwrap();
        assert_eq!(list_def.description, "List items");
        let delete_def = defs.iter().find(|d| d.name == "mcp_beta_delete").unwrap();
        assert_eq!(delete_def.description, "Delete item");
    }

    #[test]
    fn has_tool_multiple_underscores_in_tool_name() {
        let mut client = McpClient::new();
        client.servers.insert(
            "srv".into(),
            McpServer {
                transport: McpTransport::Http {
                    client: reqwest::Client::new(),
                    url: "http://localhost".into(),
                    session_id: None,
                    headers: vec![],
                },
                tools: vec![McpToolInfo {
                    name: "do_something_complex".into(),
                    description: String::new(),
                    input_schema: serde_json::json!({}),
                }],
                next_id: 1,
                timeout: Duration::from_secs(30),
            },
        );
        assert!(client.has_tool("mcp_srv_do_something_complex"));
    }

    #[test]
    fn has_tool_empty_name() {
        let client = make_populated_client();
        assert!(!client.has_tool(""));
    }

    #[test]
    fn has_tool_just_mcp_prefix() {
        let client = make_populated_client();
        assert!(!client.has_tool("mcp_"));
    }

    #[test]
    fn parse_tool_name_tool_with_underscores() {
        let mut client = McpClient::new();
        client.servers.insert(
            "db".into(),
            McpServer {
                transport: McpTransport::Http {
                    client: reqwest::Client::new(),
                    url: "http://localhost".into(),
                    session_id: None,
                    headers: vec![],
                },
                tools: vec![McpToolInfo {
                    name: "get_all_records".into(),
                    description: String::new(),
                    input_schema: serde_json::json!({}),
                }],
                next_id: 1,
                timeout: Duration::from_secs(30),
            },
        );
        let result = client.parse_tool_name("mcp_db_get_all_records");
        assert_eq!(result, Some(("db", "get_all_records")));
    }

    #[test]
    fn parse_tool_name_long_server_name() {
        let mut client = McpClient::new();
        let long_name = "a".repeat(200);
        client.servers.insert(
            long_name.clone(),
            McpServer {
                transport: McpTransport::Http {
                    client: reqwest::Client::new(),
                    url: "http://localhost".into(),
                    session_id: None,
                    headers: vec![],
                },
                tools: vec![McpToolInfo {
                    name: "x".into(),
                    description: String::new(),
                    input_schema: serde_json::json!({}),
                }],
                next_id: 1,
                timeout: Duration::from_secs(30),
            },
        );
        let tool_str = format!("mcp_{long_name}_x");
        let result = client.parse_tool_name(&tool_str);
        assert_eq!(result, Some((long_name.as_str(), "x")));
    }

    #[test]
    fn server_info_multiple_servers() {
        let client = make_multi_server_client();
        let info = client.server_info();
        assert_eq!(info.len(), 2);
        let mut sorted = info.clone();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(sorted[0].0, "alpha");
        assert_eq!(sorted[0].1, 2);
        assert_eq!(sorted[1].0, "beta");
        assert_eq!(sorted[1].1, 2);
    }

    #[test]
    fn drop_empty_client_does_not_panic() {
        let client = McpClient::new();
        drop(client);
    }

    #[test]
    fn drop_populated_http_client_does_not_panic() {
        let client = make_populated_client();
        drop(client);
    }

    #[test]
    fn find_event_boundary_only_delimiters_lf() {
        assert_eq!(find_event_boundary(b"\n\n"), Some((0, 2)));
    }

    #[test]
    fn find_event_boundary_only_delimiters_crlf() {
        assert_eq!(find_event_boundary(b"\r\n\r\n"), Some((0, 4)));
    }

    #[test]
    fn find_event_boundary_mixed_crlf_then_lf() {
        let buf = b"data: a\r\n\r\ndata: b\n\n";
        let result = find_event_boundary(buf);
        assert_eq!(result, Some((7, 4)));
    }

    #[test]
    fn find_event_boundary_lf_before_crlf() {
        // CRLF boundary is checked first, so \r\n\r\n at pos 16 is found before \n\n at pos 7
        let buf = b"data: a\n\ndata: b\r\n\r\n";
        let result = find_event_boundary(buf);
        assert_eq!(result, Some((16, 4)));
    }

    #[test]
    fn find_event_boundary_no_crlf_only_lf_available_late() {
        let buf = b"no boundary here yet\n\n";
        let result = find_event_boundary(buf);
        assert_eq!(result, Some((20, 2)));
    }

    #[test]
    fn jsonrpc_response_nested_result() {
        let json = r#"{"jsonrpc":"2.0","id":10,"result":{"tools":[{"name":"search","inputSchema":{"type":"object","properties":{"q":{"type":"string","description":"query"}}}}]}}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.id, Some(10));
        let result = resp.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "search");
        assert_eq!(tools[0]["inputSchema"]["properties"]["q"]["type"], "string");
    }

    #[test]
    fn jsonrpc_response_error_long_message() {
        let long_msg = "x".repeat(5000);
        let json = format!(
            r#"{{"jsonrpc":"2.0","id":99,"error":{{"code":-32000,"message":"{long_msg}"}}}}"#
        );
        let resp: JsonRpcResponse = serde_json::from_str(&json).unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, -32000);
        assert_eq!(err.message.len(), 5000);
    }

    #[test]
    fn jsonrpc_response_error_with_result_absent() {
        let json = r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32601,"message":"not found"}}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert!(resp.result.is_none());
        assert!(resp.error.is_some());
    }

    #[test]
    fn jsonrpc_request_various_methods() {
        for method in &[
            "initialize",
            "tools/list",
            "tools/call",
            "shutdown",
            "custom/method",
        ] {
            let req = JsonRpcRequest {
                jsonrpc: "2.0",
                id: 1,
                method: method.to_string(),
                params: None,
            };
            let json = serde_json::to_value(&req).unwrap();
            assert_eq!(json["method"], *method);
        }
    }

    #[test]
    fn jsonrpc_request_complex_params() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 5,
            method: "tools/call".to_string(),
            params: Some(serde_json::json!({
                "name": "search",
                "arguments": {
                    "query": "hello world",
                    "limit": 10,
                    "nested": {"deep": [1, 2, 3]}
                }
            })),
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["params"]["arguments"]["nested"]["deep"][1], 2);
    }

    #[test]
    fn jsonrpc_request_empty_params_object() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0",
            id: 1,
            method: "test".to_string(),
            params: Some(serde_json::json!({})),
        };
        let json = serde_json::to_value(&req).unwrap();
        assert!(json["params"].is_object());
        assert_eq!(json["params"].as_object().unwrap().len(), 0);
    }

    #[test]
    fn mcp_tool_info_construction() {
        let tool = McpToolInfo {
            name: "my_tool".into(),
            description: "Does things".into(),
            input_schema: serde_json::json!({"type": "object", "properties": {"a": {"type": "number"}}}),
        };
        assert_eq!(tool.name, "my_tool");
        assert_eq!(tool.description, "Does things");
        assert_eq!(tool.input_schema["properties"]["a"]["type"], "number");
    }

    #[test]
    fn mcp_tool_info_empty_fields() {
        let tool = McpToolInfo {
            name: String::new(),
            description: String::new(),
            input_schema: serde_json::json!({}),
        };
        assert!(tool.name.is_empty());
        assert!(tool.description.is_empty());
    }

    #[test]
    fn new_client_then_tool_definitions() {
        let client = McpClient::new();
        let defs = client.tool_definitions();
        assert!(defs.is_empty());
    }

    #[test]
    fn new_client_then_server_info() {
        let client = McpClient::new();
        let info = client.server_info();
        assert!(info.is_empty());
    }

    #[test]
    fn new_client_then_has_tool() {
        let client = McpClient::new();
        assert!(!client.has_tool("mcp_any_tool"));
        assert!(!client.has_tool("anything"));
        assert!(!client.has_tool(""));
    }

    #[test]
    fn new_client_then_parse_tool_name() {
        let client = McpClient::new();
        assert!(client.parse_tool_name("mcp_server_tool").is_none());
    }

    #[test]
    fn has_tool_across_multiple_servers() {
        let client = make_multi_server_client();
        assert!(client.has_tool("mcp_alpha_list"));
        assert!(client.has_tool("mcp_alpha_get"));
        assert!(client.has_tool("mcp_beta_create"));
        assert!(client.has_tool("mcp_beta_delete"));
        assert!(!client.has_tool("mcp_gamma_list"));
    }

    #[test]
    fn parse_tool_name_across_multiple_servers() {
        let client = make_multi_server_client();
        assert_eq!(
            client.parse_tool_name("mcp_alpha_list"),
            Some(("alpha", "list"))
        );
        assert_eq!(
            client.parse_tool_name("mcp_beta_delete"),
            Some(("beta", "delete"))
        );
        assert!(client.parse_tool_name("mcp_gamma_x").is_none());
    }

    #[test]
    fn jsonrpc_notification_method_with_slashes() {
        let notif = JsonRpcNotification {
            jsonrpc: "2.0",
            method: "notifications/tools/list_changed".to_string(),
            params: None,
        };
        let json = serde_json::to_value(&notif).unwrap();
        assert_eq!(json["method"], "notifications/tools/list_changed");
    }

    #[test]
    fn jsonrpc_response_both_result_and_error() {
        let json =
            r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true},"error":{"code":-1,"message":"odd"}}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert!(resp.result.is_some());
        assert!(resp.error.is_some());
    }

    #[test]
    fn jsonrpc_response_large_id() {
        let json = r#"{"jsonrpc":"2.0","id":18446744073709551615,"result":{}}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.id, Some(u64::MAX));
    }

    #[test]
    fn server_info_server_with_no_tools() {
        let mut client = McpClient::new();
        client.servers.insert(
            "empty_srv".into(),
            McpServer {
                transport: McpTransport::Http {
                    client: reqwest::Client::new(),
                    url: "http://localhost".into(),
                    session_id: None,
                    headers: vec![],
                },
                tools: vec![],
                next_id: 1,
                timeout: Duration::from_secs(30),
            },
        );
        let info = client.server_info();
        assert_eq!(info.len(), 1);
        assert_eq!(info[0].1, 0);
    }

    #[test]
    fn tool_definitions_server_with_no_tools() {
        let mut client = McpClient::new();
        client.servers.insert(
            "empty_srv".into(),
            McpServer {
                transport: McpTransport::Http {
                    client: reqwest::Client::new(),
                    url: "http://localhost".into(),
                    session_id: None,
                    headers: vec![],
                },
                tools: vec![],
                next_id: 1,
                timeout: Duration::from_secs(30),
            },
        );
        assert!(client.tool_definitions().is_empty());
    }

    #[test]
    fn mcp_protocol_version_format() {
        assert!(MCP_PROTOCOL_VERSION.contains('-'));
        assert_eq!(MCP_PROTOCOL_VERSION.len(), 10);
    }

    #[test]
    fn parse_tool_name_longest_server_match() {
        let mut client = McpClient::new();
        let make_server = |tools: Vec<&str>| McpServer {
            transport: McpTransport::Http {
                client: reqwest::Client::new(),
                url: "http://localhost".into(),
                session_id: None,
                headers: vec![],
            },
            tools: tools
                .into_iter()
                .map(|n| McpToolInfo {
                    name: n.into(),
                    description: String::new(),
                    input_schema: serde_json::json!({}),
                })
                .collect(),
            next_id: 1,
            timeout: Duration::from_secs(30),
        };
        client.servers.insert("ab".into(), make_server(vec!["x"]));
        client
            .servers
            .insert("ab_cd".into(), make_server(vec!["x"]));
        let result = client.parse_tool_name("mcp_ab_cd_x");
        assert_eq!(result, Some(("ab_cd", "x")));
    }

    #[test]
    fn find_event_boundary_data_then_boundary_then_more_data() {
        let buf = b"id: 1\ndata: {\"result\":42}\n\nid: 2\ndata: next";
        let result = find_event_boundary(buf);
        assert_eq!(result, Some((25, 2)));
    }

    #[test]
    fn find_event_boundary_multiple_crlf_boundaries_finds_first() {
        let buf = b"a\r\n\r\nb\r\n\r\nc";
        let result = find_event_boundary(buf);
        assert_eq!(result, Some((1, 4)));
    }

    #[test]
    fn find_event_boundary_mixed_cr_and_lf_no_valid_boundary() {
        let buf = b"data: hello\r\ndata: world\r\n";
        assert_eq!(find_event_boundary(buf), None);
    }

    #[test]
    fn find_event_boundary_binary_data_with_embedded_newlines() {
        let buf: &[u8] = &[0xFF, 0x00, b'\n', b'\n', 0xAB];
        let result = find_event_boundary(buf);
        assert_eq!(result, Some((2, 2)));
    }

    #[test]
    fn mcp_client_new_servers_map_is_empty() {
        let client = McpClient::new();
        assert!(client.servers.is_empty());
        assert_eq!(client.servers.len(), 0);
    }

    #[test]
    fn tool_definitions_prefix_format_across_servers() {
        let client = make_multi_server_client();
        let defs = client.tool_definitions();
        for def in &defs {
            assert!(
                def.name.starts_with("mcp_"),
                "tool '{}' missing mcp_ prefix",
                def.name
            );
            let rest = def.name.strip_prefix("mcp_").unwrap();
            assert!(
                rest.contains('_'),
                "tool '{}' has no underscore after server prefix",
                def.name
            );
        }
    }

    #[test]
    fn server_info_different_tool_counts() {
        let mut client = McpClient::new();
        let make_server = |count: usize| McpServer {
            transport: McpTransport::Http {
                client: reqwest::Client::new(),
                url: "http://localhost".into(),
                session_id: None,
                headers: vec![],
            },
            tools: (0..count)
                .map(|i| McpToolInfo {
                    name: format!("tool_{i}"),
                    description: String::new(),
                    input_schema: json!({}),
                })
                .collect(),
            next_id: 1,
            timeout: Duration::from_secs(30),
        };
        client.servers.insert("small".into(), make_server(1));
        client.servers.insert("medium".into(), make_server(5));
        client.servers.insert("large".into(), make_server(10));
        let info = client.server_info();
        assert_eq!(info.len(), 3);
        let mut sorted = info.clone();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(sorted[0], ("large".into(), 10));
        assert_eq!(sorted[1], ("medium".into(), 5));
        assert_eq!(sorted[2], ("small".into(), 1));
    }

    #[test]
    fn jsonrpc_response_null_id() {
        let json = r#"{"jsonrpc":"2.0","id":null,"result":{"ok":true}}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert!(resp.id.is_none());
        assert!(resp.result.is_some());
    }

    #[test]
    fn jsonrpc_response_id_zero() {
        let json = r#"{"jsonrpc":"2.0","id":0,"result":{}}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.id, Some(0));
    }

    #[test]
    fn jsonrpc_response_string_result() {
        let json = r#"{"jsonrpc":"2.0","id":1,"result":"just a string"}"#;
        let resp: JsonRpcResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.result.unwrap(), serde_json::json!("just a string"));
    }

    #[test]
    fn has_tool_partial_server_name_does_not_match() {
        let client = make_populated_client();
        assert!(!client.has_tool("mcp_myserve_search"));
        assert!(!client.has_tool("mcp_my_search"));
        assert!(!client.has_tool("mcp_myserverx_search"));
    }

    #[test]
    fn has_tool_case_sensitive() {
        let client = make_populated_client();
        assert!(!client.has_tool("mcp_Myserver_search"));
        assert!(!client.has_tool("MCP_myserver_search"));
    }

    #[test]
    fn parse_tool_name_no_underscore_after_server() {
        let mut client = McpClient::new();
        client.servers.insert(
            "srv".into(),
            McpServer {
                transport: McpTransport::Http {
                    client: reqwest::Client::new(),
                    url: "http://localhost".into(),
                    session_id: None,
                    headers: vec![],
                },
                tools: vec![McpToolInfo {
                    name: "tool".into(),
                    description: String::new(),
                    input_schema: json!({}),
                }],
                next_id: 1,
                timeout: Duration::from_secs(30),
            },
        );
        assert!(client.parse_tool_name("mcp_srvtool").is_none());
        assert!(client.parse_tool_name("mcp_srv").is_none());
        assert_eq!(
            client.parse_tool_name("mcp_srv_tool"),
            Some(("srv", "tool"))
        );
    }
}
