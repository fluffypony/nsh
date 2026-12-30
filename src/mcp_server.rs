//! MCP (Model Context Protocol) server over stdio.
//!
//! Allows external MCP-compatible clients (Claude Desktop, Cursor, VS Code Copilot,
//! Windsurf, etc.) to access nsh's history search, memory, and file tools.
//!
//! Protocol: JSON-RPC 2.0 over line-delimited stdin/stdout (MCP stdio transport).

use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};

use crate::config::{Config, SensitiveFileAccess};
use crate::tools::{ToolDefinition, ToolInvocationContext, ToolInvocationOutcome};

// ── JSON-RPC Types ─────────────────────────────────────────────────

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: String,
    id: Option<serde_json::Value>,
    method: String,
    #[serde(default)]
    params: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcResponse {
    fn success(id: Option<serde_json::Value>, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn error(id: Option<serde_json::Value>, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

// ── MCP Tool Schema Conversion ─────────────────────────────────────

fn tool_def_to_mcp(def: &ToolDefinition) -> serde_json::Value {
    serde_json::json!({
        "name": def.name,
        "description": def.description,
        "inputSchema": def.parameters,
    })
}

/// Tools exposed via the MCP server (safe read-only subset + scoped tools).
const EXPOSED_TOOLS: &[&str] = &[
    "search_history",
    "search_memory",
    "read_file",
    "grep_file",
    "list_directory",
    "glob",
    "man_page",
    "skill_exists",
    "run_command",
];

fn get_exposed_tool_defs() -> Vec<ToolDefinition> {
    crate::tools::all_tool_definitions()
        .into_iter()
        .filter(|d| EXPOSED_TOOLS.contains(&d.name.as_str()))
        .collect()
}

// ── Tool Execution ─────────────────────────────────────────────────

fn execute_tool(
    name: &str,
    input: &serde_json::Value,
    config: &Config,
    db: &crate::db::Db,
) -> serde_json::Value {
    let result = match name {
        "search_history" => execute_search_history(input, db, config),
        "search_memory" => execute_search_memory(input, db),
        "read_file" => execute_read_file(input, config),
        "grep_file" => execute_grep_file(input, config),
        "list_directory" => execute_list_directory(input),
        "glob" => execute_glob(input),
        "man_page" => execute_man_page(input),
        "skill_exists" => execute_skill_exists(input),
        "run_command" => execute_run_command(input, config),
        _ => Err(anyhow::anyhow!("Unknown tool: {name}")),
    };

    let (text, is_error) = result
        .unwrap_or_else(|e| ToolInvocationOutcome::failure(format!("Error: {e}")))
        .into_parts();
    // Every result leaves nsh here, so no tool can forget to redact.
    let text = crate::redact::redact_secrets(&text, &config.redaction);
    serde_json::json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    })
}

fn execute_search_history(
    input: &serde_json::Value,
    db: &crate::db::Db,
    config: &Config,
) -> anyhow::Result<ToolInvocationOutcome> {
    let session_id = std::env::var("NSH_SESSION_ID").unwrap_or_else(|_| "default".into());
    let ctx = ToolInvocationContext::query("", db, &session_id, false, config, false);
    let result = crate::tools::search_history::invoke(input, &ctx)?;
    Ok(result.into_outcome_or_failure("search_history"))
}

fn execute_search_memory(
    input: &serde_json::Value,
    db: &crate::db::Db,
) -> anyhow::Result<ToolInvocationOutcome> {
    let query = input["query"].as_str().unwrap_or("");
    let memory_type_str = input["memory_type"].as_str().unwrap_or("all");
    let limit = input["limit"].as_u64().unwrap_or(10) as usize;
    let memory_type = if memory_type_str == "all" {
        None
    } else {
        Some(crate::memory::types::MemoryType::parse(memory_type_str)?)
    };
    let conn = &db.conn;
    let results = crate::memory::search::search_all(conn, query, memory_type, limit)?;
    if results.is_empty() {
        return Ok(ToolInvocationOutcome::success(
            "No matching memories found.",
        ));
    }
    let mut out = String::new();
    for r in &results {
        out.push_str(&format!("[{}] {}: {}\n", r.memory_type, r.id, r.summary));
    }
    Ok(ToolInvocationOutcome::success(out))
}

fn execute_read_file(
    input: &serde_json::Value,
    config: &Config,
) -> anyhow::Result<ToolInvocationOutcome> {
    crate::tools::read_file::execute_outcome_with_access(
        input,
        SensitiveFileAccess::Block,
        &config.redaction,
    )
}

fn execute_grep_file(
    input: &serde_json::Value,
    config: &Config,
) -> anyhow::Result<ToolInvocationOutcome> {
    crate::tools::grep_file::execute_outcome_with_access(
        input,
        SensitiveFileAccess::Block,
        &config.redaction,
    )
}

fn execute_list_directory(input: &serde_json::Value) -> anyhow::Result<ToolInvocationOutcome> {
    crate::tools::list_directory::execute_outcome_with_access(input, SensitiveFileAccess::Block)
}

fn execute_glob(input: &serde_json::Value) -> anyhow::Result<ToolInvocationOutcome> {
    crate::tools::glob::execute_outcome_with_access(input, SensitiveFileAccess::Block)
}

fn execute_man_page(input: &serde_json::Value) -> anyhow::Result<ToolInvocationOutcome> {
    let cmd = input["command"].as_str().unwrap_or("");
    let section = input["section"].as_u64().map(|s| s as u8);
    crate::tools::man_page::execute(cmd, section).map(ToolInvocationOutcome::success)
}

fn execute_skill_exists(input: &serde_json::Value) -> anyhow::Result<ToolInvocationOutcome> {
    crate::tools::skill_exists::execute(input).map(ToolInvocationOutcome::success)
}

fn execute_run_command(
    input: &serde_json::Value,
    config: &Config,
) -> anyhow::Result<ToolInvocationOutcome> {
    let cmd = input["command"].as_str().unwrap_or("");
    if cmd.is_empty() {
        anyhow::bail!("command is required");
    }
    // Another program asks, so the user's own setting for nsh does not count.
    let mut config = config.clone();
    config.tools.sensitive_file_access = SensitiveFileAccess::Block;
    crate::tools::run_command::execute_outcome(cmd, &config, false, &Default::default())
}

// ── Server Main Loop ───────────────────────────────────────────────

/// The settings hold the allowlist and the redaction patterns, so the server must not run with
/// the default ones in their place.
fn load_config() -> anyhow::Result<Config> {
    let path = Config::path();
    // Config::load() only warns about a syntax error, and takes a file it cannot see as missing.
    match std::fs::read_to_string(&path) {
        Ok(content) => {
            if let Err(e) = crate::config::parse_config_text::<toml::Value>(&content) {
                anyhow::bail!("cannot read {}: {e}", path.display());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => anyhow::bail!("cannot read {}: {e}", path.display()),
    }
    Config::load()
}

pub fn run_mcp_server() -> anyhow::Result<()> {
    crate::tools::runtime::tty_prompts::UNATTENDED.store(true, std::sync::atomic::Ordering::SeqCst);
    let config = load_config()?;
    let tool_defs = get_exposed_tool_defs();
    let db = crate::db::Db::open()?;

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut stdout_lock = stdout.lock();

    for line in stdin.lock().split(b'\n') {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim_ascii().is_empty() {
            continue;
        }

        if let Some(reply) = handle_line(&line, &tool_defs, &config, &db) {
            write_reply(&mut stdout_lock, &reply);
        }
    }

    Ok(())
}

/// The reply to one line of input: one response, or a list of them for a batch.
fn handle_line(
    line: &[u8],
    tool_defs: &[ToolDefinition],
    config: &Config,
    db: &crate::db::Db,
) -> Option<serde_json::Value> {
    let message: serde_json::Value = match serde_json::from_slice(line) {
        Ok(m) => m,
        Err(e) => {
            let resp = JsonRpcResponse::error(None, -32700, format!("Parse error: {e}"));
            return Some(serde_json::json!(resp));
        }
    };
    match message {
        // An empty batch is an invalid request.
        serde_json::Value::Array(batch) if !batch.is_empty() => {
            let replies: Vec<JsonRpcResponse> = batch
                .into_iter()
                .filter_map(|m| handle_message(m, tool_defs, config, db))
                .collect();
            (!replies.is_empty()).then(|| serde_json::json!(replies))
        }
        message => handle_message(message, tool_defs, config, db).map(|r| serde_json::json!(r)),
    }
}

fn handle_message(
    message: serde_json::Value,
    tool_defs: &[ToolDefinition],
    config: &Config,
    db: &crate::db::Db,
) -> Option<JsonRpcResponse> {
    let id = message.get("id").cloned();
    let request: JsonRpcRequest = match serde_json::from_value(message) {
        Ok(r) => r,
        Err(e) => {
            return Some(JsonRpcResponse::error(
                id,
                -32600,
                format!("Invalid request: {e}"),
            ));
        }
    };

    // Ignore notifications (no id)
    request.id.as_ref()?;

    Some(handle_request(&request, tool_defs, config, db))
}

fn handle_request(
    req: &JsonRpcRequest,
    tool_defs: &[ToolDefinition],
    config: &Config,
    db: &crate::db::Db,
) -> JsonRpcResponse {
    match req.method.as_str() {
        "initialize" => {
            let result = serde_json::json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "nsh",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            });
            JsonRpcResponse::success(req.id.clone(), result)
        }

        "tools/list" => {
            let tools: Vec<serde_json::Value> = tool_defs.iter().map(tool_def_to_mcp).collect();
            let result = serde_json::json!({ "tools": tools });
            JsonRpcResponse::success(req.id.clone(), result)
        }

        "tools/call" => {
            let params = req.params.as_ref();
            let name = params.and_then(|p| p["name"].as_str()).unwrap_or("");
            let arguments = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or(serde_json::json!({}));

            if !tool_defs.iter().any(|d| d.name == name) {
                return JsonRpcResponse::error(
                    req.id.clone(),
                    -32601,
                    format!("Unknown tool: {name}"),
                );
            }

            let result = execute_tool(name, &arguments, config, db);
            let ctx = crate::tools::ToolInvocationContext::standalone(config, false);
            let is_error = result["isError"] == true;
            if let Err(e) = crate::audit::log_tool_call(&ctx, name, &arguments, is_error) {
                eprintln!("nsh: {e:#}");
            }
            JsonRpcResponse::success(req.id.clone(), result)
        }

        "ping" => JsonRpcResponse::success(req.id.clone(), serde_json::json!({})),

        _ => JsonRpcResponse::error(
            req.id.clone(),
            -32601,
            format!("Method not found: {}", req.method),
        ),
    }
}

fn write_reply(w: &mut impl Write, reply: &serde_json::Value) {
    let _ = writeln!(w, "{reply}");
    let _ = w.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn test_db() -> crate::db::Db {
        crate::db::Db::open_in_memory().expect("in-memory db")
    }

    /// Calls a tool and returns the text and the error flag of its result.
    fn call(name: &str, arguments: Value, config: &Config, db: &crate::db::Db) -> (String, bool) {
        let result = execute_tool(name, &arguments, config, db);
        let text = result["content"][0]["text"].as_str().unwrap().to_string();
        (text, result["isError"] == true)
    }

    #[test]
    fn a_command_outside_the_allowlist_is_denied_without_a_question() {
        let mut config = Config::default();
        config.tools.run_command_allowlist = vec!["echo".into()];

        let (text, is_error) = call(
            "run_command",
            json!({"command": "ls /"}),
            &config,
            &test_db(),
        );

        assert!(is_error, "{text}");
        assert!(text.starts_with("DENIED"), "{text}");
        assert!(text.contains("run_command_allowlist"), "{text}");
    }

    #[test]
    fn failed_calls_are_marked_as_errors() {
        let mut config = Config::default();
        config.tools.run_command_allowlist = vec!["echo".into()];
        for (tool, arguments, expected_error) in [
            ("read_file", json!({"path": "/no/such/file"}), true),
            (
                "grep_file",
                json!({"path": "/no/such/file", "pattern": "x"}),
                true,
            ),
            ("run_command", json!({"command": "echo a && echo b"}), true),
            ("run_command", json!({}), true),
            ("run_command", json!({"command": "echo hello"}), false),
        ] {
            let (text, is_error) = call(tool, arguments, &config, &test_db());
            assert_eq!(is_error, expected_error, "{tool}: {text}");
        }
    }

    #[test]
    fn results_are_redacted_with_the_settings_of_the_user() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.env");
        let token = format!("ghp_{}", "a1B2c3D4e5F6".repeat(3));
        std::fs::write(&file, format!("GITHUB_TOKEN={token}\nPROJECT=blue-heron\n")).unwrap();
        let mut config = Config::default();
        config.redaction.patterns = vec!["blue-heron".into()];

        for (tool, arguments) in [
            ("read_file", json!({"path": file})),
            ("grep_file", json!({"path": file, "pattern": "="})),
        ] {
            let (text, _) = call(tool, arguments, &config, &test_db());
            assert!(text.contains("PROJECT="), "{tool}: {text}");
            assert!(!text.contains(&token), "{tool}: {text}");
            assert!(!text.contains("blue-heron"), "{tool}: {text}");
        }

        config.redaction.enabled = false;
        let (text, _) = call("read_file", json!({"path": file}), &config, &test_db());
        assert!(text.contains(&token), "{text}");
    }

    #[test]
    fn search_history_applies_its_filters() {
        let db = test_db();
        for (command, exit_code) in [
            ("make lint", Some(0)),
            ("make test", Some(2)),
            ("make watch", None),
        ] {
            db.insert_command(
                "s1",
                command,
                "/project",
                exit_code,
                "2025-06-01T00:00:00Z",
                None,
                None,
                "",
                "",
                0,
            )
            .unwrap();
        }
        let search =
            |arguments: Value| call("search_history", arguments, &Config::default(), &db).0;

        for filter in [
            json!({"failed_only": true}),
            json!({"query": "make", "exit_code": 2}),
        ] {
            let text = search(filter);
            assert!(text.contains("make") && text.contains("test"), "{text}");
            assert!(!text.contains("lint"), "{text}");
        }
        let text = search(json!({"regex": "wat.h"}));
        assert!(
            text.contains("make watch") && !text.contains("exit"),
            "{text}"
        );
    }

    fn reply(line: impl AsRef<[u8]>) -> Option<Value> {
        let config = Config::default();
        handle_line(line.as_ref(), &get_exposed_tool_defs(), &config, &test_db())
    }

    #[test]
    fn a_batch_gets_one_reply_for_each_request() {
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let unknown = json!({"jsonrpc": "2.0", "id": "b", "method": "no/such/method"});

        let replies = reply(json!([ping, notification, unknown, 5]).to_string()).unwrap();

        assert_eq!(replies.as_array().map(Vec::len), Some(3), "{replies}");
        assert_eq!(replies[0], json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
        assert_eq!(replies[1]["id"], "b");
        assert_eq!(replies[1]["error"]["code"], -32601);
        assert_eq!(replies[2].get("id"), Some(&Value::Null));
        assert_eq!(replies[2]["error"]["code"], -32600);
        assert_eq!(reply(json!([notification]).to_string()), None);
    }

    #[test]
    fn unreadable_input_gets_an_error_with_an_id() {
        for (line, code, id) in [
            (&b"{\"id\": 1,"[..], -32700, Value::Null),
            (b"\"\xff\"", -32700, Value::Null),
            (b"[]", -32600, Value::Null),
            (b"{\"jsonrpc\": \"2.0\", \"id\": 7}", -32600, json!(7)),
        ] {
            let reply = reply(line).unwrap();
            assert_eq!(reply["error"]["code"], code, "{reply}");
            assert_eq!(reply.get("id"), Some(&id), "{reply}");
        }
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_config_that_cannot_be_read_stops_the_server() {
        let home = tempfile::tempdir().unwrap();
        let _home = crate::test_support::EnvVarGuard::set("HOME", home.path());
        assert!(
            load_config().is_ok(),
            "no config file means default settings"
        );

        let path = home.path().join(".nsh/config.toml");
        std::fs::create_dir(home.path().join(".nsh")).unwrap();
        for content in [
            &b"[tools\n"[..],
            b"[tools]\nrun_command_allowlist = \"ls\"\n",
            b"\xff",
        ] {
            std::fs::write(&path, content).unwrap();
            let error = load_config().unwrap_err().to_string();
            assert!(error.contains(&path.display().to_string()), "{error}");
        }

        std::fs::write(&path, "[tools]\nrun_command_allowlist = [\"ls\"]\n").unwrap();
        assert_eq!(load_config().unwrap().tools.run_command_allowlist, ["ls"]);
    }

    #[test]
    fn a_tool_call_from_another_program_is_in_the_audit_log() {
        let config = Config::default();
        let db = crate::db::Db::open_in_memory().unwrap();

        for command in ["echo hi", ""] {
            let request = serde_json::from_value(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "run_command", "arguments": { "command": command } },
            }))
            .unwrap();
            handle_request(&request, &get_exposed_tool_defs(), &config, &db);
        }

        let entries = crate::audit::TEST_ENTRIES.take();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[0]["session"], "mcp");
        assert_eq!(entries[0]["tool"], "run_command");
        assert_eq!(entries[0]["args"]["command"], "echo hi");
        assert_eq!(entries[0]["outcome"], "ok");
        assert_eq!(entries[1]["outcome"], "error");
    }
}
