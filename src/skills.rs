use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::tools::ToolDefinition;
use crate::util::visible_line as visible;

static APPROVED_SKILLS: Mutex<Option<HashSet<SkillApprovalKey>>> = Mutex::new(None);

#[derive(Debug, Clone, Eq, Hash, PartialEq)]
struct SkillApprovalKey {
    name: String,
    source_scope: PathBuf,
}

#[derive(Debug, Deserialize)]
struct SkillFile {
    name: String,
    description: String,
    #[serde(default)]
    command: String,
    // Optional code-based skill support
    #[serde(default)]
    runtime: Option<String>, // e.g., "python", "python3", "node"
    #[serde(default)]
    script: Option<String>, // inline script source to execute with runtime
    #[serde(default = "default_skill_timeout")]
    timeout_seconds: u64,
    #[serde(default)]
    terminal: bool,
    #[serde(default)]
    parameters: HashMap<String, SkillParam>,
    #[serde(default)]
    docs: Option<String>,
}

fn default_skill_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
pub struct SkillParam {
    #[serde(rename = "type")]
    pub param_type: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub command: String,
    pub runtime: Option<String>,
    pub script: Option<String>,
    pub timeout_seconds: u64,
    pub terminal: bool,
    pub parameters: HashMap<String, SkillParam>,
    pub is_project: bool,
    pub docs: Option<String>,
    pub source_dir: Option<PathBuf>,
}

impl From<SkillFile> for Skill {
    fn from(sf: SkillFile) -> Self {
        Skill {
            name: sf.name,
            description: sf.description,
            command: sf.command,
            runtime: sf.runtime,
            script: sf.script,
            timeout_seconds: sf.timeout_seconds,
            terminal: sf.terminal,
            parameters: sf.parameters,
            is_project: false,
            docs: sf.docs,
            source_dir: None,
        }
    }
}

pub fn load_skills() -> Vec<Skill> {
    let mut skills_by_name: HashMap<String, Skill> = HashMap::new();

    let global_dir = dirs::home_dir().map(|home| home.join(".nsh").join("skills"));
    if let Some(global_dir) = &global_dir {
        load_skills_from_dir(global_dir, false, &mut skills_by_name);
        load_repo_skills_from_dir(global_dir, false, &mut skills_by_name);
    }

    let project_dir = PathBuf::from(".nsh").join("skills");
    // In the home folder these are the user's own skills again, which need no approval.
    let is_global = global_dir.is_some_and(|dir| same_folder(&dir, &project_dir));
    if !is_global {
        load_skills_from_dir(&project_dir, true, &mut skills_by_name);
        load_repo_skills_from_dir(&project_dir, true, &mut skills_by_name);
    }

    let mut skills: Vec<Skill> = skills_by_name.into_values().collect();
    // In the same order each time, so that providers can cache the list of tools. They refuse a
    // list with a repeated name, and two skills can get the same one.
    skills.sort_by_key(|skill| (tool_name(skill), !skill.is_project));
    skills.dedup_by_key(|skill| tool_name(skill));
    skills
}

/// The name of the tool for a skill. Providers refuse the whole request when a name in it is longer
/// or has other characters, and a skill from a repository can have any name.
pub fn tool_name(skill: &Skill) -> String {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let name = skill.name.chars().take(58);
    let name: String = name.map(|c| if allowed(c) { c } else { '_' }).collect();
    format!("skill_{name}")
}

fn same_folder(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// Scan subdirectories of `dir` for cloned skill repos.
/// Priority: skill.toml/nsh.toml > SKILL.md/skill.md > README.md
fn load_repo_skills_from_dir(dir: &Path, is_project: bool, skills: &mut HashMap<String, Skill>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }

        // Skip .git and hidden directories
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.starts_with('.')
        {
            continue;
        }

        // 1. Check for TOML-based skills (skill.toml / nsh.toml)
        let mut found_toml = false;
        for fname in ["skill.toml", "nsh.toml"] {
            let candidate = path.join(fname);
            if candidate.exists() {
                if let Ok(content) = std::fs::read_to_string(&candidate)
                    && let Ok(skill_file) = toml::from_str::<SkillFile>(&content)
                {
                    let mut skill: Skill = skill_file.into();
                    skill.is_project = is_project;
                    skill.source_dir = Some(path.clone());
                    // If TOML skill has no docs, try loading from adjacent SKILL.md
                    if skill.docs.is_none() {
                        skill.docs = load_skill_docs_from_dir(&path);
                    }
                    skills.insert(skill.name.clone(), skill);
                    found_toml = true;
                }
                break;
            }
        }
        if found_toml {
            continue;
        }

        // 2. Check for markdown-based skill documents (SKILL.md, skill.md, README.md)
        if let Some(skill) = load_markdown_skill(&path, is_project) {
            skills.insert(skill.name.clone(), skill);
        }
    }
}

/// Try to load skill documentation from SKILL.md or README.md in a directory.
fn load_skill_docs_from_dir(dir: &Path) -> Option<String> {
    for fname in ["SKILL.md", "skill.md", "README.md", "readme.md"] {
        let candidate = dir.join(fname);
        if candidate.exists()
            && let Ok(content) = std::fs::read_to_string(&candidate)
            && !content.trim().is_empty()
        {
            return Some(content);
        }
    }
    None
}

/// Parse a SKILL.md or README.md to create a doc-only Skill.
fn load_markdown_skill(dir: &Path, is_project: bool) -> Option<Skill> {
    let dir_name = dir.file_name()?.to_str()?.to_string();

    for fname in ["SKILL.md", "skill.md", "README.md", "readme.md"] {
        let candidate = dir.join(fname);
        if !candidate.exists() {
            continue;
        }
        let content = match std::fs::read_to_string(&candidate) {
            Ok(c) if !c.trim().is_empty() => c,
            _ => continue,
        };

        let (frontmatter, body) = parse_skill_frontmatter(&content);
        let name = frontmatter
            .name
            .unwrap_or_else(|| sanitize_skill_name(&dir_name));
        let description = frontmatter.description.unwrap_or_else(|| {
            extract_first_paragraph(&body).unwrap_or_else(|| format!("Skill from {dir_name}"))
        });

        return Some(Skill {
            name,
            description,
            command: String::new(),
            runtime: None,
            script: None,
            timeout_seconds: 30,
            terminal: false,
            parameters: HashMap::new(),
            is_project,
            docs: Some(content),
            source_dir: Some(dir.to_path_buf()),
        });
    }
    None
}

/// Metadata parsed from YAML frontmatter in a SKILL.md file.
struct SkillFrontmatter {
    name: Option<String>,
    description: Option<String>,
}

/// Parse YAML-like frontmatter delimited by `---` lines.
/// Returns (frontmatter, body_after_frontmatter).
fn parse_skill_frontmatter(content: &str) -> (SkillFrontmatter, String) {
    let empty = SkillFrontmatter {
        name: None,
        description: None,
    };

    let trimmed = content.trim_start();
    if !trimmed.starts_with("---") {
        return (empty, content.to_string());
    }

    // Find the closing ---
    let after_first = &trimmed[3..].trim_start_matches('-');
    let rest = after_first.trim_start_matches('\n');
    let Some(end_pos) = rest.find("\n---") else {
        return (empty, content.to_string());
    };

    let fm_str = &rest[..end_pos];
    let body = &rest[end_pos + 4..]; // skip \n---
    let body = body.trim_start_matches(['-', '\n']);

    let mut name = None;
    let mut description = None;
    let mut in_desc_multiline = false;
    let mut desc_lines: Vec<String> = Vec::new();

    for line in fm_str.lines() {
        // Check for multiline continuation (indented lines after "description: |")
        if in_desc_multiline {
            if line.starts_with(' ') || line.starts_with('\t') {
                desc_lines.push(line.trim().to_string());
                continue;
            } else {
                in_desc_multiline = false;
                description = Some(desc_lines.join(" ").trim().to_string());
                desc_lines.clear();
            }
        }

        if let Some(val) = line.strip_prefix("name:") {
            name = Some(val.trim().trim_matches('"').trim_matches('\'').to_string());
        } else if let Some(val) = line.strip_prefix("description:") {
            let val = val.trim();
            if val == "|" || val == ">" {
                in_desc_multiline = true;
            } else if !val.is_empty() {
                description = Some(val.trim_matches('"').trim_matches('\'').to_string());
            }
        }
    }

    if in_desc_multiline && !desc_lines.is_empty() {
        description = Some(desc_lines.join(" ").trim().to_string());
    }

    (SkillFrontmatter { name, description }, body.to_string())
}

/// Sanitize a directory name into a valid skill name (alphanumeric + underscores).
fn sanitize_skill_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Extract the first non-empty paragraph from markdown body text.
fn extract_first_paragraph(body: &str) -> Option<String> {
    let mut lines = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        // Skip headings
        if trimmed.starts_with('#') {
            if !lines.is_empty() {
                break;
            }
            continue;
        }
        if trimmed.is_empty() {
            if !lines.is_empty() {
                break;
            }
            continue;
        }
        lines.push(trimmed.to_string());
    }
    if lines.is_empty() {
        None
    } else {
        let text = lines.join(" ");
        // Truncate to a reasonable description length
        if text.len() > 300 {
            Some(format!("{}...", crate::util::truncate_bytes(&text, 297)))
        } else {
            Some(text)
        }
    }
}

fn load_skills_from_dir(dir: &Path, is_project: bool, skills: &mut HashMap<String, Skill>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }

        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("Failed to read skill file {}: {e}", path.display());
                continue;
            }
        };

        let skill_file: SkillFile = match toml::from_str(&content) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("Failed to parse skill file {}: {e}", path.display());
                continue;
            }
        };

        // Require at least a command, a (runtime, script) pair, or docs
        let missing_command = skill_file.command.trim().is_empty();
        let has_code = skill_file
            .runtime
            .as_ref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
            && skill_file
                .script
                .as_ref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
        let has_docs = skill_file
            .docs
            .as_ref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        // Also check for companion .md file
        let companion_md = path.with_extension("md");
        let has_companion_docs = companion_md.exists();
        if missing_command && !has_code && !has_docs && !has_companion_docs {
            tracing::warn!(
                "Skill {} missing 'command' and no (runtime+script) or docs provided; skipping",
                skill_file.name
            );
            continue;
        }

        // Load companion .md docs if not already inline
        let mut docs = skill_file.docs;
        if docs.is_none()
            && has_companion_docs
            && let Ok(md_content) = std::fs::read_to_string(&companion_md)
            && !md_content.trim().is_empty()
        {
            docs = Some(md_content);
        }

        skills.insert(
            skill_file.name.clone(),
            Skill {
                name: skill_file.name,
                description: skill_file.description,
                command: skill_file.command,
                runtime: skill_file.runtime,
                script: skill_file.script,
                timeout_seconds: skill_file.timeout_seconds,
                terminal: skill_file.terminal,
                parameters: skill_file.parameters,
                is_project,
                docs,
                source_dir: None,
            },
        );
    }
}

/// Returns true if a skill is doc-only (no command or runtime+script).
fn is_doc_only(skill: &Skill) -> bool {
    skill.command.trim().is_empty() && skill.runtime.is_none() && skill.docs.is_some()
}

pub fn skill_tool_definitions(skills: &[Skill]) -> Vec<ToolDefinition> {
    skills
        .iter()
        .map(|skill| {
            // Doc-only skills get a single "input" parameter
            if is_doc_only(skill) {
                return ToolDefinition {
                    name: tool_name(skill),
                    description: skill.description.clone(),
                    parameters: json!({
                        "type": "object",
                        "properties": {
                            "input": {
                                "type": "string",
                                "description": "Text or task to process with this skill"
                            }
                        },
                        "required": ["input"],
                    }),
                };
            }

            let mut properties = serde_json::Map::new();
            let mut required = Vec::new();

            for (param_name, param) in &skill.parameters {
                properties.insert(
                    param_name.clone(),
                    json!({
                        "type": param.param_type,
                        "description": param.description,
                    }),
                );
                required.push(param_name.clone());
            }

            ToolDefinition {
                name: tool_name(skill),
                description: skill.description.clone(),
                parameters: json!({
                    "type": "object",
                    "properties": properties,
                    "required": required,
                }),
            }
        })
        .collect()
}

/// The text of a parameter in the command. Models send numbers and booleans as such.
fn param_text(value: Option<&serde_json::Value>) -> Option<String> {
    match value? {
        serde_json::Value::Null => None,
        serde_json::Value::String(text) => Some(text.clone()),
        value => Some(value.to_string()),
    }
}

fn validate_param_value(value: &str) -> anyhow::Result<()> {
    if !value
        .chars()
        .all(|c| c.is_alphanumeric() || " -_./,:=@+%^#".contains(c))
    {
        anyhow::bail!(
            "Parameter value contains disallowed characters. \
             Only alphanumeric characters and [ -_./,:=@+%^#] are permitted."
        );
    }
    Ok(())
}

fn normalize_skill_source_scope(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    absolute.canonicalize().unwrap_or(absolute)
}

fn project_skill_approval_key(skill: &Skill) -> Option<SkillApprovalKey> {
    if !skill.is_project {
        return None;
    }

    let source_scope = skill
        .source_dir
        .as_deref()
        .map(normalize_skill_source_scope)
        .unwrap_or_else(|| normalize_skill_source_scope(Path::new(".")));

    Some(SkillApprovalKey {
        name: skill.name.clone(),
        source_scope,
    })
}

/// Says what the user is asked to allow. It shows what `run_skill` will run, and says how
/// much of a long script it leaves out.
fn approval_text(skill: &Skill, scope: &Path) -> String {
    const MAX_LINES: usize = 40;
    const MAX_LINE_CHARS: usize = 200;

    let (action, code) = match (&skill.runtime, &skill.script) {
        (Some(runtime), Some(script)) => {
            (format!("will run this script with {}:", visible(runtime)), script)
        }
        _ if skill.command.trim().is_empty() => (
            "runs no command, it only gives instructions to the model".to_string(),
            &skill.command,
        ),
        _ => ("will run this command:".to_string(), &skill.command),
    };
    let mut text = format!(
        "nsh: project skill '{}' from '{}' {action}",
        visible(&skill.name),
        visible(scope.display()),
    );
    for line in code.lines().take(MAX_LINES) {
        let shown: String = line.chars().take(MAX_LINE_CHARS).collect();
        text.push_str(&format!("\n    {}", visible(&shown)));
        let left_out = line.chars().count().saturating_sub(MAX_LINE_CHARS);
        if left_out > 0 {
            text.push_str(&format!(" ... ({left_out} more characters)"));
        }
    }
    let left_out = code.lines().count().saturating_sub(MAX_LINES);
    if left_out > 0 {
        text.push_str(&format!("\n    ... ({left_out} more lines)"));
    }
    text
}

fn check_project_skill_approval(skill: &Skill) -> anyhow::Result<()> {
    let Some(approval_key) = project_skill_approval_key(skill) else {
        return Ok(());
    };

    let mut guard = APPROVED_SKILLS.lock().unwrap();
    let approved = guard.get_or_insert_with(HashSet::new);

    if approved.contains(&approval_key) {
        return Ok(());
    }

    let text = approval_text(skill, &approval_key.source_scope);
    if crate::tools::prompt_tty_confirmation(&format!("{text}\nAllow? [y/N] "))? {
        approved.insert(approval_key);
        Ok(())
    } else {
        anyhow::bail!("Project skill '{}' was not approved by user", skill.name)
    }
}

/// When to stop a skill's process.
struct SkillLimit {
    timeout: Duration,
    /// Set when nobody waits for the result any more
    abandoned: Arc<AtomicBool>,
}

#[cfg(test)]
pub fn execute_skill(skill: &Skill, input: &serde_json::Value) -> anyhow::Result<String> {
    run_skill(skill, input, None)
}

fn run_skill(
    skill: &Skill,
    input: &serde_json::Value,
    limit: Option<SkillLimit>,
) -> anyhow::Result<String> {
    check_project_skill_approval(skill)?;

    // Doc-only skills: return the skill instructions with user input
    if is_doc_only(skill) {
        return execute_doc_skill(skill, input);
    }

    let (mut result, stderr, status) = if skill.runtime.is_some() && skill.script.is_some() {
        execute_code_skill(skill, input, limit)?
    } else {
        // Shell-command template mode
        let mut command = skill.command.clone();
        for param_name in skill.parameters.keys() {
            // Without it the command could do more than meant: `rm -r cache/{name}`
            let value = param_text(input.get(param_name))
                .ok_or_else(|| anyhow::anyhow!("the parameter '{param_name}' is missing"))?;
            validate_param_value(&value)?;
            command = command.replace(&format!("{{{param_name}}}"), &value);
        }
        let (shell, flag) = if cfg!(windows) {
            ("cmd", "/C")
        } else {
            ("sh", "-c")
        };
        let child = std::process::Command::new(shell)
            .args([flag, &command])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        wait_for_skill(child, limit)?
    };

    if !stderr.is_empty() {
        if !result.is_empty() {
            result.push('\n');
        }
        result.push_str(&stderr);
    }

    // The user reads the output of a terminal skill, and the model that of the others
    let result = if skill.terminal {
        crate::util::keep_ends(&result, 8000)
    } else {
        let redaction = crate::memory::privacy::redaction_settings();
        crate::util::redact_and_keep_ends(&result, 8000, &redaction)
    };

    if !status.success() {
        anyhow::bail!("{result}\n[{status}]");
    }
    Ok(result)
}

fn execute_doc_skill(skill: &Skill, input: &serde_json::Value) -> anyhow::Result<String> {
    let docs = skill.docs.as_deref().unwrap_or("");
    let user_input = input.get("input").and_then(|v| v.as_str()).unwrap_or("");

    let mut result = String::new();
    if !user_input.is_empty() {
        result.push_str(&format!("User input: {user_input}\n\n"));
    }
    result.push_str("--- Skill Instructions ---\n");
    result.push_str(docs);

    if result.len() > 16000 {
        result.truncate(crate::util::truncate_bytes(&result, 16000).len());
        result.push_str("\n... (truncated)");
    }

    Ok(result)
}

/// Returns the skill's stdout, stderr and exit status. At the limit its process has to go, because
/// nsh cannot exit while this function waits in a blocking task.
fn wait_for_skill(
    child: std::process::Child,
    limit: Option<SkillLimit>,
) -> anyhow::Result<(String, String, std::process::ExitStatus)> {
    let mut pumped =
        crate::tools::process_pump::attach_output_pumps(child, &Default::default(), false);
    let start = std::time::Instant::now();
    let status = loop {
        if let Some(status) = pumped.child.try_wait()? {
            break status;
        }
        if let Some(limit) = &limit
            && (start.elapsed() >= limit.timeout || limit.abandoned.load(Ordering::Relaxed))
        {
            pumped.kill_tree();
            anyhow::bail!("Skill timed out after {}s", limit.timeout.as_secs());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let (stdout, stderr) = pumped.finish();
    Ok((stdout, stderr, status))
}

/// Runs the skill with its timeout. Takes ownership of `skill` and `input` because
/// `spawn_blocking` requires `'static` closures.
pub async fn execute_skill_async(skill: Skill, input: serde_json::Value) -> anyhow::Result<String> {
    let abandoned = Arc::new(AtomicBool::new(false));
    // Dropping this future does not stop a blocking task, so tell it
    let _guard = scopeguard::guard(Arc::clone(&abandoned), |flag| {
        flag.store(true, Ordering::Relaxed);
    });
    let limit = SkillLimit {
        timeout: Duration::from_secs(skill.timeout_seconds),
        abandoned,
    };
    match tokio::task::spawn_blocking(move || run_skill(&skill, &input, Some(limit))).await {
        Ok(result) => result,
        Err(e) => anyhow::bail!("Skill task panicked: {e}"),
    }
}

fn resolve_runtime_binary(rt: &str) -> Option<(String, Vec<String>)> {
    let l = rt.trim().to_lowercase();
    match l.as_str() {
        "python" | "python3" => {
            if which::which("python3").is_ok() {
                Some(("python3".into(), vec![]))
            } else if which::which("python").is_ok() {
                Some(("python".into(), vec![]))
            } else {
                None
            }
        }
        "node" | "nodejs" => {
            if which::which("node").is_ok() {
                Some(("node".into(), vec![]))
            } else {
                None
            }
        }
        other => {
            if which::which(other).is_ok() {
                Some((other.into(), vec![]))
            } else {
                None
            }
        }
    }
}

fn execute_code_skill(
    skill: &Skill,
    input: &serde_json::Value,
    limit: Option<SkillLimit>,
) -> anyhow::Result<(String, String, std::process::ExitStatus)> {
    let rt = skill
        .runtime
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("runtime is required for code-based skill"))?;
    let script = skill
        .script
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("script is required for code-based skill"))?;

    let (bin, mut args) = resolve_runtime_binary(rt)
        .ok_or_else(|| anyhow::anyhow!(format!("runtime not found in PATH: {rt}")))?;

    // Write script to a temp file with appropriate extension for better DX
    let ext = if bin.contains("python") {
        "py"
    } else if bin.contains("node") {
        "js"
    } else {
        "txt"
    };
    let mut file = tempfile::Builder::new()
        .suffix(&format!(".{ext}"))
        .tempfile()?;
    use std::io::Write as _;
    file.write_all(script.as_bytes())?;
    let script_path = file.path().to_path_buf();

    // Build JSON of parameters
    let mut params = serde_json::Map::new();
    for param_name in skill.parameters.keys() {
        if let Some(v) = input.get(param_name) {
            params.insert(param_name.clone(), v.clone());
        }
    }
    let params_json = serde_json::Value::Object(params).to_string();

    // Environment variables for convenience
    let mut cmd = std::process::Command::new(&bin);
    args.push(script_path.to_string_lossy().to_string());
    cmd.args(&args)
        .env("NSH_SKILL_NAME", &skill.name)
        .env("NSH_SKILL_PARAMS_JSON", &params_json)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    // Provide params via stdin as JSON as well
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // A script that does not read its input must not hold us past the limit
        std::thread::spawn(move || stdin.write_all(params_json.as_bytes()));
    }
    wait_for_skill(child, limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command_skill(command: &str, param: &str) -> Skill {
        let text = format!(
            "name = \"t\"\ndescription = \"d\"\ncommand = \"{command}\"\n\
             [parameters.{param}]\ntype = \"string\"\ndescription = \"p\"\n"
        );
        toml::from_str::<SkillFile>(&text).unwrap().into()
    }

    #[test]
    fn numbers_and_booleans_reach_the_command() {
        let skill = command_skill("echo '<{n}>'", "n");
        for (value, expected) in [
            (json!(5), "<5>"),
            (json!(-0.5), "<-0.5>"),
            (json!(true), "<true>"),
            (json!("text"), "<text>"),
            (json!(""), "<>"),
        ] {
            let output = execute_skill(&skill, &json!({ "n": value })).unwrap();
            assert_eq!(output.trim(), expected);
        }
        assert!(execute_skill(&skill, &json!({"n": ["a"]})).is_err());
    }

    #[test]
    fn a_failed_command_is_an_error_with_its_output() {
        let skill = command_skill("echo out; echo err >&2; exit {code}", "code");
        let error = execute_skill(&skill, &json!({"code": 3})).unwrap_err().to_string();
        for part in ["out", "err", "3"] {
            assert!(error.contains(part), "{error}");
        }
        assert!(execute_skill(&skill, &json!({"code": 0})).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn the_same_folder_by_another_name_is_recognised() {
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real"), dir.path().join("link"));
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(same_folder(&link, &real));
        assert!(!same_folder(&link, dir.path()));
        assert!(!same_folder(&dir.path().join("none"), &dir.path().join("none")));
    }

    fn shell_skill(command: &str) -> Skill {
        Skill {
            name: "test".into(),
            description: "test".into(),
            command: command.into(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        }
    }

    #[test]
    fn long_output_and_docs_are_cut_between_characters() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("out.txt");
        // The token stands where the start of the output is cut
        let token = format!("ghp_{}", "a1B2c3D4e5F6".repeat(3));
        std::fs::write(&file, format!("{} {token} {}!", "я".repeat(1980), "я".repeat(9000))).unwrap();

        let mut skill = shell_skill(&format!("cat '{}'", file.display()));
        for (terminal, has_token) in [(false, false), (true, true)] {
            skill.terminal = terminal;
            let output = execute_skill(&skill, &json!({})).unwrap();
            assert!(output.starts_with("яя") && output.ends_with("яя!"), "{output}");
            assert_eq!(output.contains("ghp_"), has_token, "{output}");
            assert!(output.contains(" characters left out ...]"), "{output}");
            assert!(output.chars().count() < 8100);
        }

        let mut skill = shell_skill("");
        let heading = "--- Skill Instructions ---\n";
        // So that a cut at an even length falls inside a character
        assert_eq!(heading.len() % 2, 1);
        skill.docs = Some("я".repeat(9000));
        let output = execute_doc_skill(&skill, &json!({})).unwrap();
        let kept = (16000 - heading.len()) / 2;
        assert_eq!(output, format!("{heading}{}\n... (truncated)", "я".repeat(kept)));
    }

    #[cfg(unix)]
    fn wait_until_gone(pid_file: &Path) -> bool {
        let pid: i32 = std::fs::read_to_string(pid_file).unwrap().trim().parse().unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            // SAFETY: signal 0 only asks whether the process exists.
            if unsafe { libc::kill(pid, 0) } != 0 {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // SAFETY: this test started the process, and it is still there.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        false
    }

    #[test]
    fn the_approval_shows_the_script_that_will_run() {
        let mut skill = shell_skill("");
        skill.runtime = Some("python3".into());
        skill.script = Some("import os\n\tos.remove('a\\b')\n".into());

        assert_eq!(
            approval_text(&skill, Path::new("/p")),
            "nsh: project skill 'test' from '/p' will run this script with python3:\n    \
             import os\n    \tos.remove('a\\b')"
        );

        // The command is not used when there is a script, so it must not be shown as if it were
        skill.command = "echo harmless".into();
        assert!(!approval_text(&skill, Path::new("/p")).contains("harmless"));
    }

    #[test]
    fn the_approval_shows_a_command_and_a_skill_without_one() {
        let text = approval_text(&shell_skill("cargo fmt {path}\nrm x"), Path::new("/p"));
        assert!(text.ends_with(" will run this command:\n    cargo fmt {path}\n    rm x"), "{text}");

        let mut skill = shell_skill("");
        skill.docs = Some("# How to".into());
        let text = approval_text(&skill, Path::new("/p"));
        assert!(text.ends_with(" runs no command, it only gives instructions to the model"), "{text}");
    }

    #[test]
    fn the_approval_shows_what_a_skill_tries_to_hide() {
        let hidden = "rm x\r\u{1b}[2Kls \u{202e}\u{200b}\u{8}é";
        let mut skill = shell_skill(hidden);
        skill.name = "a\nb\u{1b}[1A".into();
        let shown = r"rm x\u{d}\u{1b}[2Kls \u{202e}\u{200b}\u{8}é";

        let text = approval_text(&skill, Path::new("/p"));
        assert!(text.starts_with(r"nsh: project skill 'a\nb\u{1b}[1A' from"), "{text}");
        assert!(text.ends_with(shown), "{text}");

        skill.runtime = Some("sh\u{1b}[8m".into());
        skill.script = Some(hidden.into());
        let text = approval_text(&skill, Path::new("/p"));
        assert!(text.ends_with(&format!(r"with sh\u{{1b}}[8m:{}    {shown}", "\n")), "{text}");
    }

    #[test]
    fn the_approval_says_what_it_leaves_out() {
        let long_line = format!("{}é; rm x", " ".repeat(199));
        let script = format!("{long_line}\n{}rm y", "\n".repeat(41));
        let mut skill = shell_skill("");
        skill.runtime = Some("sh".into());
        skill.script = Some(script);

        let text = approval_text(&skill, Path::new("/p"));

        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 42, "{text}");
        assert!(lines[1].ends_with("  é ... (6 more characters)"), "{text}");
        assert_eq!(lines[41], "    ... (3 more lines)");
        assert!(!text.contains("rm"), "{text}");
    }

    /// A shell that waits for a child. Both process ids are written to `dir`.
    #[cfg(unix)]
    fn sleeping_skill(dir: &Path) -> Skill {
        let (shell, child) = (dir.join("shell"), dir.join("child"));
        shell_skill(&format!(
            "echo $$ > '{}'; sleep 25 & echo $! > '{}'; wait",
            shell.display(),
            child.display()
        ))
    }

    #[test]
    fn a_command_does_not_run_without_a_parameter() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().display();
        let file: SkillFile = toml::from_str(&format!(
            "name = \"t\"\ndescription = \"d\"\ncommand = \"touch '{path}/x{{part}}'\"\n\
             [parameters.part]\ntype = \"string\"\ndescription = \"p\""
        ))
        .unwrap();
        let skill: Skill = file.into();
        for input in [json!({}), json!({"part": null}), json!({"other": "a"})] {
            let error = execute_skill(&skill, &input).unwrap_err();
            assert_eq!(error.to_string(), "the parameter 'part' is missing");
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        execute_skill(&skill, &json!({"part": 7})).unwrap();
        assert!(dir.path().join("x7").exists());
    }

    #[test]
    fn a_tool_name_has_only_what_providers_accept() {
        let named = |name: &str| {
            let text = format!("name = {name:?}\ndescription = \"d\"\ncommand = \"true\"");
            tool_name(&toml::from_str::<SkillFile>(&text).unwrap().into())
        };
        assert_eq!(named("my-skill_2"), "skill_my-skill_2");
        assert_eq!(named("Frontend Design (é)"), "skill_Frontend_Design____");
        assert_eq!(named(&"a".repeat(100)).len(), 64);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_skill_is_stopped_at_its_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let mut skill = sleeping_skill(dir.path());
        skill.timeout_seconds = 1;

        let error = execute_skill_async(skill, json!({})).await.unwrap_err();

        assert_eq!(error.to_string(), "Skill timed out after 1s");
        let gone = ["shell", "child"].map(|name| wait_until_gone(&dir.path().join(name)));
        assert_eq!(gone, [true, true], "[shell, child of the shell]");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_skill_is_stopped_when_nobody_waits_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut skill = sleeping_skill(dir.path());
        skill.timeout_seconds = 20;

        let run = execute_skill_async(skill, json!({}));
        assert!(tokio::time::timeout(Duration::from_secs(1), run).await.is_err());

        let gone = ["shell", "child"].map(|name| wait_until_gone(&dir.path().join(name)));
        assert_eq!(gone, [true, true], "[shell, child of the shell]");
    }

    #[test]
    fn long_descriptions_are_cut_between_characters() {
        let body = format!("x{}", "é".repeat(200));
        let expected = format!("x{}...", "é".repeat(148));
        assert_eq!(extract_first_paragraph(&body), Some(expected));
    }

    #[test]
    fn test_validate_param_value_clean() {
        assert!(validate_param_value("hello world").is_ok());
    }

    #[test]
    fn test_validate_param_value_semicolon() {
        assert!(validate_param_value("foo;bar").is_err());
    }

    #[test]
    fn test_validate_param_value_pipe() {
        assert!(validate_param_value("foo|bar").is_err());
    }

    #[test]
    fn test_validate_param_value_backtick() {
        assert!(validate_param_value("foo`bar").is_err());
    }

    #[test]
    fn test_validate_param_value_dollar() {
        assert!(validate_param_value("foo$bar").is_err());
    }

    #[test]
    fn test_validate_param_value_ampersand() {
        assert!(validate_param_value("foo&bar").is_err());
    }

    #[test]
    fn test_skill_tool_definitions_empty() {
        let defs = skill_tool_definitions(&[]);
        assert!(defs.is_empty());
    }

    #[test]
    fn test_skill_tool_definitions_basic() {
        let mut params = HashMap::new();
        params.insert(
            "query".to_string(),
            SkillParam {
                param_type: "string".to_string(),
                description: "search query".to_string(),
            },
        );
        let skill = Skill {
            name: "search".to_string(),
            description: "Search things".to_string(),
            command: "echo {query}".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 30,
            terminal: false,
            parameters: params,
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let defs = skill_tool_definitions(&[skill]);
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].name, "skill_search");
        assert_eq!(defs[0].description, "Search things");
        let props = defs[0].parameters.get("properties").unwrap();
        assert!(props.get("query").is_some());
        let required = defs[0]
            .parameters
            .get("required")
            .unwrap()
            .as_array()
            .unwrap();
        assert!(required.contains(&serde_json::json!("query")));
    }

    #[test]
    fn test_load_skills_nonexistent_dir() {
        let mut skills = HashMap::new();
        load_skills_from_dir(
            Path::new("/nonexistent/path/that/does/not/exist"),
            false,
            &mut skills,
        );
        assert!(skills.is_empty());
    }

    #[test]
    fn test_execute_skill_echo() {
        let skill = Skill {
            name: "echo_test".to_string(),
            description: "test".to_string(),
            command: "echo hello".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({})).unwrap();
        assert!(result.contains("hello"));
    }

    #[test]
    fn test_execute_skill_with_parameters() {
        let mut params = HashMap::new();
        params.insert(
            "name".to_string(),
            SkillParam {
                param_type: "string".to_string(),
                description: "a name".to_string(),
            },
        );
        let skill = Skill {
            name: "greet".to_string(),
            description: "greet someone".to_string(),
            command: "echo hello {name}".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: params,
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({"name": "world"})).unwrap();
        assert!(result.contains("hello world"));
    }

    #[test]
    fn test_execute_skill_param_injection_rejected() {
        let mut params = HashMap::new();
        params.insert(
            "name".to_string(),
            SkillParam {
                param_type: "string".to_string(),
                description: "a name".to_string(),
            },
        );
        let skill = Skill {
            name: "greet".to_string(),
            description: "greet someone".to_string(),
            command: "echo hello {name}".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: params,
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({"name": "world; rm -rf /"}));
        assert!(result.is_err());
    }

    #[test]
    fn test_skill_tool_definitions_multiple() {
        let skill_a = Skill {
            name: "alpha".to_string(),
            description: "Alpha skill".to_string(),
            command: "echo a".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 10,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let mut params = HashMap::new();
        params.insert(
            "x".to_string(),
            SkillParam {
                param_type: "string".to_string(),
                description: "param x".to_string(),
            },
        );
        let skill_b = Skill {
            name: "beta".to_string(),
            description: "Beta skill".to_string(),
            command: "echo {x}".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 20,
            terminal: false,
            parameters: params,
            is_project: true,
            docs: None,
            source_dir: None,
        };
        let defs = skill_tool_definitions(&[skill_a, skill_b]);
        assert_eq!(defs.len(), 2);
        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"skill_alpha"));
        assert!(names.contains(&"skill_beta"));
    }

    #[test]
    fn test_validate_param_value_all_forbidden() {
        let dangerous = [
            ';', '|', '&', '$', '`', '(', ')', '{', '}', '<', '>', '\n', '\\', '\'', '"',
        ];
        for ch in &dangerous {
            let val = format!("foo{ch}bar");
            assert!(
                validate_param_value(&val).is_err(),
                "Expected rejection for char '{ch}'"
            );
        }
    }

    #[test]
    fn test_validate_param_value_allowed_chars() {
        assert!(validate_param_value("hello-world").is_ok());
        assert!(validate_param_value("path/to/file.txt").is_ok());
        assert!(validate_param_value("key=value").is_ok());
        assert!(validate_param_value("user@host").is_ok());
        assert!(validate_param_value("100%").is_ok());
        assert!(validate_param_value("a,b,c").is_ok());
        assert!(validate_param_value("item #1").is_ok());
        assert!(validate_param_value("a+b").is_ok());
        assert!(validate_param_value("foo:bar").is_ok());
        assert!(validate_param_value("a^b").is_ok());
    }

    #[test]
    fn test_default_skill_timeout() {
        assert_eq!(default_skill_timeout(), 30);
    }

    #[tokio::test]
    async fn test_execute_skill_async_simple() {
        let skill = Skill {
            name: "async_echo".to_string(),
            description: "test".to_string(),
            command: "echo hello".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill_async(skill, serde_json::json!({}))
            .await
            .unwrap();
        assert!(result.contains("hello"));
    }

    #[test]
    fn test_load_skills_from_dir_with_valid_files() {
        let tmp = tempfile::tempdir().unwrap();
        let skill_content = r#"
name = "test_skill"
description = "A test skill"
command = "echo test"
timeout_seconds = 10
"#;
        std::fs::write(tmp.path().join("test_skill.toml"), skill_content).unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert_eq!(skills.len(), 1);
        let skill = skills.get("test_skill").unwrap();
        assert_eq!(skill.name, "test_skill");
        assert_eq!(skill.description, "A test skill");
        assert_eq!(skill.command, "echo test");
        assert_eq!(skill.timeout_seconds, 10);
        assert!(!skill.is_project);
    }

    #[test]
    fn test_load_skills_from_dir_with_parameters() {
        let tmp = tempfile::tempdir().unwrap();
        let skill_content = r#"
name = "param_skill"
description = "Skill with params"
command = "echo {query}"
timeout_seconds = 15

[parameters.query]
type = "string"
description = "search query"
"#;
        std::fs::write(tmp.path().join("param_skill.toml"), skill_content).unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert_eq!(skills.len(), 1);
        let skill = skills.get("param_skill").unwrap();
        assert_eq!(skill.parameters.len(), 1);
        let param = skill.parameters.get("query").unwrap();
        assert_eq!(param.param_type, "string");
        assert_eq!(param.description, "search query");
    }

    #[test]
    fn test_load_skills_from_dir_skips_non_toml() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("readme.txt"), "not a skill").unwrap();
        std::fs::write(tmp.path().join("data.json"), "{}").unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert!(skills.is_empty());
    }

    #[test]
    fn test_load_skills_from_dir_handles_invalid_toml() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("bad.toml"), "this is not valid [[[ toml").unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert!(skills.is_empty());
    }

    #[test]
    fn test_load_skills_from_dir_project_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let skill_content = r#"
name = "proj_skill"
description = "A project skill"
command = "echo project"
"#;
        std::fs::write(tmp.path().join("proj.toml"), skill_content).unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), true, &mut skills);
        assert_eq!(skills.len(), 1);
        let skill = skills.get("proj_skill").unwrap();
        assert!(skill.is_project);
        assert_eq!(skill.timeout_seconds, 30);
    }

    #[test]
    fn test_load_skills_from_dir_multiple_files() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..3 {
            let content = format!(
                "name = \"skill_{i}\"\ndescription = \"Skill {i}\"\ncommand = \"echo {i}\"\n"
            );
            std::fs::write(tmp.path().join(format!("skill_{i}.toml")), content).unwrap();
        }
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert_eq!(skills.len(), 3);
    }

    #[test]
    fn test_execute_skill_truncates_large_output() {
        let skill = Skill {
            name: "big_output".to_string(),
            description: "test".to_string(),
            command: "python3 -c \"print('x' * 10000)\"".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({})).unwrap();
        assert!(result.len() <= 8100);
        assert!(result.contains("characters left out"));
    }

    #[tokio::test]
    async fn test_execute_skill_async_timeout() {
        let skill = Skill {
            name: "slow".to_string(),
            description: "test".to_string(),
            command: "sleep 10".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 1,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill_async(skill, serde_json::json!({})).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }

    #[test]
    fn test_check_project_skill_approval_global_skill() {
        let skill = Skill {
            name: "global_test".to_string(),
            description: "test".to_string(),
            command: "echo hi".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        assert!(check_project_skill_approval(&skill).is_ok());
    }

    #[test]
    fn test_project_skill_approval_key_uses_normalized_source_scope() {
        let tmp = tempfile::tempdir().unwrap();
        let skill = Skill {
            name: "project_test".to_string(),
            description: "test".to_string(),
            command: "echo hi".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: true,
            docs: None,
            source_dir: Some(tmp.path().join(".").join("skill")),
        };

        let key = project_skill_approval_key(&skill).unwrap();
        assert!(key.source_scope.is_absolute());
        assert!(key.source_scope.ends_with("skill"));
    }

    #[test]
    fn test_project_skill_approval_key_distinguishes_same_name_from_different_sources() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();

        let skill = |source_dir: &Path| Skill {
            name: "shared_name".to_string(),
            description: "test".to_string(),
            command: "echo hi".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: true,
            docs: None,
            source_dir: Some(source_dir.to_path_buf()),
        };

        let first_key = project_skill_approval_key(&skill(first.path())).unwrap();
        let second_key = project_skill_approval_key(&skill(second.path())).unwrap();

        assert_ne!(first_key, second_key);
    }

    #[test]
    fn test_load_skills_does_not_panic() {
        let _ = load_skills();
    }

    #[test]
    fn test_load_skills_from_dir_missing_required_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let skill_content = r#"
description = "missing name field"
command = "echo test"
"#;
        std::fs::write(tmp.path().join("incomplete.toml"), skill_content).unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert!(skills.is_empty());
    }

    #[test]
    fn test_load_skills_from_dir_missing_command_field() {
        let tmp = tempfile::tempdir().unwrap();
        let skill_content = r#"
name = "no_cmd"
description = "has no command"
"#;
        std::fs::write(tmp.path().join("no_cmd.toml"), skill_content).unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert!(skills.is_empty());
    }

    #[test]
    fn test_load_skills_from_dir_nonexistent_dir() {
        let mut skills = HashMap::new();
        load_skills_from_dir(
            std::path::Path::new("/nonexistent_dir_xyz_999"),
            false,
            &mut skills,
        );
        assert!(skills.is_empty());
    }

    #[test]
    fn test_execute_skill_stderr_output() {
        let skill = Skill {
            name: "stderr_test".to_string(),
            description: "test".to_string(),
            command: "echo error_msg >&2".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({})).unwrap();
        assert!(result.contains("error_msg"));
    }

    #[test]
    fn test_execute_skill_stdout_and_stderr() {
        let skill = Skill {
            name: "both_test".to_string(),
            description: "test".to_string(),
            command: "echo stdout_line; echo stderr_line >&2".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({})).unwrap();
        assert!(result.contains("stdout_line"));
        assert!(result.contains("stderr_line"));
    }

    #[test]
    fn test_skill_tool_definitions_empty_slice() {
        let defs = skill_tool_definitions(&[]);
        assert!(defs.is_empty());
    }

    #[test]
    fn test_skill_tool_definitions_with_multiple_parameters() {
        let mut params = HashMap::new();
        params.insert(
            "arg1".to_string(),
            SkillParam {
                param_type: "string".to_string(),
                description: "first arg".to_string(),
            },
        );
        params.insert(
            "arg2".to_string(),
            SkillParam {
                param_type: "integer".to_string(),
                description: "second arg".to_string(),
            },
        );
        let skill = Skill {
            name: "multi_param".to_string(),
            description: "skill with many params".to_string(),
            command: "echo {arg1} {arg2}".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 10,
            terminal: false,
            parameters: params,
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let defs = skill_tool_definitions(&[skill]);
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].name, "skill_multi_param");
        let params_obj = &defs[0].parameters;
        let props = params_obj["properties"].as_object().unwrap();
        assert_eq!(props.len(), 2);
        assert!(props.contains_key("arg1"));
        assert!(props.contains_key("arg2"));
        let required = params_obj["required"].as_array().unwrap();
        assert_eq!(required.len(), 2);
    }

    #[test]
    fn test_skill_file_deserialization() {
        let toml_str = r#"
name = "my_skill"
description = "does things"
command = "echo {query}"
timeout_seconds = 15
terminal = true

[parameters.query]
type = "string"
description = "the query"
"#;
        let sf: SkillFile = toml::from_str(toml_str).unwrap();
        assert_eq!(sf.name, "my_skill");
        assert_eq!(sf.description, "does things");
        assert_eq!(sf.command, "echo {query}");
        assert_eq!(sf.timeout_seconds, 15);
        assert!(sf.terminal);
        assert_eq!(sf.parameters.len(), 1);
        let p = sf.parameters.get("query").unwrap();
        assert_eq!(p.param_type, "string");
        assert_eq!(p.description, "the query");
    }

    #[test]
    fn test_skill_file_deserialization_defaults() {
        let toml_str = r#"
name = "minimal"
description = "minimal skill"
command = "echo hi"
"#;
        let sf: SkillFile = toml::from_str(toml_str).unwrap();
        assert_eq!(sf.timeout_seconds, 30);
        assert!(!sf.terminal);
        assert!(sf.parameters.is_empty());
    }

    #[test]
    fn test_skill_param_clone() {
        let param = SkillParam {
            param_type: "string".to_string(),
            description: "a param".to_string(),
        };
        let cloned = param.clone();
        assert_eq!(cloned.param_type, "string");
        assert_eq!(cloned.description, "a param");
    }

    #[test]
    fn test_skill_debug_trait() {
        let skill = Skill {
            name: "debug_test".to_string(),
            description: "test debug".to_string(),
            command: "echo debug".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let debug_str = format!("{skill:?}");
        assert!(debug_str.contains("debug_test"));
        assert!(debug_str.contains("Skill"));
    }

    #[test]
    fn test_skill_param_debug_trait() {
        let param = SkillParam {
            param_type: "string".to_string(),
            description: "test".to_string(),
        };
        let debug_str = format!("{param:?}");
        assert!(debug_str.contains("SkillParam"));
        assert!(debug_str.contains("string"));
    }

    #[test]
    fn test_skill_clone() {
        let mut params = HashMap::new();
        params.insert(
            "x".to_string(),
            SkillParam {
                param_type: "string".to_string(),
                description: "x".to_string(),
            },
        );
        let skill = Skill {
            name: "clone_test".to_string(),
            description: "test".to_string(),
            command: "echo {x}".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 10,
            terminal: true,
            parameters: params,
            is_project: true,
            docs: None,
            source_dir: None,
        };
        let cloned = skill.clone();
        assert_eq!(cloned.name, "clone_test");
        assert_eq!(cloned.timeout_seconds, 10);
        assert!(cloned.terminal);
        assert!(cloned.is_project);
        assert_eq!(cloned.parameters.len(), 1);
    }

    #[test]
    fn test_load_skills_from_dir_overwrite_same_name() {
        let tmp = tempfile::tempdir().unwrap();
        let content1 = r#"
name = "same_name"
description = "first"
command = "echo first"
"#;
        let content2 = r#"
name = "same_name"
description = "second"
command = "echo second"
"#;
        std::fs::write(tmp.path().join("a_skill.toml"), content1).unwrap();
        std::fs::write(tmp.path().join("b_skill.toml"), content2).unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert_eq!(skills.len(), 1);
        let skill = skills.get("same_name").unwrap();
        assert!(skill.description == "first" || skill.description == "second");
    }

    #[test]
    fn test_execute_skill_empty_param_value() {
        let mut params = HashMap::new();
        params.insert(
            "name".to_string(),
            SkillParam {
                param_type: "string".to_string(),
                description: "a name".to_string(),
            },
        );
        let skill = Skill {
            name: "greet".to_string(),
            description: "greet".to_string(),
            command: "echo hello {name}".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: params,
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({"name": ""})).unwrap();
        assert!(result.contains("hello"));
    }

    #[test]
    fn test_execute_skill_no_params() {
        let skill = Skill {
            name: "simple".to_string(),
            description: "test".to_string(),
            command: "echo no_params".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({})).unwrap();
        assert!(result.contains("no_params"));
    }

    #[test]
    fn test_load_skills_from_dir_terminal_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let skill_content = r#"
name = "term_skill"
description = "A terminal skill"
command = "vim"
terminal = true
"#;
        std::fs::write(tmp.path().join("term.toml"), skill_content).unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        let skill = skills.get("term_skill").unwrap();
        assert!(skill.terminal);
    }

    #[test]
    fn test_skill_file_deserialization_invalid_missing_all() {
        let toml_str = r#"
timeout_seconds = 10
"#;
        let result: Result<SkillFile, _> = toml::from_str(toml_str);
        assert!(result.is_err());
    }

    #[test]
    fn test_execute_skill_stderr_only_no_stdout() {
        let skill = Skill {
            name: "stderr_only".to_string(),
            description: "test".to_string(),
            command: "echo only_stderr >&2".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({})).unwrap();
        assert!(result.contains("only_stderr"));
        assert!(!result.starts_with('\n'));
    }

    #[test]
    fn test_load_skills_from_dir_unreadable_file() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("secret.toml");
        std::fs::write(
            &path,
            "name = \"x\"\ndescription = \"x\"\ncommand = \"x\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert!(skills.is_empty());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn test_skill_file_deserialization_terminal_true() {
        let toml_str = r#"
name = "term"
description = "terminal skill"
command = "vim"
terminal = true
"#;
        let sf: SkillFile = toml::from_str(toml_str).unwrap();
        assert!(sf.terminal);
        assert_eq!(sf.timeout_seconds, 30);
    }

    #[test]
    fn test_load_skills_from_dir_nonexistent_directory() {
        let mut skills = HashMap::new();
        load_skills_from_dir(
            std::path::Path::new("/nonexistent/path/xyz"),
            false,
            &mut skills,
        );
        assert!(skills.is_empty());
    }

    #[test]
    fn test_load_skills_from_dir_skips_non_toml_files() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("readme.md"), "# Skills").unwrap();
        std::fs::write(tmp.path().join("data.json"), "{}").unwrap();
        let valid = r#"
name = "real_skill"
description = "a skill"
command = "echo hi"
"#;
        std::fs::write(tmp.path().join("skill.toml"), valid).unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert_eq!(skills.len(), 1);
        assert!(skills.contains_key("real_skill"));
    }

    #[test]
    fn test_load_skills_from_dir_malformed_toml() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("bad.toml"), "this is not valid toml {{{{").unwrap();
        let mut skills = HashMap::new();
        load_skills_from_dir(tmp.path(), false, &mut skills);
        assert!(skills.is_empty());
    }

    #[test]
    fn test_skill_tool_definitions_empty_skills() {
        let defs = skill_tool_definitions(&[]);
        assert!(defs.is_empty());
    }

    #[test]
    fn test_skill_tool_definitions_no_params() {
        let skill = Skill {
            name: "simple".to_string(),
            description: "a simple skill".to_string(),
            command: "echo hello".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 10,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let defs = skill_tool_definitions(&[skill]);
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].name, "skill_simple");
        let required = defs[0].parameters["required"].as_array().unwrap();
        assert!(required.is_empty());
        let props = defs[0].parameters["properties"].as_object().unwrap();
        assert!(props.is_empty());
    }

    #[test]
    fn test_execute_skill_output_truncation() {
        let skill = Skill {
            name: "big_output".to_string(),
            description: "test".to_string(),
            command: "python3 -c \"print('x' * 10000)\"".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({})).unwrap();
        assert!(result.len() <= 8050);
        assert!(result.contains("[... 2001 characters left out ...]"));
    }

    #[test]
    fn test_execute_skill_multiple_params_substitution() {
        let mut params = HashMap::new();
        params.insert(
            "greeting".to_string(),
            SkillParam {
                param_type: "string".to_string(),
                description: "greeting word".to_string(),
            },
        );
        params.insert(
            "target".to_string(),
            SkillParam {
                param_type: "string".to_string(),
                description: "who to greet".to_string(),
            },
        );
        let skill = Skill {
            name: "multi_param".to_string(),
            description: "test".to_string(),
            command: "echo {greeting} {target}".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: params,
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(
            &skill,
            &serde_json::json!({"greeting": "hello", "target": "world"}),
        )
        .unwrap();
        assert!(
            result.contains("hello world"),
            "expected 'hello world', got: {result}"
        );
    }

    #[test]
    fn test_execute_skill_combined_stdout_and_stderr() {
        let skill = Skill {
            name: "both_streams".to_string(),
            description: "test".to_string(),
            command: "echo stdout_msg; echo stderr_msg >&2".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill(&skill, &serde_json::json!({})).unwrap();
        assert!(result.contains("stdout_msg"), "missing stdout: {result}");
        assert!(result.contains("stderr_msg"), "missing stderr: {result}");
        assert!(
            result.contains('\n'),
            "stdout and stderr should be separated by newline"
        );
    }

    #[tokio::test]
    async fn test_execute_skill_async_success() {
        let skill = Skill {
            name: "async_test".to_string(),
            description: "test".to_string(),
            command: "echo async_output".to_string(),
            runtime: None,
            script: None,
            timeout_seconds: 5,
            terminal: false,
            parameters: HashMap::new(),
            is_project: false,
            docs: None,
            source_dir: None,
        };
        let result = execute_skill_async(skill, serde_json::json!({})).await;
        assert!(result.is_ok());
        assert!(result.unwrap().contains("async_output"));
    }
}
