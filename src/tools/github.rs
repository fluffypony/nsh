//! GitHub repository access tool — uses the public REST API.
//!
//! Actions:
//!   - `fetch_readme`    — Fetch README, optionally summarize for a goal
//!   - `fetch_tree`      — Recursive file listing with depth limit
//!   - `fetch_file`      — Fetch a single file by path
//!
//! Public repos need no authentication (60 req/hr per IP).
//! If `GITHUB_TOKEN` env var is set, it's used opportunistically (5000 req/hr).

use crate::config::Config;
use crate::provider::{self, ChatRequest, ContentBlock, Message, Role, ToolChoice};
use reqwest::Url;
use std::time::Duration;

/// Parse `owner/repo` from either "owner/repo" or a full GitHub URL like
/// "https://github.com/owner/repo" or "https://github.com/owner/repo/blob/main/path".
/// Returns `(owner, repo, optional_ref, optional_path)`. The ref is a branch, a tag or a commit.
/// A URL does not show where a branch name with a slash ends, so only its first part is taken.
fn parse_repo_spec(
    input: &str,
) -> anyhow::Result<(String, String, Option<String>, Option<String>)> {
    let input = input.trim().trim_end_matches('/');

    // Full URL
    if input.starts_with("http://") || input.starts_with("https://") {
        if let Ok(url) = Url::parse(input) {
            let host = url.host_str().unwrap_or("");
            if host != "github.com" && host != "www.github.com" {
                anyhow::bail!("github: '{host}' is not github.com, the only site this tool reads");
            }
            let segments: Vec<&str> = url.path_segments().map(|c| c.collect()).unwrap_or_default();
            if segments.len() >= 2 {
                let owner = segments[0].to_string();
                let repo = segments[1].trim_end_matches(".git").to_string();
                // Other pages, such as issues, belong to no branch, tag or commit.
                let rest = match &segments[2..] {
                    [
                        "blob" | "tree" | "raw" | "blame" | "edit" | "commits" | "commit",
                        rest @ ..,
                    ]
                    | ["releases", "tag", rest @ ..] => rest,
                    _ => &[],
                };
                let rest = match rest {
                    ["refs", "heads" | "tags", rest @ ..] => rest,
                    _ => rest,
                };
                let git_ref = rest.first().map(|name| name.to_string());
                let path = (rest.len() > 1).then(|| rest[1..].join("/"));
                return Ok((owner, repo, git_ref, path));
            }
        }
        anyhow::bail!("Could not parse GitHub URL: {input}");
    }

    // owner/repo format
    let parts: Vec<&str> = input.splitn(2, '/').collect();
    if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        Ok((parts[0].to_string(), parts[1].to_string(), None, None))
    } else {
        anyhow::bail!("Invalid repo format '{input}'. Expected 'owner/repo' or a full GitHub URL.")
    }
}

/// Build a reqwest client with the required User-Agent header.
/// Optionally attaches `Authorization: Bearer <token>` if GITHUB_TOKEN is set.
fn build_client() -> anyhow::Result<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::USER_AGENT,
        reqwest::header::HeaderValue::from_static("nsh-github-tool"),
    );
    headers.insert(
        "X-GitHub-Api-Version",
        reqwest::header::HeaderValue::from_static("2022-11-28"),
    );

    // Opportunistically use GITHUB_TOKEN if available (raises rate limit to 5000/hr)
    if let Ok(token) = std::env::var("GITHUB_TOKEN")
        && !token.is_empty()
        && let Ok(val) = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
    {
        headers.insert(reqwest::header::AUTHORIZATION, val);
    }

    Ok(reqwest::Client::builder()
        .default_headers(headers)
        .timeout(Duration::from_secs(30))
        .build()?)
}

/// Check rate-limit headers and emit a warning if running low.
fn check_rate_limit(headers: &reqwest::header::HeaderMap) {
    if let Some(remaining) = headers.get("x-ratelimit-remaining")
        && let Ok(s) = remaining.to_str()
        && let Ok(n) = s.parse::<u32>()
        && n <= 5
    {
        let th = crate::tui::theme::current_theme();
        eprintln!(
            "  {}⚠ GitHub API rate limit nearly exhausted ({} remaining){}",
            th.warning, n, th.reset
        );
    }
}

/// Main tool entry point — dispatches on `action`.
/// Async because it makes outgoing HTTP requests to the GitHub/provider APIs.
pub async fn execute(input: &serde_json::Value, config: &Config) -> anyhow::Result<String> {
    let action = input["action"].as_str().unwrap_or("");
    let repo_spec = input["repo"].as_str().unwrap_or("");

    if repo_spec.is_empty() {
        anyhow::bail!("github: 'repo' is required (owner/repo or full URL)");
    }

    let (owner, repo, git_ref, url_path) = parse_repo_spec(repo_spec)?;
    let git_ref = git_ref.as_deref();
    let client = build_client()?;

    match action {
        "fetch_readme" => {
            let goal = input["goal"].as_str().unwrap_or("");
            fetch_readme(&client, &owner, &repo, git_ref, goal, config).await
        }
        "fetch_tree" => {
            let depth = input["depth"].as_u64().unwrap_or(2).min(5) as usize;
            fetch_tree(&client, &owner, &repo, git_ref, depth).await
        }
        "fetch_file" => {
            // Use path from input, or fall back to path parsed from URL
            let path = input["path"]
                .as_str()
                .map(String::from)
                .or(url_path)
                .unwrap_or_default();
            if path.is_empty() {
                anyhow::bail!("github: 'path' is required for fetch_file");
            }
            fetch_file(&client, &owner, &repo, git_ref, &path).await
        }
        _ => anyhow::bail!(
            "github: unknown action '{action}'. Use fetch_readme, fetch_tree, or fetch_file."
        ),
    }
}

/// The raw address of a file, once for each ref to try.
fn raw_file_urls(owner: &str, repo: &str, git_ref: Option<&str>, path: &str) -> Vec<String> {
    let refs = git_ref.map_or(vec!["HEAD", "main", "master"], |git_ref| vec![git_ref]);
    refs.into_iter()
        .map(|r| format!("https://raw.githubusercontent.com/{owner}/{repo}/{r}/{path}"))
        .collect()
}

/// The address of `what` in the API, such as "readme", at the ref if there is one.
fn api_url(owner: &str, repo: &str, git_ref: Option<&str>, what: &str) -> String {
    let query = git_ref.map(|git_ref| {
        // The ref comes from the path of a URL, where these characters need no escape.
        format!("?ref={}", git_ref.replace('+', "%2B").replace('&', "%26"))
    });
    let query = query.unwrap_or_default();
    format!("https://api.github.com/repos/{owner}/{repo}/{what}{query}")
}

/// The end of the error for a request at a ref.
fn describe_ref(git_ref: Option<&str>) -> String {
    match git_ref {
        Some(git_ref) => format!(
            " at '{git_ref}' (if the branch name has a slash, only its first part was read)"
        ),
        None => String::new(),
    }
}

// ─── fetch_readme ────────────────────────────────────────────────────

async fn fetch_readme(
    client: &reqwest::Client,
    owner: &str,
    repo: &str,
    git_ref: Option<&str>,
    goal: &str,
    config: &Config,
) -> anyhow::Result<String> {
    // Use the GitHub API endpoint which auto-detects README variants
    let url = api_url(owner, repo, git_ref, "readme");
    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github.v3.raw")
        .send()
        .await?;

    if !resp.status().is_success() {
        // Fallback: try raw.githubusercontent.com
        let fallback = &raw_file_urls(owner, repo, git_ref, "README.md")[0];
        let resp2 = client.get(fallback).send().await?;
        if !resp2.status().is_success() {
            anyhow::bail!(
                "Failed to fetch README for {}/{}: HTTP {}{}",
                owner,
                repo,
                resp.status(),
                describe_ref(git_ref)
            );
        }
        let content = resp2.text().await?;
        return extract_readme_for_goal(&content, goal, config).await;
    }

    check_rate_limit(resp.headers());
    let content = resp.text().await?;
    extract_readme_for_goal(&content, goal, config).await
}

async fn extract_readme_for_goal(
    content: &str,
    goal: &str,
    config: &Config,
) -> anyhow::Result<String> {
    if goal.trim().is_empty() {
        // No goal — return truncated raw content
        return Ok(crate::util::truncate(content, 8000).to_string());
    }

    // Feed through fast LLM to extract only goal-relevant information
    let provider = provider::ActiveProvider::default_from_config(config)?;
    let model = config
        .models
        .fast
        .first()
        .cloned()
        .unwrap_or_else(|| config.provider.model.clone());

    let prompt = format!(
        "Extract information from the following README to answer this goal.\n\n\
         Goal: {}\n\n\
         README:\n{}",
        goal,
        crate::util::truncate(content, 60000)
    );

    let request = ChatRequest {
        model,
        system: "You are a concise extraction assistant. Extract exactly what is needed \
                 to satisfy the goal. Omit unnecessary details. If the README doesn't \
                 contain the answer, say so clearly."
            .into(),
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::Text { text: prompt }],
        }],
        tools: vec![],
        tool_choice: ToolChoice::None,
        max_tokens: 2000,
        stream: false,
        extra_body: None,
        response_format: None,
    };

    let response = provider.complete(request).await?;
    let text = response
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
        .join("\n");

    Ok(text)
}

// ─── fetch_tree ──────────────────────────────────────────────────────

async fn fetch_tree(
    client: &reqwest::Client,
    owner: &str,
    repo: &str,
    git_ref: Option<&str>,
    depth: usize,
) -> anyhow::Result<String> {
    let branch = if let Some(git_ref) = git_ref {
        git_ref.to_string()
    } else {
        // First, detect the default branch
        let repo_url = format!("https://api.github.com/repos/{owner}/{repo}");
        let repo_resp = client.get(&repo_url).send().await?;
        check_rate_limit(repo_resp.headers());

        if repo_resp.status().is_success() {
            let repo_json: serde_json::Value = repo_resp.json().await?;
            repo_json["default_branch"]
                .as_str()
                .unwrap_or("main")
                .to_string()
        } else {
            "main".to_string()
        }
    };

    // Fetch the full recursive tree
    let tree_url =
        format!("https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1");
    let resp = client.get(&tree_url).send().await?;
    check_rate_limit(resp.headers());

    if !resp.status().is_success() {
        anyhow::bail!(
            "Failed to fetch tree for {}/{}: HTTP {}{}",
            owner,
            repo,
            resp.status(),
            describe_ref(git_ref)
        );
    }

    let json: serde_json::Value = resp.json().await?;
    let mut paths = Vec::new();

    if let Some(tree) = json["tree"].as_array() {
        for item in tree {
            if let Some(path) = item["path"].as_str() {
                // Filter by depth: count slashes
                let slashes = path.chars().filter(|c| *c == '/').count();
                if slashes < depth {
                    let item_type = item["type"].as_str().unwrap_or("blob");
                    let prefix = if item_type == "tree" { "dir " } else { "file" };
                    paths.push(format!("{prefix} {path}"));
                }
            }
        }
    }

    if paths.is_empty() {
        Ok("No files found or repository is empty.".into())
    } else {
        let out = paths.join("\n");
        Ok(crate::util::truncate(&out, 8000).to_string())
    }
}

// ─── fetch_file ──────────────────────────────────────────────────────

async fn fetch_file(
    client: &reqwest::Client,
    owner: &str,
    repo: &str,
    git_ref: Option<&str>,
    path: &str,
) -> anyhow::Result<String> {
    // Try raw.githubusercontent.com first (doesn't consume API rate limit)
    for url in raw_file_urls(owner, repo, git_ref, path) {
        let resp = client.get(&url).send().await?;
        if resp.status().is_success() {
            let content = resp.text().await?;
            return Ok(crate::util::truncate(&content, 32000).to_string());
        }
    }

    // Fallback to API
    let url = api_url(owner, repo, git_ref, &format!("contents/{path}"));
    let resp = client
        .get(&url)
        .header("Accept", "application/vnd.github.v3.raw")
        .send()
        .await?;

    check_rate_limit(resp.headers());

    if !resp.status().is_success() {
        anyhow::bail!(
            "Failed to fetch file {}/{}/{}: HTTP {}{}",
            owner,
            repo,
            path,
            resp.status(),
            describe_ref(git_ref)
        );
    }

    let content = resp.text().await?;
    Ok(crate::util::truncate(&content, 32000).to_string())
}

#[cfg(test)]
mod tests {
    use super::{api_url, parse_repo_spec, raw_file_urls};

    #[test]
    fn parse_repo_spec_accepts_owner_repo() {
        let (owner, repo, git_ref, path) = parse_repo_spec("openai/openai-rust").unwrap();

        assert_eq!(owner, "openai");
        assert_eq!(repo, "openai-rust");
        assert_eq!(git_ref, None);
        assert_eq!(path, None);
    }

    #[test]
    fn parse_repo_spec_reads_the_ref_and_the_path_of_a_url() {
        for (page, git_ref, path) in [
            ("", None, None),
            (".git", None, None),
            ("/blob/main/README.md", Some("main"), Some("README.md")),
            ("/blob/v1.2/src/a.rs", Some("v1.2"), Some("src/a.rs")),
            (
                "/raw/refs/heads/dev/src/a.rs",
                Some("dev"),
                Some("src/a.rs"),
            ),
            ("/tree/v1.2", Some("v1.2"), None),
            ("/releases/tag/v1.2", Some("v1.2"), None),
            ("/issues/12", None, None),
            ("/pull/12/files", None, None),
        ] {
            for host in ["github.com", "www.github.com"] {
                let url = format!("https://{host}/openai/openai-rust{page}");
                let spec = parse_repo_spec(&url).unwrap();
                let spec = (
                    spec.0.as_str(),
                    spec.1.as_str(),
                    spec.2.as_deref(),
                    spec.3.as_deref(),
                );
                assert_eq!(spec, ("openai", "openai-rust", git_ref, path), "{url}");
            }
        }
    }

    #[test]
    fn parse_repo_spec_rejects_other_hosts() {
        for host in [
            "gitlab.com",
            "github.com.example.org",
            "raw.githubusercontent.com",
        ] {
            let err = parse_repo_spec(&format!("https://{host}/openai/openai-rust")).unwrap_err();
            assert!(err.to_string().contains(host), "{err}");
        }
    }

    #[test]
    fn a_ref_replaces_the_default_branch_in_every_request() {
        let raw = "https://raw.githubusercontent.com/o/r";
        let api = "https://api.github.com/repos/o/r";
        assert_eq!(
            raw_file_urls("o", "r", None, "a.rs"),
            [
                format!("{raw}/HEAD/a.rs"),
                format!("{raw}/main/a.rs"),
                format!("{raw}/master/a.rs")
            ]
        );
        assert_eq!(
            raw_file_urls("o", "r", Some("v1+2"), "a.rs"),
            [format!("{raw}/v1+2/a.rs")]
        );
        assert_eq!(api_url("o", "r", None, "readme"), format!("{api}/readme"));
        assert_eq!(
            api_url("o", "r", Some("v1+2"), "readme"),
            format!("{api}/readme?ref=v1%2B2")
        );
    }

    #[test]
    fn parse_repo_spec_rejects_invalid_input() {
        let err = parse_repo_spec("not-a-repo").unwrap_err();
        assert!(err.to_string().contains("Invalid repo format"));
    }
}
