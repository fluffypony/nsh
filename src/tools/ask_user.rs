use crate::tools::{ToolInvocationContext, ToolInvocationResult};
use std::io::{self, Write};

struct AskUserRequest {
    question: String,
    options: Option<Vec<String>>,
    default_response: Option<String>,
}

pub fn invoke(
    input: &serde_json::Value,
    ctx: &ToolInvocationContext<'_>,
) -> anyhow::Result<ToolInvocationResult> {
    let request = build_request(input);
    let autorun_timeout = if ctx.force_autorun {
        Some(ctx.config.execution.autorun_response_timeout_seconds)
    } else {
        None
    };

    Ok(ToolInvocationResult::from_result(execute(
        &request.question,
        request.options.as_deref(),
        autorun_timeout,
        request.default_response.as_deref(),
    )))
}

fn build_request(input: &serde_json::Value) -> AskUserRequest {
    AskUserRequest {
        question: input["question"].as_str().unwrap_or("").to_string(),
        options: input.get("options").and_then(|value| {
            value.as_array().map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(ToOwned::to_owned))
                    .collect()
            })
        }),
        default_response: input["default_response"].as_str().map(ToOwned::to_owned),
    }
}

fn execute(
    question: &str,
    options: Option<&[String]>,
    autorun_timeout: Option<u64>,
    default_response: Option<&str>,
) -> anyhow::Result<String> {
    use crate::tui::{self, BoxStyle, ContentLine};

    if autorun_timeout.is_none() {
        crate::tools::ensure_somebody_can_answer()?;
    }

    // Build content lines for the TUI box
    let mut content = Vec::new();
    content.push(ContentLine {
        text: crate::util::visible(question),
        dim: false,
    });
    if let Some(opts) = options {
        content.push(ContentLine {
            text: String::new(),
            dim: true,
        });
        for (i, opt) in opts.iter().enumerate() {
            content.push(ContentLine {
                text: format!("{}) {}", i + 1, crate::util::visible(opt)),
                dim: true,
            });
        }
    }
    if let (Some(timeout), Some(default)) = (autorun_timeout, default_response) {
        content.push(ContentLine {
            text: String::new(),
            dim: true,
        });
        content.push(ContentLine {
            text: format!("(auto-answer in {}s: {})", timeout, crate::util::visible(default)),
            dim: true,
        });
    }
    tui::render_box("Question", &content, BoxStyle::Question);

    let th = crate::tui::theme::current_theme();
    let prompt = format!("  {}❯{} ", th.accent, th.reset);

    if let Some(timeout_secs) = autorun_timeout {
        eprint!("{prompt}");
        io::stderr().flush()?;
        if let Some(input) = crate::tools::read_user_input_with_timeout(timeout_secs) {
            Ok(resolve_option_selection(input, options))
        } else {
            let response = default_response
                .map(|s| s.to_string())
                .or_else(|| options.and_then(|o| o.first().cloned()))
                .unwrap_or_else(|| "Proceeding with best judgment".into());
            let shown = crate::util::visible(&response);
            eprintln!("\x1b[2m  (timed out, auto-selecting: {shown})\x1b[0m");
            Ok(resolve_option_selection(response, options))
        }
    } else {
        let input = read_user_input(&prompt)?;
        Ok(resolve_option_selection(input, options))
    }
}

fn read_user_input(prompt: &str) -> anyhow::Result<String> {
    use std::io::IsTerminal;
    read_user_input_inner(prompt, std::io::stdin().is_terminal(), || {
        std::fs::File::open("/dev/tty")
    })
}

fn read_user_input_inner<F>(
    prompt: &str,
    stdin_is_terminal: bool,
    tty_opener: F,
) -> anyhow::Result<String>
where
    F: FnOnce() -> io::Result<std::fs::File>,
{
    crate::tools::read_terminal_line_with(prompt, stdin_is_terminal, tty_opener)
        .map(|input| input.trim().to_string())
        .map_err(|err| {
            if stdin_is_terminal {
                err.into()
            } else {
                anyhow::anyhow!(
                    "Cannot read user input: stdin is piped and /dev/tty is unavailable. Provide a default_response in autorun mode."
                )
            }
        })
}

fn resolve_option_selection(input: String, options: Option<&[String]>) -> String {
    if let Some(opts) = options
        && let Ok(num) = input.parse::<usize>()
        && num >= 1
        && num <= opts.len()
    {
        return opts[num - 1].clone();
    }
    input
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_option_selection_uses_numeric_choice() {
        let options = vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()];
        let out = resolve_option_selection("2".to_string(), Some(&options));
        assert_eq!(out, "beta");
    }

    #[test]
    fn resolve_option_selection_preserves_non_numeric_input() {
        let options = vec!["alpha".to_string(), "beta".to_string()];
        let out = resolve_option_selection("custom value".to_string(), Some(&options));
        assert_eq!(out, "custom value");
    }

    #[test]
    fn resolve_option_selection_ignores_out_of_range_numbers() {
        let options = vec!["alpha".to_string(), "beta".to_string()];
        let out = resolve_option_selection("9".to_string(), Some(&options));
        assert_eq!(out, "9");
    }

    #[test]
    fn read_user_input_inner_returns_fallback_when_tty_unavailable() {
        let err = read_user_input_inner("", false, || {
            Err(io::Error::new(io::ErrorKind::NotFound, "no tty"))
        })
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("Cannot read user input: stdin is piped")
        );
    }

    #[test]
    fn read_user_input_inner_reads_from_tty_when_piped() {
        let tmp = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(tmp.path(), "picked option\n").expect("write temp input");
        let path = tmp.path().to_path_buf();

        let out = read_user_input_inner("", false, move || std::fs::File::open(path))
            .expect("read from fake tty");
        assert_eq!(out, "picked option");
    }

    #[test]
    fn build_request_collects_strings_and_ignores_other_option_values() {
        let request = build_request(&serde_json::json!({
            "question": "Continue?",
            "options": ["yes", 7, "no"],
            "default_response": "yes",
        }));

        assert_eq!(request.question, "Continue?");
        assert_eq!(
            request.options,
            Some(vec!["yes".to_string(), "no".to_string()])
        );
        assert_eq!(request.default_response.as_deref(), Some("yes"));
    }
}
