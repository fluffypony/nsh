use crate::config::{RedactionConfig, SensitiveFileAccess};
use crate::tools::ToolInvocationOutcome;
use regex::Regex;
use std::cell::LazyCell;
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::rc::Rc;

/// Redact this much text at a time. A secret can cover several lines, and a log
/// can be too large to hold in memory.
const BLOCK_BYTES: usize = 1024 * 1024;

#[cfg(test)]
pub fn execute(input: &serde_json::Value) -> anyhow::Result<String> {
    execute_with_access(input, SensitiveFileAccess::Block)
}

#[cfg(test)]
#[allow(dead_code)]
pub fn execute_with_access(
    input: &serde_json::Value,
    sensitive_file_access: SensitiveFileAccess,
) -> anyhow::Result<String> {
    crate::tools::execute_file_tool_content(input, sensitive_file_access, |input, access| {
        handle(input, access, &RedactionConfig::default())
    })
}

pub fn execute_outcome_with_access(
    input: &serde_json::Value,
    sensitive_file_access: SensitiveFileAccess,
    redaction: &RedactionConfig,
) -> anyhow::Result<ToolInvocationOutcome> {
    handle(input, sensitive_file_access, redaction)
}

fn handle(
    input: &serde_json::Value,
    sensitive_file_access: SensitiveFileAccess,
    redaction: &RedactionConfig,
) -> anyhow::Result<ToolInvocationOutcome> {
    let path = match crate::tools::required_read_path(input, "path", sensitive_file_access)? {
        Ok(path) => path,
        Err(outcome) => return Ok(outcome),
    };

    let pattern = input["pattern"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("pattern is required"))?;
    let context_lines = input["context_lines"].as_u64().unwrap_or(3) as usize;
    let max_lines = input["max_lines"].as_u64().unwrap_or(100) as usize;

    let path_display = path.display().to_string();
    let file = match crate::tools::open_regular_read_file(&path, |path| {
        format!(
            "Cannot grep '{}': not a regular file. Use run_command with 'grep' instead.",
            path.display()
        )
    }) {
        Ok(file) => file,
        Err(outcome) => return Ok(outcome),
    };
    let mut reader = BufReader::new(file);

    grep_matches(
        &mut reader,
        pattern,
        &path_display,
        context_lines,
        max_lines,
        &path,
        redaction,
    )
}

type RedactedLine<'a> = Box<dyn Fn() -> String + 'a>;

/// The lines of the file, each with a function that gives the redacted line.
/// Redaction takes 50 times longer than the search, so only a block with a line
/// to print is redacted.
fn redacted_lines<'a>(
    reader: &mut impl BufRead,
    redaction: &'a RedactionConfig,
) -> impl Iterator<Item = std::io::Result<(String, RedactedLine<'a>)>> {
    let read_block = move || {
        let mut block = String::new();
        let mut error = None;
        while block.len() < BLOCK_BYTES && error.is_none() {
            match reader.read_line(&mut block) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => error = Some(e),
            }
        }
        let split = |text: &str| -> Vec<String> {
            let lines = text.lines().map(|line| line.trim_end_matches('\r'));
            lines.map(str::to_string).collect()
        };
        let originals = split(&block);
        let redacted = Rc::new(LazyCell::new(move || {
            split(&crate::redact::redact_secrets(&block, redaction))
        }));
        let mut lines: Vec<_> = originals
            .into_iter()
            .enumerate()
            .map(|(i, original)| {
                let redacted = Rc::clone(&redacted);
                let line = move || redacted.get(i).cloned().unwrap_or_default();
                Ok((original, Box::new(line) as RedactedLine))
            })
            .collect();
        lines.extend(error.map(Err));
        (!lines.is_empty()).then_some(lines)
    };
    std::iter::from_fn(read_block).flatten()
}

fn grep_matches(
    reader: &mut BufReader<std::fs::File>,
    pattern: &str,
    path_display: &str,
    context_lines: usize,
    max_lines: usize,
    path: &std::path::Path,
    redaction: &RedactionConfig,
) -> anyhow::Result<ToolInvocationOutcome> {
    let re = match Regex::new(pattern) {
        Ok(regex) => regex,
        Err(error) => {
            return Ok(ToolInvocationOutcome::failure(format!(
                "Invalid regex '{pattern}': {error}"
            )));
        }
    };

    let mut result = String::new();
    let mut output_lines = 0;
    let mut before = VecDeque::<(usize, RedactedLine)>::new();
    let mut after_remaining = 0usize;
    let mut last_emitted_line: Option<usize> = None;

    for (line_no, line) in (1..).zip(redacted_lines(reader, redaction)) {
        let (original, redacted) = match line {
            Ok(line) => line,
            Err(error) => return Ok(crate::tools::read_failure(path, error)),
        };
        let is_match = re.is_match(&original);

        if is_match {
            for (ctx_no, ctx_line) in &before {
                if last_emitted_line.is_some_and(|n| *ctx_no <= n) {
                    continue;
                }
                if output_lines >= max_lines {
                    result.push_str("\n[... truncated]\n");
                    return Ok(ToolInvocationOutcome::success(result));
                }
                result.push_str(&format!("    {ctx_no:>4}: {}\n", ctx_line()));
                output_lines += 1;
                last_emitted_line = Some(*ctx_no);
            }

            if last_emitted_line != Some(line_no) {
                if output_lines >= max_lines {
                    result.push_str("\n[... truncated]\n");
                    return Ok(ToolInvocationOutcome::success(result));
                }
                result.push_str(&format!(">>> {line_no:>4}: {}\n", redacted()));
                output_lines += 1;
                last_emitted_line = Some(line_no);
            }

            result.push_str("---\n");
            after_remaining = context_lines;
        } else if after_remaining > 0 {
            if last_emitted_line != Some(line_no) {
                if output_lines >= max_lines {
                    result.push_str("\n[... truncated]\n");
                    return Ok(ToolInvocationOutcome::success(result));
                }
                result.push_str(&format!("    {line_no:>4}: {}\n", redacted()));
                output_lines += 1;
                last_emitted_line = Some(line_no);
            }
            after_remaining -= 1;
        }

        if context_lines > 0 {
            before.push_back((line_no, redacted));
            while before.len() > context_lines {
                before.pop_front();
            }
        }
    }

    if result.is_empty() {
        Ok(ToolInvocationOutcome::success(format!(
            "No matches for '{pattern}' in {path_display}"
        )))
    } else {
        Ok(ToolInvocationOutcome::success(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;

    #[test]
    fn test_grep_file_with_pattern() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        writeln!(f, "hello world").unwrap();
        writeln!(f, "foo bar").unwrap();
        writeln!(f, "hello again").unwrap();
        let path = f.path().to_str().unwrap();

        let input = json!({"path": path, "pattern": "hello"});
        let result = execute(&input).unwrap();
        assert!(result.contains("hello world"));
        assert!(result.contains("hello again"));
    }

    /// The line that matches is in the middle of the secret, so a private key
    /// shows neither its first nor its last line.
    #[test]
    fn a_matching_line_of_a_secret_is_redacted() {
        for (text, secret) in crate::redact::samples::all() {
            let f = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(f.path(), format!("first\n{text}\nlast\n")).unwrap();
            let middle = secret.lines().nth(secret.lines().count() / 2).unwrap();
            let line_no = 2 + text.lines().position(|l| l.contains(middle)).unwrap();

            let pattern = regex::escape(middle);
            let input = json!({"path": f.path(), "pattern": pattern, "context_lines": 1});
            let result = execute(&input).unwrap();
            assert!(result.contains(&format!(">>> {line_no:>4}: ")), "{result}");
            assert_eq!(crate::redact::samples::leak(&result, secret), None, "{result}");
        }
    }

    /// Text is redacted in blocks. Here a block ends inside a private key.
    #[test]
    fn a_private_key_across_two_blocks_is_redacted() {
        let (key, secret) = crate::redact::samples::all()
            .into_iter()
            .find(|(text, _)| text.starts_with("-----BEGIN RSA"))
            .unwrap();
        let f = tempfile::NamedTempFile::new().unwrap();
        let filler = "a line of text\n".repeat(BLOCK_BYTES / 15 - 8);
        std::fs::write(f.path(), format!("{filler}{key}\nlast\n")).unwrap();

        let input = json!({"path": f.path(), "pattern": "last", "context_lines": 8});
        let result = execute(&input).unwrap();
        let last = filler.lines().count() + key.lines().count() + 1;
        assert!(result.contains(&format!(">>> {last:>4}: last")), "{result}");
        assert!(result.contains("a line of text"), "{result}");
        assert_eq!(crate::redact::samples::leak(&result, secret), None, "{result}");
    }

    #[test]
    fn lines_before_an_unreadable_one_are_searched() {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), b"one\r\ntwo\r\n\xff\n").unwrap();
        let input = json!({"path": f.path(), "pattern": "one$", "context_lines": 1, "max_lines": 1});
        let result = execute(&input).unwrap();
        assert_eq!(result, ">>>    1: one\n---\n\n[... truncated]\n");

        let input = json!({"path": f.path(), "pattern": "one$"});
        let result = execute(&input).unwrap();
        assert!(result.contains("Error reading"), "{result}");
    }

    #[test]
    fn test_grep_file_no_matches() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        writeln!(f, "hello world").unwrap();
        let path = f.path().to_str().unwrap();

        let input = json!({"path": path, "pattern": "nonexistent"});
        let result = execute(&input).unwrap();
        assert!(result.contains("No matches"));
    }

    #[test]
    fn test_grep_file_nonexistent_path() {
        let input = json!({
            "path": "/tmp/nsh_test_nonexistent_file_xyz",
            "pattern": "test"
        });
        let result = execute(&input).unwrap();
        assert!(result.contains("Error reading"));
    }

    #[test]
    fn test_grep_file_missing_path() {
        let input = json!({"pattern": "test"});
        let result = execute(&input);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("path is required"));
    }

    #[test]
    fn test_grep_file_invalid_regex() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        writeln!(f, "hello").unwrap();
        let path = f.path().to_str().unwrap();
        let input = json!({"path": path, "pattern": "[invalid"});
        let result = execute(&input).unwrap();
        assert!(result.contains("Invalid regex"));
    }

    #[test]
    fn test_grep_file_without_pattern_errors() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        writeln!(f, "line one").unwrap();
        writeln!(f, "line two").unwrap();
        writeln!(f, "line three").unwrap();
        let path = f.path().to_str().unwrap();
        let input = json!({"path": path});
        let result = execute(&input);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("pattern is required")
        );
    }

    #[test]
    fn test_grep_file_max_lines_truncation() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        for i in 0..10 {
            writeln!(f, "line {i}").unwrap();
        }
        let path = f.path().to_str().unwrap();
        let input = json!({"path": path, "pattern": "line", "max_lines": 3});
        let result = execute(&input).unwrap();
        assert!(result.contains("truncated"));
        assert!(result.contains("line 1"));
        assert!(!result.contains("line 9"));
    }

    #[test]
    fn test_grep_file_context_lines() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        for i in 0..10 {
            writeln!(f, "line {i}").unwrap();
        }
        let path = f.path().to_str().unwrap();
        let input = json!({"path": path, "pattern": "line 5", "context_lines": 1});
        let result = execute(&input).unwrap();
        assert!(result.contains("line 4"));
        assert!(result.contains("line 5"));
        assert!(result.contains("line 6"));
    }

    #[test]
    fn test_grep_file_match_truncated_by_max_lines() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        for i in 0..20 {
            writeln!(f, "match {i}").unwrap();
        }
        let path = f.path().to_str().unwrap();
        let input = json!({"path": path, "pattern": "match", "context_lines": 0, "max_lines": 5});
        let result = execute(&input).unwrap();
        assert!(result.contains("truncated"));
    }
}
