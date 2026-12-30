/// Truncate a string to at most `max_chars` characters, appending
/// an ellipsis indicator if truncated.
pub fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let truncated: String = s.chars().take(max_chars).collect();
        format!("{truncated}\n[... truncated]")
    }
}

/// How much text beyond a cut is redacted with the rest, because no pattern knows half a secret.
pub const REDACTION_MARGIN: usize = 4096;

/// How many characters stay of the start and of the end of a text that is longer than `limit`.
/// Most of them are at the end, because programs report their errors there.
pub fn shares(limit: usize) -> (usize, usize) {
    (limit / 4, limit - limit / 4)
}

/// The start and the end of `text` if it has more than `limit` characters.
pub fn keep_ends(text: &str, limit: usize) -> String {
    let total = text.chars().count();
    if total <= limit {
        return text.to_string();
    }
    let (start, rest) = split_at_char(text, shares(limit).0);
    with_gap(start, total - limit, split_at_char(rest, total - limit).1)
}

/// Like [`keep_ends`], but redacts first, so that no half of a secret stays at the cut.
pub fn redact_and_keep_ends(
    text: &str,
    limit: usize,
    redaction: &crate::config::RedactionConfig,
) -> String {
    redact_and_keep_ends_of(text, text.chars().count(), limit, redaction)
}

/// [`redact_and_keep_ends`] for a text that had `total` characters and may have lost its middle. Of
/// a very long text only the parts that stay are redacted, because the whole takes too much time.
pub fn redact_and_keep_ends_of(
    text: &str,
    total: usize,
    limit: usize,
    redaction: &crate::config::RedactionConfig,
) -> String {
    if total.saturating_sub(2 * REDACTION_MARGIN) <= limit {
        return keep_ends(&crate::redact::redact_secrets(text, redaction), limit);
    }
    let (first, last) = shares(limit);
    let (start, _) = split_at_char(text, first + REDACTION_MARGIN);
    let (_, end) = split_at_char(text, text.chars().count() - last - REDACTION_MARGIN);
    let start = crate::redact::redact_secrets(start, redaction);
    let end = crate::redact::redact_secrets(end, redaction);
    // Half a secret can stand at the outer edge of each part, so the line that is cut there goes
    let (inner, margin) =
        split_at_char(&start, start.chars().count().saturating_sub(REDACTION_MARGIN));
    let start = &start[..inner.len() + margin.rfind('\n').unwrap_or(0)];
    let (margin, _) = split_at_char(&end, REDACTION_MARGIN);
    let end = &end[margin.find('\n').map_or(margin.len(), |at| at + 1)..];
    with_gap(
        split_at_char(start, first).0,
        total - limit,
        split_at_char(end, end.chars().count().saturating_sub(last)).1,
    )
}

fn with_gap(start: &str, left_out: usize, end: &str) -> String {
    format!("{start}\n[... {left_out} characters left out ...]\n{end}")
}

/// `text` up to its character number `count`, and the rest.
fn split_at_char(text: &str, count: usize) -> (&str, &str) {
    let at = text.char_indices().nth(count).map_or(text.len(), |(at, _)| at);
    text.split_at(at)
}

pub fn truncate_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn with_piped_input(piped: &str, question: &str) -> String {
    format!("<piped_input>\n{piped}\n</piped_input>\n\n{question}")
}

/// A query from [`with_piped_input`] with at most `limit` characters of the piped text. Other
/// queries stay as they are.
pub fn shorten_piped_input(query: &str, limit: usize) -> String {
    query
        .strip_prefix("<piped_input>\n")
        .and_then(|rest| rest.rsplit_once("\n</piped_input>\n\n"))
        .map_or_else(
            || query.to_string(),
            |(piped, question)| with_piped_input(&keep_ends(piped, limit), question),
        )
}

/// Writes everything that could hide or move text in the terminal as an escape, so that
/// people see what they are asked to allow. Line breaks and tabs stay.
pub fn visible(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c.to_string(),
            // Control characters, and characters without a width or with a text direction
            _ if c.is_control()
                || matches!(c,
                    '\u{AD}' | '\u{61C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FE00}'..='\u{FE0E}'
                    | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E01EF}') =>
            {
                c.escape_unicode().to_string()
            }
            _ => c.to_string(),
        })
        .collect()
}

/// `text` without the characters that control the terminal, for what the model writes. It can
/// repeat what a web page or a file told it.
pub fn without_controls(text: &str) -> String {
    text.replace(|c: char| c.is_control() && !matches!(c, '\n' | '\t'), "")
}

/// Like [`visible`], for a name or a path: a line break in it is shown as `\n`.
pub fn visible_line(text: impl std::fmt::Display) -> String {
    visible(&text.to_string()).replace('\n', "\\n")
}

pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| -> Vec<u32> {
        s.split('.')
            .map(|p| p.parse::<u32>().unwrap_or(0))
            .collect()
    };
    let a_parts = parse(a);
    let b_parts = parse(b);
    let len = a_parts.len().max(b_parts.len());
    for i in 0..len {
        let av = a_parts.get(i).copied().unwrap_or(0);
        let bv = b_parts.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

/// Compute the Levenshtein (edit) distance between two strings.
pub(crate) fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let w = b_chars.len() + 1;
    let mut dp = vec![0usize; w * (a_chars.len() + 1)];
    for (i, cell) in dp.iter_mut().step_by(w).take(a_chars.len() + 1).enumerate() {
        *cell = i;
    }
    for (j, cell) in dp.iter_mut().take(w).enumerate() {
        *cell = j;
    }
    for i in 1..=a_chars.len() {
        for j in 1..=b_chars.len() {
            let cost = if a_chars[i - 1] == b_chars[j - 1] { 0 } else { 1 };
            let del = dp[(i - 1) * w + j] + 1;
            let ins = dp[i * w + (j - 1)] + 1;
            let sub = dp[(i - 1) * w + (j - 1)] + cost;
            dp[i * w + j] = del.min(ins).min(sub);
        }
    }
    dp[a_chars.len() * w + b_chars.len()]
}

pub(crate) fn human_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    for unit in UNITS {
        if size < 1024.0 {
            return format!("{size:.0}{unit}");
        }
        size /= 1024.0;
    }
    format!("{size:.0}PB")
}

#[cfg(unix)]
pub(crate) fn check_peer_uid(stream: &std::os::unix::net::UnixStream, log_rejection: bool) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: zeroed ucred is a valid initial value for the SO_PEERCRED query.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: stream fd is valid for the duration of this call;
        // SO_PEERCRED is a valid socket option that writes into `cred`.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            if log_rejection {
                tracing::warn!("Rejecting daemon connection: SO_PEERCRED failed");
            }
            return false;
        }
        // SAFETY: getuid() is always safe — no arguments, no side effects.
        if cred.uid != unsafe { libc::getuid() } {
            if log_rejection {
                tracing::warn!("Rejecting daemon connection from uid {}", cred.uid);
            }
            return false;
        }
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        use std::os::fd::AsRawFd;
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        // SAFETY: stream fd is valid for the duration of this call;
        // getpeereid writes uid/gid into the provided out-pointers.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        if rc != 0 {
            if log_rejection {
                tracing::warn!("Rejecting daemon connection: getpeereid failed");
            }
            return false;
        }
        // SAFETY: getuid() is always safe — no arguments, no side effects.
        if euid != unsafe { libc::getuid() } {
            if log_rejection {
                tracing::warn!("Rejecting daemon connection from uid {}", euid);
            }
            return false;
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        if log_rejection {
            tracing::warn!(
                "Peer UID check not implemented for this platform ({}). \
                 All daemon connections will be rejected. \
                 Supported platforms: Linux, macOS, FreeBSD.",
                std::env::consts::OS,
            );
        }
        return false;
    }
    true
}

/// Escape XML special characters in a string.
pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_of_the_model_does_not_control_the_terminal() {
        let text = "a\u{1b}]52;c;eA==\u{7}b\r\n\tc\u{9b}8md 👨\u{200d}👩 é";
        assert_eq!(without_controls(text), "a]52;c;eA==b\n\tc8md 👨\u{200d}👩 é");
    }

    #[test]
    fn a_long_text_keeps_its_start_and_more_of_its_end() {
        assert_eq!(keep_ends("日本123456", 8), "日本123456");
        assert_eq!(
            keep_ends("日本123456789é", 8),
            "日本\n[... 4 characters left out ...]\n56789é"
        );
    }

    #[test]
    fn a_secret_at_a_cut_is_not_left_in_part() {
        let token = format!("ghp_{}", "a1B2c3D4e5F6".repeat(3));
        // Redaction makes this line much shorter
        let long_line = format!("Bearer eyJ{0}.{0}.{0}\n", "x".repeat(300));
        let limit = 1000;
        let (first, last) = shares(limit);
        for (filler, secret) in [(". ", token.clone()), (&long_line, format!("\n{token}\n"))] {
            for total in [2_000, 9_000, 100_000] {
                let cuts = [
                    first,
                    first + REDACTION_MARGIN,
                    total - last,
                    total.saturating_sub(last + REDACTION_MARGIN),
                ];
                for at in cuts.into_iter().flat_map(|cut| [cut.max(30) - 30, cut.max(10) - 10]) {
                    if at + secret.len() > total {
                        continue;
                    }
                    let mut text = filler.repeat(total / filler.len() + 1)[..total].to_string();
                    text.replace_range(at..at + secret.len(), &secret);
                    let short = redact_and_keep_ends_of(&text, total, limit, &Default::default());
                    assert!(!short.contains("ghp_") && !short.contains("5F6"), "{total} {at}: {short}");
                    assert!(short.chars().count() < limit + 60, "{total} {at}: {short}");
                }
            }
        }
    }

    #[test]
    fn the_end_stays_if_most_of_a_long_text_is_secret() {
        let line = |number| format!("{number} Bearer eyJ{0}.{0}.{0}\n", "x".repeat(300));
        let text: String = (0..100).map(line).collect();
        let count = text.chars().count();
        let short = redact_and_keep_ends_of(&text, count, 8000, &Default::default());
        assert!(short.starts_with("0 [REDACTED]\n1 [REDACTED]\n"), "{short}");
        assert!(short.ends_with("\n97 [REDACTED]\n98 [REDACTED]\n99 [REDACTED]\n"), "{short}");
    }

    #[test]
    fn only_the_piped_part_of_a_query_is_shortened() {
        let query = with_piped_input(&"x".repeat(900), "why is this so long");
        let short = shorten_piped_input(&query, 100);
        assert!(short.len() < 250 && short.ends_with("\n\nwhy is this so long"), "{short}");
        assert_eq!(shorten_piped_input(&short, 200), short);
        let query = with_piped_input(&format!("{}the error", "x".repeat(900)), "why");
        assert!(shorten_piped_input(&query, 100).contains("xthe error\n"));
        let plain = "a question ".repeat(100);
        assert_eq!(shorten_piped_input(&plain, 100), plain);
    }

    #[test]
    fn hidden_text_becomes_visible() {
        let command = "touch hidden.txt #\r\u{1b}[2K  $ uname -a";
        assert_eq!(
            visible(command),
            r"touch hidden.txt #\u{d}\u{1b}[2K  $ uname -a"
        );
        assert_eq!(visible("a\u{8}\u{202e}b\u{200b}"), r"a\u{8}\u{202e}b\u{200b}");
        for ordinary in ["for f in *; do\n\techo \"$f\"\ndone", "Cafe\u{301} हिन्दी 日本 ✓️"] {
            assert_eq!(visible(ordinary), ordinary);
        }
        assert_eq!(visible_line("a\nb"), r"a\nb");
    }

    #[test]
    fn test_truncate_multibyte() {
        let emoji = "😀😀😀😀😀";
        let result = truncate(emoji, 3);
        assert_eq!(result, "😀😀😀\n[... truncated]");

        let no_trunc = truncate(emoji, 5);
        assert_eq!(no_trunc, emoji);
    }

    #[test]
    fn test_truncate_bytes_cuts() {
        assert_eq!(truncate_bytes("hello world", 5), "hello");
    }

    #[test]
    fn test_truncate_bytes_multibyte_boundary() {
        let emoji = "😀😀";
        assert_eq!(truncate_bytes(emoji, 5), "😀");
        assert_eq!(truncate_bytes(emoji, 4), "😀");
        assert_eq!(truncate_bytes(emoji, 3), "");
    }

    #[test]
    fn test_truncate_bytes_mid_multibyte_produces_valid_utf8() {
        let input = "🎉🎊🎈";
        for cut in 1..=12 {
            let result = truncate_bytes(input, cut);
            assert!(
                result.len() <= cut,
                "truncate_bytes at {cut} produced {} bytes",
                result.len()
            );
            assert!(
                result.is_empty() || result.chars().last().is_some(),
                "truncate_bytes at {cut} produced invalid UTF-8 boundary"
            );
        }
        assert_eq!(truncate_bytes("😀abc", 1), "");
        assert_eq!(truncate_bytes("😀abc", 2), "");
        assert_eq!(truncate_bytes("😀abc", 3), "");
        assert_eq!(truncate_bytes("😀abc", 4), "😀");
        assert_eq!(truncate_bytes("😀abc", 5), "😀a");
    }

    #[test]
    fn test_truncate_shorter_than_limit() {
        assert_eq!(truncate("hi", 100), "hi");
    }

    #[test]
    fn test_truncate_exactly_at_limit() {
        assert_eq!(truncate("abcde", 5), "abcde");
    }

    #[test]
    fn test_truncate_longer_than_limit() {
        let result = truncate("abcdefghij", 3);
        assert_eq!(result, "abc\n[... truncated]");
    }

    #[test]
    fn test_truncate_unicode_mixed() {
        let input = "aé日😀";
        let result = truncate(input, 2);
        assert_eq!(result, "aé\n[... truncated]");
        let result = truncate(input, 4);
        assert_eq!(result, input);
    }

    #[test]
    fn test_compare_versions_equal() {
        assert_eq!(
            compare_versions("1.2.3", "1.2.3"),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn test_compare_versions_newer_minor() {
        assert_eq!(
            compare_versions("0.2.0", "0.1.0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(compare_versions("0.1.0", "0.2.0"), std::cmp::Ordering::Less);
    }

    #[test]
    fn test_compare_versions_newer_major() {
        assert_eq!(
            compare_versions("2.0.0", "1.9.9"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(compare_versions("1.0.0", "2.0.0"), std::cmp::Ordering::Less);
    }

    #[test]
    fn test_compare_versions_newer_patch() {
        assert_eq!(
            compare_versions("1.0.1", "1.0.0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(compare_versions("1.0.0", "1.0.1"), std::cmp::Ordering::Less);
    }

    #[test]
    fn test_compare_versions_different_length() {
        assert_eq!(compare_versions("1.0", "1.0.0"), std::cmp::Ordering::Equal);
        assert_eq!(compare_versions("1.0", "1.0.1"), std::cmp::Ordering::Less);
        assert_eq!(
            compare_versions("1.0.1", "1.0"),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn test_levenshtein_distance_identical() {
        assert_eq!(levenshtein_distance("kitten", "kitten"), 0);
    }

    #[test]
    fn test_levenshtein_distance_classic() {
        assert_eq!(levenshtein_distance("kitten", "sitting"), 3);
    }

    #[test]
    fn test_levenshtein_distance_empty() {
        assert_eq!(levenshtein_distance("", "abc"), 3);
        assert_eq!(levenshtein_distance("abc", ""), 3);
        assert_eq!(levenshtein_distance("", ""), 0);
    }
}
