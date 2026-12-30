use crate::stream_consumer::DisplayEvent;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

static JSON_MODE: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    /// What `emit` got on this thread.
    pub(crate) static TEST_EVENTS: std::cell::RefCell<Vec<serde_json::Value>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// What `print_to_stderr` got on this thread.
    pub(crate) static TEST_STDERR: std::cell::RefCell<String> =
        const { std::cell::RefCell::new(String::new()) };
}

/// From now on stdout is for events, and stderr gets text without terminal codes.
pub fn turn_on() {
    JSON_MODE.store(true, Ordering::Relaxed);
}

pub fn is_on() -> bool {
    JSON_MODE.load(Ordering::Relaxed)
}

/// Writes one event as a line on stdout.
pub fn emit(event: &serde_json::Value) {
    #[cfg(test)]
    TEST_EVENTS.with_borrow_mut(|events| events.push(event.clone()));
    // The reader can stop early, like `head` does.
    let _ = writeln!(std::io::stdout(), "{event}");
}

pub fn print_to_stderr(text: std::fmt::Arguments<'_>) {
    #[cfg(test)]
    TEST_STDERR.with_borrow_mut(|shown| shown.push_str(&text.to_string()));
    if is_on() {
        std::eprint!("{}", crate::ansi::strip(text.to_string().as_bytes()));
    } else {
        std::eprint!("{text}");
    }
}

/// The event for a part of a reply. The end of a reply is not the end of the query, so
/// it has none.
pub fn reply_event(event: DisplayEvent) -> Option<serde_json::Value> {
    match event {
        DisplayEvent::TextChunk(text) => Some(serde_json::json!({"type": "text", "content": text})),
        DisplayEvent::ToolStarted { name } => {
            Some(serde_json::json!({"type": "tool_start", "name": name}))
        }
        DisplayEvent::ToolFinished { name } => {
            Some(serde_json::json!({"type": "tool_end", "name": name}))
        }
        DisplayEvent::Done => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_a_reply_is_not_an_event() {
        let text = reply_event(DisplayEvent::TextChunk("hi".into())).unwrap();
        assert_eq!(text, serde_json::json!({"type": "text", "content": "hi"}));
        assert!(reply_event(DisplayEvent::Done).is_none());
    }
}
