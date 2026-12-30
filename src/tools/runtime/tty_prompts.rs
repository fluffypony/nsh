use std::fs::File;
use std::io::{BufReader, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, TryLockError};

const INPUT_POLL_SLICE: std::time::Duration = std::time::Duration::from_millis(200);

enum TimedInputStep {
    Pending,
    Event(crossterm::event::Event),
    Expired,
    Error,
}

trait TimedInputSource {
    fn next_step(&mut self, max_wait: std::time::Duration) -> TimedInputStep;
}

struct CrosstermTimedInput {
    deadline: std::time::Instant,
}

impl CrosstermTimedInput {
    fn new(timeout_secs: u64) -> Self {
        Self {
            deadline: std::time::Instant::now()
                + std::time::Duration::from_secs(timeout_secs.max(1)),
        }
    }
}

impl TimedInputSource for CrosstermTimedInput {
    fn next_step(&mut self, max_wait: std::time::Duration) -> TimedInputStep {
        use crossterm::event;

        let now = std::time::Instant::now();
        if now >= self.deadline {
            return TimedInputStep::Expired;
        }

        let wait = self.deadline.saturating_duration_since(now).min(max_wait);
        let polled = match event::poll(wait) {
            Ok(polled) => polled,
            Err(_) => return TimedInputStep::Error,
        };
        if !polled {
            return if std::time::Instant::now() >= self.deadline {
                TimedInputStep::Expired
            } else {
                TimedInputStep::Pending
            };
        }

        match event::read() {
            Ok(event) => TimedInputStep::Event(event),
            Err(_) => TimedInputStep::Error,
        }
    }
}

enum UserInputProgress {
    Continue,
    Submit(Option<String>),
}

fn is_confirmation_accepted(line: &str) -> bool {
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn is_yes_confirmation_accepted(line: &str) -> bool {
    line.trim().eq_ignore_ascii_case("yes")
}

fn is_default_yes_confirmation_accepted(line: &str) -> bool {
    !matches!(line.trim().to_ascii_lowercase().as_str(), "n" | "no")
}

fn print_confirmation_prompt(prompt: &str) -> std::io::Result<()> {
    use std::io::Write;

    eprint!("{prompt}");
    std::io::stderr().flush()
}

fn read_line_from_reader<R: std::io::BufRead>(reader: &mut R) -> std::io::Result<String> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line)
}

/// Set by Ctrl-C in a query. There it does not end nsh by itself.
pub(crate) static INTERRUPTED: LazyLock<Arc<AtomicBool>> = LazyLock::new(Arc::default);

/// Waits until the user has entered a line, or has pressed Ctrl-C. Without this, a question
/// would stay open after Ctrl-C, and a later Enter would mean yes.
#[cfg(unix)]
fn wait_for_line(tty: &impl std::os::fd::AsRawFd, interrupted: &AtomicBool) -> std::io::Result<()> {
    let fd = tty.as_raw_fd();
    if fd as usize >= libc::FD_SETSIZE {
        return Ok(());
    }
    loop {
        if interrupted.load(Ordering::SeqCst) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        // Not `poll`, which does not work with /dev/tty on macOS
        // SAFETY: the set and the time are local, and the descriptor is open and in range.
        let ready = unsafe {
            let mut lines: libc::fd_set = std::mem::zeroed();
            libc::FD_SET(fd, &mut lines);
            let mut slice = libc::timeval {
                tv_sec: 0,
                tv_usec: 100_000,
            };
            let none = std::ptr::null_mut();
            libc::select(fd + 1, &mut lines, none, none, &mut slice)
        };
        let error = std::io::Error::last_os_error();
        // Reading reports any other error again
        if ready > 0 || (ready < 0 && error.kind() != std::io::ErrorKind::Interrupted) {
            return Ok(());
        }
    }
}

#[cfg(not(unix))]
fn wait_for_line<T>(_tty: &T, _interrupted: &AtomicBool) -> std::io::Result<()> {
    Ok(())
}

/// An end of the input is an error, because an empty line can mean yes.
fn read_answer(
    stdin_is_terminal: bool,
    tty_opener: impl FnOnce() -> std::io::Result<File>,
) -> std::io::Result<String> {
    let line = if stdin_is_terminal {
        let stdin = std::io::stdin();
        wait_for_line(&stdin, &INTERRUPTED)?;
        read_line_from_reader(&mut stdin.lock())?
    } else {
        let tty = tty_opener()?;
        wait_for_line(&tty, &INTERRUPTED)?;
        read_line_from_reader(&mut BufReader::new(tty))?
    };
    if line.is_empty() {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(line)
}

/// Prints a question and reads the answer. Tools run in parallel, so both happen under one
/// lock: the answer must belong to the question that the user sees last.
fn ask(prompt: &str, is_accepted: fn(&str) -> bool) -> std::io::Result<bool> {
    let _question = open_question();
    print_confirmation_prompt(prompt)?;
    let answer = read_answer(std::io::stdin().is_terminal(), || File::open("/dev/tty"));
    Ok(answer.is_ok_and(|line| is_accepted(&line)))
}

/// Held while a question waits for its answer.
static QUESTION: Mutex<()> = Mutex::new(());

fn open_question() -> MutexGuard<'static, ()> {
    QUESTION.lock().unwrap_or_else(|error| error.into_inner())
}

pub(crate) fn is_waiting_for_an_answer() -> bool {
    matches!(QUESTION.try_lock(), Err(TryLockError::WouldBlock))
}

pub(crate) fn read_terminal_line() -> std::io::Result<String> {
    read_terminal_line_with(std::io::stdin().is_terminal(), || File::open("/dev/tty"))
}

pub(crate) fn read_terminal_line_with<F>(
    stdin_is_terminal: bool,
    tty_opener: F,
) -> std::io::Result<String>
where
    F: FnOnce() -> std::io::Result<File>,
{
    let _question = open_question();
    read_answer(stdin_is_terminal, tty_opener)
}

fn read_tty_line() -> std::io::Result<String> {
    read_terminal_line_with(false, || File::open("/dev/tty"))
}

pub fn read_tty_confirmation() -> bool {
    read_terminal_line()
        .map(|line| is_confirmation_accepted(&line))
        .unwrap_or(false)
}

pub fn prompt_tty_confirmation(prompt: &str) -> std::io::Result<bool> {
    ask(prompt, is_confirmation_accepted)
}

/// Strict confirmation that only accepts "yes".
/// Used for dangerous actions requiring explicit typed acknowledgement.
pub fn prompt_tty_yes_confirmation(prompt: &str) -> std::io::Result<bool> {
    ask(prompt, is_yes_confirmation_accepted)
}

pub fn prompt_tty_confirmation_default_yes(prompt: &str) -> std::io::Result<bool> {
    ask(prompt, is_default_yes_confirmation_accepted)
}

/// Like read_tty_confirmation but defaults to "No" when a read error occurs.
/// Useful for potentially dangerous defaults where we should not auto-approve.
pub fn read_tty_confirmation_default_yes() -> bool {
    read_terminal_line()
        .map(|line| is_default_yes_confirmation_accepted(&line))
        .unwrap_or(false)
}

/// Read confirmation from /dev/tty directly, avoiding stdin conflicts
/// with child processes that inherit stdin. Returns true if user presses
/// Enter or 'y'; false on 'n'/'no' or read failure.
pub fn read_tty_confirmation_safe() -> bool {
    read_tty_line()
        .map(|line| is_default_yes_confirmation_accepted(&line))
        .unwrap_or(false)
}

fn handle_user_input_event(line: &mut String, event: crossterm::event::Event) -> UserInputProgress {
    use crossterm::event::{Event, KeyCode, KeyEventKind};

    match event {
        Event::Key(key) if key.kind == KeyEventKind::Press => match key.code {
            KeyCode::Enter => {
                let trimmed = line.trim().to_string();
                UserInputProgress::Submit((!trimmed.is_empty()).then_some(trimmed))
            }
            KeyCode::Char(c) => {
                line.push(c);
                UserInputProgress::Continue
            }
            KeyCode::Backspace => {
                line.pop();
                UserInputProgress::Continue
            }
            _ => UserInputProgress::Continue,
        },
        _ => UserInputProgress::Continue,
    }
}

fn read_user_input_with_timeout_from(source: &mut impl TimedInputSource) -> Option<String> {
    let mut line = String::new();

    loop {
        match source.next_step(INPUT_POLL_SLICE) {
            TimedInputStep::Pending if !INTERRUPTED.load(Ordering::SeqCst) => {}
            TimedInputStep::Pending | TimedInputStep::Expired | TimedInputStep::Error => return None,
            TimedInputStep::Event(event) => match handle_user_input_event(&mut line, event) {
                UserInputProgress::Continue => {}
                UserInputProgress::Submit(result) => return result,
            },
        }
    }
}

/// Read a single line of user input with a timeout (in seconds).
/// Returns Some(trimmed_line) if input received and non-empty; otherwise None.
pub fn read_user_input_with_timeout(timeout_secs: u64) -> Option<String> {
    let mut source = CrosstermTimedInput::new(timeout_secs);
    read_user_input_with_timeout_from(&mut source)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
    use std::collections::VecDeque;

    struct FakeTimedInput {
        steps: VecDeque<TimedInputStep>,
    }

    impl FakeTimedInput {
        fn new(steps: Vec<TimedInputStep>) -> Self {
            Self {
                steps: steps.into(),
            }
        }
    }

    impl TimedInputSource for FakeTimedInput {
        fn next_step(&mut self, _max_wait: std::time::Duration) -> TimedInputStep {
            self.steps.pop_front().unwrap_or(TimedInputStep::Expired)
        }
    }

    fn key(code: KeyCode) -> Event {
        Event::Key(KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        })
    }

    #[cfg(unix)]
    #[test]
    fn ctrl_c_ends_a_question() {
        let terminal = crate::pty::create_pty().unwrap();
        let not_yet = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| wait_for_line(&terminal.slave, &not_yet));
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(!waiting.is_finished());
            not_yet.store(true, Ordering::SeqCst);
            let error = waiting.join().unwrap().unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::Interrupted);
        });

        rustix::io::write(&terminal.master, b"n\n").unwrap();
        wait_for_line(&terminal.slave, &AtomicBool::new(false)).unwrap();
    }

    #[test]
    fn the_end_of_the_input_is_no_answer() {
        let empty = tempfile::tempfile().unwrap();
        let error = read_answer(false, || Ok(empty)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn confirmation_accepts_short_and_long_yes() {
        assert!(is_confirmation_accepted("y"));
        assert!(is_confirmation_accepted(" YES "));
        assert!(!is_confirmation_accepted("no"));
    }

    #[test]
    fn strict_yes_confirmation_only_accepts_yes() {
        assert!(is_yes_confirmation_accepted("yes"));
        assert!(!is_yes_confirmation_accepted("y"));
        assert!(!is_yes_confirmation_accepted("no"));
    }

    #[test]
    fn default_yes_confirmation_only_rejects_no_values() {
        assert!(is_default_yes_confirmation_accepted(""));
        assert!(is_default_yes_confirmation_accepted("y"));
        assert!(!is_default_yes_confirmation_accepted("n"));
        assert!(!is_default_yes_confirmation_accepted("NO"));
    }

    #[test]
    fn read_user_input_with_timeout_collects_chars_and_backspace() {
        let mut input = FakeTimedInput::new(vec![
            TimedInputStep::Event(key(KeyCode::Char('h'))),
            TimedInputStep::Event(key(KeyCode::Char('i'))),
            TimedInputStep::Event(key(KeyCode::Backspace)),
            TimedInputStep::Event(key(KeyCode::Char('o'))),
            TimedInputStep::Event(key(KeyCode::Enter)),
        ]);

        assert_eq!(
            read_user_input_with_timeout_from(&mut input).as_deref(),
            Some("ho")
        );
    }

    #[test]
    fn read_user_input_with_timeout_ignores_non_press_and_resize_events() {
        let mut input = FakeTimedInput::new(vec![
            TimedInputStep::Event(Event::Resize(80, 24)),
            TimedInputStep::Event(Event::Key(KeyEvent {
                code: KeyCode::Char('x'),
                modifiers: KeyModifiers::NONE,
                kind: KeyEventKind::Release,
                state: KeyEventState::NONE,
            })),
            TimedInputStep::Event(key(KeyCode::Char('y'))),
            TimedInputStep::Event(key(KeyCode::Enter)),
        ]);

        assert_eq!(
            read_user_input_with_timeout_from(&mut input).as_deref(),
            Some("y")
        );
    }

    #[test]
    fn read_user_input_with_timeout_returns_none_for_empty_submit() {
        let mut input =
            FakeTimedInput::new(vec![TimedInputStep::Event(key(KeyCode::Enter))]);

        assert_eq!(read_user_input_with_timeout_from(&mut input), None);
    }

    #[test]
    fn read_user_input_with_timeout_returns_none_when_time_expires() {
        let mut input = FakeTimedInput::new(vec![TimedInputStep::Pending, TimedInputStep::Expired]);

        assert_eq!(read_user_input_with_timeout_from(&mut input), None);
    }
}
