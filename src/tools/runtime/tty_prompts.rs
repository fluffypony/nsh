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
    line.trim().is_empty() || is_confirmation_accepted(line)
}

fn read_line_from_reader<R: std::io::BufRead>(reader: &mut R) -> std::io::Result<String> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    Ok(line)
}

/// Set by Ctrl-C in a query. There it does not end nsh by itself.
pub(crate) static INTERRUPTED: LazyLock<Arc<AtomicBool>> = LazyLock::new(Arc::default);

/// Set when a program uses nsh. A question on the terminal would wait for ever.
pub(crate) static UNATTENDED: AtomicBool = AtomicBool::new(false);

pub(crate) fn ensure_somebody_can_answer() -> std::io::Result<()> {
    if UNATTENDED.load(Ordering::SeqCst) {
        return Err(std::io::Error::other(
            "this needs an answer from the user, but nobody can answer here",
        ));
    }
    Ok(())
}

/// What was typed before a question is not an answer to it.
#[cfg(unix)]
fn discard_typed_ahead(tty: &impl std::os::fd::AsRawFd) {
    // SAFETY: takes a descriptor only, and has no effect on one that is not a terminal.
    unsafe { libc::tcflush(tty.as_raw_fd(), libc::TCIFLUSH) };
}

#[cfg(not(unix))]
fn discard_typed_ahead<T>(_tty: &T) {}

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

/// Prints a question and reads the answer. An end of the input is an error, because an empty
/// line can mean yes.
fn read_answer(
    prompt: &str,
    stdin_is_terminal: bool,
    tty_opener: impl FnOnce() -> std::io::Result<File>,
) -> std::io::Result<String> {
    use std::io::Write;

    let print_prompt = || {
        eprint!("{prompt}");
        std::io::stderr().flush()
    };
    let line = if stdin_is_terminal {
        let stdin = std::io::stdin();
        discard_typed_ahead(&stdin);
        print_prompt()?;
        wait_for_line(&stdin, &INTERRUPTED)?;
        read_line_from_reader(&mut stdin.lock())?
    } else {
        let tty = tty_opener()?;
        discard_typed_ahead(&tty);
        print_prompt()?;
        wait_for_line(&tty, &INTERRUPTED)?;
        read_line_from_reader(&mut BufReader::new(tty))?
    };
    if line.is_empty() {
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok(line)
}

/// Tools run in parallel, so a question and its answer are under one lock: the answer must
/// belong to the question that the user sees last.
fn ask(prompt: &str, is_accepted: fn(&str) -> bool) -> std::io::Result<bool> {
    let stdin_is_terminal = std::io::stdin().is_terminal();
    ensure_somebody_can_answer()?;
    let _question = open_question();
    let answer = read_answer(prompt, stdin_is_terminal, || File::open("/dev/tty"));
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

pub(crate) fn read_terminal_line_with<F>(
    prompt: &str,
    stdin_is_terminal: bool,
    tty_opener: F,
) -> std::io::Result<String>
where
    F: FnOnce() -> std::io::Result<File>,
{
    ensure_somebody_can_answer()?;
    let _question = open_question();
    read_answer(prompt, stdin_is_terminal, tty_opener)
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
    ensure_somebody_can_answer().ok()?;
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
        let error = read_answer("", false, || Ok(empty)).unwrap_err();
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
    fn default_yes_confirmation_accepts_only_enter_and_yes() {
        for yes in ["", "\n", "y\n", " YES "] {
            assert!(is_default_yes_confirmation_accepted(yes), "{yes:?}");
        }
        for no in ["n", "NO", "nope", "stop", "q", "\x1b\n", "ls -la"] {
            assert!(!is_default_yes_confirmation_accepted(no), "{no:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_line_from_before_the_question_is_not_the_answer() {
        let terminal = crate::pty::create_pty().unwrap();
        // The user typed the next command while the model was thinking.
        rustix::io::write(&terminal.master, b"\nmake\n").unwrap();
        std::thread::scope(|scope| {
            let answer = scope.spawn(|| read_answer("", false, || Ok(terminal.slave.into())));
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(!answer.is_finished());
            rustix::io::write(&terminal.master, b"yes\n").unwrap();
            assert_eq!(answer.join().unwrap().unwrap(), "yes\n");
        });
    }

    #[test]
    #[serial_test::serial]
    fn nobody_is_asked_when_a_program_uses_nsh() {
        UNATTENDED.store(true, Ordering::SeqCst);
        let answers = [
            prompt_tty_confirmation("?"),
            prompt_tty_confirmation_default_yes("?"),
            prompt_tty_yes_confirmation("?"),
        ];
        let line = read_terminal_line_with("?", false, || panic!("opened the terminal"));
        let timed = read_user_input_with_timeout(60);
        UNATTENDED.store(false, Ordering::SeqCst);

        for answer in answers {
            assert!(
                answer
                    .unwrap_err()
                    .to_string()
                    .contains("nobody can answer")
            );
        }
        assert!(line.is_err() && timed.is_none());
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
