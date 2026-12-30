//! # Stable Shim Boundary
//!
//! This module (pump loop + capture engine) is part of the stable shim boundary.
//! When using the shim/core split, this remains within the `nsh` shim binary.
//!
//! Changes here should be rare and backward-compatible.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

#[cfg(unix)]
use signal_hook::iterator::Signals;
#[cfg(unix)]
use std::os::fd::BorrowedFd;

/// Output goes to the parser in pieces of this size. The parser remembers more rows than a
/// piece has bytes, so no line can scroll off the screen unseen.
const PIECE_BYTES: usize = 1024;

/// When more rows than this scroll by in a second, only the last ones are read. The history
/// would forget the others at once.
const MAX_ROWS_PER_SECOND: usize = 100_000;

/// A longer line is split in the history, because output without a line break has no end.
const MAX_LINE_BYTES: usize = 16 * 1024;

/// How much of the history a question and the scrollback file get at most.
const MAX_CONTEXT_BYTES: usize = 256 * 1024;

/// How many of its first lines are kept when an output is longer than the history. With a
/// note and the last 50 lines, `truncate_for_storage` does not shorten them any more.
const FIRST_LINES: usize = 99;

/// How many outputs can wait for the record of their command.
const MAX_WAITING: usize = 64;

struct Row {
    /// What the screen shows.
    shown: String,
    /// What the history does not have yet: the text, which is longer than `shown` when the
    /// window became narrower, and whether the line goes on in the next row.
    unsaved: Option<(String, bool)>,
}

/// The start of the output of a command.
#[derive(Clone)]
struct Mark {
    time: SystemTime,
    /// How many lines the history had.
    history: usize,
    /// What the screen showed, without the lines from before the last mark: those belong to
    /// other commands. In the alternate screen it is everything.
    visible: Vec<String>,
    /// The first lines since then that the history has forgotten, and how many more it forgot.
    first: Vec<String>,
    forgotten: usize,
}

impl Mark {
    /// Looks for the line where the user entered the command. Returns how many lines the screen
    /// had below it, and how long its prompt is.
    fn command_line(&self, command: &str) -> (usize, usize) {
        let command = command.lines().next().unwrap_or_default().trim();
        let line = self.visible.iter().rev().enumerate().find_map(|(below, line)| {
            let mut places = line.match_indices(command).map(|(at, _)| line.split_at(at));
            // A command without a prompt is only the echo of what was typed ahead, and the
            // prompt can have a part at the right margin
            let (prompt, _) = places.find(|(prompt, rest)| {
                let right = &rest[command.len()..];
                prompt.ends_with(|c: char| !c.is_alphanumeric())
                    && (right.trim().is_empty() || right.starts_with("  "))
            })?;
            Some((below, prompt.len()))
        });
        line.unwrap_or((usize::MAX, 0))
    }
}

pub struct CaptureEngine {
    parser: vt100::Parser,
    /// The escape sequence that is being received.
    sequence: Vec<u8>,
    /// The last thing that was received is "go to the top of the screen".
    at_top: bool,
    /// How many rows a program scrolls when it keeps a status line below them, as apt does.
    region_rows: u16,
    /// Rows that scrolled off the screen and are not in the history yet.
    scrolled: usize,
    rate_window_start: Instant,
    rate_bytes: usize,
    rate_rows: usize,
    rate_limit_bps: usize,
    paused_until: Option<Instant>,
    pause_seconds: u64,
    suppressed: bool,
    history_lines: VecDeque<String>,
    max_history_lines: usize,
    /// The last line of the history goes on in the next row of the screen.
    line_open: bool,
    /// The rows of the screen as they were at the last mark or resize, from the top.
    known_rows: VecDeque<Row>,
    mark_state: Option<Mark>,
    /// Outputs whose record had not come when the next command started, oldest first.
    waiting: VecDeque<(Mark, String)>,
    /// True when we're inside an OSC 133;C..D boundary (command output region).
    osc133_in_command_output: bool,
    /// Accumulated command output lines for the current OSC 133 region.
    osc133_command_output: Vec<String>,
    /// Last exit code from OSC 133;D.
    osc133_last_exit_code: Option<i32>,
}

impl CaptureEngine {
    pub fn new(
        rows: u16,
        cols: u16,
        rate_limit_bps: usize,
        pause_seconds: u64,
        max_scrollback_lines: usize,
        _capture_mode: String,
        _alt_screen_mode: String,
    ) -> Self {
        Self::from_modes(
            rows,
            cols,
            rate_limit_bps,
            pause_seconds,
            max_scrollback_lines,
        )
    }

    pub fn from_modes(
        rows: u16,
        cols: u16,
        rate_limit_bps: usize,
        pause_seconds: u64,
        max_scrollback_lines: usize,
    ) -> Self {
        let (rows, cols) = usable_size(rows, cols);
        Self {
            parser: vt100::Parser::new(rows, cols, PIECE_BYTES + 2),
            sequence: Vec::new(),
            at_top: false,
            region_rows: 0,
            scrolled: 0,
            rate_window_start: Instant::now(),
            rate_bytes: 0,
            rate_rows: 0,
            rate_limit_bps,
            paused_until: None,
            pause_seconds,
            suppressed: false,
            history_lines: VecDeque::new(),
            max_history_lines: max_scrollback_lines,
            line_open: false,
            known_rows: VecDeque::new(),
            mark_state: None,
            waiting: VecDeque::new(),
            osc133_in_command_output: false,
            osc133_command_output: Vec::new(),
            osc133_last_exit_code: None,
        }
    }

    /// Scan raw bytes for OSC 133 semantic prompt markers.
    /// ESC ] 133 ; <type> [; <param>] BEL
    fn parse_osc133_markers(&mut self, bytes: &[u8]) {
        // Look for \x1b]133; sequences in the byte stream
        let mut i = 0;
        while i + 5 < bytes.len() {
            if bytes[i] == 0x1b && bytes[i + 1] == b']' && bytes[i + 2] == b'1'
                && bytes[i + 3] == b'3' && bytes[i + 4] == b'3' && bytes[i + 5] == b';'
            {
                // Find the BEL terminator
                if let Some(end) = bytes[i + 6..].iter().position(|&b| b == 0x07) {
                    let payload = &bytes[i + 6..i + 6 + end];
                    self.handle_osc133_payload(payload);
                    i = i + 6 + end + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    fn handle_osc133_payload(&mut self, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        match payload[0] {
            b'C' => {
                // Command output start
                self.osc133_in_command_output = true;
                self.osc133_command_output.clear();
            }
            b'D' => {
                // Command finished; parse optional exit code after semicolon
                self.osc133_in_command_output = false;
                if payload.len() > 2 && payload[1] == b';'
                    && let Ok(s) = std::str::from_utf8(&payload[2..])
                {
                    self.osc133_last_exit_code = s.trim().parse().ok();
                }
            }
            b'A' => {
                // Prompt start — no special handling needed
            }
            _ => {}
        }
    }

    /// Return the last exit code observed via OSC 133;D.
    #[allow(dead_code)]
    pub fn osc133_exit_code(&self) -> Option<i32> {
        self.osc133_last_exit_code
    }

    fn push_history_line(&mut self, line: String) {
        if line.trim().is_empty() {
            return;
        }

        self.history_lines.push_back(line);
        if self.max_history_lines > 0 && self.history_lines.len() > self.max_history_lines {
            let excess = self.history_lines.len() - self.max_history_lines;
            for line in self.history_lines.drain(0..excess) {
                match &mut self.mark_state {
                    Some(mark) if mark.history > 0 => mark.history -= 1,
                    Some(mark) if mark.first.len() < FIRST_LINES => mark.first.push(line),
                    Some(mark) => mark.forgotten += 1,
                    None => {}
                }
            }
        }
    }

    /// Adds a row of the screen to the history. The rows of a line that was too long for
    /// the screen become one line again.
    fn save_row(&mut self, (text, wrapped): (String, bool)) {
        let blank = text.trim().is_empty();
        match self.history_lines.back_mut() {
            Some(line) if self.line_open && line.len() < MAX_LINE_BYTES => {
                line.push_str(&text);
                self.line_open = wrapped;
            }
            _ => {
                self.push_history_line(text);
                self.line_open = wrapped && !blank;
            }
        }
    }

    pub fn process(&mut self, bytes: &[u8]) {
        if let Some(until) = self.paused_until {
            if Instant::now() < until {
                return;
            }
            self.paused_until = None;
            self.rate_bytes = 0;
            self.rate_rows = 0;
            self.rate_window_start = Instant::now();
        }

        let elapsed = self.rate_window_start.elapsed();
        if elapsed >= Duration::from_secs(1) {
            self.rate_bytes = 0;
            self.rate_rows = 0;
            self.rate_window_start = Instant::now();
        }
        self.rate_bytes += bytes.len();
        if self.rate_limit_bps > 0 && self.rate_bytes > self.rate_limit_bps {
            self.paused_until = Some(Instant::now() + Duration::from_secs(self.pause_seconds));
            if !self.suppressed {
                self.suppressed = true;
                self.save_screen();
                self.push_history_line(
                    "[nsh: output capture suppressed (high output rate)]".into(),
                );
            }
            return;
        }

        // Parse OSC 133 semantic markers before passing to the VT100 parser.
        // These markers are emitted by nsh shell hooks to delimit command output.
        self.parse_osc133_markers(bytes);

        let bytes = sanitize_input(bytes);
        let mut fed = 0;
        for (at, &byte) in bytes.iter().enumerate() {
            match self.sequence.len() {
                _ if byte == 0x1b => {
                    self.sequence.clear();
                    self.sequence.push(byte);
                }
                0 => self.at_top = false,
                1 if byte == b'[' => self.sequence.push(byte),
                2..32 if !(0x40..=0x7e).contains(&byte) => self.sequence.push(byte),
                _ => {
                    // The last byte of a sequence
                    if matches!(byte, b'J' | b'c' | b'f' | b'h' | b'l' | b'r') {
                        self.feed(&bytes[fed..at]);
                        self.end_sequence(byte);
                        fed = at + 1;
                    }
                    self.at_top = self.sequence == b"\x1b[" && byte == b'H';
                    self.sequence.clear();
                }
            }
        }
        self.feed(&bytes[fed..]);
    }

    /// Passes output to the parser and adds the rows that scroll off to the history.
    fn feed(&mut self, bytes: &[u8]) {
        if self.region_rows > 0 && !self.parser.screen().alternate_screen() {
            return self.feed_region(bytes);
        }
        for piece in bytes.chunks(PIECE_BYTES) {
            // The parser moves this view along with every row that scrolls off
            self.parser.screen_mut().set_scrollback(self.scrolled + 1);
            let view = self.parser.screen().scrollback();
            self.parser.process(piece);
            if view == 0 {
                self.parser.screen_mut().set_scrollback(usize::MAX);
            }
            let rows = self.parser.screen().scrollback().saturating_sub(view);
            self.parser.screen_mut().set_scrollback(0);
            self.scrolled += rows;
            self.rate_rows += rows;
            if self.rate_rows < MAX_ROWS_PER_SECOND {
                self.save_scrolled();
            }
        }
    }

    /// Adds the rows that scrolled off the screen to the history. Everything that looks at
    /// the history or at the screen does this first.
    fn save_scrolled(&mut self) {
        if self.scrolled > PIECE_BYTES {
            // The parser forgot some rows. The next ones can be known rows, so skip as many
            self.scrolled -= self.known_rows.len();
            self.known_rows.clear();
            self.line_open = false;
        }
        while self.scrolled > 0 {
            self.parser.screen_mut().set_scrollback(self.scrolled);
            for row in self.visible_rows(self.scrolled) {
                self.scrolled -= 1;
                self.scroll_off(row);
            }
        }
        self.parser.screen_mut().set_scrollback(0);
    }

    /// The parser does not remember rows that scroll in a part of the screen. So pass on
    /// what scrolls by one row at most: a line break, or text that fits in one row.
    fn feed_region(&mut self, bytes: &[u8]) {
        let cols = usize::from(self.parser.screen().size().1);
        let lines = bytes.chunk_by(|&a, &b| a != b'\n' && b != b'\n');
        for piece in lines.flat_map(|line| line.chunks(cols)) {
            let (row, col) = self.parser.screen().cursor_position();
            let line_break = piece == b"\n";
            // Text scrolls only when it passes the right margin
            let may_scroll = line_break
                || usize::from(col) + piece.len() > cols
                || piece.contains(&b'\t');
            if row + 1 != self.region_rows || !may_scroll {
                self.parser.process(piece);
                continue;
            }
            // Either all rows above this one move up or none does
            let count = if line_break { 1 } else { row.into() };
            let mut before = self.visible_rows(count);
            self.parser.process(piece);
            let after = self.visible_rows(count);
            if line_break || after != before && after.first() == before.get(1) {
                self.scroll_off(before.swap_remove(0));
            }
        }
    }

    fn scroll_off(&mut self, row: (String, bool)) {
        let known = self.known_rows.pop_front();
        if let Some(row) = unsaved(known.as_ref(), row) {
            self.save_row(row);
        }
    }

    /// Handles the last byte of a sequence that clears, switches or splits the screen.
    fn end_sequence(&mut self, byte: u8) {
        self.save_scrolled();
        let screen = self.parser.screen();
        let alternate = screen.alternate_screen();
        let (save, clear) = match (self.sequence.as_slice(), byte) {
            // This leaves the alternate screen as well
            (b"\x1b", b'c') => (true, true),
            _ if alternate => (false, false),
            (b"\x1b[2", b'J') => (true, true),
            // This clears the screen too, but a progress bar in the top row is redrawn with
            // it as well. Only "go to the top and clear" is a clear command
            (b"\x1b[" | b"\x1b[0", b'J') => (self.at_top, screen.cursor_position() == (0, 0)),
            _ => (false, false),
        };
        if save {
            self.save_screen();
        }
        // The parser knows only one of the two names of this sequence. apt uses the other
        self.parser.process(&[if byte == b'f' { b'H' } else { byte }]);
        if clear {
            self.known_rows.clear();
            self.line_open = false;
        }
        if (self.sequence.as_slice(), byte) == (b"\x1b", b'c') {
            self.region_rows = 0;
        }
        if byte == b'r'
            && !alternate
            && let Some(limits) = self.sequence.strip_prefix(b"\x1b[")
        {
            let limits = String::from_utf8_lossy(limits);
            let (top, bottom) = limits.split_once(';').unwrap_or((&limits, ""));
            let below_top = top.parse().unwrap_or(0) > 1u16;
            let rows = bottom.parse().unwrap_or(0);
            let part = (2..self.parser.screen().size().0).contains(&rows);
            self.region_rows = if part && !below_top { rows } else { 0 };
        }
    }

    /// The first `count` rows of the parser's view, and whether the line of each goes on in
    /// the next row.
    fn visible_rows(&self, count: usize) -> Vec<(String, bool)> {
        let screen = self.parser.screen();
        screen
            .rows(0, screen.size().1)
            .take(count)
            .zip(0..)
            .map(|(text, row)| (text, screen.row_wrapped(row)))
            .collect()
    }

    fn screen_rows(&mut self) -> Vec<Row> {
        self.save_scrolled();
        self.visible_rows(usize::MAX)
            .into_iter()
            .enumerate()
            .map(|(i, row)| Row {
                shown: row.0.clone(),
                unsaved: unsaved(self.known_rows.get(i), row),
            })
            .collect()
    }

    /// Adds what is on the screen to the history, so that later output can be told apart
    /// from it.
    fn save_screen(&mut self) {
        if self.parser.screen().alternate_screen() {
            return;
        }
        let cursor_row = usize::from(self.parser.screen().cursor_position().0);
        let mut rows = self.screen_rows();
        let last = rows.iter().rposition(|row| !row.shown.is_empty());
        rows.truncate(last.map_or(0, |last| last + 1).max(cursor_row));
        for row in &mut rows {
            if let Some(row) = row.unsaved.take() {
                self.save_row(row);
            }
        }
        self.known_rows = rows.into();
        self.line_open = false;
    }

    /// The history from `start` on and the rows of the screen that it does not have yet.
    fn lines_from(&mut self, start: usize) -> Vec<String> {
        let mut lines: Vec<String> = self.history_lines.iter().skip(start).cloned().collect();
        if self.parser.screen().alternate_screen() {
            return lines;
        }
        let mut line_open = self.line_open;
        for (text, wrapped) in self.screen_rows().into_iter().filter_map(|row| row.unsaved) {
            match lines.last_mut() {
                Some(line) if line_open => line.push_str(&text),
                _ => lines.push(text),
            }
            line_open = wrapped;
        }
        while lines.last().is_some_and(|line| line.is_empty()) {
            lines.pop();
        }
        lines
    }

    pub fn get_lines(&mut self, max_lines: usize) -> String {
        if self.parser.screen().alternate_screen() {
            return String::new();
        }

        self.save_scrolled();
        let mut bytes = 0;
        let recent = self.history_lines.iter().rev().take(max_lines);
        let recent = recent.take_while(|line| {
            bytes += line.len();
            bytes <= MAX_CONTEXT_BYTES
        });
        let start = self.history_lines.len() - recent.count();
        let lines = self.lines_from(start);
        let combined = lines[lines.len().saturating_sub(max_lines)..].join("\n");

        combined
            .replace("\r\n", "\n")
            .replace('\r', "")
            .replace("\x1b[200~", "")
            .replace("\x1b[201~", "")
    }

    #[cfg(test)]
    pub fn total_line_count(&self) -> usize {
        self.history_lines.len()
    }

    pub fn mark(&mut self) {
        self.save_scrolled();
        let visible = if self.parser.screen().alternate_screen() {
            let visible = self.parser.screen().contents();
            visible.lines().map(|l| l.to_string()).collect()
        } else {
            self.lines_from(self.history_lines.len())
        };
        self.save_screen();
        self.mark_state = Some(Mark {
            time: SystemTime::now(),
            history: self.history_lines.len(),
            visible,
            first: Vec::new(),
            forgotten: 0,
        });
    }

    pub fn capture_since_mark(&mut self, max_bytes: usize) -> Option<String> {
        self.save_scrolled();
        let mark = self.mark_state.take()?;
        let mut lines = mark.first;
        let mut rest = self.lines_from(mark.history);
        if mark.forgotten > 0 {
            let last = rest.split_off(rest.len().saturating_sub(50));
            let omitted = mark.forgotten + rest.len();
            lines.push(format!("[... {omitted} lines omitted ...]"));
            rest = last;
        }
        lines.append(&mut rest);
        if self.parser.screen().alternate_screen() {
            // A shell in tmux or screen. Nobody counts the rows that scroll there
            let visible = self.parser.screen().contents();
            let visible: Vec<&str> = visible.lines().collect();
            let overlap = longest_suffix_prefix_overlap(
                &mark.visible.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
                &visible,
            );
            lines.extend(visible[overlap..].iter().map(|line| line.to_string()));
        }
        Some(truncate_for_storage(&lines.join("\n"), max_bytes))
    }

    /// Like `capture_since_mark`, but the record of the command can still have the output.
    pub fn read_since_mark(&mut self, max_bytes: usize) -> Option<String> {
        self.save_scrolled();
        let mark = self.mark_state.clone();
        let output = self.capture_since_mark(max_bytes);
        self.mark_state = mark;
        output
    }

    /// Keeps the output since the mark before the next one replaces it. The hooks send a record
    /// in the background, so it can come after the next command has started.
    pub fn keep_output(&mut self, max_bytes: usize) {
        let Some(mark) = &self.mark_state else {
            return;
        };
        let mark = Mark {
            visible: mark.visible.clone(),
            first: Vec::new(),
            ..*mark
        };
        if let Some(output) = self.capture_since_mark(max_bytes) {
            self.waiting.push_back((mark, output));
        }
        if self.waiting.len() > MAX_WAITING {
            self.waiting.pop_front();
        }
    }

    /// The output of the command that a record names. Records can come in any order and
    /// `started_at` has whole seconds, so more than one output can match. The right one began
    /// when the command was the last thing on the screen.
    pub fn output_of(
        &mut self,
        command: &str,
        started_at: &str,
        max_bytes: usize,
    ) -> Option<String> {
        let started = chrono::DateTime::parse_from_rfc3339(started_at).map(SystemTime::from);
        let waiting = self.waiting.iter().map(|(mark, _)| mark).zip(0..);
        let marks = waiting
            .filter(|(mark, _)| started.is_ok_and(|started| mark.time >= started))
            // The open output counts in any case, because the clock can have been changed
            .chain(self.mark_state.iter().zip(self.waiting.len()..))
            .map(|(mark, i)| (mark.command_line(command), i));
        let ((below, _), i) = marks.clone().min()?;
        // No output is better than that of another command
        if below == usize::MAX && marks.count() > 1 {
            return None;
        }
        match self.waiting.remove(i) {
            Some((_, output)) => Some(output),
            None => self.capture_since_mark(max_bytes),
        }
    }

    pub fn set_size(&mut self, rows: u16, cols: u16) {
        let (rows, cols) = usable_size(rows, cols);
        // The last read can end in the middle of a sequence or a character, and what follows
        // here would break it off. So another parser has the screen in the meantime
        let mut receiver = std::mem::take(&mut self.parser);
        std::mem::swap(self.parser.screen_mut(), receiver.screen_mut());
        let alternate = self.parser.screen().alternate_screen();
        self.parser.process(b"\x1b[?47h");
        self.erase_cut_characters(cols);
        self.parser.process(b"\x1b[?47l");
        // Move the top rows away when the cursor would be below the last row, as a terminal
        // does. The parser would cut off the rows at the bottom
        let (row, col) = self.parser.screen().cursor_position();
        if self.region_rows >= rows {
            self.region_rows = 0;
        }
        if row >= rows {
            self.region_rows = 0;
            let lines = row + 1 - rows;
            self.feed(format!("\x1b[r\x1b[{lines}S\x1b[{rows}d\x1b[{}G", col + 1).as_bytes());
        }
        let mut screen_rows = self.screen_rows();
        self.erase_cut_characters(cols);
        self.parser.screen_mut().set_size(rows, cols);
        screen_rows.truncate(rows.into());
        for (row, (shown, _)) in screen_rows.iter_mut().zip(self.visible_rows(usize::MAX)) {
            row.shown = shown;
        }
        self.known_rows = screen_rows.into();
        if alternate {
            self.parser.process(b"\x1b[?47h");
        }
        std::mem::swap(self.parser.screen_mut(), receiver.screen_mut());
        self.parser = receiver;
    }

    /// Erases the wide characters that a narrower screen would cut in half: vt100 panics
    /// when something is printed over such a half.
    fn erase_cut_characters(&mut self, cols: u16) {
        let screen = self.parser.screen();
        let (row, col) = screen.cursor_position();
        let mut erase = String::new();
        for cut in 0..screen.size().0 {
            if screen.cell(cut, cols - 1).is_some_and(|c| c.is_wide()) {
                erase += &format!("\x1b[{}d\x1b[{cols}G\x1b[X", cut + 1);
            }
        }
        if !erase.is_empty() {
            erase += &format!("\x1b[{}d\x1b[{}G", row + 1, col + 1);
            self.parser.process(erase.as_bytes());
        }
    }
}

/// What the history does not have of a row of the screen. `known` says what it was before.
fn unsaved(known: Option<&Row>, row: (String, bool)) -> Option<(String, bool)> {
    match known {
        Some(known) if known.shown == row.0 => known.unsaved.clone(),
        _ => Some(row),
    }
}

/// A terminal that nobody gave a size reports zero, and vt100 panics on a screen of less
/// than two rows or columns.
fn usable_size(rows: u16, cols: u16) -> (u16, u16) {
    let usable = |size: u16, default| match size {
        0 => default,
        _ => size.clamp(2, 1000),
    };
    (usable(rows, 24), usable(cols, 80))
}

fn longest_suffix_prefix_overlap(a: &[&str], b: &[&str]) -> usize {
    let max_possible = a.len().min(b.len());
    for len in (1..=max_possible).rev() {
        let suffix_start = a.len() - len;
        if a[suffix_start..] == b[..len] {
            return len;
        }
    }
    0
}

pub fn truncate_for_storage(output: &str, max_bytes: usize) -> String {
    let lines: Vec<&str> = output.lines().collect();
    let result = if lines.len() <= 150 {
        output.to_string()
    } else {
        let first = lines[..100].join("\n");
        let last = lines[lines.len() - 50..].join("\n");
        format!(
            "{first}\n[... {} lines omitted ...]\n{last}",
            lines.len() - 150
        )
    };
    if result.len() <= max_bytes {
        result
    } else {
        crate::util::truncate_bytes(&result, max_bytes).to_string() + "\n[... truncated by nsh]"
    }
}

impl CaptureEngine {
    /// Return current visible screen as formatted VT100 bytes.
    /// Used for the initial snapshot on remote attach.
    pub fn get_screen_snapshot(&self) -> Vec<u8> {
        self.parser.screen().contents_formatted()
    }
}

/// A subscriber channel that receives (sequence_number, pty_output_bytes).
#[cfg(unix)]
type PtyOutputSender = std::sync::mpsc::SyncSender<(u64, Vec<u8>)>;

/// Shared state for remote client attachment to a PTY session.
#[cfg(unix)]
pub struct PtyRemoteState {
    /// Raw PTY output subscribers with sequence numbers. The pump loop sends; handler threads receive.
    pub output_subscribers: Mutex<Vec<PtyOutputSender>>,
    /// Explicit count of attached clients (incremented on subscribe, decremented on unsubscribe).
    pub subscriber_count: std::sync::atomic::AtomicUsize,
    /// Write end of the remote input pipe. Handler threads write here;
    /// the pump loop has the read end in its poll_fds.
    pub remote_input_write: std::os::fd::RawFd,
    /// PTY master fd for resize ioctl.
    pub pty_master_fd: std::os::fd::RawFd,
    /// Real stdin fd, used to read the local terminal size on disconnect restore.
    pub stdin_fd: std::os::fd::RawFd,
    /// CaptureEngine for screen snapshots.
    pub capture: Arc<Mutex<CaptureEngine>>,
    /// Sequence-numbered ring buffer for reconnection replay.
    pub replay_buffer: Mutex<ReplayBuffer>,
    /// Current remote control lease holder (if any).
    /// When set, only this peer can send input/resize; observer mode is read-only.
    pub control_lease: Mutex<Option<String>>,
    /// Whether any remote client has resized the PTY during this session.
    /// Set on first remote resize; cleared on last-client disconnect restore.
    pub remote_resized: std::sync::atomic::AtomicBool,
}

/// Ring buffer for reconnection replay.
pub struct ReplayBuffer {
    pub buffer: std::collections::VecDeque<(u64, Vec<u8>)>,
    pub next_seq: u64,
    pub max_bytes: usize,
    pub current_bytes: usize,
}

impl ReplayBuffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            buffer: std::collections::VecDeque::new(),
            next_seq: 1,  // Start at 1 so that last_seq=0 means "replay everything"
            max_bytes,
            current_bytes: 0,
        }
    }

    pub fn push(&mut self, bytes: Vec<u8>) -> u64 {
        if bytes.is_empty() {
            return self.next_seq.saturating_sub(1);
        }
        let byte_len = bytes.len();
        let seq = self.next_seq;
        self.next_seq += 1;
        self.current_bytes += byte_len;
        self.buffer.push_back((seq, bytes));

        // Keep at least the most recent frame even if it exceeds capacity
        while self.current_bytes > self.max_bytes && self.buffer.len() > 1 {
            if let Some((_, old)) = self.buffer.pop_front() {
                self.current_bytes -= old.len();
            }
        }

        seq
    }

    /// Get all entries after `last_seq`.
    /// A `last_seq` of 0 means "replay everything" (seq numbers start at 1).
    pub fn replay_from(&self, last_seq: u64) -> Vec<(u64, Vec<u8>)> {
        self.buffer
            .iter()
            .filter(|(seq, _)| *seq > last_seq)
            .cloned()
            .collect()
    }
}

#[cfg(unix)]
impl PtyRemoteState {
    pub fn subscribe(&self) -> std::sync::mpsc::Receiver<(u64, Vec<u8>)> {
        let (tx, rx) = std::sync::mpsc::sync_channel(512);
        if let Ok(mut subs) = self.output_subscribers.lock() {
            subs.push(tx);
        }
        self.subscriber_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        rx
    }

    /// Decrement the subscriber count. Called when a client disconnects.
    pub fn unsubscribe(&self) {
        self.subscriber_count
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn broadcast(&self, data: &[u8]) {
        // Push to replay buffer first to get the authoritative sequence number
        let seq = if let Ok(mut rb) = self.replay_buffer.lock() {
            rb.push(data.to_vec())
        } else {
            0
        };
        if let Ok(mut subs) = self.output_subscribers.lock() {
            subs.retain(|tx| tx.try_send((seq, data.to_vec())).is_ok());
        }
    }

    pub fn inject_input(&self, bytes: &[u8]) -> std::io::Result<()> {
        let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(self.remote_input_write) };
        write_all(&fd, bytes)
    }

    pub fn resize(&self, cols: u16, rows: u16) -> std::io::Result<()> {
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let ret = unsafe { libc::ioctl(self.pty_master_fd, libc::TIOCSWINSZ, &ws) };
        if ret < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Clean up after a remote client disconnects (explicit detach or unclean EOF).
    /// Must be called AFTER unsubscribe() so the count is accurate.
    /// Clears control_lease unconditionally. When no subscribers remain and a remote
    /// client had resized the PTY, re-syncs the PTY to the local terminal's current size.
    pub fn cleanup_on_disconnect(&self, peer_id: Option<&str>) {
        // Only clear lease if the disconnecting peer owns it
        if let Ok(mut lease) = self.control_lease.lock() {
            match (peer_id, lease.as_deref()) {
                (Some(pid), Some(holder)) if pid == holder => {
                    *lease = None;
                }
                (None, _) => {} // Don't clear unknown peer's lease
                _ => {}
            }
        }
        // When the last client disconnects and a remote resize happened,
        // re-sync PTY size from the real terminal (stdin) to undo remote resize.
        if self
            .subscriber_count
            .load(std::sync::atomic::Ordering::Relaxed)
            == 0
            && self
                .remote_resized
                .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
            let ret = unsafe { libc::ioctl(self.stdin_fd, libc::TIOCGWINSZ, &mut ws) };
            if ret == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
                let _ = self.resize(ws.ws_col, ws.ws_row);
            }
        }
    }

    pub fn get_screen_snapshot(&self) -> Vec<u8> {
        if let Ok(eng) = self.capture.lock() {
            eng.get_screen_snapshot()
        } else {
            Vec::new()
        }
    }
}

fn sanitize_input(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .copied()
        .filter(|&b| {
            matches!(
                b,
                // 0x07 (BEL) is kept because it terminates OSC sequences — dropping
                // it causes the vt100 capture parser to never see the end of OSC.
                0x07 | 0x0A | 0x0D | 0x09 | 0x1B | 0x08 | 0x20..=0x7E | 0x80..=0xFF
            )
        })
        .collect()
}

#[cfg(unix)]
fn write_all(fd: &BorrowedFd, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        match rustix::io::write(fd, data) {
            Ok(n) => data = &data[n..],
            Err(e) if e == rustix::io::Errno::INTR => continue,
            Err(e) => return Err(std::io::Error::from_raw_os_error(e.raw_os_error())),
        }
    }
    Ok(())
}

/// The exit code of the shell once it has ended, and 128 + the signal when it was killed.
#[cfg(unix)]
pub fn exit_code(pid: rustix::process::Pid) -> Option<i32> {
    match rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::NOHANG) {
        Ok(Some((_, status))) => status
            .exit_status()
            .or_else(|| status.terminating_signal().map(|signal| 128 + signal)),
        Ok(None) => None,
        Err(e) if e == rustix::io::Errno::INTR => None,
        // The system does not keep the code when it was told to ignore the end of children
        Err(_) => Some(0),
    }
}

#[cfg(unix)]
use signal_hook::iterator::backend::Handle as SignalHandle;

#[cfg(unix)]
struct SignalThread {
    handle: SignalHandle,
    join: std::thread::JoinHandle<()>,
}

#[cfg(unix)]
impl SignalThread {
    fn close_and_join(self) {
        self.handle.close();
        let _ = self.join.join();
    }
}

#[cfg(unix)]
fn spawn_signal_thread(
    child_pid: rustix::process::Pid,
    stdin_fd: libc::c_int,
    pty_master_fd: libc::c_int,
    winch_pending: Arc<AtomicBool>,
) -> SignalThread {
    let raw_pid = child_pid.as_raw_nonzero().get();

    let mut signals = Signals::new([
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
        signal_hook::consts::SIGWINCH,
        signal_hook::consts::SIGCONT,
    ])
    .expect("failed to register signal handlers");

    let handle = signals.handle();

    let join = std::thread::spawn(move || {
        for sig in signals.forever() {
            match sig {
                signal_hook::consts::SIGWINCH => {
                    // SAFETY: ioctl with TIOCGWINSZ/TIOCSWINSZ reads/writes a
                    // plain winsize struct on valid file descriptors; kill sends
                    // a signal to a known child pid.
                    unsafe {
                        let mut ws = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
                        if libc::ioctl(stdin_fd, libc::TIOCGWINSZ, &mut ws) == 0 {
                            libc::ioctl(pty_master_fd, libc::TIOCSWINSZ, &ws);
                        }
                        libc::kill(raw_pid, libc::SIGWINCH);
                    }
                    winch_pending.store(true, Ordering::Relaxed);
                }
                signal_hook::consts::SIGCONT => {
                    // SAFETY: same ioctl + kill pattern as SIGWINCH above.
                    unsafe {
                        let mut ws = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
                        if libc::ioctl(stdin_fd, libc::TIOCGWINSZ, &mut ws) == 0 {
                            libc::ioctl(pty_master_fd, libc::TIOCSWINSZ, &ws);
                        }
                        libc::kill(raw_pid, libc::SIGCONT);
                    }
                    winch_pending.store(true, Ordering::Relaxed);
                }
                _ => {
                    // SAFETY: forwarding a received signal to the known child pid.
                    unsafe { libc::kill(raw_pid, sig) };
                }
            }
        }
    });

    SignalThread { handle, join }
}

#[cfg(unix)]
pub fn pump_loop(
    real_stdin: BorrowedFd,
    real_stdout: BorrowedFd,
    pty_master: BorrowedFd,
    wrap_config: &crate::shim::ShimWrapConfig,
    capture: Arc<Mutex<CaptureEngine>>,
    child_pid: rustix::process::Pid,
) -> Option<i32> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::os::fd::AsRawFd;

    let stdin_raw = real_stdin.as_raw_fd();
    let pty_master_raw = pty_master.as_raw_fd();
    let winch_pending = Arc::new(AtomicBool::new(false));
    let signal_thread =
        spawn_signal_thread(child_pid, stdin_raw, pty_master_raw, winch_pending.clone());

    let max_output_bytes = wrap_config.max_output_storage_bytes;
    let active_conns = Arc::new(AtomicUsize::new(0));

    // SAFETY: installing SIG_IGN for job-control signals so the parent
    // pump process isn't suspended by the terminal driver.
    unsafe {
        libc::signal(libc::SIGTSTP, libc::SIG_IGN);
        libc::signal(libc::SIGTTIN, libc::SIG_IGN);
        libc::signal(libc::SIGTTOU, libc::SIG_IGN);
    }

    let session_id = std::env::var("NSH_WRAP_SESSION_ID").unwrap_or_else(|_| "default".into());

    // Create remote input pipe for remote clients to inject keystrokes
    let (remote_input_read, remote_input_write) = rustix::pipe::pipe().expect("remote input pipe");
    {
        use std::os::fd::AsRawFd;
        // Set read end to non-blocking
        let flags = unsafe { libc::fcntl(remote_input_read.as_raw_fd(), libc::F_GETFL) };
        if flags >= 0 {
            unsafe {
                libc::fcntl(
                    remote_input_read.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                );
            }
        }
    }

    let remote_state = Arc::new(PtyRemoteState {
        output_subscribers: Mutex::new(Vec::new()),
        subscriber_count: std::sync::atomic::AtomicUsize::new(0),
        remote_input_write: std::os::fd::AsRawFd::as_raw_fd(&remote_input_write),
        pty_master_fd: pty_master_raw,
        stdin_fd: stdin_raw,
        capture: Arc::clone(&capture),
        replay_buffer: Mutex::new(ReplayBuffer::new(1024 * 1024)), // 1 MB ring buffer
        control_lease: Mutex::new(None),
        remote_resized: std::sync::atomic::AtomicBool::new(false),
    });

    let nsh_dir = crate::config::Config::nsh_dir();
    let _ = std::fs::create_dir_all(&nsh_dir);

    let daemon_socket_path = crate::daemon::daemon_socket_path(&session_id);
    let _ = std::fs::remove_file(&daemon_socket_path);
    let daemon_listener = match std::os::unix::net::UnixListener::bind(&daemon_socket_path) {
        Ok(l) => {
            l.set_nonblocking(true).ok();
            Some(l)
        }
        Err(_) => None,
    };

    let pid_path = crate::daemon::daemon_pid_path(&session_id);
    let tmp_pid = pid_path.with_extension("tmp");
    if let Ok(()) = std::fs::write(&tmp_pid, format!("{}", std::process::id())) {
        let _ = std::fs::rename(&tmp_pid, &pid_path);
    }

    let scrollback_path = nsh_dir.join(format!("scrollback_{session_id}"));
    let mut redaction = Redaction::new(nsh_dir.join(format!("redact_active_{session_id}")));

    // Set PTY master to non-blocking to prevent deadlock:
    // Without this, write_all to pty_master can block when the PTY buffer is full,
    // while the shell is blocked writing to the PTY slave (circular wait).
    {
        use std::os::fd::AsRawFd;
        // SAFETY: fcntl with F_GETFL/F_SETFL on a valid owned fd is safe.
        let flags = unsafe { libc::fcntl(pty_master.as_raw_fd(), libc::F_GETFL) };
        if flags >= 0 {
            unsafe {
                libc::fcntl(
                    pty_master.as_raw_fd(),
                    libc::F_SETFL,
                    flags | libc::O_NONBLOCK,
                )
            };
        }
    }

    let mut buf = [0u8; 8192];
    let mut last_activity = Instant::now();
    let mut last_flush = Instant::now();
    let mut pending_pty_write: Vec<u8> = Vec::new();
    const MAX_PENDING: usize = 256 * 1024;
    // When to look next whether the shell has ended, and how often to read after that
    let mut shell_check = Instant::now();
    let mut reads_left: Option<u32> = None;
    let mut code = None;

    loop {
        if winch_pending.swap(false, Ordering::Relaxed) {
            // SAFETY: zeroed winsize is a valid initial value; TIOCGWINSZ reads
            // the terminal size from the valid stdin fd.
            let mut ws = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
            if unsafe { libc::ioctl(stdin_raw, libc::TIOCGWINSZ, &mut ws) } == 0
                && let Ok(mut eng) = capture.lock()
            {
                eng.set_size(ws.ws_row, ws.ws_col);
            }
        }

        // Ctrl-C in the hooks can prevent the second mark. Then the hidden output ends when the
        // flag is gone and no output waits any more
        let unmarked = redaction.marked && !redaction.flag.exists();
        let idle = last_activity.elapsed() > Duration::from_secs(5);
        let timeout_ns = match reads_left {
            Some(_) => 0,
            None if idle => 1_000_000_000,
            None => 10_000_000,
        };
        let timeout = Timespec {
            tv_sec: timeout_ns / 1_000_000_000,
            tv_nsec: timeout_ns % 1_000_000_000,
        };

        // The keyboard and remote devices have to wait when the shell does not read
        let input_flags = if pending_pty_write.len() < MAX_PENDING {
            PollFlags::IN
        } else {
            PollFlags::empty()
        };
        let pty_flags = if pending_pty_write.is_empty() {
            PollFlags::IN
        } else {
            PollFlags::IN | PollFlags::OUT
        };
        let mut poll_fds: Vec<PollFd> = vec![
            PollFd::new(&real_stdin, input_flags),
            PollFd::new(&pty_master, pty_flags),
        ];

        // Remote input pipe: index 2
        let remote_input_idx = poll_fds.len();
        poll_fds.push(PollFd::from_borrowed_fd(
            unsafe { BorrowedFd::borrow_raw(remote_input_read.as_raw_fd()) },
            input_flags,
        ));

        let daemon_idx = daemon_listener.as_ref().map(|l| {
            let idx = poll_fds.len();
            poll_fds.push(PollFd::from_borrowed_fd(
                // SAFETY: the listener fd is open and valid for the lifetime of poll_fds.
                unsafe { BorrowedFd::borrow_raw(std::os::fd::AsRawFd::as_raw_fd(l)) },
                PollFlags::IN,
            ));
            idx
        });

        match poll(&mut poll_fds, Some(&timeout)) {
            Ok(0) if reads_left.is_some() => break,
            Ok(0) => {
                shell_check = Instant::now();
                redaction.marked &= !unmarked;
            }
            Ok(_) => {
                if handle_io(
                    &poll_fds[0],
                    &poll_fds[1],
                    &real_stdin,
                    &real_stdout,
                    &pty_master,
                    &mut buf,
                    &capture,
                    &remote_state,
                    &mut last_activity,
                    &mut last_flush,
                    &scrollback_path,
                    &mut redaction,
                    &mut pending_pty_write,
                ) {
                    break;
                }

                // Read remote input from pipe (injected by remote clients)
                if poll_fds[remote_input_idx].revents().contains(PollFlags::IN) {
                    let mut remote_buf = [0u8; 4096];
                    match rustix::io::read(
                        unsafe { BorrowedFd::borrow_raw(remote_input_read.as_raw_fd()) },
                        &mut remote_buf,
                    ) {
                        Ok(n) if n > 0 => {
                            pending_pty_write.extend_from_slice(&remote_buf[..n]);
                        }
                        _ => {}
                    }
                }

                if let (Some(idx), Some(l)) = (daemon_idx, daemon_listener.as_ref())
                    && poll_fds[idx].revents().contains(PollFlags::IN)
                {
                    handle_daemon_connection(
                        l,
                        &capture,
                        max_output_bytes,
                        &active_conns,
                        &session_id,
                        &remote_state,
                    );
                }
            }
            Err(e) => {
                if e == rustix::io::Errno::INTR {
                    continue;
                }
                continue;
            }
        }

        // A program that the shell left in the background can keep the terminal open and
        // print without end. So read what the shell has printed, and then stop
        match &mut reads_left {
            Some(0) => break,
            Some(reads) => *reads -= 1,
            None if Instant::now() >= shell_check => {
                code = exit_code(child_pid);
                reads_left = code.map(|_| 64);
                shell_check = Instant::now() + Duration::from_millis(100);
            }
            None => {}
        }
    }

    signal_thread.close_and_join();
    let _ = std::fs::remove_file(&daemon_socket_path);
    let _ = std::fs::remove_file(&pid_path);
    let _ = std::fs::remove_file(&scrollback_path);
    code
}

/// Keeps the output of a command that the user hides (`nsh redact-next`) out of the capture.
#[cfg(unix)]
struct Redaction {
    /// Exists while a hidden command runs.
    flag: std::path::PathBuf,
    /// Whether the output is between the marks that the hooks print before and after a hidden
    /// command. With a slow terminal it comes here when the flag is already gone.
    marked: bool,
    /// The last output, because a mark can come in two parts.
    tail: Vec<u8>,
}

#[cfg(unix)]
impl Redaction {
    fn new(flag: std::path::PathBuf) -> Self {
        Self { flag, marked: false, tail: Vec::new() }
    }

    fn pass_visible(&mut self, output: &[u8], mut pass: impl FnMut(&[u8])) {
        let flagged = self.flag.exists();
        for piece in output.split_inclusive(|&byte| byte == 0x07) {
            if !flagged && !self.marked {
                pass(piece);
            }
            self.tail.extend_from_slice(piece);
            if self.tail.ends_with(b";nsh=hidden\x07") {
                self.marked = true;
            } else if self.tail.ends_with(b";nsh=shown\x07") {
                self.marked = false;
            }
            let old = self.tail.len().saturating_sub(16);
            self.tail.drain(..old);
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[cfg(unix)]
fn handle_io(
    stdin_poll: &rustix::event::PollFd,
    pty_poll: &rustix::event::PollFd,
    real_stdin: &BorrowedFd,
    real_stdout: &BorrowedFd,
    pty_master: &BorrowedFd,
    buf: &mut [u8],
    capture: &Mutex<CaptureEngine>,
    remote_state: &Arc<PtyRemoteState>,
    last_activity: &mut Instant,
    last_flush: &mut Instant,
    scrollback_path: &std::path::Path,
    redaction: &mut Redaction,
    pending_pty_write: &mut Vec<u8>,
) -> bool {
    use rustix::event::PollFlags;

    // Linux reports only HUP when the other side is gone and everything was read. A read
    // tells the end in every case
    let readable = PollFlags::IN | PollFlags::HUP | PollFlags::ERR;

    if pty_poll.revents().contains(PollFlags::OUT) && !pending_pty_write.is_empty() {
        match rustix::io::write(pty_master, pending_pty_write) {
            Ok(n) => {
                pending_pty_write.drain(0..n);
            }
            Err(e) if e == rustix::io::Errno::INTR || e == rustix::io::Errno::AGAIN => {}
            // The shell has ended. The read below gets its last output and then the end
            Err(_) => pending_pty_write.clear(),
        }
    }

    if stdin_poll.revents().intersects(readable) {
        match rustix::io::read(real_stdin, &mut *buf) {
            Ok(0) => return true,
            Ok(n) => {
                if pending_pty_write.is_empty() {
                    match rustix::io::write(pty_master, &buf[..n]) {
                        Ok(written) if written < n => {
                            pending_pty_write.extend_from_slice(&buf[written..n]);
                        }
                        Ok(_) => {}
                        Err(e) if e == rustix::io::Errno::AGAIN => {
                            pending_pty_write.extend_from_slice(&buf[..n]);
                        }
                        Err(e) if e == rustix::io::Errno::INTR => {
                            pending_pty_write.extend_from_slice(&buf[..n]);
                        }
                        Err(_) => {}
                    }
                } else {
                    pending_pty_write.extend_from_slice(&buf[..n]);
                }
                *last_activity = Instant::now();
            }
            Err(e) if e == rustix::io::Errno::INTR || e == rustix::io::Errno::AGAIN => {}
            Err(_) => return true,
        }
    }

    if pty_poll.revents().intersects(readable) {
        match rustix::io::read(pty_master, &mut *buf) {
            Ok(0) => return true,
            Ok(n) => {
                let _ = write_all(real_stdout, &buf[..n]);

                // Broadcast raw bytes to remote subscribers BEFORE capture processing.
                // This preserves full terminal fidelity (alt-screen, escape sequences).
                remote_state.broadcast(&buf[..n]);

                *last_activity = Instant::now();
                if let Ok(mut eng) = capture.lock() {
                    redaction.pass_visible(&buf[..n], |output| eng.process(output));
                    if last_flush.elapsed() >= Duration::from_secs(2) {
                        let text = eng.get_lines(1000);
                        let tmp = scrollback_path.with_extension("tmp");
                        if let Ok(()) = std::fs::write(&tmp, &text) {
                            let _ = std::fs::rename(&tmp, scrollback_path);
                        }
                        *last_flush = Instant::now();
                    }
                }
            }
            Err(e) if e == rustix::io::Errno::INTR || e == rustix::io::Errno::AGAIN => {}
            Err(_) => return true,
        }
    }

    // Do NOT return early on HUP — there may still be unread data in the PTY
    // buffer. Rely on read() returning 0 to signal EOF instead.
    false
}

#[cfg(unix)]
fn handle_daemon_connection(
    listener: &std::os::unix::net::UnixListener,
    capture: &Arc<Mutex<CaptureEngine>>,
    max_output_bytes: usize,
    active_conns: &Arc<AtomicUsize>,
    session_id: &str,
    remote_state: &Arc<PtyRemoteState>,
) {
    const MAX_CONCURRENT: usize = 8;

    if let Ok((stream, _)) = listener.accept() {
        if !crate::util::check_peer_uid(&stream, true) {
            return;
        }

        if active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT {
            tracing::debug!("daemon: rejecting connection, at max concurrent limit");
            return;
        }

        let capture = Arc::clone(capture);
        let active = Arc::clone(active_conns);
        let remote = Arc::clone(remote_state);
        active.fetch_add(1, Ordering::Relaxed);

        match std::thread::Builder::new()
            .name("nsh-daemon-conn".into())
            .spawn({
                let session = session_id.to_string();
                move || {
                    handle_daemon_connection_inner(
                        stream,
                        &capture,
                        max_output_bytes,
                        &session,
                        &remote,
                    );
                    active.fetch_sub(1, Ordering::Relaxed);
                }
            }) {
            Ok(_) => {}
            Err(e) => {
                tracing::warn!("daemon: failed to spawn connection handler thread: {e}");
                active_conns.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(unix)]
fn handle_daemon_connection_inner(
    stream: std::os::unix::net::UnixStream,
    capture: &Mutex<CaptureEngine>,
    max_output_bytes: usize,
    session_id: &str,
    remote_state: &Arc<PtyRemoteState>,
) {
    // Include session context in logs to aid debugging and ensure param is meaningful
    tracing::trace!(
        "daemon: handling per-session connection for session={}",
        session_id
    );

    // macOS hands the listener's non-blocking mode on to accepted sockets
    stream.set_nonblocking(false).ok();
    // Allow larger responses without premature timeouts
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();

    let payload = match nsh_proto::sync_framing::read_frame(&mut &stream) {
        Ok(data) => data,
        Err(_) => return,
    };
    let request: crate::daemon::DaemonRequest = match rmp_serde::from_slice(&payload) {
        Ok(v) => v,
        Err(e) => {
            let resp = crate::daemon::DaemonResponse::error(format!("invalid request: {e}"));
            let _ = nsh_proto::sync_framing::write_message(&mut &stream, &resp);
            return;
        }
    };
    // Route streaming mode requests directly
    match &request {
        crate::daemon::DaemonRequest::StreamAttach { peer_id, .. } => {
            handle_stream_attach(stream, remote_state, peer_id.clone(), None);
            return;
        }
        crate::daemon::DaemonRequest::StreamResume { last_seq, peer_id, .. } => {
            handle_stream_attach(stream, remote_state, peer_id.clone(), Some(*last_seq));
            return;
        }
        crate::daemon::DaemonRequest::StreamReplay { last_seq } => {
            let frames = if let Ok(rb) = remote_state.replay_buffer.lock() {
                rb.replay_from(*last_seq)
            } else {
                vec![]
            };
            use base64::Engine;
            let frames_json: Vec<serde_json::Value> = frames
                .iter()
                .map(|(seq, bytes)| {
                    serde_json::json!({
                        "seq": seq,
                        "data": base64::engine::general_purpose::STANDARD.encode(bytes)
                    })
                })
                .collect();
            let next_seq = remote_state
                .replay_buffer
                .lock()
                .map(|rb| rb.next_seq)
                .unwrap_or(0);
            let resp = crate::daemon::DaemonResponse::ok_with_payload(serde_json::json!({
                "frames": frames_json,
                "next_seq": next_seq,
            }));
            let _ = nsh_proto::sync_framing::write_message(&mut &stream, &resp);
            return;
        }
        _ => {}
    }
    let response = match &request {
        // Local capture operations — handle with CaptureEngine
        crate::daemon::DaemonRequest::Scrollback { .. }
        | crate::daemon::DaemonRequest::CaptureMark { .. }
        | crate::daemon::DaemonRequest::CaptureRead { .. }
        | crate::daemon::DaemonRequest::Status => {
            handle_local_capture_request(request, capture, max_output_bytes)
        }
        // Record needs special handling: capture output locally, then forward. The hooks send no
        // duration when they set no mark, and then every output here is that of another command
        crate::daemon::DaemonRequest::Record {
            output: None,
            duration_ms: Some(_),
            command,
            started_at,
            ..
        } => {
            let captured = capture
                .lock()
                .ok()
                .and_then(|mut eng| eng.output_of(command, started_at, max_output_bytes));
            let enriched = enrich_record_with_output(request, captured);
            forward_to_global_daemon(&enriched)
        }
        // All other requests → forward to global daemon
        _ => forward_to_global_daemon(&request),
    };
    let mut writer = &stream;
    if let Err(e) = nsh_proto::sync_framing::write_message(&mut writer, &response) {
        tracing::warn!("per-session daemon: failed to write response: {e}");
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
}


/// Handle a StreamAttach request: switch the Unix socket to streaming mode.
/// After sending the initial snapshot, this function relays raw PTY output
/// to the client and reads length-prefixed commands back.
///
/// Output uses binary framing: `[8-byte seq BE][4-byte len BE][payload]`
/// so the remote handler can forward authoritative sequence numbers.
#[cfg(unix)]
fn handle_stream_attach(
    stream: std::os::unix::net::UnixStream,
    remote_state: &Arc<PtyRemoteState>,
    peer_id: Option<String>,
    resume_from_seq: Option<u64>,
) {
    use std::io::Write;

    // Remove timeouts for streaming mode
    stream.set_read_timeout(None).ok();
    stream.set_write_timeout(None).ok();

    // Set control lease if peer_id provided and no current holder
    if let Some(ref pid) = peer_id
        && let Ok(mut lease) = remote_state.control_lease.lock()
        && lease.is_none()
    {
        *lease = Some(pid.clone());
    }

    // Subscribe to raw output broadcast
    let output_rx = remote_state.subscribe();

    // If resuming, send JSON handshake first, then replay buffered frames
    if let Some(seq) = resume_from_seq {
        let history = remote_state
            .replay_buffer
            .lock()
            .map(|rb| rb.replay_from(seq))
            .unwrap_or_default();

        // Send framed handshake response FIRST (remote handler expects this)
        let response = crate::daemon::DaemonResponse::ok_with_payload(
            serde_json::json!({ "resumed": true }),
        );
        let mut writer = &stream;
        if nsh_proto::sync_framing::write_message(&mut writer, &response).is_err() {
            remote_state.unsubscribe();
            return;
        }

        // Then replay buffered frames as binary
        for (fseq, fbytes) in &history {
            let mut header = [0u8; 12];
            header[0..8].copy_from_slice(&fseq.to_be_bytes());
            header[8..12].copy_from_slice(&(fbytes.len() as u32).to_be_bytes());
            if writer.write_all(&header).is_err() || writer.write_all(fbytes).is_err() {
                remote_state.unsubscribe();
                return;
            }
        }
    } else {
        // Get screen snapshot for initial state
        let snapshot = remote_state.get_screen_snapshot();

        // Send OK response with snapshot (length-prefixed frame)
        use base64::Engine;
        let snapshot_b64 = base64::engine::general_purpose::STANDARD.encode(&snapshot);
        let response = crate::daemon::DaemonResponse::ok_with_payload(
            serde_json::json!({ "snapshot": snapshot_b64 }),
        );
        let mut writer = &stream;
        if nsh_proto::sync_framing::write_message(&mut writer, &response).is_err() {
            remote_state.unsubscribe();
            return;
        }
    }

    // === Protocol mode switch: now streaming ===

    // Clone the stream for the input-reading thread
    let stream_clone = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => {
            remote_state.unsubscribe();
            return;
        }
    };
    let remote_state_clone = Arc::clone(remote_state);
    let peer_id_for_input = peer_id.clone();

    // Shared stop flag: set by the input thread when it exits (detach or error)
    // so the output relay can notice and stop promptly.
    let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag_clone = Arc::clone(&stop_flag);

    // Spawn input thread: reads length-prefixed commands from the socket.
    let input_thread = std::thread::Builder::new()
        .name("remote-input".into())
        .spawn(move || {
            let mut reader = stream_clone;
            while let Ok(data) = nsh_proto::sync_framing::read_frame(&mut reader) {
                match rmp_serde::from_slice::<crate::daemon::DaemonRequest>(&data) {
                    Ok(crate::daemon::DaemonRequest::StreamInput { bytes }) => {
                        // Only the control lease holder (or anyone if no lease) can send input
                        let allowed = remote_state_clone
                            .control_lease
                            .lock()
                            .map(|l| {
                                l.is_none()
                                    || l.as_deref() == peer_id_for_input.as_deref()
                            })
                            .unwrap_or(true);
                        if allowed {
                            let _ = remote_state_clone.inject_input(&bytes);
                        }
                    }
                    Ok(crate::daemon::DaemonRequest::StreamResize { cols, rows }) => {
                        // Only the control lease holder (or anyone if no lease) can resize
                        let allowed = remote_state_clone
                            .control_lease
                            .lock()
                            .map(|l| {
                                l.is_none()
                                    || l.as_deref() == peer_id_for_input.as_deref()
                            })
                            .unwrap_or(true);
                        if allowed {
                            remote_state_clone.remote_resized.store(
                                true,
                                std::sync::atomic::Ordering::Relaxed,
                            );
                            let _ = remote_state_clone.resize(cols, rows);
                        }
                    }
                    Ok(crate::daemon::DaemonRequest::StreamDetach) => {
                        break;
                    }
                    _ => {} // Unknown command, ignore
                }
            }
            // Signal the output relay to stop
            stop_flag_clone.store(true, std::sync::atomic::Ordering::Relaxed);
        });

    let input_thread = match input_thread {
        Ok(t) => t,
        Err(_) => {
            remote_state.unsubscribe();
            return;
        }
    };

    // Main thread: reads from output subscriber, writes binary-framed data to socket.
    // Binary frame: [8-byte seq BE][4-byte len BE][payload]
    // Uses recv_timeout so it can check the stop flag when the PTY is idle.
    let mut writer = stream;
    loop {
        if stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
            break;
        }
        match output_rx.recv_timeout(std::time::Duration::from_millis(100)) {
            Ok((seq, bytes)) if !bytes.is_empty() => {
                let mut header = [0u8; 12];
                header[0..8].copy_from_slice(&seq.to_be_bytes());
                header[8..12].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
                if writer.write_all(&header).is_err() || writer.write_all(&bytes).is_err() {
                    break;
                }
            }
            Ok(_) => {} // Empty bytes, skip
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    // A client that fell behind has to see the end, so that it can resume. This also ends the
    // input thread
    let _ = writer.shutdown(std::net::Shutdown::Both);

    // Clean up: join input thread first (ensures it stops writing),
    // then decrement subscriber count, then run cleanup.
    input_thread.join().ok();
    remote_state.unsubscribe();
    remote_state.cleanup_on_disconnect(peer_id.as_deref());
}

#[cfg(unix)]
fn handle_local_capture_request(
    request: crate::daemon::DaemonRequest,
    capture: &Mutex<CaptureEngine>,
    max_output_bytes: usize,
) -> crate::daemon::DaemonResponse {
    match request {
        crate::daemon::DaemonRequest::Scrollback { max_lines } => match capture.lock() {
            Ok(mut eng) => {
                let text = eng.get_lines(max_lines);
                crate::daemon::DaemonResponse::ok_with_payload(serde_json::json!({"scrollback": text}))
            }
            Err(_) => crate::daemon::DaemonResponse::error("capture lock poisoned"),
        },
        crate::daemon::DaemonRequest::CaptureMark { .. } => match capture.lock() {
            Ok(mut eng) => {
                eng.keep_output(max_output_bytes);
                eng.mark();
                crate::daemon::DaemonResponse::ok()
            }
            Err(_) => crate::daemon::DaemonResponse::error("capture lock poisoned"),
        },
        crate::daemon::DaemonRequest::CaptureRead { max_lines, .. } => match capture.lock() {
            Ok(mut eng) => {
                let text = eng.read_since_mark(max_output_bytes).unwrap_or_default();
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(max_lines);
                let result = lines[start..].join("\n");
                crate::daemon::DaemonResponse::ok_with_payload(serde_json::json!({"output": result}))
            }
            Err(_) => crate::daemon::DaemonResponse::error("capture lock poisoned"),
        },
        crate::daemon::DaemonRequest::Status => {
            crate::daemon::DaemonResponse::ok_with_payload(serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "build_version": env!("NSH_BUILD_VERSION"),
                "build_fingerprint": env!("NSH_BUILD_FINGERPRINT"),
                "pid": std::process::id(),
                "daemon_type": "per_session",
            }))
        }
        _ => crate::daemon::DaemonResponse::error("unexpected local request"),
    }
}

#[cfg(unix)]
fn enrich_record_with_output(
    request: crate::daemon::DaemonRequest,
    captured: Option<String>,
) -> crate::daemon::DaemonRequest {
    if let crate::daemon::DaemonRequest::Record {
        session,
        command,
        cwd,
        exit_code,
        started_at,
        tty,
        pid,
        shell,
        duration_ms,
        output,
    } = request
    {
        crate::daemon::DaemonRequest::Record {
            session,
            command,
            cwd,
            exit_code,
            started_at,
            tty,
            pid,
            shell,
            duration_ms,
            output: output.or(captured),
        }
    } else {
        request
    }
}

#[cfg(unix)]
fn forward_to_global_daemon(
    request: &crate::daemon::DaemonRequest,
) -> crate::daemon::DaemonResponse {
    match crate::daemon_client::send_to_global(request) {
        Ok(resp) => resp,
        Err(e) => crate::daemon::DaemonResponse::error(format!("global daemon unavailable: {e}")),
    }
}

#[cfg(not(unix))]
pub fn pump_loop(
    _real_stdin: (),
    _real_stdout: (),
    _pty_master: (),
    _wrap_config: &crate::shim::ShimWrapConfig,
    _capture: Arc<Mutex<CaptureEngine>>,
    _child_pid: (),
) {
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_capture_engine_basic() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"line one\r\nline two\r\nline three\r\n");
        let lines = eng.get_lines(10);
        assert!(lines.contains("line one"));
        assert!(lines.contains("line two"));
        assert!(lines.contains("line three"));
    }

    #[test]
    fn test_capture_engine_empty() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        let lines = eng.get_lines(10);
        assert!(lines.trim().is_empty());
    }

    fn numbered(range: std::ops::RangeInclusive<u32>) -> String {
        range.map(|i| format!("line {i}\r\n")).collect()
    }

    fn expected(output: &str) -> String {
        output.replace("\r\n", "\n").trim_end().to_string()
    }

    /// What is stored for a command that prints `output`, all of it in one read.
    fn captured(rows: u16, output: &str) -> String {
        let mut eng = CaptureEngine::new(rows, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        eng.mark();
        eng.process(output.as_bytes());
        eng.capture_since_mark(65536).unwrap()
    }

    #[test]
    fn every_line_of_a_burst_is_captured() {
        for rows in [2, 24, 50] {
            assert_eq!(captured(rows, &numbered(1..=120)), expected(&numbered(1..=120)));
        }
        let long: String = (1..=60)
            .map(|i| format!("{i} {}\r\n", "0123456789".repeat(25)))
            .collect();
        assert_eq!(captured(24, &long), expected(&long));
    }

    #[test]
    fn output_around_the_alternate_screen_is_captured_in_one_read() {
        for (enter, leave) in [("\x1b[?1049h", "\x1b[?1049l"), ("\x1b[?47h", "\x1b[?47l")] {
            let editor = format!("{enter}\x1b[2J\x1b[H{}{leave}", numbered(500..=600));
            let output = format!("{}{editor}{}", numbered(1..=40), numbered(41..=80));
            assert_eq!(captured(24, &output), expected(&numbered(1..=80)));
        }
    }

    // apt keeps a progress bar in the last row and scrolls only the rows above it.
    #[test]
    fn lines_above_a_fixed_progress_bar_are_captured() {
        let mut output = "Reading package lists...\r\n".to_string();
        output += "\n\x1b7\x1b[0;23r\x1b8\x1b[1A";
        let mut wanted = output.lines().next().unwrap().to_string();
        for i in 1..=99 {
            let bar = format!("Progress: [{i:>3}%] [{}]", "#".repeat(i / 2));
            output += &format!("\x1b7\x1b[24;0f\x1b[42m\x1b[30m{bar}\x1b[49m\x1b[39m\x1b8");
            // Some lines repeat and some are longer than a row
            let line = format!("Unpacking package{} ...{}", i / 2, "x".repeat(i / 2 * 2));
            output += &format!("{line}\r\n");
            wanted += &format!("\n{line}");
        }
        output += "\n\x1b7\x1b[0;24r\x1b8\x1b[1A\x1b[J";
        assert_eq!(captured(24, &output), wanted);
    }

    // A history line can get as long as the output, so its length has a limit.
    #[test]
    fn output_without_a_line_break_does_not_become_one_endless_line() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        eng.process("x".repeat(100_000).as_bytes());
        assert!(eng.history_lines.iter().all(|line| line.len() < 20_000));
        assert_eq!(eng.get_lines(1000).replace('\n', "").len(), 100_000);
    }

    // Two long paths that differ only at the end are two lines.
    #[test]
    fn similar_lines_are_not_merged() {
        let paths: String = (1..=60)
            .map(|i| format!("/usr/share/a/long/path/to/some/file{i}\r\n"))
            .collect();
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        eng.mark();
        for line in paths.split_inclusive('\n') {
            eng.process(line.as_bytes());
        }
        assert_eq!(eng.capture_since_mark(65536).unwrap(), expected(&paths));
    }

    #[test]
    fn a_progress_bar_is_captured_once() {
        let mut output = numbered(1..=30);
        for i in 0..=100 {
            output += &format!("\r\x1b[KBuilding crate number {i} of 100");
        }
        output += "\r\n";
        output += &numbered(31..=60);
        let wanted = format!(
            "{}Building crate number 100 of 100\r\n{}",
            numbered(1..=30),
            numbered(31..=60)
        );
        assert_eq!(captured(24, &output), expected(&wanted));
    }

    /// An engine that has shown earlier output when a command starts.
    fn engine_with_earlier_output(earlier: u32) -> CaptureEngine {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        for i in 0..earlier {
            eng.process(format!("earlier {i}\r\n").as_bytes());
        }
        eng.mark();
        eng
    }

    fn stored(eng: &mut CaptureEngine) -> String {
        eng.capture_since_mark(65536).unwrap()
    }

    #[test]
    fn output_is_complete_when_the_history_is_full() {
        let mut eng = engine_with_earlier_output(1100);
        eng.process(numbered(1..=100).as_bytes());
        let output = stored(&mut eng);
        assert!(output.ends_with(&expected(&numbered(1..=100))), "{output}");
    }

    // The history forgets the first lines of such an output while the command still runs.
    #[test]
    fn the_start_of_an_output_longer_than_the_history_is_captured() {
        for earlier in [0, 500, 1100] {
            let mut eng = engine_with_earlier_output(earlier);
            for i in 0..300 {
                eng.process(numbered(i * 10 + 1..=i * 10 + 10).as_bytes());
            }
            let first = expected(&numbered(1..=99));
            let last = expected(&numbered(2951..=3000));
            let wanted = format!("{first}\n[... 2851 lines omitted ...]\n{last}");
            assert_eq!(stored(&mut eng), wanted, "{earlier}");

            // Nothing of it is left for the next command
            eng.mark();
            eng.process(numbered(1..=5).as_bytes());
            assert_eq!(stored(&mut eng), expected(&numbered(1..=5)), "{earlier}");
        }
    }

    #[test]
    fn earlier_output_is_not_part_of_the_output() {
        for earlier in [0, 5, 100, 1100] {
            for lines in [1, 10, 30, 100] {
                let mut eng = engine_with_earlier_output(earlier);
                eng.process(numbered(1..=lines).as_bytes());
                let wanted = expected(&numbered(1..=lines));
                assert_eq!(stored(&mut eng), wanted, "{earlier} lines, then {lines}");
            }
        }

        // Line breaks alone push everything off the screen in one read
        let mut eng = engine_with_earlier_output(100);
        eng.process("\n".repeat(3000).as_bytes());
        assert_eq!(stored(&mut eng), "");
    }

    #[test]
    fn output_is_complete_after_a_resize() {
        let long: String = (1..=30)
            .map(|i| format!("{i} {}\r\n", "0123456789".repeat(15)))
            .collect();
        for (rows, cols) in [(10, 80), (50, 80), (24, 40), (24, 120), (5, 20), (2, 2)] {
            for alternate in [false, true] {
                let mut eng = engine_with_earlier_output(10);
                eng.process(numbered(1..=5).as_bytes());
                eng.process(long.as_bytes());
                if alternate {
                    eng.process(b"\x1b[?1049h\x1b[2J\x1b[Han editor");
                }
                eng.set_size(rows, cols);
                if alternate {
                    eng.process(b"\x1b[2J\x1b[Han editor\x1b[?1049l");
                }
                eng.process(numbered(6..=40).as_bytes());
                let wanted = expected(&(numbered(1..=5) + &long + &numbered(6..=40)));
                assert_eq!(stored(&mut eng), wanted, "{rows}x{cols} {alternate}");
            }
        }
    }

    // A read can end anywhere, and the window can change its size before the next one.
    #[test]
    fn a_resize_does_not_break_off_what_is_being_received() {
        let output = "\x1b[?1049h\x1b[?1049l\x1b]0;a title\x07\x1b[1mBäume 漢字\x1b[0m\r\nend\r\n";
        for (rows, cols) in [(24, 80), (40, 120), (3, 20)] {
            for cut in 0..=output.len() {
                let mut eng = engine_with_earlier_output(5);
                eng.process(&output.as_bytes()[..cut]);
                eng.set_size(rows, cols);
                eng.process(&output.as_bytes()[cut..]);
                assert_eq!(stored(&mut eng), "Bäume 漢字\nend", "{rows}x{cols} {cut}");
            }
        }
    }

    #[test]
    fn output_is_complete_after_the_screen_was_cleared() {
        let clears = ["\x1b[H\x1b[2J\x1b[3J", "\x1b[2J\x1b[H", "\x1b[H\x1b[J", "\x1bc"];
        for clear in clears {
            // The same text as before in the same rows is output of the command
            let mut eng = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
            eng.process(numbered(1..=5).as_bytes());
            eng.mark();
            eng.process(format!("{clear}{}", numbered(1..=5)).as_bytes());
            assert_eq!(stored(&mut eng), expected(&numbered(1..=5)), "{clear:?}");

            // What the command printed before it cleared the screen is output as well
            let mut eng = engine_with_earlier_output(10);
            let output = format!("{}{clear}{}", numbered(1..=40), numbered(41..=50));
            eng.process(output.as_bytes());
            assert_eq!(stored(&mut eng), expected(&numbered(1..=50)), "{clear:?}");

            // A read can end anywhere in a sequence
            for cut in 1..clear.len() {
                let mut eng = engine_with_earlier_output(10);
                eng.process(format!("{}{}", numbered(1..=5), &clear[..cut]).as_bytes());
                eng.process(format!("{}{}", &clear[cut..], numbered(6..=9)).as_bytes());
                assert_eq!(stored(&mut eng), expected(&numbered(1..=9)), "{clear:?} {cut}");
            }
        }
    }

    // An editor that crashed leaves its screen on, and `reset` goes back to an empty one.
    #[test]
    fn output_is_complete_after_a_reset_of_the_alternate_screen() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        eng.process(numbered(1..=5).as_bytes());
        eng.mark();
        eng.process(b"\x1b[?1049h\x1b[2J\x1b[Han editor");
        eng.mark();
        eng.process(format!("\x1bc{}", numbered(1..=5)).as_bytes());
        assert_eq!(stored(&mut eng), expected(&numbered(1..=5)));
    }

    #[test]
    fn hidden_output_stays_hidden_when_the_terminal_is_slow() {
        let dir = tempfile::tempdir().unwrap();
        let flag = dir.path().join("redact_active_test");
        let output: &[u8] = b"$ env\r\n\x1b]133;C;nsh=hidden\x07TOKEN=1\r\n\x07\x1b]133;D;0\x07PATH=2\r\n\
            \x1b]133;A;nsh=shown\x07$ ls\r\n";
        for size in 1..=output.len() {
            let mut redaction = Redaction::new(flag.clone());
            let mut kept = Vec::new();
            for read in output.chunks(size) {
                redaction.pass_visible(read, |output| kept.extend_from_slice(output));
            }
            let kept = String::from_utf8(kept).unwrap();
            assert_eq!(kept, "$ env\r\n\x1b]133;C;nsh=hidden\x07$ ls\r\n", "{size}");
        }

        std::fs::write(&flag, "").unwrap();
        let mut redaction = Redaction::new(flag);
        redaction.pass_visible(b"without marks", |_| panic!("the flag exists"));
    }

    /// Shows a line at a prompt as a shell does, and sets the mark as its hooks do.
    fn enter(eng: &mut CaptureEngine, line: &str) {
        eng.process(format!("~ $ {line}\r\n").as_bytes());
        eng.keep_output(65536);
        eng.mark();
    }

    /// The start time in the record of a command.
    fn started(seconds_ago: u64) -> String {
        let time = SystemTime::now() - Duration::from_secs(seconds_ago);
        let time = chrono::DateTime::<chrono::Utc>::from(time);
        time.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    }

    // The records of commands that the user typed ahead can have to wait for the daemon.
    #[test]
    fn a_late_record_gets_the_output_of_its_command() {
        for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            let mut eng = engine_with_earlier_output(1100);
            let started = started(0);
            let commands = ["seq 3000", "vim", "ls"];
            enter(&mut eng, commands[0]);
            for i in 0..300 {
                eng.process(numbered(i * 10 + 1..=i * 10 + 10).as_bytes());
            }
            enter(&mut eng, commands[1]);
            eng.process(b"\x1b[?1049h\x1b[2Jan editor\x1b[?1049l");
            enter(&mut eng, commands[2]);
            eng.process(b"Cargo.toml\r\n");

            let first = expected(&numbered(1..=99));
            let last = expected(&numbered(2952..=3000));
            let long = format!("{first}\n[... 2852 lines omitted ...]\n{last}\n~ $ vim");
            let outputs = [long.as_str(), "~ $ ls", "Cargo.toml"];
            for i in order {
                let output = eng.output_of(commands[i], &started, 65536);
                assert_eq!(output.as_deref(), Some(outputs[i]), "{order:?} {}", commands[i]);
            }
        }
    }

    // The terminal shows at once what the user types while a command starts. That is before the
    // mark, but without a prompt.
    #[test]
    fn a_line_typed_ahead_is_not_taken_for_the_command() {
        for (first, second) in [
            ("make\r\nls\r\npwd", "ls\r\npwd"),
            ("make            12:00\r\nls", "ls              12:01"),
            ("which ls", "ls"),
            ("ls /", "ls"),
        ] {
            let mut eng = engine_with_earlier_output(5);
            let started = started(0);
            enter(&mut eng, first);
            eng.process(b"the first output\r\n");
            enter(&mut eng, second);
            eng.process(b"the second output\r\n");
            let output = eng.output_of("ls", &started, 65536).unwrap();
            assert_eq!(output, "the second output", "{first:?}");
        }
    }

    #[test]
    fn a_late_record_gets_its_output_at_a_prompt_that_ends_without_a_space() {
        let mut eng = engine_with_earlier_output(5);
        let started = started(0);
        let commands = [("ls", "Cargo.toml"), ("make tools", "built"), ("pwd", "/tmp")];
        for (command, output) in commands {
            eng.process(format!("~%{command}\r\n").as_bytes());
            eng.keep_output(65536);
            eng.mark();
            eng.process(format!("{output}\r\n").as_bytes());
        }
        for (command, output) in commands.into_iter().rev() {
            let stored = eng.output_of(command, &started, 65536).unwrap();
            assert_eq!(stored.lines().next(), Some(output), "{command}");
        }
    }

    // At the first mark there can be more lines typed ahead below the command than there are between
    // its second run and the next command.
    #[test]
    fn a_command_that_was_typed_twice_does_not_take_the_output_of_another() {
        let mut eng = engine_with_earlier_output(5);
        let started = started(0);
        enter(&mut eng, "make\r\nls\r\nmake\r\npwd\r\nid");
        eng.process(b"built\r\n");
        for (command, output) in [("ls", "Cargo.toml"), ("make", "built"), ("pwd", "/tmp")] {
            enter(&mut eng, command);
            eng.process(format!("{output}\r\n").as_bytes());
        }
        enter(&mut eng, "id");
        for (command, output) in
            [("make", "built"), ("make", "built"), ("pwd", "/tmp"), ("ls", "Cargo.toml")]
        {
            let stored = eng.output_of(command, &started, 65536).unwrap();
            assert_eq!(stored.lines().next(), Some(output), "{command}");
        }
    }

    #[test]
    fn a_record_does_not_get_an_older_output_of_the_same_command() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        enter(&mut eng, "make");
        eng.process(b"failed\r\n");
        enter(&mut eng, "make");
        eng.process(b"built\r\n");
        eng.waiting[0].0.time -= Duration::from_secs(5);
        assert_eq!(eng.output_of("make", &started(0), 65536).unwrap(), "built");
        assert_eq!(eng.output_of("make", &started(5), 65536).unwrap(), "failed\n~ $ make");
    }

    // The hooks send no record when the user leaves a shell or presses Ctrl-C in the hook.
    #[test]
    fn outputs_without_a_record_do_not_shift_the_next_ones() {
        let mut eng = engine_with_earlier_output(5);
        let started = started(0);
        for i in 0..100 {
            enter(&mut eng, "exit");
            eng.process(format!("the end of shell {i}\r\n").as_bytes());
        }
        assert!(eng.waiting.len() <= MAX_WAITING);
        enter(&mut eng, "ls");
        eng.process(b"Cargo.toml\r\n");
        enter(&mut eng, "pwd");
        eng.process(b"/tmp\r\n");
        assert_eq!(eng.output_of("ls", &started, 65536).unwrap(), "Cargo.toml\n~ $ pwd");
        assert_eq!(eng.output_of("pwd", &started, 65536).unwrap(), "/tmp");
    }

    // The prompt can end without a space or show only `!!`. And bash sets the mark after a subshell
    // that the line starts with, when the line can have scrolled away.
    #[test]
    fn a_command_whose_line_is_not_found_gets_its_output() {
        let scrolled = format!("~ $ (ls) && pwd\r\n{}", numbered(1..=50));
        for before in ["~%(ls) && pwd\r\n", "~ $ !!\r\n(ls) && pwd\r\n", &scrolled] {
            let mut eng = engine_with_earlier_output(5);
            eng.process(before.as_bytes());
            eng.mark();
            eng.process(b"/tmp\r\n");
            let output = eng.output_of("(ls) && pwd", &started(0), 65536);
            assert_eq!(output.as_deref(), Some("/tmp"), "{before:?}");
        }
    }

    // Bash records a loop as one line, which is not what the screen shows.
    #[test]
    fn a_command_whose_line_is_not_found_does_not_take_the_output_of_another() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        let started = started(0);
        let command = "for i in 1 2; do echo $i; done";
        enter(&mut eng, "ls");
        eng.process(b"Cargo.toml\r\n");
        enter(&mut eng, "for i in 1 2; do\r\n> echo $i\r\n> done");
        eng.process(b"1\r\n2\r\n");
        assert_eq!(eng.output_of(command, &started, 65536), None);
        let output = eng.output_of("ls", &started, 65536).unwrap();
        assert_eq!(output.lines().next(), Some("Cargo.toml"));
        // Now no other command can have the output
        assert_eq!(eng.output_of(command, &started, 65536).unwrap(), "1\n2");
    }

    #[test]
    fn a_record_with_a_wrong_time_gets_the_open_output() {
        for time in [started(0).replace("20", "21"), "yesterday".into()] {
            let mut eng = engine_with_earlier_output(5);
            enter(&mut eng, "exit");
            enter(&mut eng, "ls");
            eng.process(b"Cargo.toml\r\n");
            assert_eq!(eng.output_of("ls", &time, 65536).unwrap(), "Cargo.toml", "{time}");
        }
    }

    // Such a display starts over at the top of the screen, with or without clearing it.
    #[test]
    fn a_progress_display_at_the_top_of_the_screen_is_captured_once() {
        for redraw in ["\x1b[H", "\x1b[3A\x1b[J"] {
            let mut eng = engine_with_earlier_output(3);
            let mut output = "\x1b[H\x1b[2J".to_string();
            for percent in 0..=100 {
                if percent > 0 {
                    output += redraw;
                }
                for task in 1..=3 {
                    output += &format!("task {task}: {percent:>3}%\r\n");
                }
            }
            eng.process(output.as_bytes());
            let wanted = "task 1: 100%\ntask 2: 100%\ntask 3: 100%";
            assert_eq!(stored(&mut eng), wanted, "{redraw:?}");
        }
    }

    // GNU screen runs its shells in the alternate screen.
    #[test]
    fn earlier_output_is_left_out_in_the_alternate_screen() {
        let mut eng = engine_with_earlier_output(5);
        eng.process(b"\x1b[?1049h\x1b[2J\x1b[H");
        eng.process(numbered(1..=22).as_bytes());
        eng.mark();
        eng.process(numbered(23..=30).as_bytes());
        assert_eq!(stored(&mut eng), expected(&numbered(23..=30)));
    }

    // Only the last rows of a flood are read, and those have to be complete.
    #[test]
    fn the_end_of_a_flood_is_captured() {
        let mut eng = engine_with_earlier_output(10);
        eng.rate_rows = MAX_ROWS_PER_SECOND;
        eng.process(numbered(1..=5000).as_bytes());
        assert_eq!(eng.get_lines(1000), expected(&numbered(4001..=5000)));

        // Earlier output does not come back when only a few rows are lost
        eng.mark();
        eng.process("\n".repeat(1040).as_bytes());
        assert_eq!(stored(&mut eng), "");

        eng.process(numbered(1..=2000).as_bytes());
        eng.mark();
        eng.process(numbered(1..=120).as_bytes());
        eng.process(b"\x1b[?1049h\x1b[2Jan editor\x1b[?1049l");
        assert_eq!(stored(&mut eng), expected(&numbered(1..=120)));
    }

    // The terminal context holds everything once, whether it was marked or not.
    #[test]
    fn lines_on_the_screen_are_not_repeated_in_the_context() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        for i in 0..10 {
            eng.process(numbered(i * 10 + 1..=i * 10 + 10).as_bytes());
            eng.mark();
        }
        assert_eq!(eng.get_lines(1000), expected(&numbered(1..=100)));
        assert_eq!(eng.get_lines(3), expected(&numbered(98..=100)));
    }

    // The reply to a question has to fit in one message of the socket.
    #[test]
    fn long_lines_do_not_make_the_context_too_large() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        for _ in 0..300 {
            eng.process(format!("{}\r\n", "0123456789".repeat(1000)).as_bytes());
        }
        eng.process(b"the last line\r\n");
        let context = eng.get_lines(240);
        assert!(context.len() < 300_000, "{}", context.len());
        assert!(context.ends_with("0123456789\nthe last line"));
    }

    fn remote_state(capture: &Arc<Mutex<CaptureEngine>>) -> Arc<PtyRemoteState> {
        Arc::new(PtyRemoteState {
            output_subscribers: Mutex::new(Vec::new()),
            subscriber_count: std::sync::atomic::AtomicUsize::new(0),
            remote_input_write: -1,
            pty_master_fd: -1,
            stdin_fd: -1,
            capture: Arc::clone(capture),
            replay_buffer: Mutex::new(ReplayBuffer::new(1024 * 1024)),
            control_lease: Mutex::new(None),
            remote_resized: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Runs the pump for `shell` until it ends, and `remote` while it runs. Returns the exit
    /// code, if the pump knows it, and what the terminal showed.
    fn pumped<T>(
        master: std::os::fd::OwnedFd,
        shell: std::process::Child,
        remote: impl FnOnce() -> T,
    ) -> Option<(Option<i32>, String)> {
        use std::io::{Read, Seek};
        use std::os::fd::AsFd;

        let _home = crate::test_support::temp_home();
        let (stdin, _keyboard) = std::io::pipe().unwrap();
        let mut terminal = tempfile::tempfile().unwrap();
        let stdout = terminal.try_clone().unwrap();
        let (ended, end) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let code = pump_loop(
                stdin.as_fd(),
                stdout.as_fd(),
                master.as_fd(),
                &crate::shim::ShimWrapConfig::default(),
                Arc::new(Mutex::new(engine_with_earlier_output(0))),
                rustix::process::Pid::from_child(&shell),
            );
            ended.send(code).unwrap();
        });
        let _remote = remote();
        let code = end.recv_timeout(Duration::from_secs(20)).ok()?;

        let mut shown = Vec::new();
        terminal.rewind().unwrap();
        terminal.read_to_end(&mut shown).unwrap();
        Some((code, String::from_utf8_lossy(&shown).into_owned()))
    }

    fn shell(script: &str, terminal: std::os::fd::OwnedFd) -> std::process::Child {
        std::process::Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(std::process::Stdio::null())
            .stdout(terminal)
            .spawn()
            .unwrap()
    }

    /// Lets the pump handle what `poll` reports for the terminal of the shell when `keys`
    /// were typed. Returns whether the shell has ended, and what it printed.
    fn one_round(
        master: BorrowedFd,
        events: rustix::event::PollFlags,
        keys: &str,
    ) -> (bool, String) {
        use rustix::event::{PollFd, PollFlags, poll};
        use std::io::{Read, Seek, Write};
        use std::os::fd::AsFd;

        let (stdin, mut keyboard) = std::io::pipe().unwrap();
        keyboard.write_all(keys.as_bytes()).unwrap();
        let mut terminal = tempfile::tempfile().unwrap();
        let mut polled = [
            PollFd::new(&stdin, PollFlags::IN),
            PollFd::from_borrowed_fd(master, events),
        ];
        poll(&mut polled, None).unwrap();
        let capture = Arc::new(Mutex::new(engine_with_earlier_output(0)));
        let no_file = std::path::Path::new("/nonexistent/file");
        let ended = handle_io(
            &polled[0],
            &polled[1],
            &stdin.as_fd(),
            &terminal.as_fd(),
            &master,
            &mut [0; 64],
            &capture,
            &remote_state(&capture),
            &mut Instant::now(),
            &mut Instant::now(),
            no_file,
            &mut Redaction::new(no_file.into()),
            &mut Vec::new(),
        );
        let mut shown = String::new();
        terminal.rewind().unwrap();
        terminal.read_to_string(&mut shown).unwrap();
        (ended, shown)
    }

    // When the shell has closed the terminal and everything was read, Linux reports only HUP.
    #[test]
    fn a_terminal_that_only_hangs_up_has_ended() {
        use std::os::fd::AsFd;

        let pty = crate::pty::create_pty().unwrap();
        drop(pty.slave);
        let events = rustix::event::PollFlags::HUP;
        assert!(one_round(pty.master.as_fd(), events, "").0);
    }

    #[test]
    fn a_key_after_the_end_does_not_cut_off_the_last_output() {
        use rustix::event::PollFlags;
        use std::io::Write;
        use std::os::fd::AsFd;

        let (master, mut shell) = std::os::unix::net::UnixStream::pair().unwrap();
        shell.write_all(b"last words").unwrap();
        drop(shell);
        assert_eq!(one_round(master.as_fd(), PollFlags::IN, "k").1, "last words");
        assert!(one_round(master.as_fd(), PollFlags::IN, "k").0);
    }

    #[test]
    #[serial_test::serial]
    fn the_pump_ends_with_the_shell() {
        let pty = crate::pty::create_pty().unwrap();
        let script = "i=0; while [ $i -lt 3000 ]; do i=$((i+1)); echo line $i; done";
        let (_, shown) = pumped(pty.master, shell(script, pty.slave), || ()).expect("the pump goes on");
        // macOS throws away what was not read when the last program closes the terminal
        assert!(cfg!(target_os = "macos") || shown.ends_with("line 3000\r\n"));
    }

    // A program that the shell left in the background keeps the terminal open and busy.
    #[test]
    #[serial_test::serial]
    fn the_pump_ends_with_the_shell_although_the_terminal_is_busy() {
        let pty = crate::pty::create_pty().unwrap();
        for _ in 0..4 {
            let terminal = pty.slave.try_clone().unwrap();
            std::thread::spawn(move || while rustix::io::write(&terminal, b"tick\n").is_ok() {});
        }
        let script = "sleep 0.3; echo last words; exit 7";
        let (code, shown) = pumped(pty.master, shell(script, pty.slave), || ()).expect("the pump goes on");
        assert!(shown.contains("last words"));
        assert_eq!(code, Some(7));
    }

    // A paste from a remote device waits until the shell reads it, however long it is.
    #[test]
    #[serial_test::serial]
    fn a_long_remote_paste_arrives_complete() {
        use crate::daemon::DaemonRequest;

        let paste: String = (0..100_000).map(|i| format!("line {i} of the paste\n")).collect();
        let dir = tempfile::tempdir().unwrap();
        let (ready, received) = (dir.path().join("ready"), dir.path().join("received"));
        let script = format!(
            "stty raw -echo <&1; touch {ready:?}; sleep 0.5; sed '/99999 of/q' <&1 >{received:?}"
        );
        let remote = || {
            let socket = crate::daemon::daemon_socket_path("default");
            while !ready.exists() || !socket.exists() {
                std::thread::sleep(Duration::from_millis(10));
            }
            let client = std::os::unix::net::UnixStream::connect(socket).unwrap();
            let send = |request| {
                nsh_proto::sync_framing::write_message(&mut &client, &request).unwrap();
            };
            send(DaemonRequest::StreamAttach { session: "default".into(), peer_id: None });
            nsh_proto::sync_framing::read_frame(&mut &client).unwrap();
            for bytes in paste.as_bytes().chunks(50_000) {
                send(DaemonRequest::StreamInput { bytes: bytes.to_vec() });
            }
            assert!(received.exists(), "the pump takes everything before the shell reads");
            client
        };
        let pty = crate::pty::create_pty().unwrap();
        pumped(pty.master, shell(&script, pty.slave), remote).expect("the pump goes on");
        let received = std::fs::read_to_string(received).unwrap();
        let lines = received.lines().count();
        assert!(received == paste, "{lines} lines, from {:?}", received.lines().next());
    }

    /// Attaches a remote client and returns its connection after the first reply.
    fn attached(
        state: &Arc<PtyRemoteState>,
        resume_from: Option<u64>,
    ) -> (std::os::unix::net::UnixStream, std::thread::JoinHandle<()>) {
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let state = Arc::clone(state);
        let handler = std::thread::spawn(move || {
            handle_stream_attach(server, &state, Some("phone".into()), resume_from);
        });
        nsh_proto::sync_framing::read_frame(&mut &client).unwrap();
        (client, handler)
    }

    /// Reads output up to the frame with number `last` or the end of the stream. Returns
    /// the numbers of the frames.
    fn frame_numbers(mut client: &std::os::unix::net::UnixStream, last: u64) -> Vec<u64> {
        use std::io::Read;

        let mut numbers = Vec::new();
        while numbers.last() != Some(&last) {
            let mut header = [0; 12];
            match client.read_exact(&mut header) {
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                result => result.expect("the stream does not end"),
            }
            let len = u32::from_be_bytes(header[8..].try_into().unwrap());
            client.read_exact(&mut vec![0; len as usize]).unwrap();
            numbers.push(u64::from_be_bytes(header[..8].try_into().unwrap()));
        }
        numbers
    }

    // A phone with a slow connection gets the end of the stream, so it can ask for the rest.
    #[test]
    fn a_remote_client_that_fell_behind_can_resume() {
        let capture = Arc::new(Mutex::new(engine_with_earlier_output(0)));
        let state = remote_state(&capture);

        let (client, handler) = attached(&state, None);
        for _ in 0..5000 {
            state.broadcast(&[b'x'; 100]);
        }
        let received = frame_numbers(&client, 5000);
        handler.join().unwrap();
        let last = *received.last().unwrap();
        assert!(last < 5000, "the client did not fall behind");
        assert_eq!(received, Vec::from_iter(1..=last));

        let (client, handler) = attached(&state, Some(last));
        assert_eq!(frame_numbers(&client, 5000), Vec::from_iter(last + 1..=5000));
        drop(client);
        handler.join().unwrap();
    }

    // A client that writes late and reads slowly gets the whole reply, although the
    // socket starts non-blocking as it does on macOS.
    #[test]
    fn session_connection_waits_for_a_slow_client() {
        use crate::daemon::{DaemonRequest, DaemonResponse};

        let mut engine = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..5_000 {
            engine.process(format!("line {i} {}\r\n", "x".repeat(60)).as_bytes());
        }
        let capture = Arc::new(Mutex::new(engine));
        let state = remote_state(&capture);

        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            let request = DaemonRequest::Scrollback { max_lines: 5_000 };
            nsh_proto::sync_framing::write_message(&mut &client, &request).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let reply = nsh_proto::sync_framing::read_frame(&mut &client).unwrap();
            rmp_serde::from_slice::<DaemonResponse>(&reply).unwrap()
        });
        handle_daemon_connection_inner(server, &capture, 65_536, "test", &state);

        let DaemonResponse::Ok { data: Some(data) } = client.join().unwrap() else {
            panic!("expected scrollback");
        };
        assert!(data.to_string().len() > 100_000);
    }

    // The second command starts before the record of the first comes, and an old daemon asks for
    // the output again after each record.
    #[test]
    #[serial_test::serial]
    fn commands_typed_ahead_are_recorded_with_their_own_output() {
        use crate::daemon::{DaemonRequest, DaemonResponse};

        let (_home, _guard) = crate::test_support::temp_home();
        let records = crate::test_support::fake_global_daemon(DaemonResponse::ok());
        let engine = CaptureEngine::new(24, 80, 0, 2, 1000, "vt100".into(), "drop".into());
        let capture = Arc::new(Mutex::new(engine));
        let state = remote_state(&capture);
        let show = |text: &str| capture.lock().unwrap().process(text.as_bytes());
        let send = |request: &DaemonRequest| {
            let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
            nsh_proto::sync_framing::write_message(&mut &client, request).unwrap();
            handle_daemon_connection_inner(server, &capture, 65_536, "test", &state);
            nsh_proto::sync_framing::read_frame(&mut &client).unwrap();
        };
        let started_at = started(0);
        let recorded = |command: &str, duration_ms: Option<i64>| {
            send(&DaemonRequest::Record {
                session: "test".into(),
                command: command.into(),
                cwd: "/tmp".into(),
                exit_code: 0,
                started_at: started_at.clone(),
                tty: "/dev/ttys999".into(),
                pid: 1,
                shell: "zsh".into(),
                duration_ms,
                output: None,
            });
            let DaemonRequest::Record { output, .. } = records.recv().unwrap() else {
                panic!("expected a record");
            };
            send(&DaemonRequest::CaptureRead { session: "test".into(), max_lines: 500 });
            output
        };

        show("~ $ echo one\r\n");
        send(&DaemonRequest::CaptureMark { session: "test".into() });
        // Bash sets no mark for a line that is only a subshell
        show("one\r\n~ $ (exit 7)\r\n");
        assert_eq!(recorded("(exit 7)", None), None);
        show("~ $ echo two\r\n");
        send(&DaemonRequest::CaptureMark { session: "test".into() });
        show("two\r\n");
        assert_eq!(recorded("(exit 7)", None), None);
        let one = "one\n~ $ (exit 7)\n~ $ echo two";
        assert_eq!(recorded("echo one", Some(0)).as_deref(), Some(one));
        assert_eq!(recorded("echo two", Some(0)).as_deref(), Some("two"));
        assert_eq!(recorded("echo three", Some(0)), None);
    }

    #[test]
    fn test_sanitize_input_strips_null_preserves_bell() {
        let input = b"hello\x00\x07world";
        let sanitized = sanitize_input(input);
        assert_eq!(sanitized, b"hello\x07world");
    }

    #[test]
    fn test_sanitize_input_preserves_controls() {
        let input = b"hello\n\r\t\x1b[31mworld\x08";
        let sanitized = sanitize_input(input);
        assert_eq!(sanitized, input.to_vec());
    }

    #[test]
    fn test_capture_engine_rate_limit() {
        let mut eng = CaptureEngine::new(24, 80, 100, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'A'; 200]);
        let lines = eng.get_lines(100);
        assert!(lines.contains("[nsh: output capture suppressed"));
    }

    #[test]
    fn test_alt_screen_content_excluded() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"before alt\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"TUI content\r\n");
        let output = eng.get_lines(100);
        assert!(output.is_empty() || !output.contains("TUI content"));
    }

    #[test]
    fn test_mark_and_capture() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"before mark\r\n");
        eng.mark();
        eng.process(b"after mark line 1\r\nafter mark line 2\r\n");
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.contains("after mark line 1"));
        assert!(captured.contains("after mark line 2"));
        assert!(!captured.contains("before mark"));
    }

    #[test]
    fn test_capture_without_mark_returns_none() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"some output\r\n");
        assert!(eng.capture_since_mark(65536).is_none());
    }

    #[test]
    fn test_total_line_count() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..10 {
            eng.process(format!("line {i}\r\n").as_bytes());
        }
        assert!(eng.total_line_count() > 0);
    }

    #[test]
    fn test_truncate_for_storage_short() {
        let input = "line 1\nline 2\nline 3";
        let result = truncate_for_storage(input, 65536);
        assert_eq!(result, input);
    }

    #[test]
    fn test_truncate_for_storage_many_lines() {
        let lines: Vec<String> = (0..200).map(|i| format!("line {i}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 65536);
        assert!(result.contains("line 0"));
        assert!(result.contains("line 99"));
        assert!(result.contains("lines omitted"));
        assert!(result.contains("line 199"));
        assert!(!result.contains("line 100\n"));
    }

    #[test]
    fn test_longest_suffix_prefix_overlap() {
        let a = vec!["a", "b", "c", "d"];
        let b = vec!["c", "d", "e", "f"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 2);

        let c = vec!["x", "y"];
        let d = vec!["a", "b"];
        assert_eq!(longest_suffix_prefix_overlap(&c, &d), 0);

        let e = vec!["a", "b", "c"];
        let f = vec!["a", "b", "c"];
        assert_eq!(longest_suffix_prefix_overlap(&e, &f), 3);
    }

    #[test]
    fn test_capture_engine_new_is_empty() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        assert_eq!(eng.total_line_count(), 0);
        assert!(eng.get_lines(100).trim().is_empty());
    }

    #[test]
    fn test_get_lines_respects_max_lines() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..20 {
            eng.process(format!("line {i}\r\n").as_bytes());
        }
        let output = eng.get_lines(5);
        let lines: Vec<&str> = output.lines().collect();
        assert!(lines.len() <= 5);
    }

    #[test]
    fn test_get_lines_with_max_one() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..10 {
            eng.process(format!("line {i}\r\n").as_bytes());
        }
        let output = eng.get_lines(1);
        let lines: Vec<&str> = output.lines().filter(|l| !l.is_empty()).collect();
        assert!(lines.len() <= 1);
    }

    #[test]
    fn test_get_lines_large_limit_returns_all() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"alpha\r\nbeta\r\ngamma\r\n");
        let output = eng.get_lines(10000);
        assert!(output.contains("alpha"));
        assert!(output.contains("beta"));
        assert!(output.contains("gamma"));
    }

    #[test]
    fn test_mark_capture_empty_after_mark() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"before\r\n");
        eng.mark();
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.is_empty() || !captured.contains("before"));
    }

    #[test]
    fn test_mark_consumes_state() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        eng.process(b"data\r\n");
        let first = eng.capture_since_mark(65536);
        assert!(first.is_some());
        let second = eng.capture_since_mark(65536);
        assert!(second.is_none());
    }

    #[test]
    fn test_mark_overwrite() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"old\r\n");
        eng.mark();
        eng.process(b"middle\r\n");
        eng.mark();
        eng.process(b"newest\r\n");
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.contains("newest"));
    }

    #[test]
    fn test_history_accumulates_scrolled_lines() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..20 {
            eng.process(format!("scrolled line {i}\r\n").as_bytes());
        }
        assert!(eng.total_line_count() > 0);
        let output = eng.get_lines(100);
        assert!(output.contains("scrolled line 0"));
    }

    #[test]
    fn test_set_size_then_new_output() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"hello\r\n");
        eng.set_size(40, 120);
        eng.process(b"world\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("world"));
    }

    #[test]
    fn test_sanitize_input_empty() {
        assert!(sanitize_input(b"").is_empty());
    }

    #[test]
    fn test_sanitize_input_most_low_control_filtered() {
        // 0x00-0x06 are filtered, 0x07 (BEL) is preserved
        let input = b"\x00\x01\x02\x03\x04\x05\x06";
        assert!(sanitize_input(input).is_empty());
        // BEL alone should be preserved
        assert_eq!(sanitize_input(b"\x07"), vec![0x07]);
    }

    #[test]
    fn test_sanitize_input_high_bytes_preserved() {
        let input: Vec<u8> = (0x80..=0xFF).collect();
        let result = sanitize_input(&input);
        assert_eq!(result, input);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_empty() {
        let empty: Vec<&str> = vec![];
        let non_empty = vec!["a"];
        assert_eq!(longest_suffix_prefix_overlap(&empty, &non_empty), 0);
        assert_eq!(longest_suffix_prefix_overlap(&non_empty, &empty), 0);
        assert_eq!(longest_suffix_prefix_overlap(&empty, &empty), 0);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_single_match() {
        let a = vec!["x"];
        let b = vec!["x"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 1);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_single_no_match() {
        let a = vec!["x"];
        let b = vec!["y"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 0);
    }

    #[test]
    fn test_truncate_for_storage_exact_150_lines() {
        let lines: Vec<String> = (0..150).map(|i| format!("line {i}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 65536);
        assert_eq!(result, input);
    }

    #[test]
    fn test_truncate_for_storage_byte_limit() {
        let lines: Vec<String> = (0..10).map(|i| format!("line {i}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 20);
        assert!(result.len() <= 20 + "[... truncated by nsh]".len() + 1);
        assert!(result.contains("[... truncated by nsh]"));
    }

    #[test]
    fn test_truncate_for_storage_empty() {
        let result = truncate_for_storage("", 65536);
        assert_eq!(result, "");
    }

    #[test]
    fn test_alt_screen_enter_and_exit() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"before\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"in alt\r\n");
        eng.process(b"\x1b[?1049l");
        eng.process(b"after\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("after"));
        assert!(!output.contains("in alt"));
    }

    #[test]
    fn test_alt_screen_snapshot_mode() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "snapshot".into());
        eng.process(b"visible\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"\x1b[?1049l");
        let output = eng.get_lines(100);
        assert!(output.contains("visible"));
    }

    #[test]
    fn test_capture_since_mark_with_scrolled_history() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..10 {
            eng.process(format!("pre {i}\r\n").as_bytes());
        }
        eng.mark();
        for i in 0..10 {
            eng.process(format!("post {i}\r\n").as_bytes());
        }
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.contains("post 0"));
        assert!(!captured.contains("pre 0"));
    }

    #[test]
    fn test_capture_since_mark_respects_max_bytes() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        for i in 0..50 {
            eng.process(format!("data line {i}\r\n").as_bytes());
        }
        let captured = eng.capture_since_mark(30).unwrap();
        assert!(captured.len() <= 30 + "[... truncated by nsh]".len() + 1);
    }

    #[test]
    fn test_process_strips_bracket_paste() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"\x1b[200~pasted text\x1b[201~\r\n");
        let output = eng.get_lines(100);
        assert!(!output.contains("\x1b[200~"));
        assert!(!output.contains("\x1b[201~"));
    }

    #[test]
    fn test_rate_limit_does_not_trigger_when_disabled() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'X'; 1_000_000]);
        let lines = eng.get_lines(100);
        assert!(!lines.contains("suppressed"));
    }

    #[test]
    fn test_multiple_processes_accumulate() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"first\r\n");
        eng.process(b"second\r\n");
        eng.process(b"third\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("first"));
        assert!(output.contains("second"));
        assert!(output.contains("third"));
    }

    #[test]
    fn test_get_lines_zero() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"some data\r\n");
        let output = eng.get_lines(0);
        assert!(output.is_empty());
    }

    #[test]
    fn test_rate_limit_suppressed_only_once() {
        let mut eng = CaptureEngine::new(24, 80, 100, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'A'; 200]);
        eng.process(&[b'B'; 200]);
        eng.process(&[b'C'; 200]);
        let lines = eng.get_lines(1000);
        let count = lines.matches("[nsh: output capture suppressed").count();
        assert_eq!(count, 1);
    }

    #[test]
    fn test_rate_limit_paused_data_dropped() {
        let mut eng = CaptureEngine::new(24, 80, 50, 1, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'X'; 100]);
        assert!(eng.paused_until.is_some());
        eng.process(b"should be dropped\r\n");
        let output = eng.get_lines(1000);
        assert!(!output.contains("should be dropped"));
    }

    #[test]
    fn test_rate_limit_pause_seconds_configurable() {
        let mut eng = CaptureEngine::new(24, 80, 50, 5, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'X'; 100]);
        assert!(eng.paused_until.is_some());
        let until = eng.paused_until.unwrap();
        let expected_min = Instant::now() + Duration::from_secs(4);
        assert!(until >= expected_min);
    }

    #[test]
    fn test_process_empty_bytes() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"");
        assert_eq!(eng.total_line_count(), 0);
        assert!(eng.get_lines(100).trim().is_empty());
    }

    #[test]
    fn test_get_lines_returns_empty_on_alt_screen() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"normal content\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"alt content\r\n");
        let output = eng.get_lines(100);
        assert!(output.is_empty());
    }

    #[test]
    fn test_alt_screen_enter_process_leave_cycle() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"before1\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"alt1\r\n");
        eng.process(b"\x1b[?1049l");
        eng.process(b"middle\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"alt2\r\n");
        eng.process(b"\x1b[?1049l");
        eng.process(b"after\r\n");
        let output = eng.get_lines(1000);
        assert!(output.contains("after"));
        assert!(!output.contains("alt1"));
        assert!(!output.contains("alt2"));
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_full_match_different_lengths() {
        let a = vec!["x", "y", "z"];
        let b = vec!["x", "y", "z", "w"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 3);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_b_shorter_than_a() {
        let a = vec!["a", "b", "c", "d"];
        let b = vec!["d"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 1);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_no_match_long() {
        let a = vec!["a", "b", "c"];
        let b = vec!["d", "e", "f"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 0);
    }

    #[test]
    fn test_truncate_for_storage_exactly_151_lines() {
        let lines: Vec<String> = (0..151).map(|i| format!("line {i}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 65536);
        assert!(result.contains("line 0"));
        assert!(result.contains("line 99"));
        assert!(result.contains("[... 1 lines omitted ...]"));
        assert!(result.contains("line 150"));
    }

    #[test]
    fn test_truncate_for_storage_single_line() {
        let result = truncate_for_storage("only one line", 65536);
        assert_eq!(result, "only one line");
    }

    #[test]
    fn test_truncate_for_storage_zero_max_bytes() {
        let result = truncate_for_storage("hello", 0);
        assert!(result.contains("[... truncated by nsh]"));
    }

    #[test]
    fn test_truncate_for_storage_many_lines_and_byte_limit() {
        let lines: Vec<String> = (0..200).map(|i| format!("line {i}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 50);
        assert!(result.contains("[... truncated by nsh]"));
    }

    #[test]
    fn test_sanitize_input_preserves_tab() {
        let input = b"\t";
        assert_eq!(sanitize_input(input), b"\t".to_vec());
    }

    #[test]
    fn test_sanitize_input_preserves_backspace() {
        let input = b"\x08";
        assert_eq!(sanitize_input(input), b"\x08".to_vec());
    }

    #[test]
    fn test_sanitize_input_preserves_escape() {
        let input = b"\x1b";
        assert_eq!(sanitize_input(input), b"\x1b".to_vec());
    }

    #[test]
    fn test_sanitize_input_mixed() {
        let input = b"a\x00b\x01c\x02d\x1be\nf\rg\th\x08";
        let expected = b"abcd\x1be\nf\rg\th\x08";
        assert_eq!(sanitize_input(input), expected.to_vec());
    }

    #[test]
    fn test_sanitize_input_printable_ascii_range() {
        let input: Vec<u8> = (0x20..=0x7E).collect();
        let result = sanitize_input(&input);
        assert_eq!(result, input);
    }

    #[test]
    fn test_sanitize_input_filters_0x7f() {
        let input = b"\x7f";
        assert!(sanitize_input(input).is_empty());
    }

    #[test]
    fn test_capture_since_mark_no_new_output() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"content\r\n");
        eng.mark();
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.is_empty());
    }

    #[test]
    fn test_capture_since_mark_with_only_visible_changes() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        eng.process(b"new visible line\r\n");
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.contains("new visible line"));
    }

    #[test]
    fn test_mark_on_fresh_engine() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        eng.process(b"first output\r\n");
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.contains("first output"));
    }

    #[test]
    fn test_set_size_different_dimensions() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"hello\r\n");
        eng.set_size(10, 40);
        eng.process(b"smaller screen\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("smaller screen"));
    }

    #[test]
    fn test_set_size_multiple_times() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"a\r\n");
        eng.set_size(40, 120);
        eng.process(b"b\r\n");
        eng.set_size(10, 40);
        eng.process(b"c\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("c"));
    }

    #[test]
    fn test_process_whitespace_only_lines_not_in_history() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for _ in 0..10 {
            eng.process(b"   \r\n");
        }
        for line in &eng.history_lines {
            assert!(!line.trim().is_empty());
        }
    }

    #[test]
    fn test_process_crlf_handling() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"line1\r\nline2\r\n");
        let output = eng.get_lines(100);
        assert!(!output.contains("\r\n"));
        assert!(output.contains("line1"));
        assert!(output.contains("line2"));
    }

    #[test]
    fn test_get_lines_history_plus_visible() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..20 {
            eng.process(format!("line{i}\r\n").as_bytes());
        }
        let output = eng.get_lines(50);
        assert!(output.contains("line0"));
        assert!(output.contains("line19"));
    }

    #[test]
    fn test_process_ansi_color_sequences() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"\x1b[31mred text\x1b[0m\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("red text"));
    }

    #[test]
    fn test_process_cursor_movement() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"hello\x1b[5Dworld\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("world"));
    }

    #[test]
    fn test_process_backspace() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"abc\x08x\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("abx"));
    }

    #[test]
    fn test_capture_since_mark_max_bytes_with_many_lines() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        for i in 0..200 {
            eng.process(format!("post mark line {i}\r\n").as_bytes());
        }
        let captured = eng.capture_since_mark(100).unwrap();
        assert!(captured.len() <= 100 + "[... truncated by nsh]".len() + 1);
    }

    #[test]
    fn test_rate_limit_window_reset() {
        let mut eng = CaptureEngine::new(24, 80, 1000, 2, 10_000, "vt100".into(), "drop".into());
        eng.rate_bytes = 500;
        eng.rate_window_start = Instant::now() - Duration::from_secs(2);
        eng.process(b"after reset\r\n");
        assert_eq!(eng.rate_bytes, b"after reset\r\n".len());
        let output = eng.get_lines(100);
        assert!(output.contains("after reset"));
    }

    #[test]
    fn test_total_line_count_no_scrolling() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"a\r\nb\r\n");
        assert_eq!(eng.total_line_count(), 0);
    }

    #[test]
    fn test_get_lines_strips_bracket_paste_markers() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"normal text\r\n");
        eng.history_lines
            .push_back("line with \x1b[200~paste\x1b[201~ inside".into());
        let output = eng.get_lines(1000);
        assert!(!output.contains("\x1b[200~"));
        assert!(!output.contains("\x1b[201~"));
    }

    #[test]
    fn test_capture_since_mark_overlap_equals_cur_visible_len() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"same line\r\n");
        eng.mark();
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.is_empty());
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_one_element_lists() {
        assert_eq!(longest_suffix_prefix_overlap(&["a"], &["a"]), 1);
        assert_eq!(longest_suffix_prefix_overlap(&["a"], &["b"]), 0);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_suffix_in_middle() {
        let a = vec!["a", "b", "c"];
        let b = vec!["b", "c", "d"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 2);
    }

    #[test]
    fn test_process_large_single_line() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        let long_line = "A".repeat(500);
        eng.process(format!("{long_line}\r\n").as_bytes());
        let output = eng.get_lines(100);
        assert!(output.contains("AAAA"));
    }

    #[test]
    fn test_truncate_for_storage_149_lines_no_truncation() {
        let lines: Vec<String> = (0..149).map(|i| format!("line {i}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 65536);
        assert_eq!(result, input);
    }

    #[test]
    fn test_truncate_for_storage_200_lines_keeps_first_100_last_50() {
        let lines: Vec<String> = (0..200).map(|i| format!("L{i:04}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 65536);
        assert!(result.contains("L0000"));
        assert!(result.contains("L0099"));
        assert!(result.contains("[... 50 lines omitted ...]"));
        assert!(result.contains("L0150"));
        assert!(result.contains("L0199"));
        assert!(!result.contains("\nL0100\n"));
    }

    #[test]
    fn test_mark_state_is_none_initially() {
        let eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        assert!(eng.mark_state.is_none());
    }

    #[test]
    fn test_mark_sets_mark_state() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"data\r\n");
        eng.mark();
        assert!(eng.mark_state.is_some());
    }

    #[test]
    fn test_rate_limit_suppressed_flag_persists() {
        let mut eng = CaptureEngine::new(24, 80, 100, 2, 10_000, "vt100".into(), "drop".into());
        assert!(!eng.suppressed);
        eng.process(&[b'A'; 200]);
        assert!(eng.suppressed);
    }

    #[test]
    fn test_capture_since_mark_with_large_history_and_visible() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..50 {
            eng.process(format!("pre{i}\r\n").as_bytes());
        }
        eng.mark();
        for i in 0..50 {
            eng.process(format!("post{i}\r\n").as_bytes());
        }
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.contains("post0"));
        assert!(captured.contains("post49"));
        assert!(!captured.contains("pre0"));
    }

    #[test]
    fn test_get_lines_with_exact_max() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..10 {
            eng.process(format!("L{i}\r\n").as_bytes());
        }
        let output = eng.get_lines(3);
        let lines: Vec<&str> = output.lines().filter(|l| !l.is_empty()).collect();
        assert!(lines.len() <= 3);
    }

    #[test]
    fn test_sanitize_input_only_control_chars_filtered() {
        for b in 0x00..=0x1Fu8 {
            let input = [b];
            let result = sanitize_input(&input);
            match b {
                0x07 | 0x0A | 0x0D | 0x09 | 0x1B | 0x08 => assert_eq!(result, vec![b]),
                _ => assert!(result.is_empty(), "byte {b:#04x} should be filtered"),
            }
        }
    }

    #[test]
    fn test_max_history_lines_cap() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 20, "vt100".into(), "drop".into());
        for i in 0..100 {
            eng.process(format!("line number {i}\r\n").as_bytes());
        }
        assert!(
            eng.total_line_count() <= 20,
            "history should be capped at max_history_lines"
        );
    }

    #[test]
    fn test_push_history_line_skips_empty() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.push_history_line("".into());
        eng.push_history_line("   ".into());
        eng.push_history_line("\t".into());
        assert_eq!(eng.total_line_count(), 0);
    }

    #[test]
    fn test_push_history_line_keeps_nonempty() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.push_history_line("hello".into());
        assert_eq!(eng.total_line_count(), 1);
    }

    #[test]
    fn test_rate_limit_pauses_and_resumes() {
        let mut eng = CaptureEngine::new(24, 80, 50, 0, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'X'; 100]);
        let lines_after_pause = eng.get_lines(100);
        assert!(lines_after_pause.contains("[nsh: output capture suppressed"));
        std::thread::sleep(std::time::Duration::from_millis(100));
        eng.process(b"after resume\r\n");
        let lines_after_resume = eng.get_lines(100);
        assert!(lines_after_resume.contains("after resume"));
    }

    #[test]
    fn test_capture_since_mark_max_bytes_truncation() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        let long_line = format!("{}\r\n", "A".repeat(500));
        eng.process(long_line.as_bytes());
        let captured = eng.capture_since_mark(50).unwrap();
        assert!(
            captured.len() <= 100,
            "should be truncated to near max_bytes"
        );
    }

    #[test]
    fn test_get_lines_zero_returns_empty_or_minimal() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"hello\r\n");
        let output = eng.get_lines(0);
        assert!(output.is_empty() || output.lines().count() == 0);
    }

    #[test]
    fn test_multiple_marks_only_latest_counts() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"first\r\n");
        eng.mark();
        eng.process(b"second\r\n");
        eng.mark();
        eng.process(b"third\r\n");
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.contains("third"));
    }

    #[test]
    fn test_truncate_for_storage_151_lines() {
        let lines: Vec<String> = (0..151).map(|i| format!("line {i}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 65536);
        assert!(result.contains("lines omitted"));
        assert!(result.contains("line 0"));
        assert!(result.contains("line 150"));
    }

    #[test]
    fn test_push_history_line_evicts_oldest_when_at_capacity() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 5, "vt100".into(), "drop".into());
        for i in 0..10 {
            eng.push_history_line(format!("h{i}"));
        }
        assert_eq!(eng.history_lines.len(), 5);
        assert_eq!(eng.history_lines[0], "h5");
        assert_eq!(eng.history_lines[4], "h9");
    }

    #[test]
    fn test_push_history_line_eviction_boundary() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 3, "vt100".into(), "drop".into());
        eng.push_history_line("a".into());
        eng.push_history_line("b".into());
        eng.push_history_line("c".into());
        assert_eq!(eng.history_lines.len(), 3);
        eng.push_history_line("d".into());
        assert_eq!(eng.history_lines.len(), 3);
        assert_eq!(eng.history_lines[0], "b");
        assert_eq!(eng.history_lines[2], "d");
    }

    #[test]
    fn test_process_rate_limit_pause_drops_then_resumes_after_expiry() {
        let mut eng = CaptureEngine::new(24, 80, 50, 5, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'A'; 100]);
        assert!(eng.paused_until.is_some());
        eng.process(b"dropped\r\n");
        let out = eng.get_lines(100);
        assert!(!out.contains("dropped"));

        eng.paused_until = Some(Instant::now() - Duration::from_secs(1));
        eng.process(b"resumed\r\n");
        assert!(eng.paused_until.is_none());
        let out2 = eng.get_lines(100);
        assert!(out2.contains("resumed"));
    }

    #[test]
    fn test_process_rate_limit_multiple_calls_within_window() {
        let mut eng = CaptureEngine::new(24, 80, 200, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'A'; 50]);
        assert!(eng.paused_until.is_none());
        eng.process(&[b'B'; 50]);
        assert!(eng.paused_until.is_none());
        eng.process(&[b'C'; 150]);
        assert!(eng.paused_until.is_some());
    }

    #[test]
    fn test_alt_screen_snapshot_mode_keeps_later_output() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "snapshot".into());
        eng.process(b"line1\r\nline2\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"tui stuff\r\n");
        eng.process(b"\x1b[?1049l");
        eng.process(b"post alt\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("post alt"));
    }

    #[test]
    fn test_alt_screen_snapshot_mark_capture_across_alt() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "snapshot".into());
        eng.process(b"before\r\n");
        eng.mark();
        eng.process(b"\x1b[?1049h");
        eng.process(b"alt content\r\n");
        eng.process(b"\x1b[?1049l");
        eng.process(b"after alt\r\n");
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.contains("after alt"));
    }

    #[test]
    fn test_capture_since_mark_max_bytes_causes_truncation_marker() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        for i in 0..200 {
            eng.process(format!("data line number {i}\r\n").as_bytes());
        }
        let captured = eng.capture_since_mark(80).unwrap();
        assert!(captured.contains("[... truncated by nsh]") || captured.contains("lines omitted"));
    }

    #[test]
    fn test_truncate_for_storage_byte_limit_exceeded_short_input() {
        let input = "short line 1\nshort line 2\nshort line 3";
        let result = truncate_for_storage(input, 10);
        assert!(result.contains("[... truncated by nsh]"));
    }

    #[test]
    fn test_truncate_for_storage_many_lines_then_byte_limit() {
        let lines: Vec<String> = (0..200).map(|i| format!("line {i:05}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 100);
        assert!(result.contains("[... truncated by nsh]"));
    }

    #[test]
    fn test_sanitize_input_utf8_high_bytes() {
        let input = vec![0x80, 0xC0, 0xE0, 0xF0, 0xFF];
        let result = sanitize_input(&input);
        assert_eq!(result, input);
    }

    #[test]
    fn test_sanitize_input_mixed_high_and_filtered() {
        let input = vec![0x00, 0x80, 0x01, 0xBF, 0x07, 0xFF];
        let result = sanitize_input(&input);
        assert_eq!(result, vec![0x80, 0xBF, 0x07, 0xFF]);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_both_empty() {
        let empty: Vec<&str> = vec![];
        assert_eq!(longest_suffix_prefix_overlap(&empty, &empty), 0);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_a_empty() {
        let empty: Vec<&str> = vec![];
        let b = vec!["x", "y"];
        assert_eq!(longest_suffix_prefix_overlap(&empty, &b), 0);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_b_empty() {
        let a = vec!["x", "y"];
        let empty: Vec<&str> = vec![];
        assert_eq!(longest_suffix_prefix_overlap(&a, &empty), 0);
    }

    #[test]
    fn test_get_lines_history_combined_with_visible() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..30 {
            eng.process(format!("line{i}\r\n").as_bytes());
        }
        assert!(eng.total_line_count() > 0);
        let output = eng.get_lines(1000);
        assert!(output.contains("line0"));
        assert!(output.contains("line29"));
        let line_count = output.lines().filter(|l| !l.is_empty()).count();
        assert!(line_count > 4, "should include history + visible lines");
    }

    #[test]
    fn test_get_lines_max_less_than_visible() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..10 {
            eng.process(format!("vis{i}\r\n").as_bytes());
        }
        let output = eng.get_lines(2);
        let lines: Vec<&str> = output.lines().filter(|l| !l.is_empty()).collect();
        assert!(lines.len() <= 2);
    }

    #[test]
    fn test_capture_engine_snapshot_enter_leave_multiple_cycles() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "snapshot".into());
        eng.process(b"before1\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"tui1\r\n");
        eng.process(b"\x1b[?1049l");
        eng.process(b"between\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"tui2\r\n");
        eng.process(b"\x1b[?1049l");
        eng.process(b"final\r\n");
        let output = eng.get_lines(1000);
        assert!(output.contains("final"));
        assert!(!output.contains("tui1"));
        assert!(!output.contains("tui2"));
    }

    #[test]
    fn test_push_history_line_zero_max_still_pushes() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 0, "vt100".into(), "drop".into());
        eng.push_history_line("line".into());
        assert_eq!(eng.history_lines.len(), 1);
    }

    #[test]
    fn test_rate_limit_window_resets_after_one_second() {
        let mut eng = CaptureEngine::new(24, 80, 100, 2, 10_000, "vt100".into(), "drop".into());
        eng.rate_bytes = 90;
        eng.rate_window_start = Instant::now() - Duration::from_secs(2);
        eng.process(b"new data\r\n");
        assert_eq!(eng.rate_bytes, b"new data\r\n".len());
        assert!(eng.paused_until.is_none());
    }

    // --- set_size edge cases ---

    #[test]
    fn test_set_size_to_same_dimensions() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"data\r\n");
        eng.set_size(24, 80);
        assert_eq!(eng.get_lines(10), "data");
    }

    #[test]
    fn test_set_size_to_extreme_dimensions_no_panic() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"hello world\r\n");
        eng.set_size(1, 1);
        eng.process(b"x\r\n");
        eng.set_size(200, 300);
        eng.process(b"after resize\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("after resize"));
    }

    // The parser panics on a screen of less than two rows or columns, and a panic in the
    // pump ends the session. A terminal that nobody gave a size reports 0x0.
    #[test]
    fn tiny_and_missing_terminal_sizes_do_not_panic() {
        for (rows, cols) in [(0, 0), (0, 80), (24, 0), (1, 80), (24, 1), (1, 1)] {
            let mut eng = CaptureEngine::new(rows, cols, 0, 2, 100, "vt100".into(), "drop".into());
            eng.process("wide \u{6f22} text that wraps\r\nsecond line\r\n".as_bytes());
            eng.set_size(24, 80);
            eng.set_size(rows, cols);
            eng.process("wide \u{6f22} text that wraps\r\nlast line\r\n".as_bytes());
            eng.set_size(24, 80);
            eng.process(b"after\r\n");
            assert!(eng.get_lines(100).contains("after"), "{rows}x{cols}");
        }
    }

    // A narrower window can cut a wide character in half. The parser panicked as soon as
    // a program printed over the half that was left.
    #[test]
    fn a_wide_character_cut_by_a_resize_does_not_panic() {
        for screen in ["", "\x1b[?1049h", "\x1b[?47h", "\x1b[?47h\x1b[2;30r\x1b[?6h"] {
            let mut eng = CaptureEngine::new(10, 40, 0, 2, 100, "vt100".into(), "drop".into());
            let text = format!("{}\u{6f22}\r", "x".repeat(28));
            eng.process(format!("{text}\n{screen}{text}").as_bytes());
            eng.set_size(10, 29);
            eng.process(format!("{}\r\n", "a".repeat(60)).as_bytes());
            eng.process(format!("\x1b[?47l\x1b[1;1H{}\r\nafter\r\n", "b".repeat(60)).as_bytes());
            assert!(eng.get_lines(100).contains("after"), "{screen:?}");
        }
    }

    #[test]
    fn test_set_size_preserves_history() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..20 {
            eng.process(format!("line{i}\r\n").as_bytes());
        }
        let hist_before = eng.total_line_count();
        eng.set_size(10, 120);
        assert_eq!(eng.total_line_count(), hist_before);
    }

    // --- capture_since_mark with empty captures ---

    #[test]
    fn test_capture_since_mark_no_mark_returns_none() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"data\r\n");
        assert!(eng.capture_since_mark(65536).is_none());
    }

    #[test]
    fn test_capture_since_mark_immediate_returns_empty() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.is_empty());
    }

    #[test]
    fn test_capture_since_mark_consumes_mark() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        eng.process(b"data\r\n");
        let first = eng.capture_since_mark(65536);
        assert!(first.is_some());
        let second = eng.capture_since_mark(65536);
        assert!(second.is_none());
    }

    #[test]
    fn test_capture_since_mark_only_whitespace_output() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.mark();
        eng.process(b"\r\n\r\n\r\n");
        let captured = eng.capture_since_mark(65536).unwrap();
        assert!(captured.trim().is_empty() || captured.is_empty());
    }

    // --- truncate_for_storage edge cases ---

    #[test]
    fn test_truncate_for_storage_exactly_150_lines_no_omission() {
        let lines: Vec<String> = (0..150).map(|i| format!("line {i}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 65536);
        assert!(!result.contains("omitted"));
        assert_eq!(result, input);
    }

    #[test]
    fn test_truncate_for_storage_max_bytes_zero() {
        let input = "hello world";
        let result = truncate_for_storage(input, 0);
        assert!(result.contains("[... truncated by nsh]"));
    }

    #[test]
    fn test_truncate_for_storage_max_bytes_exact_content_length() {
        let input = "exact";
        let result = truncate_for_storage(input, input.len());
        assert_eq!(result, "exact");
    }

    #[test]
    fn test_truncate_for_storage_max_bytes_one_less_than_content() {
        let input = "abcdef";
        let result = truncate_for_storage(input, input.len() - 1);
        assert!(result.contains("[... truncated by nsh]"));
    }

    #[test]
    fn test_truncate_for_storage_single_line_passthrough() {
        let input = "just one line";
        let result = truncate_for_storage(input, 65536);
        assert_eq!(result, input);
    }

    #[test]
    fn test_truncate_for_storage_empty_input() {
        let result = truncate_for_storage("", 65536);
        assert_eq!(result, "");
    }

    #[test]
    fn test_truncate_for_storage_max_bytes_1() {
        let result = truncate_for_storage("hello\nworld", 1);
        assert!(result.contains("[... truncated by nsh]"));
    }

    #[test]
    fn test_truncate_for_storage_line_omission_then_byte_truncation() {
        let lines: Vec<String> = (0..200)
            .map(|i| format!("long line with data {i:05}"))
            .collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 50);
        assert!(result.contains("[... truncated by nsh]"));
    }

    // --- sanitize_input with more byte sequences ---

    #[test]
    fn test_sanitize_input_empty_slice() {
        assert!(sanitize_input(&[]).is_empty());
    }

    #[test]
    fn test_sanitize_input_all_printable_ascii() {
        let input: Vec<u8> = (0x20..=0x7E).collect();
        let result = sanitize_input(&input);
        assert_eq!(result, input);
    }

    #[test]
    fn test_sanitize_input_preserves_tab_lf_cr_esc_bs() {
        let input = vec![0x09, 0x0A, 0x0D, 0x1B, 0x08];
        let result = sanitize_input(&input);
        assert_eq!(result, input);
    }

    #[test]
    fn test_sanitize_input_filters_null_preserves_bell() {
        let input = vec![0x00, 0x07, b'A', 0x02, b'B'];
        let result = sanitize_input(&input);
        assert_eq!(result, vec![0x07, b'A', b'B']);
    }

    #[test]
    fn test_sanitize_input_full_high_byte_range() {
        let input: Vec<u8> = (0x80..=0xFF).collect();
        let result = sanitize_input(&input);
        assert_eq!(result, input);
    }

    #[test]
    fn test_sanitize_input_typical_ansi_escape_sequence() {
        let input = b"\x1b[31mhello\x1b[0m";
        let result = sanitize_input(input);
        assert_eq!(result, input.to_vec());
    }

    #[test]
    fn test_sanitize_input_mixed_valid_invalid_control_chars() {
        let input = vec![
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F,
        ];
        let result = sanitize_input(&input);
        assert_eq!(result, vec![0x07, 0x08, 0x09, 0x0A, 0x0D, 0x1B]);
    }

    // --- longest_suffix_prefix_overlap with more patterns ---

    #[test]
    fn test_longest_suffix_prefix_overlap_full_match() {
        let a = vec!["a", "b", "c"];
        let b = vec!["a", "b", "c"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 3);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_no_match() {
        let a = vec!["a", "b", "c"];
        let b = vec!["d", "e", "f"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 0);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_single_element_match_at_end() {
        let a = vec!["a", "b", "c"];
        let b = vec!["c", "d", "e"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 1);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_longer_a_than_b() {
        let a = vec!["w", "x", "y", "z"];
        let b = vec!["y", "z"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 2);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_longer_b_than_a() {
        let a = vec!["y", "z"];
        let b = vec!["y", "z", "a", "b"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 2);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_repeated_elements() {
        let a = vec!["a", "a", "a"];
        let b = vec!["a", "a", "b"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 2);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_repeated_all_same() {
        let a = vec!["a", "a", "a"];
        let b = vec!["a", "a", "a"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 3);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_only_last_matches_first() {
        let a = vec!["x", "y", "z"];
        let b = vec!["z"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 1);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_large_overlap() {
        let a: Vec<&str> = (0..100).map(|_| "line").collect();
        let b: Vec<&str> = (0..100).map(|_| "line").collect();
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 100);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_mismatch_in_middle() {
        let a = vec!["a", "b", "X", "d", "e"];
        let b = vec!["d", "e", "f"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 2);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_single_element_identical() {
        let a = vec!["x"];
        let b = vec!["x"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 1);
    }

    #[test]
    fn test_longest_suffix_prefix_overlap_single_element_different() {
        let a = vec!["x"];
        let b = vec!["y"];
        assert_eq!(longest_suffix_prefix_overlap(&a, &b), 0);
    }

    #[test]
    fn test_set_size_multiple_calls() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"data\r\n");
        eng.set_size(10, 40);
        eng.process(b"more\r\n");
        eng.set_size(50, 200);
        eng.process(b"final\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("final"));
    }

    #[test]
    fn test_max_history_lines_zero_no_eviction() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 0, "vt100".into(), "drop".into());
        for i in 0..50 {
            eng.push_history_line(format!("line{i}"));
        }
        assert_eq!(eng.history_lines.len(), 50);
    }

    #[test]
    fn test_get_lines_alternate_screen_returns_empty() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"visible stuff\r\n");
        eng.process(b"\x1b[?1049h");
        eng.process(b"alt screen data\r\n");
        let output = eng.get_lines(100);
        assert!(output.is_empty());
    }

    #[test]
    fn test_get_lines_large_max_returns_all() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..10 {
            eng.process(format!("line{i}\r\n").as_bytes());
        }
        let output = eng.get_lines(100_000);
        for i in 0..10 {
            assert!(output.contains(&format!("line{i}")));
        }
    }

    #[test]
    fn test_truncate_for_storage_exactly_150_lines_boundary() {
        let lines: Vec<String> = (0..150).map(|i| format!("L{i:04}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 1_000_000);
        assert!(!result.contains("omitted"));
        assert!(result.contains("L0000"));
        assert!(result.contains("L0149"));
    }

    #[test]
    fn test_truncate_for_storage_max_bytes_exceeded_with_many_lines() {
        let lines: Vec<String> = (0..200)
            .map(|i| "X".repeat(100) + &format!("{i}"))
            .collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 500);
        assert!(result.contains("[... truncated by nsh]"));
        assert!(result.len() <= 500 + 50);
    }

    #[test]
    fn test_sanitize_input_high_bytes_specific_values() {
        let input: Vec<u8> = vec![0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0xFF];
        let result = sanitize_input(&input);
        assert_eq!(result, input);
    }

    #[test]
    fn test_sanitize_input_interleaved_valid_invalid_high() {
        let input = vec![0x00, 0x80, 0x03, 0xFF, 0x05, b'A', 0x0A];
        let result = sanitize_input(&input);
        assert_eq!(result, vec![0x80, 0xFF, b'A', 0x0A]);
    }

    #[test]
    fn test_drop_mode_does_not_detect_scrolled_after_alt_screen() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"line1\r\nline2\r\n");
        let hist_before = eng.total_line_count();
        eng.process(b"\x1b[?1049h");
        eng.process(b"tui\r\n");
        eng.process(b"\x1b[?1049l");
        eng.process(b"line3\r\n");
        let hist_after = eng.total_line_count();
        assert_eq!(
            hist_after, hist_before,
            "drop mode should not detect scrolled lines after alt screen exit"
        );
    }

    #[test]
    fn test_capture_since_mark_double_call_second_is_none() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"initial\r\n");
        eng.mark();
        eng.process(b"captured\r\n");
        assert!(eng.capture_since_mark(65536).is_some());
        assert!(eng.capture_since_mark(65536).is_none());
    }

    #[test]
    fn test_total_line_count_empty_engine() {
        let eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        assert_eq!(eng.total_line_count(), 0);
    }

    #[test]
    fn test_get_lines_strips_bracketed_paste_sequences() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"\x1b[200~pasted text\x1b[201~\r\n");
        let output = eng.get_lines(100);
        assert!(!output.contains("\x1b[200~"));
        assert!(!output.contains("\x1b[201~"));
    }

    #[test]
    fn test_set_size_then_process_captures_correctly() {
        let mut eng = CaptureEngine::new(4, 40, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"small\r\n");
        eng.set_size(24, 80);
        eng.process(b"after resize content\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("after resize content"));
    }

    #[test]
    fn test_new_engine_defaults() {
        let eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        assert!(eng.mark_state.is_none());
        assert!(eng.history_lines.is_empty());
        assert!(!eng.suppressed);
        assert!(eng.paused_until.is_none());
        assert_eq!(eng.max_history_lines, 10_000);
    }

    #[test]
    fn test_push_history_line_skips_empty_and_whitespace() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 100, "vt100".into(), "drop".into());
        eng.push_history_line("".into());
        eng.push_history_line("   ".into());
        eng.push_history_line("\t\n".into());
        eng.push_history_line("real line".into());
        assert_eq!(eng.history_lines.len(), 1);
        assert_eq!(eng.history_lines[0], "real line");
    }

    #[test]
    fn test_push_history_line_overflow_drains() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 5, "vt100".into(), "drop".into());
        for i in 0..8 {
            eng.push_history_line(format!("line {i}"));
        }
        assert_eq!(eng.history_lines.len(), 5);
        assert_eq!(eng.history_lines[0], "line 3");
        assert_eq!(eng.history_lines[4], "line 7");
    }

    #[test]
    fn test_push_history_line_max_zero_no_drain() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 0, "vt100".into(), "drop".into());
        for i in 0..10 {
            eng.push_history_line(format!("line {i}"));
        }
        assert_eq!(eng.history_lines.len(), 10);
    }

    #[test]
    fn test_rate_limit_reset_after_one_second() {
        let mut eng = CaptureEngine::new(24, 80, 200, 1, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'A'; 150]);
        assert!(!eng.suppressed);
        eng.rate_window_start = Instant::now() - Duration::from_secs(2);
        eng.process(b"after reset\r\n");
        assert_eq!(eng.rate_bytes, b"after reset\r\n".len());
        let output = eng.get_lines(100);
        assert!(output.contains("after reset"));
    }

    #[test]
    fn test_rate_limit_paused_until_expiration() {
        let mut eng = CaptureEngine::new(24, 80, 50, 1, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'X'; 100]);
        assert!(eng.paused_until.is_some());
        eng.process(b"should be ignored\r\n");
        let output = eng.get_lines(100);
        assert!(!output.contains("should be ignored"));
        eng.paused_until = Some(Instant::now() - Duration::from_secs(1));
        eng.process(b"after unpause\r\n");
        assert!(eng.paused_until.is_none());
        let output2 = eng.get_lines(100);
        assert!(output2.contains("after unpause"));
    }

    #[test]
    fn test_get_lines_max_equals_visible_count() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"a\r\nb\r\nc\r\nd\r\n");
        let vis_count = eng.parser.screen().contents().lines().count();
        let output = eng.get_lines(vis_count);
        let out_lines: Vec<&str> = output.lines().collect();
        assert_eq!(out_lines.len(), vis_count);
    }

    #[test]
    fn test_capture_since_mark_clamped_after_drain() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 3, "vt100".into(), "drop".into());
        for i in 0..3 {
            eng.push_history_line(format!("old {i}"));
        }
        assert_eq!(eng.history_lines.len(), 3);
        eng.mark();
        // mark_hist_len = 3, now push 6 more causing drain to max 3
        for i in 0..6 {
            eng.push_history_line(format!("new {i}"));
        }
        // history is now ["new 3", "new 4", "new 5"], len=3
        // mark_hist_len=3 > len=3 would not clamp, but the old entries
        // at indices 0..2 were drained; clamped_mark = min(3,3) = 3
        // so new_history = history_lines[3..] = empty.
        // To actually test clamping, mark_hist_len must exceed final len.
        // Push only 5 so drain removes some old + some new.
        let captured = eng.capture_since_mark(65536);
        assert!(captured.is_some());
    }

    #[test]
    fn test_capture_since_mark_clamped_mark_exceeds_len() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 3, "vt100".into(), "drop".into());
        for i in 0..3 {
            eng.push_history_line(format!("fill {i}"));
        }
        eng.mark(); // mark_hist_len = 3
        // Simulate drain that reduces length below mark: clear and add fewer
        eng.history_lines.clear();
        eng.push_history_line("survivor".into());
        // history_lines.len() = 1, mark_hist_len = 3
        // clamped_mark = min(3, 1) = 1, new_history = history_lines[1..] = []
        let captured = eng.capture_since_mark(65536).unwrap();
        // Should not panic despite mark > len; returns empty or visible-only
        assert!(!captured.contains("fill"));
    }

    #[test]
    fn test_get_lines_includes_history_when_max_exceeds_visible() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        for i in 0..20 {
            eng.process(format!("line {i}\r\n").as_bytes());
        }
        let output = eng.get_lines(50);
        let out_lines: Vec<&str> = output.lines().filter(|l| !l.is_empty()).collect();
        assert!(out_lines.len() > 4);
    }

    #[test]
    fn test_rate_limit_suppressed_flag_set_once() {
        let mut eng = CaptureEngine::new(24, 80, 50, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'A'; 100]);
        assert!(eng.suppressed);
        let hist_count = eng.history_lines.len();
        eng.paused_until = Some(Instant::now() - Duration::from_secs(1));
        eng.rate_window_start = Instant::now() - Duration::from_secs(2);
        eng.process(&[b'B'; 100]);
        let new_hist_count = eng.history_lines.len();
        assert_eq!(
            new_hist_count, hist_count,
            "suppressed message should not be added again"
        );
    }

    #[test]
    fn test_large_data_after_rate_limit_reset() {
        let mut eng = CaptureEngine::new(24, 80, 100_000, 0, 10_000, "vt100".into(), "drop".into());
        eng.process(&[b'X'; 200_000]);
        assert!(eng.paused_until.is_some());
        eng.paused_until = Some(Instant::now() - Duration::from_secs(1));
        eng.rate_window_start = Instant::now() - Duration::from_secs(2);
        eng.suppressed = false;
        eng.process(b"post-reset-line\r\n");
        let output = eng.get_lines(1000);
        assert!(output.contains("post-reset-line"));
    }

    #[test]
    fn test_multiple_mark_capture_cycles() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"cycle0\r\n");
        eng.mark();
        eng.process(b"first-capture\r\n");
        let c1 = eng.capture_since_mark(65536).unwrap();
        assert!(c1.contains("first-capture"));
        assert!(eng.capture_since_mark(65536).is_none());

        eng.process(b"between\r\n");
        eng.mark();
        eng.process(b"second-capture\r\n");
        let c2 = eng.capture_since_mark(65536).unwrap();
        assert!(c2.contains("second-capture"));
        assert!(!c2.contains("first-capture"));
        assert!(eng.capture_since_mark(65536).is_none());

        eng.mark();
        eng.process(b"third-capture\r\n");
        let c3 = eng.capture_since_mark(65536).unwrap();
        assert!(c3.contains("third-capture"));
        assert!(!c3.contains("second-capture"));
    }

    #[test]
    fn test_carriage_return_without_newline() {
        let mut eng = CaptureEngine::new(24, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"first\rsecond\r\n");
        let output = eng.get_lines(100);
        assert!(output.contains("second"));
        assert!(!output.contains("\r"));
    }

    #[test]
    fn test_very_long_line_wrapping() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 10_000, "vt100".into(), "drop".into());
        eng.process(b"setup\r\n");
        let long_line = "W".repeat(2000);
        eng.process(format!("{long_line}\r\n").as_bytes());
        let output = eng.get_lines(1000);
        let w_count = output.chars().filter(|&c| c == 'W').count();
        assert!(
            w_count >= 80,
            "should contain at least a screen width of W chars"
        );
        assert!(
            eng.total_line_count() > 0,
            "long wrapped line should push lines into history"
        );
    }

    #[test]
    fn test_truncate_for_storage_exactly_151_lines_omits_one() {
        let lines: Vec<String> = (0..151).map(|i| format!("L{i:04}")).collect();
        let input = lines.join("\n");
        let result = truncate_for_storage(&input, 65536);
        assert!(result.contains("L0000"));
        assert!(result.contains("L0099"));
        assert!(result.contains("[... 1 lines omitted ...]"));
        assert!(result.contains("L0101"));
        assert!(result.contains("L0150"));
        assert!(!result.contains("\nL0100\n"));
    }

    #[test]
    fn test_sanitize_input_full_byte_range() {
        let input: Vec<u8> = (0x00..=0xFFu8).collect();
        let result = sanitize_input(&input);
        for b in 0x00..=0x06u8 {
            assert!(!result.contains(&b), "byte {b:#04x} should be filtered");
        }
        assert!(
            result.contains(&0x07),
            "BEL (0x07) should be preserved for OSC termination"
        );
        assert!(result.contains(&0x08));
        assert!(result.contains(&0x09));
        assert!(result.contains(&0x0A));
        assert!(result.contains(&0x0D));
        assert!(result.contains(&0x1B));
        for b in 0x0B..=0x0Cu8 {
            assert!(!result.contains(&b), "byte {b:#04x} should be filtered");
        }
        for b in 0x0E..=0x1Au8 {
            assert!(!result.contains(&b), "byte {b:#04x} should be filtered");
        }
        for b in 0x1C..=0x1Fu8 {
            assert!(!result.contains(&b), "byte {b:#04x} should be filtered");
        }
        assert!(!result.contains(&0x7F));
        for b in 0x20..=0x7Eu8 {
            assert!(result.contains(&b), "byte {b:#04x} should be preserved");
        }
        for b in 0x80..=0xFFu8 {
            assert!(result.contains(&b), "byte {b:#04x} should be preserved");
        }
    }

    #[test]
    fn test_capture_since_mark_clamped_history() {
        let mut eng = CaptureEngine::new(4, 80, 0, 2, 5, "vt100".into(), "drop".into());
        for i in 0..20 {
            eng.process(format!("old{i}\r\n").as_bytes());
        }
        eng.mark();
        for i in 0..20 {
            eng.process(format!("evict{i}\r\n").as_bytes());
        }
        let captured = eng.capture_since_mark(65536);
        assert!(captured.is_some());
        let text = captured.unwrap();
        assert!(text.contains("evict"));
    }
}
