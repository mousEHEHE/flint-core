//! Turns terminal output into plain lines of text.

use std::time::Duration;

use alacritty_terminal::event::VoidListener;
use alacritty_terminal::grid::Dimensions as _;
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::test::TermSize;
use alacritty_terminal::term::{Config, Term, TermMode};
use alacritty_terminal::vte::ansi::{
    CharsetIndex, ClearMode, Handler, LineClearMode, NamedPrivateMode, PrivateMode, Processor,
    StandardCharset, Timeout,
};

/// More than any command being edited wraps to.
const ROWS: usize = 24;

/// A longer line is written in parts, so that output without line ends takes little memory.
const MAX_WRAPPED_ROWS: usize = 1000;

const ALTERNATE_SCREEN: PrivateMode =
    PrivateMode::Named(NamedPrivateMode::SwapScreenAndSetRestoreCursor);

/// A recording needs no whole frames, so output in a synchronized update is not held back.
#[derive(Default)]
struct NoSync;

impl Timeout for NoSync {
    fn set_timeout(&mut self, _: Duration) {}
    fn clear_timeout(&mut self) {}
    fn pending_timeout(&self) -> bool {
        false
    }
}

pub(super) struct LineRecorder {
    processor: Processor<NoSync>,
    line: CurrentLine,
}

impl LineRecorder {
    pub(super) fn new() -> Self {
        let config = Config {
            // The limit is `MAX_WRAPPED_ROWS`; a narrower window can make more rows of them.
            scrolling_history: 100 * MAX_WRAPPED_ROWS,
            ..Config::default()
        };
        Self {
            processor: Processor::new(),
            line: CurrentLine {
                term: Term::new(config, &TermSize::new(80, ROWS), VoidListener),
                lowest_row: 0,
                is_at_start: true,
                has_other_charset: false,
                finished: String::new(),
            },
        }
    }

    pub(super) fn feed(&mut self, output: &[u8]) {
        for line in output.split_inclusive(|byte| *byte == b'\n') {
            if let Some(text) = plain_line(line).filter(|_| self.line.can_skip_terminal()) {
                self.line.push_finished(text);
                continue;
            }
            let (text, end) = match line.strip_suffix(b"\n") {
                Some(text) => (text, b"\n".as_slice()),
                None => (line, b"".as_slice()),
            };
            self.processor.advance(&mut self.line, text);
            // Only this line end may set it: one inside an escape sequence ends no line.
            self.line.is_at_start = false;
            self.processor.advance(&mut self.line, end);
        }
    }

    pub(super) fn resize(&mut self, cols: u16) {
        let size = TermSize::new(usize::from(cols.max(2)), ROWS);
        self.line.term.resize(size);
        self.line.lowest_row = ROWS as i32 - 1;
    }

    pub(super) fn take_finished(&mut self) -> String {
        std::mem::take(&mut self.line.finished)
    }

    /// The last line has no end of its own.
    pub(super) fn finish(&mut self) {
        self.line.unset_private_mode(ALTERNATE_SCREEN);
        self.line.end_unless_empty();
    }
}

/// A whole line of ASCII without escapes, as most output is.
fn plain_line(line: &[u8]) -> Option<&str> {
    let text = line.strip_suffix(b"\n")?;
    let text = text.strip_suffix(b"\r").unwrap_or(text);
    let is_plain = text.iter().all(|byte| matches!(byte, b' '..=b'~'));
    std::str::from_utf8(text).ok().filter(|_| is_plain)
}

/// The line being printed, on a terminal of its own that never has more than this line: it
/// starts in the first row, and a long one wraps as it does on screen.
struct CurrentLine {
    term: Term<VoidListener>,
    /// No text is below it.
    lowest_row: i32,
    /// The last byte ended a line.
    is_at_start: bool,
    /// Letters may stand for something else, as box lines.
    has_other_charset: bool,
    finished: String,
}

impl CurrentLine {
    fn is_alternate(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    fn row(&self) -> i32 {
        self.term.grid().cursor.point.line.0
    }

    fn note_row(&mut self) {
        self.lowest_row = self.lowest_row.max(self.row());
    }

    /// The last row with text, or the cursor's when that is lower.
    fn last_row(&self) -> i32 {
        let row = self.row();
        (row + 1..=self.lowest_row)
            .rev()
            .find(|below| !self.term.grid()[Line(*below)].is_clear())
            .unwrap_or(row)
    }

    fn text(&self) -> String {
        let start = Point::new(self.term.topmost_line(), Column(0));
        let end = Point::new(Line(self.last_row()), self.term.last_column());
        self.term.bounds_to_string(start, end)
    }

    fn clear(&mut self) {
        let lowest_row = Line(self.lowest_row);
        let grid = self.term.grid_mut();
        grid.reset_region(..=lowest_row);
        if grid.history_size() > 0 {
            grid.clear_history();
        }
        self.term.goto(0, 0);
        self.lowest_row = 0;
    }

    /// The terminal is several times slower than copying the line.
    fn can_skip_terminal(&self) -> bool {
        self.is_at_start && !self.has_other_charset
    }

    fn push_finished(&mut self, text: &str) {
        self.finished.push_str(text.trim_end_matches([' ', '\n']));
        self.finished.push('\n');
    }

    fn end(&mut self) {
        let text = self.text();
        self.push_finished(&text);
        self.clear();
    }

    fn end_unless_empty(&mut self) {
        if !self.text().trim().is_empty() {
            self.end();
        }
    }
}

/// What is not here does nothing: colours, titles, jumps across the screen.
impl Handler for CurrentLine {
    fn input(&mut self, c: char) {
        if self.is_alternate() {
            return;
        }
        let is_row_full = self.term.grid().cursor.input_needs_wrap;
        if is_row_full && self.term.history_size() >= MAX_WRAPPED_ROWS {
            let part = self.text();
            self.finished.push_str(&part);
            self.clear();
        }
        self.term.input(c);
        self.note_row();
    }

    fn put_tab(&mut self, count: u16) {
        self.term.put_tab(count);
        if !self.is_alternate() {
            self.note_row();
        }
    }

    fn linefeed(&mut self) {
        if self.is_alternate() {
            return;
        }
        // A shell goes down like this too, inside a command that wraps.
        match self.last_row() > self.row() {
            true => self.term.move_down(1),
            false => {
                self.end();
                self.is_at_start = true;
            }
        }
    }

    fn move_down(&mut self, rows: usize) {
        let rows_below = (self.last_row() - self.row()) as usize;
        self.term.move_down(rows.min(rows_below));
    }

    fn move_down_and_cr(&mut self, rows: usize) {
        self.move_down(rows);
        self.term.carriage_return();
    }

    fn move_up(&mut self, rows: usize) {
        self.term.move_up(rows);
    }

    fn move_up_and_cr(&mut self, rows: usize) {
        self.term.move_up_and_cr(rows);
    }

    fn move_forward(&mut self, cols: usize) {
        self.term.move_forward(cols);
    }

    fn move_backward(&mut self, cols: usize) {
        self.term.move_backward(cols);
    }

    fn goto_col(&mut self, col: usize) {
        self.term.goto_col(col);
    }

    fn backspace(&mut self) {
        self.term.backspace();
    }

    fn carriage_return(&mut self) {
        self.term.carriage_return();
    }

    fn insert_blank(&mut self, count: usize) {
        self.term.insert_blank(count);
    }

    fn erase_chars(&mut self, count: usize) {
        self.term.erase_chars(count);
    }

    fn delete_chars(&mut self, count: usize) {
        self.term.delete_chars(count);
    }

    fn clear_line(&mut self, mode: LineClearMode) {
        self.term.clear_line(mode);
    }

    fn clear_screen(&mut self, mode: ClearMode) {
        match mode {
            ClearMode::Below => self.term.clear_screen(mode),
            // Ctrl-L: the prompt that follows is a new line.
            ClearMode::All if !self.is_alternate() => self.end_unless_empty(),
            _ => {}
        }
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        if matches!(mode.raw(), 47 | 1047 | 1049) {
            self.term.set_private_mode(ALTERNATE_SCREEN);
        }
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        if matches!(mode.raw(), 47 | 1047 | 1049) {
            self.term.unset_private_mode(ALTERNATE_SCREEN);
        }
    }

    fn reset_state(&mut self) {
        self.term.unset_private_mode(ALTERNATE_SCREEN);
    }

    fn configure_charset(&mut self, index: CharsetIndex, charset: StandardCharset) {
        self.has_other_charset |= charset != StandardCharset::Ascii;
        self.term.configure_charset(index, charset);
    }

    fn set_active_charset(&mut self, index: CharsetIndex) {
        self.term.set_active_charset(index);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_at(cols: u16, chunks: &[&[u8]]) -> String {
        let mut recorder = LineRecorder::new();
        recorder.resize(cols);
        for chunk in chunks {
            recorder.feed(chunk);
        }
        recorder.finish();
        recorder.take_finished()
    }

    fn record(output: &str) -> String {
        record_at(80, &[output.as_bytes()])
    }

    #[test]
    fn escapes_leave_only_the_text() {
        let output = "\x1b]0;title\x07\x1b[1;32mok\x1b[0m  \r\n\r\n\x1bP+q544e\x1b\\a\tb\x07\r\n$ ";
        assert_eq!(record(output), "ok\n\na\tb\n$\n");
        assert_eq!(record("\x1b[?2026hheld\x1b[?2026l\r\n"), "held\n");
        assert_eq!(record("\x1b(0qx\x1b(B\r\n"), "─│\n");
    }

    #[test]
    fn a_progress_bar_leaves_its_last_state() {
        assert_eq!(record("10%\r50% ==\r100%\x1b[K\r\nok\r\n"), "100%\nok\n");
        // Two bars, drawn again from the first one.
        let bars = "a 1%\r\nb 1%\r\n\x1b[1A\x1b[2K\rb 2%\r\x1b[1B";
        assert_eq!(record(bars), "a 1%\nb 1%\nb 2%\n");
    }

    #[test]
    fn edits_of_a_command_leave_the_final_command() {
        for (output, expected) in [
            ("$ lss\x08\x1b[K -l\r\n", "$ ls -l\n"),
            ("$ lss\x08 \x08 -l\r\n", "$ ls -l\n"),
            ("$ ct\x08\x1b[1@at\r\n", "$ cat\n"),
            ("$ caat\x08\x08\x1b[1P\r\n", "$ cat\n"),
            ("$ cat\x1b[3D\x1b[C-\x1b[6G!\r\n", "$ c-t!\n"),
            ("$ old one\r$ new\x1b[J\r\n", "$ new\n"),
            ("$ ls\x1b[H\x1b[2J$ ls\r\n", "$ ls\n$ ls\n"),
        ] {
            assert_eq!(record(output), expected, "{output:?}");
        }
    }

    /// What bash prints for a command longer than the window, and then for a short one from its
    /// history.
    #[test]
    fn a_wrapped_command_stays_one_line() {
        let typed = b"$ echo 789 \rabcdefghij \rkl".as_slice();
        assert_eq!(
            record_at(10, &[typed, b"\r\nout"]),
            "$ echo 789abcdefghijkl\nout\n"
        );
        let recalled = b"\x1b[A\x1b[A\r$ ls\x1b[K\r\n\x1b[K\r\n\x1b[K\x1b[A\x1b[A\x1b[4C";
        assert_eq!(record_at(10, &[typed, recalled, b"\r\nout"]), "$ ls\nout\n");
        // A bar as wide as the window.
        assert_eq!(record_at(10, &[b"1234567890\r=========="]), "==========\n");
    }

    #[test]
    fn a_resize_keeps_the_line() {
        let mut recorder = LineRecorder::new();
        let long = "0123456789".repeat(30);
        recorder.feed(long.as_bytes());
        recorder.resize(7);
        recorder.resize(100);
        recorder.feed(b"end\r\nnext\r\n");
        assert_eq!(recorder.take_finished(), format!("{long}end\nnext\n"));
    }

    #[test]
    fn chunks_cut_letters_and_escapes_anywhere() {
        let output = "Привет \x1b[31m日本\x1b[0m\x1b]7;file:///x\x1b\\ e\u{301}\r\n".as_bytes();
        for cut in 0..=output.len() {
            let (start, end) = output.split_at(cut);
            assert_eq!(
                record_at(80, &[start, end]),
                "Привет 日本 e\u{301}\n",
                "{cut}"
            );
        }
    }

    /// Byte by byte no line is whole, so all of it goes through the terminal.
    #[test]
    fn plain_lines_come_out_as_from_the_terminal() {
        for output in [
            "one\r\n two  \n\r\n\x1b[31mred\x1b[0m\r\nplain\r\nlast",
            "0123456789abcdef\r\nab\r\n0123456789\r\nend\r\n",
            "$ \r\nls\rcd\r\ntab\there\r\nx\x08y\r\n",
            "a\x0b\x1bPdata\r\nmore data\r\n\x1b\\b\r\n\x1b]0;a\nb\n\x07c\r\n",
            "\x1b)0\x0eqqq\r\nqqq\r\n\x0fqqq\r\n",
            "\x1b[?1049h\r\nhidden\r\n\r\n\x1b[?1049lshown\r\nplain\r\n",
            "0123456789ab\x1b[A\nplain\r\nplain\r\n",
        ] {
            let bytes: Vec<&[u8]> = output.as_bytes().chunks(1).collect();
            let expected = record_at(10, &bytes);
            assert_eq!(record_at(10, &[output.as_bytes()]), expected, "{output:?}");
        }
    }

    #[test]
    fn wide_characters_take_two_columns() {
        assert_eq!(record("日本\x08\x08x\r\n"), "日x\n");
        // The second one does not fit in the row of five.
        assert_eq!(record_at(5, &["abcd日本\r\n".as_bytes()]), "abcd日本\n");
    }

    #[test]
    fn the_alternate_screen_is_left_out() {
        for mode in [47, 1047, 1049] {
            let output = format!(
                "$ vim\r\n\x1b[?{mode}h\x1b[2Jtext\r\n\r\n\ttext\x1b[5B\x1b[?{mode}l$ exit\r\n"
            );
            assert_eq!(record(&output), "$ vim\n$ exit\n");
        }
        // The connection went away inside vim.
        assert_eq!(record("$ vim\r\n\x1b[?1049htext"), "$ vim\n");
    }

    #[test]
    fn a_line_without_an_end_goes_out_in_parts() {
        let long = "0123456789".repeat(20_000);
        let mut recorder = LineRecorder::new();
        recorder.feed(long.as_bytes());
        let first = recorder.take_finished();
        assert!(first.len() > long.len() / 2);
        assert!(recorder.line.term.history_size() <= MAX_WRAPPED_ROWS);
        recorder.finish();
        assert_eq!(first + &recorder.take_finished(), format!("{long}\n"));
    }
}
