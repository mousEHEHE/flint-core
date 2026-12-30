use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point as AlacPoint, Side};
use alacritty_terminal::selection::{
    Selection, SelectionRange as AlacSelectionRange, SelectionType as AlacSelectionType,
};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{ClipboardType, Config, Term, TermMode};
use alacritty_terminal::vte::ansi::{
    ClearMode, Color, CursorShape, CursorStyle, Handler, NamedColor, Processor, Rgb,
};
use regex::{Regex, RegexBuilder};

use crate::shell::{
    AppCursorShape, GridPoint, GridSelectionRange, MouseModeFlags, ScrollTarget, SelectionSide,
    SelectionType, SnapshotCell, SnapshotColor, TermSnapshot,
};
use crate::terminal_folder::{OscScanner, OSC_COMMAND};

mod command_marks;

use command_marks::CommandMarks;
pub use command_marks::{CommandEvent, CommandExit, CommandInfo};

/// Rows of scrollback kept per session, read when a terminal starts.
static SCROLLBACK_LINES: AtomicUsize = AtomicUsize::new(10_000);

/// Rows of scrollback for terminals opened from now on.
pub fn set_scrollback_lines(lines: usize) {
    SCROLLBACK_LINES.store(lines.max(1), Ordering::Relaxed);
}

/// The colours on screen, for programs that ask (OSC 4, 10, 11 and 12) to pick a dark or a
/// light look.
#[derive(Clone, Copy)]
pub struct QueryColors {
    pub xterm: &'static [(u8, u8, u8); 256],
    pub foreground: (u8, u8, u8),
    pub background: (u8, u8, u8),
    pub cursor: (u8, u8, u8),
}

static QUERY_COLORS: RwLock<Option<QueryColors>> = RwLock::new(None);

/// Applies to open terminals too. Until the first call the queries get no answer.
pub fn set_query_colors(colors: QueryColors) {
    if let Ok(mut current) = QUERY_COLORS.write() {
        *current = Some(colors);
    }
}

fn query_color(index: usize) -> Option<Rgb> {
    let colors = (*QUERY_COLORS.read().ok()?)?;
    let (r, g, b) = match index {
        0..=255 => colors.xterm[index],
        _ if index == NamedColor::Foreground as usize => colors.foreground,
        _ if index == NamedColor::Background as usize => colors.background,
        _ if index == NamedColor::Cursor as usize => colors.cursor,
        _ => return None,
    };
    Some(Rgb { r, g, b })
}

pub(crate) const MAX_TITLE_CHARS: usize = 100;

/// Most marks drawn on one character. A program can pile up any number, and every
/// snapshot would copy them.
const MAX_ZEROWIDTH: usize = 16;

/// The default cursor style, never one an app can ask for: while the term
/// reports it, no app has asked and the user's own shape applies.
const NO_APP_CURSOR: CursorStyle = CursorStyle {
    shape: CursorShape::HollowBlock,
    blinking: false,
};

/// Collects the emulator's answers to terminal queries (cursor position, device
/// attributes) for the server. vim and tmux ask at startup and wait for them.
/// Also keeps the last OSC 52 copy: apps that grab the mouse (Claude Code, tmux) copy that way.
#[derive(Clone, Default)]
struct ReplyCollector {
    replies: Arc<Mutex<Vec<u8>>>,
    copied: Arc<Mutex<Option<String>>>,
    bells: Arc<AtomicU64>,
    title: Arc<Mutex<Option<String>>>,
    may_have_reset: Arc<AtomicBool>,
}

impl ReplyCollector {
    fn reply(&self, text: &str) {
        if let Ok(mut replies) = self.replies.lock() {
            replies.extend_from_slice(text.as_bytes());
        }
    }

    fn set_title(&self, text: String) {
        if let Ok(mut title) = self.title.lock() {
            *title = Some(text);
        }
    }
}

impl EventListener for ReplyCollector {
    fn send_event(&self, event: Event) {
        match event {
            Event::PtyWrite(text) => self.reply(&text),
            Event::ColorRequest(index, to_reply) => {
                if let Some(color) = query_color(index) {
                    self.reply(&to_reply(color));
                }
            }
            Event::Title(text) => self.set_title(clean_title(&text)),
            Event::ResetTitle => self.set_title(String::new()),
            // Sent by a full reset (`ESC c`), which drops the title without a word.
            Event::CursorBlinkingChange => self.may_have_reset.store(true, Ordering::Relaxed),
            Event::ClipboardStore(ClipboardType::Clipboard, text) => {
                if let Ok(mut copied) = self.copied.lock() {
                    *copied = Some(text);
                }
            }
            Event::Bell => {
                self.bells.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

/// The search pattern is no regular expression, or too large a one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadPattern;

pub struct TermEmulator {
    term: Term<ReplyCollector>,
    processor: Processor,
    replies: ReplyCollector,
    /// Query of the terminal search bar; empty means no search is running.
    search: String,
    /// The query as a regular expression, when it is one.
    pattern: Option<Regex>,
    /// The match the user last stepped to, in absolute buffer coordinates. Painted
    /// apart from the others; next/prev continue from it.
    current_match: Option<GridSelectionRange>,
    scrollback_lines: usize,
    marks: CommandMarks,
}

struct SimpleDims {
    rows: u16,
    cols: u16,
}

impl SimpleDims {
    /// alacritty assumes two columns: a wide character at one column indexes past the row.
    fn clamped(rows: u16, cols: u16) -> Self {
        Self {
            rows: rows.max(1),
            cols: cols.max(2),
        }
    }
}

impl Dimensions for SimpleDims {
    fn total_lines(&self) -> usize {
        self.rows as usize
    }

    fn screen_lines(&self) -> usize {
        self.rows as usize
    }

    fn columns(&self) -> usize {
        self.cols as usize
    }
}

impl TermEmulator {
    pub fn new(rows: u16, cols: u16) -> Self {
        let dims = SimpleDims::clamped(rows, cols);
        let scrollback_lines = SCROLLBACK_LINES.load(Ordering::Relaxed);
        let config = Config {
            scrolling_history: scrollback_lines,
            default_cursor_style: NO_APP_CURSOR,
            ..Config::default()
        };
        let replies = ReplyCollector::default();
        let term = Term::new(config, &dims, replies.clone());
        let processor = Processor::new();
        Self {
            term,
            processor,
            replies,
            search: String::new(),
            pattern: None,
            current_match: None,
            scrollback_lines,
            marks: CommandMarks::default(),
        }
    }

    /// The same text for a new shell, which starts below `note`. The old one took its modes, its
    /// full-screen program and its half-read sequences with it.
    pub(crate) fn continued(mut self, rows: u16, cols: u16, note: &str) -> Self {
        self.end_sync();
        if self.is_alternate_screen() {
            self.term.swap_alt();
        }
        self.move_cursor_to_last_text();

        let mut next = Self::new(self.term.screen_lines() as u16, self.term.columns() as u16);
        std::mem::swap(next.term.grid_mut(), self.term.grid_mut());
        next.term.grid_mut().update_history(next.scrollback_lines);
        next.marks = self.marks.continued();
        next.resize(rows, cols);

        let new_line = if next.move_cursor_to_last_text() {
            "\r\n"
        } else {
            ""
        };
        next.advance(format!("{new_line}\x1b[2m{note}\x1b[0m\r\n").as_bytes());
        next
    }

    /// False when the screen is empty.
    fn move_cursor_to_last_text(&mut self) -> bool {
        let last_line = self.term.screen_lines() as i32 - 1;
        let grid = self.term.grid_mut();
        let last_text = (0..=last_line)
            .rev()
            .find(|line| grid[Line(*line)].into_iter().any(|cell| cell.c != ' '));
        grid.cursor = Default::default();
        grid.saved_cursor = Default::default();
        grid.cursor.point.line = Line(last_text.unwrap_or(0));
        last_text.is_some()
    }

    /// The cursor shape the app asked for (DECSCUSR); `None` when it did not or reset it.
    pub fn app_cursor_shape(&self) -> Option<AppCursorShape> {
        match self.term.cursor_style().shape {
            CursorShape::Block => Some(AppCursorShape::Block),
            CursorShape::Beam => Some(AppCursorShape::Bar),
            CursorShape::Underline => Some(AppCursorShape::Underline),
            CursorShape::HollowBlock | CursorShape::Hidden => None,
        }
    }

    /// How many times the bell rang since the terminal started.
    pub fn bell_count(&self) -> u64 {
        self.replies.bells.load(Ordering::Relaxed)
    }

    /// When to call [`Self::end_sync`]: an app began a synchronized update (`CSI ?2026h`),
    /// and its output is held back until it ends the update.
    pub fn sync_deadline(&self) -> Option<Instant> {
        self.processor.sync_timeout().sync_timeout()
    }

    /// Shows what a synchronized update held back, for an app that never ended it.
    pub fn end_sync(&mut self) {
        self.process(|processor, term| processor.stop_sync(term));
    }

    fn process(&mut self, run: impl FnOnce(&mut Processor, &mut Term<ReplyCollector>)) {
        let history_before = self.term.history_size();
        run(&mut self.processor, &mut self.term);
        if self.replies.may_have_reset.swap(false, Ordering::Relaxed) {
            // The title is private: a push and a pop make the term report it again.
            self.term.push_title();
            self.term.pop_title();
        }
        self.follow_scrolled_lines(history_before);
    }

    /// `CSI I` or `CSI O` for an app that asked for focus changes (mode 1004).
    pub fn focus_report(&self, is_focused: bool) -> Option<&'static [u8]> {
        let is_wanted = self.term.mode().contains(TermMode::FOCUS_IN_OUT);
        is_wanted.then_some(if is_focused { b"\x1b[I" } else { b"\x1b[O" })
    }

    /// The title an app set since the last call, cleaned; empty when it took it back.
    pub fn take_title(&mut self) -> Option<String> {
        self.replies.title.lock().ok()?.take()
    }

    /// Answers since the last call; send them to the server after each [`Self::advance`].
    pub fn take_replies(&mut self) -> Vec<u8> {
        self.replies
            .replies
            .lock()
            .map(|mut replies| std::mem::take(&mut *replies))
            .unwrap_or_default()
    }

    /// Text an app put on the clipboard with OSC 52 since the last call.
    pub fn take_copied(&mut self) -> Option<String> {
        self.replies.copied.lock().ok()?.take()
    }

    /// Absolute lines do not move with their text: shift the match up by the rows pushed into
    /// history. Drop it on a full scrollback (history stops growing) or the alternate screen.
    fn follow_scrolled_lines(&mut self, history_before: usize) {
        let Some(current) = self.current_match else {
            return;
        };

        let history_now = self.term.history_size();
        let Some(scrolled) = history_now.checked_sub(history_before) else {
            self.current_match = None;
            return;
        };
        if scrolled == 0 {
            return;
        }
        if history_now >= self.scrollback_lines {
            self.current_match = None;
            return;
        }

        let scrolled = scrolled as i32;
        self.current_match = Some(GridSelectionRange {
            start: GridPoint {
                line: current.start.line - scrolled,
                ..current.start
            },
            end: GridPoint {
                line: current.end.line - scrolled,
                ..current.end
            },
        });
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        self.term.resize(SimpleDims::clamped(rows, cols));
        // Reflow moves text between lines, so the match would point at other text.
        self.current_match = None;
    }

    /// The line up to the cursor, from the row it began on when it is wrapped.
    pub(crate) fn text_before_cursor(&self) -> String {
        const MAX_WRAPPED_ROWS: i32 = 8;
        let grid = self.term.grid();
        let (cursor, last_column) = (&grid.cursor, grid.last_column());
        let mut first = cursor.point.line;
        while first > Line(0)
            && cursor.point.line - first < MAX_WRAPPED_ROWS
            && grid[Line(first.0 - 1)][last_column]
                .flags
                .contains(Flags::WRAPLINE)
        {
            first -= 1i32;
        }
        let mut text = String::new();
        for line in first.0..=cursor.point.line.0 {
            // A cursor that waits to wrap stands on the last character, not after it.
            let is_whole = line < cursor.point.line.0 || cursor.input_needs_wrap;
            let columns = match is_whole {
                true => grid.columns(),
                false => cursor.point.column.0,
            };
            let row = &grid[Line(line)];
            text.extend(
                (0..columns)
                    .map(|column| &row[Column(column)])
                    .filter(|cell| !cell.flags.contains(Flags::WIDE_CHAR_SPACER))
                    .map(|cell| cell.c),
            );
        }
        text
    }

    pub(crate) fn is_alternate_screen(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    /// The text of the alternate screen without its first and last row, where a status line
    /// with a clock stands. `None` on the normal screen.
    pub(crate) fn alternate_screen_text(&self) -> Option<String> {
        if !self.is_alternate_screen() {
            return None;
        }
        let grid = self.term.grid();
        let last = self.term.screen_lines() as i32 - 1;
        let rows = (1..last).flat_map(|line| &grid[Line(line)]);
        Some(rows.map(|cell| cell.c).collect())
    }

    pub fn snapshot(&self) -> TermSnapshot {
        let content = self.term.renderable_content();
        let display_offset = content.display_offset;
        // alacritty already keeps this range on its text as the buffer scrolls; draw as-is.
        let selection = content.selection.map(to_grid_range);
        let cursor_visible = content.cursor.shape != CursorShape::Hidden;
        let cursor_point = content.cursor.point;
        let mode = content.mode;

        let mouse_mode = MouseModeFlags {
            report_click: mode.contains(TermMode::MOUSE_REPORT_CLICK),
            report_drag: mode.contains(TermMode::MOUSE_DRAG),
            report_motion: mode.contains(TermMode::MOUSE_MOTION),
            sgr: mode.contains(TermMode::SGR_MOUSE),
        };

        let rows = self.term.screen_lines();
        let cols = self.term.columns();
        let history_size = self.term.total_lines().saturating_sub(rows);

        // Visible rows only: the renderer clips the rest, and this runs on every output chunk.
        let first_visible = -(display_offset as i32);
        let search_matches = self.find_between(first_visible, first_visible + rows as i32 - 1);

        let mut cells = Vec::with_capacity(rows);
        for _ in 0..rows {
            let mut row = Vec::with_capacity(cols);
            row.resize_with(cols, SnapshotCell::default);
            cells.push(row);
        }
        let mut is_row_wrapped = vec![false; rows];

        for indexed in content.display_iter {
            let viewport_row = indexed.point.line.0 + display_offset as i32;
            let col = indexed.point.column.0;
            if viewport_row < 0 || viewport_row as usize >= rows || col >= cols {
                continue;
            }
            cells[viewport_row as usize][col] = to_snapshot_cell(indexed.cell);
            // alacritty marks a soft wrap on the last cell of the row.
            if indexed.cell.flags.contains(Flags::WRAPLINE) {
                is_row_wrapped[viewport_row as usize] = true;
            }
        }
        for (line, column) in self.failed_prompts() {
            cells[(line - first_visible) as usize][column].is_failed_prompt = true;
        }

        TermSnapshot {
            rows: rows as u16,
            cols: cols as u16,
            cells,
            is_row_wrapped,
            cursor: (
                cursor_point.line.0.max(0) as u16,
                cursor_point.column.0 as u16,
            ),
            cursor_visible,
            alt_screen: mode.contains(TermMode::ALT_SCREEN),
            bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
            is_app_cursor: mode.contains(TermMode::APP_CURSOR),
            is_alternate_scroll: mode.contains(TermMode::ALTERNATE_SCROLL),
            mouse_mode,
            display_offset,
            history_size,
            selection,
            search_matches,
            current_match: self.valid_current_match(),
        }
    }

    pub fn scroll_delta(&mut self, lines: i32) {
        self.term.scroll_display(Scroll::Delta(lines));
    }

    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    pub fn scroll_to(&mut self, target: ScrollTarget) {
        self.term.scroll_display(match target {
            ScrollTarget::PageUp => Scroll::PageUp,
            ScrollTarget::PageDown => Scroll::PageDown,
            ScrollTarget::Top => Scroll::Top,
            ScrollTarget::Bottom => Scroll::Bottom,
        });
    }

    /// Clears the screen too, or the shell's clear after the next Ctrl-L pushes it into the
    /// scrollback. No-op on the alternate screen: the scrollback belongs to the other grid.
    pub fn clear_scrollback(&mut self) {
        if self.term.mode().contains(TermMode::ALT_SCREEN) {
            return;
        }
        // Below, not All: All would move the screen into the scrollback, and
        // Saved does nothing when the scrollback is empty.
        self.term.goto(0, 0);
        self.term.clear_screen(ClearMode::Below);
        self.term.clear_screen(ClearMode::Saved);
        self.term.selection = None;
        self.current_match = None;
    }

    /// Jump the viewport to an absolute history offset (0 = bottom).
    pub fn scroll_to_offset(&mut self, offset: usize) {
        let current = self.term.renderable_content().display_offset;
        let delta = offset as i32 - current as i32;
        if delta != 0 {
            self.term.scroll_display(Scroll::Delta(delta));
        }
    }

    pub fn set_selection(
        &mut self,
        ty: SelectionType,
        anchor: GridPoint,
        anchor_side: SelectionSide,
        head: GridPoint,
        head_side: SelectionSide,
    ) -> Option<GridSelectionRange> {
        let mut sel = Selection::new(
            to_alac_ty(ty),
            to_alac_point(anchor),
            to_alac_side(anchor_side),
        );
        sel.update(to_alac_point(head), to_alac_side(head_side));
        self.term.selection = Some(sel);
        self.term
            .selection
            .as_ref()
            .and_then(|s| s.to_range(&self.term))
            .map(to_grid_range)
    }

    /// Moves only the head: the anchor stays where alacritty rotated it, so a drag keeps
    /// tracking its text while the buffer scrolls.
    pub fn update_selection_head(
        &mut self,
        head: GridPoint,
        head_side: SelectionSide,
    ) -> Option<GridSelectionRange> {
        if let Some(sel) = self.term.selection.as_mut() {
            sel.update(to_alac_point(head), to_alac_side(head_side));
        }
        self.term
            .selection
            .as_ref()
            .and_then(|s| s.to_range(&self.term))
            .map(to_grid_range)
    }

    pub fn selection_to_string(&self) -> Option<String> {
        self.term.selection_to_string()
    }

    /// The first and the last cell of the buffer.
    fn buffer_bounds(&self) -> (AlacPoint, AlacPoint) {
        let grid = self.term.grid();
        // The topmost line is the oldest scrollback row, not the first row on screen.
        (
            AlacPoint::new(grid.topmost_line(), Column(0)),
            AlacPoint::new(grid.bottommost_line(), grid.last_column()),
        )
    }

    /// The scrollback and the screen as text. A line wrapped over several rows is one line.
    pub fn all_text(&self) -> String {
        let (start, end) = self.buffer_bounds();
        let text = self.term.bounds_to_string(start, end);
        let lines: Vec<&str> = text
            .split('\n')
            .map(|line| line.trim_end_matches(' '))
            .collect();
        lines.join("\n").trim_end_matches('\n').to_string()
    }

    pub fn select_all(&mut self) -> Option<GridSelectionRange> {
        let (start, end) = self.buffer_bounds();
        let mut sel = Selection::new(AlacSelectionType::Simple, start, Side::Left);
        sel.update(end, Side::Right);
        self.term.selection = Some(sel);
        self.term
            .selection
            .as_ref()
            .and_then(|s| s.to_range(&self.term))
            .map(to_grid_range)
    }
}

impl TermEmulator {
    /// Returns the match count in the whole buffer. An empty query turns the search off, and so
    /// does a bad pattern.
    pub fn set_search(&mut self, query: String, is_regex: bool) -> Result<usize, BadPattern> {
        self.search.clear();
        self.pattern = None;
        self.current_match = None;
        if is_regex {
            let pattern = pattern_builder(&query).build().map_err(|_| BadPattern)?;
            self.pattern = Some(pattern);
        }
        self.search = query;
        Ok(self.find_all().len())
    }

    /// Returns the 1-based position of the match and the total; `(0, 0)` if none.
    pub fn step_search(&mut self, forward: bool) -> (usize, usize) {
        let matches = self.find_all();
        if matches.is_empty() {
            self.current_match = None;
            return (0, 0);
        }

        let index = self.next_match_index(&matches, forward);
        let hit = matches[index];
        self.current_match = Some(hit);
        self.reveal_line(hit.start.line);
        (index + 1, matches.len())
    }

    /// Continues from the current match if it is still there, else from the visible rows.
    fn next_match_index(&self, matches: &[GridSelectionRange], forward: bool) -> usize {
        let last = matches.len() - 1;

        if let Some(current) = self.current_match {
            if let Some(i) = matches.iter().position(|m| *m == current) {
                return match (forward, i) {
                    (true, i) if i == last => 0,
                    (true, i) => i + 1,
                    (false, 0) => last,
                    (false, i) => i - 1,
                };
            }
        }

        let first_visible = -(self.term.grid().display_offset() as i32);
        let last_visible = first_visible + self.term.screen_lines() as i32 - 1;
        if forward {
            matches
                .iter()
                .position(|m| m.start.line >= first_visible)
                .unwrap_or(0)
        } else {
            matches
                .iter()
                .rposition(|m| m.start.line <= last_visible)
                .unwrap_or(last)
        }
    }

    /// Scroll `line` into view, centred, unless it is already visible.
    fn reveal_line(&mut self, line: i32) {
        let screen_lines = self.term.screen_lines() as i32;
        let display_offset = self.term.grid().display_offset() as i32;
        let first_visible = -display_offset;
        if line >= first_visible && line < first_visible + screen_lines {
            return;
        }

        let history_size = self
            .term
            .total_lines()
            .saturating_sub(screen_lines as usize) as i32;
        let target = (-line + screen_lines / 2).clamp(0, history_size);
        let delta = target - display_offset;
        if delta != 0 {
            self.term.scroll_display(Scroll::Delta(delta));
        }
    }

    fn find_all(&self) -> Vec<GridSelectionRange> {
        self.find_between(self.term.topmost_line().0, self.term.bottommost_line().0)
    }

    /// Matches on absolute lines `first..=last`, top to bottom. Rows are searched one by one,
    /// so a match split across a soft wrap is not found.
    fn find_between(&self, first: i32, last: i32) -> Vec<GridSelectionRange> {
        if self.search.is_empty() {
            return Vec::new();
        }

        let needle: Vec<char> = self.search.chars().collect();
        let is_case_sensitive = self.search.chars().any(char::is_uppercase);
        let first = first.max(self.term.topmost_line().0);
        let last = last.min(self.term.bottommost_line().0);

        // Allocated once and reused: a full scan reads up to 10 000 rows.
        let mut chars: Vec<char> = Vec::with_capacity(self.term.columns());
        let mut columns: Vec<usize> = Vec::with_capacity(self.term.columns());

        let mut matches = Vec::new();
        for line in first..=last {
            self.read_row(line, &mut chars, &mut columns);
            if let Some(pattern) = &self.pattern {
                self.find_pattern_in_row(line, &chars, &columns, pattern, &mut matches);
                continue;
            }
            self.find_in_row(
                line,
                &chars,
                &columns,
                &needle,
                is_case_sensitive,
                &mut matches,
            );
        }
        matches
    }

    /// A row's characters and the column of each. Wide characters (CJK, emoji) take two
    /// cells; the spacer cell is skipped so it does not break a match. Combining marks
    /// follow their letter with the same column.
    fn read_row(&self, line: i32, chars: &mut Vec<char>, columns: &mut Vec<usize>) {
        chars.clear();
        columns.clear();

        let row = &self.term.grid()[Line(line)];
        for column in 0..self.term.columns() {
            let cell = &row[Column(column)];
            if cell
                .flags
                .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            chars.push(cell.c);
            columns.push(column);
            for mark in cell.zerowidth().into_iter().flatten() {
                chars.push(*mark);
                columns.push(column);
            }
        }
    }

    fn find_in_row(
        &self,
        line: i32,
        chars: &[char],
        columns: &[usize],
        needle: &[char],
        is_case_sensitive: bool,
        matches: &mut Vec<GridSelectionRange>,
    ) {
        if needle.len() > chars.len() {
            return;
        }

        let mut start = 0;
        while start + needle.len() <= chars.len() {
            let Some(end) = match_end(chars, columns, start, needle, is_case_sensitive) else {
                start += 1;
                continue;
            };

            matches.push(self.match_range(line, columns[start], columns[end - 1]));
            start = end;
        }
    }

    fn find_pattern_in_row(
        &self,
        line: i32,
        chars: &[char],
        columns: &[usize],
        pattern: &Regex,
        matches: &mut Vec<GridSelectionRange>,
    ) {
        let text: String = chars.iter().collect();
        // One column per byte, as the pattern counts in bytes.
        let columns: Vec<usize> = chars
            .iter()
            .zip(columns)
            .flat_map(|(c, column)| std::iter::repeat_n(*column, c.len_utf8()))
            .collect();
        // Without the blank rest of the row, so that `$` is the end of its text.
        let text = text.trim_end_matches(' ');

        let mut free_from = 0;
        for found in pattern.find_iter(text).filter(|found| !found.is_empty()) {
            let range = self.match_range(line, columns[found.start()], columns[found.end() - 1]);
            // A combining mark shares its cell with the match before it.
            if range.start.column >= free_from {
                free_from = range.end.column + 1;
                matches.push(range);
            }
        }
    }

    fn match_range(
        &self,
        line: i32,
        first_column: usize,
        last_column: usize,
    ) -> GridSelectionRange {
        let last_cell = &self.term.grid()[Line(line)][Column(last_column)];
        let is_wide = last_cell.flags.contains(Flags::WIDE_CHAR);
        GridSelectionRange {
            start: GridPoint {
                line,
                column: first_column,
            },
            end: GridPoint {
                line,
                column: last_column + usize::from(is_wide),
            },
        }
    }

    /// The current match, re-checked against the grid so the renderer never marks text that
    /// no longer matches, e.g. one that followed its text past the top of the scrollback.
    fn valid_current_match(&self) -> Option<GridSelectionRange> {
        let current = self.current_match?;
        let line = current.start.line;
        if line < self.term.topmost_line().0 || line > self.term.bottommost_line().0 {
            return None;
        }
        self.find_between(line, line)
            .into_iter()
            .find(|m| *m == current)
    }
}

/// Where the query found at `start` ends. Marks it does not have are passed over, so "cafes"
/// finds "cafés" written with a combining accent.
fn match_end(
    chars: &[char],
    columns: &[usize],
    start: usize,
    needle: &[char],
    is_case_sensitive: bool,
) -> Option<usize> {
    let mut at = start;
    for wanted in needle {
        while !chars_match(*chars.get(at)?, *wanted, is_case_sensitive) {
            let is_mark = at > start && columns[at] == columns[at - 1];
            if !is_mark {
                return None;
            }
            at += 1;
        }
        at += 1;
    }
    Some(at)
}

fn clean_title(text: &str) -> String {
    let kept: String = clean_text(text).chars().take(MAX_TITLE_CHARS).collect();
    kept.trim().to_string()
}

/// Text from a server, fit for a label: no control characters, and nothing that turns the
/// text around or hides in it.
pub fn clean_text(text: &str) -> String {
    let is_unsafe = |c: &char| {
        c.is_control()
            || matches!(
                c,
                '\u{061C}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{FEFF}'
            )
            || matches!(c, '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}')
    };
    text.chars().filter(|c| !is_unsafe(c)).collect()
}

/// Smart case: an all-lowercase query matches any case, one with uppercase matches exactly.
fn chars_match(a: char, b: char, is_case_sensitive: bool) -> bool {
    if is_case_sensitive {
        return a == b;
    }
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(&b);
    }
    a.to_lowercase().eq(b.to_lowercase())
}

pub(crate) fn pattern_builder(pattern: &str) -> RegexBuilder {
    let mut builder = RegexBuilder::new(pattern);
    builder.case_insensitive(!has_uppercase_literal(pattern));
    builder
}

/// Smart case of a pattern: the letters of an escape (`\S`, `\p{Lu}`, `\x4A`) do not count.
fn has_uppercase_literal(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c.is_uppercase() {
            return true;
        }
        if c != '\\' {
            continue;
        }
        let argument_length = match chars.next() {
            Some('p' | 'P') => 1,
            Some('x') => 2,
            Some('u') => 4,
            Some('U') => 8,
            _ => continue,
        };
        if chars.as_str().starts_with('{') {
            chars.find(|c| *c == '}');
        } else {
            chars.nth(argument_length - 1);
        }
    }
    false
}

fn to_alac_ty(ty: SelectionType) -> AlacSelectionType {
    match ty {
        SelectionType::Simple => AlacSelectionType::Simple,
        SelectionType::Semantic => AlacSelectionType::Semantic,
        SelectionType::Lines => AlacSelectionType::Lines,
    }
}

fn to_alac_point(p: GridPoint) -> AlacPoint {
    AlacPoint::new(Line(p.line), Column(p.column))
}

fn to_alac_side(s: SelectionSide) -> Side {
    match s {
        SelectionSide::Left => Side::Left,
        SelectionSide::Right => Side::Right,
    }
}

fn to_grid_range(r: AlacSelectionRange) -> GridSelectionRange {
    GridSelectionRange {
        start: GridPoint {
            line: r.start.line.0,
            column: r.start.column.0,
        },
        end: GridPoint {
            line: r.end.line.0,
            column: r.end.column.0,
        },
    }
}

fn to_snapshot_cell(cell: &alacritty_terminal::term::cell::Cell) -> SnapshotCell {
    SnapshotCell {
        c: cell.c,
        fg: to_snapshot_color(cell.fg),
        bg: to_snapshot_color(cell.bg),
        bold: cell.flags.contains(Flags::BOLD),
        italic: cell.flags.contains(Flags::ITALIC),
        underline: cell.flags.intersects(Flags::ALL_UNDERLINES),
        strikethrough: cell.flags.contains(Flags::STRIKEOUT),
        dim: cell.flags.contains(Flags::DIM),
        inverse: cell.flags.contains(Flags::INVERSE),
        wide_char: cell.flags.contains(Flags::WIDE_CHAR),
        wide_char_spacer: cell.flags.contains(Flags::WIDE_CHAR_SPACER),
        is_leading_spacer: cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER),
        zerowidth: cell
            .zerowidth()
            // A cell with a hyperlink has the list too, but empty.
            .filter(|marks| !marks.is_empty())
            .map(|marks| marks.iter().take(MAX_ZEROWIDTH).collect()),
        is_failed_prompt: false,
    }
}

fn to_snapshot_color(color: Color) -> SnapshotColor {
    match color {
        Color::Named(nc) => {
            // NamedColor::Foreground = 256 and above are semantic, not palette indices.
            if (nc as u16) < 256 {
                SnapshotColor::Indexed(nc as u8)
            } else {
                SnapshotColor::Default
            }
        }
        Color::Indexed(i) => SnapshotColor::Indexed(i),
        Color::Spec(rgb) => SnapshotColor::Rgb(rgb.r, rgb.g, rgb.b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 6x20 terminal holding `lines`, one per row.
    fn emulator_with(lines: &[&str]) -> TermEmulator {
        let mut emulator = TermEmulator::new(6, 20);
        for line in lines {
            emulator.advance(line.as_bytes());
            emulator.advance(b"\r\n");
        }
        emulator
    }

    #[test]
    fn app_cursor_shape_and_bells_are_reported() {
        let mut emulator = TermEmulator::new(4, 20);
        assert_eq!(emulator.app_cursor_shape(), None);
        emulator.advance(b"\x1b[6 q");
        assert_eq!(emulator.app_cursor_shape(), Some(AppCursorShape::Bar));
        emulator.advance(b"\x1b[3 q");
        assert_eq!(emulator.app_cursor_shape(), Some(AppCursorShape::Underline));
        emulator.advance(b"\x1b[0 q");
        assert_eq!(emulator.app_cursor_shape(), None);
        // Blinking alone leaves the shape to the user.
        emulator.advance(b"\x1b[?12h");
        assert_eq!(emulator.app_cursor_shape(), None);

        assert_eq!(emulator.bell_count(), 0);
        emulator.advance(b"\x07ok\x07");
        assert_eq!(emulator.bell_count(), 2);
    }

    #[test]
    fn snapshot_tracks_cursor_key_and_alternate_scroll_modes() {
        let mut emulator = TermEmulator::new(6, 20);
        let snapshot = emulator.snapshot();
        assert!(!snapshot.is_app_cursor);
        assert!(snapshot.is_alternate_scroll);

        emulator.advance(b"\x1b[?1h\x1b[?1007l");
        let snapshot = emulator.snapshot();
        assert!(snapshot.is_app_cursor);
        assert!(!snapshot.is_alternate_scroll);

        emulator.advance(b"\x1b[?1l\x1b[?1007h");
        let snapshot = emulator.snapshot();
        assert!(!snapshot.is_app_cursor);
        assert!(snapshot.is_alternate_scroll);
    }

    #[test]
    fn a_new_shell_goes_on_below_the_old_text() {
        let mut emulator = emulator_with(&["1", "2", "3", "4", "5", "6", "7"]);
        emulator.advance(b"$ vim");
        // vim has the whole screen, and the link drops in the middle of a sequence.
        emulator
            .advance(b"\x07\x1b[?1049h\x1b[?1000h\x1b[?2004h\x1b[?1h\x1b[2;4r\x1b[31mtext\x1b[3");
        let mut emulator = emulator.continued(4, 30, "back");
        let snapshot = emulator.snapshot();
        assert!(!snapshot.alt_screen && !snapshot.bracketed_paste && !snapshot.is_app_cursor);
        assert!(!snapshot.mouse_mode.any_active());
        assert_eq!(emulator.bell_count(), 0);

        emulator.advance(b"1m$ ls\r\na\r\nb\r\nc\r\nd");
        assert_eq!(
            emulator.all_text(),
            "1\n2\n3\n4\n5\n6\n7\n$ vim\nback\n1m$ ls\na\nb\nc\nd"
        );
    }

    #[test]
    fn a_reconnect_on_an_empty_screen_starts_at_its_top() {
        let mut emulator = TermEmulator::new(4, 20).continued(4, 20, "back");
        emulator.advance(b"$");
        assert_eq!(emulator.all_text(), "back\n$");
    }

    #[test]
    fn a_reconnect_does_not_move_a_user_who_reads_old_output() {
        let mut emulator = emulator_with(&["1", "2", "3", "4", "5", "6", "7", "8", "9"]);
        emulator.scroll_to(ScrollTarget::Top);
        let first_row = |emulator: &TermEmulator| emulator.snapshot().cells[0][0].c;
        assert_eq!(first_row(&emulator), '1');
        let mut emulator = emulator.continued(6, 20, "back");
        emulator.advance(b"$ ls\r\na\r\nb\r\n");
        assert_eq!(first_row(&emulator), '1');
    }

    #[test]
    fn terminal_queries_are_answered_once() {
        let mut emulator = TermEmulator::new(6, 20);
        emulator.advance(b"ab\x1b[6n\x1b[c");
        assert_eq!(emulator.take_replies(), b"\x1b[1;3R\x1b[?6c".to_vec());
        assert!(emulator.take_replies().is_empty());
    }

    /// One test, as the colours are global: first unset, then set.
    #[test]
    fn colour_queries_are_answered_once_the_colours_are_known() {
        let mut emulator = TermEmulator::new(4, 20);
        emulator.advance(b"\x1b]11;?\x07\x1b]4;1;?\x07");
        assert!(emulator.take_replies().is_empty());

        static XTERM: [(u8, u8, u8); 256] = {
            let mut colors = [(0, 0, 0); 256];
            colors[1] = (0xEE, 0x5D, 0x43);
            colors
        };
        set_query_colors(QueryColors {
            xterm: &XTERM,
            foreground: (1, 2, 3),
            background: (0x23, 0x26, 0x2E),
            cursor: (7, 8, 9),
        });
        // In the order asked, between other answers, with the terminator of the question.
        emulator.advance(b"\x1b]11;?\x1b\\\x1b[5n\x1b]10;?\x07\x1b]12;?\x07\x1b]4;1;?\x07");
        assert_eq!(
            String::from_utf8(emulator.take_replies()).unwrap(),
            "\x1b]11;rgb:2323/2626/2e2e\x1b\\\x1b[0n\x1b]10;rgb:0101/0202/0303\x07\
             \x1b]12;rgb:0707/0808/0909\x07\x1b]4;1;rgb:eeee/5d5d/4343\x07"
        );
    }

    #[test]
    fn a_synchronized_update_left_open_can_be_ended() {
        let mut emulator = TermEmulator::new(4, 20);
        assert_eq!(emulator.sync_deadline(), None);
        emulator.advance(b"\x1b[?2026hstuck");
        assert!(emulator.sync_deadline().is_some());
        assert_eq!(row_text(&emulator, 0), "");

        emulator.end_sync();
        assert_eq!(emulator.sync_deadline(), None);
        assert_eq!(row_text(&emulator, 0), "stuck");
        emulator.advance(b" on");
        assert_eq!(row_text(&emulator, 0), "stuck on");
    }

    fn row_text(emulator: &TermEmulator, row: usize) -> String {
        let mut text = String::new();
        for cell in &emulator.snapshot().cells[row] {
            cell.push_to(&mut text);
        }
        text.trim_end().to_string()
    }

    #[test]
    fn combining_marks_reach_the_snapshot_and_plain_cells_carry_nothing() {
        let mut emulator = TermEmulator::new(2, 20);
        let text = "и\u{306}о \u{1F469}\u{200D}\u{1F4BB} x";
        emulator.advance(text.as_bytes());
        let cells = &emulator.snapshot().cells[0];
        assert_eq!(cells[0].zerowidth.as_deref(), Some("\u{306}"));
        assert_eq!(cells[1].zerowidth, None);
        assert_eq!(cells[3].zerowidth.as_deref(), Some("\u{200D}"));

        emulator.select_all();
        assert_eq!(emulator.selection_to_string().unwrap().trim(), text);
    }

    #[test]
    fn a_hyperlink_is_no_mark_and_a_pile_of_marks_is_cut() {
        let mut emulator = TermEmulator::new(2, 20);
        emulator.advance(b"\x1b]8;;http://a.b\x07L\x1b]8;;\x07");
        emulator.advance(format!("e{}", "\u{301}".repeat(500)).as_bytes());
        let cells = &emulator.snapshot().cells[0];
        assert_eq!(cells[0].zerowidth, None);
        let marks = cells[1].zerowidth.as_deref().unwrap();
        assert_eq!(marks.chars().count(), MAX_ZEROWIDTH);
    }

    #[test]
    fn search_finds_text_with_combining_marks_with_or_without_them() {
        let mut emulator = emulator_with(&["cafe\u{301}s", "и\u{306}од"]);
        assert_eq!(emulator.set_search("cafes".into(), false), Ok(1));
        assert_eq!(emulator.set_search("cafe\u{301}s".into(), false), Ok(1));
        assert_eq!(emulator.set_search("cafe\u{300}s".into(), false), Ok(0));
        assert_eq!(emulator.set_search("и\u{306}од".into(), false), Ok(1));
        assert_eq!(emulator.step_search(true), (1, 1));
        let hit = emulator.snapshot().current_match.unwrap();
        assert_eq!((hit.start.column, hit.end.column), (0, 2));
    }

    #[test]
    fn titles_are_cleaned_and_taken_once() {
        let mut emulator = TermEmulator::new(4, 20);
        assert_eq!(emulator.take_title(), None);
        emulator.advance("\x1b]0;root@web: ~\u{202E}gpj\u{200B}\x07".as_bytes());
        assert_eq!(emulator.take_title().as_deref(), Some("root@web: ~gpj"));
        assert_eq!(emulator.take_title(), None);

        emulator.advance(format!("\x1b]2;{}\x07", "ж".repeat(5000)).as_bytes());
        assert_eq!(
            emulator.take_title().unwrap().chars().count(),
            MAX_TITLE_CHARS
        );
        emulator.advance(b"\x1b]2;\x07");
        assert_eq!(emulator.take_title().as_deref(), Some(""));
    }

    #[test]
    fn a_full_reset_and_a_title_pop_bring_the_old_title_back() {
        let mut emulator = TermEmulator::new(4, 20);
        // vim: save the title, set its own, put the saved one back.
        emulator.advance(b"\x1b]2;shell\x07\x1b[22;0t\x1b]2;vim\x07");
        assert_eq!(emulator.take_title().as_deref(), Some("vim"));
        emulator.advance(b"\x1b[23;0t");
        assert_eq!(emulator.take_title().as_deref(), Some("shell"));
        emulator.advance(b"\x1bc");
        assert_eq!(emulator.take_title().as_deref(), Some(""));
    }

    #[test]
    fn focus_is_reported_only_while_an_app_asks_for_it() {
        let mut emulator = TermEmulator::new(4, 20);
        assert_eq!(emulator.focus_report(true), None);
        emulator.advance(b"\x1b[?1004h");
        assert_eq!(emulator.focus_report(true), Some(&b"\x1b[I"[..]));
        assert_eq!(emulator.focus_report(false), Some(&b"\x1b[O"[..]));
        emulator.advance(b"\x1b[?1004l");
        assert_eq!(emulator.focus_report(false), None);
    }

    #[test]
    fn osc52_copy_is_taken_once() {
        let mut emulator = TermEmulator::new(4, 20);
        // "hello" in base64; the primary selection ("p") is ignored.
        emulator.advance(b"\x1b]52;p;aWdub3Jl\x07\x1b]52;c;aGVsbG8=\x07");
        assert_eq!(emulator.take_copied().as_deref(), Some("hello"));
        assert!(emulator.take_copied().is_none());
    }

    #[test]
    fn the_line_before_the_cursor_is_read_across_wraps_and_while_scrolled_back() {
        let mut emulator = TermEmulator::new(4, 20);
        emulator.advance(b"$ sudo ls\r\n[sudo] password for administrator: ");
        let line = "[sudo] password for administrator: ";
        assert_eq!(emulator.text_before_cursor(), line);
        emulator.resize(4, 16);
        assert_eq!(emulator.text_before_cursor(), line);

        emulator.advance(b"\r\n\n\n\nPassword: ");
        emulator.scroll_delta(3);
        assert_eq!(emulator.text_before_cursor(), "Password: ");

        // Exactly as wide as the terminal.
        let mut emulator = TermEmulator::new(4, 9);
        emulator.advance(b"Password:");
        assert_eq!(emulator.text_before_cursor(), "Password:");
        // The cursor is on the first column: nothing before it.
        emulator.advance(b"\r");
        assert_eq!(emulator.text_before_cursor(), "");
        // A wide character takes two cells.
        emulator.advance("\r\n密码：".as_bytes());
        assert_eq!(emulator.text_before_cursor(), "密码：");
    }

    #[test]
    fn snapshot_marks_only_the_rows_that_wrap() {
        let emulator = emulator_with(&["short", "a line longer than twenty cells", "end"]);
        assert_eq!(
            emulator.snapshot().is_row_wrapped,
            vec![false, true, false, false, false, false]
        );
    }

    #[test]
    fn select_all_takes_the_scrollback_too() {
        // 8 rows into a 6-row terminal: the first rows are pushed into history.
        let mut emulator = emulator_with(&["first", "b", "c", "d", "e", "f", "g", "last"]);
        let range = emulator.select_all().expect("buffer is not empty");
        assert!(
            range.start.line < 0,
            "selection starts on screen, not in history"
        );

        let text = emulator.selection_to_string().expect("selection has text");
        assert!(text.starts_with("first\n"), "got {text:?}");
        assert!(text.contains("last"));
    }

    #[test]
    fn clearing_the_scrollback_empties_history_and_screen() {
        let mut emulator = emulator_with(&["old", "b", "c", "d", "e", "f", "g", "tail"]);
        emulator.scroll_to(ScrollTarget::Top);
        emulator.select_all();
        emulator.set_search("old".to_string(), false).unwrap();
        emulator.step_search(true);

        emulator.clear_scrollback();

        let snapshot = emulator.snapshot();
        assert_eq!(snapshot.history_size, 0);
        assert_eq!(snapshot.display_offset, 0);
        assert_eq!(snapshot.cursor, (0, 0));
        assert!(snapshot.selection.is_none());
        assert!(snapshot.current_match.is_none());
        assert!(snapshot.cells.iter().flatten().all(|cell| cell.c == ' '));
        assert_eq!(emulator.set_search("tail".to_string(), false), Ok(0));
    }

    #[test]
    fn clearing_works_with_an_empty_scrollback() {
        let mut emulator = emulator_with(&["only line"]);
        emulator.clear_scrollback();
        assert!(emulator
            .snapshot()
            .cells
            .iter()
            .flatten()
            .all(|cell| cell.c == ' '));
    }

    #[test]
    fn the_shell_redraw_after_a_clear_leaves_no_old_text_behind() {
        let mut emulator = emulator_with(&["secret", "b", "c", "d", "e", "f", "g", "$ "]);
        emulator.clear_scrollback();
        // What readline and zsh send back for Ctrl-L.
        emulator.advance(b"\x1b[H\x1b[2J$ ");

        assert_eq!(emulator.set_search("secret".to_string(), false), Ok(0));
        // alacritty scrolls one row out even when the screen is already blank.
        assert!(emulator.snapshot().history_size <= 1);
    }

    #[test]
    fn clearing_leaves_the_alternate_screen_alone() {
        let mut emulator = emulator_with(&["old", "b", "c", "d", "e", "f", "g"]);
        emulator.advance(b"\x1b[?1049h\x1b[Hvim");
        emulator.clear_scrollback();
        assert_eq!(emulator.snapshot().cells[0][0].c, 'v');

        emulator.advance(b"\x1b[?1049l");
        assert!(emulator.snapshot().history_size > 0);
    }

    #[test]
    fn page_keys_scroll_one_screen_and_stop_at_the_ends() {
        let mut emulator = TermEmulator::new(6, 20);
        for _ in 0..20 {
            emulator.advance(b"line\r\n");
        }
        let history_size = emulator.snapshot().history_size;

        emulator.scroll_to(ScrollTarget::PageUp);
        assert_eq!(emulator.snapshot().display_offset, 6);
        emulator.scroll_to(ScrollTarget::PageDown);
        assert_eq!(emulator.snapshot().display_offset, 0);
        emulator.scroll_to(ScrollTarget::PageDown);
        assert_eq!(emulator.snapshot().display_offset, 0);

        emulator.scroll_to(ScrollTarget::Top);
        assert_eq!(emulator.snapshot().display_offset, history_size);
        emulator.scroll_to(ScrollTarget::PageUp);
        assert_eq!(emulator.snapshot().display_offset, history_size);
        emulator.scroll_to(ScrollTarget::Bottom);
        assert_eq!(emulator.snapshot().display_offset, 0);
    }

    #[test]
    fn finds_every_match_in_the_buffer() {
        let mut emulator = emulator_with(&["error one", "fine", "error two"]);
        assert_eq!(emulator.set_search("error".to_string(), false), Ok(2));
    }

    #[test]
    fn repeated_match_on_one_row_is_found_once_per_occurrence() {
        let mut emulator = emulator_with(&["ab ab ab"]);
        assert_eq!(emulator.set_search("ab".to_string(), false), Ok(3));
    }

    #[test]
    fn overlapping_occurrences_do_not_double_count() {
        let mut emulator = emulator_with(&["aaaa"]);
        assert_eq!(emulator.set_search("aa".to_string(), false), Ok(2));
    }

    #[test]
    fn lowercase_query_matches_any_case() {
        let mut emulator = emulator_with(&["Error", "error"]);
        assert_eq!(emulator.set_search("error".to_string(), false), Ok(2));
    }

    #[test]
    fn query_with_uppercase_matches_exactly() {
        let mut emulator = emulator_with(&["Error", "error"]);
        assert_eq!(emulator.set_search("Error".to_string(), false), Ok(1));
    }

    #[test]
    fn empty_query_turns_the_search_off() {
        let mut emulator = emulator_with(&["error"]);
        emulator.set_search("error".to_string(), false).unwrap();
        assert_eq!(emulator.set_search(String::new(), false), Ok(0));
        assert!(emulator.snapshot().search_matches.is_empty());
    }

    #[test]
    fn match_range_covers_the_query() {
        let mut emulator = emulator_with(&["ab error cd"]);
        emulator.set_search("error".to_string(), false).unwrap();
        let matches = emulator.snapshot().search_matches;
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].start.column, 3);
        assert_eq!(matches[0].end.column, 7);
    }

    #[test]
    fn stepping_walks_the_matches_and_wraps_around() {
        let mut emulator = emulator_with(&["hit", "hit"]);
        emulator.set_search("hit".to_string(), false).unwrap();
        assert_eq!(emulator.step_search(true), (1, 2));
        assert_eq!(emulator.step_search(true), (2, 2));
        assert_eq!(emulator.step_search(true), (1, 2));
        assert_eq!(emulator.step_search(false), (2, 2));
    }

    #[test]
    fn stepping_without_matches_reports_nothing() {
        let mut emulator = emulator_with(&["nothing here"]);
        emulator.set_search("missing".to_string(), false).unwrap();
        assert_eq!(emulator.step_search(true), (0, 0));
        assert!(emulator.snapshot().current_match.is_none());
    }

    #[test]
    fn snapshot_carries_only_the_visible_matches() {
        // 8 rows into a 6-row terminal: the first rows are pushed into history.
        let mut emulator = emulator_with(&["old hit", "b", "c", "d", "e", "f", "g", "new hit"]);
        assert_eq!(emulator.set_search("hit".to_string(), false), Ok(2));
        assert_eq!(emulator.snapshot().search_matches.len(), 1);
    }

    #[test]
    fn stepping_to_an_off_screen_match_scrolls_it_into_view() {
        let mut emulator = emulator_with(&["old hit", "b", "c", "d", "e", "f", "g", "tail"]);
        emulator.set_search("hit".to_string(), false).unwrap();
        emulator.step_search(true);

        let snapshot = emulator.snapshot();
        assert!(snapshot.display_offset > 0, "viewport did not scroll up");
        assert_eq!(snapshot.search_matches.len(), 1);
        assert!(snapshot.current_match.is_some());
    }

    #[test]
    fn output_that_does_not_scroll_keeps_the_current_match() {
        let mut emulator = emulator_with(&["hit"]);
        emulator.set_search("hit".to_string(), false).unwrap();
        emulator.step_search(true);
        let before = emulator.snapshot().current_match;
        assert!(before.is_some());

        // A progress bar rewriting its own line moves nothing.
        emulator.advance(b"\rworking 10%");
        assert_eq!(emulator.snapshot().current_match, before);
    }

    #[test]
    fn scrolled_output_moves_the_current_match_with_its_text() {
        let mut emulator = emulator_with(&["hit"]);
        emulator.set_search("hit".to_string(), false).unwrap();
        emulator.step_search(true);
        let before = emulator
            .snapshot()
            .current_match
            .expect("stepped to a match");

        // Push the row with the hit up into the scrollback.
        for _ in 0..8 {
            emulator.advance(b"filler\r\n");
        }

        let after = emulator
            .snapshot()
            .current_match
            .expect("match followed its text");
        assert!(
            after.start.line < before.start.line,
            "match did not move up"
        );
        assert_eq!(
            emulator.snapshot().search_matches.len(),
            0,
            "hit scrolled off screen"
        );
        assert_eq!(emulator.step_search(true), (1, 1));
    }

    #[test]
    fn stepping_keeps_advancing_while_output_arrives() {
        let mut emulator = emulator_with(&["hit a", "hit b", "hit c"]);
        emulator.set_search("hit".to_string(), false).unwrap();
        assert_eq!(emulator.step_search(true), (1, 3));

        emulator.advance(b"noise\r\n");
        assert_eq!(emulator.step_search(true), (2, 3));
    }

    #[test]
    fn resize_drops_the_current_match() {
        let mut emulator = emulator_with(&["hit"]);
        emulator.set_search("hit".to_string(), false).unwrap();
        emulator.step_search(true);
        assert!(emulator.snapshot().current_match.is_some());

        emulator.resize(8, 20);
        assert!(emulator.snapshot().current_match.is_none());
    }

    #[test]
    fn switching_to_the_alternate_screen_drops_the_current_match() {
        let mut emulator = emulator_with(&["hit", "b", "c", "d", "e", "f", "g"]);
        emulator.set_search("hit".to_string(), false).unwrap();
        emulator.step_search(true);
        assert!(emulator.snapshot().current_match.is_some());

        emulator.advance(b"\x1b[?1049h");
        assert!(emulator.snapshot().current_match.is_none());
    }

    #[test]
    fn wide_characters_do_not_break_a_match() {
        let mut emulator = emulator_with(&["x 日本語 y"]);
        emulator.set_search("日本".to_string(), false).unwrap();
        let matches = emulator.snapshot().search_matches;
        assert_eq!(matches.len(), 1);
        // Two wide chars take four cells, starting after "x ".
        assert_eq!(matches[0].start.column, 2);
        assert_eq!(matches[0].end.column, 5);
    }

    #[test]
    fn a_wide_character_on_a_one_column_terminal_does_not_panic() {
        let mut term = TermEmulator::new(1, 1);
        term.advance("日本".as_bytes());
        term.resize(0, 0);
        term.advance("日本".as_bytes());
    }

    fn columns_of(emulator: &TermEmulator) -> Vec<(usize, usize)> {
        let matches = emulator.snapshot().search_matches;
        let columns = matches.iter().map(|m| (m.start.column, m.end.column));
        columns.collect()
    }

    fn search_pattern(emulator: &mut TermEmulator, pattern: &str) -> Result<usize, BadPattern> {
        emulator.set_search(pattern.to_string(), true)
    }

    #[test]
    fn a_pattern_is_searched_row_by_row() {
        let mut emulator = emulator_with(&["error 12", "", "warn 3 error 456"]);
        assert_eq!(search_pattern(&mut emulator, r"error \d+"), Ok(2));
        assert_eq!(columns_of(&emulator), [(0, 7), (7, 15)]);
        assert_eq!(emulator.step_search(true), (1, 2));
        assert_eq!(emulator.step_search(true), (2, 2));
        // The ends of the text, not of the row.
        assert_eq!(search_pattern(&mut emulator, r"^error|\d$"), Ok(3));
        assert_eq!(search_pattern(&mut emulator, ".*"), Ok(2));
        assert_eq!(columns_of(&emulator), [(0, 7), (0, 15)]);
        // The same text is no pattern without the switch.
        assert_eq!(emulator.set_search(r"\d".into(), false), Ok(0));
        assert_eq!(emulator.set_search(".".into(), false), Ok(0));
    }

    #[test]
    fn empty_matches_of_a_pattern_are_skipped() {
        let mut emulator = emulator_with(&["baab a"]);
        assert_eq!(search_pattern(&mut emulator, "a*"), Ok(2));
        assert_eq!(columns_of(&emulator), [(1, 2), (5, 5)]);
        assert_eq!(search_pattern(&mut emulator, "x*|^"), Ok(0));
        assert_eq!(search_pattern(&mut emulator, ""), Ok(0));
        assert_eq!(emulator.step_search(true), (0, 0));
    }

    #[test]
    fn a_pattern_finds_the_columns_of_wide_and_marked_characters() {
        let mut emulator = emulator_with(&["x 日本語 y1", "cafe\u{301}s и\u{306}2"]);
        assert_eq!(search_pattern(&mut emulator, r"本.|y\d"), Ok(2));
        assert_eq!(columns_of(&emulator), [(4, 7), (9, 10)]);
        assert_eq!(search_pattern(&mut emulator, r"f\w+s|\d$"), Ok(3));
        assert_eq!(columns_of(&emulator), [(10, 10), (2, 4), (7, 7)]);
        // A letter and its mark are one cell and one match, or stepping would stay on it.
        assert_eq!(search_pattern(&mut emulator, r"[eи\u{301}\u{306}]"), Ok(2));
        assert_eq!(emulator.step_search(true), (1, 2));
        assert_eq!(emulator.step_search(true), (2, 2));
    }

    #[test]
    fn an_uppercase_letter_makes_a_pattern_exact_unless_it_is_an_escape() {
        let mut emulator = emulator_with(&["Error error"]);
        for (pattern, count) in [
            ("err", 2),
            ("Err", 1),
            ("[E]rr", 1),
            (r"\Srr", 2),
            (r"\Brror\b\W?", 2),
            (r"\p{L}rr", 2),
            (r"\PNrr", 2),
            (r"\x{45}rr", 2),
            (r"\x45rr", 2),
            (r"\u0045rr", 2),
            (r"\SrroR", 0),
            (r"\\Error", 0),
        ] {
            assert_eq!(
                search_pattern(&mut emulator, pattern),
                Ok(count),
                "{pattern}"
            );
        }
    }

    #[test]
    fn a_bad_pattern_ends_the_search() {
        let mut emulator = emulator_with(&["a(b"]);
        for pattern in ["a(", "[", r"\", r"(\w{1000}){1000}"] {
            assert_eq!(search_pattern(&mut emulator, "a"), Ok(1));
            emulator.step_search(true);
            assert_eq!(search_pattern(&mut emulator, pattern), Err(BadPattern));
            let snapshot = emulator.snapshot();
            assert!(snapshot.search_matches.is_empty() && snapshot.current_match.is_none());
            assert_eq!(emulator.step_search(true), (0, 0));
        }
        assert_eq!(emulator.set_search("a(".into(), false), Ok(1));
    }

    #[test]
    fn all_text_joins_wrapped_rows_and_leaves_the_selection_alone() {
        let mut emulator = emulator_with(&[
            "first",
            "",
            "a line longer than twenty cells",
            "日本",
            // Spaces that wrap onto the next row.
            "end                         ",
            "last   ",
            "",
        ]);
        let anchor = GridPoint { line: 0, column: 0 };
        let (left, right) = (SelectionSide::Left, SelectionSide::Right);
        emulator.set_selection(SelectionType::Simple, anchor, left, anchor, right);
        let selected = emulator.selection_to_string();
        assert_eq!(
            emulator.all_text(),
            "first\n\na line longer than twenty cells\n日本\nend\nlast"
        );
        assert_eq!(emulator.selection_to_string(), selected);
        assert!(selected.is_some());
        assert_eq!(TermEmulator::new(4, 20).all_text(), "");
    }
}
