//! Commands as units, from the marks the shell itself prints: OSC 133, or VS Code's 633.
//! A mark is a private hyperlink id on cells, so it follows reflow, scrolling and trimming.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use alacritty_terminal::term::cell::{Cell, Hyperlink};
use alacritty_terminal::vte::ansi::Hyperlink as LinkAttribute;

use super::*;

/// What a tagged cell stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TagKind {
    Prompt,
    /// On the last row of what the user typed; the output starts below it.
    InputEnd,
    /// The last character of an output that has no line break at its end.
    OutputEnd,
}

impl TagKind {
    const ALL: [Self; 3] = [Self::Prompt, Self::InputEnd, Self::OutputEnd];

    /// The emulator drops control characters from a program's OSC 8, so none can send these.
    fn prefix(self) -> &'static str {
        match self {
            Self::Prompt => "\u{1}flint-cmd-",
            Self::InputEnd => "\u{1}flint-run-",
            Self::OutputEnd => "\u{1}flint-end-",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CommandExit {
    /// Still running, or the shell did not tell.
    #[default]
    Unknown,
    Ok,
    Failed(i32),
}

/// What the shell tells of the command it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandEvent {
    Started,
    Ended {
        exit: CommandExit,
        duration: Duration,
    },
    /// Another prompt came first: a shell inside this one, or a shell that marks no ends.
    Lost,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CommandInfo {
    pub id: u64,
    pub exit: CommandExit,
    /// `None` when nothing was printed.
    pub output: Option<GridSelectionRange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellMark {
    PromptStart,
    PromptEnd,
    OutputStart,
    CommandEnd(CommandExit),
}

/// What the shell is doing, as far as its marks tell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Idle,
    /// Text that comes now is the first line of a prompt and gets its tag.
    Prompt,
    Input,
    Output,
}

#[derive(Default)]
struct Command {
    has_run: bool,
    exit: CommandExit,
    has_output_end: bool,
}

#[derive(Default)]
pub(super) struct CommandMarks {
    scanner: OscScanner,
    phase: Phase,
    current: u64,
    /// A tag whose command is not here is a prompt that was drawn again since.
    commands: BTreeMap<u64, Command>,
    /// The shell marks where commands run or end, so a second prompt without that is the
    /// same prompt drawn again.
    has_run_marks: bool,
    started_at: Option<Instant>,
    events: Vec<CommandEvent>,
}

impl CommandMarks {
    /// The old commands for a new shell, whose habits are not known yet.
    pub(super) fn continued(self) -> Self {
        Self {
            current: self.current,
            commands: self.commands,
            ..Self::default()
        }
    }
}

/// The prompt or the end of an input on a row.
struct Tag {
    line: i32,
    column: usize,
    id: u64,
    kind: TagKind,
}

fn parse_mark(report: &[u8]) -> Option<ShellMark> {
    let mut params = report.split(|byte| *byte == b';');
    match params.next()? {
        // Other kinds (`k=s`) go on with the same command.
        b"A" => params
            .all(|param| !param.starts_with(b"k=") || param == b"k=i")
            .then_some(ShellMark::PromptStart),
        b"B" => Some(ShellMark::PromptEnd),
        b"C" => Some(ShellMark::OutputStart),
        b"D" => {
            let code = params
                .next()
                .and_then(|code| std::str::from_utf8(code).ok());
            Some(ShellMark::CommandEnd(
                match code.and_then(|code| code.parse().ok()) {
                    None => CommandExit::Unknown,
                    Some(0) => CommandExit::Ok,
                    Some(code) => CommandExit::Failed(code),
                },
            ))
        }
        _ => None,
    }
}

fn cell_tag(cell: &Cell) -> Option<(u64, TagKind)> {
    let link = cell.hyperlink()?;
    TagKind::ALL.into_iter().find_map(|kind| {
        let id = link.id().strip_prefix(kind.prefix())?;
        Some((id.parse().ok()?, kind))
    })
}

impl TermEmulator {
    pub fn advance(&mut self, bytes: &[u8]) {
        let mut marks = Vec::new();
        self.marks.scanner.feed(bytes, |code, report, end| {
            let mark = parse_mark(report).filter(|_| OSC_COMMAND.contains(&code));
            marks.extend(mark.map(|mark| (end, mark)));
        });
        let mut done = 0;
        for (end, mark) in marks {
            self.write(&bytes[done..end]);
            self.apply_mark(mark);
            done = end;
        }
        self.write(&bytes[done..]);
    }

    /// Only the first line of a prompt is tagged: a prompt that never ends would tag all
    /// that follows.
    fn write(&mut self, mut bytes: &[u8]) {
        while self.marks.phase == Phase::Prompt {
            let Some(line_end) = bytes.iter().position(|byte| *byte == b'\n') else {
                break;
            };
            self.feed(&bytes[..line_end]);
            bytes = &bytes[line_end..];
            if self.tag_at_cursor_row().is_some() {
                self.stop_tagging();
                self.marks.phase = Phase::Input;
            } else {
                self.feed(b"\n");
                bytes = &bytes[1..];
            }
        }
        self.feed(bytes);
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.process(|processor, term| processor.advance(term, bytes));
    }

    fn apply_mark(&mut self, mark: ShellMark) {
        // The mark belongs behind what the update holds back.
        if self.sync_deadline().is_some() {
            self.end_sync();
        }
        if self.is_alt_screen() {
            return;
        }
        match (mark, self.marks.phase) {
            (ShellMark::PromptStart, phase) => self.start_prompt(phase),
            (ShellMark::PromptEnd, Phase::Prompt) => {
                self.end_prompt();
                self.marks.phase = Phase::Input;
            }
            (ShellMark::OutputStart, phase @ (Phase::Prompt | Phase::Input)) => {
                if phase == Phase::Prompt {
                    self.end_prompt();
                }
                self.start_output();
            }
            (ShellMark::CommandEnd(exit), phase) => {
                self.stop_tagging();
                self.marks.has_run_marks = true;
                self.marks.phase = Phase::Idle;
                // Without a run it is an Enter on an empty line, and the code is an old one.
                if phase == Phase::Output {
                    self.end_output(exit);
                    if let Some(started_at) = self.marks.started_at.take() {
                        self.marks.events.push(CommandEvent::Ended {
                            exit,
                            duration: started_at.elapsed(),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    fn start_prompt(&mut self, phase: Phase) {
        let is_drawn_again = match phase {
            Phase::Prompt => {
                let cursor = self.term.grid().cursor.point.column.0;
                let tag = self.tag_at_cursor_row();
                if tag.is_some_and(|tag| tag.column < cursor) {
                    // Two marks in one prompt, by the shell and by a prompt program.
                    return;
                }
                true
            }
            Phase::Input => self.marks.has_run_marks,
            Phase::Output => {
                // Another shell inside this one, and its habits are not known yet.
                self.marks.has_run_marks = false;
                self.marks.started_at = None;
                self.marks.events.push(CommandEvent::Lost);
                false
            }
            Phase::Idle => false,
        };
        let current = self.marks.current;
        if is_drawn_again {
            self.marks.commands.remove(&current);
        }
        self.marks.current += 1;
        self.marks.phase = Phase::Prompt;
        self.marks
            .commands
            .insert(self.marks.current, Command::default());
        // Each command has a row of its own, so the oldest ones above that have left.
        while self.marks.commands.len() > self.term.total_lines() {
            self.marks.commands.pop_first();
        }
        self.term.set_hyperlink(Some(LinkAttribute {
            id: Some(format!(
                "{}{}",
                TagKind::Prompt.prefix(),
                self.marks.current
            )),
            uri: String::new(),
        }));
    }

    fn end_prompt(&mut self) {
        self.stop_tagging();
        if self.tag_at_cursor_row().is_none() {
            // The prompt is a link of its own, or empty.
            let line = self.term.grid().cursor.point.line.0;
            self.tag_cell(line, 0, TagKind::Prompt);
        }
    }

    fn start_output(&mut self) {
        self.stop_tagging();
        self.marks.has_run_marks = true;
        self.marks.phase = Phase::Output;
        self.marks.started_at = Some(Instant::now());
        self.marks.events.push(CommandEvent::Started);
        if let Some(command) = self.marks.commands.get_mut(&self.marks.current) {
            command.has_run = true;
        }
        let cursor = self.term.grid().cursor.point;
        let line = cursor.line.0 - i32::from(cursor.column.0 == 0);
        if line < self.term.topmost_line().0 {
            return;
        }
        let tag = self.tag_in_row(line);
        let column = tag
            .filter(|tag| tag.id == self.marks.current)
            .map_or(0, |tag| tag.column);
        self.tag_cell(line, column, TagKind::InputEnd);
    }

    fn end_output(&mut self, exit: CommandExit) {
        let cursor = &self.term.grid().cursor;
        let line = cursor.point.line.0;
        let column = match cursor.input_needs_wrap {
            true => Some(cursor.point.column.0),
            false => cursor.point.column.0.checked_sub(1),
        };
        // zsh and fish draw a sign behind such an output, which is not part of it.
        if let Some(column) = column {
            self.tag_cell(line, column, TagKind::OutputEnd);
        }
        if let Some(command) = self.marks.commands.get_mut(&self.marks.current) {
            command.exit = exit;
            command.has_output_end = column.is_some();
        }
    }

    /// Tags one cell for the current command. A link of a program there keeps its address.
    fn tag_cell(&mut self, line: i32, column: usize, kind: TagKind) {
        let id = format!("{}{}", kind.prefix(), self.marks.current);
        let cell = &mut self.term.grid_mut()[Line(line)][Column(column)];
        let uri = cell.hyperlink().map(|link| link.uri().to_string());
        cell.set_hyperlink(Some(Hyperlink::new(Some(id), uri.unwrap_or_default())));
    }

    fn stop_tagging(&mut self) {
        if cell_tag(&self.term.grid().cursor.template).is_some() {
            self.term.set_hyperlink(None);
        }
    }

    /// The tag of the current command on the cursor's row.
    fn tag_at_cursor_row(&self) -> Option<Tag> {
        self.tag_in_row(self.term.grid().cursor.point.line.0)
            .filter(|tag| tag.id == self.marks.current)
    }

    fn is_alt_screen(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    fn tag_in_row(&self, line: i32) -> Option<Tag> {
        let row = &self.term.grid()[Line(line)];
        (0..self.term.columns()).find_map(|column| {
            let (id, kind) = cell_tag(&row[Column(column)])?;
            (kind != TagKind::OutputEnd).then_some(Tag {
                line,
                column,
                id,
                kind,
            })
        })
    }

    fn is_known(&self, tag: &Tag) -> bool {
        self.marks.commands.contains_key(&tag.id)
    }

    /// The tagged rows from `line` upwards.
    fn tags_above(&self, line: i32) -> impl Iterator<Item = Tag> + '_ {
        let first = match self.has_command_marks() {
            true => self.term.topmost_line().0,
            false => i32::MAX,
        };
        (first..=line.min(self.term.bottommost_line().0))
            .rev()
            .filter_map(|line| self.tag_in_row(line))
    }

    /// What happened to commands since the last call, oldest first.
    pub fn take_command_events(&mut self) -> Vec<CommandEvent> {
        std::mem::take(&mut self.marks.events)
    }

    /// Whether there may be a command to jump to on this screen.
    pub fn has_command_marks(&self) -> bool {
        !self.marks.commands.is_empty() && !self.is_alt_screen()
    }

    fn first_visible_line(&self) -> i32 {
        -(self.term.grid().display_offset() as i32)
    }

    /// The line of the last prompt above the view.
    pub fn previous_prompt(&self) -> Option<i32> {
        let mut tags = self
            .tags_above(self.first_visible_line() - 1)
            .filter(|tag| self.is_known(tag));
        let nearest = tags.next()?;
        let first = tags.take_while(|tag| tag.id == nearest.id).last();
        Some(first.unwrap_or(nearest).line)
    }

    /// The line of the first prompt below the top row of the view.
    pub fn next_prompt(&self) -> Option<i32> {
        if !self.has_command_marks() {
            return None;
        }
        let top = self.first_visible_line();
        let mut above = self.tags_above(top).filter(|tag| self.is_known(tag));
        let current = above.next().map(|tag| tag.id);
        (top + 1..=self.term.bottommost_line().0)
            .filter_map(|line| self.tag_in_row(line))
            .find(|tag| Some(tag.id) != current && self.is_known(tag))
            .map(|tag| tag.line)
    }

    /// Puts the prompt at the top of the view. Below the last one is the live end.
    pub fn jump_to_prompt(&mut self, forward: bool) {
        let line = match forward {
            true => self.next_prompt().unwrap_or(0),
            false => match self.previous_prompt() {
                Some(line) => line,
                None => return,
            },
        };
        self.scroll_to_offset(line.min(0).unsigned_abs() as usize);
    }

    /// The command whose prompt or output is on `line`.
    pub fn command_at(&self, line: i32) -> Option<CommandInfo> {
        let id = self.tags_above(line).next()?.id;
        Some(CommandInfo {
            id,
            exit: self.marks.commands.get(&id)?.exit,
            output: self.output_range(id),
        })
    }

    /// `None` once the command has left the history.
    pub fn command_output(&self, id: u64) -> Option<String> {
        let range = self.output_range(id)?;
        let (start, end) = (to_alac_point(range.start), to_alac_point(range.end));
        Some(self.term.bounds_to_string(start, end))
    }

    /// From below the input to the next prompt or the cursor, without empty rows at the end.
    fn output_range(&self, id: u64) -> Option<GridSelectionRange> {
        let command = self.marks.commands.get(&id)?;
        if !command.has_run {
            return None;
        }
        let grid = self.term.grid();
        let last_column = grid.last_column().0;
        let mut end = (grid.cursor.point.line.0, grid.cursor.point.column.0);
        if grid.cursor.input_needs_wrap {
            end.1 += 1;
        }
        let mut input_end = None;
        for tag in self.tags_above(self.term.bottommost_line().0) {
            if tag.id > id {
                end = (tag.line, tag.column);
            } else if tag.id < id || tag.kind == TagKind::InputEnd {
                input_end = (tag.id == id).then_some(tag.line);
                break;
            }
        }
        let is_wrapped = |line: i32| {
            let last_cell = &grid[Line(line)][Column(last_column)];
            last_cell.flags.contains(Flags::WRAPLINE)
        };
        let first = 1 + (input_end?..end.0).find(|line| !is_wrapped(*line))?;
        if command.has_output_end {
            let is_end = |line: i32, column: &usize| {
                cell_tag(&grid[Line(line)][Column(*column)]) == Some((id, TagKind::OutputEnd))
            };
            let tagged = (first..=end.0).rev().find_map(|line| {
                let column = (0..=last_column).find(|column| is_end(line, column))?;
                Some((line, column + 1))
            });
            end = tagged.unwrap_or(end);
        }
        let last = (first..=end.0).rev().find_map(|line| {
            let columns = if line == end.0 {
                end.1
            } else {
                last_column + 1
            };
            let row = &grid[Line(line)];
            let is_text = |column: &usize| !matches!(row[Column(*column)].c, ' ' | '\t');
            let column = (0..columns).rev().find(is_text)?;
            Some(GridPoint { line, column })
        })?;
        let start = GridPoint {
            line: first,
            column: 0,
        };
        Some(GridSelectionRange { start, end: last })
    }

    /// The first cell of each visible prompt whose command failed, as line and column.
    pub(super) fn failed_prompts(&self) -> Vec<(i32, usize)> {
        if !self.has_command_marks() {
            return Vec::new();
        }
        let top = self.first_visible_line();
        let mut last_id = None;
        (top..top + self.term.screen_lines() as i32)
            .filter_map(|line| self.tag_in_row(line))
            .filter(|tag| last_id.replace(tag.id) != Some(tag.id))
            .filter(|tag| {
                let command = self.marks.commands.get(&tag.id);
                command.is_some_and(|command| matches!(command.exit, CommandExit::Failed(_)))
            })
            .map(|tag| (tag.line, tag.column))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "\x1b]133;A\x07";
    const B: &str = "\x1b]133;B\x07";
    const C: &str = "\x1b]133;C\x07";

    fn end(code: i32) -> String {
        format!("\x1b]133;D;{code}\x07")
    }

    /// One command as bash and zsh mark it.
    fn run(command: &str, output: &str, code: i32) -> String {
        format!("{A}$ {B}{command}\r\n{C}{output}{}", end(code))
    }

    fn emulator_after(rows: u16, cols: u16, output: &str) -> TermEmulator {
        let mut emulator = TermEmulator::new(rows, cols);
        emulator.advance(output.as_bytes());
        emulator
    }

    fn row_text(emulator: &TermEmulator, line: i32) -> String {
        let row = &emulator.term.grid()[Line(line)];
        let text: String = (0..emulator.term.columns())
            .map(|column| row[Column(column)].c)
            .collect();
        text.trim_end().to_string()
    }

    /// Each command on the grid: its prompt line, exit state and output.
    fn commands(emulator: &TermEmulator) -> Vec<(String, CommandExit, Option<String>)> {
        let mut found = Vec::new();
        let mut last_id = None;
        for line in emulator.term.topmost_line().0..=emulator.term.bottommost_line().0 {
            let tag = emulator.tag_in_row(line);
            let Some(tag) = tag.filter(|tag| emulator.is_known(tag)) else {
                continue;
            };
            if last_id.replace(tag.id) == Some(tag.id) {
                continue;
            }
            let info = emulator.command_at(line).unwrap();
            assert_eq!(info.id, tag.id);
            let output = emulator.command_output(tag.id);
            assert_eq!(output.is_some(), info.output.is_some());
            found.push((row_text(emulator, line), info.exit, output));
        }
        found
    }

    fn found(
        prompt: &str,
        exit: CommandExit,
        output: Option<&str>,
    ) -> (String, CommandExit, Option<String>) {
        (prompt.into(), exit, output.map(String::from))
    }

    use CommandExit::{Failed, Ok as Done, Unknown};

    #[test]
    fn commands_are_found_wherever_the_reads_are_cut() {
        for (bel, code) in [("\x07", "133"), ("\x1b\\", "633")] {
            let stream = run("ls", "a\r\nb\r\n", 0) + &run("no", "err\r\n", 127) + A + "$ " + B;
            let stream = stream.replace("\x07", bel).replace("133", code);
            let expected = [
                found("$ ls", Done, Some("a\nb")),
                found("$ no", Failed(127), Some("err")),
                found("$", Unknown, None),
            ];
            for cut in 0..=stream.len() {
                let mut emulator = TermEmulator::new(8, 20);
                emulator.advance(&stream.as_bytes()[..cut]);
                emulator.advance(&stream.as_bytes()[cut..]);
                assert_eq!(commands(&emulator), expected, "cut at {cut}");
            }
            let mut emulator = TermEmulator::new(8, 20);
            for byte in stream.as_bytes() {
                emulator.advance(&[*byte]);
            }
            assert_eq!(commands(&emulator), expected);
        }
    }

    #[test]
    fn a_secondary_prompt_is_no_command() {
        let output = format!(
            "{A}$ {B}for i in 1\r\n\x1b]133;A;k=s\x07> {B}do echo $i; done\r\n{C}1\r\n{}{A}$ {B}",
            end(0)
        );
        let emulator = emulator_after(8, 30, &output);
        assert_eq!(
            commands(&emulator),
            [
                found("$ for i in 1", Done, Some("1")),
                found("$", Unknown, None)
            ]
        );
    }

    #[test]
    fn a_prompt_drawn_again_counts_once() {
        let first = run("ls", "a\r\n", 0);
        for again in ["\r", "\x1b[H\x1b[2J", "\r\n"] {
            let output = format!("{first}{A}$ {B}ec{again}{A}$ {B}ec");
            let emulator = emulator_after(8, 20, &output);
            let commands = commands(&emulator);
            assert_eq!(commands.len(), 2, "{again:?} {commands:?}");
            assert_eq!(commands[1], found("$ ec", Unknown, None));
        }
        // What is left of the first drawing is no output of the command before it, and fish
        // tells of an empty Enter only in this way.
        let emulator = emulator_after(8, 20, &format!("{first}{A}$ {B}\r\n{A}$ {B}"));
        assert_eq!(emulator.command_output(1).as_deref(), Some("a"));
        assert_eq!(emulator.command_at(2), None);
        // Two marks in one prompt, with text between them.
        let emulator = emulator_after(8, 20, &format!("{first}{A}(venv) {A}$ {B}{B}"));
        assert_eq!(
            commands(&emulator),
            [
                found("$ ls", Done, Some("a")),
                found("(venv) $", Unknown, None)
            ]
        );
    }

    #[test]
    fn an_empty_enter_has_no_exit_and_no_output() {
        let output = format!("{}{A}$ {B}\r\n{}{A}$ {B}", run("no", "", 1), end(1));
        let emulator = emulator_after(8, 20, &output);
        assert_eq!(
            commands(&emulator),
            [
                found("$ no", Failed(1), None),
                found("$", Unknown, None),
                found("$", Unknown, None),
            ]
        );
    }

    #[test]
    fn a_prompt_nobody_ends_tags_only_its_first_line() {
        let output = format!("{A}$ ls\r\n{C}a\r\nb\r\n{}", end(0));
        let emulator = emulator_after(8, 20, &output);
        assert_eq!(commands(&emulator), [found("$ ls", Done, Some("a\nb"))]);

        // Not even the output is marked.
        let emulator = emulator_after(8, 20, &format!("{A}$ ls\r\na\r\nb\r\n{A}$ "));
        assert!(emulator.tag_in_row(1).is_none() && emulator.tag_in_row(2).is_none());
        assert_eq!(
            commands(&emulator),
            [found("$ ls", Unknown, None), found("$", Unknown, None)]
        );
    }

    #[test]
    fn a_command_without_a_code_or_an_end_is_unknown() {
        let output = format!("{A}$ {B}a\r\n{C}1\r\n\x1b]133;D\x07{A}$ {B}b\r\n{C}2\r\n3");
        let mut emulator = emulator_after(8, 20, &output);
        assert_eq!(
            commands(&emulator),
            [
                found("$ a", Unknown, Some("1")),
                found("$ b", Unknown, Some("2\n3"))
            ]
        );
        emulator.advance(b"4\r\n5");
        let running = emulator.command_at(5).unwrap();
        assert_eq!(
            emulator.command_output(running.id).as_deref(),
            Some("2\n34\n5")
        );
    }

    #[test]
    fn output_without_a_last_line_break_ends_before_the_prompt() {
        let output = format!("{}{A}$ {B}x\r\n{C}y\r\n", run("printf", "foo", 0));
        let emulator = emulator_after(8, 20, &output);
        assert_eq!(emulator.command_output(1).as_deref(), Some("foo"));
        assert_eq!(emulator.command_output(2).as_deref(), Some("y"));

        // fish puts a sign behind it.
        let sign = format!("\u{23ce}{}\r\u{23ce} \r\x1b[K", " ".repeat(19));
        let output = run("printf", "foo", 0) + &sign + A + "# " + B;
        let mut emulator = emulator_after(8, 20, &output);
        assert_eq!(emulator.command_output(1).as_deref(), Some("foo"));
        emulator.resize(8, 9);
        assert_eq!(emulator.command_output(1).as_deref(), Some("foo"));
        // The last character may wait at the edge.
        let full = "0123456789".repeat(2);
        let emulator = emulator_after(8, 20, &(run("x", &full, 0) + A + "$ " + B));
        assert_eq!(emulator.command_output(1), Some(full));
    }

    #[test]
    fn a_prompt_over_several_lines_starts_at_its_first_text() {
        let prompt = format!("{A}\r\n~/dir main\r\n> {B}");
        let output = format!(
            "{}{prompt}ls\r\n{C}a\r\n{}{prompt}",
            run("x", "y\r\n", 0),
            end(2)
        );
        let mut emulator = emulator_after(12, 20, &output);
        assert_eq!(
            commands(&emulator),
            [
                found("$ x", Done, Some("y")),
                found("~/dir main", Failed(2), Some("a")),
                found("~/dir main", Unknown, None)
            ]
        );
        assert_eq!(emulator.failed_prompts(), [(3, 0)]);
        emulator.advance(b"\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n");
        emulator.jump_to_prompt(false);
        let top = emulator.first_visible_line();
        assert_eq!(row_text(&emulator, top), "~/dir main");
    }

    #[test]
    fn marks_on_the_alternate_screen_are_ignored() {
        let mut emulator =
            emulator_after(8, 20, &run("vim", "\x1b[?1049h", 0).replace(&end(0), ""));
        assert!(!emulator.has_command_marks());
        emulator.advance(run("inner", "x\r\n", 1).as_bytes());
        assert_eq!(emulator.command_at(0), None);
        assert_eq!(
            (emulator.previous_prompt(), emulator.next_prompt()),
            (None, None)
        );
        emulator.advance(format!("\x1b[?1049l{}{A}$ {B}", end(0)).as_bytes());
        assert_eq!(
            commands(&emulator),
            [found("$ vim", Done, None), found("$", Unknown, None)]
        );
    }

    #[test]
    fn a_cleared_screen_and_a_reset_leave_no_command_behind() {
        for clear in [
            "\x1b[H\x1b[2J\x1b[3J",
            "\x1b[3J\x1b[H\x1b[2J\x1b[3J",
            "\x1bc",
        ] {
            let output = run("ls", "a\r\n", 0) + &run("clear", clear, 0) + A + "$ " + B;
            let emulator = emulator_after(4, 20, &output);
            assert_eq!(
                commands(&emulator),
                [found("$", Unknown, None)],
                "{clear:?}"
            );
        }
        // Without CSI 3J the old ones are in the history.
        let output = run("ls", "a\r\n", 0) + &run("clear", "\x1b[H\x1b[2J", 0) + A + "$ " + B;
        let emulator = emulator_after(4, 20, &output);
        assert_eq!(commands(&emulator).len(), 3);

        let mut emulator = emulator_after(4, 20, &output);
        emulator.clear_scrollback();
        assert_eq!(commands(&emulator), []);
        emulator.jump_to_prompt(false);
        emulator.jump_to_prompt(true);
    }

    #[test]
    fn a_nested_shell_with_or_without_marks() {
        // Without: all of it is the output of ssh.
        let output = run("ssh db", "db$ ls\r\na\r\ndb$ exit\r\n", 0) + A + "$ " + B;
        let emulator = emulator_after(8, 20, &output);
        let all = "db$ ls\na\ndb$ exit";
        assert_eq!(commands(&emulator)[0], found("$ ssh db", Done, Some(all)));

        // With prompts only: each counts, though the outer shell marks more.
        let inner = |command: &str| format!("{A}db$ {B}{command}\r\n");
        let output = format!(
            "{}{A}$ {B}ssh db\r\n{C}hello\r\n{}{}{}{A}$ {B}",
            run("ls", "a\r\n", 0),
            inner("ls"),
            inner("exit"),
            end(0)
        );
        let emulator = emulator_after(10, 20, &output);
        assert_eq!(
            commands(&emulator),
            [
                found("$ ls", Done, Some("a")),
                found("$ ssh db", Unknown, Some("hello")),
                found("db$ ls", Unknown, None),
                found("db$ exit", Unknown, None),
                found("$", Unknown, None),
            ]
        );
    }

    /// The events without their times.
    fn events_after(output: &str) -> Vec<Option<CommandExit>> {
        let events = emulator_after(8, 20, output).take_command_events();
        let exits = events.into_iter().map(|event| match event {
            CommandEvent::Started => None,
            CommandEvent::Ended { exit, .. } => Some(exit),
            CommandEvent::Lost => Some(Unknown),
        });
        exits.collect()
    }

    #[test]
    fn starts_and_ends_are_told_once() {
        let empty_enter = format!("{A}$ {B}\r\n{}", end(1));
        let output = run("ls", "a\r\n", 0) + &empty_enter + &run("no", "", 1) + A + "$ " + B;
        assert_eq!(
            events_after(&output),
            [None, Some(Done), None, Some(Failed(1))]
        );
        // vim marks nothing itself, and the shell's mark comes after its screen is gone.
        let vim = run("vim", "\x1b[?1049hx\x1b[?1049l", 0);
        assert_eq!(events_after(&vim), [None, Some(Done)]);

        let mut emulator = emulator_after(8, 20, &output);
        assert_eq!(emulator.take_command_events().len(), 4);
        assert_eq!(emulator.take_command_events(), []);
    }

    #[test]
    fn a_command_that_opens_a_marked_shell_never_ends() {
        let output = format!("{A}$ {B}ssh db\r\n{C}{A}db$ {B}exit\r\n{C}{}", end(0));
        assert_eq!(
            events_after(&output),
            [None, Some(Unknown), None, Some(Done)]
        );
    }

    #[test]
    fn marks_inside_a_synchronized_update_stand_on_their_cells() {
        let update = format!("\x1b[?2026h{}{A}$ {B}\x1b[?2026l", run("ls", "a\r\n", 3));
        for cut in 0..=update.len() {
            let mut emulator = TermEmulator::new(8, 20);
            emulator.advance(&update.as_bytes()[..cut]);
            emulator.advance(&update.as_bytes()[cut..]);
            emulator.end_sync();
            assert_eq!(
                commands(&emulator),
                [
                    found("$ ls", Failed(3), Some("a")),
                    found("$", Unknown, None)
                ],
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn a_link_of_a_program_works_and_is_no_mark() {
        let link = |id: &str| format!("\x1b]8;id={id};http://a.b\x07link\x1b]8;;\x07");
        let forged = link("flint-cmd-1") + &link("\u{1}flint-cmd-1");
        let mut emulator = emulator_after(8, 40, &forged);
        assert!(!emulator.has_command_marks());
        emulator.advance(format!("\r\n{A}{} $ {B}ls\r\n{C}{forged}\r\n", link("p")).as_bytes());
        // A forged id does not count for a command that is there either.
        assert!(emulator.tag_in_row(0).is_none() && emulator.tag_in_row(2).is_none());
        assert_eq!(emulator.tag_in_row(1).map(|tag| tag.column), Some(0));
        assert_eq!(emulator.command_output(1).as_deref(), Some("linklink"));
        for (line, column) in [(1, 0), (1, 2), (2, 0)] {
            let cell = &emulator.term.grid()[Line(line)][Column(column)];
            assert_eq!(cell.hyperlink().unwrap().uri(), "http://a.b");
        }
        // A mark does not cut a link that the program left open.
        emulator.advance(b"\x1b]8;;http://c.d\x07x\x1b]133;D;0\x07y");
        let cell = &emulator.term.grid()[Line(3)][Column(1)];
        assert_eq!(cell.hyperlink().unwrap().uri(), "http://c.d");
    }

    #[test]
    fn commands_survive_a_narrow_window_and_back() {
        let long = "0123456789".repeat(5);
        let output = run("one", &format!("{long}\r\nend\r\n"), 1)
            + &run("two with a long line", "second\r\n", 0)
            + A
            + "$ "
            + B;
        let mut emulator = emulator_after(10, 60, &output);
        let before = commands(&emulator);
        assert_eq!(before[0].2, Some(format!("{long}\nend")));
        for cols in [12, 7, 60] {
            emulator.resize(10, cols);
            let outputs = |found: &[(String, CommandExit, Option<String>)]| {
                found
                    .iter()
                    .map(|(_, exit, output)| (*exit, output.clone()))
                    .collect::<Vec<_>>()
            };
            let now = commands(&emulator);
            assert_eq!(outputs(&now), outputs(&before), "{cols} columns");
        }
        assert_eq!(commands(&emulator), before);
    }

    #[test]
    fn what_left_the_history_is_forgotten() {
        let mut emulator = TermEmulator::new(4, 20);
        let history = 50;
        emulator.term.set_options(Config {
            scrolling_history: history,
            ..Config::default()
        });
        for number in 0..500 {
            emulator.advance(run(&number.to_string(), "", 1).as_bytes());
        }
        assert!(emulator.marks.commands.len() <= history + 4);
        let left = commands(&emulator);
        assert_eq!(left.first().unwrap().0, "$ 447");
        assert_eq!(left.last().unwrap().0, "$ 499");
        assert_eq!(emulator.command_output(1), None);

        // A long output pushes its own prompt out.
        emulator.advance(format!("{A}$ {B}seq\r\n{C}{}", "x\r\n".repeat(200)).as_bytes());
        assert_eq!(emulator.command_at(0), None);
        assert_eq!(emulator.previous_prompt(), None);
    }

    #[test]
    fn jumps_put_the_prompt_at_the_top_and_come_back_to_the_live_end() {
        let mut output = String::from("motd\r\n");
        for number in 1..=3 {
            output += &run(&number.to_string(), &"x\r\n".repeat(6), 0);
        }
        let mut emulator = emulator_after(4, 20, &(output + A + "$ " + B));
        let top = |emulator: &TermEmulator| row_text(emulator, emulator.first_visible_line());
        for expected in ["$ 3", "$ 2", "$ 1", "$ 1"] {
            emulator.jump_to_prompt(false);
            assert_eq!(top(&emulator), expected);
        }
        for expected in ["$ 2", "$ 3"] {
            emulator.jump_to_prompt(true);
            assert_eq!(top(&emulator), expected);
        }
        emulator.jump_to_prompt(true);
        assert_eq!(emulator.term.grid().display_offset(), 0);
        // From the middle of an output, up is the prompt of that output.
        emulator.scroll_delta(9);
        emulator.jump_to_prompt(false);
        assert_eq!(top(&emulator), "$ 2");
    }

    #[test]
    fn only_a_failed_prompt_is_marked_on_screen() {
        let output = run("ok", "a\r\n", 0) + "foo" + &run("bad", "b\r\n", 1) + A + "$ " + B;
        let emulator = emulator_after(8, 20, &output);
        let marked: Vec<(usize, usize)> = emulator
            .snapshot()
            .cells
            .iter()
            .enumerate()
            .flat_map(|(row, cells)| {
                let is_marked = move |column: &usize| cells[*column].is_failed_prompt;
                (0..cells.len())
                    .filter(is_marked)
                    .map(move |column| (row, column))
            })
            .collect();
        assert_eq!(marked, [(2, 3)]);
    }

    #[test]
    fn a_terminal_without_marks_has_no_commands() {
        let mut emulator = emulator_after(4, 20, "$ ls\r\na\r\nb\r\nc\r\nd\r\n$ ");
        assert!(!emulator.has_command_marks());
        assert_eq!(emulator.command_at(0), None);
        emulator.scroll_delta(1);
        emulator.jump_to_prompt(false);
        assert_eq!(emulator.term.grid().display_offset(), 1);
    }
}
