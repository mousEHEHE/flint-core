use async_channel::{Receiver, Sender};
use russh::Channel;
use russh::ChannelMsg;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::password_prompt::is_password_prompt;
use crate::session_log::SessionLog;
use crate::term_emulator::{BadPattern, CommandEvent, CommandInfo, TermEmulator};
use crate::terminal_folder::{FolderTracker, ShellFolder};
use crate::text_encoding::{self, TextEncoding};

/// While the window cannot be seen (minimized, hidden or fully covered), workers keep feeding
/// the emulator but stop copying the screen, and send one fresh copy when it shows again.
static IS_WINDOW_VISIBLE: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::channel(true).0);

/// Minimum time between screen copies while output streams in: the UI draws one per frame
/// and drops the rest, and copying a big screen costs more than parsing its output.
const SNAPSHOT_INTERVAL: Duration = Duration::from_millis(4);

/// A hidden tab tells the UI about new output at most this often, not per chunk.
const HIDDEN_OUTPUT_INTERVAL: Duration = Duration::from_secs(1);
const COMMAND_EVENT_LIMIT: usize = 64;

/// The old screen is in memory, so only a worker that hangs takes longer.
const TAKE_SCREEN_TIMEOUT: Duration = Duration::from_secs(1);

pub fn is_window_visible() -> bool {
    *IS_WINDOW_VISIBLE.borrow()
}

pub fn set_window_visible(is_visible: bool) {
    IS_WINDOW_VISIBLE.send_replace(is_visible);
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MouseModeFlags {
    pub report_click: bool,
    pub report_drag: bool,
    pub report_motion: bool,
    pub sgr: bool,
}

impl MouseModeFlags {
    pub fn any_active(&self) -> bool {
        self.report_click || self.report_drag || self.report_motion
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SelectionType {
    Simple,
    Semantic,
    Lines,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SelectionSide {
    Left,
    Right,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GridPoint {
    pub line: i32,
    pub column: usize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GridSelectionRange {
    pub start: GridPoint,
    pub end: GridPoint,
}

/// Where a scrollback key moves the viewport.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ScrollTarget {
    PageUp,
    PageDown,
    Top,
    Bottom,
}

/// A cursor shape an app asked for with DECSCUSR.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AppCursorShape {
    Block,
    Bar,
    Underline,
}

/// Cursor shape, bell count, title, folder and password prompt, read beside the snapshots. Kept out of
/// `TermSnapshot` and `ShellEvent` so front ends that build or match those
/// need no change.
pub(crate) struct ShellSignals {
    cursor_shape: AtomicU8,
    bells: AtomicU64,
    title: Mutex<String>,
    folder: Mutex<ShellFolder>,
    is_at_password_prompt: AtomicBool,
    has_command_marks: AtomicBool,
    command_events: (Sender<CommandEvent>, Receiver<CommandEvent>),
}

impl Default for ShellSignals {
    fn default() -> Self {
        Self {
            cursor_shape: AtomicU8::default(),
            bells: AtomicU64::default(),
            title: Mutex::default(),
            folder: Mutex::default(),
            is_at_password_prompt: AtomicBool::default(),
            has_command_marks: AtomicBool::default(),
            command_events: async_channel::bounded(COMMAND_EVENT_LIMIT),
        }
    }
}

impl ShellSignals {
    /// `output` is what the emulator has just been given.
    fn store_from(&self, emulator: &mut TermEmulator, tracker: &mut FolderTracker, output: &[u8]) {
        let shape = match emulator.app_cursor_shape() {
            None => 0,
            Some(AppCursorShape::Block) => 1,
            Some(AppCursorShape::Bar) => 2,
            Some(AppCursorShape::Underline) => 3,
        };
        self.cursor_shape.store(shape, Ordering::Relaxed);
        self.bells.store(emulator.bell_count(), Ordering::Relaxed);
        let is_asking = is_password_prompt(&emulator.text_before_cursor());
        self.is_at_password_prompt
            .store(is_asking, Ordering::Relaxed);
        self.has_command_marks
            .store(emulator.has_command_marks(), Ordering::Relaxed);
        for event in emulator.take_command_events() {
            let _ = self.command_events.0.force_send(event);
        }
        let title = emulator.take_title();
        if let Some(folder) = tracker.update(output, title.as_deref()) {
            if let Ok(mut current) = self.folder.lock() {
                *current = folder;
            }
        }
        if let Some(title) = title {
            if let Ok(mut current) = self.title.lock() {
                *current = title;
            }
        }
    }
}

#[derive(Clone)]
pub struct ShellHandle {
    cmd_tx: Sender<ShellCmd>,
    event_rx: Receiver<ShellEvent>,
    is_visible_tx: watch::Sender<bool>,
    signals: Arc<ShellSignals>,
}

impl ShellHandle {
    pub(crate) fn new(
        cmd_tx: Sender<ShellCmd>,
        event_rx: Receiver<ShellEvent>,
        is_visible_tx: watch::Sender<bool>,
        signals: Arc<ShellSignals>,
    ) -> Self {
        Self {
            cmd_tx,
            event_rx,
            is_visible_tx,
            signals,
        }
    }

    /// The cursor shape the app asked for; `None` leaves it to the user's setting.
    pub fn app_cursor_shape(&self) -> Option<AppCursorShape> {
        match self.signals.cursor_shape.load(Ordering::Relaxed) {
            1 => Some(AppCursorShape::Block),
            2 => Some(AppCursorShape::Bar),
            3 => Some(AppCursorShape::Underline),
            _ => None,
        }
    }

    /// How many times the bell rang. Read it after a snapshot or `HiddenOutput`.
    pub fn bell_count(&self) -> u64 {
        self.signals.bells.load(Ordering::Relaxed)
    }

    /// Whether the line with the cursor asks for a password, also while the user has scrolled
    /// away from it. Any program can print such a line.
    pub fn is_at_password_prompt(&self) -> bool {
        self.signals.is_at_password_prompt.load(Ordering::Relaxed)
    }

    /// Whether the shell marks its commands, and no program has the whole screen.
    pub fn has_command_marks(&self) -> bool {
        self.signals.has_command_marks.load(Ordering::Relaxed)
    }

    /// Each event goes to one reader only. Unlike the snapshots, they come at once also while
    /// the terminal is hidden. A front end that never reads them loses the oldest.
    pub fn command_events(&self) -> Receiver<CommandEvent> {
        self.signals.command_events.1.clone()
    }

    /// The title a program set (OSC 0 and 2), safe to show. Read it when `bell_count` is read.
    pub fn title(&self) -> Option<String> {
        let title = self.signals.title.lock().ok()?;
        (!title.is_empty()).then(|| title.clone())
    }

    /// What the shell last told about the folder it is in.
    pub fn folder(&self) -> ShellFolder {
        let folder = self.signals.folder.lock();
        folder.map(|folder| folder.clone()).unwrap_or_default()
    }

    /// A hidden tab stops copying the screen, like a hidden window, and gets
    /// one fresh copy when shown again.
    pub fn set_visible(&self, is_visible: bool) {
        self.is_visible_tx.send_if_modified(|current| {
            let is_changed = *current != is_visible;
            *current = is_visible;
            is_changed
        });
    }

    pub async fn send_input(&self, data: Vec<u8>) {
        let _ = self.cmd_tx.send(ShellCmd::Input(data)).await;
    }

    /// Tell an app that asked for it whether its terminal has the keyboard. Call it on
    /// changes only.
    pub async fn report_focus(&self, is_focused: bool) {
        let _ = self.cmd_tx.send(ShellCmd::Focus(is_focused)).await;
    }

    pub async fn resize(&self, rows: u16, cols: u16) {
        let _ = self.cmd_tx.send(ShellCmd::Resize { rows, cols }).await;
    }

    pub fn subscribe(&self) -> Receiver<ShellEvent> {
        self.event_rx.clone()
    }

    pub async fn set_selection(
        &self,
        ty: SelectionType,
        anchor: GridPoint,
        anchor_side: SelectionSide,
        head: GridPoint,
        head_side: SelectionSide,
    ) -> Option<GridSelectionRange> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(ShellCmd::SetSelection {
                ty,
                anchor,
                anchor_side,
                head,
                head_side,
                reply: tx,
            })
            .await;
        rx.await.ok().flatten()
    }

    /// Unlike `set_selection`, keeps the anchor pinned, so a drag stays correct while the
    /// buffer scrolls underneath it.
    pub async fn update_selection_head(
        &self,
        head: GridPoint,
        head_side: SelectionSide,
    ) -> Option<GridSelectionRange> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(ShellCmd::UpdateSelectionHead {
                head,
                head_side,
                reply: tx,
            })
            .await;
        rx.await.ok().flatten()
    }

    pub async fn extract_selection_text(&self) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(ShellCmd::ExtractSelectionText { reply: tx })
            .await;
        rx.await.ok().flatten()
    }

    /// The scrollback and the screen as plain text. `None` once the session is gone.
    pub async fn all_text(&self) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(ShellCmd::AllText { reply: tx }).await;
        rx.await.ok()
    }

    pub async fn select_all(&self) -> Option<GridSelectionRange> {
        let (tx, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(ShellCmd::SelectAll { reply: tx }).await;
        rx.await.ok().flatten()
    }

    /// Returns the match count; an empty query clears the search. `None` once the session
    /// is gone, so a closed session is not shown as "no matches" while still on screen.
    pub async fn set_search(
        &self,
        query: String,
        is_regex: bool,
    ) -> Option<Result<usize, BadPattern>> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(ShellCmd::SetSearch {
                query,
                is_regex,
                reply: tx,
            })
            .await;
        rx.await.ok()
    }

    /// Scrolls to the next or previous match. Returns its 1-based position and the total,
    /// `(0, 0)` if nothing matches, or `None` once the session is gone.
    pub async fn step_search(&self, forward: bool) -> Option<(usize, usize)> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(ShellCmd::StepSearch { forward, reply: tx })
            .await;
        rx.await.ok()
    }

    pub async fn scroll_delta(&self, lines: i32) {
        let _ = self.cmd_tx.send(ShellCmd::ScrollDelta(lines)).await;
    }

    /// Scroll to `offset` lines above the bottom (0 = live tail). Resolved in the emulator,
    /// so fast scrollbar drags do not drift.
    pub async fn scroll_to_offset(&self, offset: usize) {
        let _ = self.cmd_tx.send(ShellCmd::ScrollToOffset(offset)).await;
    }

    pub async fn scroll_to(&self, target: ScrollTarget) {
        let _ = self.cmd_tx.send(ShellCmd::ScrollTo(target)).await;
    }

    /// Scrolls to the prompt of the next or the previous command.
    pub async fn jump_to_prompt(&self, forward: bool) {
        let _ = self.cmd_tx.send(ShellCmd::JumpToPrompt { forward }).await;
    }

    /// The command a line belongs to, by its prompt or its output.
    pub async fn command_at(&self, line: i32) -> Option<CommandInfo> {
        let (reply, rx) = oneshot::channel();
        let _ = self.cmd_tx.send(ShellCmd::CommandAt { line, reply }).await;
        rx.await.ok().flatten()
    }

    pub async fn command_output(&self, id: u64) -> Option<String> {
        let (reply, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(ShellCmd::CommandOutput { id, reply })
            .await;
        rx.await.ok().flatten()
    }

    /// Wipe the scrollback and the screen. The shell is not told, so follow it
    /// with a Ctrl-L to make it draw its prompt again.
    pub async fn clear_scrollback(&self) {
        let _ = self.cmd_tx.send(ShellCmd::ClearScrollback).await;
    }
}

/// The screen of a shell that lost its connection, for the one that takes its place.
pub struct PreviousScreen {
    pub shell: ShellHandle,
    /// Printed between the old output and the new.
    pub note: String,
}

impl PreviousScreen {
    /// An empty screen when the old one does not answer.
    async fn take(self, rows: u16, cols: u16) -> TermEmulator {
        let (reply, taken) = oneshot::channel();
        let asking = async {
            let _ = self.shell.cmd_tx.send(ShellCmd::TakeScreen { reply }).await;
            taken.await.ok()
        };
        match tokio::time::timeout(TAKE_SCREEN_TIMEOUT, asking).await {
            Ok(Some(emulator)) => emulator.continued(rows, cols, &self.note),
            _ => {
                tracing::warn!("the output from before the reconnect is lost");
                TermEmulator::new(rows, cols)
            }
        }
    }
}

pub enum ShellCmd {
    Input(Vec<u8>),
    /// Not `Input`: that would scroll back to the prompt.
    Focus(bool),
    Resize {
        rows: u16,
        cols: u16,
    },
    SetSelection {
        ty: SelectionType,
        anchor: GridPoint,
        anchor_side: SelectionSide,
        head: GridPoint,
        head_side: SelectionSide,
        reply: oneshot::Sender<Option<GridSelectionRange>>,
    },
    UpdateSelectionHead {
        head: GridPoint,
        head_side: SelectionSide,
        reply: oneshot::Sender<Option<GridSelectionRange>>,
    },
    ExtractSelectionText {
        reply: oneshot::Sender<Option<String>>,
    },
    AllText {
        reply: oneshot::Sender<String>,
    },
    SelectAll {
        reply: oneshot::Sender<Option<GridSelectionRange>>,
    },
    SetSearch {
        query: String,
        is_regex: bool,
        reply: oneshot::Sender<Result<usize, BadPattern>>,
    },
    StepSearch {
        forward: bool,
        reply: oneshot::Sender<(usize, usize)>,
    },
    ScrollDelta(i32),
    ScrollToOffset(usize),
    ScrollTo(ScrollTarget),
    JumpToPrompt {
        forward: bool,
    },
    CommandAt {
        line: i32,
        reply: oneshot::Sender<Option<CommandInfo>>,
    },
    CommandOutput {
        id: u64,
        reply: oneshot::Sender<Option<String>>,
    },
    ClearScrollback,
    TakeScreen {
        reply: oneshot::Sender<TermEmulator>,
    },
}

pub enum ShellEvent {
    Snapshot(TermSnapshot),
    /// The shell or its channel ended (`exit`, Ctrl+D); the connection may still be fine.
    Exited,
    /// The channel went away with the connection.
    Disconnected,
    Error(String),
    /// An app asked to put this text on the clipboard (OSC 52).
    Copy(String),
    /// Output came in while the tab was hidden.
    HiddenOutput,
}

pub struct TermSnapshot {
    pub rows: u16,
    pub cols: u16,
    pub cells: Vec<Vec<SnapshotCell>>,
    /// Per row: true on a soft wrap, where the row's text runs on into the next.
    pub is_row_wrapped: Vec<bool>,
    pub cursor: (u16, u16),
    pub cursor_visible: bool,
    /// True while an app holds the alternate screen (vim, htop, less). Used to
    /// suppress command suggestions, which only make sense at a shell prompt.
    pub alt_screen: bool,
    /// Bracketed paste is on (DECSET 2004): wrap pasted text in ESC[200~ and ESC[201~ so the
    /// app takes it as data, not typing; otherwise every newline runs a command.
    pub bracketed_paste: bool,
    /// Cursor keys in application form (DECCKM): arrows send ESC O A, not ESC [ A.
    pub is_app_cursor: bool,
    /// The wheel sends arrow keys on the alternate screen (DECSET 1007). On by default.
    pub is_alternate_scroll: bool,
    pub mouse_mode: MouseModeFlags,
    pub display_offset: usize,
    pub history_size: usize,
    /// Kept on its text by the emulator as output scrolls; `None` if absent or empty.
    pub selection: Option<GridSelectionRange>,
    /// Matches on the visible rows, in the same coordinates as `selection`.
    pub search_matches: Vec<GridSelectionRange>,
    /// The match the user stepped to, painted stronger than the rest.
    pub current_match: Option<GridSelectionRange>,
}

pub struct SnapshotCell {
    pub c: char,
    pub fg: SnapshotColor,
    pub bg: SnapshotColor,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strikethrough: bool,
    pub dim: bool,
    pub inverse: bool,
    pub wide_char: bool,
    pub wide_char_spacer: bool,
    /// The blank that ends a row when its next wide character did not fit.
    pub is_leading_spacer: bool,
    /// Combining marks, joiners and variation selectors drawn with `c`. Almost always `None`.
    pub zerowidth: Option<Box<str>>,
    /// The first character of a prompt whose command failed.
    pub is_failed_prompt: bool,
}

impl SnapshotCell {
    /// Appends the whole character: `c` and what belongs to it.
    pub fn push_to(&self, text: &mut String) {
        text.push(self.c);
        if let Some(marks) = &self.zerowidth {
            text.push_str(marks);
        }
    }
}

impl Default for SnapshotCell {
    fn default() -> Self {
        Self {
            c: ' ',
            fg: SnapshotColor::Default,
            bg: SnapshotColor::Default,
            bold: false,
            italic: false,
            underline: false,
            strikethrough: false,
            dim: false,
            inverse: false,
            wide_char: false,
            wide_char_spacer: false,
            is_leading_spacer: false,
            zerowidth: None,
            is_failed_prompt: false,
        }
    }
}

pub enum SnapshotColor {
    Default,
    Indexed(u8),
    Rgb(u8, u8, u8),
}

/// Where a terminal's bytes go: a shell on a server, or one on this computer.
pub enum ShellLink {
    Ssh(Channel<russh::client::Msg>),
    Local(crate::local_shell::LocalPty),
}

enum LinkEvent {
    Output(Vec<u8>),
    /// An app did not end its synchronized update in time.
    SyncExpired,
    Exited,
    /// The connection went away under the shell.
    Lost,
}

impl ShellLink {
    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        match self {
            Self::Ssh(channel) => channel.data(data).await.map_err(|e| e.to_string()),
            Self::Local(pty) => pty.send(data).await.map_err(|e| e.to_string()),
        }
    }

    async fn resize(&mut self, rows: u16, cols: u16) -> Result<(), String> {
        match self {
            Self::Ssh(channel) => channel
                .window_change(cols as u32, rows as u32, 0, 0)
                .await
                .map_err(|e| e.to_string()),
            Self::Local(pty) => {
                pty.resize(rows, cols);
                Ok(())
            }
        }
    }

    /// russh does not close a dropped channel, so the remote shell would live on
    /// until the connection ends. A local pty hangs up its shell when dropped.
    async fn close(&mut self) {
        if let Self::Ssh(channel) = self {
            let _ = channel.close().await;
        }
    }

    /// Wakes at `sync_deadline` only while a synchronized update is open.
    async fn recv_until(&mut self, sync_deadline: Option<std::time::Instant>) -> LinkEvent {
        let Some(deadline) = sync_deadline else {
            return self.recv().await;
        };
        tokio::time::timeout_at(deadline.into(), self.recv())
            .await
            .unwrap_or(LinkEvent::SyncExpired)
    }

    async fn recv(&mut self) -> LinkEvent {
        match self {
            Self::Ssh(channel) => loop {
                match channel.wait().await {
                    Some(ChannelMsg::Data { data })
                    | Some(ChannelMsg::ExtendedData { data, .. }) => {
                        return LinkEvent::Output(data.to_vec());
                    }
                    Some(ChannelMsg::ExitStatus { .. })
                    | Some(ChannelMsg::Eof)
                    | Some(ChannelMsg::Close) => return LinkEvent::Exited,
                    None => return LinkEvent::Lost,
                    Some(_) => {}
                }
            },
            Self::Local(pty) => match pty.recv().await {
                crate::local_shell::PtyEvent::Output(data) => LinkEvent::Output(data),
                crate::local_shell::PtyEvent::Exited => LinkEvent::Exited,
            },
        }
    }
}

pub async fn handle_shell_commands(
    link: ShellLink,
    initial_rows: u16,
    initial_cols: u16,
    cmd_rx: Receiver<ShellCmd>,
    event_tx: Sender<ShellEvent>,
    tab_visibility: watch::Receiver<bool>,
) {
    run_shell(
        link,
        initial_rows,
        initial_cols,
        cmd_rx,
        event_tx,
        tab_visibility,
        Arc::default(),
        Vec::new(),
        None,
        None,
        None,
    )
    .await
}

pub(crate) async fn run_shell(
    mut link: ShellLink,
    initial_rows: u16,
    initial_cols: u16,
    cmd_rx: Receiver<ShellCmd>,
    event_tx: Sender<ShellEvent>,
    mut tab_visibility: watch::Receiver<bool>,
    signals: Arc<ShellSignals>,
    first_output: Vec<u8>,
    previous: Option<PreviousScreen>,
    log: Option<SessionLog>,
    encoding: Option<TextEncoding>,
) {
    let mut decoder = encoding.map(|encoding| encoding.new_decoder_without_bom_handling());
    if let Some(log) = &log {
        log.resize(initial_cols).await;
    }
    let mut first_output = Some(first_output).filter(|output| !output.is_empty());
    let mut screen = Screen {
        emulator: None,
        cmd_rx,
        event_tx,
    };
    let Screen {
        emulator,
        cmd_rx,
        event_tx,
    } = &mut screen;
    let emulator = emulator.insert(match previous {
        Some(previous) => previous.take(initial_rows, initial_cols).await,
        None => TermEmulator::new(initial_rows, initial_cols),
    });
    let mut folder_tracker = FolderTracker::default();
    let mut window_visibility = IS_WINDOW_VISIBLE.subscribe();
    let mut is_snapshot_stale = false;
    // Output came in that the UI has not seen yet; the timer sends it.
    let mut is_snapshot_due = false;
    let mut last_snapshot_at = Instant::now();
    let mut last_hidden_output_at: Option<Instant> = None;
    let snapshot_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(snapshot_timer);
    let mut hidden_screen: Option<HiddenScreen> = None;
    let mut is_hidden_look_due = false;
    let hidden_look_timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(hidden_look_timer);

    // An empty screen first, so the UI has something to draw at once.
    let _ = event_tx
        .send(ShellEvent::Snapshot(emulator.snapshot()))
        .await;

    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                match cmd {
                    Ok(ShellCmd::Input(data)) => {
                        // It may be a password.
                        let mut data = zeroize::Zeroizing::new(data);
                        if let Some(encoding) = encoding {
                            data = text_encoding::encode(encoding, &data);
                        }
                        emulator.scroll_to_bottom();
                        if let Err(e) = link.send(data.as_slice()).await {
                            let _ = event_tx.send(ShellEvent::Error(format!("send input: {e}"))).await;
                            break;
                        }
                    }
                    Ok(ShellCmd::Focus(is_focused)) => {
                        let Some(report) = emulator.focus_report(is_focused) else {
                            continue;
                        };
                        if !is_focused {
                            // The app often redraws in answer. On a tab just left that is no news.
                            last_hidden_output_at = Some(Instant::now());
                        }
                        if let Err(e) = link.send(report).await {
                            let _ = event_tx.send(ShellEvent::Error(format!("send focus: {e}"))).await;
                            break;
                        }
                    }
                    Ok(ShellCmd::Resize { rows, cols }) => {
                        if let Err(e) = link.resize(rows, cols).await {
                            let _ = event_tx.send(ShellEvent::Error(format!("resize: {e}"))).await;
                            break;
                        }
                        if !is_shown(&window_visibility, &tab_visibility) {
                            let hidden = hidden_screen
                                .get_or_insert_with(|| HiddenScreen::new(ScreenState::of(emulator, &signals)));
                            hidden.expect_redraw();
                            is_hidden_look_due = true;
                            hidden_look_timer.as_mut().reset(hidden.next_look);
                        }
                        emulator.resize(rows, cols);
                        if let Some(log) = &log {
                            log.resize(cols).await;
                        }
                        let _ = event_tx.send(ShellEvent::Snapshot(emulator.snapshot())).await;
                    }
                    Ok(cmd) => {
                        if apply_screen_command(emulator, cmd) {
                            let _ = event_tx.send(ShellEvent::Snapshot(emulator.snapshot())).await;
                        }
                    }
                    Err(_) => {
                        // The tab was closed.
                        link.close().await;
                        break;
                    }
                }
            }

            Ok(()) = window_visibility.changed() => {
                if is_shown(&window_visibility, &tab_visibility) {
                    hidden_screen = None;
                    if std::mem::take(&mut is_snapshot_stale) {
                        let _ = event_tx.send(ShellEvent::Snapshot(emulator.snapshot())).await;
                    }
                }
            }

            Ok(()) = tab_visibility.changed() => {
                if is_shown(&window_visibility, &tab_visibility) {
                    hidden_screen = None;
                    if std::mem::take(&mut is_snapshot_stale) {
                        let _ = event_tx.send(ShellEvent::Snapshot(emulator.snapshot())).await;
                    }
                }
            }

            () = &mut snapshot_timer, if is_snapshot_due => {
                is_snapshot_due = false;
                if is_shown(&window_visibility, &tab_visibility) {
                    last_snapshot_at = Instant::now();
                    let _ = event_tx.send(ShellEvent::Snapshot(emulator.snapshot())).await;
                } else {
                    is_snapshot_stale = true;
                }
            }

            () = &mut hidden_look_timer, if is_hidden_look_due => {
                is_hidden_look_due = false;
                let is_hidden = !is_shown(&window_visibility, &tab_visibility);
                if let (true, Some(hidden)) = (is_hidden, &mut hidden_screen) {
                    if hidden.has_news(ScreenState::of(emulator, &signals)) {
                        last_hidden_output_at = Some(Instant::now());
                        let _ = event_tx.send(ShellEvent::HiddenOutput).await;
                    }
                }
            }

            event = async {
                match first_output.take() {
                    Some(output) => LinkEvent::Output(output),
                    None => link.recv_until(emulator.sync_deadline()).await,
                }
            } => {
                match event {
                    LinkEvent::Output(_) | LinkEvent::SyncExpired => {
                        if is_shown(&window_visibility, &tab_visibility) {
                            hidden_screen = None;
                        } else if hidden_screen.is_none() {
                            hidden_screen = Some(HiddenScreen::new(ScreenState::of(emulator, &signals)));
                        }
                        let mut output = Vec::new();
                        match event {
                            LinkEvent::Output(mut data) => {
                                if let Some(decoder) = &mut decoder {
                                    data = text_encoding::decode(decoder, &data);
                                }
                                emulator.advance(&data);
                                output = data;
                            }
                            _ => emulator.end_sync(),
                        }
                        signals.store_from(emulator, &mut folder_tracker, &output);
                        if let Some(log) = &log {
                            log.output(output).await;
                        }
                        let replies = emulator.take_replies();
                        if !replies.is_empty() {
                            if let Err(e) = link.send(replies.as_slice()).await {
                                let _ = event_tx.send(ShellEvent::Error(format!("send reply: {e}"))).await;
                                break;
                            }
                        }
                        if let Some(text) = emulator.take_copied() {
                            let _ = event_tx.send(ShellEvent::Copy(text)).await;
                        }
                        if !is_shown(&window_visibility, &tab_visibility) {
                            is_snapshot_stale = true;
                            let on_alternate = hidden_screen.as_ref().filter(|_| emulator.is_alternate_screen());
                            if let Some(hidden) = on_alternate {
                                if !is_hidden_look_due {
                                    is_hidden_look_due = true;
                                    hidden_look_timer.as_mut().reset(hidden.next_look);
                                }
                            } else if last_hidden_output_at.is_none_or(|at| at.elapsed() >= HIDDEN_OUTPUT_INTERVAL) {
                                last_hidden_output_at = Some(Instant::now());
                                let _ = event_tx.send(ShellEvent::HiddenOutput).await;
                            }
                        } else if last_snapshot_at.elapsed() >= SNAPSHOT_INTERVAL {
                            // A keystroke's echo goes out at once.
                            is_snapshot_due = false;
                            last_snapshot_at = Instant::now();
                            let _ = event_tx.send(ShellEvent::Snapshot(emulator.snapshot())).await;
                        } else if !is_snapshot_due {
                            is_snapshot_due = true;
                            snapshot_timer.as_mut().reset(last_snapshot_at + SNAPSHOT_INTERVAL);
                        }
                    }
                    LinkEvent::Exited => {
                        let _ = event_tx.send(ShellEvent::Exited).await;
                        break;
                    }
                    LinkEvent::Lost => {
                        let _ = event_tx.send(ShellEvent::Disconnected).await;
                        break;
                    }
                }
            }
        }
    }
}

/// Runs a command that needs no link. Returns whether the screen has to be drawn again.
fn apply_screen_command(emulator: &mut TermEmulator, cmd: ShellCmd) -> bool {
    match cmd {
        ShellCmd::Input(_) | ShellCmd::Focus(_) => return false,
        ShellCmd::Resize { rows, cols } => emulator.resize(rows, cols),
        ShellCmd::SetSelection {
            ty,
            anchor,
            anchor_side,
            head,
            head_side,
            reply,
        } => {
            let _ = reply.send(emulator.set_selection(ty, anchor, anchor_side, head, head_side));
            return false;
        }
        ShellCmd::UpdateSelectionHead {
            head,
            head_side,
            reply,
        } => {
            let _ = reply.send(emulator.update_selection_head(head, head_side));
            return false;
        }
        ShellCmd::ExtractSelectionText { reply } => {
            let _ = reply.send(emulator.selection_to_string());
            return false;
        }
        ShellCmd::AllText { reply } => {
            let _ = reply.send(emulator.all_text());
            return false;
        }
        ShellCmd::SelectAll { reply } => {
            let _ = reply.send(emulator.select_all());
            return false;
        }
        ShellCmd::SetSearch {
            query,
            is_regex,
            reply,
        } => {
            let _ = reply.send(emulator.set_search(query, is_regex));
        }
        ShellCmd::StepSearch { forward, reply } => {
            let _ = reply.send(emulator.step_search(forward));
        }
        ShellCmd::ScrollDelta(lines) => emulator.scroll_delta(lines),
        ShellCmd::ScrollToOffset(offset) => emulator.scroll_to_offset(offset),
        ShellCmd::ScrollTo(target) => emulator.scroll_to(target),
        ShellCmd::JumpToPrompt { forward } => emulator.jump_to_prompt(forward),
        ShellCmd::CommandAt { line, reply } => {
            let _ = reply.send(emulator.command_at(line));
            return false;
        }
        ShellCmd::CommandOutput { id, reply } => {
            let _ = reply.send(emulator.command_output(id));
            return false;
        }
        ShellCmd::ClearScrollback => emulator.clear_scrollback(),
        ShellCmd::TakeScreen { reply } => {
            let taken = std::mem::replace(emulator, TermEmulator::new(1, 2));
            if let Err(kept) = reply.send(taken) {
                *emulator = kept;
            }
            return false;
        }
    }
    true
}

/// The screen outlives its link, so old output can still be scrolled and copied.
/// Done on drop: a closing connection drops the worker in the middle of an await.
struct Screen {
    emulator: Option<TermEmulator>,
    cmd_rx: Receiver<ShellCmd>,
    event_tx: Sender<ShellEvent>,
}

impl Drop for Screen {
    fn drop(&mut self) {
        // Closed: the tab is gone and nobody looks at the screen.
        if self.cmd_rx.is_closed() {
            return;
        }
        let Some(emulator) = self.emulator.take() else {
            return;
        };
        let (cmd_rx, event_tx) = (self.cmd_rx.clone(), self.event_tx.clone());
        let started = std::thread::Builder::new()
            .name("closed-screen".to_string())
            .spawn(move || serve_closed_screen(emulator, cmd_rx, event_tx));
        if let Err(error) = started {
            tracing::warn!(%error, "a closed terminal can't be scrolled");
        }
    }
}

/// Ends when the last handle to the shell is dropped.
fn serve_closed_screen(
    mut emulator: TermEmulator,
    cmd_rx: Receiver<ShellCmd>,
    event_tx: Sender<ShellEvent>,
) {
    // The last output may not have been sent yet, or sit in a synchronized update.
    emulator.end_sync();
    let _ = event_tx.send_blocking(ShellEvent::Snapshot(emulator.snapshot()));
    while let Ok(cmd) = cmd_rx.recv_blocking() {
        // The tab may show its last snapshot for a moment more, so no empty one follows.
        if let ShellCmd::TakeScreen { reply } = cmd {
            match reply.send(emulator) {
                Ok(()) => return,
                Err(kept) => emulator = kept,
            }
            continue;
        }
        if apply_screen_command(&mut emulator, cmd) {
            let _ = event_tx.send_blocking(ShellEvent::Snapshot(emulator.snapshot()));
        }
    }
}

/// What can be news on the alternate screen: its text, the bells and the title.
#[derive(PartialEq)]
struct ScreenState {
    text: Option<String>,
    bells: u64,
    title: String,
}

impl ScreenState {
    fn of(emulator: &TermEmulator, signals: &ShellSignals) -> Self {
        Self {
            text: emulator.alternate_screen_text(),
            bells: emulator.bell_count(),
            title: signals
                .title
                .lock()
                .map(|title| title.clone())
                .unwrap_or_default(),
        }
    }
}

/// A hidden tab as the UI last knew it. A program with the whole screen, as tmux, draws a clock
/// again and again, so its output alone is no news.
struct HiddenScreen {
    known: ScreenState,
    next_look: Instant,
    is_redraw_expected: bool,
}

impl HiddenScreen {
    fn new(known: ScreenState) -> Self {
        Self {
            known,
            next_look: Instant::now(),
            is_redraw_expected: false,
        }
    }

    /// Programs draw everything again after a resize.
    fn expect_redraw(&mut self) {
        self.is_redraw_expected = true;
        self.next_look = Instant::now() + HIDDEN_OUTPUT_INTERVAL;
    }

    fn has_news(&mut self, now: ScreenState) -> bool {
        self.next_look = Instant::now() + HIDDEN_OUTPUT_INTERVAL;
        let is_redraw = std::mem::take(&mut self.is_redraw_expected);
        let is_changed = self.known != now;
        self.known = now;
        is_changed && !is_redraw
    }
}

fn is_shown(window: &watch::Receiver<bool>, tab: &watch::Receiver<bool>) -> bool {
    *window.borrow() && *tab.borrow()
}

/// One shell word for POSIX shells, fish and csh. `'`, `\` and `!` go outside the quotes:
/// fish reads `\` in single quotes as an escape, and csh expands `!` history in them.
pub fn shell_quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('\'');
    for character in text.chars() {
        match character {
            '\'' => quoted.push_str(r"'\''"),
            '\\' => quoted.push_str(r"'\\'"),
            '!' => quoted.push_str(r"'\!'"),
            other => quoted.push(other),
        }
    }
    quoted.push('\'');
    quoted
}

/// Keys that make an interactive shell `cd` into `path`. `None` if the path has a control
/// character: the line editor acts on those even in quotes (a newline runs the line).
pub fn cd_input(path: &str) -> Option<Vec<u8>> {
    if path.is_empty() || path.chars().any(char::is_control) {
        return None;
    }
    // Ctrl+E, Ctrl+U drop a half-typed line first: `rm -rf ` plus our text is another command.
    // The leading space keeps the cd out of history where the shell is set up for that.
    Some(format!("\x05\x15 cd -- {}\r", shell_quote(path)).into_bytes())
}

/// `{path}` in `command` marks where the quoted path goes, else it goes at the end.
/// `path` is absolute, so it cannot read as an option. `None` on control characters.
pub fn editor_input(command: &str, path: &str) -> Option<Vec<u8>> {
    let command = command.trim();
    if command.is_empty() || path.is_empty() {
        return None;
    }
    if command.chars().chain(path.chars()).any(char::is_control) {
        return None;
    }
    // A quoted placeholder would put our quoted path inside the user's quotes,
    // where `$(...)` in a file name would run. Drop such quotes first.
    let command = command
        .replace("\"{path}\"", PATH_PLACEHOLDER)
        .replace("'{path}'", PATH_PLACEHOLDER);
    if is_placeholder_in_quotes(&command) {
        return None;
    }
    let quoted = shell_quote(path);
    let line = if command.contains(PATH_PLACEHOLDER) {
        command.replace(PATH_PLACEHOLDER, &quoted)
    } else {
        format!("{command} {quoted}")
    };
    // `&& exit` closes the tab only after a clean quit, so an error stays on screen.
    Some(format!(" {line} && exit\r").into_bytes())
}

pub const PATH_PLACEHOLDER: &str = "{path}";

/// Whether any `{path}` sits inside quotes (after an odd number of them).
fn is_placeholder_in_quotes(command: &str) -> bool {
    command.match_indices(PATH_PLACEHOLDER).any(|(index, _)| {
        let before = &command[..index];
        let single_quotes = before.matches('\'').count();
        let double_quotes = before.matches('"').count();
        single_quotes % 2 == 1 || double_quotes % 2 == 1
    })
}

/// Commands that run another program. Their name says nothing about the editor.
const WRAPPER_COMMANDS: [&str; 6] = ["sudo", "doas", "env", "nice", "command", "exec"];

/// The editor's name for menus, or `None` when `command` has no plain program name.
pub fn editor_name(command: &str) -> Option<&str> {
    // `TERM=xterm vim` names vim, `/usr/bin/nvim -R` names nvim.
    let program = command
        .split_whitespace()
        .find(|word| !word.contains('='))?;
    let name = program.rsplit('/').next()?;
    let is_plain = !name.is_empty() && name != PATH_PLACEHOLDER;
    (is_plain && !WRAPPER_COMMANDS.contains(&name)).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closed_screen_is_still_searched_and_copied_until_its_tab_closes() {
        let mut emulator = TermEmulator::new(4, 20);
        emulator.advance(b"last words");
        let (cmd_tx, cmd_rx) = async_channel::bounded(4);
        let (event_tx, event_rx) = async_channel::unbounded();
        drop(Screen {
            emulator: Some(emulator),
            cmd_rx,
            event_tx,
        });

        cmd_tx
            .send_blocking(ShellCmd::Input(b"typed".to_vec()))
            .unwrap();
        let (reply, matches) = oneshot::channel();
        let query = "words".to_string();
        cmd_tx
            .send_blocking(ShellCmd::SetSearch {
                query,
                is_regex: false,
                reply,
            })
            .unwrap();
        assert_eq!(matches.blocking_recv(), Ok(Ok(1)));

        let (reply, _range) = oneshot::channel();
        cmd_tx.send_blocking(ShellCmd::SelectAll { reply }).unwrap();
        let (reply, text) = oneshot::channel();
        cmd_tx
            .send_blocking(ShellCmd::ExtractSelectionText { reply })
            .unwrap();
        assert_eq!(text.blocking_recv().unwrap().unwrap().trim(), "last words");

        drop(cmd_tx);
        while event_rx.recv_blocking().is_ok() {}
    }

    fn editor_line(command: &str, path: &str) -> String {
        String::from_utf8(editor_input(command, path).unwrap()).unwrap()
    }

    #[test]
    fn editor_input_puts_the_quoted_path_at_the_end() {
        assert_eq!(
            editor_line("vim", "/etc/nginx/nginx.conf"),
            " vim '/etc/nginx/nginx.conf' && exit\r"
        );
        assert_eq!(
            editor_line("  nvim -R ", "/srv/my app/it's.conf"),
            r" nvim -R '/srv/my app/it'\''s.conf' && exit".to_string() + "\r"
        );
        assert_eq!(
            editor_line("nano", "/srv/папка/$(reboot).txt"),
            " nano '/srv/папка/$(reboot).txt' && exit\r"
        );
    }

    #[test]
    fn editor_input_fills_every_placeholder() {
        assert_eq!(
            editor_line("sudoedit {path}", "/etc/hosts"),
            " sudoedit '/etc/hosts' && exit\r"
        );
        assert_eq!(
            editor_line("cp {path} /tmp/x && vim {path}", "/a b"),
            " cp '/a b' /tmp/x && vim '/a b' && exit\r"
        );
    }

    #[test]
    fn editor_input_drops_quotes_around_the_placeholder() {
        assert_eq!(
            editor_line("vim \"{path}\"", "/srv/$(id).txt"),
            " vim '/srv/$(id).txt' && exit\r"
        );
        assert_eq!(
            editor_line("vim '{path}'", "/srv/$(id).txt"),
            " vim '/srv/$(id).txt' && exit\r"
        );
    }

    #[test]
    fn editor_input_refuses_a_placeholder_inside_quotes() {
        assert!(editor_input("sh -c \"vim {path}\"", "/srv/$(id)").is_none());
        assert!(editor_input("sh -c 'vim {path}'", "/srv/$(id)").is_none());
        assert!(editor_input("vim \"x\" {path}", "/srv/a").is_some());
    }

    #[test]
    fn editor_input_refuses_control_characters_and_empty_input() {
        assert!(editor_input("vim", "/srv/a\nrm -rf ~").is_none());
        assert!(editor_input("vim\nrm -rf ~", "/srv/a").is_none());
        assert!(editor_input("vim", "").is_none());
        assert!(editor_input("  ", "/srv/a").is_none());
    }

    #[test]
    fn editor_name_is_the_program() {
        assert_eq!(editor_name("vim"), Some("vim"));
        assert_eq!(editor_name("/usr/bin/nvim -R"), Some("nvim"));
        assert_eq!(editor_name("TERM=xterm vim {path}"), Some("vim"));
        assert_eq!(editor_name("sudoedit {path}"), Some("sudoedit"));
        assert_eq!(editor_name("{path}"), None);
        assert_eq!(editor_name("sudo vim"), None);
        assert_eq!(editor_name("/usr/bin/doas nano"), None);
        assert_eq!(editor_name("env TERM=xterm vim"), None);
        assert_eq!(editor_name("nice vim"), None);
        assert_eq!(editor_name("command vim"), None);
        assert_eq!(editor_name("exec vim"), None);
        assert_eq!(editor_name(""), None);
    }

    fn typed(path: &str) -> String {
        String::from_utf8(cd_input(path).unwrap()).unwrap()
    }

    #[test]
    fn cd_input_quotes_a_plain_path() {
        assert_eq!(typed("/var/www/app"), "\x05\x15 cd -- '/var/www/app'\r");
    }

    #[test]
    fn cd_input_keeps_shell_syntax_inside_quotes() {
        assert_eq!(
            typed("/srv/my app/$(reboot);`id` && !x *"),
            "\x05\x15 cd -- '/srv/my app/$(reboot);`id` && '\\!'x *'\r"
        );
        assert_eq!(typed("/srv/-rf"), "\x05\x15 cd -- '/srv/-rf'\r");
        assert_eq!(typed("/srv/папка"), "\x05\x15 cd -- '/srv/папка'\r");
    }

    #[test]
    fn shell_quote_escapes_quotes_and_backslashes() {
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("'"), r"''\'''");
        assert_eq!(shell_quote(r"a\b"), r"'a'\\'b'");
        // A trailing backslash must not swallow the closing quote in fish.
        assert_eq!(shell_quote("dir\\"), r"'dir'\\''");
        assert_eq!(shell_quote(r#"a"b"#), r#"'a"b'"#);
        assert_eq!(shell_quote("notes!.txt"), r"'notes'\!'.txt'");
    }

    #[test]
    fn cd_input_refuses_control_characters_and_empty_paths() {
        assert!(cd_input("/srv/a\nrm -rf ~").is_none());
        assert!(cd_input("/srv/a\rb").is_none());
        assert!(cd_input("/srv/a\tb").is_none());
        assert!(cd_input("/srv/a\x1b[201~").is_none());
        assert!(cd_input("/srv/a\x7fb").is_none());
        assert!(cd_input("").is_none());
    }
}
