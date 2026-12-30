//! A shell on this computer in a pseudo-terminal, behind the same
//! [`ShellHandle`] as a shell on a server, so the terminal view cannot tell
//! them apart. The pty comes from alacritty_terminal, the emulator's crate.

use std::path::PathBuf;

use alacritty_terminal::event::WindowSize;

use crate::shell::ShellHandle;

#[cfg(unix)]
pub(crate) use self::unix::spawn_pty;
#[cfg(unix)]
pub(crate) use self::unix::LocalPty;
#[cfg(windows)]
use self::windows::spawn_pty;
#[cfg(windows)]
pub(crate) use self::windows::LocalPty;

/// Start the user's shell in `working_dir` (home when `None`): the login shell, or
/// PowerShell on Windows.
pub fn open_local_shell(
    rows: u16,
    cols: u16,
    working_dir: Option<PathBuf>,
) -> std::io::Result<ShellHandle> {
    open_with_shell(rows, cols, working_dir, None)
}

/// `shell` is `None` for the user's own.
fn open_with_shell(
    rows: u16,
    cols: u16,
    working_dir: Option<PathBuf>,
    shell: Option<alacritty_terminal::tty::Shell>,
) -> std::io::Result<ShellHandle> {
    // Without a folder the shell would start in the app's own, "/" from the Dock.
    let working_dir = working_dir.or_else(dirs::home_dir);
    let pty = spawn_pty(rows, cols, working_dir, shell)?;
    let (cmd_tx, cmd_rx) = async_channel::bounded(64);
    let (event_tx, event_rx) = async_channel::bounded(64);
    let (visible_tx, visible_rx) = tokio::sync::watch::channel(true);
    let signals = std::sync::Arc::<crate::shell::ShellSignals>::default();
    let worker_signals = signals.clone();
    std::thread::Builder::new()
        .name("local-shell".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    tracing::error!(%e, "no runtime for the local shell");
                    return;
                }
            };
            let local = tokio::task::LocalSet::new();
            local.block_on(&runtime, async move {
                let link = match LocalPty::new(pty) {
                    Ok(link) => link,
                    Err(e) => {
                        let message = format!("could not watch the terminal: {e}");
                        let _ = event_tx
                            .send(crate::shell::ShellEvent::Error(message))
                            .await;
                        return;
                    }
                };
                crate::shell::run_shell(
                    crate::shell::ShellLink::Local(link),
                    rows,
                    cols,
                    cmd_rx,
                    event_tx,
                    visible_rx,
                    worker_signals,
                    Vec::new(),
                    None,
                    None,
                    None,
                )
                .await;
            });
        })?;
    tracing::info!(rows, cols, "local shell opened");
    Ok(ShellHandle::new(cmd_tx, event_rx, visible_tx, signals))
}

fn window_size(rows: u16, cols: u16) -> WindowSize {
    WindowSize {
        num_lines: rows.max(1),
        num_cols: cols.max(1),
        cell_width: 8,
        cell_height: 16,
    }
}

pub(crate) enum PtyEvent {
    Output(Vec<u8>),
    Exited,
}

/// PowerShell 7 where it is installed, else the PowerShell every Windows has, else cmd.
/// Full paths only: a bare name would also be looked for in the current folder.
#[cfg(any(windows, test))]
fn choose_windows_shell(
    path_folders: impl Iterator<Item = PathBuf>,
    program_files: Option<PathBuf>,
    windows_folder: PathBuf,
    is_file: impl Fn(&std::path::Path) -> bool,
) -> PathBuf {
    let system = windows_folder.join("System32");
    path_folders
        .filter(|folder| folder.is_absolute())
        .chain(program_files.map(|folder| folder.join("PowerShell").join("7")))
        .map(|folder| folder.join("pwsh.exe"))
        .chain([system
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe")])
        .find(|program| is_file(program))
        .unwrap_or_else(|| system.join("cmd.exe"))
}

#[cfg(windows)]
mod windows {
    use std::collections::HashMap;
    use std::io::{Read as _, Write as _};
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use alacritty_terminal::event::OnResize as _;
    use alacritty_terminal::tty::{self, EventedPty as _, EventedReadWrite as _, Options, Pty};
    use zeroize::Zeroizing;

    use super::{window_size, PtyEvent};

    /// The longest wait between two looks for output, for a terminal where nothing happens.
    const MAX_WAIT: Duration = Duration::from_millis(50);
    /// Windows passes on the last output a little after the shell has ended.
    const LAST_OUTPUT_WAIT: Duration = Duration::from_millis(200);
    /// A program the shell left running may print for ever.
    const LAST_OUTPUT_LIMIT: Duration = Duration::from_secs(2);

    pub(crate) fn spawn_pty(
        rows: u16,
        cols: u16,
        working_dir: Option<PathBuf>,
        shell: Option<tty::Shell>,
    ) -> std::io::Result<Pty> {
        let options = Options {
            shell: Some(shell.unwrap_or_else(default_shell)),
            working_directory: working_dir,
            drain_on_exit: false,
            env: HashMap::from([
                ("TERM".to_string(), "xterm-256color".to_string()),
                ("COLORTERM".to_string(), "truecolor".to_string()),
            ]),
            escape_args: true,
        };
        // alacritty panics when Windows cannot make the terminal. That must not end the app.
        std::thread::spawn(move || tty::new(&options, window_size(rows, cols), 0))
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("Windows could not make a terminal")))
    }

    fn default_shell() -> tty::Shell {
        let folder = |name: &str| std::env::var_os(name).map(PathBuf::from);
        let path = std::env::var_os("PATH").unwrap_or_default();
        let program = super::choose_windows_shell(
            std::env::split_paths(&path),
            folder("ProgramFiles"),
            folder("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows")),
            |program| program.is_file(),
        );
        // In quotes: alacritty starts it from a command line, where a space ends the name.
        tty::Shell::new(format!("\"{}\"", program.display()), Vec::new())
    }

    pub(super) enum Request {
        /// It may be a password.
        Input(Zeroizing<Vec<u8>>),
        Resize {
            rows: u16,
            cols: u16,
        },
    }

    /// The pty lives on a thread of its own: closing it waits for Windows.
    pub struct LocalPty {
        requests: mpsc::Sender<Request>,
        output: async_channel::Receiver<Vec<u8>>,
    }

    impl LocalPty {
        pub(crate) fn new(pty: Pty) -> std::io::Result<Self> {
            let (requests, request_rx) = mpsc::channel();
            let (output_tx, output) = async_channel::bounded(16);
            std::thread::Builder::new()
                .name("local-shell-pty".into())
                .spawn(move || run_bridge(pty, request_rx, output_tx))?;
            Ok(Self { requests, output })
        }

        pub(crate) async fn recv(&mut self) -> PtyEvent {
            match self.output.recv().await {
                Ok(data) => PtyEvent::Output(data),
                Err(_) => PtyEvent::Exited,
            }
        }

        /// Never waits. After the shell ended there is nobody to read it, and `recv` says so.
        pub(crate) async fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
            let input = Request::Input(Zeroizing::new(data.to_vec()));
            let _ = self.requests.send(input);
            Ok(())
        }

        pub(crate) fn resize(&mut self, rows: u16, cols: u16) {
            let _ = self.requests.send(Request::Resize { rows, cols });
        }
    }

    /// Input on its way to the shell, and how much of it is written.
    type Unsent = Option<(Zeroizing<Vec<u8>>, usize)>;

    /// Runs until the shell ends or the terminal is closed.
    // shortcut: looks for output on a timer, about 20 times a second when idle. Being woken by
    // it needs alacritty's Poller, so the `polling` crate as a dependency of our own.
    pub(super) fn run_bridge(
        mut pty: Pty,
        requests: mpsc::Receiver<Request>,
        output: async_channel::Sender<Vec<u8>>,
    ) {
        let mut buffer = vec![0; 64 * 1024];
        let mut unsent: Unsent = None;
        let mut busy_at = Instant::now();
        let mut ended_at: Option<Instant> = None;
        while !output.is_closed() {
            while unsent.is_none() {
                let Ok(request) = requests.try_recv() else {
                    break;
                };
                start_request(request, &mut pty, &mut unsent);
                busy_at = Instant::now();
            }
            if write_some(&mut pty, &mut unsent) {
                busy_at = Instant::now();
            }
            let count = pty.reader().read(&mut buffer).unwrap_or(0);
            if count > 0 {
                busy_at = Instant::now();
                if output.send_blocking(buffer[..count].to_vec()).is_err() {
                    break;
                }
            }
            if ended_at.is_none() && pty.next_child_event().is_some() {
                ended_at = Some(Instant::now());
            }
            let ended_for = ended_at.map(|at| at.elapsed()).unwrap_or_default();
            if ended_for >= LAST_OUTPUT_LIMIT || (count == 0 && ended_for >= LAST_OUTPUT_WAIT) {
                break;
            }
            if count > 0 {
                continue;
            }
            // Short right after something happened, so an echo shows at once.
            let wait = (busy_at.elapsed() / 10).clamp(Duration::from_millis(1), MAX_WAIT);
            if unsent.is_some() || wait < Duration::from_millis(5) {
                std::thread::sleep(wait);
            } else if let Ok(request) = requests.recv_timeout(wait) {
                start_request(request, &mut pty, &mut unsent);
                busy_at = Instant::now();
            }
        }
        // The pty waits on drop until Windows has written the rest, so make room for it.
        // Its fields go in the order that alacritty needs: the console before the pipes.
        for _ in 0..64 {
            if !matches!(pty.reader().read(&mut buffer), Ok(1..)) {
                break;
            }
        }
    }

    fn start_request(request: Request, pty: &mut Pty, unsent: &mut Unsent) {
        match request {
            Request::Input(data) => *unsent = Some((data, 0)),
            Request::Resize { rows, cols } => pty.on_resize(window_size(rows, cols)),
        }
    }

    /// Whether anything went out. The pipe takes nothing while it is full.
    fn write_some(pty: &mut Pty, unsent: &mut Unsent) -> bool {
        let Some((data, written)) = unsent else {
            return false;
        };
        let count = pty.writer().write(&data[*written..]).unwrap_or(0);
        *written += count;
        if *written >= data.len() {
            *unsent = None;
        }
        count > 0
    }
}

#[cfg(unix)]
mod unix {
    use std::collections::{HashMap, VecDeque};
    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::path::PathBuf;
    use std::time::Duration;

    use alacritty_terminal::event::OnResize as _;
    use alacritty_terminal::tty::{self, ChildEvent, EventedPty as _, Options, Pty};
    use tokio::io::unix::AsyncFd;
    use zeroize::Zeroizing;

    use super::{window_size, PtyEvent};

    /// Input on its way to the shell, and how much of the first piece is written.
    type Unsent = VecDeque<(Zeroizing<Vec<u8>>, usize)>;

    /// How often a shell that left its terminal to a background job is looked for.
    const EXIT_CHECK: Duration = Duration::from_millis(500);

    pub(crate) fn spawn_pty(
        rows: u16,
        cols: u16,
        working_dir: Option<PathBuf>,
        shell: Option<tty::Shell>,
    ) -> std::io::Result<Pty> {
        // An app started from the Dock has no TERM and often no LANG. The emulator
        // speaks xterm, as the SSH side tells servers.
        let mut env = HashMap::from([
            ("TERM".to_string(), "xterm-256color".to_string()),
            ("COLORTERM".to_string(), "truecolor".to_string()),
        ]);
        if std::env::var_os("LANG").is_none() {
            env.insert("LANG".to_string(), "en_US.UTF-8".to_string());
        }
        let options = Options {
            shell,
            working_directory: working_dir,
            drain_on_exit: false,
            env,
        };
        tty::new(&options, window_size(rows, cols), 0)
    }

    pub struct LocalPty {
        /// A copy of the pty's descriptor that the reactor watches and owns.
        fd: AsyncFd<File>,
        /// Hangs up the shell when dropped.
        pty: Pty,
        buffer: Vec<u8>,
        /// What the shell did not take at once. It may take no more until its output is read,
        /// so `recv` writes the rest.
        unsent: Unsent,
    }

    impl LocalPty {
        /// Inside the runtime that will drive it.
        pub(crate) fn new(pty: Pty) -> std::io::Result<Self> {
            let file = pty.file().try_clone()?;
            // `new` is deprecated in tokio 1.54 for fds the AsyncFd does not own, but
            // the apps still build with older tokio, which has no `register`. This one
            // owns its File, so its descriptor stays open as long as the AsyncFd.
            #[allow(deprecated)]
            let fd = AsyncFd::new(file)?;
            Ok(Self {
                fd,
                pty,
                buffer: vec![0; 64 * 1024],
                unsent: Unsent::new(),
            })
        }

        pub(crate) async fn recv(&mut self) -> PtyEvent {
            loop {
                tokio::select! {
                    ready = self.fd.readable() => {
                        let Ok(mut guard) = ready else {
                            return PtyEvent::Exited;
                        };
                        let buffer = &mut self.buffer;
                        match guard.try_io(|fd| fd.get_ref().read(buffer)) {
                            // EOF, or EIO once the shell is gone (Linux).
                            Ok(Ok(0)) | Ok(Err(_)) => return PtyEvent::Exited,
                            Ok(Ok(count)) => return PtyEvent::Output(self.buffer[..count].to_vec()),
                            Err(_would_block) => continue,
                        }
                    }
                    ready = self.fd.writable(), if !self.unsent.is_empty() => {
                        let Ok(mut guard) = ready else {
                            return PtyEvent::Exited;
                        };
                        let unsent = &mut self.unsent;
                        if let Ok(Err(e)) = guard.try_io(|fd| write_unsent(fd.get_ref(), unsent)) {
                            tracing::warn!(%e, "the terminal takes no more input");
                            self.unsent.clear();
                        }
                    }
                    () = tokio::time::sleep(EXIT_CHECK) => {
                        if let Some(ChildEvent::Exited(_)) = self.pty.next_child_event() {
                            return PtyEvent::Exited;
                        }
                    }
                }
            }
        }

        /// Never waits.
        pub(crate) async fn send(&mut self, data: &[u8]) -> std::io::Result<()> {
            self.unsent.push_back((Zeroizing::new(data.to_vec()), 0));
            match write_unsent(self.fd.get_ref(), &mut self.unsent) {
                Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => Err(e),
                _ => Ok(()),
            }
        }

        pub(crate) fn resize(&mut self, rows: u16, cols: u16) {
            self.pty.on_resize(window_size(rows, cols));
        }
    }

    /// `WouldBlock` when the shell takes no more for now.
    fn write_unsent(mut terminal: &File, unsent: &mut Unsent) -> std::io::Result<()> {
        while let Some((data, written)) = unsent.front_mut() {
            *written += terminal.write(&data[*written..])?;
            if *written >= data.len() {
                unsent.pop_front();
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::ShellEvent;

    /// The text on screen once `marker` shows up, or what is there after `wait`.
    pub(super) fn screen_with(
        shell: &ShellHandle,
        marker: &str,
        wait: std::time::Duration,
    ) -> String {
        let events = shell.subscribe();
        let started = std::time::Instant::now();
        let mut last = String::new();
        while started.elapsed() < wait {
            // Polled, so a shell that goes quiet cannot block the test past `wait`.
            let event = match events.try_recv() {
                Ok(event) => event,
                Err(async_channel::TryRecvError::Empty) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
                Err(async_channel::TryRecvError::Closed) => break,
            };
            match event {
                ShellEvent::Snapshot(snapshot) => {
                    last = snapshot
                        .cells
                        .iter()
                        .map(|row| row.iter().map(|cell| cell.c).collect::<String>())
                        .collect::<Vec<_>>()
                        .join("\n");
                    if last.contains(marker) {
                        return last;
                    }
                }
                ShellEvent::Exited => return format!("{last}\n<exited>"),
                _ => {}
            }
        }
        last
    }

    pub(super) fn send(shell: &ShellHandle, text: &str) {
        let shell = shell.clone();
        let text = text.as_bytes().to_vec();
        futures::executor::block_on(shell.send_input(text));
    }

    fn chosen(path_folders: &[&str], installed: &[&str]) -> PathBuf {
        choose_windows_shell(
            path_folders.iter().map(PathBuf::from),
            Some("/files".into()),
            "/win".into(),
            |program| installed.iter().any(|known| program.ends_with(known)),
        )
    }

    #[test]
    fn windows_gets_the_newest_powershell_and_cmd_as_the_last_way_out() {
        let old = "/win/System32/WindowsPowerShell/v1.0/powershell.exe";
        // Windows takes a path for a full one only with its drive.
        let apps = if cfg!(windows) { "C:/apps" } else { "/apps" };
        let store = &format!("{apps}/pwsh.exe");
        let new = "/files/PowerShell/7/pwsh.exe";
        let path = ["/bin", apps];
        assert_eq!(chosen(&path, &[old, new, store]), PathBuf::from(store));
        assert_eq!(chosen(&path, &[old, new]), PathBuf::from(new));
        assert_eq!(chosen(&path, &[old]), PathBuf::from(old));
        assert_eq!(chosen(&path, &[]), PathBuf::from("/win/System32/cmd.exe"));
        // A relative folder in PATH would start whatever lies in the current one.
        assert_eq!(
            chosen(&["here"], &["here/pwsh.exe", old]),
            PathBuf::from(old)
        );
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::tests::{screen_with, send};
    use super::*;
    use crate::shell::ShellEvent;

    #[test]
    fn without_a_folder_the_shell_starts_at_home() {
        let sh = alacritty_terminal::tty::Shell::new("/bin/sh".into(), Vec::new());
        let shell = open_with_shell(24, 200, None, Some(sh)).unwrap();
        send(&shell, "echo \"at $(pwd -P) end\"\n");
        let home = dirs::home_dir().unwrap().canonicalize().unwrap();
        let expected = format!("at {} end", home.display());
        let screen = screen_with(&shell, &expected, std::time::Duration::from_secs(10));
        assert!(screen.contains(&expected), "{screen}");
    }

    fn sh() -> ShellHandle {
        let sh = alacritty_terminal::tty::Shell::new("/bin/sh".into(), Vec::new());
        open_with_shell(24, 80, None, Some(sh)).unwrap()
    }

    /// Both directions fill up when nobody reads while a long paste is written.
    #[tokio::test]
    async fn a_long_paste_into_a_program_that_answers_arrives_whole() {
        let script = "stty -echo; echo ready; exec cat".to_string();
        let sh = alacritty_terminal::tty::Shell::new("/bin/sh".into(), vec!["-c".into(), script]);
        let mut pty = LocalPty::new(spawn_pty(24, 80, None, Some(sh)).unwrap()).unwrap();
        let mut output = Vec::new();
        let mut read_until = async |pty: &mut LocalPty, len: usize| {
            while output.len() < len {
                match pty.recv().await {
                    PtyEvent::Output(data) => output.extend(data),
                    PtyEvent::Exited => panic!("ended after {} bytes", output.len()),
                }
            }
            std::mem::take(&mut output)
        };
        assert_eq!(read_until(&mut pty, 7).await, b"ready\r\n");

        let lines: Vec<String> = (0..4000).map(|i| format!("{i:049}")).collect();
        let answer = lines.join("\r\n") + "\r\n";
        let paste = async {
            for piece in (lines.join("\n") + "\n").as_bytes().chunks(70_001) {
                pty.send(piece).await.unwrap();
            }
            read_until(&mut pty, answer.len()).await
        };
        let copied = tokio::time::timeout(std::time::Duration::from_secs(20), paste).await;
        assert!(copied.expect("the paste hangs") == answer.as_bytes());
    }

    #[test]
    fn a_synchronized_update_nobody_ends_is_shown_after_a_moment() {
        let shell = sh();
        send(&shell, "printf '\\033[?2026hheld%s\\n' back; cat\n");
        let screen = screen_with(&shell, "heldback", std::time::Duration::from_secs(10));
        assert!(screen.contains("heldback"), "{screen}");
    }

    #[test]
    fn a_hidden_tab_tells_no_news_when_only_a_status_line_changes() {
        // Prints what it reads, as tmux would draw it.
        let script = r"stty -echo; printf '\033[?1049hready'; while read -r A; do printf $A; done";
        let args = vec!["-c".to_string(), script.to_string()];
        let sh = alacritty_terminal::tty::Shell::new("/bin/sh".into(), args);
        let shell = open_with_shell(24, 80, None, Some(sh)).unwrap();
        screen_with(&shell, "ready", std::time::Duration::from_secs(10));
        let events = shell.subscribe();
        let news_after = |draw: &str| {
            send(&shell, draw);
            std::thread::sleep(std::time::Duration::from_millis(1500));
            std::iter::from_fn(|| events.try_recv().ok())
                .filter(|event| matches!(event, ShellEvent::HiddenOutput))
                .count()
        };
        let (last_row, middle_row) = (r"\033[24;1H", r"\033[12;1H");

        shell.set_visible(false);
        assert_eq!(news_after(&format!("{last_row}12:01\n")), 0);
        assert_eq!(news_after(&format!("{middle_row}done\n")), 1);
        // The second change comes too soon to be looked at, and is told later.
        send(&shell, &format!("{last_row}12:02\n"));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(news_after(&format!("{middle_row}more\n")), 1);
        assert_eq!(news_after(&format!("{last_row}12:03\n")), 0);
        assert_eq!(news_after(&format!("{last_row}\\a12:04\n")), 1, "a bell");
        futures::executor::block_on(shell.resize(30, 90));
        assert_eq!(news_after(&format!("{middle_row}again\n")), 0);
    }

    #[test]
    fn output_held_back_when_the_shell_ends_is_still_shown() {
        let shell = sh();
        send(&shell, "printf '\\033[?2026hheld%s\\n' back; exec true\n");
        let events = shell.subscribe();
        let mut has_exited = false;
        let mut text = String::new();
        // The closed screen sends its last snapshot after the exit.
        while !(has_exited && text.contains("heldback")) {
            match events.recv_blocking().unwrap() {
                ShellEvent::Exited => has_exited = true,
                ShellEvent::Snapshot(snapshot) => {
                    text = snapshot.cells.iter().flatten().map(|cell| cell.c).collect();
                    assert!(!has_exited || text.contains("heldback"), "{text}");
                }
                _ => {}
            }
        }
    }

    #[test]
    fn focus_reaches_a_program_that_asked_and_no_other() {
        let shell = sh();
        futures::executor::block_on(shell.report_focus(true));
        // Read with echo off, so what arrives is seen once, as `od` prints it.
        send(
            &shell,
            "stty -echo raw; printf '\\033[?1004hask%s\\r\\n' ed; dd bs=1 count=6 2>/dev/null | od -An -c; stty sane\n",
        );
        let screen = screen_with(&shell, "asked", std::time::Duration::from_secs(10));
        assert!(screen.contains("asked"), "{screen}");
        futures::executor::block_on(shell.report_focus(false));
        futures::executor::block_on(shell.report_focus(true));
        let expected = "033   [   O 033   [   I";
        let screen = screen_with(&shell, expected, std::time::Duration::from_secs(10));
        assert!(screen.contains(expected), "{screen}");
    }

    #[test]
    fn a_program_sets_the_title_of_its_terminal() {
        let shell = sh();
        assert_eq!(shell.title(), None);
        send(&shell, "printf '\\033]0;my title\\007do%s\\n' ne\n");
        screen_with(&shell, "done", std::time::Duration::from_secs(10));
        assert_eq!(shell.title().as_deref(), Some("my title"));
    }

    #[test]
    fn a_shell_tells_its_folder() {
        use crate::terminal_folder::ShellFolder;

        let shell = sh();
        assert_eq!(shell.folder(), ShellFolder::Unknown);
        send(
            &shell,
            "printf '\\033]7;file://web/a%%20b\\033\\\\do%s\\n' ne\n",
        );
        screen_with(&shell, "done", std::time::Duration::from_secs(10));
        assert_eq!(shell.folder(), ShellFolder::Path("/a b".into()));
    }

    #[test]
    fn a_resize_reaches_the_programs_in_the_terminal() {
        let sh = alacritty_terminal::tty::Shell::new("/bin/sh".into(), Vec::new());
        let shell = open_with_shell(24, 80, None, Some(sh)).unwrap();
        futures::executor::block_on(shell.resize(40, 120));
        send(&shell, "echo \"size $(stty size)\"\n");
        let screen = screen_with(&shell, "size 40 120", std::time::Duration::from_secs(10));
        assert!(screen.contains("size 40 120"), "{screen}");
    }

    #[test]
    fn a_local_shell_runs_commands_and_ends_on_exit() {
        let dir = tempfile::tempdir().unwrap();
        // Plain sh: the user's own shell may take long to start, or print anything.
        let sh = alacritty_terminal::tty::Shell::new("/bin/sh".into(), Vec::new());
        let shell = open_with_shell(24, 80, Some(dir.path().to_path_buf()), Some(sh)).unwrap();
        // $((...)) so the marker only appears once the shell has run the line.
        send(&shell, "echo \"$TERM in $(basename \"$PWD\") $((6*7))\"\n");
        let expected = format!(
            "xterm-256color in {} 42",
            dir.path().file_name().unwrap().to_string_lossy()
        );
        let screen = screen_with(&shell, &expected, std::time::Duration::from_secs(15));
        assert!(screen.contains(&expected), "{screen}");

        send(&shell, "exit\n");
        let screen = screen_with(&shell, "<exited>", std::time::Duration::from_secs(10));
        assert!(screen.ends_with("<exited>"), "{screen}");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::time::{Duration, Instant};

    use super::tests::{screen_with, send};
    use super::*;

    const WAIT: Duration = Duration::from_secs(20);

    fn cmd_program() -> alacritty_terminal::tty::Shell {
        let cmd = std::env::var("ComSpec").unwrap();
        alacritty_terminal::tty::Shell::new(format!("\"{cmd}\""), vec!["/D".into()])
    }

    fn cmd(cols: u16, working_dir: Option<PathBuf>) -> ShellHandle {
        open_with_shell(24, cols, working_dir, Some(cmd_program())).unwrap()
    }

    #[test]
    fn a_windows_shell_runs_commands_and_ends_on_exit() {
        let shell = cmd(80, None);
        // The sum only shows once the shell has run the line.
        send(&shell, "set /a 6*7000+1\r");
        let screen = screen_with(&shell, "42001", WAIT);
        assert!(screen.contains("42001"), "{screen}");
        send(&shell, "exit\r");
        let screen = screen_with(&shell, "<exited>", WAIT);
        assert!(screen.ends_with("<exited>"), "{screen}");
    }

    #[test]
    fn the_last_output_of_a_windows_shell_is_not_lost() {
        let shell = cmd(80, None);
        send(&shell, "set /a 6*7000+1 & exit\r");
        let screen = screen_with(&shell, "42001", WAIT);
        assert!(screen.contains("42001"), "{screen}");
    }

    #[test]
    fn a_windows_shell_starts_at_home_or_in_the_given_folder() {
        let home = dirs::home_dir().unwrap().display().to_string();
        let shell = cmd(250, None);
        let screen = screen_with(&shell, &format!("{home}>"), WAIT);
        assert!(screen.contains(&format!("{home}>")), "{screen}");

        let dir = tempfile::tempdir().unwrap();
        let name = dir.path().file_name().unwrap().to_string_lossy();
        let shell = cmd(250, Some(dir.path().to_path_buf()));
        let screen = screen_with(&shell, &format!("{name}>"), WAIT);
        assert!(screen.contains(&format!("{name}>")), "{screen}");
    }

    #[test]
    fn a_resize_reaches_a_windows_shell() {
        let shell = cmd(80, None);
        futures::executor::block_on(shell.resize(40, 123));
        send(&shell, "mode con\r");
        let screen = screen_with(&shell, "123", WAIT);
        assert!(screen.contains("123"), "{screen}");
    }

    #[test]
    fn the_default_windows_shell_starts() {
        let shell = open_local_shell(24, 120, None).unwrap();
        send(&shell, "echo $(6*7000+1)\r");
        let screen = screen_with(&shell, "42001", Duration::from_secs(60));
        assert!(screen.contains("42001"), "{screen}");
    }

    #[test]
    fn a_missing_program_is_an_error_and_no_panic() {
        let missing = alacritty_terminal::tty::Shell::new(r"C:\no\such.exe".into(), Vec::new());
        assert!(open_with_shell(24, 80, None, Some(missing)).is_err());
    }

    /// The order in which alacritty drops a pty matters here: the wrong one hangs.
    #[test]
    fn a_windows_terminal_closes_while_its_shell_prints_for_ever() {
        let pty = spawn_pty(24, 80, None, Some(cmd_program())).unwrap();
        let (requests, request_rx) = std::sync::mpsc::channel();
        let (output_tx, output) = async_channel::bounded(16);
        let bridge =
            std::thread::spawn(move || self::windows::run_bridge(pty, request_rx, output_tx));
        let line = b"for /L %i in (0,0,1) do @echo filling the screen\r".to_vec();
        let input = self::windows::Request::Input(zeroize::Zeroizing::new(line));
        assert!(requests.send(input).is_ok());
        let mut seen = 0;
        while seen < 100_000 {
            seen += output.recv_blocking().unwrap().len();
        }
        drop((requests, output));
        let closed_at = Instant::now();
        while !bridge.is_finished() && closed_at.elapsed() < WAIT {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(bridge.is_finished(), "closing the terminal hangs");
    }
}
