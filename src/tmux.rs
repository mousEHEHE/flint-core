//! A terminal inside a tmux session on the host, so its programs outlive the connection.
//!
//! It starts with an exec request that has a PTY, not by typing into a shell: nothing shows on
//! screen, a session that is busy gets no stray keys, and the script says how it went. When it
//! says nothing, the caller opens a plain shell instead.

use std::time::Duration;

use russh::{client, Channel, ChannelMsg};

use crate::shell::shell_quote;
use crate::ssh::SshConnection;

/// For a host that takes the command and never answers it.
const START_TIMEOUT: Duration = Duration::from_secs(10);
/// A login shell may print something before the script runs.
const MAX_GREETING: usize = 64 * 1024;
const MARK: &str = "flint-tmux:";

const PANE_TIMEOUT: Duration = Duration::from_secs(5);

/// What a terminal opened for a tmux session is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TmuxStart {
    Created,
    /// The session was there already, with whatever runs in it.
    Attached,
    /// The host did not start tmux, so this is its normal shell.
    PlainShell,
}

/// The pane in front of a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TmuxPane {
    /// A full-screen program or tmux's copy mode has the keys, not a shell.
    pub is_busy: bool,
    /// The shell runs `ssh`, so the folder is not where the user is.
    pub is_on_other_host: bool,
    pub folder: String,
}

/// The session of the first, second, ... terminal of a host: `flint`, `flint-2`, ...
pub fn session_name(number: usize) -> String {
    match number {
        0 | 1 => "flint".to_string(),
        _ => format!("flint-{number}"),
    }
}

/// Runs under `sh`. tmux ends when the user leaves it, and the terminal with it. One that
/// fails or ends at once gives way to the login shell.
fn start_script(session: &str) -> String {
    let session = shell_quote(session);
    format!(
        r#"tmux=$(PATH="$PATH:/usr/local/bin:/opt/homebrew/bin"; command -v tmux)
if [ -z "$tmux" ]; then echo {MARK}missing; exit; fi
has_session() {{ "$tmux" -u list-sessions -F '#{{session_name}}' 2>/dev/null | grep -qx {session}; }}
if has_session; then echo {MARK}attached; else echo {MARK}created; fi
started=$(date +%s)
"$tmux" -u new-session -A -s {session}
status=$?
lasted=$(($(date +%s) - started))
[ $status = 0 ] && {{ has_session || [ $lasted -gt 1 ]; }} && exit
[ $lasted -gt 1 ] || echo 'tmux ended at once, so this is a normal shell.'
exec "${{SHELL:-/bin/sh}}" -l"#
    )
}

/// Why no session was opened, as a line for the terminal.
pub(crate) const MISSING: &str = "tmux is not installed on this host, so this is a normal shell.";
pub(crate) const NO_ANSWER: &str = "tmux did not start on this host, so this is a normal shell.";

/// Starts the session on a channel that has a PTY. Gives the output that came behind the
/// script's answer. After an error the channel is of no more use.
pub(crate) async fn start(
    channel: &mut Channel<client::Msg>,
    session: &str,
) -> Result<(TmuxStart, Vec<u8>), &'static str> {
    let command = crate::remote_command::sh_command(&start_script(session));
    if channel.exec(true, command).await.is_err() {
        return Err(NO_ANSWER);
    }
    let answer = tokio::time::timeout(START_TIMEOUT, read_answer(channel)).await;
    answer.unwrap_or(Err(NO_ANSWER))
}

async fn read_answer(
    channel: &mut Channel<client::Msg>,
) -> Result<(TmuxStart, Vec<u8>), &'static str> {
    let mut output = Vec::new();
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => output.extend_from_slice(&data),
            ChannelMsg::Failure | ChannelMsg::Close => break,
            _ => continue,
        }
        if let Some((word, rest)) = find_answer(&output) {
            return match word {
                b"created" => Ok((TmuxStart::Created, rest.to_vec())),
                b"attached" => Ok((TmuxStart::Attached, rest.to_vec())),
                _ => Err(MISSING),
            };
        }
        if output.len() > MAX_GREETING {
            break;
        }
    }
    Err(NO_ANSWER)
}

/// The word behind the mark, and what follows its line.
fn find_answer(output: &[u8]) -> Option<(&[u8], &[u8])> {
    let start = output
        .windows(MARK.len())
        .position(|part| part == MARK.as_bytes())?;
    let answer = &output[start + MARK.len()..];
    let end = answer.iter().position(|byte| *byte == b'\n')?;
    Some((answer[..end].trim_ascii_end(), &answer[end + 1..]))
}

impl SshConnection {
    /// Asks tmux about the pane in front of `session`. `None` when it cannot say.
    pub async fn tmux_pane(&self, session: &str) -> Option<TmuxPane> {
        let script = format!(
            "tmux -u display-message -p -t {} \
             '#{{alternate_on}} #{{pane_in_mode}} #{{pane_current_command}} #{{pane_current_path}}'",
            // Without the `=`, `flint` also finds `flint-2`.
            shell_quote(&format!("={session}:"))
        );
        let output = self.run_script(&script, None, PANE_TIMEOUT).await.ok()?;
        parse_pane(output.stdout.lines().next()?)
    }
}

fn parse_pane(line: &str) -> Option<TmuxPane> {
    let (alternate, rest) = line.split_once(' ')?;
    let (mode, rest) = rest.split_once(' ')?;
    // The folder is empty when the program belongs to another user, as after `sudo -i`.
    let (program, folder) = rest.split_once(" /")?;
    Some(TmuxPane {
        is_busy: (alternate, mode) != ("0", "0"),
        is_on_other_host: matches!(program, "ssh" | "mosh-client" | "autossh"),
        folder: format!("/{folder}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminals_get_sessions_in_their_order() {
        assert_eq!([1, 2, 3].map(session_name), ["flint", "flint-2", "flint-3"]);
    }

    #[test]
    fn the_answer_is_found_behind_a_greeting_and_in_pieces() {
        let output = b"Welcome!\r\nflint-tmux:created\r\n\x1b[?1049h";
        let (word, rest) = find_answer(output).unwrap();
        assert_eq!((word, rest), (&b"created"[..], &b"\x1b[?1049h"[..]));
        for cut in 0..output.len() - 8 {
            assert_eq!(find_answer(&output[..cut]), None, "cut at {cut}");
        }
    }

    #[test]
    fn a_pane_is_read_with_any_folder() {
        let pane = parse_pane("0 0 zsh /srv/a b/\u{44f}").unwrap();
        assert_eq!(pane.folder, "/srv/a b/\u{44f}");
        assert!(!pane.is_busy && !pane.is_on_other_host);
        assert!(parse_pane("1 0 vim /").unwrap().is_busy);
        assert!(parse_pane("0 1 bash /srv").unwrap().is_busy);
        assert!(parse_pane("0 0 ssh /srv").unwrap().is_on_other_host);
        // The folder of another user's program, and no answer at all.
        assert_eq!(parse_pane("0 0 sudo "), None);
        assert_eq!(parse_pane(""), None);
    }
}

/// The real tmux behind a small SSH server, on a socket of its own and without the user's
/// configuration.
#[cfg(all(test, unix))]
mod session_tests {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use alacritty_terminal::tty::Shell;
    use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
    use russh::ChannelId;
    use tokio::sync::mpsc;
    use zeroize::Zeroizing;

    use super::*;
    use crate::local_shell::{spawn_pty, LocalPty, PtyEvent};
    use crate::shell::{ShellEvent, ShellHandle};
    use crate::ssh::{AuthCredential, SshConnectionEvent, SshHop, SshRoute};
    use crate::text_encoding::TextEncoding;

    /// What the server does with a command, as a host without tmux or without `sh` would.
    #[derive(Clone)]
    enum Exec {
        /// Runs it with `<login shell> -c`.
        Run(&'static str),
        Refuse,
        Print(&'static str),
    }

    struct Host {
        exec: Exec,
        home: PathBuf,
        input: HashMap<ChannelId, mpsc::UnboundedSender<Vec<u8>>>,
    }

    impl Host {
        /// Runs a program on a PTY and joins it to the channel.
        fn run(&mut self, channel: ChannelId, program: &[&str], session: &mut Session) {
            let home = self.home.display();
            let mut args = vec![
                "-u".to_string(),
                "TMUX".to_string(),
                format!("HOME={home}"),
                format!("TMUX_TMPDIR={home}"),
                format!("PATH={home}/bin:/usr/bin:/bin"),
                "SHELL=/bin/sh".to_string(),
                "PS1=$ ".to_string(),
            ];
            args.extend(program.iter().map(|word| word.to_string()));
            let shell = Shell::new("/usr/bin/env".to_string(), args);
            let pty = spawn_pty(24, 80, Some(self.home.clone()), Some(shell)).unwrap();
            let (input_tx, mut input) = mpsc::unbounded_channel::<Vec<u8>>();
            self.input.insert(channel, input_tx);
            let handle = session.handle();
            tokio::spawn(async move {
                let mut pty = LocalPty::new(pty).unwrap();
                loop {
                    tokio::select! {
                        event = pty.recv() => match event {
                            PtyEvent::Output(data) => {
                                let _ = handle.data(channel, data).await;
                            }
                            PtyEvent::Exited => break,
                        },
                        data = input.recv() => match data {
                            Some(data) => pty.send(&data).await.unwrap(),
                            None => break,
                        },
                    }
                }
                let _ = handle.exit_status_request(channel, 0).await;
                let _ = handle.close(channel).await;
            });
        }
    }

    impl server::Handler for Host {
        type Error = russh::Error;

        async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _: Channel<Msg>,
            reply: ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.run(channel, &["sh"], session);
            session.channel_success(channel)
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            match self.exec {
                Exec::Refuse => return session.channel_failure(channel),
                Exec::Print(text) => {
                    session.data(channel, text)?;
                    session.exit_status_request(channel, 1)?;
                    session.close(channel)?;
                }
                Exec::Run(shell) => {
                    let command = String::from_utf8_lossy(data).into_owned();
                    self.run(channel, &[shell, "-c", &command], session);
                }
            }
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            if let Some(input) = self.input.get(&channel) {
                let _ = input.send(data.to_vec());
            }
            Ok(())
        }
    }

    /// A home folder with a `tmux` that never reaches the user's own server. Ends the test
    /// server when dropped.
    struct TestHome(tempfile::TempDir);

    impl TestHome {
        /// `None` when tmux is not installed here.
        fn new(config: &str) -> Option<Self> {
            use std::os::unix::fs::PermissionsExt as _;
            let paths = std::env::var_os("PATH").unwrap_or_default();
            let tmux = std::env::split_paths(&paths)
                .chain([PathBuf::from("/opt/homebrew/bin")])
                .map(|folder| folder.join("tmux"))
                .find(|path| path.is_file());
            let Some(tmux) = tmux else {
                eprintln!("tmux is not installed");
                return None;
            };
            let home = Self(tempfile::tempdir().unwrap());
            std::fs::write(home.path().join("tmux.conf"), config).unwrap();
            std::fs::create_dir(home.path().join("bin")).unwrap();
            let wrapper = home.path().join("bin/tmux");
            let (tmux, folder) = (tmux.display(), home.path().display());
            let script = format!(
                "#!/bin/sh\nTMUX_TMPDIR={folder} exec {tmux} -L flint-test -f {folder}/tmux.conf \"$@\"\n"
            );
            std::fs::write(&wrapper, script).unwrap();
            std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
            Some(home)
        }

        fn path(&self) -> &Path {
            self.0.path()
        }
    }

    impl Drop for TestHome {
        fn drop(&mut self) {
            let _ = std::process::Command::new(self.path().join("bin/tmux"))
                .arg("kill-server")
                .output();
        }
    }

    async fn connect(home: &TestHome, exec: Exec) -> SshConnection {
        connect_with(home, exec, None).await
    }

    async fn connect_with(
        home: &TestHome,
        exec: Exec,
        text_encoding: Option<TextEncoding>,
    ) -> SshConnection {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let host = Host {
            exec,
            home: home.path().to_path_buf(),
            input: HashMap::new(),
        };
        let mut config = server::Config::default();
        config.keys = vec![crate::ssh::ed25519_key()];
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let session = server::run_stream(Arc::new(config), stream, host).await;
            let _ = session.unwrap().await;
        });
        let connection = SshConnection::spawn(SshRoute {
            jumps: Vec::new(),
            target: SshHop {
                entry_id: "test".into(),
                label: String::new(),
                host: "127.0.0.1".into(),
                port,
                username: "test".into(),
                credential: AuthCredential::Password(Zeroizing::new("test".into())),
                expected_host_key: None,
                totp: None,
                forward_agent: false,
                forward_x11: None,
                is_legacy: false,
                text_encoding,
            },
            proxy: None,
        });
        let events = connection.subscribe_events();
        loop {
            match events.recv().await.unwrap() {
                SshConnectionEvent::Connected => return connection,
                SshConnectionEvent::HostKeyPrompt(prompt) => prompt.reply.send(true).unwrap(),
                SshConnectionEvent::AuthFailed { error, .. } => panic!("{error}"),
                _ => {}
            }
        }
    }

    /// Waits for `text` on the screen. An empty one waits for the end of the shell.
    async fn wait_for(shell: &ShellHandle, text: &str) -> String {
        let events = shell.subscribe();
        let mut screen = String::new();
        let waiting = async {
            loop {
                match events.recv().await {
                    Ok(ShellEvent::Snapshot(snapshot)) => {
                        screen.clear();
                        for row in &snapshot.cells {
                            row.iter().for_each(|cell| cell.push_to(&mut screen));
                            screen.push('\n');
                        }
                        if !text.is_empty() && screen.contains(text) {
                            return;
                        }
                    }
                    Ok(ShellEvent::Exited) if text.is_empty() => return,
                    Ok(_) => {}
                    Err(_) => panic!("the shell is gone"),
                }
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(10), waiting).await;
        assert!(waited.is_ok(), "no {text:?} on:\n{screen}");
        screen
    }

    async fn type_line(shell: &ShellHandle, line: &str) {
        shell.send_input(format!("{line}\r").into_bytes()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reconnect_returns_to_the_session_and_its_programs() {
        let Some(home) = TestHome::new("") else {
            return;
        };
        let open = |connection: SshConnection, number| async move {
            let opened = connection.open_tmux_shell(24, 80, session_name(number), None, None);
            opened.await.unwrap()
        };
        let first = connect(&home, Exec::Run("sh")).await;
        // The second one before the first: a name is not taken for the start of another.
        let (other, start) = open(first.clone(), 2).await;
        assert_eq!(start, TmuxStart::Created);
        type_line(&other, "echo other-$((1 + 1))").await;
        wait_for(&other, "other-2").await;
        assert!(first.tmux_pane("flint-2").await.is_some());
        assert_eq!(first.tmux_pane("flint").await, None);
        let (shell, start) = open(first.clone(), 1).await;
        assert_eq!(start, TmuxStart::Created);
        // Sent at once, as the startup snippet is.
        type_line(&shell, "mkdir 'a b'; cd 'a b'; kept=yes; echo set-$kept").await;
        wait_for(&shell, "set-yes").await;
        drop((first, shell, other));

        let second = connect(&home, Exec::Run("sh")).await;
        let (shell, start) = open(second.clone(), 1).await;
        assert_eq!(start, TmuxStart::Attached);
        wait_for(&shell, "set-yes").await;
        type_line(&shell, "echo still-$kept").await;
        wait_for(&shell, "still-yes").await;

        let pane = second.tmux_pane("flint").await.unwrap();
        assert!(pane.folder.ends_with("/a b"), "{pane:?}");
        assert!(!pane.is_busy);

        // Leaving tmux ends the terminal and not the session.
        shell.send_input(b"\x02d".to_vec()).await;
        wait_for(&shell, "").await;
        let (shell, start) = open(second.clone(), 1).await;
        assert_eq!(start, TmuxStart::Attached);
        // The session is over, and the time since the start says it was no failure.
        tokio::time::sleep(Duration::from_secs(2)).await;
        type_line(&shell, "exit").await;
        wait_for(&shell, "").await;
        assert_eq!(open(second, 1).await.1, TmuxStart::Created);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_login_shell_starts_tmux() {
        for shell in ["bash", "zsh", "csh", "tcsh", "dash", "ksh", "fish"] {
            let is_here = std::process::Command::new(shell)
                .arg("-c")
                .arg("true")
                .output();
            if is_here.is_err() {
                eprintln!("{shell} is not installed");
                continue;
            }
            let Some(home) = TestHome::new("") else {
                return;
            };
            let connection = connect(&home, Exec::Run(shell)).await;
            let (terminal, start) = connection
                .open_tmux_shell(24, 80, session_name(1), None, None)
                .await
                .unwrap();
            assert_eq!(start, TmuxStart::Created, "{shell}");
            type_line(&terminal, "echo in-$((2 + 2))").await;
            wait_for(&terminal, "in-4").await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_that_ends_at_once_gives_a_normal_shell() {
        let Some(home) = TestHome::new("set -g default-command 'exit 1'\n") else {
            return;
        };
        let connection = connect(&home, Exec::Run("sh")).await;
        let opened = connection.open_tmux_shell(24, 80, session_name(1), None, None);
        let (shell, _) = opened.await.unwrap();
        wait_for(&shell, "tmux ended at once").await;
        type_line(&shell, "echo alive-$((3 + 3))").await;
        wait_for(&shell, "alive-6").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_server_killed_later_did_not_end_at_once() {
        let Some(home) = TestHome::new("") else {
            return;
        };
        let connection = connect(&home, Exec::Run("sh")).await;
        let opened = connection.open_tmux_shell(24, 80, session_name(1), None, None);
        let (shell, _) = opened.await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        type_line(&shell, "tmux kill-server").await;
        wait_for(&shell, "exited]").await;
        type_line(&shell, "echo alive-$((3 + 3))").await;
        let screen = wait_for(&shell, "alive-6").await;
        assert!(!screen.contains("at once"), "{screen}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_host_without_tmux_or_sh_gives_a_normal_shell() {
        // Not for its tmux: for the folder the shell starts in.
        let Some(home) = TestHome::new("") else {
            return;
        };
        for (exec, note) in [
            (Exec::Refuse, "tmux did not start"),
            (
                Exec::Print("'sh' is not recognized\r\n"),
                "tmux did not start",
            ),
            (
                Exec::Print("hi\r\nflint-tmux:missing\r\n"),
                "tmux is not installed",
            ),
        ] {
            let connection = connect(&home, exec).await;
            let opened = connection.open_tmux_shell(24, 80, session_name(1), None, None);
            let (shell, start) = opened.await.unwrap();
            assert_eq!(start, TmuxStart::PlainShell);
            type_line(&shell, "echo alive-$((3 + 3))").await;
            let screen = wait_for(&shell, "alive-6").await;
            assert!(screen.contains(note), "{screen}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tmux_speaks_utf_8_where_the_normal_shell_has_another_encoding() {
        let Some(home) = TestHome::new("") else {
            return;
        };
        for (exec, typed) in [(Exec::Run("sh"), "d0 b4 d0 b0"), (Exec::Refuse, "c4 c1")] {
            let connection = connect_with(&home, exec, Some(encoding_rs::KOI8_R)).await;
            let opened = connection.open_tmux_shell(24, 80, session_name(1), None, None);
            let (shell, _) = opened.await.unwrap();
            type_line(&shell, "printf 'да' | od -An -tx1 | tr -s ' '").await;
            wait_for(&shell, typed).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_recording_has_the_shell_from_its_first_line() {
        let Some(home) = TestHome::new("") else {
            return;
        };
        let folder = tempfile::tempdir().unwrap();
        let logs = crate::session_log::SessionLogs::new();
        let (log, _failure) = logs.start(folder.path().to_path_buf(), "web.txt".to_string());
        let connection = connect(&home, Exec::Print("hi\r\nflint-tmux:missing\r\n")).await;
        let opened = connection.open_tmux_shell(24, 80, session_name(1), None, Some(log));
        let (shell, _) = opened.await.unwrap();
        type_line(&shell, "echo alive-$((3 + 3))").await;
        wait_for(&shell, "alive-6").await;
        logs.finish(Duration::from_secs(10));
        let text = std::fs::read_to_string(folder.path().join("web.txt")).unwrap();
        assert!(text.starts_with("tmux is not installed"), "{text}");
        assert!(text.contains("\nalive-6\n"), "{text}");
    }

    #[test]
    fn the_script_says_when_tmux_is_missing() {
        let script = start_script("flint").replace("/opt/homebrew/bin", "/nonexistent");
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", &script.replace("/usr/local/bin", "/nonexistent")])
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        assert_eq!(output.stdout, b"flint-tmux:missing\n");
    }
}
