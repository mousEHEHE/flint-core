//! Runs one script on the host and gives back what it printed and how it ended.

use std::rc::Rc;
use std::time::Duration;

use base64::Engine as _;
use russh::{client, Channel, ChannelMsg};
use tokio::sync::oneshot;
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::ssh::{SshCmd, SshConnection};

/// For stdout and stderr together. A longer output is cut and the channel closed.
const OUTPUT_LIMIT: usize = 512 * 1024;

/// An exec channel is not a login shell, so its PATH often lacks these.
const PRELUDE: &str = "export LC_ALL=C PATH=\"$PATH:/usr/local/bin:/opt/homebrew/bin:\
    /usr/sbin:/sbin\"\n";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    /// `None` when a signal ended the command, or its output was cut.
    pub exit_code: Option<u32>,
    pub is_truncated: bool,
}

impl CommandOutput {
    pub fn is_success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommandError {
    #[error("the connection is closed")]
    Closed,
    #[error("the host refused to run a command: {0}")]
    Refused(String),
    #[error("the host did not answer in time")]
    TimedOut,
}

pub struct CommandRequest {
    command: String,
    stdin: Option<Zeroizing<Vec<u8>>>,
    deadline: Instant,
    reply: oneshot::Sender<Result<CommandOutput, CommandError>>,
}

impl SshConnection {
    /// Runs `script` with the host's `sh`, whatever the login shell is. Closing the
    /// channel, on a timeout or a dropped future, does not kill a silent command.
    pub async fn run_script(
        &self,
        script: &str,
        stdin: Option<Zeroizing<Vec<u8>>>,
        limit: Duration,
    ) -> Result<CommandOutput, CommandError> {
        let (reply, answer) = oneshot::channel();
        let request = CommandRequest {
            command: command_for(script),
            stdin,
            deadline: Instant::now() + limit,
            reply,
        };
        self.cmd_tx
            .send(SshCmd::RunCommand(request))
            .await
            .map_err(|_| CommandError::Closed)?;
        answer.await.map_err(|_| CommandError::Closed)?
    }
}

/// The script goes as base64 in one quoted word, so fish and csh never parse it and
/// stdin stays free for the script. Older macOS decodes with `-D`, not `-d`.
pub(crate) fn command_for(script: &str) -> String {
    sh_command(&format!("{PRELUDE}{script}"))
}

/// `command_for` that leaves the environment alone: what the script starts keeps it.
pub(crate) fn sh_command(script: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(script);
    format!(
        "sh -c 'flint_script=$(echo {encoded} | (base64 -d 2>/dev/null || base64 -D)) \
         && eval \"$flint_script\"'"
    )
}

pub(crate) async fn run<H: client::Handler + 'static>(
    handle: Rc<client::Handle<H>>,
    request: CommandRequest,
) {
    let CommandRequest {
        command,
        stdin,
        deadline,
        mut reply,
    } = request;
    let mut channel = match open_before(handle, deadline).await {
        Some(Ok(channel)) => channel,
        Some(Err(error)) => {
            let _ = reply.send(Err(open_error(error)));
            return;
        }
        None => {
            let _ = reply.send(Err(CommandError::TimedOut));
            return;
        }
    };
    let result = tokio::select! {
        biased;
        _ = reply.closed() => None,
        result = tokio::time::timeout_at(deadline, collect(&mut channel, &command, stdin)) => {
            Some(result.unwrap_or(Err(CommandError::TimedOut)))
        }
    };
    // russh does not close a dropped channel.
    let _ = channel.close().await;
    if let Some(result) = result {
        let _ = reply.send(result);
    }
}

/// `None` when the host did not answer in time.
pub(crate) async fn open_before<H: client::Handler + 'static>(
    handle: Rc<client::Handle<H>>,
    deadline: Instant,
) -> Option<Result<Channel<client::Msg>, russh::Error>> {
    let mut opening = Box::pin(async move { handle.channel_open_session().await });
    if let Ok(opened) = tokio::time::timeout_at(deadline, &mut opening).await {
        return Some(opened);
    }
    // A channel that opens after all would take one of the host's sessions for good.
    tokio::task::spawn_local(async move {
        if let Ok(late) = opening.await {
            let _ = late.close().await;
        }
    });
    None
}

fn open_error(error: russh::Error) -> CommandError {
    match error {
        russh::Error::ChannelOpenFailure(_) => {
            CommandError::Refused("no more sessions on this connection (MaxSessions)".to_string())
        }
        _ => CommandError::Closed,
    }
}

async fn collect(
    channel: &mut Channel<client::Msg>,
    command: &str,
    stdin: Option<Zeroizing<Vec<u8>>>,
) -> Result<CommandOutput, CommandError> {
    let closed = |_| CommandError::Closed;
    channel.exec(true, command).await.map_err(closed)?;
    if let Some(stdin) = stdin {
        channel.data(stdin.as_slice()).await.map_err(closed)?;
    }
    // Without it a command that asks for something would hang instead of failing.
    channel.eof().await.map_err(closed)?;

    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut printed = 0;
    let mut exit_code = None;
    let mut has_ended = false;
    let mut is_truncated = false;
    // The exit status may come after EOF, so only the channel's end stops this. russh
    // gives `None` for a closed channel and for a lost connection alike.
    while let Some(message) = channel.wait().await {
        let (stream, data) = match message {
            ChannelMsg::Data { data } => (&mut stdout, data),
            ChannelMsg::ExtendedData { data, ext: 1 } => (&mut stderr, data),
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = Some(exit_status);
                has_ended = true;
                continue;
            }
            ChannelMsg::Eof | ChannelMsg::ExitSignal { .. } => {
                has_ended = true;
                continue;
            }
            ChannelMsg::Failure => {
                return Err(CommandError::Refused("it allows no commands".to_string()));
            }
            _ => continue,
        };
        let kept = data.len().min(OUTPUT_LIMIT - printed);
        stream.extend_from_slice(&data[..kept]);
        printed += kept;
        if kept < data.len() {
            is_truncated = true;
            break;
        }
    }
    if !has_ended && !is_truncated {
        return Err(CommandError::Closed);
    }
    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        exit_code,
        is_truncated,
    })
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use russh::server::{Auth, ChannelOpenHandle, Handler, Msg, Session};
    use russh::ChannelId;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::sync::mpsc;

    use crate::ssh::{AuthCredential, SshConnectionEvent, SshHop, SshRoute};

    const TRICKY: &str = "echo 'it'\\''s' \"a  b\" '$HOME `id` !! !x \\d'\n\
        x=5; echo \"$((x + 2))\" привет ✓\nread line; echo \"got $line\"\n\
        echo oops >&2\nexit 7";

    #[test]
    fn a_script_survives_every_login_shell() {
        for shell in ["sh", "bash", "zsh", "csh", "tcsh", "dash", "ksh", "fish"] {
            let spawned = Command::new(shell)
                .args(["-c", &command_for(TRICKY)])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();
            let Ok(mut child) = spawned else {
                eprintln!("{shell} is not installed");
                continue;
            };
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"from stdin\n").unwrap();
            drop(stdin);
            let output = child.wait_with_output().unwrap();
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                "it's a  b $HOME `id` !! !x \\d\n7 привет ✓\ngot from stdin\n",
                "{shell}"
            );
            assert_eq!(String::from_utf8_lossy(&output.stderr), "oops\n", "{shell}");
            assert_eq!(output.status.code(), Some(7), "{shell}");
        }
    }

    #[test]
    fn a_host_without_base64_is_a_failure_not_an_empty_success() {
        let output = Command::new("/bin/sh")
            .args(["-c", &command_for("echo ran")])
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }

    /// As stdin it makes the test server drop the connection.
    const HANG_UP: &[u8] = b"hang up";

    /// An SSH server that runs what it is asked with the local `sh`.
    struct TestServer {
        max_sessions: usize,
        opened: usize,
        stdin: HashMap<ChannelId, mpsc::UnboundedSender<Vec<u8>>>,
        closed: Arc<AtomicUsize>,
        /// russh does not report the client's answer to a close of the server's own.
        closed_ids: Arc<Mutex<HashSet<ChannelId>>>,
        /// Programs that hide those of this computer.
        bin: Option<std::path::PathBuf>,
        commands: Arc<AtomicUsize>,
    }

    impl Handler for TestServer {
        type Error = anyhow::Error;

        async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _: Channel<Msg>,
            reply: ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            self.opened += 1;
            if self.opened <= self.max_sessions {
                reply.accept().await;
            }
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.commands.fetch_add(1, Ordering::SeqCst);
            let path = std::env::var("PATH")?;
            let path = match &self.bin {
                Some(bin) => format!("{}:{path}", bin.display()),
                None => path,
            };
            let mut child = tokio::process::Command::new("sh")
                .env("PATH", path)
                .args(["-c", std::str::from_utf8(data)?])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            self.stdin.insert(channel, stdin_tx);
            let mut stdin = child.stdin.take().unwrap();
            tokio::spawn(async move {
                while let Some(data) = stdin_rx.recv().await {
                    let _ = stdin.write_all(&data).await;
                }
            });
            let handle = session.handle();
            let (closed, closed_ids) = (self.closed.clone(), self.closed_ids.clone());
            tokio::spawn(async move {
                let mut stdout = child.stdout.take().unwrap();
                let mut stderr = child.stderr.take().unwrap();
                let output = async {
                    let mut buffer = vec![0; 16 * 1024];
                    while let Ok(count @ 1..) = stdout.read(&mut buffer).await {
                        let _ = handle.data(channel, buffer[..count].to_vec()).await;
                    }
                };
                let errors = async {
                    let mut buffer = vec![0; 16 * 1024];
                    while let Ok(count @ 1..) = stderr.read(&mut buffer).await {
                        let data = buffer[..count].to_vec();
                        let _ = handle.extended_data(channel, 1, data).await;
                    }
                };
                tokio::join!(output, errors);
                let status = child.wait().await.unwrap();
                // OpenSSH may send the status after EOF.
                let _ = handle.eof(channel).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                let code = status.code().unwrap_or(255) as u32;
                let _ = handle.exit_status_request(channel, code).await;
                let _ = handle.close(channel).await;
                if closed_ids.lock().unwrap().insert(channel) {
                    closed.fetch_add(1, Ordering::SeqCst);
                }
            });
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            anyhow::ensure!(data != HANG_UP, "asked to hang up");
            if let Some(stdin) = self.stdin.get(&channel) {
                let _ = stdin.send(data.to_vec());
            }
            Ok(())
        }

        async fn channel_eof(
            &mut self,
            channel: ChannelId,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            self.stdin.remove(&channel);
            Ok(())
        }

        async fn channel_close(
            &mut self,
            channel: ChannelId,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            if self.closed_ids.lock().unwrap().insert(channel) {
                self.closed.fetch_add(1, Ordering::SeqCst);
            }
            // As sshd does: the command gets the end of its input.
            self.stdin.clear();
            Ok(())
        }
    }

    /// A connection to a server that allows `max_sessions` channels in all, and the
    /// count of channels the client closed.
    async fn connect(max_sessions: usize) -> (SshConnection, Arc<AtomicUsize>) {
        let (connection, closed, _) = connect_with(max_sessions, None).await;
        (connection, closed)
    }

    /// Also counts the commands that ran.
    pub(crate) async fn connect_with(
        max_sessions: usize,
        bin: Option<std::path::PathBuf>,
    ) -> (SshConnection, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let commands = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed = Arc::new(AtomicUsize::new(0));
        let server = TestServer {
            max_sessions,
            opened: 0,
            stdin: HashMap::new(),
            closed: closed.clone(),
            closed_ids: Default::default(),
            bin,
            commands: commands.clone(),
        };
        let mut config = russh::server::Config::default();
        config.keys = vec![crate::ssh::ed25519_key()];
        let config = Arc::new(config);
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let session = russh::server::run_stream(config, stream, server)
                .await
                .unwrap();
            let _ = session.await;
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
                text_encoding: None,
            },
            proxy: None,
        });
        let events = connection.subscribe_events();
        loop {
            match events.recv().await.unwrap() {
                SshConnectionEvent::Connected => return (connection, closed, commands),
                SshConnectionEvent::HostKeyPrompt(prompt) => prompt.reply.send(true).unwrap(),
                SshConnectionEvent::AuthFailed { error, .. } => panic!("{error}"),
                _ => {}
            }
        }
    }

    const LIMIT: Duration = Duration::from_secs(10);

    async fn wait_for_close(closed: &AtomicUsize) {
        for _ in 0..100 {
            if closed.load(Ordering::SeqCst) > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the client never closed the channel");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_exit_code_is_read_even_after_eof() {
        let (connection, _) = connect(10).await;
        let stdin = Zeroizing::new(b"a secret\n".to_vec());
        let output = connection
            .run_script("cat; echo problem >&2; exit 3", Some(stdin), LIMIT)
            .await
            .unwrap();
        assert_eq!(output.stdout, "a secret\n");
        assert_eq!(output.stderr, "problem\n");
        assert_eq!(output.exit_code, Some(3));

        // With no stdin a command that reads gets the end of it at once.
        let output = connection.run_script("cat; echo done", None, LIMIT).await;
        assert_eq!(output.unwrap().stdout, "done\n");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_flood_is_cut_and_its_channel_closed() {
        let (connection, closed) = connect(10).await;
        let output = connection
            .run_script("yes flood; echo never", None, LIMIT)
            .await
            .unwrap();
        assert!(output.is_truncated);
        assert_eq!(output.stdout.len(), OUTPUT_LIMIT);
        assert_eq!(output.exit_code, None);
        wait_for_close(&closed).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_timeout_and_a_dropped_call_both_close_the_channel() {
        let (connection, closed) = connect(10).await;
        let short = Duration::from_millis(300);
        let result = connection.run_script("sleep 5", None, short).await;
        assert_eq!(result, Err(CommandError::TimedOut));
        wait_for_close(&closed).await;

        closed.store(0, Ordering::SeqCst);
        let call = connection.run_script("sleep 5", None, LIMIT);
        assert!(tokio::time::timeout(short, call).await.is_err());
        wait_for_close(&closed).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_channel_is_not_a_closed_connection() {
        let (connection, _) = connect(1).await;
        assert!(connection.run_script("true", None, LIMIT).await.is_ok());
        let refused = connection.run_script("true", None, LIMIT).await;
        assert!(
            matches!(refused, Err(CommandError::Refused(_))),
            "{refused:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_connection_ends_the_call() {
        let (connection, _) = connect(1).await;
        let stdin = Some(Zeroizing::new(HANG_UP.to_vec()));
        let result = connection.run_script("sleep 5", stdin, LIMIT).await;
        assert_eq!(result, Err(CommandError::Closed));
        let result = connection.run_script("true", None, LIMIT).await;
        assert_eq!(result, Err(CommandError::Closed));
    }
}
