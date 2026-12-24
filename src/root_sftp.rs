//! SFTP as root: the host's own `sftp-server`, started with sudo over an exec channel.
//!
//! Its stdin is also where sudo reads the password, so a password byte that sudo leaves
//! unread would become part of the protocol. The password is therefore written only once
//! sudo has asked for it, and SFTP starts only behind the line the root side prints.

use std::rc::Rc;
use std::time::Duration;

use russh::{client, Channel, ChannelMsg};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{oneshot, RwLock};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::remote_command::{command_for, open_before};
use crate::ssh::{serve_sftp, start_sftp, SftpHandle, SshCmd, SshConnection};

/// For everything: the channel, sudo with its delay after a wrong password, and SFTP.
const LIMIT: Duration = Duration::from_secs(20);

/// More than any lecture or login message before the marker.
const OUTPUT_LIMIT: usize = 64 * 1024;

/// Old versions of sudo read this much of a line, and leave the rest unread.
const MAX_PASSWORD: usize = 255;

const SERVERS: &str = "/usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server \
    /usr/lib/ssh/sftp-server /usr/libexec/sftp-server /usr/lib/sftp-server \
    /usr/lib/misc/sftp-server /usr/local/libexec/sftp-server \
    /run/current-system/sw/libexec/sftp-server";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RootSftpError {
    #[error("Sudo wants a password.")]
    PasswordNeeded,
    #[error("Wrong password.")]
    WrongPassword,
    #[error("Sudo cannot take this password: it is too long or has a line break.")]
    UnusablePassword,
    #[error("Sudo does not let this user open files as root.")]
    NotAllowed,
    #[error("This host lets sudo run only in a terminal (requiretty).")]
    NeedsTerminal,
    #[error("This host has no sudo.")]
    NoSudo,
    #[error("This host has no sftp-server to run as root.")]
    NoServer,
    #[error("Sudo did not answer in time.")]
    TimedOut,
    #[error("The connection is closed.")]
    Closed,
    #[error("Could not open files as root: {0}")]
    Failed(String),
}

pub struct RootSftpRequest {
    password: Option<Zeroizing<Vec<u8>>>,
    deadline: Instant,
    reply: oneshot::Sender<Result<SftpHandle, RootSftpError>>,
}

impl SshConnection {
    /// The files of the host as root. Without a password sudo is only asked whether it
    /// needs one. The event channel of the handle closes when the root session ends.
    pub async fn open_root_sftp(
        &self,
        password: Option<&str>,
    ) -> Result<SftpHandle, RootSftpError> {
        let (reply, answer) = oneshot::channel();
        let request = RootSftpRequest {
            password: password.map(password_line).transpose()?,
            deadline: Instant::now() + LIMIT,
            reply,
        };
        self.cmd_tx
            .send(SshCmd::OpenRootSftp(request))
            .await
            .map_err(|_| RootSftpError::Closed)?;
        answer.await.map_err(|_| RootSftpError::Closed)?
    }
}

/// Exactly what sudo reads for one answer, or an error.
fn password_line(password: &str) -> Result<Zeroizing<Vec<u8>>, RootSftpError> {
    if password.len() > MAX_PASSWORD || password.contains(['\n', '\r', '\0']) {
        return Err(RootSftpError::UnusablePassword);
    }
    // The exact size: growing would leave a copy behind.
    let mut line = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    line.extend_from_slice(password.as_bytes());
    line.push(b'\n');
    Ok(line)
}

fn script(mark: &str, has_password: bool) -> String {
    let ask = match has_password {
        true => format!("-S -k -p {mark}-password:"),
        false => "-n".to_string(),
    };
    format!(
        "for server in {SERVERS}; do\n\
         [ -f \"$server\" ] && [ -x \"$server\" ] && break\nserver=\ndone\n\
         [ -n \"$server\" ] || {{ echo {mark}-no-server; exit 1; }}\n\
         command -v sudo >/dev/null || {{ echo {mark}-no-sudo; exit 1; }}\n\
         exec sudo {ask} -u root -- sh -c 'echo {mark}-ready; exec \"$0\"' \"$server\""
    )
}

/// Lives as long as the root session: it carries its bytes.
pub(crate) async fn run<H: client::Handler + 'static>(
    handle: Rc<RwLock<client::Handle<H>>>,
    request: RootSftpRequest,
) {
    let RootSftpRequest {
        password,
        deadline,
        mut reply,
    } = request;
    let mut channel = match open_before(handle, deadline).await {
        Some(Ok(channel)) => channel,
        Some(Err(error)) => {
            let _ = reply.send(Err(RootSftpError::Failed(error.to_string())));
            return;
        }
        None => {
            let _ = reply.send(Err(RootSftpError::TimedOut));
            return;
        }
    };
    let started = tokio::select! {
        biased;
        _ = reply.closed() => Err(RootSftpError::Closed),
        started = tokio::time::timeout_at(deadline, become_root(&mut channel, password)) => {
            started.unwrap_or(Err(RootSftpError::TimedOut))
        }
    };
    match started {
        Ok(()) => serve(&mut channel, deadline, reply).await,
        Err(error) => {
            tracing::info!(%error, "no root session");
            let _ = reply.send(Err(error));
        }
    }
    // russh does not close a dropped channel, and sudo or sftp-server would wait on.
    let _ = channel.close().await;
}

/// Returns once the next byte in either direction belongs to `sftp-server`.
async fn become_root(
    channel: &mut Channel<client::Msg>,
    mut password: Option<Zeroizing<Vec<u8>>>,
) -> Result<(), RootSftpError> {
    let closed = |_| RootSftpError::Closed;
    let mark = format!("flint-{}", uuid::Uuid::new_v4().simple());
    let has_password = password.is_some();
    let command = command_for(&script(&mark, has_password));
    channel.exec(true, command).await.map_err(closed)?;

    let prompt = format!("{mark}-password:");
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => {
                stdout.extend_from_slice(&data);
                if let Some(result) = root_side_answer(&stdout, &mark) {
                    return result;
                }
            }
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                stderr.extend_from_slice(&data);
                if is_asking(&stderr, &prompt) {
                    // Asked again: the first answer was wrong.
                    let line = password.take().ok_or(RootSftpError::WrongPassword)?;
                    channel.data(line.as_slice()).await.map_err(closed)?;
                    stderr.clear();
                }
            }
            ChannelMsg::Failure => {
                return Err(RootSftpError::Failed("it allows no commands".to_string()));
            }
            _ => {}
        }
        if stdout.len() + stderr.len() > OUTPUT_LIMIT {
            return Err(RootSftpError::Failed("it prints too much".to_string()));
        }
    }
    Err(refusal(&String::from_utf8_lossy(&stderr), has_password))
}

/// `None` while the marker has not come. Login scripts may print anything before it.
fn root_side_answer(stdout: &[u8], mark: &str) -> Option<Result<(), RootSftpError>> {
    let start = stdout
        .windows(mark.len())
        .position(|at| at == mark.as_bytes())?;
    let rest = &stdout[start + mark.len()..];
    let end = rest.iter().position(|byte| *byte == b'\n')?;
    Some(match &rest[..end] {
        // sftp-server only answers, so a byte from it now means the two are out of step.
        b"-ready" if rest.len() == end + 1 => Ok(()),
        b"-no-server" => Err(RootSftpError::NoServer),
        b"-no-sudo" => Err(RootSftpError::NoSudo),
        _ => Err(RootSftpError::Failed("unexpected output".to_string())),
    })
}

/// Sudo waits behind its prompt, so nothing but a space follows it. sudo-rs puts its own
/// words around ours. The same text inside a finished line is an echo of the command.
fn is_asking(stderr: &[u8], prompt: &str) -> bool {
    let last_line = stderr.rsplit(|byte| *byte == b'\n').next().unwrap_or(b"");
    last_line
        .windows(prompt.len())
        .any(|at| at == prompt.as_bytes())
}

/// What the end of sudo without a root side means. `LC_ALL=C` keeps the words English.
fn refusal(stderr: &str, had_password: bool) -> RootSftpError {
    let text = stderr.to_lowercase();
    let says = |parts: &[&str]| parts.iter().any(|part| text.contains(part));
    if says(&["must have a tty"]) {
        RootSftpError::NeedsTerminal
    } else if says(&["incorrect password", "incorrect authentication"]) {
        RootSftpError::WrongPassword
    } else if says(&[
        "not in the sudoers",
        "is not allowed to",
        "may not run sudo",
        "i'm afraid i can't do that",
    ]) {
        RootSftpError::NotAllowed
    } else if !had_password && says(&["password is required", "authentication is required"]) {
        RootSftpError::PasswordNeeded
    } else {
        let last = stderr.lines().rev().map(str::trim).find(|l| !l.is_empty());
        RootSftpError::Failed(last.unwrap_or("sudo ended without a word").to_string())
    }
}

async fn serve(
    channel: &mut Channel<client::Msg>,
    deadline: Instant,
    reply: oneshot::Sender<Result<SftpHandle, RootSftpError>>,
) {
    let (near, far) = tokio::io::duplex(256 * 1024);
    let relay = relay(channel, far);
    tokio::pin!(relay);
    let started = tokio::select! {
        started = tokio::time::timeout_at(deadline, start_sftp(near)) => match started {
            Ok(started) => started.map_err(|e| RootSftpError::Failed(e.to_string())),
            Err(_) => Err(RootSftpError::TimedOut),
        },
        _ = &mut relay => Err(RootSftpError::Failed("sftp-server ended".to_string())),
    };
    let sftp = match started {
        Ok((sftp, _home)) => sftp,
        Err(error) => {
            let _ = reply.send(Err(error));
            return;
        }
    };
    // With no connection to run commands on: `rm -rf` there would run as the normal user.
    let (sftp_handle, worker) = serve_sftp(sftp, async_channel::bounded(1).0.downgrade());
    if reply.send(Ok(sftp_handle)).is_err() {
        return;
    }
    tracing::info!("root session opened");
    tokio::select! {
        _ = relay => tracing::warn!("the root session ended"),
        _ = worker => tracing::info!("root session closed"),
    }
}

/// Until either side ends.
async fn relay(channel: &mut Channel<client::Msg>, pipe: tokio::io::DuplexStream) {
    let mut to_server = channel.make_writer();
    let (mut from_client, mut to_client) = tokio::io::split(pipe);
    let sending = tokio::io::copy(&mut from_client, &mut to_server);
    tokio::pin!(sending);
    loop {
        let message = tokio::select! {
            _ = &mut sending => return,
            message = channel.wait() => message,
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                if to_client.write_all(&data).await.is_err() {
                    return;
                }
            }
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                tracing::debug!(stderr = %String::from_utf8_lossy(&data), "root session");
            }
            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => return,
            Some(_) => {}
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
