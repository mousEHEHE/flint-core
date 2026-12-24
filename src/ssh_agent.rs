//! The local SSH agent keys are signed with: the system's, or the one the user chose.

use std::path::PathBuf;
use std::sync::Mutex;

#[cfg(unix)]
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::agent::AgentIdentity;
use russh::keys::{self, Certificate};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// An agent the user chose over the system's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSocket {
    /// How errors call it, e.g. "1Password".
    pub name: String,
    pub path: PathBuf,
}

static CHOSEN: Mutex<Option<AgentSocket>> = Mutex::new(None);

/// The agent for sign-ins and agent forwarding from now on; `None` is the system's. Windows
/// has one fixed pipe and ignores this.
pub fn set_agent_socket(socket: Option<AgentSocket>) {
    *CHOSEN.lock().unwrap_or_else(|e| e.into_inner()) = socket;
}

#[cfg(unix)]
pub(crate) async fn connect() -> Result<Box<dyn AgentStream + Send + Unpin>, String> {
    let chosen = CHOSEN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(agent) = chosen {
        return Ok(Box::new(connect_chosen(&agent).await?));
    }
    AgentClient::connect_env()
        .await
        .map(AgentClient::into_inner)
        .map_err(|e| format!("{e} (is SSH_AUTH_SOCK set?)"))
}

/// Never falls back to the system's agent: its keys are not the ones the user meant.
#[cfg(unix)]
async fn connect_chosen(agent: &AgentSocket) -> Result<tokio::net::UnixStream, String> {
    let AgentSocket { name, path } = agent;
    if path.as_os_str().is_empty() {
        return Err(format!("{name} has no socket path"));
    }
    tokio::net::UnixStream::connect(path)
        .await
        .map_err(|e| format!("{name} does not answer at {}: {e}", path.display()))
}

#[cfg(windows)]
pub(crate) async fn connect() -> Result<tokio::net::windows::named_pipe::NamedPipeClient, String> {
    // The pipe the Win32-OpenSSH "OpenSSH Authentication Agent" service
    // listens on. Modern Pageant (PuTTY 0.78 and later) can expose it too.
    const OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";
    tokio::net::windows::named_pipe::ClientOptions::new()
        .open(OPENSSH_AGENT_PIPE)
        .map_err(|e| format!("{e} (is the 'OpenSSH Authentication Agent' service running?)"))
}

/// What the agent holds. russh's own request gives up on the whole list at the first key
/// it cannot read, so the answer is read here and such a key is left out.
pub(crate) async fn identities(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> std::io::Result<Vec<AgentIdentity>> {
    const REQUEST_IDENTITIES: [u8; 5] = [0, 0, 0, 1, 11];
    // The most OpenSSH's agent sends.
    const MAX_ANSWER: u32 = 256 * 1024;

    stream.write_all(&REQUEST_IDENTITIES).await?;
    stream.flush().await?;
    let length = stream.read_u32().await?;
    if length > MAX_ANSWER {
        return Err(std::io::Error::other("its answer is too long"));
    }
    let mut answer = vec![0; length as usize];
    stream.read_exact(&mut answer).await?;
    Ok(parse_identities(&answer))
}

fn parse_identities(answer: &[u8]) -> Vec<AgentIdentity> {
    const IDENTITIES_ANSWER: u8 = 12;
    let Some((&IDENTITIES_ANSWER, mut rest)) = answer.split_first() else {
        return Vec::new();
    };
    // The key count, which the entries themselves tell as well.
    rest = rest.get(4..).unwrap_or_default();
    let mut identities = Vec::new();
    while let Some(blob) = take_string(&mut rest) {
        let Some(comment) = take_string(&mut rest) else {
            break;
        };
        let comment = String::from_utf8_lossy(comment).into_owned();
        match parse_identity(blob, comment) {
            Ok(identity) => identities.push(identity),
            Err(e) => tracing::warn!(%e, "an agent key of an unknown kind, left out"),
        }
    }
    identities
}

fn parse_identity(blob: &[u8], comment: String) -> Result<AgentIdentity, keys::Error> {
    let kind = take_string(&mut &blob[..]).unwrap_or_default();
    if kind.ends_with(b"-cert-v01@openssh.com") {
        let certificate = Certificate::from_bytes(blob)?;
        return Ok(AgentIdentity::Certificate {
            certificate,
            comment,
        });
    }
    let key = keys::key::parse_public_key(blob)?;
    Ok(AgentIdentity::PublicKey { key, comment })
}

/// The next length-prefixed string of the SSH wire format.
fn take_string<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = bytes.split_first_chunk::<4>()?;
    let (string, rest) = rest.split_at_checked(u32::from_be_bytes(*length) as usize)?;
    *bytes = rest;
    Some(string)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(bytes: &[u8]) -> Vec<u8> {
        [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
    }

    fn answer(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut answer = vec![12];
        answer.extend((entries.len() as u32).to_be_bytes());
        for (blob, comment) in entries {
            answer.extend([string(blob), string(comment)].concat());
        }
        answer
    }

    #[test]
    fn one_unreadable_key_does_not_hide_the_others() {
        let blob = crate::ssh::ed25519_key().public_key().to_bytes().unwrap();
        let unknown = string(b"ssh-from-the-future");
        let broken_certificate = string(b"ssh-ed25519-cert-v01@openssh.com");
        let entries: &[(&[u8], &[u8])] = &[
            (&unknown, b"a"),
            (b"", b"b"),
            (&broken_certificate, b"c"),
            (&blob, b"not utf-8: \xff"),
            (&blob[..20], b"d"),
            (&blob, b"last"),
        ];
        assert_eq!(parse_identities(&answer(entries)).len(), 2);
    }

    #[test]
    fn an_answer_cut_short_or_of_another_kind_is_no_panic() {
        let blob = crate::ssh::ed25519_key().public_key().to_bytes().unwrap();
        let whole = answer(&[(&blob, b"one"), (&blob, b"two")]);
        for length in 0..whole.len() {
            assert!(parse_identities(&whole[..length]).len() < 2);
        }
        assert_eq!(parse_identities(&whole).len(), 2);
        // SSH_AGENT_FAILURE
        assert!(parse_identities(&[5]).is_empty());
    }

    #[tokio::test]
    async fn the_keys_are_asked_for_and_read_from_the_stream() {
        let (mut client, mut agent) = tokio::io::duplex(1024);
        let blob = crate::ssh::ed25519_key().public_key().to_bytes().unwrap();
        let served = tokio::spawn(async move {
            let mut request = [0; 5];
            agent.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [0, 0, 0, 1, 11]);
            let answer = string(&answer(&[(&blob, b"key")]));
            agent.write_all(&answer).await.unwrap();
        });
        assert_eq!(identities(&mut client).await.unwrap().len(), 1);
        served.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_chosen_agent_that_is_not_there_is_named_in_the_error() {
        let agent = AgentSocket {
            name: "1Password".into(),
            path: "/nonexistent/agent.sock".into(),
        };
        let error = connect_chosen(&agent).await.unwrap_err();
        assert!(error.contains("1Password"), "{error}");
        assert!(error.contains("/nonexistent/agent.sock"), "{error}");
    }
}
