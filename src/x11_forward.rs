//! X11 forwarding (`ssh -Y`): the server opens an `x11` channel for every program on it that
//! wants a window, and each one is joined to the X server of this computer. The server only
//! ever sees a made-up cookie; the real one is put in here.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use rand::{rngs::OsRng, RngCore as _};
use russh::client::{ChannelOpenHandle, Msg};
use russh::{Channel, ChannelMsg};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::ssh::SshConnectionEvent;

const PROTOCOL: &str = "MIT-MAGIC-COOKIE-1";
const COOKIE_LENGTH: usize = 16;
const FIRST_PORT: u16 = 6000;
/// For a program that opens a channel and says nothing.
const SETUP_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// The X server people install on this system. `None` where the system usually has one.
pub const X_SERVER: Option<&str> = if cfg!(target_os = "macos") {
    Some("XQuartz")
} else if cfg!(windows) {
    Some("VcXsrv")
} else {
    None
};

const REFUSED: &str = "The host refused to show its windows here. Its sshd_config needs \
                       “X11Forwarding yes”, and xauth must be installed on it.";

fn no_server_text() -> String {
    let server = X_SERVER.unwrap_or("an X server");
    format!(
        "A program on the host wants to open a window, but no X server answers on this \
         computer. Install {server} and start it."
    )
}

/// Where the X server of this computer listens, and the file with its cookie.
#[derive(Clone, Debug)]
pub struct LocalDisplay {
    address: Address,
    number: u16,
    screen: u32,
    authority: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Address {
    #[cfg(unix)]
    Unix(PathBuf),
    Tcp(String, u16),
}

impl LocalDisplay {
    pub fn from_env() -> Self {
        let set = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        let authority = set("XAUTHORITY")
            .map(PathBuf::from)
            .or_else(|| Some(dirs::home_dir()?.join(".Xauthority")));
        let display = set("DISPLAY").map(|display| display.to_string_lossy().into_owned());
        Self::new(display.as_deref(), authority)
    }

    pub(crate) fn new(display: Option<&str>, authority: Option<PathBuf>) -> Self {
        let parsed = display.and_then(|text| {
            let parsed = parse_display(text);
            if parsed.is_none() {
                tracing::warn!(text, "cannot read DISPLAY, using the first display");
            }
            parsed
        });
        let (address, number, screen) = parsed.unwrap_or_else(|| (local_address(0), 0, 0));
        Self {
            address,
            number,
            screen,
            authority,
        }
    }

    async fn connect(&self) -> io::Result<(Box<dyn Stream>, Option<IpAddr>)> {
        match &self.address {
            #[cfg(unix)]
            Address::Unix(path) => {
                let stream = tokio::net::UnixStream::connect(path).await?;
                Ok((Box::new(stream), None))
            }
            Address::Tcp(host, port) => {
                let stream = TcpStream::connect((host.as_str(), *port)).await?;
                stream.set_nodelay(true)?;
                let peer = stream.peer_addr()?.ip().to_canonical();
                Ok((Box::new(stream), Some(peer)))
            }
        }
    }

    async fn cookie(&self, peer: Option<IpAddr>) -> Option<Zeroizing<Vec<u8>>> {
        let path = self.authority.as_ref()?;
        let file = tokio::fs::read(path)
            .await
            .inspect_err(|e| tracing::debug!(%e, "no Xauthority file"))
            .ok()?;
        find_cookie(&Zeroizing::new(file), self.number, peer)
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin {}
impl<T: AsyncRead + AsyncWrite + Unpin> Stream for T {}

/// The first display of this computer is `local_address(0)`.
fn local_address(number: u16) -> Address {
    #[cfg(unix)]
    return Address::Unix(format!("/tmp/.X11-unix/X{number}").into());
    #[cfg(not(unix))]
    return Address::Tcp("127.0.0.1".into(), FIRST_PORT.saturating_add(number));
}

/// `:0`, `:0.0`, `unix:0`, `host:0`, or the path of a socket, as XQuartz sets it.
fn parse_display(display: &str) -> Option<(Address, u16, u32)> {
    let (host, numbers) = display.rsplit_once(':')?;
    let (number, screen) = numbers.split_once('.').unwrap_or((numbers, "0"));
    let (number, screen) = (number.parse().ok()?, screen.parse().ok()?);
    let address = match host {
        "" | "unix" => local_address(number),
        // The name of the socket itself ends with the number.
        #[cfg(unix)]
        path if path.starts_with('/') => Address::Unix(format!("{path}:{number}").into()),
        host => Address::Tcp(host.into(), FIRST_PORT.checked_add(number)?),
    };
    Some((address, number, screen))
}

/// The cookie for display `number` in the bytes of an Xauthority file. `peer` is `None` for a
/// Unix socket.
fn find_cookie(mut file: &[u8], number: u16, peer: Option<IpAddr>) -> Option<Zeroizing<Vec<u8>>> {
    const INTERNET: u16 = 0;
    const INTERNET_6: u16 = 6;
    const LOCAL: u16 = 256;
    const WILD: u16 = 65535;

    let number = number.to_string();
    let is_this_computer = peer.is_none_or(|peer| peer.is_loopback());
    let mut found = None;
    while let Some(entry) = take_entry(&mut file) {
        let is_address = match (entry.family, peer) {
            (WILD, _) => true,
            (LOCAL, _) => is_this_computer,
            (INTERNET, Some(IpAddr::V4(peer))) => entry.address == peer.octets(),
            (INTERNET_6, Some(IpAddr::V6(peer))) => entry.address == peer.octets(),
            _ => false,
        };
        let is_number = entry.number.is_empty() || entry.number == number.as_bytes();
        if is_address && is_number && entry.name == PROTOCOL.as_bytes() {
            // shortcut: the host name of a LOCAL entry is not compared and the newest one wins,
            // compare it when a home folder shared by several computers matters.
            found = Some(entry.data);
        }
    }
    found.map(|cookie| Zeroizing::new(cookie.to_vec()))
}

struct AuthorityEntry<'a> {
    family: u16,
    address: &'a [u8],
    number: &'a [u8],
    name: &'a [u8],
    data: &'a [u8],
}

fn take_entry<'a>(file: &mut &'a [u8]) -> Option<AuthorityEntry<'a>> {
    let (family, rest) = file.split_first_chunk()?;
    *file = rest;
    Some(AuthorityEntry {
        family: u16::from_be_bytes(*family),
        address: take_field(file)?,
        number: take_field(file)?,
        name: take_field(file)?,
        data: take_field(file)?,
    })
}

fn take_field<'a>(file: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = file.split_first_chunk()?;
    let (field, rest) = rest.split_at_checked(u16::from_be_bytes(*length).into())?;
    *file = rest;
    Some(field)
}

/// X11 forwarding of one connection. No `Debug`: it holds a cookie.
pub(crate) struct X11Forward {
    display: LocalDisplay,
    /// All the server gets. Only a program that shows it reaches the X server.
    fake_cookie: [u8; COOKIE_LENGTH],
    event_tx: async_channel::Sender<SshConnectionEvent>,
}

impl X11Forward {
    /// `event_tx` must be unbounded.
    pub(crate) fn new(
        display: LocalDisplay,
        event_tx: async_channel::Sender<SshConnectionEvent>,
    ) -> Self {
        let mut fake_cookie = [0; COOKIE_LENGTH];
        OsRng.fill_bytes(&mut fake_cookie);
        Self {
            display,
            fake_cookie,
            event_tx,
        }
    }

    fn report(&self, reason: String) {
        let _ = self
            .event_tx
            .try_send(SshConnectionEvent::X11Failed { reason });
    }

    /// Asks for X11 on a channel whose pty request is not answered yet. A server that refuses
    /// still gives a shell.
    pub(crate) async fn request(&self, channel: &mut Channel<Msg>) {
        let cookie: String = (self.fake_cookie.iter())
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let screen = self.display.screen;
        let asked = channel.request_x11(true, false, PROTOCOL, cookie, screen);
        if let Err(e) = asked.await {
            tracing::warn!(%e, "could not ask for X11 forwarding");
            return;
        }
        match tokio::time::timeout(REPLY_TIMEOUT, second_reply(channel)).await {
            Ok(Some(true)) => tracing::debug!("X11 forwarding is on"),
            Ok(Some(false)) => {
                tracing::warn!("the server refused X11 forwarding");
                self.report(REFUSED.to_string());
            }
            Ok(None) | Err(_) => tracing::warn!("no answer about X11 forwarding"),
        }
    }

    /// Joins a program on the server to the X server here.
    pub(crate) async fn join(&self, channel: Channel<Msg>, reply: ChannelOpenHandle) {
        reply.accept().await;
        // Dropping the stream closes the channel.
        let mut program = channel.into_stream();
        if let Err(e) = self.serve(&mut program).await {
            tracing::warn!(%e, "a forwarded X11 program ended");
        }
    }

    async fn serve(&self, program: &mut (impl AsyncRead + AsyncWrite + Unpin)) -> io::Result<()> {
        let setup = read_setup(program, &self.fake_cookie);
        let head = tokio::time::timeout(SETUP_TIMEOUT, setup).await??;
        let connected = tokio::time::timeout(CONNECT_TIMEOUT, self.display.connect()).await;
        let (mut server, peer) = connected
            .map_err(io::Error::from)
            .and_then(|connected| connected)
            .inspect_err(|_| self.report(no_server_text()))?;
        let cookie = self.display.cookie(peer).await;
        let setup = setup_packet(head, cookie.as_ref().map(|cookie| cookie.as_slice()));
        server.write_all(&setup).await?;
        tokio::io::copy_bidirectional(program, &mut server).await?;
        Ok(())
    }
}

/// Whether the server agreed to the second of two requests; the first is the pty.
async fn second_reply(channel: &mut Channel<Msg>) -> Option<bool> {
    let mut is_second = false;
    loop {
        let is_agreed = match channel.wait().await? {
            ChannelMsg::Success => true,
            ChannelMsg::Failure => false,
            _ => continue,
        };
        if is_second {
            return Some(is_agreed);
        }
        is_second = true;
    }
}

const HEAD_LENGTH: usize = 12;

/// Reads the first packet of an X program, which must show `cookie`. Returns the part before
/// the cookie. Only the lengths of a right cookie are accepted, so nothing else is read.
async fn read_setup(
    program: &mut (impl AsyncRead + Unpin),
    cookie: &[u8; COOKIE_LENGTH],
) -> io::Result<[u8; HEAD_LENGTH]> {
    let refused = |reason| io::Error::new(io::ErrorKind::PermissionDenied, reason);
    let mut head = [0; HEAD_LENGTH];
    program.read_exact(&mut head).await?;
    let length = match head[0] {
        b'B' => u16::from_be_bytes,
        b'l' => u16::from_le_bytes,
        _ => return Err(refused("not an X11 program")),
    };
    let name_length = usize::from(length([head[6], head[7]]));
    let data_length = usize::from(length([head[8], head[9]]));
    if (name_length, data_length) != (PROTOCOL.len(), COOKIE_LENGTH) {
        return Err(refused("an X11 program without the cookie"));
    }
    let mut auth = [0; PROTOCOL.len().next_multiple_of(4) + COOKIE_LENGTH];
    program.read_exact(&mut auth).await?;
    let (name, data) = auth.split_at(PROTOCOL.len().next_multiple_of(4));
    let is_right = name.starts_with(PROTOCOL.as_bytes()) && bool::from(data.ct_eq(&cookie[..]));
    if !is_right {
        return Err(refused("an X11 program with a wrong cookie"));
    }
    Ok(head)
}

/// The first packet for the X server, in the byte order of the program. Without a cookie it
/// has none, as a server without access control expects.
fn setup_packet(head: [u8; HEAD_LENGTH], cookie: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    let name = cookie.map_or(&b""[..], |_| PROTOCOL.as_bytes());
    let cookie = cookie.unwrap_or_default();
    let length = |bytes: &[u8]| match head[0] {
        b'B' => (bytes.len() as u16).to_be_bytes(),
        _ => (bytes.len() as u16).to_le_bytes(),
    };
    let mut packet = Zeroizing::new(Vec::with_capacity(
        HEAD_LENGTH + name.len() + cookie.len() + 6,
    ));
    packet.extend_from_slice(&head[..6]);
    packet.extend_from_slice(&length(name));
    packet.extend_from_slice(&length(cookie));
    packet.extend_from_slice(&head[10..]);
    for field in [name, cookie] {
        packet.extend_from_slice(field);
        let padded = packet.len().next_multiple_of(4);
        packet.resize(padded, 0);
    }
    packet
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn authority_entry(
        family: u16,
        address: &[u8],
        number: &str,
        name: &str,
        data: &[u8],
    ) -> Vec<u8> {
        let mut entry = family.to_be_bytes().to_vec();
        for field in [address, number.as_bytes(), name.as_bytes(), data] {
            entry.extend((field.len() as u16).to_be_bytes());
            entry.extend(field);
        }
        entry
    }

    #[test]
    fn every_form_of_a_display_is_read() {
        let tcp = |host: &str, port| Address::Tcp(host.into(), port);
        for (text, address, number, screen) in [
            (":0", local_address(0), 0, 0),
            (":1.2", local_address(1), 1, 2),
            ("unix:0", local_address(0), 0, 0),
            ("box:0", tcp("box", 6000), 0, 0),
            ("10.0.0.5:11.1", tcp("10.0.0.5", 6011), 11, 1),
        ] {
            assert_eq!(parse_display(text), Some((address, number, screen)));
        }
        for text in ["", "0", "box", ":", ":x", ":0.x", ":70000", "box:60000"] {
            assert_eq!(parse_display(text), None, "{text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_display_can_be_a_socket_and_the_first_one_is_the_default() {
        let socket = "/private/tmp/com.apple.launchd.x/org.xquartz:0";
        for text in [socket, "/private/tmp/com.apple.launchd.x/org.xquartz:0.0"] {
            let expected = (Address::Unix(socket.into()), 0, 0);
            assert_eq!(parse_display(text), Some(expected));
        }
        let first = Address::Unix("/tmp/.X11-unix/X0".into());
        for display in [None, Some("nonsense")] {
            assert_eq!(LocalDisplay::new(display, None).address, first);
        }
    }

    #[test]
    fn the_cookie_of_this_display_is_found() {
        let v4 = [10, 0, 0, 5];
        let file = [
            authority_entry(256, b"mac", "0", "XDM-AUTHORIZATION-1", b"other kind"),
            authority_entry(256, b"old-name", "0", PROTOCOL, b"old"),
            authority_entry(256, b"mac", "0", PROTOCOL, b"local"),
            authority_entry(256, b"mac", "1", PROTOCOL, b"second"),
            authority_entry(0, &v4, "0", PROTOCOL, b"far"),
            authority_entry(6, &[1; 16], "0", PROTOCOL, b"far 6"),
        ]
        .concat();
        let find = |number, peer: Option<IpAddr>| find_cookie(&file, number, peer);
        let is = |cookie: &[u8]| Some(Zeroizing::new(cookie.to_vec()));
        assert_eq!(find(0, None), is(b"local"));
        assert_eq!(find(1, Some([127, 0, 0, 1].into())), is(b"second"));
        assert_eq!(find(0, Some(v4.into())), is(b"far"));
        assert_eq!(find(0, Some([1; 16].into())), is(b"far 6"));
        // The cookie of this computer is not for another one.
        assert_eq!(find(0, Some([10, 0, 0, 6].into())), None);
        assert_eq!(find(2, None), None);

        let any = authority_entry(65535, b"", "", PROTOCOL, b"any");
        assert_eq!(find_cookie(&any, 7, Some(v4.into())), is(b"any"));
    }

    #[test]
    fn a_cut_off_authority_file_gives_its_whole_entries() {
        let first = authority_entry(256, b"mac", "0", PROTOCOL, b"first");
        let second = authority_entry(256, b"mac", "0", PROTOCOL, b"second");
        let file = [first.clone(), second].concat();
        for length in 0..file.len() {
            let expected = (length >= first.len()).then(|| Zeroizing::new(b"first".to_vec()));
            assert_eq!(find_cookie(&file[..length], 0, None), expected, "{length}");
        }
    }

    #[test]
    fn a_setup_without_a_cookie_is_only_its_head() {
        let head = *b"l\0\x0b\0\0\0\x12\0\x10\0\0\0";
        assert_eq!(*setup_packet(head, None), b"l\0\x0b\0\0\0\0\0\0\0\0\0");
    }

    #[tokio::test]
    async fn a_silent_program_is_not_waited_for_forever() {
        let (event_tx, _events) = async_channel::unbounded();
        let forward = X11Forward::new(LocalDisplay::new(None, None), event_tx);
        let (mut program, _other_end) = tokio::io::duplex(64);
        let error = forward.serve(&mut program).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
