//! The real client against an SSH server that runs commands but has no SFTP.

use super::*;
use crate::ssh::*;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
use russh::ChannelId;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

#[derive(Clone, Copy, PartialEq)]
enum Subsystem {
    Refused,
    /// Accepted, and then there is no such program.
    Missing,
    Works,
}

#[derive(Clone)]
struct Host {
    /// What stands before the command: `sh -c`, or the same inside a container.
    shell: Vec<String>,
    subsystem: Subsystem,
    max_sessions: usize,
    sessions: Arc<AtomicUsize>,
    most_sessions: Arc<AtomicUsize>,
    commands: Arc<AtomicUsize>,
}

fn words(text: &str) -> Vec<String> {
    text.split(' ').map(str::to_string).collect()
}

impl Host {
    fn new(shell: Vec<String>, subsystem: Subsystem) -> Self {
        Self {
            shell,
            subsystem,
            max_sessions: 10,
            sessions: Arc::default(),
            most_sessions: Arc::default(),
            commands: Arc::default(),
        }
    }

    fn local() -> Self {
        Self::new(words("sh -c"), Subsystem::Refused)
    }

    /// Past the client.
    fn sh(&self, script: &str) -> String {
        let output = std::process::Command::new(&self.shell[0])
            .args(&self.shell[1..])
            .arg(script)
            .output()
            .unwrap();
        assert!(output.status.success(), "{script}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    async fn listen(&self) -> (u16, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let key = ed25519_key();
        let fingerprint = fingerprint_text(key.public_key());
        let mut config = server::Config::default();
        config.keys = vec![key];
        let server = Server {
            host: self.clone(),
            stdin: HashMap::new(),
            waiting: HashMap::new(),
            running: HashMap::new(),
        };
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let session = server::run_stream(Arc::new(config), stream, server).await;
            let _ = session.unwrap().await;
        });
        (port, fingerprint)
    }

    async fn connect(&self) -> SshConnection {
        let (port, fingerprint) = self.listen().await;
        let connection = SshConnection::spawn(SshRoute {
            jumps: Vec::new(),
            target: SshHop {
                entry_id: "test".into(),
                label: String::new(),
                host: "127.0.0.1".into(),
                port,
                username: "test".into(),
                credential: AuthCredential::Password(Zeroizing::new("test".into())),
                expected_host_key: Some(fingerprint),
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
                SshConnectionEvent::Connected => return connection,
                SshConnectionEvent::AuthFailed { error, .. } => panic!("{error}"),
                _ => {}
            }
        }
    }

    /// The session below the panes, without the thread of an [`SshConnection`].
    async fn session(&self) -> SftpSession {
        let (port, fingerprint) = self.listen().await;
        let handler = ClientHandler {
            disconnect_tx: None,
            expected_host_key: Some(fingerprint),
            entry_id: "test".into(),
            host: "127.0.0.1".into(),
            port,
            event_tx: async_channel::unbounded().0,
            forward_tx: None,
            is_agent_forwarded: false,
            is_x11_forwarded: false,
            prompt_pending: Arc::default(),
        };
        let config = Arc::new(client_config(false));
        let mut handle = client::connect(config, ("127.0.0.1", port), handler)
            .await
            .unwrap();
        handle.authenticate_password("test", "test").await.unwrap();
        let handle = Rc::new(handle);
        assert!(open_sftp_subsystem(&handle).await.unwrap().is_none());
        super::open(handle).await.unwrap().0
    }
}

struct Server {
    host: Host,
    stdin: HashMap<ChannelId, mpsc::UnboundedSender<Vec<u8>>>,
    waiting: HashMap<ChannelId, (Channel<Msg>, SessionCount)>,
    running: HashMap<ChannelId, tokio::task::AbortHandle>,
}

/// Counts a channel for as long as it lives.
struct SessionCount(Arc<AtomicUsize>);

impl Drop for SessionCount {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    fn run(&mut self, channel: ChannelId, command: &str, session: &Session) {
        let mut child = tokio::process::Command::new(&self.host.shell[0])
            .args(&self.host.shell[1..])
            .arg(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        self.stdin.insert(channel, stdin_tx);
        let mut stdin = child.stdin.take().unwrap();
        tokio::spawn(async move {
            while let Some(data) = stdin_rx.recv().await {
                let _ = stdin.write_all(&data).await;
            }
        });
        let handle = session.handle();
        // Unlike `handle.data`, it waits for the client to read, and one full channel does
        // not hold up the others.
        let (opened, count) = self.waiting.remove(&channel).unwrap();
        let mut to_client = opened.make_writer();
        let running = tokio::spawn(async move {
            let mut stdout = child.stdout.take().unwrap();
            let mut stderr = child.stderr.take().unwrap();
            let output = async {
                let _ = tokio::io::copy(&mut stdout, &mut to_client).await;
            };
            let errors = async {
                let mut text = Vec::new();
                let _ = stderr.read_to_end(&mut text).await;
                let _ = handle.extended_data(channel, 1, text).await;
            };
            tokio::join!(output, errors);
            drop(stdout);
            let code = child.wait().await.unwrap().code().unwrap_or(255);
            let _ = handle.eof(channel).await;
            let _ = handle.exit_status_request(channel, code as u32).await;
            drop(count);
            let _ = handle.close(channel).await;
        });
        self.running.insert(channel, running.abort_handle());
    }
}

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.host.sessions.load(Ordering::SeqCst) < self.host.max_sessions {
            let now = self.host.sessions.fetch_add(1, Ordering::SeqCst) + 1;
            self.host.most_sessions.fetch_max(now, Ordering::SeqCst);
            let count = SessionCount(self.host.sessions.clone());
            self.waiting.insert(channel.id(), (channel, count));
            reply.accept().await;
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.host.subsystem {
            Subsystem::Refused => return session.channel_failure(channel),
            Subsystem::Missing => self.run(channel, "/nonexistent/sftp-server", session),
            Subsystem::Works => {
                let server = "[ -x /usr/libexec/sftp-server ] && exec /usr/libexec/sftp-server; \
                              exec /usr/lib/openssh/sftp-server";
                self.run(channel, server, session);
            }
        }
        session.channel_success(channel)
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.host.commands.fetch_add(1, Ordering::SeqCst);
        let command = std::str::from_utf8(data).unwrap();
        if command.contains(HANG_UP) {
            return Err(russh::Error::Disconnect);
        }
        // As a login script that greets everybody.
        self.run(channel, &format!("echo Welcome; {command}"), session);
        session.channel_success(channel)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _: &mut Session,
    ) -> Result<(), Self::Error> {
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
        self.stdin.remove(&channel);
        self.waiting.remove(&channel);
        if let Some(running) = self.running.remove(&channel) {
            running.abort();
        }
        Ok(())
    }
}

/// Every byte value, and different at every offset.
fn content(len: usize) -> Vec<u8> {
    let mut state = 88_172_645_463_325_252_u64;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn code<T>(result: Result<T, russh_sftp::client::error::Error>) -> StatusCode {
    match result {
        Err(russh_sftp::client::error::Error::Status(status)) => status.status_code,
        Err(error) => panic!("no answer: {error}"),
        Ok(_) => StatusCode::Ok,
    }
}

/// A path that makes the server drop the connection.
const HANG_UP: &str = "/hang-up";

const ODD_NAMES: [&str; 20] = [
    "plain",
    "-rf",
    "a  b",
    "it's",
    "$HOME `id` \"x\"",
    "back\\slash",
    "!bang",
    "привет",
    "кот",
    "код",
    " lead",
    "trail ",
    "a -> b",
    "a",
    "*",
    ".hidden",
    "..double",
    "???",
    "{mark}",
    "#;&|<>()[]",
];

/// Everything the client does with files, in the new folder `root` of the host.
async fn use_files(host: &Host, sftp: &SftpSession, root: &str) {
    sftp.create_dir(root).await.unwrap();
    assert_eq!(code(sftp.create_dir(root).await), StatusCode::Failure);
    assert_eq!(sftp.canonicalize(root).await.unwrap(), root);

    let names = format!("{root}/odd ' names");
    sftp.create_dir(&names).await.unwrap();
    assert!(list_dir(sftp, &names).await.unwrap().is_empty());
    for (index, name) in ODD_NAMES.iter().chain(&["new\nline", "a\nb"]).enumerate() {
        let path = format!("{names}/{name}");
        write_bytes(sftp, &path, &content(index)).await.unwrap();
        assert_eq!(sftp.read(&path).await.unwrap(), content(index), "{name}");
    }
    let quoted = shell_quote(&names);
    host.sh(&format!(
        "cd {quoted}; ln -s plain 'l -> 1'; ln -s /nowhere/я gone; ln -s .. up; mkfifo pipe"
    ));
    let mut listed = list_dir_resolved(sftp, &names).await.unwrap();
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    let mut expected = ODD_NAMES.to_vec();
    expected.extend(["l -> 1", "gone", "up", "pipe"]);
    expected.sort();
    let names_listed: Vec<_> = listed.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names_listed, expected);
    let entry = |name: &str| listed.iter().find(|entry| entry.name == name).unwrap();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    for (index, name) in ODD_NAMES.iter().enumerate() {
        assert_eq!(entry(name).size, index as u64, "{name}");
        assert_eq!(entry(name).kind, EntryKind::File);
        assert!(now.abs_diff(entry(name).mtime.into()) < 600, "{name}");
    }
    assert_eq!(entry("l -> 1").link_target.as_deref(), Some("plain"));
    assert_eq!(entry("gone").link_target.as_deref(), Some("/nowhere/я"));
    assert!(entry("gone").is_link_broken);
    assert!(entry("up").is_link_to_dir);
    assert_eq!(entry("pipe").kind, EntryKind::Other);

    use_open_flags(sftp, root).await;
    refuse_what_openssh_refuses(sftp, root).await;
    move_big_files(sftp, root).await;
}

async fn use_open_flags(sftp: &SftpSession, root: &str) {
    let path = format!("{root}/flags");
    let bytes = content(300_000);
    write_bytes(sftp, &path, &bytes).await.unwrap();

    let mut file = sftp.open(&path).await.unwrap();
    for offset in [299_990, 0, 70_001, 70_011, 5] {
        file.seek(std::io::SeekFrom::Start(offset)).await.unwrap();
        let mut piece = [0; 10];
        file.read_exact(&mut piece).await.unwrap();
        assert_eq!(piece, bytes[offset as usize..][..10], "{offset}");
    }
    file.seek(std::io::SeekFrom::Start(900_000)).await.unwrap();
    assert_eq!(file.read(&mut [0; 10]).await.unwrap(), 0);

    // Without TRUNCATE the rest of the file stays.
    let mut file = sftp.open_with_flags(&path, OpenFlags::WRITE).await.unwrap();
    file.seek(std::io::SeekFrom::Start(100_003)).await.unwrap();
    file.write_all(b"\0middle\xff").await.unwrap();
    file.seek(std::io::SeekFrom::Start(2)).await.unwrap();
    file.write_all(b"start").await.unwrap();
    file.shutdown().await.unwrap();
    let mut changed = bytes.clone();
    changed[100_003..100_011].copy_from_slice(b"\0middle\xff");
    changed[2..7].copy_from_slice(b"start");
    assert!(sftp.read(&path).await.unwrap() == changed);

    let mut attrs = FileAttributes::empty();
    attrs.size = Some(100_001);
    attrs.permissions = Some(0o640);
    sftp.set_metadata(&path, attrs).await.unwrap();
    assert!(sftp.read(&path).await.unwrap() == changed[..100_001]);
    let meta = sftp.metadata(&path).await.unwrap();
    assert_eq!(
        (meta.size, meta.permissions),
        (Some(100_001), Some(0o100640))
    );

    let exclusive = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
    let taken = sftp.open_with_flags(&path, exclusive).await;
    assert_eq!(code(taken), StatusCode::Failure);
    assert_eq!(sftp.metadata(&path).await.unwrap().size, Some(100_001));
    drop(sftp.create(&path).await.unwrap());
    assert_eq!(sftp.metadata(&path).await.unwrap().size, Some(0));

    let mut attrs = FileAttributes::empty();
    attrs.permissions = Some(0o600);
    let private = format!("{root}/private");
    let created = sftp.open_with_flags_and_attributes(&private, exclusive, attrs);
    created.await.unwrap().shutdown().await.unwrap();
    let meta = sftp.metadata(&private).await.unwrap();
    assert_eq!(meta.permissions, Some(0o100600));
}

async fn refuse_what_openssh_refuses(sftp: &SftpSession, root: &str) {
    let [one, two, none] = ["one", "two", "none"].map(|name| format!("{root}/{name}"));
    let folder = format!("{root}/folder");
    sftp.create_dir(&folder).await.unwrap();
    write_bytes(sftp, &one, b"1").await.unwrap();
    write_bytes(sftp, &two, b"2").await.unwrap();
    for taken in [&two, &folder] {
        assert_eq!(code(sftp.rename(&one, taken).await), StatusCode::Failure);
        assert_eq!(code(sftp.rename(&folder, taken).await), StatusCode::Failure);
    }
    assert_eq!(sftp.read(&one).await.unwrap(), b"1");
    assert_eq!(sftp.read(&two).await.unwrap(), b"2");
    assert!(list_dir(sftp, &folder).await.unwrap().is_empty());

    let missing = StatusCode::NoSuchFile;
    assert_eq!(code(sftp.rename(&none, &folder).await), StatusCode::Failure);
    let free = format!("{root}/free");
    assert_eq!(code(sftp.rename(&none, &free).await), missing);
    assert_eq!(code(sftp.open(&none).await), missing);
    let no_create = sftp.open_with_flags(&none, OpenFlags::WRITE).await;
    assert_eq!(code(no_create), missing);
    assert_eq!(code(sftp.metadata(&none).await), missing);
    assert_eq!(code(sftp.symlink_metadata(&none).await), missing);
    assert_eq!(code(sftp.read_dir(&none).await), missing);
    assert_eq!(code(sftp.read_dir(&one).await), missing);
    assert_eq!(code(sftp.remove_file(&none).await), missing);
    assert_eq!(code(sftp.remove_file(&folder).await), StatusCode::Failure);
    let deep = format!("{none}/deep");
    assert_eq!(code(sftp.create(&deep).await), missing);

    sftp.rename(&folder, &free).await.unwrap();
    sftp.rename(&one, format!("{free}/one")).await.unwrap();
    assert_eq!(code(sftp.remove_dir(&free).await), StatusCode::Failure);
    sftp.remove_file(format!("{free}/one")).await.unwrap();
    sftp.remove_dir(&free).await.unwrap();
}

/// Up and down, each stopped once in the middle.
async fn move_big_files(sftp: &SftpSession, root: &str) {
    let dir = tempfile::tempdir().unwrap();
    let (source, target) = (dir.path().join("source"), dir.path().join("target"));
    let bytes = content(PARALLEL_DOWNLOAD_MIN as usize * 2 + 12_345);
    std::fs::write(&source, &bytes).unwrap();
    let remote = format!("{root}/big я");
    // Something to replace, with a mode that must stay.
    write_bytes(sftp, &remote, b"old").await.unwrap();
    let mut attrs = FileAttributes::empty();
    attrs.permissions = Some(0o751);
    sftp.set_metadata(&remote, attrs).await.unwrap();

    let mut checkpoint = TransferCheckpoint::default();
    for is_last in [false, true] {
        let track = TransferTrack::new(1, CancelFlag::default());
        let track = track.with_checkpoint(Some(checkpoint.clone()));
        let sending = upload(sftp, &source, &remote, None, Some(&track));
        let (result, ()) = tokio::join!(sending, pause_halfway(&checkpoint, is_last));
        assert_eq!(result.is_ok(), is_last, "{result:?}");
        if !is_last {
            assert_eq!(sftp.read(&remote).await.unwrap(), b"old");
        }
        checkpoint = checkpoint.detach();
    }
    let meta = sftp.metadata(&remote).await.unwrap();
    assert_eq!(meta.permissions, Some(0o100751));
    assert_eq!(meta.size, Some(bytes.len() as u64));

    let mut checkpoint = TransferCheckpoint::default();
    for is_last in [false, true] {
        let track = TransferTrack::new(1, CancelFlag::default());
        let track = track.with_checkpoint(Some(checkpoint.clone()));
        let fetching = download(sftp, &remote, &target, None, Some(&track));
        let (result, ()) = tokio::join!(fetching, pause_halfway(&checkpoint, is_last));
        assert_eq!(result.is_ok(), is_last, "{result:?}");
        checkpoint = checkpoint.detach();
    }
    assert!(std::fs::read(&target).unwrap() == bytes);

    // More files at once than there are streams.
    let folder = dir.path().join("folder");
    std::fs::create_dir(&folder).unwrap();
    for index in 0..20 {
        let piece = &bytes[index..index * 40_000 + 1];
        std::fs::write(folder.join(format!("file {index}")), piece).unwrap();
    }
    let remote = format!("{root}/copied");
    upload(sftp, &folder, &remote, None, None).await.unwrap();
    let back = dir.path().join("back");
    download(sftp, &remote, &back, None, None).await.unwrap();
    for index in 0..20 {
        let name = format!("file {index}");
        let copy = std::fs::read(back.join(&name)).unwrap();
        assert!(copy == bytes[index..index * 40_000 + 1], "{name}");
    }
}

async fn pause_halfway(checkpoint: &TransferCheckpoint, is_last: bool) {
    if is_last {
        assert!(checkpoint.part().unwrap().done() > 0);
        return;
    }
    while checkpoint.part().is_none_or(|part| part.done() == 0) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    checkpoint.request_pause();
}

async fn wait_for_no_sessions(host: &Host) {
    for _ in 0..200 {
        if host.sessions.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{} channels are open", host.sessions.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread")]
async fn files_work_through_a_local_shell() {
    // The second host has room for one stream only.
    for max_sessions in [10, 3] {
        let host = Host {
            max_sessions,
            ..Host::local()
        };
        let dir = tempfile::tempdir().unwrap();
        // `/var` is a link on macOS.
        let root = dir.path().canonicalize().unwrap().join("root");
        let root = root.to_str().unwrap();
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let sftp = host.session().await;
                use_files(&host, &sftp, root).await;
                refuse_without_rights(&sftp, Path::new(root)).await;
                drop(sftp);
                wait_for_no_sessions(&host).await;
            })
            .await;
        let most = host.most_sessions.load(Ordering::SeqCst);
        assert!(most <= max_sessions.min(MAX_STREAMS + 2), "{most}");
    }
}

async fn refuse_without_rights(sftp: &SftpSession, root: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let set_mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let denied = StatusCode::PermissionDenied;
    let folder = root.join("locked");
    std::fs::create_dir(&folder).unwrap();
    let file = folder.join("file");
    std::fs::write(&file, "kept").unwrap();
    set_mode(&file, 0o444);
    set_mode(&folder, 0o555);
    let path = file.to_str().unwrap();
    assert_eq!(code(sftp.create(path).await), denied);
    assert_eq!(code(sftp.remove_file(path).await), denied);
    let new = folder.join("new");
    assert_eq!(code(sftp.create(new.to_str().unwrap()).await), denied);
    assert_eq!(code(sftp.rename(path, new.to_str().unwrap()).await), denied);
    assert!(write_bytes(sftp, path, b"lost").await.is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"kept");

    // A folder that cannot be read is not an empty one.
    for mode in [0o311, 0o000] {
        set_mode(&folder, mode);
        assert_eq!(code(sftp.read_dir(folder.to_str().unwrap()).await), denied);
    }
    set_mode(&folder, 0o755);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_sftp_is_noticed_at_once() {
    for subsystem in [Subsystem::Refused, Subsystem::Missing] {
        let host = Host::new(words("sh -c"), subsystem);
        let connection = host.connect().await;
        let started = Instant::now();
        let (sftp, home) = connection.open_sftp().await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(home, std::env::current_dir().unwrap().to_str().unwrap());
        assert!(sftp.stat_file(home).await.is_ok());
    }
}

/// An answer would make a transfer give up what it has.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_connection_is_never_an_answer_of_the_server() {
    let host = Host::local();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("file").to_str().unwrap().to_string();
    let local = tokio::task::LocalSet::new();
    let use_it = local.run_until(async {
        let sftp = host.session().await;
        let mut file = sftp.create(&path).await.unwrap();
        file.write_all(b"some").await.unwrap();
        let limit = Duration::from_secs(1);
        let asked = tokio::time::timeout(limit, sftp.metadata(HANG_UP)).await;
        assert!(asked.is_err());
        let closed = tokio::time::timeout(limit, file.shutdown()).await;
        assert!(closed.is_err());
    });
    use_it.await;

    let connection = host.connect().await;
    let (sftp, _) = connection.open_sftp().await.unwrap();
    let asked = sftp.stat_file(HANG_UP.to_string());
    let asked = tokio::time::timeout(Duration::from_secs(5), asked).await;
    let error = asked.expect("it waits for a lost connection").unwrap_err();
    assert!(error.to_string().starts_with("sftp "), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_shell_is_left_alone_when_sftp_works() {
    let host = Host::new(words("sh -c"), Subsystem::Works);
    let servers = "ls /usr/libexec/sftp-server /usr/lib/openssh/sftp-server 2>/dev/null; true";
    if host.sh(servers).is_empty() {
        return;
    }
    let connection = host.connect().await;
    let (sftp, home) = connection.open_sftp().await.unwrap();
    assert!(sftp.stat_file(home).await.is_ok());
    assert_eq!(host.commands.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_without_a_shell_gives_the_first_error() {
    // Says something and ends well, as a router with its own command line may.
    for shell in ["echo", "false"] {
        let host = Host::new(words(shell), Subsystem::Refused);
        let connection = host.connect().await;
        let Err(error) = connection.open_sftp().await else {
            panic!("it opened");
        };
        assert_eq!(
            error.to_string(),
            "failed to initialize SFTP: the server has no SFTP"
        );
    }
}

/// Run by hand, with Docker: busybox and its own `sh`.
#[ignore]
#[tokio::test(flavor = "multi_thread")]
async fn files_work_through_busybox() {
    let image = std::env::var("FLINT_IMAGE").unwrap_or("redis:7-alpine".into());
    let name = format!("flint-shell-files-{}", std::process::id());
    let docker = |arguments: &str| {
        let output = std::process::Command::new("docker")
            .args(arguments.split(' '))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    docker(&format!(
        "run -d --rm --network none --pull never --name {name} --entrypoint sleep {image} 900"
    ));
    let host = Host::new(
        words(&format!("docker exec -i {name} sh -c")),
        Subsystem::Refused,
    );
    let (test_host, local) = (host.clone(), tokio::task::LocalSet::new());
    let used = local
        .run_until(async move {
            let test = tokio::task::spawn_local(async move {
                let sftp = test_host.session().await;
                use_files(&test_host, &sftp, "/tmp/root").await;
                fill_the_disk(&sftp).await;
                measure(&test_host, &sftp).await;
            });
            test.await
        })
        .await;
    docker(&format!("rm -f {name}"));
    used.unwrap();
}

async fn fill_the_disk(sftp: &SftpSession) {
    for len in [10, 3_000_000] {
        let mut file = sftp.create("/dev/full").await.unwrap();
        let result = match file.write_all(&content(len)).await {
            Ok(()) => file.shutdown().await,
            written => written,
        };
        assert!(result.is_err(), "{len}");
    }
}

async fn measure(host: &Host, sftp: &SftpSession) {
    for folder in ["/bin", "/usr/bin", "/etc"] {
        let started = Instant::now();
        let count = list_dir_resolved(sftp, folder).await.unwrap().len();
        eprintln!("{folder}: {count} names in {:?}", started.elapsed());
    }
    host.sh("mkdir /tmp/many; cd /tmp/many; for i in $(seq 1000); do : >фото$i; done");
    let started = Instant::now();
    let count = list_dir(sftp, "/tmp/many").await.unwrap().len();
    eprintln!("not ASCII: {count} names in {:?}", started.elapsed());
    let dir = tempfile::tempdir().unwrap();
    let (source, target) = (dir.path().join("source"), dir.path().join("target"));
    std::fs::write(&source, content(100_000_000)).unwrap();
    let started = Instant::now();
    upload(sftp, &source, "/tmp/speed", None, None)
        .await
        .unwrap();
    eprintln!("100 MB up in {:?}", started.elapsed());
    let started = Instant::now();
    download(sftp, "/tmp/speed", &target, None, None)
        .await
        .unwrap();
    eprintln!("100 MB down in {:?}", started.elapsed());
    assert!(std::fs::read(&source).unwrap() == std::fs::read(&target).unwrap());
}

/// 2026-12-28 20:00 UTC.
const NOW: i64 = 1_798_488_000;

#[test]
fn lines_of_every_ls_are_read() {
    let day = ymd_to_unix(2026, 12, 28) as u32;
    let cases = [
        (
            "-rw-------    1 0        0                3 Dec 28 18:50 a b",
            (0o100600, 0, 3, day + 67_800, "a b"),
        ),
        (
            "-rw-r--r-- 1 1000 0  3 2026-12-28 18:50:42.696607750 +0000  lead",
            (0o100644, 1000, 3, day + 67_842, " lead"),
        ),
        (
            "lrwxrwxrwx    1 0        0               12 2026-12-28 18:50:40 +0000 m -> ??",
            (0o120777, 0, 12, day + 67_840, "m -> ??"),
        ),
        (
            "drwxr-xr-x@ 5 501  20   160 Mar  1  2024 Trail ",
            (0o040755, 501, 160, 1_709_251_200, "Trail "),
        ),
        (
            "drwxrwsrwt+ 5 4294967294 20 5000000000 Jan 31 00:00 x",
            (0o043777, 4_294_967_294, 5_000_000_000, 1_769_817_600, "x"),
        ),
        // Tomorrow by the clock of a host that runs ahead is still this year.
        (
            "-rwSr-Sr-T 1 0 0 0 Dec 29 01:00 x",
            (0o107644, 0, 0, day + 86_400 + 3600, "x"),
        ),
        // The time of the last months of the year before.
        (
            "-rw-r--r-- 1 0 0 0 Dec 30 01:00 x",
            (0o100644, 0, 0, ymd_to_unix(2025, 12, 30) as u32 + 3600, "x"),
        ),
        (
            "crw-rw-rw-    1 0        0           1,   3 Dec 28 00:00 null",
            (0o020666, 0, 0, day, "null"),
        ),
        (
            "brw-rw----  1 0  0  0x3000002 Dec 28 00:00 disk",
            (0o060660, 0, 0, day, "disk"),
        ),
        (
            "prw-r--r-- 1 0 0 0 Dec 28 00:00 p",
            (0o010644, 0, 0, day, "p"),
        ),
        (
            "srw-r--r-- 1 0 0 0 Dec 28 00:00 s",
            (0o140644, 0, 0, day, "s"),
        ),
    ];
    for (line, (mode, uid, size, mtime, name)) in cases {
        let (attrs, text) = parse_ls_line(line, NOW).expect(line);
        assert_eq!(attrs.permissions, Some(mode), "{line}");
        assert_eq!(attrs.uid, Some(uid), "{line}");
        assert_eq!(attrs.size, Some(size), "{line}");
        assert_eq!(attrs.mtime, Some(mtime), "{line}");
        assert_eq!(text, name);
    }
    for line in [
        "",
        "total 20",
        "l",
        "d????????? ? ? ? ?            ? secret",
        "ls: x: Permission denied",
        "-rw-r--r-- 1 0 0 3 Foo 28 18:50 a",
        "-rw-r--r-- 1 0 0 3 Dec 28 18:50",
        "-привет",
    ] {
        assert!(parse_ls_line(line, NOW).is_none(), "{line}");
    }
    // In January "Dec" is the year before.
    let new_year = ymd_to_unix(2027, 1, 2);
    let (attrs, _) = parse_ls_line("-rw-r--r-- 1 0 0 3 Dec 28 00:00 a", new_year).unwrap();
    assert_eq!(attrs.mtime, Some(day));
}

#[test]
fn a_name_never_gets_the_line_of_another() {
    let output = "./a/\n./a -> b/\n./l/\n././\n./../\n./new\nline/\n./кот/\n./b/\n";
    let names = listed_names(output.as_bytes());
    assert_eq!(names, ["a", "a -> b", "l", "кот", "b"]);

    let line = |kind: &str, size: usize, name: &str| {
        format!("{kind}rw-r--r-- 1 0 0 {size} Dec 28 18:50 {name}\n")
    };
    let lines = [
        "total 9\n".to_string(),
        line("-", 1, "a"),
        line("l", 2, "a -> b -> c"),
        line("l", 3, "l -> a"),
        line("-", 4, "??????"),
        // The second half of a name with a line break.
        line("-", 5, "new"),
        line("-", 6, "b"),
        line("-", 7, "b"),
    ]
    .concat();
    let (files, unclear) = match_names(&names, &lines, NOW);
    let sizes: Vec<_> = files
        .iter()
        .map(|file| (file.filename.as_str(), file.attrs.size))
        .collect();
    assert_eq!(sizes, [("a -> b", Some(2)), ("l", Some(3))]);
    assert_eq!(unclear, ["a", "кот", "b"]);
}

#[test]
fn errors_of_the_tools_get_the_status_of_openssh() {
    use StatusCode::*;
    for (text, code) in [
        ("sh: can't open /x: no such file", NoSuchFile),
        ("sh: can't create /a/x: nonexistent directory", NoSuchFile),
        (
            "sh: 1: cannot create /q/x: Directory nonexistent",
            NoSuchFile,
        ),
        ("ls: /etc/passwd/.: Not a directory\n\n", NoSuchFile),
        ("rm: can't remove 'x': Permission denied", PermissionDenied),
        ("chown: x: Operation not permitted", PermissionDenied),
        ("mv: rename Permission denied: x to y: File exists", Failure),
        ("cat: write error: No space left on device", Failure),
        ("sh: can't create x: File name too long", BadMessage),
        ("", Failure),
    ] {
        assert_eq!(error_from(text), code, "{text}");
    }
}
