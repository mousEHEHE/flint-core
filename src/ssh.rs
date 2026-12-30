use russh::client;
use russh::client::AuthResult;
use russh::keys;
use russh::keys::agent::AgentIdentity;
use russh::keys::ssh_key::Certificate;
use russh::keys::{HashAlg, PublicKey};
use russh::{Channel, ChannelMsg, MethodKind};
use russh_sftp::client::SftpSession;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

use crate::certificate::{user_certificate, CertificateSummary, Validity};
use crate::connection::{is_loopback_bind, ForwardKind, ForwardSpec, ResolvedProxy};
use crate::forward::{ForwardMsg, RunningForward};
use crate::local_time::date_and_minute;
use crate::session_log::SessionLog;
use crate::shell::{run_shell, PreviousScreen, ShellHandle};
use crate::text_encoding::TextEncoding;
use crate::tmux::TmuxStart;
use crate::totp::{prompt_kind, PromptKind, TotpSecret};
use crate::transfer_resume::{PartRecord, SourceStamp, TargetStamp, TransferCheckpoint};
use crate::x11_forward::{LocalDisplay, X11Forward};

mod shell_files;

/// Max directory listings in flight at once for [`SftpHandle::read_dir_batch`].
/// Overlapping them hides per-request latency without flooding the server.
const READDIR_BATCH_CONCURRENCY: usize = 32;

/// Max symlinks resolved at once for one listing. Each link costs a readlink
/// and a stat, so a link-heavy folder (/etc/alternatives) must overlap them.
const LINK_RESOLVE_CONCURRENCY: usize = 32;

/// A dead or filtered host fails after this instead of hanging the SSH thread.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Limit on handshake + auth. The clock pauses while a prompt waits on the user
/// (see [`with_handshake_timeout`]).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Seconds between keepalives on connections opened from now on; 0 turns them off.
static KEEPALIVE_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(20);

/// Keepalive for connections opened from now on; `None` turns it off.
pub fn set_keepalive_interval(interval: Option<Duration>) {
    let secs = interval.map_or(0, |interval| interval.as_secs());
    KEEPALIVE_SECS.store(secs, std::sync::atomic::Ordering::Relaxed);
}

fn keepalive_interval() -> Option<Duration> {
    let secs = KEEPALIVE_SECS.load(std::sync::atomic::Ordering::Relaxed);
    (secs > 0).then(|| Duration::from_secs(secs))
}

const CHANNEL_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Limit on a `tcpip-forward` / `cancel-tcpip-forward` request. Both block the
/// [`run_connection`] select loop, so a server that never answers must not hang it.
const FORWARD_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Limit on opening a `direct-tcpip` channel for -L/-D. It blocks the select loop
/// too (no shell, SFTP or disconnect is served), so a dead target must fail fast.
const FORWARD_OPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// Limit on the answer to the request for SFTP.
const SUBSYSTEM_TIMEOUT: Duration = Duration::from_secs(10);

/// SFTP transfer chunk. russh-sftp caps one READ/WRITE at ~255 KiB and splits
/// larger ones, so this is about one maximal request per loop.
const TRANSFER_CHUNK: usize = 256 * 1024;

/// Minimum interval between [`SftpEvent::TransferProgress`] events for one
/// transfer, so a fast link doesn't flood the UI channel.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// Files in flight at once when a folder is mirrored, in either direction.
/// Round-trips dominate for small files, so overlap is the main speed lever.
const FOLDER_FILE_CONCURRENCY: usize = 16;

/// russh-sftp keeps one READ in flight per handle, so a large single file is
/// read over several handles, each taking its own range.
const PARALLEL_DOWNLOAD_MIN: u64 = 8 * 1024 * 1024;
const PARALLEL_DOWNLOAD_HANDLES: u64 = 8;

/// Full chunks of a folder upload in flight at once. Each chunk must be answered
/// within the 10 s SFTP timeout, counted from queueing, so a slow uplink needs few.
const FOLDER_WRITE_CONCURRENCY: usize = 4;

/// Write slots are counted in pieces of this size, so small files do not take a
/// whole chunk's slot and many of them can be written at once.
const WRITE_SLOT_BYTES: usize = 16 * 1024;

/// Tracked transfers (drag/drop, menu) that run at once on one SFTP channel;
/// the rest wait their turn. They share one link, so more would not be faster.
const TRANSFER_CONCURRENCY: usize = 2;

const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// The end of an upload that may not be on the server yet. russh-sftp 2.4 sends up to 8 writes of at
/// most [`TRANSFER_CHUNK`] before it looks at an answer (2.1 waits for each); twice that is safe for both.
const UNCONFIRMED_UPLOAD: u64 = 16 * TRANSFER_CHUNK as u64;

/// Chunks of one file that may wait between the two servers of a copy. With
/// [`TRANSFER_CHUNK`] pieces that is about 1 MiB per file in flight.
const RELAY_PIPE_CHUNKS: usize = 4;

/// Files of a folder copied between two servers at once. Each holds a pipe of
/// [`RELAY_PIPE_CHUNKS`]; more files than write slots would only fill pipes.
const RELAY_FILE_CONCURRENCY: usize = FOLDER_WRITE_CONCURRENCY;

/// What the user is told when the source side of a copy stops answering.
const SOURCE_LOST: &str = "the connection to the source server was lost";

/// Entry type, richer than `is_dir`. `Folder` always agrees with
/// `FileEntry::is_dir`; `Other` is a device, fifo or socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Folder,
    File,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FileEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: u32,
    /// Unix mode bits. `None` for local listings and servers that omit them.
    pub permissions: Option<u32>,
    pub kind: EntryKind,
    /// Where a symlink points, as the server stores it (may be relative).
    /// Set only by listings made for the panes; `None` if it cannot be read.
    pub link_target: Option<String>,
    /// Symlink to a directory. Kept apart from `is_dir`: delete and transfers read
    /// `is_dir` and must act on the link, never on the folder behind it.
    pub is_link_to_dir: bool,
    /// Symlink whose target cannot be reached. `size` is then the length of the
    /// target path, which means nothing to the user.
    pub is_link_broken: bool,
}

impl FileEntry {
    /// Whether opening the entry navigates into it: a real folder, or a
    /// symlink to one. For navigation and display only, see `is_link_to_dir`.
    pub fn opens_as_folder(&self) -> bool {
        self.is_dir || self.is_link_to_dir
    }
}

pub struct LinkTargetStat {
    pub is_dir: bool,
    pub size: Option<u64>,
    pub mtime: Option<u32>,
}

impl FileEntry {
    /// Record where a symlink points. `stat` is `None` when the target cannot
    /// be reached (broken link, loop, no permission).
    pub fn set_link_target(&mut self, target: Option<String>, stat: Option<LinkTargetStat>) {
        self.link_target = target;
        let Some(stat) = stat else {
            self.is_link_broken = true;
            return;
        };
        self.is_link_to_dir = stat.is_dir;
        if stat.is_dir {
            return;
        }
        // A drag-out copy stops after `size` bytes, so the row needs the target's
        // size, not the link's (the length of the target path).
        if let Some(size) = stat.size {
            self.size = size;
        }
        if let Some(mtime) = stat.mtime {
            self.mtime = mtime;
        }
    }
}

/// Default order of a listing: folders (and links to folders) first, then by name.
pub fn sort_listing(entries: &mut [FileEntry]) {
    entries.sort_by(|a, b| {
        b.opens_as_folder()
            .cmp(&a.opens_as_folder())
            .then_with(|| a.name.cmp(&b.name))
    });
}

/// Split a listing into folders to descend into and paths to remove as files.
/// Symlinks count as files, so the walk never enters a link's target.
fn split_for_delete(dir: &str, entries: Vec<FileEntry>) -> (Vec<String>, Vec<String>) {
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for entry in entries {
        let child = format!("{}/{}", dir.trim_end_matches('/'), entry.name);
        if entry.is_dir {
            dirs.push(child);
        } else {
            files.push(child);
        }
    }
    (dirs, files)
}

pub struct DownloadResult {
    pub mtime: Option<u32>,
}

/// One file to copy locally for an outbound drag (see [`SftpHandle::stage_files`]).
pub struct StageItem {
    pub remote: String,
    /// A temporary path the caller renames into place, so a half-written file
    /// never sits where a drag will look for it.
    pub local: std::path::PathBuf,
    pub size: u64,
}

#[derive(Clone)]
pub enum AuthCredential {
    Password(Zeroizing<String>),
    PrivateKey {
        pem: Zeroizing<String>,
        passphrase: Option<Zeroizing<String>>,
        /// The line of its `*-cert.pub` file, offered before the key alone.
        certificate: Option<String>,
    },
    /// Authenticate with whatever keys the SSH agent holds: the chosen one, else the system's
    /// (OpenSSH agent service on Windows, `SSH_AUTH_SOCK` elsewhere).
    Agent,
}

/// One authenticated machine on the path to a host. Built by the UI from a
/// vault entry, so it carries the id the events flow back with.
#[derive(Clone)]
pub struct SshHop {
    /// Vault entry id as a String, matching `Connection::id`. The UI resolves
    /// display names from it, so prompts name the machine that raised them.
    pub entry_id: String,
    pub label: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub credential: AuthCredential,
    pub expected_host_key: Option<String>,
    /// Makes the code this machine asks for in its second step.
    pub totp: Option<TotpSecret>,
    /// Only the target's counts: a bastion never gets the agent.
    pub forward_agent: bool,
    /// Where windows of programs on this machine open. Only the target's counts, as above.
    pub forward_x11: Option<LocalDisplay>,
    /// Offer this machine the old algorithms too.
    pub is_legacy: bool,
    /// Only the target's counts. `None` is UTF-8.
    pub text_encoding: Option<TextEncoding>,
}

/// Zero or more bastions, then the target. Only the first hop is reached over
/// TCP, so the proxy belongs to the route, not to a hop.
#[derive(Clone)]
pub struct SshRoute {
    pub jumps: Vec<SshHop>,
    pub target: SshHop,
    pub proxy: Option<ResolvedProxy>,
}

impl SshHop {
    fn failed(&self, error: AuthError) -> HopFailure {
        HopFailure {
            entry_id: self.entry_id.clone(),
            error,
        }
    }

    /// Name for messages about this hop. An imported host can carry an empty
    /// label, and "jump host ''" tells the user nothing.
    pub fn display_name(&self) -> &str {
        if self.label.is_empty() {
            &self.host
        } else {
            &self.label
        }
    }
}

impl SshRoute {
    /// Every hop in connect order, target last.
    pub fn hops(&self) -> impl Iterator<Item = &SshHop> {
        self.jumps.iter().chain(std::iter::once(&self.target))
    }

    pub fn hops_mut(&mut self) -> impl Iterator<Item = &mut SshHop> {
        self.jumps
            .iter_mut()
            .chain(std::iter::once(&mut self.target))
    }

    /// Another certificate for the key `pem`, for the next connect over this route.
    pub fn set_certificate(&mut self, pem: &str, new: Option<&str>) {
        for hop in self.hops_mut() {
            match &mut hop.credential {
                AuthCredential::PrivateKey {
                    pem: own,
                    certificate,
                    ..
                } if own.as_str() == pem => *certificate = new.map(str::to_string),
                _ => {}
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("wrong password")]
    WrongPassword,
    #[error("the server rejected this key for user '{0}'")]
    KeyRejected(String),
    /// The user, and the local date and time.
    #[error("the server rejected this key for user '{0}'. Its certificate expired on {1}")]
    CertificateExpired(String, String),
    #[error("the server rejected this key for user '{0}'. Its certificate is valid only from {1}")]
    CertificateNotYetValid(String, String),
    #[error("incorrect passphrase for the private key")]
    WrongPassphrase,
    #[error("invalid private key format: {0}")]
    InvalidPemFormat(String),
    #[error("the private key is encrypted, enter its passphrase")]
    PassphraseRequired,
    #[error("could not connect: {0}")]
    ConnectionFailed(String),
    #[error("host key verification failed")]
    HostKeyRejected,
    #[error("authentication canceled")]
    Canceled,
    #[error("the server rejected the authentication answers")]
    KbdInteractiveRejected,
    #[error(
        "the server refused the sign-in with a one-time code. Check that the clock of this \
         computer is right"
    )]
    CodeRefused,
    #[error("SSH agent unavailable: {0}")]
    AgentUnavailable(String),
    #[error("the SSH agent holds no keys")]
    AgentNoKeys,
    #[error("the server accepted none of the {0} key(s) offered by the SSH agent")]
    AgentKeysRejected(usize),
    #[error("SSH error: {0}")]
    SshProtocol(String),
    /// The bastion has `AllowTcpForwarding no`. Not `ConnectionFailed`: retrying
    /// cannot help, so the reconnect ladder must not swallow the reason.
    #[error("refused to open a tunnel: TCP forwarding is not allowed there")]
    TunnelRefused,
}

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("failed to open channel: {0}")]
    ChannelOpen(String),
    #[error("failed to initialize SFTP: {0}")]
    SftpInit(String),
    #[error("failed to open shell: {0}")]
    ShellOpen(String),
    #[error("connection closed")]
    ConnectionClosed,
}

pub enum SshCmd {
    OpenSftpChannel {
        reply: tokio::sync::oneshot::Sender<Result<(SftpHandle, String), SshError>>,
    },
    OpenShellChannel {
        rows: u16,
        cols: u16,
        previous: Option<PreviousScreen>,
        log: Option<SessionLog>,
        reply: tokio::sync::oneshot::Sender<Result<ShellHandle, SshError>>,
    },
    /// See [`SshConnection::open_tmux_shell`].
    OpenTmuxShell {
        rows: u16,
        cols: u16,
        session: String,
        previous: Option<PreviousScreen>,
        log: Option<SessionLog>,
        reply: tokio::sync::oneshot::Sender<Result<(ShellHandle, TmuxStart), SshError>>,
    },
    OpenExec {
        cmd: String,
        reply: tokio::sync::oneshot::Sender<Result<ExecHandle, SshError>>,
    },
    /// See [`SshConnection::run_script`].
    RunCommand(crate::remote_command::CommandRequest),
    /// See [`SshConnection::open_root_sftp`].
    OpenRootSftp(crate::root_sftp::RootSftpRequest),
    /// No reply channel: the result and every later change arrive as
    /// [`SshConnectionEvent::ForwardChanged`].
    StartForward {
        spec: ForwardSpec,
    },
    StopForward {
        id: String,
    },
    StopX11,
}

/// A one-shot remote command. Yields raw stdout chunks and closes when the
/// command exits; stderr and the exit status are only logged.
pub struct ExecHandle {
    stdout_rx: async_channel::Receiver<Vec<u8>>,
}

impl ExecHandle {
    pub fn subscribe(&self) -> async_channel::Receiver<Vec<u8>> {
        self.stdout_rx.clone()
    }
}

/// Events from the connection thread. Hop events carry the hop's `entry_id`: on a
/// jumped host it is often a bastion that prompts or refuses, not the target.
pub enum SshConnectionEvent {
    Connected,
    AuthFailed {
        entry_id: String,
        error: AuthError,
    },
    Disconnected,
    /// A host key needs a user decision (unknown, or not the stored one). The
    /// handshake waits until `reply` is answered.
    HostKeyPrompt(HostKeyPrompt),
    /// The key was verified silently against `~/.ssh/known_hosts` on first
    /// contact. Sent so the fingerprint can be saved on the vault entry.
    HostKeyTrusted {
        entry_id: String,
        fingerprint: String,
    },
    /// A keyboard-interactive challenge that needs the user (2FA, PAM). Auth
    /// waits until `reply` is answered.
    AuthPrompt(AuthPrompt),
    /// Auth waits for the next one-time code: the last one was used already or runs out.
    WaitingForCode {
        entry_id: String,
        wait: Duration,
    },
    /// A port forward went up, changed its connection count, or stopped. `id`
    /// is the vault row's uuid as a String.
    ForwardChanged {
        id: String,
        state: ForwardState,
    },
    /// Programs on the host cannot open windows here.
    X11Failed {
        reason: String,
    },
}

/// Live state of one port forward. Always the complete state, never a delta,
/// so a listener that missed an event is correct again after the next one.
#[derive(Debug, Clone)]
pub enum ForwardState {
    /// `bound_port` differs from the requested port only when the server was
    /// asked to pick one (`-R` on port 0).
    Bound { bound_port: u16, active: u32 },
    /// `reason: None` = the user stopped it; `Some` = it failed or died.
    Stopped { reason: Option<String> },
}

/// `reply.send(true)` trusts the key; `false` or dropping the sender aborts with
/// [`AuthError::HostKeyRejected`].
pub struct HostKeyPrompt {
    /// Vault entry of the hop presenting the key, not always the target.
    pub entry_id: String,
    /// Key algorithm, e.g. "ssh-ed25519".
    pub key_type: String,
    /// "SHA256:..." fingerprint of the key the server just presented.
    pub fingerprint: String,
    /// Trusted fingerprint from the vault or `~/.ssh/known_hosts`. `Some` means
    /// the key changed: possibly a man-in-the-middle.
    pub stored_fingerprint: Option<String>,
    pub reply: tokio::sync::oneshot::Sender<bool>,
}

pub struct AuthPromptField {
    /// Prompt text from the server, e.g. "Verification code: ".
    pub text: String,
    /// `false` = the answer must not be shown while typed (passwords, OTP).
    pub echo: bool,
}

/// `reply.send(Some(answers))`, one per field in order, continues auth; `None`
/// or dropping the sender cancels with [`AuthError::Canceled`].
pub struct AuthPrompt {
    /// Vault entry of the hop asking, not always the target.
    pub entry_id: String,
    /// Challenge name from the server; often empty.
    pub name: String,
    /// Free-form instructions from the server; often empty.
    pub instructions: String,
    pub fields: Vec<AuthPromptField>,
    pub reply: tokio::sync::oneshot::Sender<Option<Vec<Zeroizing<String>>>>,
}

/// Cancel is not a command: transfers poll this flag between chunks and while
/// waiting for a slot.
pub type CancelFlag = Arc<std::sync::atomic::AtomicBool>;

/// Terminal state of a tracked transfer.
#[derive(Debug, Clone)]
pub enum TransferOutcome {
    /// `skipped_links` counts symlinks a folder transfer left out (links are
    /// never followed, so a loop cannot hang the walk).
    Done {
        skipped_links: usize,
    },
    Canceled,
    Failed(String),
}

/// Marker error a canceled streaming loop bails with, so the worker can tell
/// "user canceled" apart from a real failure.
#[derive(Debug, thiserror::Error)]
#[error("transfer canceled")]
struct TransferCanceled;

/// Found before a stopped transfer goes on; its part file stays for another try.
#[derive(Debug, thiserror::Error)]
#[error(
    "a file with this name has appeared or changed there since the transfer began; rename or move it, then try again"
)]
struct TargetChanged;

/// A piece of a file copied between servers. A channel that closes before `End`
/// means the source is gone, so a cut-off file is never taken for a whole one.
#[derive(Debug)]
pub enum RelayChunk {
    Data(Vec<u8>),
    End,
    Failed(String),
}

pub enum SftpCmd {
    ListDir(String),
    Download {
        remote: String,
        local: std::path::PathBuf,
        id: u64,
        cancel: CancelFlag,
        checkpoint: Option<TransferCheckpoint>,
    },
    Upload {
        local: std::path::PathBuf,
        remote: String,
        id: u64,
        cancel: CancelFlag,
        checkpoint: Option<TransferCheckpoint>,
    },
    /// Remove the part file of a stopped transfer that will not go on.
    DiscardPart(TransferCheckpoint),
    /// See [`SftpHandle::finish_transfers`].
    FinishTransfers(tokio::sync::oneshot::Sender<()>),
    /// Copy `source_path` on the server behind `source` to `remote` here. This
    /// worker pulls the bytes; see [`SftpHandle::relay`].
    Relay {
        source: SftpHandle,
        source_path: String,
        remote: String,
        id: u64,
        cancel: CancelFlag,
    },
    /// Walk `source` here and work out what its copy to `target` on another
    /// server consists of.
    PlanCopy {
        source: String,
        target: String,
        cancel: CancelFlag,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<UploadPlan>>,
    },
    /// Read up to `limit` bytes from the start of `remote`, for a preview.
    ReadHead {
        remote: String,
        limit: usize,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<FileHead>>,
    },
    /// Read `remote` into `chunks`, for the worker of another server to write.
    ReadFile {
        remote: String,
        chunks: async_channel::Sender<RelayChunk>,
        cancel: CancelFlag,
    },
    PrefetchDirs {
        paths: Vec<String>,
    },
    DownloadFile {
        remote: String,
        local: std::path::PathBuf,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<DownloadResult>>,
    },
    /// Fetch a file of known size, skipping the metadata probe and the final
    /// empty read. See [`SftpHandle::stage_file`].
    StageFile {
        remote: String,
        local: std::path::PathBuf,
        size: u64,
        cancel: CancelFlag,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    },
    /// Fetch many known-size files at once, see [`SftpHandle::stage_files`].
    StageFiles {
        items: Vec<StageItem>,
        reply: tokio::sync::oneshot::Sender<Vec<String>>,
    },
    UploadFile {
        local: std::path::PathBuf,
        remote: String,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    },
    /// See [`SftpHandle::write_file`].
    WriteFile {
        remote: String,
        bytes: Vec<u8>,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    },
    StatFile {
        remote: String,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<Option<u32>>>,
    },
    MakeDir {
        path: String,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    },
    /// List many directories concurrently, for about one round-trip in total.
    /// Each result is paired with its path.
    ReadDirBatch {
        paths: Vec<String>,
        reply: tokio::sync::oneshot::Sender<Vec<(String, anyhow::Result<Vec<FileEntry>>)>>,
    },
    RemoveFile {
        path: String,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    },
    RemoveDir {
        path: String,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    },
    Rename {
        from: String,
        to: String,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    },
    /// chmod: sets only the permission bits.
    SetPermissions {
        path: String,
        mode: u32,
        reply: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    },
}

#[derive(Debug)]
pub enum SftpEvent {
    DirListed {
        path: String,
        entries: Vec<FileEntry>,
    },
    DownloadComplete {
        local: std::path::PathBuf,
    },
    UploadComplete {
        remote: String,
    },
    PrefetchComplete {
        path: String,
        entries: Vec<FileEntry>,
    },
    /// `is_background` is set for prefetches, so the UI stays quiet unless the
    /// user is waiting on that path.
    ListFailed {
        path: String,
        error: String,
        is_background: bool,
    },
    /// Throttled. `total` is 0 when unknown; `id` is `None` for untracked
    /// transfers (opening a file). Never the completion signal.
    TransferProgress {
        id: Option<u64>,
        name: String,
        done: u64,
        total: u64,
    },
    /// A tracked transfer waits for a slot (`is_waiting`) or now runs. One that
    /// starts at once sends neither.
    TransferWaiting {
        id: u64,
        is_waiting: bool,
    },
    /// Terminal event for a tracked (`id`-carrying) transfer.
    TransferFinished {
        id: u64,
        name: String,
        outcome: TransferOutcome,
    },
    Error(String),
    Disconnected,
}

/// Throttled progress for one transfer; a folder shares one across its files.
/// A full event channel drops a tick instead of stalling the transfer.
struct TransferReporter<'a> {
    event_tx: &'a async_channel::Sender<SftpEvent>,
    id: Option<u64>,
    name: String,
    total: u64,
    done: std::sync::atomic::AtomicU64,
    created: std::time::Instant,
    /// When the last tick went out, on the clock of [`Self::clock_ms`].
    last_emit_ms: std::sync::atomic::AtomicU64,
}

impl<'a> TransferReporter<'a> {
    fn new(
        event_tx: &'a async_channel::Sender<SftpEvent>,
        id: Option<u64>,
        name: &str,
        total: u64,
    ) -> Self {
        Self {
            event_tx,
            id,
            name: name.to_string(),
            total,
            done: std::sync::atomic::AtomicU64::new(0),
            created: std::time::Instant::now(),
            last_emit_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Ms since creation plus one interval, so the first chunk emits at once and
    /// small files get at least one tick.
    fn clock_ms(&self) -> u64 {
        (self.created.elapsed() + PROGRESS_INTERVAL).as_millis() as u64
    }

    fn add(&self, bytes: u64) {
        use std::sync::atomic::Ordering;

        self.done.fetch_add(bytes, Ordering::Relaxed);
        let now_ms = self.clock_ms();
        let interval_ms = PROGRESS_INTERVAL.as_millis() as u64;
        if now_ms.saturating_sub(self.last_emit_ms.load(Ordering::Relaxed)) < interval_ms {
            return;
        }
        self.last_emit_ms.store(now_ms, Ordering::Relaxed);
        self.emit();
    }

    /// Send the current figures now, whatever the throttle says.
    fn emit(&self) {
        let _ = self.event_tx.try_send(SftpEvent::TransferProgress {
            id: self.id,
            name: self.name.clone(),
            done: self.done.load(std::sync::atomic::Ordering::Relaxed),
            total: self.total,
        });
    }
}

/// Identity + cancel flag for a transfer the UI tracks as a task.
#[derive(Clone)]
struct TransferTrack {
    id: u64,
    cancel: CancelFlag,
    /// Set by a folder upload when one of its files failed, so the files
    /// still in flight stop and clean up after themselves.
    has_failed_sibling: CancelFlag,
    /// Stops the transfer like a cancel, but what has arrived is kept.
    pause: CancelFlag,
    /// Set only for a transfer that can go on later. `None` for the single files of a folder.
    checkpoint: Option<TransferCheckpoint>,
    /// Limits how many files of a folder upload write a chunk at once, see
    /// [`FOLDER_WRITE_CONCURRENCY`]. `None` for a transfer of one file.
    write_slots: Option<Arc<tokio::sync::Semaphore>>,
}

impl TransferTrack {
    fn new(id: u64, cancel: CancelFlag) -> Self {
        Self {
            id,
            cancel,
            has_failed_sibling: CancelFlag::default(),
            pause: CancelFlag::default(),
            checkpoint: None,
            write_slots: None,
        }
    }

    fn with_checkpoint(self, checkpoint: Option<TransferCheckpoint>) -> Self {
        Self {
            pause: checkpoint
                .as_ref()
                .map(|c| c.pause.clone())
                .unwrap_or_default(),
            checkpoint,
            ..self
        }
    }

    /// For a file that is overwritten in place: a pause halfway would leave it broken.
    fn without_pause(&self) -> Self {
        self.clone().with_checkpoint(None)
    }

    /// Shared by the files of one folder upload: follows `track`'s cancel flag
    /// and adds its own for a failed sibling.
    fn for_folder_files(track: Option<&TransferTrack>) -> Self {
        let cancel = track.map(|t| t.cancel.clone()).unwrap_or_default();
        Self {
            write_slots: Some(Arc::new(tokio::sync::Semaphore::new(
                FOLDER_WRITE_CONCURRENCY * TRANSFER_CHUNK / WRITE_SLOT_BYTES,
            ))),
            pause: track.map(|t| t.pause.clone()).unwrap_or_default(),
            ..Self::new(track.map(|t| t.id).unwrap_or(0), cancel)
        }
    }

    fn canceled(&self) -> bool {
        use std::sync::atomic::Ordering;
        self.cancel.load(Ordering::Relaxed)
            || self.has_failed_sibling.load(Ordering::Relaxed)
            || self.pause.load(Ordering::Relaxed)
    }

    /// A cancel wins over a pause.
    fn is_pausing(&self) -> bool {
        use std::sync::atomic::Ordering;
        self.pause.load(Ordering::Relaxed) && !self.cancel.load(Ordering::Relaxed)
    }

    fn note_done(&self, end: u64, offset: u64) {
        if let Some(checkpoint) = &self.checkpoint {
            checkpoint.note_done(end, offset);
        }
    }
}

/// Last path component, for progress labels ("file.zip", not "/srv/file.zip").
fn base_name(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(path)
}

#[derive(Clone)]
pub struct SshConnection {
    pub(crate) cmd_tx: async_channel::Sender<SshCmd>,
    event_rx: async_channel::Receiver<SshConnectionEvent>,
}

impl SshConnection {
    pub fn spawn(route: SshRoute) -> Self {
        let (cmd_tx, cmd_rx) = async_channel::bounded::<SshCmd>(8);
        let (event_tx, event_rx) = async_channel::bounded::<SshConnectionEvent>(8);
        // Weak, so the thread's own copy does not keep the connection open.
        let self_tx = cmd_tx.downgrade();

        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let local = tokio::task::LocalSet::new();
            local.block_on(&rt, run_connection(route, cmd_rx, self_tx, event_tx));
            // An open channel spawns a task when it is dropped, which panics outside the runtime.
            let _inside = rt.enter();
            drop(local);
        });

        Self { cmd_tx, event_rx }
    }

    pub fn subscribe_events(&self) -> async_channel::Receiver<SshConnectionEvent> {
        self.event_rx.clone()
    }

    /// The connection has ended, whatever the reason.
    pub fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed()
    }

    pub async fn open_sftp(&self) -> Result<(SftpHandle, String), SshError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SshCmd::OpenSftpChannel { reply: reply_tx })
            .await
            .map_err(|_| SshError::ConnectionClosed)?;
        reply_rx.await.map_err(|_| SshError::ConnectionClosed)?
    }

    /// `log` records the shell from its first byte.
    pub async fn open_shell(
        &self,
        rows: u16,
        cols: u16,
        log: Option<SessionLog>,
    ) -> Result<ShellHandle, SshError> {
        self.open_shell_after(None, rows, cols, log).await
    }

    /// Like `open_shell`, below the output of the shell it replaces after a reconnect.
    pub async fn open_shell_after(
        &self,
        previous: Option<PreviousScreen>,
        rows: u16,
        cols: u16,
        log: Option<SessionLog>,
    ) -> Result<ShellHandle, SshError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SshCmd::OpenShellChannel {
                rows,
                cols,
                previous,
                log,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SshError::ConnectionClosed)?;
        reply_rx.await.map_err(|_| SshError::ConnectionClosed)?
    }

    /// Like `open_shell`, but in the tmux session with this name, made when it is not there.
    /// A host without a working tmux gives its normal shell, with a line that says so.
    pub async fn open_tmux_shell(
        &self,
        rows: u16,
        cols: u16,
        session: String,
        previous: Option<PreviousScreen>,
        log: Option<SessionLog>,
    ) -> Result<(ShellHandle, TmuxStart), SshError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SshCmd::OpenTmuxShell {
                rows,
                cols,
                session,
                previous,
                log,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SshError::ConnectionClosed)?;
        reply_rx.await.map_err(|_| SshError::ConnectionClosed)?
    }

    pub async fn open_exec(&self, cmd: String) -> Result<ExecHandle, SshError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SshCmd::OpenExec {
                cmd,
                reply: reply_tx,
            })
            .await
            .map_err(|_| SshError::ConnectionClosed)?;
        reply_rx.await.map_err(|_| SshError::ConnectionClosed)?
    }

    // Forwards have no reply channel, so a dead connection can only be logged.

    pub async fn start_forward(&self, spec: ForwardSpec) {
        let id = spec.id.clone();
        if self
            .cmd_tx
            .send(SshCmd::StartForward { spec })
            .await
            .is_err()
        {
            tracing::warn!(id, "cannot start a forward: the connection is closed");
        }
    }

    pub async fn stop_forward(&self, id: String) {
        if self
            .cmd_tx
            .send(SshCmd::StopForward { id: id.clone() })
            .await
            .is_err()
        {
            tracing::warn!(id, "cannot stop a forward: the connection is closed");
        }
    }

    /// Windows that are open stay, no new ones open. A closed connection has nothing to stop.
    pub async fn stop_x11(&self) {
        let _ = self.cmd_tx.send(SshCmd::StopX11).await;
    }
}

#[derive(Clone)]
pub struct SftpHandle {
    cmd_tx: async_channel::Sender<SftpCmd>,
    event_rx: async_channel::Receiver<SftpEvent>,
    /// The SSH connection the channel runs on, for commands like `rm -rf`. A dead one
    /// for files as root: a command there would run as the normal user.
    connection: async_channel::WeakSender<SshCmd>,
}

impl SftpHandle {
    pub fn subscribe(&self) -> async_channel::Receiver<SftpEvent> {
        self.event_rx.clone()
    }

    /// The worker behind it has ended, with its channel or with the connection.
    pub fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed()
    }

    // try_send on the unbounded queue fails only when the connection is gone.

    pub fn list_dir(&self, path: String) {
        if self.cmd_tx.try_send(SftpCmd::ListDir(path)).is_err() {
            tracing::warn!("list_dir dropped: sftp channel closed");
        }
    }

    /// Queue a tracked download. `id` correlates progress/finish events with
    /// the UI task; setting `cancel` aborts between chunks.
    pub fn download(&self, remote: String, local: std::path::PathBuf, id: u64, cancel: CancelFlag) {
        self.queue_download(remote, local, id, cancel, None);
    }

    /// Queue a tracked upload, see [`Self::download`].
    pub fn upload(&self, local: std::path::PathBuf, remote: String, id: u64, cancel: CancelFlag) {
        self.queue_upload(local, remote, id, cancel, None);
    }

    /// Like [`Self::download`], but it can be paused and goes on from what `checkpoint` holds.
    /// A paused transfer is reported as canceled.
    pub fn download_resumable(
        &self,
        remote: String,
        local: std::path::PathBuf,
        id: u64,
        cancel: CancelFlag,
        checkpoint: TransferCheckpoint,
    ) {
        self.queue_download(remote, local, id, cancel, Some(checkpoint));
    }

    /// The twin of [`Self::download_resumable`].
    pub fn upload_resumable(
        &self,
        local: std::path::PathBuf,
        remote: String,
        id: u64,
        cancel: CancelFlag,
        checkpoint: TransferCheckpoint,
    ) {
        self.queue_upload(local, remote, id, cancel, Some(checkpoint));
    }

    /// Remove the part file of a stopped transfer, here or on the server.
    pub fn discard_part(&self, checkpoint: TransferCheckpoint) {
        checkpoint.remove_local_part();
        let _ = self.cmd_tx.try_send(SftpCmd::DiscardPart(checkpoint));
    }

    /// The last command before the connection closes, sent after every transfer was canceled.
    /// Answers once they have ended and what they and `discard_part` remove is gone.
    pub fn finish_transfers(&self) -> tokio::sync::oneshot::Receiver<()> {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let _ = self.cmd_tx.try_send(SftpCmd::FinishTransfers(done_tx));
        done_rx
    }

    fn queue_download(
        &self,
        remote: String,
        local: std::path::PathBuf,
        id: u64,
        cancel: CancelFlag,
        checkpoint: Option<TransferCheckpoint>,
    ) {
        if self
            .cmd_tx
            .try_send(SftpCmd::Download {
                remote,
                local,
                id,
                cancel,
                checkpoint,
            })
            .is_err()
        {
            tracing::warn!("download dropped: sftp channel closed");
        }
    }

    fn queue_upload(
        &self,
        local: std::path::PathBuf,
        remote: String,
        id: u64,
        cancel: CancelFlag,
        checkpoint: Option<TransferCheckpoint>,
    ) {
        if self
            .cmd_tx
            .try_send(SftpCmd::Upload {
                local,
                remote,
                id,
                cancel,
                checkpoint,
            })
            .is_err()
        {
            tracing::warn!("upload dropped: sftp channel closed");
        }
    }

    /// Copy `source_path` from the server behind `source` to `remote` here. The
    /// bytes pass through this machine; progress is reported here, as for an upload.
    pub fn relay(
        &self,
        source: SftpHandle,
        source_path: String,
        remote: String,
        id: u64,
        cancel: CancelFlag,
    ) {
        let cmd = SftpCmd::Relay {
            source,
            source_path,
            remote,
            id,
            cancel,
        };
        if self.cmd_tx.try_send(cmd).is_err() {
            tracing::warn!("copy dropped: sftp channel closed");
        }
    }

    async fn plan_copy(
        &self,
        source: String,
        target: String,
        cancel: CancelFlag,
    ) -> anyhow::Result<UploadPlan> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::PlanCopy {
                source,
                target,
                cancel,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!(SOURCE_LOST))?;
        reply_rx.await.map_err(|_| anyhow::anyhow!(SOURCE_LOST))?
    }

    fn read_file(
        &self,
        remote: String,
        chunks: async_channel::Sender<RelayChunk>,
        cancel: CancelFlag,
    ) -> anyhow::Result<()> {
        self.cmd_tx
            .try_send(SftpCmd::ReadFile {
                remote,
                chunks,
                cancel,
            })
            .map_err(|_| anyhow::anyhow!(SOURCE_LOST))
    }

    pub fn prefetch_dirs(&self, paths: Vec<String>) {
        if self
            .cmd_tx
            .try_send(SftpCmd::PrefetchDirs { paths })
            .is_err()
        {
            tracing::debug!("prefetch dropped: sftp channel closed");
        }
    }

    pub async fn download_file(
        &self,
        remote: String,
        local: std::path::PathBuf,
    ) -> anyhow::Result<DownloadResult> {
        tracing::debug!(target: "flint::file_edit", remote, "queuing file download to cache");
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::DownloadFile {
                remote,
                local,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    /// Fetch `remote` given its size from a listing. This saves four of the five
    /// round trips of [`Self::download_file`], so a drag-out copy lands in time.
    /// A canceled copy stops and removes `local`.
    pub async fn stage_file(
        &self,
        remote: String,
        local: std::path::PathBuf,
        size: u64,
        cancel: CancelFlag,
    ) -> anyhow::Result<()> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::StageFile {
                remote,
                local,
                size,
                cancel,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    /// Fetch known-size files concurrently; returns the remote paths that arrived.
    pub async fn stage_files(&self, items: Vec<StageItem>) -> Vec<String> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if self
            .cmd_tx
            .send(SftpCmd::StageFiles {
                items,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return Vec::new();
        }
        reply_rx.await.unwrap_or_default()
    }

    pub async fn upload_file(
        &self,
        local: std::path::PathBuf,
        remote: String,
    ) -> anyhow::Result<()> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::UploadFile {
                local,
                remote,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    /// Replace `remote` in one step, the way [`Self::upload_file`] does. The path is not logged.
    pub async fn write_file(&self, remote: String, bytes: Vec<u8>) -> anyhow::Result<()> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::WriteFile {
                remote,
                bytes,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    pub async fn stat_file(&self, remote: String) -> anyhow::Result<Option<u32>> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::StatFile {
                remote,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    pub async fn read_head(&self, remote: String, limit: usize) -> anyhow::Result<FileHead> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::ReadHead {
                remote,
                limit,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    pub async fn make_dir(&self, path: String) -> anyhow::Result<()> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::MakeDir {
                path,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    /// List many directories concurrently. Returns one `(path, result)` per input
    /// path, in no particular order.
    pub async fn read_dir_batch(
        &self,
        paths: Vec<String>,
    ) -> anyhow::Result<Vec<(String, anyhow::Result<Vec<FileEntry>>)>> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::ReadDirBatch {
                paths,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))
    }

    pub async fn remove_file(&self, path: String) -> anyhow::Result<()> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::RemoveFile {
                path,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    pub async fn remove_dir(&self, path: String) -> anyhow::Result<()> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::RemoveDir {
                path,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    pub async fn rename(&self, from: String, to: String) -> anyhow::Result<()> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::Rename {
                from,
                to,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    pub async fn set_permissions(&self, path: String, mode: u32) -> anyhow::Result<()> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(SftpCmd::SetPermissions {
                path,
                mode,
                reply: reply_tx,
            })
            .await
            .map_err(|_| anyhow::anyhow!("sftp channel closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow::anyhow!("sftp reply dropped"))?
    }

    /// SFTP rmdir only removes empty directories, so this deletes files first,
    /// then directories bottom-up.
    pub async fn remove_dir_recursive(&self, root: String) -> anyhow::Result<()> {
        if self.remove_dir_by_command(&root).await {
            return Ok(());
        }
        // BFS to collect the tree: files at any depth, dirs per level.
        let mut dirs_by_depth: Vec<Vec<String>> = vec![vec![root]];
        let mut files: Vec<String> = Vec::new();
        loop {
            let frontier = dirs_by_depth
                .last()
                .expect("popped only right before break")
                .clone();
            if frontier.is_empty() {
                dirs_by_depth.pop();
                break;
            }
            let results = self.read_dir_batch(frontier).await?;
            let mut next_level: Vec<String> = Vec::new();
            for (dir, listing) in results {
                let entries = listing.map_err(|e| anyhow::anyhow!("list {dir}: {e}"))?;
                let (child_dirs, child_files) = split_for_delete(&dir, entries);
                next_level.extend(child_dirs);
                files.extend(child_files);
            }
            dirs_by_depth.push(next_level);
        }

        for file in files {
            self.remove_file(file).await?;
        }
        for level in dirs_by_depth.into_iter().rev() {
            for dir in level {
                self.remove_dir(dir).await?;
            }
        }
        Ok(())
    }

    /// `rm -rf` on the server: one round-trip instead of one per file. False when
    /// the server runs no commands or `rm` failed, so the SFTP walk can report why.
    async fn remove_dir_by_command(&self, root: &str) -> bool {
        const DONE: &str = "flint-rm-done";
        let Some(connection) = self.connection.upgrade() else {
            return false;
        };
        let cmd = format!(
            "rm -rf -- {} && echo {DONE}",
            crate::shell::shell_quote(root)
        );
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let sent = connection
            .send(SshCmd::OpenExec {
                cmd,
                reply: reply_tx,
            })
            .await;
        drop(connection);
        if sent.is_err() {
            return false;
        }
        let Ok(Ok(exec)) = reply_rx.await else {
            return false;
        };
        let output = exec.subscribe();
        let mut bytes = Vec::new();
        // The channel closes when the command exits.
        while let Ok(chunk) = output.recv().await {
            bytes.extend_from_slice(&chunk);
        }
        let is_done = String::from_utf8_lossy(&bytes).contains(DONE);
        if !is_done {
            tracing::info!(root, "rm -rf did not finish, deleting over SFTP");
        }
        is_done
    }
}

async fn run_connection(
    route: SshRoute,
    cmd_rx: async_channel::Receiver<SshCmd>,
    self_tx: async_channel::WeakSender<SshCmd>,
    event_tx: async_channel::Sender<SshConnectionEvent>,
) {
    let host = route.target.host.clone();
    let username = route.target.username.clone();

    // Created before the handshake: the russh handler needs the sender to hand
    // over the channels a `-R` forward's inbound connections arrive on.
    let (forward_tx, forward_rx) = async_channel::unbounded::<ForwardMsg>();

    let chain = match connect_chain(&route, &event_tx, &forward_tx).await {
        Ok(chain) => chain,
        Err(failure) => {
            tracing::error!(error = ?failure.error, host, "ssh connection failed");
            let _ = event_tx
                .send(SshConnectionEvent::AuthFailed {
                    entry_id: failure.entry_id,
                    error: failure.error,
                })
                .await;
            return;
        }
    };
    let forward_agent = route.target.forward_agent;
    let display = route.target.forward_x11.clone();
    let encoding = route.target.text_encoding;
    // Credentials must not outlive authentication.
    drop(route);
    let ConnectedChain {
        session: handle,
        disconnect_rx: disc_rx,
        jumps: _jumps,
    } = chain;
    // Shared so a slow direct-tcpip open runs in its own task.
    let handle = std::rc::Rc::new(handle);
    tracing::info!(host, username, "ssh session authenticated");
    let _ = event_tx.send(SshConnectionEvent::Connected).await;

    // Never await the bounded `event_tx` in this loop: a full channel would wedge
    // the connection. A drain task does the blocking send instead.
    let (forward_event_tx, forward_event_rx) = async_channel::unbounded::<SshConnectionEvent>();
    tokio::task::spawn_local({
        let event_tx = event_tx.clone();
        async move {
            while let Ok(event) = forward_event_rx.recv().await {
                if event_tx.send(event).await.is_err() {
                    break;
                }
            }
        }
    });

    let x11 = display.map(|display| X11Forward::new(display, forward_event_tx.clone()));
    let mut x11 = x11.map(std::rc::Rc::new);

    let mut forwards: HashMap<String, RunningForward> = HashMap::new();

    tokio::pin!(disc_rx);
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Ok(cmd) = cmd else { break };
                match cmd {
                    // Opens run in their own tasks so a shell never waits on an SFTP
                    // handshake. Tasks start in arrival order, so the server sees
                    // the channel opens in the order they were asked for.
                    SshCmd::OpenSftpChannel { reply } => {
                        let (handle, self_tx) = (handle.clone(), self_tx.clone());
                        tokio::task::spawn_local(async move {
                            let _ = reply.send(open_sftp_channel(&handle, self_tx).await);
                        });
                    }
                    SshCmd::OpenShellChannel { rows, cols, previous, log, reply } => {
                        let (handle, x11) = (handle.clone(), x11.clone());
                        tokio::task::spawn_local(async move {
                            let shell = open_shell_channel(
                                &handle, rows, cols, forward_agent, x11.as_deref(), previous, log,
                                encoding,
                            )
                            .await;
                            let _ = reply.send(shell);
                        });
                    }
                    SshCmd::OpenTmuxShell { rows, cols, session, previous, log, reply } => {
                        let (handle, x11) = (handle.clone(), x11.clone());
                        tokio::task::spawn_local(async move {
                            let shell = open_tmux_channel(
                                &handle, rows, cols, forward_agent, x11.as_deref(), &session,
                                previous, log, encoding,
                            )
                            .await;
                            let _ = reply.send(shell);
                        });
                    }
                    SshCmd::OpenExec { cmd, reply } => {
                        let handle = handle.clone();
                        tokio::task::spawn_local(async move {
                            let _ = reply.send(open_exec_channel(&handle, cmd).await);
                        });
                    }
                    SshCmd::RunCommand(request) => {
                        tokio::task::spawn_local(crate::remote_command::run(handle.clone(), request));
                    }
                    SshCmd::OpenRootSftp(request) => {
                        tokio::task::spawn_local(crate::root_sftp::run(handle.clone(), request));
                    }
                    SshCmd::StartForward { spec } => {
                        start_forward(
                            &handle, spec, &mut forwards, &forward_tx,
                            &forward_event_tx,
                        )
                        .await;
                    }
                    SshCmd::StopForward { id } => {
                        stop_forward(&handle, &id, &mut forwards, &forward_event_tx).await;
                    }
                    SshCmd::StopX11 => x11 = None,
                }
            }
            msg = forward_rx.recv() => {
                if let Ok(msg) = msg {
                    handle_forward_msg(
                        &handle, msg, &mut forwards, x11.as_ref(), &forward_tx, &forward_event_tx,
                    )
                    .await;
                }
            }
            _ = &mut disc_rx => {
                tracing::info!(host, "ssh session disconnected by remote");
                break;
            }
        }
    }

    let _ = event_tx.send(SshConnectionEvent::Disconnected).await;
}

// Port forwarding: only the `run_connection` loop touches the russh handle;
// `crate::forward` reaches it through `ForwardMsg`.

/// The queue is unbounded, so this never blocks the loop and never drops.
fn emit_forward(
    event_tx: &async_channel::Sender<SshConnectionEvent>,
    id: &str,
    state: ForwardState,
) {
    if event_tx
        .try_send(SshConnectionEvent::ForwardChanged {
            id: id.to_string(),
            state,
        })
        .is_err()
    {
        tracing::warn!(id, "forward event dropped: the connection is shutting down");
    }
}

async fn start_forward(
    handle: &client::Handle<ClientHandler>,
    spec: ForwardSpec,
    forwards: &mut HashMap<String, RunningForward>,
    forward_tx: &async_channel::Sender<ForwardMsg>,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
) {
    if let Some(running) = forwards.get(&spec.id) {
        // Re-answer so a UI that missed the first event catches up.
        emit_forward(
            event_tx,
            &spec.id,
            ForwardState::Bound {
                bound_port: running.bound_port,
                active: running.active,
            },
        );
        return;
    }

    if !is_loopback_bind(&spec.bind_address) {
        tracing::warn!(
            id = %spec.id, address = %spec.bind_address,
            "forward binds a public address: anyone on the network can use it",
        );
    }

    let bound = match spec.kind {
        ForwardKind::Remote => request_remote_forward(handle, &spec)
            .await
            .map(|p| (p, None)),
        _ => bind_local_listener(&spec).await.map(|(p, l)| (p, Some(l))),
    };

    let (bound_port, listener) = match bound {
        Ok(bound) => bound,
        Err(reason) => {
            tracing::warn!(id = %spec.id, route = %spec.route_label(), reason, "forward failed to start");
            emit_forward(
                event_tx,
                &spec.id,
                ForwardState::Stopped {
                    reason: Some(reason),
                },
            );
            return;
        }
    };

    let running = RunningForward::new(spec.clone(), bound_port);
    if let Some(listener) = listener {
        tokio::task::spawn_local(crate::forward::run_listener(
            spec.clone(),
            listener,
            running.stop_signal(),
            forward_tx.clone(),
        ));
    }
    tracing::info!(
        id = %spec.id, kind = spec.kind.display_label(), route = %spec.route_label(),
        bound_port, "forward started",
    );
    forwards.insert(spec.id.clone(), running);
    emit_forward(
        event_tx,
        &spec.id,
        ForwardState::Bound {
            bound_port,
            active: 0,
        },
    );
}

/// Listen locally for a `-L` / `-D` forward.
async fn bind_local_listener(spec: &ForwardSpec) -> Result<(u16, tokio::net::TcpListener), String> {
    let listener = tokio::net::TcpListener::bind((spec.bind_address.as_str(), spec.bind_port))
        .await
        .map_err(|e| {
            format!(
                "could not listen on {}:{}: {e}",
                spec.bind_address, spec.bind_port
            )
        })?;
    let port = listener
        .local_addr()
        .map(|addr| addr.port())
        .unwrap_or(spec.bind_port);
    Ok((port, listener))
}

/// Ask the server to listen on our behalf for a `-R` forward.
async fn request_remote_forward(
    handle: &client::Handle<ClientHandler>,
    spec: &ForwardSpec,
) -> Result<u16, String> {
    let answered = tokio::time::timeout(
        FORWARD_REQUEST_TIMEOUT,
        handle.tcpip_forward(spec.bind_address.clone(), spec.bind_port as u32),
    )
    .await
    .map_err(|_| {
        format!(
            "the server did not answer the listen request within {}s",
            FORWARD_REQUEST_TIMEOUT.as_secs()
        )
    })?;
    let allocated = answered.map_err(|e| match e {
        russh::Error::RequestDenied => {
            "the server refused to listen: check AllowTcpForwarding, and GatewayPorts \
             for a non-loopback address, in its sshd_config"
                .to_string()
        }
        other => other.to_string(),
    })?;
    // russh reports the allocated port only when 0 was requested; otherwise it
    // answers 0 and the port we asked for is the one that is listening.
    Ok(if spec.bind_port == 0 {
        allocated as u16
    } else {
        spec.bind_port
    })
}

/// Take a forward down. Dropping the [`RunningForward`] closes its stop
/// channel, which unwinds the accept loop and every live pump.
async fn stop_forward(
    handle: &client::Handle<ClientHandler>,
    id: &str,
    forwards: &mut HashMap<String, RunningForward>,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
) {
    let Some(running) = forwards.remove(id) else {
        return;
    };
    if running.spec.kind == ForwardKind::Remote {
        let address = running.spec.bind_address.clone();
        let canceled = tokio::time::timeout(
            FORWARD_REQUEST_TIMEOUT,
            handle.cancel_tcpip_forward(address, running.bound_port as u32),
        )
        .await;
        match canceled {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(id, %e, "the server would not cancel the remote forward");
            }
            Err(_) => tracing::warn!(id, "the server never answered the cancel request"),
        }
    }
    tracing::info!(id, route = %running.spec.route_label(), "forward stopped");
    emit_forward(event_tx, id, ForwardState::Stopped { reason: None });
}

/// Everything the forwarding tasks need the russh handle for.
async fn handle_forward_msg(
    handle: &std::rc::Rc<client::Handle<ClientHandler>>,
    msg: ForwardMsg,
    forwards: &mut HashMap<String, RunningForward>,
    x11: Option<&std::rc::Rc<X11Forward>>,
    forward_tx: &async_channel::Sender<ForwardMsg>,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
) {
    match msg {
        ForwardMsg::OpenChannel {
            host,
            port,
            originator,
            reply,
        } => {
            // Off the loop: a filtered target must not freeze the whole connection.
            let handle = handle.clone();
            tokio::task::spawn_local(async move {
                let opened = tokio::time::timeout(
                    FORWARD_OPEN_TIMEOUT,
                    handle.channel_open_direct_tcpip(
                        host,
                        port as u32,
                        originator.ip().to_string(),
                        originator.port() as u32,
                    ),
                )
                .await
                .unwrap_or(Err(russh::Error::ConnectionTimeout));
                let _ = reply.send(opened);
            });
        }
        ForwardMsg::Inbound {
            channel,
            reply,
            connected_address,
            connected_port,
        } => {
            let Some(running) = match_inbound(forwards, &connected_address, connected_port) else {
                tracing::warn!(
                    connected_address,
                    connected_port,
                    "the server opened a forwarded channel for no forward of ours",
                );
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return;
            };
            reply.accept().await;
            tokio::task::spawn_local(crate::forward::pump_inbound(
                running.spec.clone(),
                channel,
                running.stop_signal(),
                forward_tx.clone(),
            ));
        }
        ForwardMsg::ConnectionDelta { forward_id, delta } => {
            let Some(running) = forwards.get_mut(&forward_id) else {
                return;
            };
            running.active = running.active.saturating_add_signed(delta);
            emit_forward(
                event_tx,
                &forward_id,
                ForwardState::Bound {
                    bound_port: running.bound_port,
                    active: running.active,
                },
            );
        }
        ForwardMsg::Agent { channel, reply } => {
            tokio::task::spawn_local(crate::agent_forward::join_to_agent(channel, reply));
        }
        ForwardMsg::X11 { channel, reply } => {
            // Dropping `reply` is the refusal.
            if let Some(x11) = x11.cloned() {
                tokio::task::spawn_local(async move { x11.join(channel, reply).await });
            }
        }
        ForwardMsg::ListenerFailed { forward_id, reason } => {
            if forwards.remove(&forward_id).is_some() {
                emit_forward(
                    event_tx,
                    &forward_id,
                    ForwardState::Stopped {
                        reason: Some(reason),
                    },
                );
            }
        }
    }
}

/// Some servers normalize the echoed address ("localhost" to "127.0.0.1"), so
/// the port is the key and the address only breaks a tie.
fn match_inbound<'a>(
    forwards: &'a HashMap<String, RunningForward>,
    address: &str,
    port: u16,
) -> Option<&'a RunningForward> {
    let on_port = || {
        forwards
            .values()
            .filter(|f| f.spec.kind == ForwardKind::Remote && f.bound_port == port)
    };
    on_port()
        .find(|f| f.spec.bind_address == address)
        .or_else(|| on_port().next())
}

async fn open_sftp_channel(
    handle: &std::rc::Rc<client::Handle<ClientHandler>>,
    connection: async_channel::WeakSender<SshCmd>,
) -> Result<(SftpHandle, String), SshError> {
    let started = match open_sftp_subsystem(handle).await? {
        Some(started) => Some(started),
        None => shell_files::open(handle.clone()).await,
    };
    let (sftp, home_dir) =
        started.ok_or_else(|| SshError::SftpInit("the server has no SFTP".to_string()))?;
    let (sftp_handle, worker) = serve_sftp(sftp, connection);
    // SftpSession may not be Send; this runtime is single-threaded.
    tokio::task::spawn_local(worker);
    Ok((sftp_handle, home_dir))
}

/// `None` when the server refuses SFTP, or has no program for it and closes the channel.
async fn open_sftp_subsystem(
    handle: &client::Handle<ClientHandler>,
) -> Result<Option<(SftpSession, String)>, SshError> {
    use tokio::io::AsyncReadExt as _;

    let open_error = |e: russh::Error| SshError::ChannelOpen(e.to_string());
    let mut channel = handle.channel_open_session().await.map_err(open_error)?;
    let request = channel.request_subsystem(true, "sftp").await;
    request.map_err(open_error)?;
    let is_accepted = tokio::time::timeout(SUBSYSTEM_TIMEOUT, is_request_accepted(&mut channel));
    if !is_accepted
        .await
        .map_err(|_| SshError::SftpInit("Timeout".to_string()))?
    {
        let _ = channel.close().await;
        return Ok(None);
    }
    let (ended_tx, ended_rx) = tokio::sync::oneshot::channel();
    let (reader, writer) = tokio::io::split(channel.into_stream());
    let stream = tokio::io::join(reader.chain(EndSignal(Some(ended_tx))), writer);
    // The SFTP client itself does not see that the stream ended, and would time out.
    tokio::select! {
        started = start_sftp(stream) => started.map(Some),
        Ok(()) = ended_rx => Ok(None),
    }
}

/// The stream of a channel skips the answer to a request, so it is read before that.
async fn is_request_accepted(channel: &mut Channel<client::Msg>) -> bool {
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return true,
            Some(ChannelMsg::Failure | ChannelMsg::Eof | ChannelMsg::Close) | None => return false,
            Some(_) => {}
        }
    }
}

/// Stands behind a stream and tells when it has been read to its end.
struct EndSignal(Option<tokio::sync::oneshot::Sender<()>>);

impl tokio::io::AsyncRead for EndSignal {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(ended) = self.0.take() {
            let _ = ended.send(());
        }
        std::task::Poll::Ready(Ok(()))
    }
}

/// The session on an open stream, and the folder it starts in.
pub(crate) async fn start_sftp(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
) -> Result<(SftpSession, String), SshError> {
    let sftp = SftpSession::new(stream)
        .await
        .map_err(|e| SshError::SftpInit(e.to_string()))?;

    let home_dir = sftp
        .canonicalize(".")
        .await
        .unwrap_or_else(|_| "/".to_string());
    tracing::info!(home_dir, "sftp session opened");
    Ok((sftp, home_dir))
}

/// The handle, and the work behind it, which ends when every handle is dropped.
pub(crate) fn serve_sftp(
    sftp: SftpSession,
    connection: async_channel::WeakSender<SshCmd>,
) -> (SftpHandle, impl std::future::Future<Output = ()>) {
    // Unbounded: a dropped command would lose a transfer. Events stay bounded;
    // progress ticks may be dropped.
    let (sftp_cmd_tx, sftp_cmd_rx) = async_channel::unbounded::<SftpCmd>();
    let (sftp_event_tx, sftp_event_rx) = async_channel::bounded::<SftpEvent>(64);

    let handle = SftpHandle {
        cmd_tx: sftp_cmd_tx,
        event_rx: sftp_event_rx,
        connection,
    };
    (
        handle,
        handle_sftp_commands(sftp, sftp_cmd_rx, sftp_event_tx),
    )
}

/// Everything russh 0.45 offered stays, in its order: a host with several keys must go on
/// showing the one that was saved. New kinds go behind, the post-quantum exchange in front.
/// Group exchange is last, since some old devices answer it with a group russh refuses.
const KEY_EXCHANGES: &[russh::kex::Name] = &[
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::CURVE25519,
    russh::kex::CURVE25519_PRE_RFC_8731,
    russh::kex::DH_G16_SHA512,
    russh::kex::DH_G14_SHA256,
    russh::kex::DH_GEX_SHA256,
    russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
const HOST_KEYS: &[keys::Algorithm] = &[
    keys::Algorithm::Ed25519,
    keys::Algorithm::Ecdsa {
        curve: keys::EcdsaCurve::NistP256,
    },
    keys::Algorithm::Ecdsa {
        curve: keys::EcdsaCurve::NistP521,
    },
    keys::Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
    keys::Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    keys::Algorithm::Ecdsa {
        curve: keys::EcdsaCurve::NistP384,
    },
    keys::Algorithm::Rsa { hash: None },
];
/// russh leaves SHA-1 out by default.
const MACS: &[russh::mac::Name] = &[
    russh::mac::HMAC_SHA512_ETM,
    russh::mac::HMAC_SHA256_ETM,
    russh::mac::HMAC_SHA512,
    russh::mac::HMAC_SHA256,
    russh::mac::HMAC_SHA1_ETM,
    russh::mac::HMAC_SHA1,
];

/// Behind the others, so that a modern one always wins. Only for a host marked as an old server.
const LEGACY_KEY_EXCHANGES: &[russh::kex::Name] = &[
    russh::kex::DH_G14_SHA1,
    russh::kex::DH_GEX_SHA1,
    russh::kex::DH_G1_SHA1,
];
const LEGACY_CIPHERS: &[russh::cipher::Name] = &[
    russh::cipher::AES_256_CBC,
    russh::cipher::AES_192_CBC,
    russh::cipher::AES_128_CBC,
    russh::cipher::TRIPLE_DES_CBC,
];

fn client_config(is_legacy: bool) -> client::Config {
    let mut config = client::Config::default();
    // Keepalive finds a dead link in under 3 min, so a short stall does not kill
    // the session. No inactivity timeout: it would close healthy idle sessions.
    config.keepalive_interval = keepalive_interval();
    config.keepalive_max = 7;
    config.inactivity_timeout = None;
    config.preferred.kex = KEY_EXCHANGES.into();
    config.preferred.key = HOST_KEYS.into();
    config.preferred.mac = MACS.into();
    if is_legacy {
        config.preferred.kex.to_mut().extend(LEGACY_KEY_EXCHANGES);
        config.preferred.cipher.to_mut().extend(LEGACY_CIPHERS);
    }
    // russh asks for 3072 bits, which CentOS 7 and old routers do not have. Below 2048 it takes
    // nothing.
    config.gex = client::GexParams::new(2048, 3072, 8192).expect("sizes in order");
    config
}

/// As OpenSSH sends them. Without IUTF8 the server's line editor (`cat`, `read`, a sudo prompt)
/// deletes one byte of a Cyrillic letter. A server that does not know a mode skips it.
fn pty_modes(encoding: Option<TextEncoding>) -> [(russh::Pty, u32); 2] {
    let is_utf8 = encoding.is_none();
    [
        (russh::Pty::VERASE, 0x7f),
        (russh::Pty::IUTF8, is_utf8.into()),
    ]
}

async fn open_shell_channel(
    handle: &client::Handle<ClientHandler>,
    rows: u16,
    cols: u16,
    forward_agent: bool,
    x11: Option<&X11Forward>,
    previous: Option<PreviousScreen>,
    log: Option<SessionLog>,
    encoding: Option<TextEncoding>,
) -> Result<ShellHandle, SshError> {
    let channel = open_pty_channel(handle, rows, cols, forward_agent, x11, encoding).await?;
    channel
        .request_shell(true)
        .await
        .map_err(|e| SshError::ShellOpen(e.to_string()))?;
    tracing::info!(rows, cols, "shell channel opened");
    let shell = start_shell_worker(channel, rows, cols, Vec::new(), previous, log, encoding);
    Ok(shell)
}

/// A shell in a tmux session, or a normal one when the host does not start tmux. tmux itself
/// speaks only UTF-8, so `encoding` is for the normal one.
async fn open_tmux_channel(
    handle: &client::Handle<ClientHandler>,
    rows: u16,
    cols: u16,
    forward_agent: bool,
    x11: Option<&X11Forward>,
    session: &str,
    previous: Option<PreviousScreen>,
    log: Option<SessionLog>,
    encoding: Option<TextEncoding>,
) -> Result<(ShellHandle, TmuxStart), SshError> {
    let mut channel = open_pty_channel(handle, rows, cols, forward_agent, x11, None).await?;
    let reason = match crate::tmux::start(&mut channel, session).await {
        Ok((start, output)) => {
            tracing::info!(rows, cols, session, ?start, "shell opened in tmux");
            let shell = start_shell_worker(channel, rows, cols, output, previous, log, None);
            return Ok((shell, start));
        }
        Err(reason) => reason,
    };
    tracing::warn!(session, reason, "no tmux session");
    // Gone before the next one opens: a host may allow one session at a time.
    let _ = channel.close().await;
    let closing = async { while channel.wait().await.is_some() {} };
    let _ = tokio::time::timeout(CHANNEL_CLOSE_TIMEOUT, closing).await;

    let channel = open_pty_channel(handle, rows, cols, forward_agent, x11, encoding).await?;
    channel
        .request_shell(true)
        .await
        .map_err(|e| SshError::ShellOpen(e.to_string()))?;
    let note = format!("\x1b[2m{reason}\x1b[0m\r\n").into_bytes();
    let shell = start_shell_worker(channel, rows, cols, note, previous, log, encoding);
    Ok((shell, TmuxStart::PlainShell))
}

async fn open_pty_channel(
    handle: &client::Handle<ClientHandler>,
    rows: u16,
    cols: u16,
    forward_agent: bool,
    x11: Option<&X11Forward>,
    encoding: Option<TextEncoding>,
) -> Result<Channel<client::Msg>, SshError> {
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|e| SshError::ShellOpen(e.to_string()))?;

    // Before the shell starts, so it gets SSH_AUTH_SOCK. A server that refuses
    // still gives a shell, as with `ssh -A`.
    if forward_agent {
        if let Err(e) = channel.agent_forward(false).await {
            tracing::warn!(%e, "could not ask for agent forwarding");
        }
    }

    channel
        .request_pty(
            true,
            "xterm-256color",
            cols as u32,
            rows as u32,
            0,
            0,
            &pty_modes(encoding),
        )
        .await
        .map_err(|e| SshError::ShellOpen(e.to_string()))?;

    if let Some(x11) = x11 {
        x11.request(&mut channel).await;
    }

    Ok(channel)
}

/// `output` came before the worker and is shown first.
fn start_shell_worker(
    channel: Channel<client::Msg>,
    rows: u16,
    cols: u16,
    output: Vec<u8>,
    previous: Option<PreviousScreen>,
    log: Option<SessionLog>,
    encoding: Option<TextEncoding>,
) -> ShellHandle {
    let (cmd_tx, cmd_rx) = async_channel::bounded(64);
    let (event_tx, event_rx) = async_channel::bounded(64);
    let (visible_tx, visible_rx) = tokio::sync::watch::channel(true);
    let signals = Arc::<crate::shell::ShellSignals>::default();

    tokio::task::spawn_local(run_shell(
        crate::shell::ShellLink::Ssh(channel),
        rows,
        cols,
        cmd_rx,
        event_tx,
        visible_rx,
        signals.clone(),
        output,
        previous,
        log,
        encoding,
    ));

    ShellHandle::new(cmd_tx, event_rx, visible_tx, signals)
}

async fn open_exec_channel(
    handle: &client::Handle<ClientHandler>,
    cmd: String,
) -> Result<ExecHandle, SshError> {
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|e| SshError::ChannelOpen(e.to_string()))?;

    channel
        .exec(true, cmd.as_bytes())
        .await
        .map_err(|e| SshError::ChannelOpen(e.to_string()))?;

    tracing::info!("exec channel opened");

    let (stdout_tx, stdout_rx) = async_channel::unbounded::<Vec<u8>>();

    tokio::task::spawn_local(drive_exec_channel(channel, stdout_tx));

    Ok(ExecHandle { stdout_rx })
}

/// Pump one exec channel until the command exits or every receiver is dropped.
async fn drive_exec_channel(
    mut channel: Channel<client::Msg>,
    stdout_tx: async_channel::Sender<Vec<u8>>,
) {
    loop {
        let msg = tokio::select! {
            biased;
            _ = stdout_tx.closed() => {
                // russh does not close a dropped channel, so a timed out command would stay open.
                tracing::debug!("exec handle dropped, closing channel");
                let _ = channel.close().await;
                return;
            }
            msg = channel.wait() => msg,
        };
        let Some(msg) = msg else { return };
        match msg {
            ChannelMsg::Data { data } => {
                // A failed send means the handle is gone; the next turn closes the channel.
                let _ = stdout_tx.send(data.to_vec()).await;
            }
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                tracing::debug!(stderr = %String::from_utf8_lossy(&data), "exec stderr");
            }
            ChannelMsg::ExitStatus { exit_status } => {
                tracing::debug!(exit_status, "exec exited");
            }
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }
}

async fn handle_sftp_commands(
    sftp: SftpSession,
    cmd_rx: async_channel::Receiver<SftpCmd>,
    event_tx: async_channel::Sender<SftpEvent>,
) {
    let sftp = std::rc::Rc::new(sftp);
    let lanes = TransferLanes::new(sftp.clone(), event_tx.clone());
    // Transfers run as their own tasks, so a listing is answered while a big
    // file is still on its way.
    let mut transfers = tokio::task::JoinSet::new();

    while let Ok(cmd) = cmd_rx.recv().await {
        reap_finished_transfers(&mut transfers);
        match cmd {
            SftpCmd::ListDir(path) => {
                let event = match list_dir_resolved(&sftp, &path).await {
                    Ok(entries) => SftpEvent::DirListed { path, entries },
                    Err(e) => {
                        tracing::warn!(?e, path, "list_dir failed");
                        SftpEvent::ListFailed {
                            path,
                            error: e.to_string(),
                            is_background: false,
                        }
                    }
                };
                let _ = event_tx.send(event).await;
            }

            SftpCmd::Download {
                remote,
                local,
                id,
                cancel,
                checkpoint,
            } => {
                let claim = lanes.claim(TransferTarget::Local(local.clone()));
                let track = TransferTrack::new(id, cancel).with_checkpoint(checkpoint);
                transfers.spawn_local(run_tracked_download(
                    lanes.clone(),
                    claim,
                    remote,
                    local,
                    track,
                ));
            }

            SftpCmd::Upload {
                local,
                remote,
                id,
                cancel,
                checkpoint,
            } => {
                let claim = lanes.claim(TransferTarget::Remote(remote.clone()));
                let track = TransferTrack::new(id, cancel).with_checkpoint(checkpoint);
                transfers.spawn_local(run_tracked_upload(
                    lanes.clone(),
                    claim,
                    local,
                    remote,
                    track,
                ));
            }

            // Here and not in a task, so the next listing no longer shows the file.
            SftpCmd::DiscardPart(checkpoint) => discard_part(&sftp, &checkpoint).await,

            SftpCmd::FinishTransfers(done) => {
                while transfers.join_next().await.is_some() {}
                let _ = done.send(());
            }

            SftpCmd::Relay {
                source,
                source_path,
                remote,
                id,
                cancel,
            } => {
                let claim = lanes.claim(TransferTarget::Remote(remote.clone()));
                let track = TransferTrack::new(id, cancel);
                transfers.spawn_local(run_tracked_relay(
                    lanes.clone(),
                    claim,
                    source,
                    source_path,
                    remote,
                    track,
                ));
            }

            // Helpers for another worker's copy take no slot or claim: only the
            // writer queues, so two opposite copies cannot wait on each other.
            SftpCmd::PlanCopy {
                source,
                target,
                cancel,
                reply,
            } => {
                let sftp = sftp.clone();
                transfers.spawn_local(async move {
                    let _ = reply.send(plan_remote_copy(&sftp, &source, &target, &cancel).await);
                });
            }

            SftpCmd::ReadHead {
                remote,
                limit,
                reply,
            } => {
                let sftp = sftp.clone();
                transfers.spawn_local(async move {
                    let result = read_head(&sftp, &remote, limit, &reply).await;
                    let _ = reply.send(result);
                });
            }

            SftpCmd::ReadFile {
                remote,
                chunks,
                cancel,
            } => {
                let sftp = sftp.clone();
                transfers.spawn_local(async move {
                    read_file_into(&sftp, &remote, &chunks, &cancel).await;
                });
            }

            SftpCmd::DownloadFile {
                remote,
                local,
                reply,
            } => {
                let claim = lanes.claim(TransferTarget::Local(local.clone()));
                let lanes = lanes.clone();
                transfers.spawn_local(async move {
                    claim.wait_for_turn().await;
                    let result =
                        download_with_mtime(&lanes.sftp, &remote, &local, Some(&lanes.event_tx))
                            .await;
                    drop(claim);
                    let _ = reply.send(result);
                });
            }

            // Its own task, so a big click or drag copy does not hold up the
            // next command, and a canceled one goes away with its part file.
            SftpCmd::StageFile {
                remote,
                local,
                size,
                cancel,
                reply,
            } => {
                let sftp = sftp.clone();
                transfers.spawn_local(async move {
                    let result = stage_file(&sftp, &remote, &local, size, Some(&cancel)).await;
                    if result.is_err() {
                        let _ = tokio::fs::remove_file(&local).await;
                    }
                    let _ = reply.send(result);
                });
            }

            SftpCmd::StageFiles { items, reply } => {
                let _ = reply.send(stage_files_concurrent(&sftp, items).await);
            }

            SftpCmd::UploadFile {
                local,
                remote,
                reply,
            } => {
                let claim = lanes.claim(TransferTarget::Remote(remote.clone()));
                let lanes = lanes.clone();
                transfers.spawn_local(async move {
                    claim.wait_for_turn().await;
                    let result =
                        upload(&lanes.sftp, &local, &remote, Some(&lanes.event_tx), None).await;
                    drop(claim);
                    let _ = reply.send(result.map(|_skipped_links| ()));
                });
            }

            SftpCmd::WriteFile {
                remote,
                bytes,
                reply,
            } => {
                use tracing::instrument::WithSubscriber as _;
                let claim = lanes.claim(TransferTarget::Remote(remote.clone()));
                let lanes = lanes.clone();
                transfers.spawn_local(async move {
                    claim.wait_for_turn().await;
                    let result = write_bytes(&lanes.sftp, &remote, &bytes)
                        .with_subscriber(tracing::subscriber::NoSubscriber::default())
                        .await;
                    drop(claim);
                    let _ = reply.send(result);
                });
            }

            SftpCmd::StatFile { remote, reply } => {
                let result = sftp
                    .metadata(remote)
                    .await
                    .map(|a| a.mtime)
                    .map_err(|e| anyhow::anyhow!("{e}"));
                let _ = reply.send(result);
            }

            SftpCmd::MakeDir { path, reply } => {
                let result = sftp
                    .create_dir(path)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"));
                let _ = reply.send(result);
            }

            SftpCmd::ReadDirBatch { paths, reply } => {
                use futures::stream::StreamExt;

                // A shared reference is Copy, so each future gets its own.
                let sftp_ref = &sftp;
                let results: Vec<(String, anyhow::Result<Vec<FileEntry>>)> =
                    futures::stream::iter(paths.into_iter().map(|path| async move {
                        let result = list_dir(sftp_ref, &path).await;
                        (path, result)
                    }))
                    .buffer_unordered(READDIR_BATCH_CONCURRENCY)
                    .collect()
                    .await;
                let _ = reply.send(results);
            }

            SftpCmd::RemoveFile { path, reply } => {
                let result = sftp
                    .remove_file(path)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"));
                let _ = reply.send(result);
            }

            SftpCmd::RemoveDir { path, reply } => {
                let result = sftp
                    .remove_dir(path)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"));
                let _ = reply.send(result);
            }

            SftpCmd::Rename { from, to, reply } => {
                let result = sftp
                    .rename(from, to)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"));
                let _ = reply.send(result);
            }

            SftpCmd::SetPermissions { path, mode, reply } => {
                // Only the permission bits: any other `Some` field would be
                // written too (size=Some(0) truncates the file).
                let mut attrs = russh_sftp::protocol::FileAttributes::empty();
                attrs.permissions = Some(mode);
                let result = sftp
                    .set_metadata(path, attrs)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"));
                let _ = reply.send(result);
            }

            SftpCmd::PrefetchDirs { paths } => {
                use futures::stream::StreamExt;

                // Shared references are Copy, so each future gets its own.
                let sftp_ref = &sftp;
                let event_tx = &event_tx;
                // Each folder is sent as soon as it is listed: the user may be
                // waiting on it while a big one in the same batch still loads.
                futures::stream::iter(paths.into_iter().map(|path| async move {
                    let result = list_dir_resolved(sftp_ref, &path).await;
                    (path, result)
                }))
                .buffer_unordered(READDIR_BATCH_CONCURRENCY)
                .for_each(|(path, result)| async move {
                    let event = match result {
                        Ok(entries) => {
                            tracing::debug!(
                                target: "flint::prefetch",
                                "prefetched {}: {} entries",
                                path, entries.len()
                            );
                            SftpEvent::PrefetchComplete { path, entries }
                        }
                        Err(e) => {
                            tracing::debug!(
                                target: "flint::prefetch",
                                "prefetch failed for {}: {}",
                                path, e
                            );
                            SftpEvent::ListFailed {
                                path,
                                error: e.to_string(),
                                is_background: true,
                            }
                        }
                    };
                    let _ = event_tx.send(event).await;
                })
                .await;
            }
        }
    }

    // A transfer already asked for still runs to its end.
    while let Some(joined) = transfers.join_next().await {
        log_transfer_task_end(joined);
    }
    let _ = event_tx.send(SftpEvent::Disconnected).await;
}

fn reap_finished_transfers(transfers: &mut tokio::task::JoinSet<()>) {
    while let Some(joined) = transfers.try_join_next() {
        log_transfer_task_end(joined);
    }
}

fn log_transfer_task_end(joined: Result<(), tokio::task::JoinError>) {
    if let Err(e) = joined {
        tracing::error!(%e, "a transfer task stopped without finishing");
    }
}

/// The place a transfer writes to.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) enum TransferTarget {
    Local(std::path::PathBuf),
    Remote(String),
}

impl TransferTarget {
    pub(crate) fn is_part_file(&self) -> bool {
        match self {
            Self::Local(path) => path.to_string_lossy().ends_with(PART_SUFFIX),
            Self::Remote(path) => path.ends_with(PART_SUFFIX),
        }
    }

    /// True when the two write the same path, or one writes inside a folder
    /// the other writes.
    fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Local(a), Self::Local(b)) => {
                let (a, b) = (fold_local_case(a), fold_local_case(b));
                a.starts_with(&b) || b.starts_with(&a)
            }
            (Self::Remote(a), Self::Remote(b)) => {
                is_remote_path_inside(a, b) || is_remote_path_inside(b, a)
            }
            _ => false,
        }
    }
}

/// macOS and Windows treat `A.txt` and `a.txt` as one file. Folding case
/// everywhere only costs a wait.
fn fold_local_case(path: &std::path::Path) -> std::path::PathBuf {
    std::path::PathBuf::from(path.to_string_lossy().to_lowercase())
}

/// The usual default on macOS and Windows; a case-sensitive volume there only loses a twin.
fn is_local_case_insensitive() -> bool {
    cfg!(any(target_os = "macos", target_os = "ios", windows))
}

/// True when `path` is `folder` or lies under it.
fn is_remote_path_inside(path: &str, folder: &str) -> bool {
    let path = path.trim_end_matches('/');
    let folder = folder.trim_end_matches('/');
    match path.strip_prefix(folder) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// Targets of running and waiting transfers, oldest first. Two transfers to one
/// place would share a temporary file, so the later one waits.
#[derive(Default)]
struct TargetQueue {
    next_ticket: u64,
    claims: Vec<(u64, TransferTarget)>,
}

impl TargetQueue {
    fn push(&mut self, target: TransferTarget) -> u64 {
        let ticket = self.next_ticket;
        self.next_ticket += 1;
        self.claims.push((ticket, target));
        ticket
    }

    /// True while an older transfer writes to the place `ticket` writes to.
    fn is_blocked(&self, ticket: u64) -> bool {
        let Some((_, target)) = self.claims.iter().find(|(t, _)| *t == ticket) else {
            return false;
        };
        self.claims
            .iter()
            .any(|(other, other_target)| *other < ticket && other_target.overlaps(target))
    }

    fn remove(&mut self, ticket: u64) {
        self.claims.retain(|(t, _)| *t != ticket);
    }
}

/// What the transfer tasks of one SFTP worker share.
#[derive(Clone)]
struct TransferLanes {
    sftp: std::rc::Rc<SftpSession>,
    event_tx: async_channel::Sender<SftpEvent>,
    /// One permit per tracked transfer that runs.
    permits: std::rc::Rc<tokio::sync::Semaphore>,
    targets: std::rc::Rc<std::cell::RefCell<TargetQueue>>,
    target_freed: std::rc::Rc<tokio::sync::Notify>,
}

impl TransferLanes {
    fn new(sftp: std::rc::Rc<SftpSession>, event_tx: async_channel::Sender<SftpEvent>) -> Self {
        Self {
            sftp,
            event_tx,
            permits: std::rc::Rc::new(tokio::sync::Semaphore::new(TRANSFER_CONCURRENCY)),
            targets: Default::default(),
            target_freed: Default::default(),
        }
    }

    /// Take a place in the queue for `target`. Call it when the command
    /// arrives, not inside the task, so the order is the order of the commands.
    fn claim(&self, target: TransferTarget) -> TargetClaim {
        let ticket = self.targets.borrow_mut().push(target);
        TargetClaim {
            ticket,
            targets: self.targets.clone(),
            target_freed: self.target_freed.clone(),
        }
    }
}

/// Wait until no older transfer writes to the same place and a slot is free.
/// `None` if the user canceled meanwhile.
async fn wait_for_transfer_slot<'a>(
    permits: &'a tokio::sync::Semaphore,
    event_tx: &async_channel::Sender<SftpEvent>,
    claim: &TargetClaim,
    track: &TransferTrack,
) -> Option<tokio::sync::SemaphorePermit<'a>> {
    if !claim.is_blocked() {
        if let Ok(permit) = permits.try_acquire() {
            return Some(permit);
        }
    }
    let _ = event_tx
        .send(SftpEvent::TransferWaiting {
            id: track.id,
            is_waiting: true,
        })
        .await;

    let turn = async {
        claim.wait_for_turn().await;
        permits.acquire().await
    };
    tokio::pin!(turn);
    // Cancel is a plain flag that wakes nobody, so look at it now and then.
    let permit = loop {
        tokio::select! {
            permit = &mut turn => break permit,
            _ = tokio::time::sleep(CANCEL_POLL_INTERVAL) => {
                if track.canceled() {
                    return None;
                }
            }
        }
    };
    if track.canceled() {
        return None;
    }
    let _ = event_tx
        .send(SftpEvent::TransferWaiting {
            id: track.id,
            is_waiting: false,
        })
        .await;
    Some(permit.expect("the transfer semaphore is never closed"))
}

/// A place in the [`TargetQueue`]. Dropping it lets the next transfer to that
/// target go.
struct TargetClaim {
    ticket: u64,
    targets: std::rc::Rc<std::cell::RefCell<TargetQueue>>,
    target_freed: std::rc::Rc<tokio::sync::Notify>,
}

impl TargetClaim {
    fn is_blocked(&self) -> bool {
        self.targets.borrow().is_blocked(self.ticket)
    }

    async fn wait_for_turn(&self) {
        // Nothing else runs between the check and the first poll of
        // `notified` (one thread, no await in between), so no wakeup is lost.
        while self.is_blocked() {
            self.target_freed.notified().await;
        }
    }
}

impl Drop for TargetClaim {
    fn drop(&mut self) {
        self.targets.borrow_mut().remove(self.ticket);
        self.target_freed.notify_waiters();
    }
}

/// `what` and `path` only name the transfer in the log.
fn transfer_outcome(result: anyhow::Result<usize>, what: &str, path: &str) -> TransferOutcome {
    match result {
        Ok(skipped_links) => TransferOutcome::Done { skipped_links },
        // No cleanup: a file is renamed into place only when whole, and a folder
        // keeps the files that finished (deleting is riskier than leaving them).
        Err(e) if e.is::<TransferCanceled>() => {
            tracing::info!(path, "{what} canceled");
            TransferOutcome::Canceled
        }
        Err(e) => {
            tracing::warn!(?e, path, "{what} failed");
            TransferOutcome::Failed(e.to_string())
        }
    }
}

/// `on_done` is the event that makes the pane reload.
async fn report_tracked_transfer(
    event_tx: &async_channel::Sender<SftpEvent>,
    id: u64,
    name: String,
    outcome: TransferOutcome,
    on_done: SftpEvent,
) {
    let follow_up = match &outcome {
        TransferOutcome::Done { .. } => Some(on_done),
        TransferOutcome::Canceled => None,
        TransferOutcome::Failed(error) => Some(SftpEvent::Error(error.clone())),
    };
    let _ = event_tx
        .send(SftpEvent::TransferFinished { id, name, outcome })
        .await;
    if let Some(event) = follow_up {
        let _ = event_tx.send(event).await;
    }
}

/// Keep the part file of a stopped transfer only after a pause or a lost connection, or when another
/// file is in the way.
async fn settle_part(sftp: &SftpSession, track: &TransferTrack, result: &anyhow::Result<usize>) {
    let (Some(checkpoint), Err(error)) = (&track.checkpoint, result) else {
        return;
    };
    let is_kept = if error.is::<TransferCanceled>() {
        track.is_pausing()
    } else {
        error.is::<TargetChanged>() || is_link_lost(sftp, error).await
    };
    if !is_kept {
        discard_part(sftp, checkpoint).await;
    }
}

/// Requests time out before the connection itself is given up.
async fn is_link_lost(sftp: &SftpSession, error: &anyhow::Error) -> bool {
    error.to_string().ends_with("Timeout")
        || matches!(sftp.canonicalize(".").await, Err(e) if !is_server_answer(&e))
}

/// The server refused, as opposed to no answer at all.
fn is_server_answer(error: &russh_sftp::client::error::Error) -> bool {
    matches!(error, russh_sftp::client::error::Error::Status(_))
}

async fn discard_part(sftp: &SftpSession, checkpoint: &TransferCheckpoint) {
    checkpoint.remove_local_part();
    if let Some(TransferTarget::Remote(part)) = checkpoint.take_part().map(|record| record.part) {
        if let Err(e) = sftp.remove_file(part.as_str()).await {
            tracing::warn!(%e, part, "could not remove the part file");
        }
    }
}

async fn run_tracked_download(
    lanes: TransferLanes,
    claim: TargetClaim,
    remote: String,
    local: std::path::PathBuf,
    track: TransferTrack,
) {
    let result = match wait_for_transfer_slot(&lanes.permits, &lanes.event_tx, &claim, &track).await
    {
        Some(_permit) => {
            download(
                &lanes.sftp,
                &remote,
                &local,
                Some(&lanes.event_tx),
                Some(&track),
            )
            .await
        }
        None => Err(anyhow::Error::new(TransferCanceled)),
    };
    settle_part(&lanes.sftp, &track, &result).await;
    // Free the target before the events: a full event queue must not hold up
    // the next transfer.
    drop(claim);
    let outcome = transfer_outcome(result, "download", &remote);
    let name = base_name(&remote).to_string();
    let on_done = SftpEvent::DownloadComplete { local };
    report_tracked_transfer(&lanes.event_tx, track.id, name, outcome, on_done).await;
}

async fn run_tracked_upload(
    lanes: TransferLanes,
    claim: TargetClaim,
    local: std::path::PathBuf,
    remote: String,
    track: TransferTrack,
) {
    let result = match wait_for_transfer_slot(&lanes.permits, &lanes.event_tx, &claim, &track).await
    {
        Some(_permit) => {
            upload(
                &lanes.sftp,
                &local,
                &remote,
                Some(&lanes.event_tx),
                Some(&track),
            )
            .await
        }
        None => Err(anyhow::Error::new(TransferCanceled)),
    };
    settle_part(&lanes.sftp, &track, &result).await;
    drop(claim);
    let outcome = transfer_outcome(result, "upload", &remote);
    let name = base_name(&remote).to_string();
    let on_done = SftpEvent::UploadComplete { remote };
    report_tracked_transfer(&lanes.event_tx, track.id, name, outcome, on_done).await;
}

async fn run_tracked_relay(
    lanes: TransferLanes,
    claim: TargetClaim,
    source: SftpHandle,
    source_path: String,
    remote: String,
    track: TransferTrack,
) {
    let result = match wait_for_transfer_slot(&lanes.permits, &lanes.event_tx, &claim, &track).await
    {
        Some(_permit) => {
            relay(
                &lanes.sftp,
                &source,
                source_path,
                &remote,
                &lanes.event_tx,
                &track,
            )
            .await
        }
        None => Err(anyhow::Error::new(TransferCanceled)),
    };
    drop(claim);
    let outcome = transfer_outcome(result, "copy", &remote);
    let name = base_name(&remote).to_string();
    let on_done = SftpEvent::UploadComplete { remote };
    report_tracked_transfer(&lanes.event_tx, track.id, name, outcome, on_done).await;
}

/// Copy `source_path` on the server behind `source` to `remote` on this one.
/// The other worker walks the tree, this one writes it.
async fn relay(
    sftp: &SftpSession,
    source: &SftpHandle,
    source_path: String,
    remote: &str,
    events: &async_channel::Sender<SftpEvent>,
    track: &TransferTrack,
) -> anyhow::Result<usize> {
    let plan = source
        .plan_copy(source_path, remote.to_string(), track.cancel.clone())
        .await?;
    send_plan(
        sftp,
        plan,
        Some(source),
        RELAY_FILE_CONCURRENCY,
        base_name(remote),
        Some(events),
        Some(track),
    )
    .await
}

/// Apply [`HANDSHAKE_TIMEOUT`], but stop the clock while `prompt_pending` is
/// set: a dialog waiting on the user can take minutes.
async fn with_handshake_timeout<T>(
    fut: impl std::future::Future<Output = T>,
    prompt_pending: &std::sync::atomic::AtomicBool,
) -> Option<T> {
    use std::sync::atomic::Ordering;
    tokio::pin!(fut);
    let tick = Duration::from_millis(250);
    let mut elapsed = Duration::ZERO;
    loop {
        tokio::select! {
            out = &mut fut => return Some(out),
            _ = tokio::time::sleep(tick) => {
                if !prompt_pending.load(Ordering::Relaxed) {
                    elapsed += tick;
                    if elapsed >= HANDSHAKE_TIMEOUT {
                        return None;
                    }
                }
            }
        }
    }
}

/// Tagged with the hop that failed, so the UI names the machine that refused.
struct HopFailure {
    entry_id: String,
    error: AuthError,
}

/// A live chain: the target's session plus every jump session it rides on.
struct ConnectedChain {
    session: client::Handle<ClientHandler>,
    disconnect_rx: tokio::sync::oneshot::Receiver<()>,
    /// Held for the session's lifetime. Each jump session runs the transport
    /// its successor's tunnel is carried over; dropping one kills the chain.
    jumps: Vec<client::Handle<ClientHandler>>,
}

/// Hop 0 is reached over TCP (maybe through the proxy); each later hop through
/// a `direct-tcpip` tunnel on the hop before it.
async fn connect_chain(
    route: &SshRoute,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
    forward_tx: &async_channel::Sender<ForwardMsg>,
) -> Result<ConnectedChain, HopFailure> {
    let mut jumps: Vec<client::Handle<ClientHandler>> = Vec::new();

    for (index, hop) in route.jumps.iter().enumerate() {
        let previous = if index == 0 {
            None
        } else {
            Some((&route.jumps[index - 1], &jumps[index - 1]))
        };
        // Dropped on purpose: when a bastion dies its tunnel ends and the hop
        // behind it reports the loss, so the chain has one signal.
        let (session, _disconnect_rx) =
            connect_hop(hop, previous, route.proxy.as_ref(), event_tx, None).await?;
        tracing::info!(hop = index, host = %hop.host, user = %hop.username, "jump hop authenticated");
        jumps.push(session);
    }

    let previous = jumps
        .last()
        .map(|session| (&route.jumps[jumps.len() - 1], session));
    let (session, disconnect_rx) = connect_hop(
        &route.target,
        previous,
        route.proxy.as_ref(),
        event_tx,
        Some(forward_tx),
    )
    .await?;

    Ok(ConnectedChain {
        session,
        disconnect_rx,
        jumps,
    })
}

async fn connect_hop(
    hop: &SshHop,
    previous: Option<(&SshHop, &client::Handle<ClientHandler>)>,
    proxy: Option<&ResolvedProxy>,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
    forward_tx: Option<&async_channel::Sender<ForwardMsg>>,
) -> Result<
    (
        client::Handle<ClientHandler>,
        tokio::sync::oneshot::Receiver<()>,
    ),
    HopFailure,
> {
    match (previous, proxy) {
        (None, Some(ResolvedProxy::Command(command))) => {
            connect_via_command(hop, command, event_tx, forward_tx)
                .await
                .map_err(|error| hop.failed(error))
        }
        (None, _) => {
            let stream = connect_tcp(&hop.host, hop.port, proxy)
                .await
                .map_err(|error| hop.failed(error))?;
            connect_and_auth(hop, stream, event_tx.clone(), forward_tx.cloned())
                .await
                .map_err(|error| hop.failed(error))
        }
        (Some((jump_hop, jump_session)), _) => {
            // A tunnel that never opens is the bastion refusing, not the hop
            // behind it. Tag it so the UI names the machine that said no.
            let stream = open_tunnel(jump_hop, jump_session, hop)
                .await
                .map_err(|error| jump_hop.failed(error))?;
            connect_and_auth(hop, stream, event_tx.clone(), forward_tx.cloned())
                .await
                .map_err(|error| hop.failed(error))
        }
    }
}

/// The timeout covers the whole proxy handshake too, so a dead proxy can't
/// stall the SSH thread.
async fn connect_tcp(
    host: &str,
    port: u16,
    proxy: Option<&ResolvedProxy>,
) -> Result<tokio::net::TcpStream, AuthError> {
    let stream = tokio::time::timeout(TCP_CONNECT_TIMEOUT, async {
        match proxy {
            None => tokio::net::TcpStream::connect((host, port))
                .await
                .map_err(|e| AuthError::ConnectionFailed(e.to_string())),
            Some(p) => connect_via_proxy(p, host, port).await,
        }
    })
    .await
    .map_err(|_| {
        AuthError::ConnectionFailed(format!(
            "timed out after {}s",
            TCP_CONNECT_TIMEOUT.as_secs()
        ))
    })??;
    // Without it Nagle holds a keystroke until a running upload's data is acked.
    if let Err(e) = stream.set_nodelay(true) {
        tracing::warn!(%e, host, "could not set TCP_NODELAY");
    }
    Ok(stream)
}

/// Only an explicit "forwarding is not allowed" is permanent. Anything else may
/// be transient, so it maps to `ConnectionFailed` for the reconnect ladder.
async fn open_tunnel(
    jump_hop: &SshHop,
    jump_session: &client::Handle<ClientHandler>,
    next: &SshHop,
) -> Result<russh::ChannelStream<client::Msg>, AuthError> {
    // The open waits for the server, so a silent bastion must not hang the thread.
    let opened = tokio::time::timeout(
        TCP_CONNECT_TIMEOUT,
        jump_session.channel_open_direct_tcpip(next.host.clone(), next.port as u32, "127.0.0.1", 0),
    )
    .await;

    let channel = match opened {
        Err(_) => {
            return Err(AuthError::ConnectionFailed(format!(
                "jump host '{}' did not open a tunnel within {}s",
                jump_hop.display_name(),
                TCP_CONNECT_TIMEOUT.as_secs()
            )));
        }
        Ok(Err(russh::Error::ChannelOpenFailure(
            russh::ChannelOpenFailure::AdministrativelyProhibited,
        ))) => return Err(AuthError::TunnelRefused),
        Ok(Err(e)) => {
            return Err(AuthError::ConnectionFailed(format!(
                "jump host '{}' could not reach {}:{}: {e}",
                jump_hop.display_name(),
                next.host,
                next.port
            )));
        }
        Ok(Ok(channel)) => channel,
    };
    Ok(channel.into_stream())
}

/// The stream is a `TcpStream` for the first hop and a tunnel for later ones;
/// generic, so no boxing.
async fn connect_and_auth<S>(
    hop: &SshHop,
    stream: S,
    event_tx: async_channel::Sender<SshConnectionEvent>,
    forward_tx: Option<async_channel::Sender<ForwardMsg>>,
) -> Result<
    (
        client::Handle<ClientHandler>,
        tokio::sync::oneshot::Receiver<()>,
    ),
    AuthError,
>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (disconnect_tx, disconnect_rx) = tokio::sync::oneshot::channel();
    let prompt_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler = ClientHandler {
        disconnect_tx: Some(disconnect_tx),
        expected_host_key: hop.expected_host_key.clone(),
        entry_id: hop.entry_id.clone(),
        host: hop.host.clone(),
        port: hop.port,
        event_tx: event_tx.clone(),
        is_agent_forwarded: hop.forward_agent && forward_tx.is_some(),
        is_x11_forwarded: hop.forward_x11.is_some() && forward_tx.is_some(),
        forward_tx,
        prompt_pending: prompt_pending.clone(),
    };

    // check_server_key may wait on a user prompt; this timeout pauses for it.
    let connect_result = with_handshake_timeout(
        client::connect_stream(Arc::new(client_config(hop.is_legacy)), stream, handler),
        &prompt_pending,
    )
    .await
    .ok_or_else(|| {
        AuthError::ConnectionFailed(format!(
            "SSH handshake timed out after {}s",
            HANDSHAKE_TIMEOUT.as_secs()
        ))
    })?;

    let mut session = connect_result.map_err(|e| {
        // check_server_key returning false surfaces as russh's UnknownKey:
        // the user rejected the host key, which must not be retried.
        match e.downcast_ref::<russh::Error>() {
            Some(russh::Error::UnknownKey) => AuthError::HostKeyRejected,
            Some(russh::Error::NoCommonAlgo { kind, ours, theirs }) => {
                tracing::warn!(?kind, ?ours, ?theirs, "nothing in common with the server");
                let message = match !hop.is_legacy && has_legacy_algorithm(kind, theirs) {
                    true => ONLY_OLD_ALGORITHMS,
                    false => nothing_in_common(kind),
                };
                AuthError::ConnectionFailed(message.to_string())
            }
            _ => AuthError::ConnectionFailed(e.to_string()),
        }
    })?;

    // Auth may wait on a 2FA prompt, so it uses the same prompt-aware timeout.
    let auth_result = with_handshake_timeout(
        authenticate(&mut session, hop, &event_tx, &prompt_pending),
        &prompt_pending,
    )
    .await
    .ok_or_else(|| {
        AuthError::ConnectionFailed(format!(
            "authentication timed out after {}s",
            HANDSHAKE_TIMEOUT.as_secs()
        ))
    })?;
    auth_result?;

    Ok((session, disconnect_rx))
}

/// The link is the command's stdin and stdout. When it fails, the last line
/// the command wrote to stderr says why better than "connection closed".
async fn connect_via_command(
    hop: &SshHop,
    command: &str,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
    forward_tx: Option<&async_channel::Sender<ForwardMsg>>,
) -> Result<
    (
        client::Handle<ClientHandler>,
        tokio::sync::oneshot::Receiver<()>,
    ),
    AuthError,
> {
    let (stream, last_error) = crate::proxy_command::spawn(command).map_err(|e| {
        AuthError::ConnectionFailed(format!("could not start the ProxyCommand: {e}"))
    })?;
    let connected = connect_and_auth(hop, stream, event_tx.clone(), forward_tx.cloned()).await;
    let Err(AuthError::ConnectionFailed(reason)) = connected else {
        return connected;
    };
    // stderr is read by its own task, which may be a moment behind.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let said = last_error.get();
    if said.is_empty() {
        return Err(AuthError::ConnectionFailed(format!(
            "ProxyCommand: {reason}"
        )));
    }
    Err(AuthError::ConnectionFailed(format!("ProxyCommand: {said}")))
}

/// The hostname goes to the proxy for remote DNS and is never resolved locally,
/// so it does not leak onto the local network.
async fn connect_via_proxy(
    proxy: &ResolvedProxy,
    host: &str,
    port: u16,
) -> Result<tokio::net::TcpStream, AuthError> {
    match proxy {
        ResolvedProxy::Socks5 { addr, auth } => {
            use tokio_socks::tcp::Socks5Stream;
            let stream = match auth {
                Some((user, pass)) => {
                    Socks5Stream::connect_with_password(addr.as_str(), (host, port), user, pass)
                        .await
                }
                None => Socks5Stream::connect(addr.as_str(), (host, port)).await,
            }
            .map_err(|e| AuthError::ConnectionFailed(format!("SOCKS5 proxy: {e}")))?;
            Ok(stream.into_inner())
        }
        ResolvedProxy::Http { addr, auth } => {
            connect_http_proxy(addr, auth.as_ref(), host, port).await
        }
        // connect_hop runs a command itself and never dials it.
        ResolvedProxy::Command(_) => Err(AuthError::ConnectionFailed(
            "a ProxyCommand is not a network proxy".to_string(),
        )),
    }
}

/// Reads the CONNECT response one byte at a time: a bulk read could swallow
/// the start of the server's SSH banner.
async fn connect_http_proxy(
    proxy_addr: &str,
    auth: Option<&(String, String)>,
    host: &str,
    port: u16,
) -> Result<tokio::net::TcpStream, AuthError> {
    use base64::Engine;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut stream = tokio::net::TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| AuthError::ConnectionFailed(format!("HTTP proxy: {e}")))?;

    let authority = connect_authority(host, port);
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((user, pass)) = auth {
        let creds = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| AuthError::ConnectionFailed(format!("HTTP proxy: {e}")))?;

    let mut header: Vec<u8> = Vec::with_capacity(128);
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| AuthError::ConnectionFailed(format!("HTTP proxy: {e}")))?;
        if n == 0 {
            return Err(AuthError::ConnectionFailed(
                "HTTP proxy closed the connection".to_string(),
            ));
        }
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") {
            break;
        }
        if header.len() > 8192 {
            return Err(AuthError::ConnectionFailed(
                "HTTP proxy response header too large".to_string(),
            ));
        }
    }

    let text = String::from_utf8_lossy(&header);
    let status_line = text.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok());
    match code {
        Some(200) => Ok(stream),
        Some(407) => Err(AuthError::ConnectionFailed(
            "HTTP proxy authentication failed (407)".to_string(),
        )),
        Some(_) => Err(AuthError::ConnectionFailed(format!(
            "HTTP proxy refused tunnel: {status_line}"
        ))),
        None => Err(AuthError::ConnectionFailed(
            "malformed HTTP proxy response".to_string(),
        )),
    }
}

/// `host:port` for a CONNECT request line. An IPv6 address needs brackets,
/// or its own colons run into the port.
fn connect_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        return format!("[{host}]:{port}");
    }
    format!("{host}:{port}")
}

/// The first method alone did not sign in.
struct Refusal {
    error: AuthError,
    /// The key was accepted, and the server wants a password as well.
    needs_password: bool,
}

impl Refusal {
    fn new(error: AuthError, answer: &AuthResult) -> Self {
        let needs_password = match answer {
            AuthResult::Failure {
                remaining_methods,
                partial_success: true,
            } => {
                remaining_methods.contains(&MethodKind::Password)
                    && !remaining_methods.contains(&MethodKind::KeyboardInteractive)
            }
            _ => false,
        };
        Self {
            error,
            needs_password,
        }
    }
}

impl From<AuthError> for Refusal {
    fn from(error: AuthError) -> Self {
        Self {
            error,
            needs_password: false,
        }
    }
}

/// Falls back to keyboard-interactive when the primary method is refused.
/// PAM-only servers and 2FA (`publickey,keyboard-interactive`) need this.
async fn authenticate(
    session: &mut client::Handle<ClientHandler>,
    hop: &SshHop,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
    prompt_pending: &std::sync::atomic::AtomicBool,
) -> Result<(), AuthError> {
    let username = hop.username.as_str();
    let refusal = match &hop.credential {
        AuthCredential::Password(password) => {
            let answer = session
                .authenticate_password(username, password.as_str())
                .await
                .map_err(|e| AuthError::SshProtocol(e.to_string()))?;
            if answer.success() {
                return Ok(());
            }
            Refusal::new(AuthError::WrongPassword, &answer)
        }
        AuthCredential::PrivateKey {
            pem,
            passphrase,
            certificate,
        } => {
            let had_passphrase = passphrase.as_ref().map(|p| !p.is_empty()).unwrap_or(false);
            let pass_str = passphrase
                .as_ref()
                .filter(|p| !p.is_empty())
                .map(|p| p.as_str());

            let key = keys::decode_secret_key(pem.as_str(), pass_str)
                .map_err(|e| classify_key_error(e, had_passphrase))?;

            // It may have come by sync or from a backup: a broken one must not stop the key.
            let certificate = certificate.as_deref().and_then(|text| {
                user_certificate(text, key.public_key().key_data())
                    .inspect_err(|e| tracing::warn!(host = %hop.host, %e, "ignoring a certificate"))
                    .ok()
            });

            let answer = key_auth(session, username, Arc::new(key), certificate.as_ref())
                .await
                .map_err(|e| AuthError::SshProtocol(e.to_string()))?;
            if answer.success() {
                return Ok(());
            }
            Refusal::new(key_rejected(username, certificate.as_ref()), &answer)
        }
        AuthCredential::Agent => match agent_auth(session, username).await {
            Ok(()) => return Ok(()),
            // Go on to keyboard-interactive like `ssh`: an imported host uses
            // the agent by default but may be password-only.
            Err(refusal) => {
                tracing::debug!(error = %refusal.error, "agent auth did not sign in");
                refusal
            }
        },
    };
    if refusal.needs_password {
        return second_password(session, hop, event_tx, prompt_pending).await;
    }
    keyboard_interactive(session, hop, event_tx, prompt_pending, refusal.error).await
}

/// The signatures to try with an RSA key, best first. A server too old to say what it takes
/// may know only SHA-1.
async fn rsa_hashes(
    session: &client::Handle<ClientHandler>,
) -> Result<Vec<Option<HashAlg>>, russh::Error> {
    Ok(match session.best_supported_rsa_hash().await? {
        Some(best) => vec![best],
        None => vec![Some(HashAlg::Sha512), Some(HashAlg::Sha256), None],
    })
}

/// Whether another key, or the same key with another signature, is worth a try. A server
/// that hung up offers no methods at all.
fn takes_more_keys(answer: &AuthResult) -> bool {
    matches!(answer, AuthResult::Failure { remaining_methods, .. }
        if remaining_methods.contains(&MethodKind::PublicKey))
}

/// Why neither the key nor its certificate signed in.
fn key_rejected(username: &str, certificate: Option<&Certificate>) -> AuthError {
    let username = username.to_string();
    let now = crate::vault::unix_now() as i64;
    match certificate.map(|c| CertificateSummary::new(c).validity_at(now)) {
        Some(Validity::Expired(at)) => AuthError::CertificateExpired(username, date_and_minute(at)),
        Some(Validity::NotYet(at)) => {
            AuthError::CertificateNotYetValid(username, date_and_minute(at))
        }
        Some(Validity::Valid) | None => AuthError::KeyRejected(username),
    }
}

/// The certificate first, as OpenSSH does, then the key alone.
async fn key_auth(
    session: &mut client::Handle<ClientHandler>,
    username: &str,
    key: Arc<keys::PrivateKey>,
    certificate: Option<&Certificate>,
) -> Result<AuthResult, russh::Error> {
    let hashes = match key.algorithm() {
        keys::Algorithm::Rsa { .. } => rsa_hashes(session).await?,
        _ => vec![None],
    };
    let with_certificate = certificate.map(|_| hashes.iter().map(|hash| (certificate, *hash)));
    let alone = hashes.iter().map(|hash| (None, *hash));
    let mut tries = with_certificate.into_iter().flatten().chain(alone);
    let (mut certificate, mut hash) = tries.next().unwrap_or_default();
    loop {
        let signer = keys::PrivateKeyWithHashAlg::new(key.clone(), hash);
        let answer = match certificate.cloned() {
            Some(certificate) => {
                session
                    .authenticate_openssh_cert(username, signer, certificate)
                    .await?
            }
            None => session.authenticate_publickey(username, signer).await?,
        };
        // Half of the sign-in done: this key was right, whatever comes next.
        let is_refused = matches!(
            answer,
            AuthResult::Failure {
                partial_success: false,
                ..
            }
        );
        match tries.next() {
            Some(next) if is_refused && takes_more_keys(&answer) => (certificate, hash) = next,
            _ => return Ok(answer),
        }
    }
}

/// Offer every identity the SSH agent holds, first accepted wins.
/// Signing happens inside the agent; no key material enters this process.
async fn agent_auth(
    session: &mut client::Handle<ClientHandler>,
    username: &str,
) -> Result<(), Refusal> {
    let mut stream = crate::ssh_agent::connect()
        .await
        .map_err(AuthError::AgentUnavailable)?;
    let identities = crate::ssh_agent::identities(&mut stream)
        .await
        .map_err(|e| AuthError::AgentUnavailable(format!("agent did not respond: {e}")))?;
    if identities.is_empty() {
        return Err(AuthError::AgentNoKeys.into());
    }
    let mut agent = keys::agent::client::AgentClient::connect(stream);

    let is_rsa =
        |identity: &&AgentIdentity| identity.public_key().algorithm().as_str() == "ssh-rsa";
    let hashes = if identities.iter().any(|identity| is_rsa(&identity)) {
        rsa_hashes(session)
            .await
            .map_err(|e| AuthError::SshProtocol(e.to_string()))?
    } else {
        vec![None]
    };
    // Every key once with the best signature, then the weaker ones for RSA: servers count
    // the tries, so a second try of one key must not cost another key its first.
    let first = identities.iter().map(|identity| (identity, hashes[0]));
    let weaker = hashes[1..].iter().flat_map(|hash| {
        let rsa_keys = identities.iter().filter(is_rsa);
        rsa_keys.map(move |identity| (identity, *hash))
    });

    let rejected = AuthError::AgentKeysRejected(identities.len());
    for (identity, hash) in first.chain(weaker) {
        let fingerprint = fingerprint_text(&identity.public_key());
        let answer = match identity {
            AgentIdentity::PublicKey { key, .. } => {
                let key = key.clone();
                session
                    .authenticate_publickey_with(username, key, hash, &mut agent)
                    .await
            }
            AgentIdentity::Certificate { certificate, .. } => {
                let certificate = certificate.clone();
                session
                    .authenticate_certificate_with(username, certificate, hash, &mut agent)
                    .await
            }
        };
        match answer {
            Ok(AuthResult::Success) => {
                tracing::info!(fingerprint, "agent key accepted");
                return Ok(());
            }
            Ok(answer) if takes_more_keys(&answer) => {
                tracing::debug!(fingerprint, "agent key did not sign in")
            }
            Ok(answer) => return Err(Refusal::new(rejected, &answer)),
            // Signing failed (key removed, prompt declined): try the next one.
            Err(e) => tracing::warn!(fingerprint, %e, "agent signing failed"),
        }
    }
    Err(rejected.into())
}

/// `None` when the user canceled or the UI is gone. The answers are one per field.
async fn ask_user(
    hop: &SshHop,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
    prompt_pending: &std::sync::atomic::AtomicBool,
    name: String,
    instructions: String,
    fields: Vec<AuthPromptField>,
) -> Option<Vec<Zeroizing<String>>> {
    use std::sync::atomic::Ordering;

    let count = fields.len();
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    prompt_pending.store(true, Ordering::Relaxed);
    let sent = event_tx
        .send(SshConnectionEvent::AuthPrompt(AuthPrompt {
            entry_id: hop.entry_id.clone(),
            name,
            instructions,
            fields,
            reply: reply_tx,
        }))
        .await;
    let answer = if sent.is_ok() {
        reply_rx.await.ok().flatten()
    } else {
        None
    };
    prompt_pending.store(false, Ordering::Relaxed);

    let mut answers = answer?;
    // The protocol requires exactly one answer per prompt.
    answers.resize(count, Zeroizing::new(String::new()));
    Some(answers)
}

/// For `AuthenticationMethods publickey,password`: the key was right, the password is asked.
async fn second_password(
    session: &mut client::Handle<ClientHandler>,
    hop: &SshHop,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
    prompt_pending: &std::sync::atomic::AtomicBool,
) -> Result<(), AuthError> {
    let field = AuthPromptField {
        text: "Password: ".to_string(),
        echo: false,
    };
    let (name, instructions) = (String::new(), String::new());
    let answers = ask_user(
        hop,
        event_tx,
        prompt_pending,
        name,
        instructions,
        vec![field],
    )
    .await;
    let password = answers
        .and_then(|answers| answers.into_iter().next())
        .ok_or(AuthError::Canceled)?;
    let answer = session
        .authenticate_password(hop.username.as_str(), password.as_str())
        .await
        .map_err(|e| AuthError::SshProtocol(e.to_string()))?;
    match answer {
        AuthResult::Success => Ok(()),
        AuthResult::Failure { .. } => Err(AuthError::KbdInteractiveRejected),
    }
}

/// Answers what flint knows, each of it once only, so a wrong one fails instead of looping:
/// the stored password and a one-time code. The rest goes to the user.
async fn keyboard_interactive(
    session: &mut client::Handle<ClientHandler>,
    hop: &SshHop,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
    prompt_pending: &std::sync::atomic::AtomicBool,
    primary_err: AuthError,
) -> Result<(), AuthError> {
    use client::KeyboardInteractiveAuthResponse as Kbd;

    let mut response = match session
        .authenticate_keyboard_interactive_start(hop.username.as_str(), None)
        .await
    {
        Ok(r) => r,
        // The session is already gone (the server offered no method besides
        // the one that just failed), so the primary failure is the one to report.
        Err(_) => return Err(primary_err),
    };

    let mut stored_password = match &hop.credential {
        AuthCredential::Password(p) => Some(p.clone()),
        AuthCredential::PrivateKey { .. } | AuthCredential::Agent => None,
    };
    let mut totp = hop.totp.as_ref();
    let mut is_code_sent = false;
    let mut user_was_prompted = false;
    let mut code_note = None;

    loop {
        let (name, instructions, prompts) = match response {
            Kbd::Success => return Ok(()),
            Kbd::Failure {
                remaining_methods,
                partial_success,
            } => {
                if !is_code_sent || partial_success {
                    return Err(if user_was_prompted {
                        AuthError::KbdInteractiveRejected
                    } else {
                        primary_err
                    });
                }
                if !remaining_methods.contains(&MethodKind::KeyboardInteractive) {
                    return Err(AuthError::CodeRefused);
                }
                // Once more with nothing filled in, so the user can type another code.
                tracing::warn!(host = %hop.host, "refused with a one-time code, asking the user");
                code_note = Some(CODE_REFUSED_NOTE);
                (stored_password, totp) = (None, None);
                (is_code_sent, user_was_prompted) = (false, false);
                response = session
                    .authenticate_keyboard_interactive_start(hop.username.as_str(), None)
                    .await
                    .map_err(|_| AuthError::CodeRefused)?;
                continue;
            }
            Kbd::InfoRequest {
                name,
                instructions,
                prompts,
            } => (name, instructions, prompts),
        };

        let known = known_prompts(&prompts);
        let mut answers: Vec<Option<Zeroizing<String>>> = vec![None; prompts.len()];
        if let Some(index) = known.password {
            answers[index] = stored_password.take();
        }
        // The code comes last: the user may take longer than it is valid.
        let code = known.code.and_then(|index| Some((index, totp.take()?)));
        let is_open = |index: usize| code.is_none_or(|(at, _)| at != index);
        let open: Vec<usize> = (0..prompts.len())
            .filter(|index| answers[*index].is_none() && is_open(*index))
            .collect();

        if !open.is_empty() {
            user_was_prompted = true;
            let fields = open
                .iter()
                .map(|index| AuthPromptField {
                    text: prompts[*index].prompt.clone(),
                    echo: prompts[*index].echo,
                })
                .collect();
            let instructions = match code_note {
                Some(note) => format!("{note}\n{instructions}").trim_end().to_string(),
                None => instructions,
            };
            let asked = ask_user(hop, event_tx, prompt_pending, name, instructions, fields);
            let Some(typed) = asked.await else {
                // The russh session task is parked waiting for a response:
                // unblock it with empty answers before bailing out.
                let _ = session
                    .authenticate_keyboard_interactive_respond(vec![String::new(); prompts.len()])
                    .await;
                return Err(AuthError::Canceled);
            };
            for (index, answer) in open.into_iter().zip(typed) {
                answers[index] = Some(answer);
            }
        }
        if let Some((index, secret)) = code {
            let code = next_code(secret, hop, event_tx, prompt_pending).await;
            answers[index] = Some(code.ok_or(AuthError::Canceled)?);
            is_code_sent = true;
        }

        response = session
            // russh takes plain strings, so this last copy is not wiped.
            .authenticate_keyboard_interactive_respond(
                answers
                    .iter()
                    .map(|answer| answer.as_ref().map(|a| a.to_string()).unwrap_or_default())
                    .collect(),
            )
            .await
            .map_err(|e| AuthError::SshProtocol(e.to_string()))?;
    }
}

const CODE_REFUSED_NOTE: &str = "The server refused the sign-in. If it was the one-time code \
    that flint filled in, check that the clock of this computer is right.";

/// The prompts of one request that flint may answer.
#[derive(Debug, Default, PartialEq, Eq)]
struct KnownPrompts {
    password: Option<usize>,
    code: Option<usize>,
}

fn known_prompts(prompts: &[client::Prompt]) -> KnownPrompts {
    let kinds: Vec<PromptKind> = prompts.iter().map(|p| prompt_kind(&p.prompt)).collect();
    let only = |kind: PromptKind| {
        let mut places = (0..kinds.len()).filter(|index| kinds[*index] == kind);
        places.next().filter(|_| places.next().is_none())
    };
    // Next to anything but a code it may be a password change.
    let is_sign_in = !kinds.contains(&PromptKind::Other);
    KnownPrompts {
        password: only(PromptKind::Password).filter(|index| is_sign_in && !prompts[*index].echo),
        code: only(PromptKind::Code),
    }
}

/// Waits for a code that was not used yet. `None` when the connection is closed meanwhile.
async fn next_code(
    secret: &TotpSecret,
    hop: &SshHop,
    event_tx: &async_channel::Sender<SshConnectionEvent>,
    prompt_pending: &std::sync::atomic::AtomicBool,
) -> Option<Zeroizing<String>> {
    use std::sync::atomic::Ordering;

    loop {
        let wait = match secret.claim_code(std::time::SystemTime::now()) {
            Ok(code) => return Some(code),
            Err(wait) => wait,
        };
        tracing::info!(host = %hop.host, seconds = wait.as_secs(), "waiting for the next one-time code");
        prompt_pending.store(true, Ordering::Relaxed);
        let waiting = async {
            let entry_id = hop.entry_id.clone();
            let event = SshConnectionEvent::WaitingForCode { entry_id, wait };
            let _ = event_tx.send(event).await;
            tokio::time::sleep(wait).await;
        };
        let is_closed = tokio::select! {
            () = event_tx.closed() => true,
            () = waiting => false,
        };
        prompt_pending.store(false, Ordering::Relaxed);
        if is_closed {
            return None;
        }
    }
}

/// Either case means the UI should ask for a passphrase before connecting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyIssue {
    MissingPassphrase,
    WrongPassphrase,
}

pub fn key_is_encrypted(pem: &str) -> bool {
    matches!(
        check_key_passphrase(pem, None),
        Some(KeyIssue::MissingPassphrase)
    )
}

pub fn key_decodes_without_passphrase(pem: &str) -> bool {
    if crate::ppk::is_ppk(pem) {
        return crate::ppk::to_openssh(pem, None).is_ok();
    }
    keys::decode_secret_key(pem, None).is_ok()
}

/// `None` also when the key fails for a non-passphrase reason: the save/auth
/// path reports that error with full context.
pub fn check_key_passphrase(pem: &str, passphrase: Option<&str>) -> Option<KeyIssue> {
    let pass = passphrase.filter(|p| !p.is_empty());
    if crate::ppk::is_ppk(pem) {
        return match crate::ppk::to_openssh(pem, pass) {
            Err(crate::ppk::PpkError::NeedsPassphrase) => Some(KeyIssue::MissingPassphrase),
            Err(crate::ppk::PpkError::WrongPassphrase) => Some(KeyIssue::WrongPassphrase),
            _ => None,
        };
    }
    match keys::decode_secret_key(pem, pass) {
        Ok(_) => None,
        Err(keys::Error::KeyIsEncrypted) => Some(KeyIssue::MissingPassphrase),
        Err(_) if pass.is_some() => Some(KeyIssue::WrongPassphrase),
        Err(_) => None,
    }
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
const ONLY_OLD_ALGORITHMS: &str = "This server only knows old, weak algorithms. Turn on “Old servers and routers” in Settings > Sidebar & panels, then “Allow old encryption” in this host's settings.";
// The phone app does not have these settings.
#[cfg(any(target_os = "ios", target_os = "android"))]
const ONLY_OLD_ALGORITHMS: &str = "This server only knows old, weak algorithms. In Flint on your computer, turn on “Old servers and routers” in Settings > Sidebar & panels, then “Allow old encryption” in this host's settings.";

/// Whether the host could connect if it was marked as an old server.
fn has_legacy_algorithm(kind: &russh::AlgorithmKind, theirs: &[String]) -> bool {
    let is_offered = |name: &str| theirs.iter().any(|their| their == name);
    match kind {
        russh::AlgorithmKind::Kex => LEGACY_KEY_EXCHANGES
            .iter()
            .any(|name| is_offered(name.as_ref())),
        russh::AlgorithmKind::Cipher => LEGACY_CIPHERS.iter().any(|name| is_offered(name.as_ref())),
        _ => false,
    }
}

/// russh prints both lists in full, which is for the log and not for a dialog.
fn nothing_in_common(kind: &russh::AlgorithmKind) -> &'static str {
    match kind {
        russh::AlgorithmKind::Kex => "No common key exchange algorithm",
        russh::AlgorithmKind::Key => "No common key algorithm",
        russh::AlgorithmKind::Cipher => "No common key cipher",
        russh::AlgorithmKind::Compression => "No common compression algorithm",
        russh::AlgorithmKind::Mac => "No common MAC algorithm",
    }
}

fn classify_key_error(e: keys::Error, had_passphrase: bool) -> AuthError {
    match e {
        keys::Error::KeyIsEncrypted => AuthError::PassphraseRequired,
        keys::Error::CouldNotReadKey => {
            AuthError::InvalidPemFormat("unrecognized key format (is this a PEM file?)".to_string())
        }
        _ if had_passphrase => AuthError::WrongPassphrase,
        e => AuthError::InvalidPemFormat(e.to_string()),
    }
}

/// [`list_dir`] plus symlink targets, for the panes. Recursive walks never
/// follow links, so they use the plain [`list_dir`].
async fn list_dir_resolved(sftp: &SftpSession, path: &str) -> anyhow::Result<Vec<FileEntry>> {
    let mut entries = list_dir(sftp, path).await?;
    resolve_links(sftp, path, &mut entries).await;
    sort_listing(&mut entries);
    Ok(entries)
}

/// A broken link, a loop or a target we may not stat never fails the listing.
async fn resolve_links(sftp: &SftpSession, dir: &str, entries: &mut [FileEntry]) {
    use futures::stream::{self, StreamExt as _};

    let links: Vec<(usize, String)> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.kind == EntryKind::Symlink)
        .map(|(ix, entry)| (ix, format!("{}/{}", dir.trim_end_matches('/'), entry.name)))
        .collect();
    if links.is_empty() {
        return;
    }

    let resolved: Vec<(usize, Option<String>, Option<LinkTargetStat>)> =
        stream::iter(links.into_iter().map(|(ix, path)| async move {
            let (target, meta) = futures::join!(sftp.read_link(path.clone()), sftp.metadata(path));
            let stat = meta.ok().map(|m| LinkTargetStat {
                is_dir: matches!(m.file_type(), russh_sftp::protocol::FileType::Dir),
                size: m.size,
                mtime: m.mtime,
            });
            (ix, target.ok(), stat)
        }))
        .buffer_unordered(LINK_RESOLVE_CONCURRENCY)
        .collect()
        .await;

    for (ix, target, stat) in resolved {
        entries[ix].set_link_target(target, stat);
    }
}

/// True when a listed name is one path component. A hostile server could send
/// `../x` or an absolute path to write outside the folder the user chose.
fn is_plain_entry_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// Also rejects what only this machine reads as a path (Windows `\` or a drive).
/// Such a name is fine to show but not to join onto a local folder.
pub fn is_single_local_component(name: &str) -> bool {
    use std::path::{Component, Path};

    if !is_plain_entry_name(name) || (cfg!(windows) && name.contains('\\')) {
        return false;
    }
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    )
}

async fn list_dir(sftp: &SftpSession, path: &str) -> anyhow::Result<Vec<FileEntry>> {
    let read_dir = sftp.read_dir(path).await?;
    let mut entries: Vec<FileEntry> = read_dir
        .filter(|e| {
            let is_plain = is_plain_entry_name(&e.file_name());
            if !is_plain {
                tracing::warn!(path, name = %e.file_name(), "dropped a listing entry: its name is a path");
            }
            is_plain
        })
        .map(|e| {
            let meta = e.metadata();
            // readdir reports lstat-style attrs, so a symlink classifies as
            // Symlink (and `is_dir` stays false) even when it points at a dir.
            let kind = match meta.file_type() {
                russh_sftp::protocol::FileType::Dir => EntryKind::Folder,
                russh_sftp::protocol::FileType::Symlink => EntryKind::Symlink,
                russh_sftp::protocol::FileType::File => EntryKind::File,
                russh_sftp::protocol::FileType::Other => EntryKind::Other,
            };
            FileEntry {
                name: e.file_name(),
                is_dir: kind == EntryKind::Folder,
                size: meta.size.unwrap_or(0),
                mtime: meta.mtime.unwrap_or(0),
                permissions: meta.permissions,
                kind,
                link_target: None,
                is_link_to_dir: false,
                is_link_broken: false,
            }
        })
        .collect();

    sort_listing(&mut entries);
    Ok(entries)
}

async fn download_with_mtime(
    sftp: &SftpSession,
    remote: &str,
    local: &std::path::Path,
    events: Option<&async_channel::Sender<SftpEvent>>,
) -> anyhow::Result<DownloadResult> {
    let mtime = sftp.metadata(remote).await.ok().and_then(|a| a.mtime);
    download(sftp, remote, local, events, None).await?;
    Ok(DownloadResult { mtime })
}

/// Stops after `size` bytes without asking the server to confirm the end. A file
/// that grew since the listing is copied short, so the caller re-checks the size.
async fn stage_file(
    sftp: &SftpSession,
    remote: &str,
    local: &std::path::Path,
    size: u64,
    cancel: Option<&CancelFlag>,
) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut remote_file = sftp.open(remote).await?;
    let mut local_file = tokio::fs::File::create(local)
        .await
        .map_err(|e| anyhow::anyhow!("create {}: {e}", local.display()))?;
    let mut buf = vec![0u8; TRANSFER_CHUNK];
    let mut written = 0u64;
    while written < size {
        if cancel.is_some_and(|cancel| cancel.load(std::sync::atomic::Ordering::Relaxed)) {
            return Err(anyhow::Error::new(TransferCanceled));
        }
        let n = remote_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        local_file
            .write_all(&buf[..n])
            .await
            .map_err(|e| anyhow::anyhow!("write {}: {e}", local.display()))?;
        written += n as u64;
    }
    local_file
        .flush()
        .await
        .map_err(|e| anyhow::anyhow!("flush {}: {e}", local.display()))?;
    Ok(())
}

/// Staging is speculative, so it must not monopolise the channel it shares with
/// directory prefetching.
const STAGE_CONCURRENCY: usize = 8;

/// A file that fails is left out of the result instead of failing the batch:
/// this is speculative work.
async fn stage_files_concurrent(sftp: &SftpSession, items: Vec<StageItem>) -> Vec<String> {
    use futures::stream::{self, StreamExt as _};

    stream::iter(items)
        .map(|item| async move {
            match stage_file(sftp, &item.remote, &item.local, item.size, None).await {
                Ok(()) => Some(item.remote),
                Err(e) => {
                    tracing::debug!(target: "flint::dragout", remote = item.remote, "staging skipped: {e}");
                    let _ = tokio::fs::remove_file(&item.local).await;
                    None
                }
            }
        })
        .buffer_unordered(STAGE_CONCURRENCY)
        .filter_map(|done| async move { done })
        .collect()
        .await
}

/// A directory is mirrored recursively (opening it as a file fails with a bare
/// "Failure"). Returns how many symlinks a folder download skipped.
async fn download(
    sftp: &SftpSession,
    remote: &str,
    local: &std::path::Path,
    events: Option<&async_channel::Sender<SftpEvent>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<usize> {
    let meta = match sftp.metadata(remote).await {
        Ok(meta) => Some(meta),
        Err(e) if is_server_answer(&e) => None,
        // Says nothing about the file, so what has arrived must stay.
        Err(e) => return Err(e.into()),
    };
    if meta.as_ref().map(|m| m.is_dir()).unwrap_or(false) {
        return download_dir(sftp, remote, local, events, track).await;
    }
    let stamp = meta
        .as_ref()
        .filter(|m| m.file_type().is_file())
        .and_then(|m| SourceStamp::remote(m.size, m.mtime));
    let total = meta.and_then(|m| m.size).unwrap_or(0);
    let reporter =
        events.map(|tx| TransferReporter::new(tx, track.map(|t| t.id), base_name(remote), total));
    let reporter = reporter.as_ref();
    if let Some(checkpoint) = track.and_then(|t| t.checkpoint.as_ref()) {
        if resume_download(sftp, remote, local, stamp, checkpoint, reporter, track).await? {
            return Ok(0);
        }
        discard_part(sftp, checkpoint).await;
    }
    download_file_streaming(sftp, remote, local, Some(total), stamp, reporter, track).await?;
    Ok(0)
}

/// Fetch only what the part file still misses. False when there is nothing safe to go on with.
async fn resume_download(
    sftp: &SftpSession,
    remote: &str,
    local: &std::path::Path,
    stamp: Option<SourceStamp>,
    checkpoint: &TransferCheckpoint,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<bool> {
    let Some(record) = checkpoint.part() else {
        return Ok(false);
    };
    let target = match local_write_target(local).await {
        Ok(target) => target,
        Err(e) => {
            tracing::warn!(remote, %e, "the download cannot go on");
            return Err(anyhow::Error::new(TargetChanged));
        }
    };
    // First of all: starting over would replace that file too.
    let target_now = TransferTarget::Local(target.path.clone());
    if record.would_lose(&target_now, target.stamp) {
        return Err(anyhow::Error::new(TargetChanged));
    }
    let TransferTarget::Local(part) = &record.part else {
        return Ok(false);
    };
    let part_len = tokio::fs::symlink_metadata(part)
        .await
        .ok()
        .filter(|meta| meta.is_file())
        .map(|meta| meta.len());
    if Some(record.stamp) != stamp
        || record.target != target_now
        || part_len.is_none_or(|len| len < record.min_len)
    {
        tracing::info!(remote, "the download cannot go on, starting over");
        return Ok(false);
    }
    let ranges = open_handles(sftp, remote, record.missing()).await?;
    tracing::info!(remote, done = record.done(), "download goes on");
    if let Some(reporter) = reporter {
        reporter.add(record.done());
    }
    copy_ranges(ranges, part, reporter, track).await?;

    let meta = sftp.metadata(remote).await?;
    let is_same_source = SourceStamp::remote(meta.size, meta.mtime) == stamp;
    let Some(record) = checkpoint.take_part() else {
        return Err(anyhow::Error::new(TransferCanceled));
    };
    let mut part_guard = RemoveUnlessFinished {
        path: part.clone(),
        is_finished: false,
    };
    anyhow::ensure!(is_same_source, "the file changed during the download");
    let part_len = tokio::fs::metadata(part).await?.len();
    anyhow::ensure!(
        part_len == record.stamp.size,
        "the copy has a wrong size: {part_len} bytes"
    );
    publish_local_part(part, &target).await?;
    part_guard.is_finished = true;
    Ok(true)
}

struct DownloadItem {
    remote: String,
    local: std::path::PathBuf,
    size: u64,
    stamp: Option<SourceStamp>,
}

/// Walks the tree first for the total size, then fetches files concurrently.
/// Symlinks are not followed; returns how many were skipped.
async fn download_dir(
    sftp: &SftpSession,
    remote: &str,
    local: &std::path::Path,
    events: Option<&async_channel::Sender<SftpEvent>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<usize> {
    use futures::stream::{self, StreamExt as _, TryStreamExt as _};

    let checkpoint = track.and_then(|t| t.checkpoint.as_ref());
    if let Some(checkpoint) = checkpoint {
        discard_part(sftp, checkpoint).await;
        checkpoint.begin_folder();
    }
    let files_track = track.map(|track| TransferTrack {
        checkpoint: None,
        ..track.clone()
    });
    let files_track = files_track.as_ref();

    // Breadth-first, each level listed concurrently: about one round-trip per level.
    let mut files: Vec<DownloadItem> = Vec::new();
    let mut skipped_links = 0usize;
    let mut local_names: std::collections::HashSet<std::path::PathBuf> = Default::default();
    let mut dirs: Vec<std::path::PathBuf> = vec![local.to_path_buf()];
    let mut frontier: Vec<(String, std::path::PathBuf)> = vec![(
        remote.trim_end_matches('/').to_string(),
        local.to_path_buf(),
    )];
    while !frontier.is_empty() {
        if track.map(|t| t.canceled()).unwrap_or(false) {
            return Err(anyhow::Error::new(TransferCanceled));
        }
        let listings: Vec<(String, std::path::PathBuf, anyhow::Result<Vec<FileEntry>>)> =
            stream::iter(frontier)
                .map(|(rdir, ldir)| async move {
                    let entries = list_dir(sftp, &rdir).await;
                    (rdir, ldir, entries)
                })
                .buffer_unordered(READDIR_BATCH_CONCURRENCY)
                .collect()
                .await;
        let mut next: Vec<(String, std::path::PathBuf)> = Vec::new();
        for (rdir, ldir, listing) in listings {
            for entry in listing? {
                let child_remote = format!("{}/{}", rdir, entry.name);
                if !is_single_local_component(&entry.name) {
                    tracing::warn!(
                        remote = %child_remote,
                        "skipped during download: the name would leave the local folder"
                    );
                    continue;
                }
                let child_local = ldir.join(&entry.name);
                if is_local_case_insensitive() && !local_names.insert(fold_local_case(&child_local))
                {
                    tracing::warn!(
                        remote = %child_remote,
                        "skipped during download: the name differs from another only in case"
                    );
                    continue;
                }
                // Use `kind`, not `is_dir`: `is_dir` is a bit test that is also
                // true for sockets and block devices, which would abort the walk.
                if matches!(entry.kind, EntryKind::Folder) {
                    dirs.push(child_local.clone());
                    next.push((child_remote, child_local));
                } else if matches!(entry.kind, EntryKind::File) {
                    files.push(DownloadItem {
                        remote: child_remote,
                        local: child_local,
                        size: entry.size,
                        stamp: SourceStamp::remote(Some(entry.size), Some(entry.mtime)),
                    });
                } else {
                    if entry.kind == EntryKind::Symlink {
                        skipped_links += 1;
                    }
                    tracing::warn!(
                        remote = %child_remote,
                        "skipped during download: not a regular file or directory (symlink/special)"
                    );
                }
            }
        }
        frontier = next;
    }

    // Up front, so concurrent files never race to create a parent and empty
    // remote dirs still land locally.
    for dir in &dirs {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| anyhow::anyhow!("create dir {}: {e}", dir.display()))?;
    }

    // One reporter for all files, so the UI sees one figure for the folder.
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();
    if let Some(checkpoint) = checkpoint {
        checkpoint.note_folder_size(total_bytes);
    }
    let reporter = events
        .map(|tx| TransferReporter::new(tx, track.map(|t| t.id), base_name(remote), total_bytes));
    let reporter = reporter.as_ref();

    // Show the real total at once instead of 0/0.
    if let Some(reporter) = reporter {
        reporter.emit();
    }

    // An error drops the files in flight at once. After a pause they are awaited instead: one that is
    // written in place must be finished.
    let is_paused = std::cell::Cell::new(false);
    let is_paused = &is_paused;
    stream::iter(files.into_iter().map(Ok::<_, anyhow::Error>))
        .try_for_each_concurrent(FOLDER_FILE_CONCURRENCY, |item| async move {
            if is_local_file_done(checkpoint, &item).await {
                if let Some(reporter) = reporter {
                    reporter.add(item.size);
                }
                return Ok(());
            }
            let result = if files_track.is_some_and(|t| t.canceled()) {
                Err(anyhow::Error::new(TransferCanceled))
            } else {
                let (remote, local) = (&item.remote, &item.local);
                download_file_streaming(sftp, remote, local, None, None, reporter, files_track)
                    .await
            };
            match result {
                Ok(()) => {
                    if let (Some(checkpoint), Some(stamp)) = (checkpoint, item.stamp) {
                        checkpoint.note_finished(item.remote, stamp);
                    }
                    Ok(())
                }
                Err(e) if e.is::<TransferCanceled>() => {
                    if files_track.is_some_and(|t| t.is_pausing()) {
                        is_paused.set(true);
                        return Ok(());
                    }
                    Err(e)
                }
                Err(e) => Err(anyhow::anyhow!("download {}: {e}", item.remote)),
            }
        })
        .await?;
    if is_paused.get() {
        return Err(anyhow::Error::new(TransferCanceled));
    }
    Ok(skipped_links)
}

/// The file arrived in an earlier run, has not changed since, and is still here.
async fn is_local_file_done(checkpoint: Option<&TransferCheckpoint>, item: &DownloadItem) -> bool {
    if !checkpoint.is_some_and(|c| c.is_finished(&item.remote, item.stamp)) {
        return false;
    }
    let meta = tokio::fs::metadata(&item.local).await;
    meta.is_ok_and(|meta| meta.is_file() && meta.len() == item.size)
}

/// Suffix of the temporary file a transfer writes before it replaces the real one.
const PART_SUFFIX: &str = ".flint-part";
/// Suffix the replaced remote file carries for the moment of the swap.
const OLD_SUFFIX: &str = ".flint-old";

fn local_part_path(target: &std::path::Path) -> std::path::PathBuf {
    let mut name = target.as_os_str().to_owned();
    name.push(PART_SUFFIX);
    std::path::PathBuf::from(name)
}

fn local_resumable_part_path(target: &std::path::Path) -> std::path::PathBuf {
    let mut name = target.as_os_str().to_owned();
    name.push(resumable_part_suffix());
    std::path::PathBuf::from(name)
}

/// The part file of a transfer that can go on later. No other transfer, here or on another computer,
/// writes to this name.
fn resumable_part_suffix() -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    format!(".{}{PART_SUFFIX}", &id[..8])
}

/// Runs on drop, so it also covers a transfer whose future is dropped midway
/// (a sibling file of a folder download failed).
struct RemoveUnlessFinished {
    path: std::path::PathBuf,
    is_finished: bool,
}

impl Drop for RemoveUnlessFinished {
    fn drop(&mut self) {
        if !self.is_finished {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The local file a download really writes.
struct LocalTarget {
    path: std::path::PathBuf,
    /// Permissions of the file being replaced; `None` when there is none.
    permissions: Option<std::fs::Permissions>,
    stamp: Option<TargetStamp>,
}

/// A link is followed, so the download lands in the file it points at and the
/// link stays. Refuses files the download must not replace.
async fn local_write_target(local: &std::path::Path) -> anyhow::Result<LocalTarget> {
    let is_link = tokio::fs::symlink_metadata(local)
        .await
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false);
    let path = if is_link {
        tokio::fs::canonicalize(local)
            .await
            .unwrap_or_else(|_| local.to_path_buf())
    } else {
        local.to_path_buf()
    };
    let Ok(meta) = tokio::fs::metadata(&path).await else {
        return Ok(LocalTarget {
            path,
            permissions: None,
            stamp: None,
        });
    };
    if !meta.is_file() {
        anyhow::bail!("{} exists and is not a regular file", path.display());
    }
    // A rename would replace a file that an in-place write could not open.
    if meta.permissions().readonly() {
        anyhow::bail!("{} is read-only", path.display());
    }
    Ok(LocalTarget {
        path,
        permissions: Some(meta.permissions()),
        stamp: Some(TargetStamp::local(&meta)),
    })
}

/// Writes a `.flint-part` file that replaces the target only when whole, so a
/// failed or canceled download leaves an existing file untouched. `parallel_len`
/// (the remote size) lets a large file come over several handles.
async fn download_file_streaming(
    sftp: &SftpSession,
    remote: &str,
    local: &std::path::Path,
    parallel_len: Option<u64>,
    stamp: Option<SourceStamp>,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    let target = local_write_target(local).await?;
    let mut remote_file = sftp.open(remote).await?;
    let ranges = match parallel_len {
        Some(len) if len >= PARALLEL_DOWNLOAD_MIN => open_ranges(sftp, remote, len).await,
        _ => Vec::new(),
    };
    write_local_target(&mut remote_file, ranges, &target, stamp, reporter, track).await
}

/// One extra remote handle per range; empty when any of them fails to open, so
/// the download falls back to one stream.
async fn open_ranges(sftp: &SftpSession, remote: &str, len: u64) -> Vec<RemoteRange> {
    match open_handles(sftp, remote, split_ranges(len, PARALLEL_DOWNLOAD_HANDLES)).await {
        Ok(ranges) => ranges,
        Err(e) => {
            tracing::warn!(%e, remote, "no extra handles, downloading in one stream");
            Vec::new()
        }
    }
}

async fn open_handles(
    sftp: &SftpSession,
    remote: &str,
    ranges: Vec<std::ops::Range<u64>>,
) -> Result<Vec<RemoteRange>, russh_sftp::client::error::Error> {
    let opened = futures::future::join_all(ranges.iter().map(|_| sftp.open(remote))).await;
    let files = opened.into_iter().collect::<Result<Vec<_>, _>>()?;
    Ok(files.into_iter().zip(ranges).collect())
}

type RemoteRange = (russh_sftp::client::fs::File, std::ops::Range<u64>);

/// `[0, len)` in `parts` contiguous ranges, none empty.
fn split_ranges(len: u64, parts: u64) -> Vec<std::ops::Range<u64>> {
    let at = |i: u64| (len as u128 * i as u128 / parts as u128) as u64;
    (0..parts)
        .map(|i| at(i)..at(i + 1))
        .filter(|range| !range.is_empty())
        .collect()
}

/// Write everything `source` yields to `target` through a part file. With
/// `ranges`, those handles are read instead of `source`.
async fn write_local_target<R: tokio::io::AsyncRead + Unpin>(
    source: &mut R,
    ranges: Vec<RemoteRange>,
    target: &LocalTarget,
    stamp: Option<SourceStamp>,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    let resumable = track.and_then(|t| t.checkpoint.as_ref()).zip(stamp);
    let part = match resumable {
        Some(_) => local_resumable_part_path(&target.path),
        None => local_part_path(&target.path),
    };
    let part_file = match tokio::fs::File::create(&part).await {
        Ok(file) => file,
        // The folder takes no new files (or the name is too long), but the
        // target may still be writable in place.
        Err(e) if target.permissions.is_none() || is_local_name_refused(&e) => {
            tracing::warn!(?e, part = %part.display(), "no temporary file, downloading in place");
            let track = track.map(TransferTrack::without_pause);
            return download_in_place(source, ranges, target, reporter, track.as_ref()).await;
        }
        // Any other reason (disk full, quota) would also break an in-place
        // write, but only after it had emptied the existing file.
        Err(e) => anyhow::bail!("create {}: {e}", part.display()),
    };
    // While it is on record, the part file belongs to the checkpoint.
    let mut part_guard = RemoveUnlessFinished {
        path: part.clone(),
        is_finished: resumable.is_some(),
    };
    if let Some((checkpoint, stamp)) = resumable {
        let missing = match ranges.is_empty() {
            true => std::iter::once(0..stamp.size).collect(),
            false => ranges.iter().map(|(_, range)| range.clone()).collect(),
        };
        let replaces = target.stamp;
        let [target, part] = [&target.path, &part].map(|p| TransferTarget::Local(p.clone()));
        checkpoint.begin_part(PartRecord::new(stamp, target, replaces, part, missing));
    }
    copy_remote_to_local(source, ranges, part_file, &part, reporter, track).await?;
    if let Some((checkpoint, _)) = resumable {
        if checkpoint.take_part().is_none() {
            return Err(anyhow::Error::new(TransferCanceled));
        }
        part_guard.is_finished = false;
    }
    publish_local_part(&part, target).await?;
    part_guard.is_finished = true;
    Ok(())
}

/// Move a finished part file to its real name.
async fn publish_local_part(part: &std::path::Path, target: &LocalTarget) -> anyhow::Result<()> {
    if let Some(permissions) = target.permissions.clone() {
        if let Err(e) = tokio::fs::set_permissions(part, permissions).await {
            tracing::warn!(?e, part = %part.display(), "could not keep the old file's permissions");
        }
    }
    tokio::fs::rename(part, &target.path)
        .await
        .map_err(|e| anyhow::anyhow!("replace {}: {e}", target.path.display()))
}

/// The folder itself refuses a file of this name, which says nothing about
/// whether the file next to it can be written.
fn is_local_name_refused(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        error.kind(),
        ErrorKind::PermissionDenied | ErrorKind::InvalidFilename
    )
}

/// Only when no temporary file can be made: a failure here damages an existing
/// file, but never deletes it.
async fn download_in_place<R: tokio::io::AsyncRead + Unpin>(
    remote_file: &mut R,
    ranges: Vec<RemoteRange>,
    target: &LocalTarget,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    let is_new = target.permissions.is_none();
    let local_file = tokio::fs::File::create(&target.path)
        .await
        .map_err(|e| anyhow::anyhow!("create {}: {e}", target.path.display()))?;
    // A half-written new file would look like a complete download.
    let mut new_file_guard = RemoveUnlessFinished {
        path: target.path.clone(),
        is_finished: !is_new,
    };
    copy_remote_to_local(
        remote_file,
        ranges,
        local_file,
        &target.path,
        reporter,
        track,
    )
    .await?;
    new_file_guard.is_finished = true;
    Ok(())
}

/// `path` is the file `local_file` has open; range copies open it again.
async fn copy_remote_to_local<R: tokio::io::AsyncRead + Unpin>(
    remote_file: &mut R,
    ranges: Vec<RemoteRange>,
    mut local_file: tokio::fs::File,
    path: &std::path::Path,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    if !ranges.is_empty() {
        return copy_ranges(ranges, path, reporter, track).await;
    }
    let recorded_size = track
        .and_then(|t| t.checkpoint.as_ref()?.part())
        .map(|record| record.stamp.size);
    let mut offset = 0u64;
    let mut buf = vec![0u8; TRANSFER_CHUNK];
    loop {
        if track.map(|t| t.canceled()).unwrap_or(false) {
            return Err(anyhow::Error::new(TransferCanceled));
        }
        let n = remote_file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        write_local_chunk(&mut local_file, &buf[..n], path).await?;
        offset += n as u64;
        if let (Some(track), Some(size)) = (track, recorded_size) {
            track.note_done(size, offset);
        }
        if let Some(reporter) = reporter {
            reporter.add(n as u64);
        }
    }
    local_file
        .flush()
        .await
        .map_err(|e| anyhow::anyhow!("flush {}: {e}", path.display()))?;
    Ok(())
}

async fn copy_ranges(
    ranges: Vec<RemoteRange>,
    path: &std::path::Path,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    use futures::stream::{self, StreamExt as _, TryStreamExt as _};

    stream::iter(ranges)
        .map(|(remote, range)| copy_range(remote, range, path, reporter, track))
        .buffer_unordered(PARALLEL_DOWNLOAD_HANDLES as usize)
        .try_collect()
        .await
}

/// The flush matters: without it tokio's file returns before the bytes are written.
async fn write_local_chunk(
    file: &mut tokio::fs::File,
    chunk: &[u8],
    path: &std::path::Path,
) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    let result = match file.write_all(chunk).await {
        Ok(()) => file.flush().await,
        Err(e) => Err(e),
    };
    result.map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))
}

/// Copy `range` of `remote` to the same offsets of the local file at `path`.
async fn copy_range(
    mut remote: russh_sftp::client::fs::File,
    range: std::ops::Range<u64>,
    path: &std::path::Path,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    use std::io::SeekFrom;
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

    let mut local = tokio::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .await
        .map_err(|e| anyhow::anyhow!("open {}: {e}", path.display()))?;
    local
        .seek(SeekFrom::Start(range.start))
        .await
        .map_err(|e| anyhow::anyhow!("seek {}: {e}", path.display()))?;
    remote.seek(SeekFrom::Start(range.start)).await?;
    let mut buf = vec![0u8; TRANSFER_CHUNK];
    let mut left = range.end - range.start;
    while left > 0 {
        if track.map(|t| t.canceled()).unwrap_or(false) {
            return Err(anyhow::Error::new(TransferCanceled));
        }
        let wanted = left.min(buf.len() as u64) as usize;
        let n = remote.read(&mut buf[..wanted]).await?;
        if n == 0 {
            anyhow::bail!("the remote file got shorter during the download");
        }
        write_local_chunk(&mut local, &buf[..n], path).await?;
        left -= n as u64;
        if let Some(track) = track {
            track.note_done(range.end, range.end - left);
        }
        if let Some(reporter) = reporter {
            reporter.add(n as u64);
        }
    }
    Ok(())
}

/// A directory is mirrored recursively (opening it as a file fails with "access
/// denied" on Windows). Returns how many symlinks a folder upload skipped.
async fn upload(
    sftp: &SftpSession,
    local: &std::path::Path,
    remote: &str,
    events: Option<&async_channel::Sender<SftpEvent>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<usize> {
    let meta = tokio::fs::metadata(local)
        .await
        .map_err(|e| anyhow::anyhow!("stat {}: {e}", local.display()))?;
    if meta.is_file() {
        let reporter = events.map(|tx| {
            TransferReporter::new(tx, track.map(|t| t.id), base_name(remote), meta.len())
        });
        upload_file_streaming(sftp, local, remote, reporter.as_ref(), track).await?;
        return Ok(0);
    }
    if !meta.is_dir() {
        anyhow::bail!("{} is neither a file nor a directory", local.display());
    }
    upload_dir(sftp, local, remote, events, track).await
}

/// Where the bytes of one file of a plan come from.
#[derive(Debug, PartialEq)]
pub enum UploadFrom {
    Local(std::path::PathBuf),
    /// A path on the source server of a copy between two servers.
    Peer(String),
}

/// One file to send as part of an upload or a copy.
#[derive(Debug, PartialEq)]
pub struct UploadItem {
    from: UploadFrom,
    remote: String,
    /// `None` for a copy between servers, which always starts from zero.
    stamp: Option<SourceStamp>,
}

/// What a folder upload or a copy between servers has to do.
#[derive(Debug, Default)]
pub struct UploadPlan {
    /// Remote directories to create, one list per depth, parents first.
    dir_levels: Vec<Vec<String>>,
    files: Vec<UploadItem>,
    total_bytes: u64,
    skipped_links: usize,
}

/// Symlinks are not followed, only counted.
async fn plan_folder_upload(
    local: &std::path::Path,
    remote: &str,
    track: Option<&TransferTrack>,
) -> anyhow::Result<UploadPlan> {
    let mut plan = UploadPlan::default();
    let mut frontier: Vec<(std::path::PathBuf, String)> = vec![(
        local.to_path_buf(),
        remote.trim_end_matches('/').to_string(),
    )];
    while !frontier.is_empty() {
        plan.dir_levels
            .push(frontier.iter().map(|(_, rdir)| rdir.clone()).collect());
        let mut next = Vec::new();
        for (ldir, rdir) in frontier {
            // A tree like node_modules takes a while to walk.
            if track.map(|t| t.canceled()).unwrap_or(false) {
                return Err(anyhow::Error::new(TransferCanceled));
            }
            plan_upload_of_dir(&ldir, &rdir, &mut plan, &mut next).await?;
        }
        frontier = next;
    }
    Ok(plan)
}

async fn plan_upload_of_dir(
    ldir: &std::path::Path,
    rdir: &str,
    plan: &mut UploadPlan,
    subdirs: &mut Vec<(std::path::PathBuf, String)>,
) -> anyhow::Result<()> {
    let mut rd = tokio::fs::read_dir(ldir)
        .await
        .map_err(|e| anyhow::anyhow!("read_dir {}: {e}", ldir.display()))?;
    while let Some(entry) = rd
        .next_entry()
        .await
        .map_err(|e| anyhow::anyhow!("read_dir {}: {e}", ldir.display()))?
    {
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_remote = format!("{rdir}/{name}");
        let ft = entry
            .file_type()
            .await
            .map_err(|e| anyhow::anyhow!("file_type {}: {e}", entry.path().display()))?;
        if ft.is_dir() {
            subdirs.push((entry.path(), child_remote));
        } else if ft.is_file() {
            let meta = entry
                .metadata()
                .await
                .map_err(|e| anyhow::anyhow!("stat {}: {e}", entry.path().display()))?;
            plan.total_bytes += meta.len();
            plan.files.push(UploadItem {
                from: UploadFrom::Local(entry.path()),
                remote: child_remote,
                stamp: SourceStamp::local(&meta),
            });
        } else {
            if ft.is_symlink() {
                plan.skipped_links += 1;
            }
            tracing::warn!(
                path = %entry.path().display(),
                "skipped during upload: not a regular file or directory (symlink/special)"
            );
        }
    }
    Ok(())
}

/// A single file gives a plan of one file. Symlinks inside a folder are not
/// followed, only counted.
async fn plan_remote_copy(
    sftp: &SftpSession,
    source: &str,
    target: &str,
    cancel: &CancelFlag,
) -> anyhow::Result<UploadPlan> {
    use futures::stream::{self, StreamExt as _};

    let meta = sftp
        .metadata(source)
        .await
        .map_err(|e| anyhow::anyhow!("stat {source}: {e}"))?;
    let mut plan = UploadPlan::default();
    if !meta.is_dir() {
        plan.total_bytes = meta.size.unwrap_or(0);
        plan.files.push(UploadItem {
            from: UploadFrom::Peer(source.to_string()),
            remote: target.to_string(),
            stamp: None,
        });
        return Ok(plan);
    }

    // Breadth-first, each level listed concurrently, as in [`download_dir`].
    let mut frontier: Vec<(String, String)> = vec![(
        source.trim_end_matches('/').to_string(),
        target.trim_end_matches('/').to_string(),
    )];
    while !frontier.is_empty() {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(anyhow::Error::new(TransferCanceled));
        }
        plan.dir_levels.push(
            frontier
                .iter()
                .map(|(_, target_dir)| target_dir.clone())
                .collect(),
        );
        let listings: Vec<(String, String, anyhow::Result<Vec<FileEntry>>)> =
            stream::iter(frontier)
                .map(|(source_dir, target_dir)| async move {
                    let entries = list_dir(sftp, &source_dir).await;
                    (source_dir, target_dir, entries)
                })
                .buffer_unordered(READDIR_BATCH_CONCURRENCY)
                .collect()
                .await;
        let mut next = Vec::new();
        for (source_dir, target_dir, listing) in listings {
            let entries = listing.map_err(|e| anyhow::anyhow!("list {source_dir}: {e}"))?;
            add_listing_to_plan(&source_dir, &target_dir, entries, &mut plan, &mut next);
        }
        frontier = next;
    }
    Ok(plan)
}

/// Subdirectories go to `subdirs` as (source, target) pairs.
fn add_listing_to_plan(
    source_dir: &str,
    target_dir: &str,
    entries: Vec<FileEntry>,
    plan: &mut UploadPlan,
    subdirs: &mut Vec<(String, String)>,
) {
    for entry in entries {
        let child_source = format!("{source_dir}/{}", entry.name);
        let child_target = format!("{target_dir}/{}", entry.name);
        // `kind` is the exact file type; `is_dir` is also true for a socket.
        match entry.kind {
            EntryKind::Folder => subdirs.push((child_source, child_target)),
            EntryKind::File => {
                plan.total_bytes += entry.size;
                plan.files.push(UploadItem {
                    from: UploadFrom::Peer(child_source),
                    remote: child_target,
                    stamp: None,
                });
            }
            EntryKind::Symlink => {
                plan.skipped_links += 1;
                tracing::warn!(source = %child_source, "skipped during copy: a symlink");
            }
            EntryKind::Other => {
                tracing::warn!(source = %child_source, "skipped during copy: not a regular file");
            }
        }
    }
}

/// The start of a file and its full size.
pub struct FileHead {
    pub bytes: Vec<u8>,
    pub size: u64,
}

async fn read_head(
    sftp: &SftpSession,
    remote: &str,
    limit: usize,
    reply: &tokio::sync::oneshot::Sender<anyhow::Result<FileHead>>,
) -> anyhow::Result<FileHead> {
    use tokio::io::AsyncReadExt as _;

    // Follows a symlink. A FIFO or a device would block the server's SFTP
    // process on open, and with it every other request on this channel.
    let attrs = sftp.metadata(remote).await?;
    if !attrs.file_type().is_file() {
        anyhow::bail!("not a regular file");
    }
    let mut file = sftp.open(remote).await?;
    let mut bytes = Vec::new();
    let mut buf = vec![0u8; TRANSFER_CHUNK];
    while bytes.len() < limit {
        if reply.is_closed() {
            anyhow::bail!("preview closed");
        }
        let wanted = buf.len().min(limit - bytes.len());
        let n = file.read(&mut buf[..wanted]).await?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buf[..n]);
    }
    Ok(FileHead {
        bytes,
        size: attrs.len(),
    })
}

/// A failure travels down `chunks`. If the reader goes away this stops silently:
/// the other side has already reported why.
async fn read_file_into(
    sftp: &SftpSession,
    remote: &str,
    chunks: &async_channel::Sender<RelayChunk>,
    cancel: &CancelFlag,
) {
    use tokio::io::AsyncReadExt as _;

    let mut file = match sftp.open(remote).await {
        Ok(file) => file,
        Err(e) => {
            let _ = chunks
                .send(RelayChunk::Failed(format!("open {remote}: {e}")))
                .await;
            return;
        }
    };
    let mut buf = vec![0u8; TRANSFER_CHUNK];
    loop {
        // The writing side sees the same flag and reports the cancel.
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let chunk = match file.read(&mut buf).await {
            Ok(0) => RelayChunk::End,
            Ok(n) => RelayChunk::Data(buf[..n].to_vec()),
            Err(e) => RelayChunk::Failed(format!("read {remote}: {e}")),
        };
        let is_last = !matches!(chunk, RelayChunk::Data(_));
        if chunks.send(chunk).await.is_err() || is_last {
            return;
        }
    }
}

/// The twin of [`download_dir`]. Symlinks are not followed; returns how many
/// were skipped.
async fn upload_dir(
    sftp: &SftpSession,
    local: &std::path::Path,
    remote: &str,
    events: Option<&async_channel::Sender<SftpEvent>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<usize> {
    if let Some(checkpoint) = track.and_then(|t| t.checkpoint.as_ref()) {
        discard_part(sftp, checkpoint).await;
        checkpoint.begin_folder();
    }
    let plan = plan_folder_upload(local, remote, track).await?;
    if let Some(checkpoint) = track.and_then(|t| t.checkpoint.as_ref()) {
        checkpoint.note_folder_size(plan.total_bytes);
    }
    send_plan(
        sftp,
        plan,
        None,
        FOLDER_FILE_CONCURRENCY,
        base_name(remote),
        events,
        track,
    )
    .await
}

/// `peer` is the source server of a copy between servers; `None` for local files.
/// Returns how many symlinks the plan left out.
async fn send_plan(
    sftp: &SftpSession,
    plan: UploadPlan,
    peer: Option<&SftpHandle>,
    concurrency: usize,
    name: &str,
    events: Option<&async_channel::Sender<SftpEvent>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<usize> {
    use futures::stream::{self, StreamExt as _};

    // Create every directory before any file goes up, level by level so a
    // parent always exists first, and so empty local dirs still land remotely.
    let is_canceled = || track.map(|t| t.canceled()).unwrap_or(false);
    for level in plan.dir_levels {
        let results: Vec<anyhow::Result<()>> = stream::iter(level)
            .map(|rdir| async move {
                if is_canceled() {
                    return Ok(());
                }
                ensure_remote_dir(sftp, &rdir).await
            })
            .buffer_unordered(READDIR_BATCH_CONCURRENCY)
            .collect()
            .await;
        // Nothing below a missing folder can be written. A plan without
        // files would even end as done with nothing on the server.
        if let Some(e) = results.into_iter().find_map(Result::err) {
            return Err(e);
        }
    }
    if is_canceled() {
        return Err(anyhow::Error::new(TransferCanceled));
    }

    let reporter =
        events.map(|tx| TransferReporter::new(tx, track.map(|t| t.id), name, plan.total_bytes));
    let reporter = reporter.as_ref();
    // Show the real total at once instead of 0/0.
    if let Some(reporter) = reporter {
        reporter.emit();
    }

    let verb = if peer.is_some() { "copy" } else { "upload" };
    let checkpoint = track.and_then(|t| t.checkpoint.as_ref());
    let files_track = TransferTrack::for_folder_files(track);
    let files_track = &files_track;
    let mut results = stream::iter(plan.files)
        .map(|item| async move {
            if files_track.canceled() {
                return Err(anyhow::Error::new(TransferCanceled));
            }
            if let Some(size) = size_if_uploaded(sftp, checkpoint, &item).await {
                if let Some(reporter) = reporter {
                    reporter.add(size);
                }
                return Ok(());
            }
            send_plan_file(sftp, &item, peer, reporter, files_track)
                .await
                .map_err(|e| {
                    if e.is::<TransferCanceled>() {
                        e
                    } else {
                        anyhow::anyhow!("{verb} {}: {e}", item.remote)
                    }
                })?;
            if let (Some(checkpoint), Some(stamp)) = (checkpoint, item.stamp) {
                checkpoint.note_finished(item.remote, stamp);
            }
            Ok(())
        })
        .buffer_unordered(concurrency);

    // An upload's part file is removed by a server request, which a dropped
    // future never sends. So after a failure, files in flight are stopped and awaited.
    let mut first_error = None;
    let mut is_paused = false;
    while let Some(result) = results.next().await {
        let Err(e) = result else { continue };
        // A pause stops nobody else: a file that is written in place must be finished.
        if e.is::<TransferCanceled>() && files_track.is_pausing() {
            is_paused = true;
            continue;
        }
        files_track
            .has_failed_sibling
            .store(true, std::sync::atomic::Ordering::Relaxed);
        first_error.get_or_insert(e);
    }
    match first_error {
        Some(e) => Err(e),
        None if is_paused => Err(anyhow::Error::new(TransferCanceled)),
        None => Ok(plan.skipped_links),
    }
}

/// The size of a file that arrived in an earlier run, has not changed since, and is still there.
async fn size_if_uploaded(
    sftp: &SftpSession,
    checkpoint: Option<&TransferCheckpoint>,
    item: &UploadItem,
) -> Option<u64> {
    let stamp = item.stamp?;
    if !checkpoint?.is_finished(&item.remote, item.stamp) {
        return None;
    }
    let meta = sftp.metadata(item.remote.as_str()).await.ok()?;
    (meta.file_type().is_file() && meta.size == Some(stamp.size)).then_some(stamp.size)
}

/// Make `path` a folder on the server. One that is already there is fine: a
/// merge into an existing tree meets one at every level.
async fn ensure_remote_dir(sftp: &SftpSession, path: &str) -> anyhow::Result<()> {
    let Err(create_error) = sftp.create_dir(path).await else {
        return Ok(());
    };
    // SFTP v3 has no "already exists" error, so look at what is there.
    let is_folder = sftp.metadata(path).await.is_ok_and(|meta| meta.is_dir());
    if is_folder {
        return Ok(());
    }
    tracing::warn!(remote = path, %create_error, "could not create a remote folder");
    anyhow::bail!("create folder {path}: {create_error}")
}

async fn send_plan_file(
    sftp: &SftpSession,
    item: &UploadItem,
    peer: Option<&SftpHandle>,
    reporter: Option<&TransferReporter<'_>>,
    track: &TransferTrack,
) -> anyhow::Result<()> {
    match (&item.from, peer) {
        (UploadFrom::Local(local), _) => {
            upload_file_streaming(sftp, local, &item.remote, reporter, Some(track)).await
        }
        (UploadFrom::Peer(source_path), Some(peer)) => {
            relay_file(sftp, peer, source_path, &item.remote, reporter, track).await
        }
        (UploadFrom::Peer(source_path), None) => {
            anyhow::bail!("no source server to read {source_path} from")
        }
    }
}

/// The pipe is bounded, so a slow target slows the reading down instead of
/// filling memory.
async fn relay_file(
    sftp: &SftpSession,
    peer: &SftpHandle,
    source_path: &str,
    remote: &str,
    reporter: Option<&TransferReporter<'_>>,
    track: &TransferTrack,
) -> anyhow::Result<()> {
    let (chunk_tx, chunk_rx) = async_channel::bounded(RELAY_PIPE_CHUNKS);
    peer.read_file(source_path.to_string(), chunk_tx, track.cancel.clone())?;
    // Dropping `chunk_rx` on the way out is what stops the reader.
    upload_from(
        sftp,
        &mut UploadSource::Relay(&chunk_rx),
        remote,
        None,
        reporter,
        Some(track),
    )
    .await
}

enum UploadSource<'a> {
    /// An open local file, and its path for error messages.
    File(&'a mut tokio::fs::File, &'a std::path::Path),
    Relay(&'a async_channel::Receiver<RelayChunk>),
}

impl UploadSource<'_> {
    fn is_relay(&self) -> bool {
        matches!(self, Self::Relay(_))
    }

    async fn skip_to(&mut self, offset: u64) -> anyhow::Result<()> {
        use tokio::io::AsyncSeekExt as _;

        let Self::File(file, path) = self else {
            anyhow::bail!("a copy between servers cannot go on halfway");
        };
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .map(|_| ())
            .map_err(|e| anyhow::anyhow!("seek {}: {e}", path.display()))
    }

    /// Put the next bytes into `buf` and return how many; 0 at the end.
    async fn fill(
        &mut self,
        buf: &mut [u8],
        track: Option<&TransferTrack>,
    ) -> anyhow::Result<usize> {
        use tokio::io::AsyncReadExt as _;

        let chunks = match self {
            Self::File(file, path) => {
                return file
                    .read(buf)
                    .await
                    .map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()));
            }
            Self::Relay(chunks) => chunks,
        };
        let is_canceled = || track.map(|t| t.canceled()).unwrap_or(false);
        loop {
            // Cancel is a plain flag that wakes nobody, so look at it now and then.
            let chunk = tokio::select! {
                chunk = chunks.recv() => chunk,
                _ = tokio::time::sleep(CANCEL_POLL_INTERVAL) => {
                    if is_canceled() {
                        return Err(anyhow::Error::new(TransferCanceled));
                    }
                    continue;
                }
            };
            match chunk {
                // An empty piece is not the end; only `End` is.
                Ok(RelayChunk::Data(data)) if data.is_empty() => {}
                Ok(RelayChunk::Data(data)) => {
                    anyhow::ensure!(
                        data.len() <= buf.len(),
                        "the source sent an oversized piece"
                    );
                    buf[..data.len()].copy_from_slice(&data);
                    return Ok(data.len());
                }
                Ok(RelayChunk::End) => return Ok(0),
                // The source stops on a cancel too, and may be first to see it.
                Ok(RelayChunk::Failed(_)) | Err(_) if is_canceled() => {
                    return Err(anyhow::Error::new(TransferCanceled));
                }
                Ok(RelayChunk::Failed(error)) => anyhow::bail!(error),
                Err(_) => anyhow::bail!(SOURCE_LOST),
            }
        }
    }
}

/// The remote file an upload really writes.
struct RemoteTarget {
    path: String,
    /// A regular file is already there and gets replaced.
    is_existing: bool,
    size: Option<u64>,
    stamp: Option<TargetStamp>,
    permissions: Option<u32>,
    /// (uid, gid) of the file being replaced.
    owner: Option<(u32, u32)>,
}

enum RemoteWrite {
    /// Write a `.flint-part` file, then rename it over the target.
    ViaPart(RemoteTarget),
    /// Write the target itself: it is something a rename must not replace.
    InPlace(String),
}

/// A link is followed, so the upload lands in the file it points at and the
/// link stays. Refuses files the upload must not replace.
async fn remote_write_plan(sftp: &SftpSession, remote: &str) -> anyhow::Result<RemoteWrite> {
    use russh_sftp::protocol::{FileType, OpenFlags};

    let new_file = |path: String| {
        RemoteWrite::ViaPart(RemoteTarget {
            path,
            is_existing: false,
            size: None,
            stamp: None,
            permissions: None,
            owner: None,
        })
    };
    let link_meta = match sftp.symlink_metadata(remote).await {
        Ok(meta) => meta,
        Err(e) if is_server_answer(&e) => return Ok(new_file(remote.to_string())),
        // Says nothing about what is there.
        Err(e) => return Err(e.into()),
    };
    let (path, meta) = if link_meta.file_type() == FileType::Symlink {
        let Ok(path) = sftp.canonicalize(remote).await else {
            return Ok(RemoteWrite::InPlace(remote.to_string()));
        };
        let Ok(meta) = sftp.metadata(path.as_str()).await else {
            return Ok(new_file(path));
        };
        (path, meta)
    } else {
        (remote.to_string(), link_meta)
    };

    match meta.file_type() {
        FileType::File => {}
        FileType::Dir => anyhow::bail!("{path} is a folder"),
        // A device, pipe or socket: replacing it with a plain file would destroy it.
        FileType::Symlink | FileType::Other => return Ok(RemoteWrite::InPlace(path)),
    }

    // A rename would replace a file this user may not write, so check write
    // access first (this open does not truncate).
    let probe = sftp
        .open_with_flags(path.as_str(), OpenFlags::WRITE)
        .await
        .map_err(|e| anyhow::anyhow!("cannot write {path}: {e}"))?;
    drop(probe);

    Ok(RemoteWrite::ViaPart(RemoteTarget {
        path,
        is_existing: true,
        size: meta.size,
        stamp: Some(TargetStamp::remote(meta.size, meta.mtime)),
        permissions: meta.permissions,
        owner: meta.uid.zip(meta.gid),
    }))
}

/// Writes a `.flint-part` file that replaces the target only when whole. A file
/// whose owner cannot be kept is written in place instead.
async fn upload_file_streaming(
    sftp: &SftpSession,
    local: &std::path::Path,
    remote: &str,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    let mut local_file = tokio::fs::File::open(local)
        .await
        .map_err(|e| anyhow::anyhow!("open {}: {e}", local.display()))?;
    let stamp = local_file
        .metadata()
        .await
        .ok()
        .and_then(|meta| SourceStamp::local(&meta));
    let mut source = UploadSource::File(&mut local_file, local);
    upload_from(sftp, &mut source, remote, stamp, reporter, track).await
}

async fn write_bytes(sftp: &SftpSession, remote: &str, bytes: &[u8]) -> anyhow::Result<()> {
    let (chunks, source) = async_channel::unbounded();
    let pieces = bytes.chunks(TRANSFER_CHUNK).map(<[u8]>::to_vec);
    for piece in pieces.map(RelayChunk::Data).chain([RelayChunk::End]) {
        let _ = chunks.try_send(piece);
    }
    let mut source = UploadSource::Relay(&source);
    upload_from(sftp, &mut source, remote, None, None, None).await
}

/// Write everything `source` yields to `remote`, through a part file when
/// the target allows it.
async fn upload_from(
    sftp: &SftpSession,
    source: &mut UploadSource<'_>,
    remote: &str,
    stamp: Option<SourceStamp>,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    let checkpoint = track.and_then(|t| t.checkpoint.as_ref());
    // A part is only made for a plain file or a free name, so anything else has come since.
    let has_part = checkpoint.is_some_and(|c| c.part().is_some());
    let plan = match remote_write_plan(sftp, remote).await {
        Err(e) if has_part && !is_link_lost(sftp, &e).await => {
            tracing::warn!(remote, %e, "the upload cannot go on");
            return Err(anyhow::Error::new(TargetChanged));
        }
        plan => plan?,
    };
    match plan {
        RemoteWrite::InPlace(_) if has_part => Err(anyhow::Error::new(TargetChanged)),
        RemoteWrite::InPlace(path) => {
            let track = track.map(TransferTrack::without_pause);
            let remote_file = sftp.create(path.as_str()).await?;
            copy_to_remote(source, remote_file, 0, reporter, track.as_ref())
                .await
                .map(|_written| ())
        }
        RemoteWrite::ViaPart(target) => {
            if let Some(checkpoint) = checkpoint {
                if resume_upload(sftp, source, &target, stamp, checkpoint, reporter, track).await? {
                    return Ok(());
                }
                discard_part(sftp, checkpoint).await;
            }
            upload_via_part(sftp, source, &target, stamp, reporter, track).await
        }
    }
}

/// Send only what the server has not confirmed. False when there is nothing safe to go on with.
async fn resume_upload(
    sftp: &SftpSession,
    source: &mut UploadSource<'_>,
    target: &RemoteTarget,
    stamp: Option<SourceStamp>,
    checkpoint: &TransferCheckpoint,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<bool> {
    use tokio::io::{AsyncSeekExt as _, AsyncWriteExt as _};

    let Some(record) = checkpoint.part() else {
        return Ok(false);
    };
    // First of all: starting over would replace that file too.
    let target_now = TransferTarget::Remote(target.path.clone());
    if record.would_lose(&target_now, target.stamp) {
        return Err(anyhow::Error::new(TargetChanged));
    }
    let TransferTarget::Remote(part) = &record.part else {
        return Ok(false);
    };
    if Some(record.stamp) != stamp || record.target != target_now {
        tracing::info!(remote = %target.path, "the upload cannot go on, starting over");
        return Ok(false);
    }
    let Some(mut part_file) = reopen_remote_part(sftp, part, record.min_len).await? else {
        return Ok(false);
    };
    if !keep_remote_owner(&part_file, target.owner).await {
        let _ = part_file.shutdown().await;
        return Ok(false);
    }
    let offset = record.done();
    source.skip_to(offset).await?;
    part_file.seek(std::io::SeekFrom::Start(offset)).await?;
    tracing::info!(remote = %target.path, offset, "upload goes on");
    if let Some(reporter) = reporter {
        reporter.add(offset);
    }
    let written = copy_to_remote(source, part_file, offset, reporter, track).await?;

    let part_size = sftp.metadata(part.as_str()).await?.size;
    let UploadSource::File(_, local) = source else {
        return Ok(false);
    };
    let is_same_source = tokio::fs::metadata(local)
        .await
        .is_ok_and(|meta| SourceStamp::local(&meta) == stamp);
    if checkpoint.take_part().is_none() {
        return Err(anyhow::Error::new(TransferCanceled));
    }
    if !is_same_source || part_size != Some(offset + written) {
        let _ = sftp.remove_file(part.as_str()).await;
        anyhow::ensure!(is_same_source, "the file changed during the upload");
        anyhow::bail!("the copy on the server has a wrong size");
    }
    publish_remote_part(sftp, part, target).await?;
    Ok(true)
}

/// `None` when the part file is gone or shorter than what was confirmed. No answer is an error, so
/// that a second lost connection does not throw the progress away.
async fn reopen_remote_part(
    sftp: &SftpSession,
    part: &str,
    min_len: u64,
) -> anyhow::Result<Option<russh_sftp::client::fs::File>> {
    use russh_sftp::protocol::OpenFlags;

    let meta = match sftp.symlink_metadata(part).await {
        Ok(meta) => meta,
        Err(e) if is_server_answer(&e) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.file_type().is_file() || meta.size.is_none_or(|size| size < min_len) {
        return Ok(None);
    }
    match sftp.open_with_flags(part, OpenFlags::WRITE).await {
        Ok(file) => Ok(Some(file)),
        Err(e) if is_server_answer(&e) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Always a new file: a worker that lost its connection may still write to an old one, and a link
/// left under this name would lead elsewhere. As private as the file it will replace.
async fn create_remote_part(
    sftp: &SftpSession,
    part: &str,
    permissions: Option<u32>,
) -> Result<russh_sftp::client::fs::File, russh_sftp::client::error::Error> {
    use russh_sftp::protocol::{FileAttributes, OpenFlags};

    let mut attrs = FileAttributes::empty();
    attrs.permissions = permissions.map(|mode| mode & 0o777 | 0o600);
    let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
    if let Ok(file) = sftp
        .open_with_flags_and_attributes(part, flags, attrs.clone())
        .await
    {
        return Ok(file);
    }
    let _ = sftp.remove_file(part).await;
    sftp.open_with_flags_and_attributes(part, flags, attrs)
        .await
}

async fn upload_via_part(
    sftp: &SftpSession,
    source: &mut UploadSource<'_>,
    target: &RemoteTarget,
    stamp: Option<SourceStamp>,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    let resumable = track.and_then(|t| t.checkpoint.as_ref()).zip(stamp);
    let part = match resumable {
        Some(_) => format!("{}{}", target.path, resumable_part_suffix()),
        None => format!("{}{PART_SUFFIX}", target.path),
    };
    let mut part_file = match create_remote_part(sftp, &part, target.permissions).await {
        Ok(file) => file,
        // The folder takes no new files (or the name is too long), but the
        // target may still be writable in place.
        Err(e) if !target.is_existing || is_remote_name_refused(&e) => {
            tracing::warn!(%e, part, "no temporary file, uploading in place");
            return upload_in_place(sftp, source, target, reporter, track).await;
        }
        // Any other reason (disk full, quota) would also break an in-place
        // write, but only after it had emptied the existing file.
        Err(e) => anyhow::bail!("create {part}: {e}"),
    };
    if !keep_remote_owner(&part_file, target.owner).await {
        // Replacing the file would hand it to another user or group, and a
        // service that reads it (a web server, sshd) could lose access.
        tracing::info!(remote = %target.path, "owner cannot be kept, uploading in place");
        let _ = part_file.shutdown().await;
        let _ = sftp.remove_file(part.as_str()).await;
        return upload_in_place(sftp, source, target, reporter, track).await;
    }
    if let Some((checkpoint, stamp)) = resumable {
        let replaces = target.stamp;
        let [target, part] = [&target.path, &part].map(|p| TransferTarget::Remote(p.clone()));
        let missing = std::iter::once(0..stamp.size).collect();
        checkpoint.begin_part(PartRecord::new(stamp, target, replaces, part, missing));
        copy_to_remote(source, part_file, 0, reporter, track).await?;
        if checkpoint.take_part().is_none() {
            return Err(anyhow::Error::new(TransferCanceled));
        }
    } else if let Err(e) = copy_to_remote(source, part_file, 0, reporter, track).await {
        let _ = sftp.remove_file(part.as_str()).await;
        return Err(e);
    }
    publish_remote_part(sftp, &part, target).await
}

/// The folder refuses this name, which says nothing about the file next to it.
/// OpenSSH reports a name that is too long as a bad message.
fn is_remote_name_refused(error: &russh_sftp::client::error::Error) -> bool {
    use russh_sftp::protocol::StatusCode;
    let russh_sftp::client::error::Error::Status(status) = error else {
        return false;
    };
    matches!(
        status.status_code,
        StatusCode::PermissionDenied | StatusCode::BadMessage
    )
}

/// True when the new file `part_file` has, or was given, the owner and group
/// of the file it will replace. Also true when either side is unknown.
async fn keep_remote_owner(
    part_file: &russh_sftp::client::fs::File,
    owner: Option<(u32, u32)>,
) -> bool {
    let Some((uid, gid)) = owner else { return true };
    let Ok(meta) = part_file.metadata().await else {
        return true;
    };
    if !is_owner_change(meta.uid.zip(meta.gid), (uid, gid)) {
        return true;
    }
    // Works for root, and for a change of group to one the user is in.
    let mut attrs = russh_sftp::protocol::FileAttributes::empty();
    attrs.uid = Some(uid);
    attrs.gid = Some(gid);
    part_file.set_metadata(attrs).await.is_ok()
}

fn is_owner_change(new_owner: Option<(u32, u32)>, old_owner: (u32, u32)) -> bool {
    new_owner.is_some_and(|new_owner| new_owner != old_owner)
}

/// Only when a part file cannot be made or would change the owner: a failure
/// here damages an existing file, but never deletes it.
async fn upload_in_place(
    sftp: &SftpSession,
    source: &mut UploadSource<'_>,
    target: &RemoteTarget,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    let track = track.map(TransferTrack::without_pause);
    let track = track.as_ref();
    if source.is_relay() && target.is_existing {
        return overwrite_in_place(sftp, source, target, reporter, track).await;
    }
    let remote_file = sftp.create(target.path.as_str()).await?;
    let result = copy_to_remote(source, remote_file, 0, reporter, track).await;
    // A half-written new file would look like a complete upload.
    if result.is_err() && !target.is_existing {
        let _ = sftp.remove_file(target.path.as_str()).await;
    }
    result.map(|_written| ())
}

/// Overwrite from the start, then truncate. Not emptying first matters: with one
/// machine saved as two servers, the target may be the very file being read.
async fn overwrite_in_place(
    sftp: &SftpSession,
    source: &mut UploadSource<'_>,
    target: &RemoteTarget,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<()> {
    use russh_sftp::protocol::OpenFlags;

    let path = target.path.as_str();
    let remote_file = sftp.open_with_flags(path, OpenFlags::WRITE).await?;
    let written = copy_to_remote(source, remote_file, 0, reporter, track).await?;
    if !has_old_tail(target.size, written) {
        return Ok(());
    }
    let mut attrs = russh_sftp::protocol::FileAttributes::empty();
    attrs.size = Some(written);
    sftp.set_metadata(path, attrs).await.map_err(|e| {
        anyhow::anyhow!("{path} is written, but the rest of the old file could not be cut off: {e}")
    })
}

/// True when bytes of the old file may be left after `written` bytes went
/// over it from the start: it was longer, or its size is not known.
fn has_old_tail(old_size: Option<u64>, written: u64) -> bool {
    old_size.is_none_or(|old_size| old_size > written)
}

/// Closes `remote_file`; returns how many bytes were written. Both sides already stand at `start`.
async fn copy_to_remote(
    source: &mut UploadSource<'_>,
    mut remote_file: russh_sftp::client::fs::File,
    start: u64,
    reporter: Option<&TransferReporter<'_>>,
    track: Option<&TransferTrack>,
) -> anyhow::Result<u64> {
    use tokio::io::AsyncWriteExt as _;

    let write_slots = track.and_then(|t| t.write_slots.as_deref());
    let mut buf = vec![0u8; TRANSFER_CHUNK];
    let mut written = 0u64;
    let recorded_size = track
        .and_then(|t| t.checkpoint.as_ref()?.part())
        .map(|record| record.stamp.size);
    let note_confirmed = |offset: u64| {
        if let (Some(track), Some(size)) = (track, recorded_size) {
            track.note_done(size, offset);
        }
    };
    loop {
        if track.map(|t| t.canceled()).unwrap_or(false) {
            // Only a flush makes the last writes certain.
            if recorded_size.is_some() && track.is_some_and(TransferTrack::is_pausing) {
                if remote_file.flush().await.is_ok() {
                    note_confirmed(start + written);
                }
                let _ = remote_file.shutdown().await;
            }
            return Err(anyhow::Error::new(TransferCanceled));
        }
        let n = source.fill(&mut buf, track).await?;
        if n == 0 {
            break;
        }
        let _write_slot = match write_slots {
            Some(slots) => Some(
                slots
                    .acquire_many(write_slot_count(n))
                    .await
                    .expect("the write semaphore is never closed"),
            ),
            None => None,
        };
        remote_file.write_all(&buf[..n]).await?;
        written += n as u64;
        note_confirmed((start + written).saturating_sub(UNCONFIRMED_UPLOAD));
        if let Some(reporter) = reporter {
            reporter.add(n as u64);
        }
    }
    remote_file.shutdown().await?;
    Ok(written)
}

fn write_slot_count(bytes: usize) -> u32 {
    bytes.div_ceil(WRITE_SLOT_BYTES).max(1) as u32
}

/// Move a finished part file to its real name.
async fn publish_remote_part(
    sftp: &SftpSession,
    part: &str,
    target: &RemoteTarget,
) -> anyhow::Result<()> {
    if let Some(mode) = target.permissions {
        keep_remote_mode(sftp, part, mode).await;
    }
    let Err(rename_error) = sftp.rename(part, target.path.as_str()).await else {
        return Ok(());
    };
    // SFTP v3 rename refuses a name that is taken. Swap by hand, but only for
    // a regular file: moving a folder aside here would replace it with a file.
    let is_regular_file = sftp
        .symlink_metadata(target.path.as_str())
        .await
        .map(|meta| meta.file_type() == russh_sftp::protocol::FileType::File)
        .unwrap_or(false);
    if !is_regular_file {
        let _ = sftp.remove_file(part).await;
        anyhow::bail!("rename {part} to {}: {rename_error}", target.path);
    }
    swap_remote_file(sftp, part, &target.path).await
}

/// For servers whose rename will not overwrite. If the connection dies between
/// the two renames, the old content is still on the server under `.flint-old`.
async fn swap_remote_file(sftp: &SftpSession, part: &str, path: &str) -> anyhow::Result<()> {
    let old = format!("{path}{OLD_SUFFIX}");
    // A leftover from an interrupted swap would block the rename below. `path`
    // exists right now, so that leftover is no longer the only copy.
    let _ = sftp.remove_file(old.as_str()).await;

    if let Err(e) = sftp.rename(path, old.as_str()).await {
        let _ = sftp.remove_file(part).await;
        anyhow::bail!("replace {path}: {e}");
    }
    if let Err(e) = sftp.rename(part, path).await {
        if let Err(restore_error) = sftp.rename(old.as_str(), path).await {
            tracing::error!(path, old, %restore_error, "could not put the old file back");
            anyhow::bail!("replace {path}: {e}; the previous version is kept as {old}");
        }
        let _ = sftp.remove_file(part).await;
        anyhow::bail!("replace {path}: {e}");
    }
    if let Err(e) = sftp.remove_file(old.as_str()).await {
        tracing::warn!(old, %e, "could not remove the replaced file");
    }
    Ok(())
}

/// Best-effort: give `path` the permission bits of the file it replaces.
async fn keep_remote_mode(sftp: &SftpSession, path: &str, mode: u32) {
    let mut attrs = russh_sftp::protocol::FileAttributes::empty();
    attrs.permissions = Some(mode & 0o7777);
    if let Err(e) = sftp.set_metadata(path, attrs).await {
        tracing::warn!(path, %e, "could not keep the old file's permissions");
    }
}

struct ClientHandler {
    disconnect_tx: Option<tokio::sync::oneshot::Sender<()>>,
    /// Fingerprint the user previously trusted for this host, if any.
    expected_host_key: Option<String>,
    /// Vault entry of the hop this handler speaks for, so a key decision is
    /// attributed to, and saved on, the right host.
    entry_id: String,
    /// Host/port being connected to, used to consult `~/.ssh/known_hosts`.
    host: String,
    port: u16,
    event_tx: async_channel::Sender<SshConnectionEvent>,
    /// `None` on a jump hop: only the target is asked to listen, and a bastion's
    /// `forwarded-tcpip` channel would make us dial the forward's target for it.
    forward_tx: Option<async_channel::Sender<ForwardMsg>>,
    /// The user turned agent forwarding on for this host, and this is the target.
    is_agent_forwarded: bool,
    /// The same for X11.
    is_x11_forwarded: bool,
    /// Set while a prompt waits on the user; pauses [`with_handshake_timeout`].
    prompt_pending: Arc<std::sync::atomic::AtomicBool>,
}

/// What `~/.ssh/known_hosts` says about a key a server presented.
#[derive(Debug, PartialEq, Eq)]
enum KnownHosts {
    Trusted,
    /// Other keys are listed; carries one's "SHA256:..." fingerprint, same type first.
    Changed(String),
    Unknown,
}

/// "SHA256:...", the text saved with every trusted host: it must never change.
pub(crate) fn fingerprint_text(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

/// A match on any line wins, as in OpenSSH, for hosts that rotate keys. russh's
/// own `check_known_hosts` reports a changed key in that case.
fn known_hosts_verdict(recorded: &[PublicKey], presented: &PublicKey) -> KnownHosts {
    // The key data only: a line in the file has a comment, a presented key has none.
    if recorded
        .iter()
        .any(|key| key.key_data() == presented.key_data())
    {
        return KnownHosts::Trusted;
    }
    // A key of another type counts too, or a MITM could swap ed25519 for RSA.
    let recorded_key = recorded
        .iter()
        .find(|key| key.algorithm() == presented.algorithm())
        .or(recorded.first());
    match recorded_key {
        Some(key) => KnownHosts::Changed(fingerprint_text(key)),
        None => KnownHosts::Unknown,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HostKeyDecision {
    Accept,
    /// Already in ~/.ssh/known_hosts: accept and remember it in the vault.
    AcceptFromKnownHosts,
    /// Ask the user; carries the fingerprint the presented key replaces, if any.
    Prompt(Option<String>),
}

/// A vault mismatch must prompt even when known_hosts trusts the new key.
fn host_key_decision(
    expected: Option<&str>,
    presented_fingerprint: &str,
    known_hosts: impl FnOnce() -> KnownHosts,
) -> HostKeyDecision {
    match expected {
        Some(stored) if stored == presented_fingerprint => HostKeyDecision::Accept,
        Some(stored) => HostKeyDecision::Prompt(Some(stored.to_string())),
        None => match known_hosts() {
            KnownHosts::Trusted => HostKeyDecision::AcceptFromKnownHosts,
            KnownHosts::Changed(recorded) => HostKeyDecision::Prompt(Some(recorded)),
            KnownHosts::Unknown => HostKeyDecision::Prompt(None),
        },
    }
}

impl ClientHandler {
    fn check_known_hosts(&self, presented: &PublicKey) -> KnownHosts {
        let recorded: Vec<PublicKey> =
            match keys::known_hosts::known_host_keys(&self.host, self.port) {
                Ok(lines) => lines.into_iter().map(|(_, key)| key).collect(),
                // russh stops at the first line for this host it cannot parse (ssh-dss, a cut line),
                // and a missing file is no error. So a key may be recorded: never call it new.
                Err(e) => {
                    tracing::warn!(host = %self.host, %e, "could not read ~/.ssh/known_hosts");
                    return KnownHosts::Changed("a key in known_hosts flint cannot read".into());
                }
            };
        known_hosts_verdict(&recorded, presented)
    }
}

impl client::Handler for ClientHandler {
    type Error = anyhow::Error;

    /// TOFU: only a vault or known_hosts match is accepted silently; anything
    /// else asks the user. `Ok(false)` makes russh abort with `UnknownKey`. Key renewals
    /// do not come here: russh itself refuses a key that is not the one accepted here.
    async fn check_server_key(
        &mut self,
        server_key: &keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        use std::sync::atomic::Ordering;

        // Never a certificate: we do not offer those.
        let server_public_key = &server_key.public_key();

        let fingerprint = fingerprint_text(server_public_key);
        let key_type = server_public_key.algorithm().to_string();

        let expected = self.expected_host_key.clone();
        let decision = host_key_decision(expected.as_deref(), &fingerprint, || {
            self.check_known_hosts(server_public_key)
        });
        let stored_fingerprint = match decision {
            HostKeyDecision::Accept => {
                tracing::debug!(fingerprint, "host key matches stored fingerprint");
                return Ok(true);
            }
            HostKeyDecision::AcceptFromKnownHosts => {
                tracing::info!(fingerprint, "host key found in ~/.ssh/known_hosts");
                let _ = self
                    .event_tx
                    .send(SshConnectionEvent::HostKeyTrusted {
                        entry_id: self.entry_id.clone(),
                        fingerprint,
                    })
                    .await;
                return Ok(true);
            }
            HostKeyDecision::Prompt(Some(stored)) => {
                let source = if expected.is_some() {
                    "vault"
                } else {
                    "~/.ssh/known_hosts"
                };
                tracing::warn!(
                    stored,
                    presented = fingerprint,
                    source,
                    "HOST KEY MISMATCH: server key changed"
                );
                Some(stored)
            }
            HostKeyDecision::Prompt(None) => None,
        };

        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.prompt_pending.store(true, Ordering::Relaxed);
        let sent = self
            .event_tx
            .send(SshConnectionEvent::HostKeyPrompt(HostKeyPrompt {
                entry_id: self.entry_id.clone(),
                key_type,
                fingerprint,
                stored_fingerprint,
                reply: reply_tx,
            }))
            .await;
        // Channel gone (UI dropped the session) or prompt dismissed: reject.
        let accepted = sent.is_ok() && reply_rx.await.unwrap_or(false);
        self.prompt_pending.store(false, Ordering::Relaxed);
        Ok(accepted)
    }

    /// Runs in a `tokio::spawn`ed task where `spawn_local` panics, so the channel
    /// is only handed over and `run_connection` starts the pump.
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        tracing::debug!(
            connected_address,
            connected_port,
            originator_address,
            originator_port,
            "inbound forwarded connection",
        );
        // Dropping `reply` is the refusal.
        let Some(forward_tx) = &self.forward_tx else {
            tracing::warn!(
                host = %self.host, connected_port,
                "a jump host offered a forwarded connection we never asked for, refused",
            );
            return Ok(());
        };
        let handed_over = forward_tx.try_send(ForwardMsg::Inbound {
            channel,
            reply,
            connected_address: connected_address.to_string(),
            connected_port: connected_port as u16,
        });
        // Unbounded: this can only fail once the connection is gone.
        if handed_over.is_err() {
            tracing::warn!(connected_port, "dropped an inbound forwarded connection");
        }
        Ok(())
    }

    /// A server can open an agent channel without being asked; then it is refused.
    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        match self.forward_tx.as_ref().filter(|_| self.is_agent_forwarded) {
            Some(tx) => {
                let _ = tx.try_send(ForwardMsg::Agent { channel, reply });
            }
            None => {
                tracing::warn!(host = %self.host, "an agent channel we did not ask for, refused")
            }
        }
        Ok(())
    }

    /// Refused like an agent channel. What it says is checked in [`X11Forward::join`].
    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        match self.forward_tx.as_ref().filter(|_| self.is_x11_forwarded) {
            Some(tx) => {
                let _ = tx.try_send(ForwardMsg::X11 { channel, reply });
            }
            None => {
                tracing::warn!(host = %self.host, "an X11 channel we did not ask for, refused")
            }
        }
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        if let Some(tx) = self.disconnect_tx.take() {
            let _ = tx.send(());
        }
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            client::DisconnectReason::Error(e) => Err(e),
        }
    }
}

#[cfg(all(test, unix))]
mod resume_tests;

#[cfg(test)]
mod key_tests;

#[cfg(test)]
mod server_tests;

#[cfg(test)]
pub(crate) fn ed25519_key() -> keys::PrivateKey {
    let seed = rand::random::<[u8; 32]>();
    keys::ssh_key::private::Ed25519Keypair::from_seed(&seed).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_public_key() -> PublicKey {
        ed25519_key().public_key().clone()
    }

    #[test]
    fn a_key_listed_in_known_hosts_is_trusted_even_next_to_an_old_one() {
        let (old, current) = (new_public_key(), new_public_key());
        assert_eq!(
            known_hosts_verdict(&[old, current.clone()], &current),
            KnownHosts::Trusted
        );
    }

    #[test]
    fn a_different_key_in_known_hosts_is_a_changed_key() {
        let (recorded, presented) = (new_public_key(), new_public_key());
        let expected = KnownHosts::Changed(fingerprint_text(&recorded));
        assert_eq!(known_hosts_verdict(&[recorded], &presented), expected);
    }

    #[test]
    fn a_key_of_another_type_in_known_hosts_is_a_changed_key() {
        let recorded = new_public_key();
        let rsa = include_str!("../tests/fixtures/keys/rsa.pub");
        let presented = PublicKey::from_openssh(rsa).unwrap();
        let expected = KnownHosts::Changed(fingerprint_text(&recorded));
        assert_eq!(known_hosts_verdict(&[recorded], &presented), expected);
    }

    #[test]
    fn host_key_decision_order() {
        let never = || -> KnownHosts { panic!("known_hosts must not be read") };
        assert_eq!(
            host_key_decision(Some("A"), "A", never),
            HostKeyDecision::Accept
        );
        // A vault mismatch prompts even if known_hosts would trust the key.
        assert_eq!(
            host_key_decision(Some("A"), "B", never),
            HostKeyDecision::Prompt(Some("A".into()))
        );
        assert_eq!(
            host_key_decision(None, "B", || KnownHosts::Trusted),
            HostKeyDecision::AcceptFromKnownHosts
        );
        assert_eq!(
            host_key_decision(None, "B", || KnownHosts::Changed("C".into())),
            HostKeyDecision::Prompt(Some("C".into()))
        );
        assert_eq!(
            host_key_decision(None, "B", || KnownHosts::Unknown),
            HostKeyDecision::Prompt(None)
        );
    }

    #[test]
    fn a_host_missing_from_known_hosts_is_unknown() {
        assert_eq!(
            known_hosts_verdict(&[], &new_public_key()),
            KnownHosts::Unknown
        );
    }

    #[test]
    fn a_listing_name_that_is_a_path_is_not_plain() {
        for name in ["", ".", "..", "../x", "/etc/passwd", "a/b", "a/", "a\0b"] {
            assert!(!is_plain_entry_name(name), "{name:?}");
            assert!(!is_single_local_component(name), "{name:?}");
        }
        for name in ["notes.txt", ".ssh", "..hidden", "a b"] {
            assert!(is_plain_entry_name(name), "{name:?}");
            assert!(is_single_local_component(name), "{name:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_path_in_a_name_is_not_a_local_component() {
        for name in ["..\\x", "a\\b", "C:x", "C:\\x"] {
            assert!(!is_single_local_component(name), "{name:?}");
        }
    }

    #[test]
    fn an_ipv6_proxy_target_gets_brackets() {
        assert_eq!(connect_authority("example.com", 22), "example.com:22");
        assert_eq!(connect_authority("::1", 2222), "[::1]:2222");
        assert_eq!(connect_authority("[::1]", 22), "[::1]:22");
    }

    #[test]
    fn only_prompts_of_a_sign_in_are_answered() {
        let known = |texts: &[&str]| {
            let prompt = |text: &&str| client::Prompt {
                prompt: text.to_string(),
                echo: text.contains("shown"),
            };
            let known = known_prompts(&texts.iter().map(prompt).collect::<Vec<_>>());
            (known.password, known.code)
        };
        assert_eq!(known(&[]), (None, None));
        assert_eq!(known(&["Password: "]), (Some(0), None));
        assert_eq!(known(&["Password (shown): "]), (None, None));
        assert_eq!(known(&["New password: "]), (None, None));
        assert_eq!(
            known(&["Password: ", "Verification code: "]),
            (Some(0), Some(1))
        );
        // Two of a kind: which one is meant is not known.
        assert_eq!(known(&["Token: ", "Verification code: "]), (None, None));
        assert_eq!(
            known(&["Password: ", "Password: ", "OTP: "]),
            (None, Some(2))
        );
        assert_eq!(
            known(&["Password: ", "New password: ", "OTP: "]),
            (None, Some(2))
        );
    }

    #[test]
    fn an_encrypted_key_without_a_passphrase_asks_for_one() {
        let error = classify_key_error(keys::Error::KeyIsEncrypted, false);
        assert!(matches!(error, AuthError::PassphraseRequired));
    }

    /// Yields `data`, then fails the way a dropped connection does.
    struct BrokenSource {
        data: Option<Vec<u8>>,
    }

    impl tokio::io::AsyncRead for BrokenSource {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(match self.data.take() {
                Some(data) => {
                    buf.put_slice(&data);
                    Ok(())
                }
                None => Err(std::io::Error::other("connection lost")),
            })
        }
    }

    fn broken_source() -> BrokenSource {
        BrokenSource {
            data: Some(b"half of the new".to_vec()),
        }
    }

    fn names_in(dir: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    async fn write_local(
        source: &mut (impl tokio::io::AsyncRead + Unpin),
        local: &std::path::Path,
        track: Option<&TransferTrack>,
    ) -> anyhow::Result<()> {
        let target = local_write_target(local).await?;
        write_local_target(source, Vec::new(), &target, None, None, track).await
    }

    #[test]
    fn split_ranges_cover_the_file_exactly() {
        for len in [0, 1, 7, 8, 9, PARALLEL_DOWNLOAD_MIN + 3] {
            let ranges = split_ranges(len, PARALLEL_DOWNLOAD_HANDLES);
            let mut next = 0;
            for range in &ranges {
                assert_eq!(range.start, next);
                assert!(!range.is_empty());
                next = range.end;
            }
            assert_eq!(next, len);
        }
        assert_eq!(split_ranges(u64::MAX, 8).last().unwrap().end, u64::MAX);
    }

    #[tokio::test]
    async fn download_replaces_an_existing_file_when_whole() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("config.yml");
        std::fs::write(&local, "old").unwrap();

        write_local(&mut &b"new content"[..], &local, None)
            .await
            .unwrap();

        assert_eq!(std::fs::read_to_string(&local).unwrap(), "new content");
        assert_eq!(names_in(dir.path()), ["config.yml"]);
    }

    fn remote_target(path: &str) -> TransferTarget {
        TransferTarget::Remote(path.to_string())
    }

    #[test]
    fn transfer_targets_overlap_on_the_same_path_or_a_parent_folder() {
        assert!(remote_target("/srv/a.zip").overlaps(&remote_target("/srv/a.zip")));
        assert!(remote_target("/srv/site").overlaps(&remote_target("/srv/site/index.html")));
        assert!(remote_target("/srv/site/index.html").overlaps(&remote_target("/srv/site/")));
        assert!(!remote_target("/srv/site").overlaps(&remote_target("/srv/site2")));
        assert!(!remote_target("/srv/a.zip").overlaps(&remote_target("/srv/b.zip")));

        let local = |path: &str| TransferTarget::Local(std::path::PathBuf::from(path));
        assert!(local("/home/me/site").overlaps(&local("/home/me/site/index.html")));
        assert!(!local("/home/me/site").overlaps(&local("/home/me/site2")));
        assert!(local("/home/me/Readme.md").overlaps(&local("/home/me/README.md")));
        // A local path and a remote path are different places, whatever they spell.
        assert!(!local("/srv/a.zip").overlaps(&remote_target("/srv/a.zip")));
    }

    #[test]
    fn target_queue_holds_back_only_the_later_transfer_to_the_same_place() {
        let mut queue = TargetQueue::default();
        let first = queue.push(remote_target("/srv/a.zip"));
        let other = queue.push(remote_target("/srv/b.zip"));
        let second = queue.push(remote_target("/srv/a.zip"));
        let third = queue.push(remote_target("/srv/a.zip"));

        assert!(!queue.is_blocked(first));
        assert!(!queue.is_blocked(other));
        assert!(queue.is_blocked(second));
        assert!(queue.is_blocked(third));

        queue.remove(first);
        assert!(!queue.is_blocked(second));
        assert!(queue.is_blocked(third));
    }

    #[test]
    fn transfer_outcome_tells_a_cancel_from_a_failure() {
        let done = transfer_outcome(Ok(2), "upload", "/srv/a");
        assert!(matches!(done, TransferOutcome::Done { skipped_links: 2 }));
        let canceled = transfer_outcome(
            Err(anyhow::Error::new(TransferCanceled)),
            "upload",
            "/srv/a",
        );
        assert!(matches!(canceled, TransferOutcome::Canceled));
        let failed = transfer_outcome(Err(anyhow::anyhow!("disk full")), "upload", "/srv/a");
        assert!(matches!(failed, TransferOutcome::Failed(text) if text == "disk full"));
    }

    struct SlotFixture {
        permits: tokio::sync::Semaphore,
        targets: std::rc::Rc<std::cell::RefCell<TargetQueue>>,
        target_freed: std::rc::Rc<tokio::sync::Notify>,
        event_tx: async_channel::Sender<SftpEvent>,
        event_rx: async_channel::Receiver<SftpEvent>,
    }

    impl SlotFixture {
        fn new(free_slots: usize) -> Self {
            let (event_tx, event_rx) = async_channel::bounded(64);
            Self {
                permits: tokio::sync::Semaphore::new(free_slots),
                targets: Default::default(),
                target_freed: Default::default(),
                event_tx,
                event_rx,
            }
        }

        fn claim(&self, path: &str) -> TargetClaim {
            TargetClaim {
                ticket: self.targets.borrow_mut().push(remote_target(path)),
                targets: self.targets.clone(),
                target_freed: self.target_freed.clone(),
            }
        }

        fn waiting_events(&self) -> Vec<bool> {
            let mut seen = Vec::new();
            while let Ok(event) = self.event_rx.try_recv() {
                if let SftpEvent::TransferWaiting { is_waiting, .. } = event {
                    seen.push(is_waiting);
                }
            }
            seen
        }
    }

    #[tokio::test]
    async fn transfer_with_a_free_slot_starts_without_a_queued_notice() {
        let fixture = SlotFixture::new(1);
        let claim = fixture.claim("/srv/a.zip");
        let track = TransferTrack::new(1, CancelFlag::default());

        let permit =
            wait_for_transfer_slot(&fixture.permits, &fixture.event_tx, &claim, &track).await;

        assert!(permit.is_some());
        assert!(fixture.waiting_events().is_empty());
    }

    #[tokio::test]
    async fn queued_transfer_can_be_canceled_before_it_starts() {
        let fixture = SlotFixture::new(0);
        let claim = fixture.claim("/srv/a.zip");
        let track = TransferTrack::new(1, CancelFlag::default());
        track
            .cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let permit =
            wait_for_transfer_slot(&fixture.permits, &fixture.event_tx, &claim, &track).await;

        assert!(permit.is_none());
        assert_eq!(fixture.waiting_events(), [true]);
    }

    #[tokio::test]
    async fn queued_transfer_starts_when_a_slot_is_freed() {
        let fixture = SlotFixture::new(0);
        let claim = fixture.claim("/srv/a.zip");
        let track = TransferTrack::new(1, CancelFlag::default());

        let (permit, ()) = tokio::join!(
            wait_for_transfer_slot(&fixture.permits, &fixture.event_tx, &claim, &track),
            async { fixture.permits.add_permits(1) },
        );

        assert!(permit.is_some());
        assert_eq!(fixture.waiting_events(), [true, false]);
    }

    #[tokio::test]
    async fn second_transfer_to_the_same_target_waits_for_the_first() {
        let fixture = SlotFixture::new(2);
        let first = fixture.claim("/srv/a.zip");
        let second = fixture.claim("/srv/a.zip");
        let track = TransferTrack::new(2, CancelFlag::default());

        let (permit, ()) = tokio::join!(
            wait_for_transfer_slot(&fixture.permits, &fixture.event_tx, &second, &track),
            async {
                tokio::task::yield_now().await;
                assert_eq!(fixture.permits.available_permits(), 2);
                drop(first);
            },
        );

        assert!(permit.is_some());
        assert_eq!(fixture.waiting_events(), [true, false]);
    }

    #[tokio::test]
    async fn failed_download_keeps_the_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("config.yml");
        std::fs::write(&local, "old").unwrap();

        let result = write_local(&mut broken_source(), &local, None).await;

        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "old");
        assert_eq!(names_in(dir.path()), ["config.yml"]);
    }

    #[tokio::test]
    async fn canceled_download_keeps_the_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("config.yml");
        std::fs::write(&local, "old").unwrap();
        let track = TransferTrack::new(1, CancelFlag::default());
        track
            .cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let error = write_local(&mut &b"new content"[..], &local, Some(&track))
            .await
            .unwrap_err();

        assert!(error.is::<TransferCanceled>());
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "old");
        assert_eq!(names_in(dir.path()), ["config.yml"]);
    }

    #[tokio::test]
    async fn failed_download_of_a_new_file_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("config.yml");

        let result = write_local(&mut broken_source(), &local, None).await;

        assert!(result.is_err());
        assert!(names_in(dir.path()).is_empty());
    }

    #[tokio::test]
    async fn download_never_replaces_a_folder() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("config.yml");
        std::fs::create_dir(&local).unwrap();
        std::fs::write(local.join("inside"), "kept").unwrap();

        let result = write_local(&mut &b"new content"[..], &local, None).await;

        assert!(result.is_err());
        assert_eq!(
            std::fs::read_to_string(local.join("inside")).unwrap(),
            "kept"
        );
        assert_eq!(names_in(dir.path()), ["config.yml"]);
    }

    #[tokio::test]
    async fn download_refuses_a_read_only_file() {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("config.yml");
        std::fs::write(&local, "old").unwrap();
        let mut permissions = std::fs::metadata(&local).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&local, permissions).unwrap();

        let result = write_local(&mut &b"new content"[..], &local, None).await;

        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "old");
        assert_eq!(names_in(dir.path()), ["config.yml"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_keeps_the_mode_of_the_replaced_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("deploy.sh");
        std::fs::write(&local, "old").unwrap();
        std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o750)).unwrap();

        write_local(&mut &b"new content"[..], &local, None)
            .await
            .unwrap();

        let mode = std::fs::metadata(&local).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn download_writes_through_a_link_and_keeps_it() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.yml");
        let link = dir.path().join("link.yml");
        std::fs::write(&real, "old").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        write_local(&mut &b"new content"[..], &link, None)
            .await
            .unwrap();

        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "new content");
        assert_eq!(names_in(dir.path()), ["link.yml", "real.yml"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_in_place_download_never_deletes_the_file() {
        use std::os::unix::fs::PermissionsExt as _;

        // A folder that takes no new files: the part file cannot be made, so
        // the download falls back to writing the target itself.
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("config.yml");
        std::fs::write(&local, "old").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();

        let result = write_local(&mut broken_source(), &local, None).await;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(result.is_err());
        assert_eq!(names_in(dir.path()), ["config.yml"]);
    }

    // Unix only: Windows reports a folder in the way as "access denied", the
    // same error as a folder that takes no new files.
    #[cfg(unix)]
    #[tokio::test]
    async fn download_stops_when_the_part_file_fails_for_another_reason() {
        // Not a refusal by the folder, so an in-place write (which empties the
        // file first) must not be tried.
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("config.yml");
        std::fs::write(&local, "old").unwrap();
        std::fs::create_dir(local_part_path(&local)).unwrap();

        let result = write_local(&mut &b"new content"[..], &local, None).await;

        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&local).unwrap(), "old");
        assert_eq!(
            names_in(dir.path()),
            ["config.yml", "config.yml.flint-part"]
        );
    }

    #[test]
    fn only_a_refused_name_allows_the_in_place_fallback() {
        use std::io::{Error, ErrorKind};

        assert!(is_local_name_refused(&Error::from(
            ErrorKind::PermissionDenied
        )));
        assert!(is_local_name_refused(&Error::from(
            ErrorKind::InvalidFilename
        )));
        assert!(!is_local_name_refused(&Error::from(ErrorKind::StorageFull)));
        assert!(!is_local_name_refused(&Error::from(
            ErrorKind::QuotaExceeded
        )));
    }

    #[test]
    fn remote_fallback_needs_a_refused_name() {
        use russh_sftp::client::error::Error;
        use russh_sftp::protocol::{Status, StatusCode};

        let status = |status_code| {
            Error::Status(Status {
                id: 0,
                status_code,
                error_message: String::new(),
                language_tag: String::new(),
            })
        };
        assert!(is_remote_name_refused(&status(
            StatusCode::PermissionDenied
        )));
        assert!(is_remote_name_refused(&status(StatusCode::BadMessage)));
        // Disk full and quota arrive as a plain failure.
        assert!(!is_remote_name_refused(&status(StatusCode::Failure)));
        assert!(!is_remote_name_refused(&Error::Timeout));
    }

    #[test]
    fn owner_change_needs_both_sides_known_and_different() {
        assert!(!is_owner_change(Some((1000, 1000)), (1000, 1000)));
        assert!(is_owner_change(Some((1000, 1000)), (33, 33)));
        assert!(is_owner_change(Some((1000, 1000)), (1000, 33)));
        assert!(!is_owner_change(None, (33, 33)));
    }

    #[test]
    fn part_path_is_a_sibling_with_the_part_suffix() {
        assert_eq!(
            local_part_path(std::path::Path::new("/tmp/a/config.yml")),
            std::path::PathBuf::from("/tmp/a/config.yml.flint-part")
        );
    }

    fn remote(id: &str, bind_address: &str, bound_port: u16) -> RunningForward {
        let spec = ForwardSpec {
            id: id.to_string(),
            kind: ForwardKind::Remote,
            bind_address: bind_address.to_string(),
            bind_port: bound_port,
            target_host: "127.0.0.1".into(),
            target_port: 3000,
        };
        RunningForward::new(spec, bound_port)
    }

    fn map(forwards: Vec<RunningForward>) -> HashMap<String, RunningForward> {
        forwards
            .into_iter()
            .map(|f| (f.spec.id.clone(), f))
            .collect()
    }

    #[test]
    fn two_remote_forwards_on_different_ports_do_not_cross() {
        let forwards = map(vec![
            remote("web", "localhost", 8080),
            remote("db", "localhost", 5432),
        ]);
        // The server normalizes "localhost", so only the port keeps the two apart.
        let web = match_inbound(&forwards, "127.0.0.1", 8080).unwrap();
        let db = match_inbound(&forwards, "127.0.0.1", 5432).unwrap();
        assert_eq!(web.spec.id, "web");
        assert_eq!(db.spec.id, "db");
    }

    #[test]
    fn the_bound_address_breaks_a_tie_between_two_forwards_on_one_port() {
        let forwards = map(vec![
            remote("loopback", "localhost", 8080),
            remote("public", "0.0.0.0", 8080),
        ]);
        assert_eq!(
            match_inbound(&forwards, "0.0.0.0", 8080).unwrap().spec.id,
            "public"
        );
        assert_eq!(
            match_inbound(&forwards, "localhost", 8080).unwrap().spec.id,
            "loopback"
        );
    }

    fn file_entry(name: &str, kind: EntryKind) -> FileEntry {
        FileEntry {
            name: name.into(),
            is_dir: kind == EntryKind::Folder,
            size: 0,
            mtime: 0,
            permissions: None,
            kind,
            link_target: None,
            is_link_to_dir: false,
            is_link_broken: false,
        }
    }

    fn link_to_dir(name: &str, target: &str) -> FileEntry {
        FileEntry {
            link_target: Some(target.into()),
            is_link_to_dir: true,
            is_link_broken: false,
            ..file_entry(name, EntryKind::Symlink)
        }
    }

    #[test]
    fn a_link_to_a_folder_opens_as_a_folder_but_is_not_one() {
        let link = link_to_dir("current", "releases/2026-10-01");
        assert!(link.opens_as_folder());
        assert!(!link.is_dir);
        assert!(!file_entry("broken", EntryKind::Symlink).opens_as_folder());
        assert!(file_entry("releases", EntryKind::Folder).opens_as_folder());
    }

    #[test]
    fn a_link_to_a_file_reports_the_size_of_the_file() {
        let mut link = FileEntry {
            size: 11,
            mtime: 5,
            ..file_entry("log", EntryKind::Symlink)
        };
        link.set_link_target(
            Some("app.log.big".into()),
            Some(LinkTargetStat {
                is_dir: false,
                size: Some(4096),
                mtime: Some(9),
            }),
        );
        assert_eq!((link.size, link.mtime), (4096, 9));
        assert!(!link.opens_as_folder());
        assert!(!link.is_dir);
    }

    #[test]
    fn a_link_to_a_folder_keeps_its_own_size_and_is_never_a_real_folder() {
        let mut link = FileEntry {
            size: 11,
            mtime: 5,
            ..file_entry("current", EntryKind::Symlink)
        };
        link.set_link_target(
            Some("releases/1".into()),
            Some(LinkTargetStat {
                is_dir: true,
                size: Some(4096),
                mtime: Some(9),
            }),
        );
        assert!(link.opens_as_folder());
        assert!(!link.is_dir);
        assert_eq!((link.size, link.mtime), (11, 5));
    }

    #[test]
    fn a_broken_link_keeps_its_target_text_and_stays_a_plain_link() {
        let mut link = FileEntry {
            size: 11,
            ..file_entry("gone", EntryKind::Symlink)
        };
        link.set_link_target(Some("nowhere".into()), None);
        assert_eq!(link.link_target.as_deref(), Some("nowhere"));
        assert!(!link.opens_as_folder());
        assert!(link.is_link_broken);
        assert_eq!(link.size, 11);
    }

    #[test]
    fn listing_puts_links_to_folders_among_the_folders() {
        let mut entries = vec![
            file_entry("notes.txt", EntryKind::File),
            file_entry("releases", EntryKind::Folder),
            file_entry("broken", EntryKind::Symlink),
            link_to_dir("current", "releases/2026-10-01"),
        ];
        sort_listing(&mut entries);
        let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["current", "releases", "broken", "notes.txt"]);
    }

    #[test]
    fn delete_walk_removes_a_link_and_never_enters_its_target() {
        let (dirs, files) = split_for_delete(
            "/var/www/",
            vec![
                file_entry("releases", EntryKind::Folder),
                link_to_dir("current", "releases/2026-10-01"),
                file_entry("index.html", EntryKind::File),
            ],
        );
        assert_eq!(dirs, ["/var/www/releases"]);
        assert_eq!(files, ["/var/www/current", "/var/www/index.html"]);
    }

    #[test]
    fn a_local_forward_never_answers_an_inbound_channel() {
        // A -L listening on 8080 here has nothing to do with the server
        // listening on 8080 there.
        let mut local = remote("local", "127.0.0.1", 8080);
        local.spec.kind = ForwardKind::Local;
        assert!(match_inbound(&map(vec![local]), "127.0.0.1", 8080).is_none());
    }

    #[test]
    fn a_port_no_forward_asked_for_matches_nothing() {
        let forwards = map(vec![remote("web", "localhost", 8080)]);
        assert!(match_inbound(&forwards, "localhost", 9090).is_none());
    }

    fn progress_ticks(event_rx: &async_channel::Receiver<SftpEvent>) -> Vec<(u64, u64)> {
        let mut ticks = Vec::new();
        while let Ok(event) = event_rx.try_recv() {
            if let SftpEvent::TransferProgress { done, total, .. } = event {
                ticks.push((done, total));
            }
        }
        ticks
    }

    #[test]
    fn reporter_sends_the_first_chunk_and_holds_back_the_next() {
        let (event_tx, event_rx) = async_channel::bounded(8);
        let reporter = TransferReporter::new(&event_tx, Some(1), "site", 100);

        reporter.add(10);
        reporter.add(20);

        assert_eq!(progress_ticks(&event_rx), [(10, 100)]);
    }

    #[test]
    fn reporter_adds_up_the_bytes_of_every_file_that_shares_it() {
        let (event_tx, event_rx) = async_channel::bounded(8);
        let reporter = TransferReporter::new(&event_tx, Some(1), "site", 100);
        let (first_file, second_file) = (&reporter, &reporter);

        first_file.add(10);
        second_file.add(20);
        first_file.add(30);
        reporter.emit();

        assert_eq!(progress_ticks(&event_rx).last(), Some(&(60, 100)));
    }

    #[test]
    fn folder_files_stop_on_a_cancel_and_on_a_failed_sibling() {
        use std::sync::atomic::Ordering;

        let track = TransferTrack::new(7, CancelFlag::default());
        let files_track = TransferTrack::for_folder_files(Some(&track));
        assert!(!files_track.canceled());
        // Only the files of a folder take turns to write.
        assert!(track.write_slots.is_none());
        let slots = files_track.write_slots.as_ref().unwrap();
        // A full chunk takes its share, so FOLDER_WRITE_CONCURRENCY of them fit.
        let full_chunk = write_slot_count(TRANSFER_CHUNK) as usize;
        assert_eq!(
            slots.available_permits() / full_chunk,
            FOLDER_WRITE_CONCURRENCY
        );
        // A small file takes one piece, so it does not block a chunk's worth.
        assert_eq!(write_slot_count(0), 1);
        assert_eq!(write_slot_count(2000), 1);
        assert_eq!(write_slot_count(WRITE_SLOT_BYTES + 1), 2);

        files_track
            .has_failed_sibling
            .store(true, Ordering::Relaxed);
        assert!(files_track.canceled());
        // The failure of a file is not a cancel of the transfer.
        assert!(!track.canceled());

        let files_track = TransferTrack::for_folder_files(Some(&track));
        track.cancel.store(true, Ordering::Relaxed);
        assert!(files_track.canceled());
    }

    #[tokio::test]
    async fn folder_upload_plan_lists_parents_first_and_sums_the_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("site");
        std::fs::create_dir_all(root.join("css/fonts")).unwrap();
        std::fs::create_dir(root.join("empty")).unwrap();
        std::fs::write(root.join("index.html"), "12345").unwrap();
        std::fs::write(root.join("css/main.css"), "123").unwrap();
        std::fs::write(root.join("css/fonts/a.woff"), "1").unwrap();

        let mut plan = plan_folder_upload(&root, "/srv/site/", None).await.unwrap();

        for level in &mut plan.dir_levels {
            level.sort();
        }
        assert_eq!(
            plan.dir_levels,
            [
                vec!["/srv/site".to_string()],
                vec!["/srv/site/css".to_string(), "/srv/site/empty".to_string()],
                vec!["/srv/site/css/fonts".to_string()],
            ]
        );
        plan.files.sort_by(|a, b| a.remote.cmp(&b.remote));
        let item = |remote: &str, local: &str| UploadItem {
            from: UploadFrom::Local(root.join(local)),
            remote: remote.to_string(),
            stamp: SourceStamp::local(&std::fs::metadata(root.join(local)).unwrap()),
        };
        assert_eq!(
            plan.files,
            [
                item("/srv/site/css/fonts/a.woff", "css/fonts/a.woff"),
                item("/srv/site/css/main.css", "css/main.css"),
                item("/srv/site/index.html", "index.html"),
            ]
        );
        assert_eq!(plan.total_bytes, 9);
        assert_eq!(plan.skipped_links, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn folder_upload_plan_counts_links_and_does_not_follow_them() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("site");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), "12345").unwrap();
        std::os::unix::fs::symlink(&root, root.join("loop")).unwrap();
        std::os::unix::fs::symlink(root.join("index.html"), root.join("home.html")).unwrap();

        let plan = plan_folder_upload(&root, "/srv/site", None).await.unwrap();

        assert_eq!(plan.dir_levels, [vec!["/srv/site".to_string()]]);
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.total_bytes, 5);
        assert_eq!(plan.skipped_links, 2);
    }

    #[tokio::test]
    async fn folder_upload_plan_stops_when_canceled() {
        let dir = tempfile::tempdir().unwrap();
        let track = TransferTrack::new(1, CancelFlag::default());
        track
            .cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let Err(error) = plan_folder_upload(dir.path(), "/srv/site", Some(&track)).await else {
            panic!("a canceled walk must not produce a plan");
        };

        assert!(error.is::<TransferCanceled>());
    }

    fn sized_entry(name: &str, kind: EntryKind, size: u64) -> FileEntry {
        FileEntry {
            size,
            ..file_entry(name, kind)
        }
    }

    #[test]
    fn copy_plan_takes_files_and_folders_and_leaves_the_rest() {
        let mut plan = UploadPlan::default();
        let mut subdirs = Vec::new();
        let entries = vec![
            sized_entry("css", EntryKind::Folder, 4096),
            sized_entry("index.html", EntryKind::File, 5),
            sized_entry("app.js", EntryKind::File, 7),
            sized_entry("current", EntryKind::Symlink, 11),
            sized_entry("app.sock", EntryKind::Other, 13),
        ];

        add_listing_to_plan("/var/www", "/srv/site", entries, &mut plan, &mut subdirs);

        assert_eq!(
            subdirs,
            [("/var/www/css".to_string(), "/srv/site/css".to_string())]
        );
        let item = |source: &str, remote: &str| UploadItem {
            from: UploadFrom::Peer(source.to_string()),
            remote: remote.to_string(),
            stamp: None,
        };
        assert_eq!(
            plan.files,
            [
                item("/var/www/index.html", "/srv/site/index.html"),
                item("/var/www/app.js", "/srv/site/app.js"),
            ]
        );
        assert_eq!(plan.total_bytes, 12);
        assert_eq!(plan.skipped_links, 1);
        // The walk adds the directory levels, not the listing.
        assert!(plan.dir_levels.is_empty());
    }

    #[test]
    fn an_overwrite_in_place_cuts_only_a_longer_old_file() {
        assert!(has_old_tail(Some(100), 40));
        assert!(!has_old_tail(Some(40), 40));
        assert!(!has_old_tail(Some(40), 100));
        // A server that reports no size: cut to be sure.
        assert!(has_old_tail(None, 40));
    }

    async fn fill_all(
        chunks: &async_channel::Receiver<RelayChunk>,
        track: Option<&TransferTrack>,
    ) -> anyhow::Result<Vec<u8>> {
        let mut source = UploadSource::Relay(chunks);
        let mut buf = vec![0u8; 8];
        let mut all = Vec::new();
        loop {
            let n = source.fill(&mut buf, track).await?;
            if n == 0 {
                return Ok(all);
            }
            all.extend_from_slice(&buf[..n]);
        }
    }

    #[tokio::test]
    async fn relay_source_yields_the_data_and_stops_at_the_end_mark() {
        let (tx, rx) = async_channel::bounded(RELAY_PIPE_CHUNKS);
        tx.send(RelayChunk::Data(b"abc".to_vec())).await.unwrap();
        tx.send(RelayChunk::Data(Vec::new())).await.unwrap();
        tx.send(RelayChunk::Data(b"de".to_vec())).await.unwrap();
        tx.send(RelayChunk::End).await.unwrap();

        assert_eq!(fill_all(&rx, None).await.unwrap(), b"abcde");
    }

    #[tokio::test]
    async fn relay_source_passes_on_a_read_failure() {
        let (tx, rx) = async_channel::bounded(RELAY_PIPE_CHUNKS);
        tx.send(RelayChunk::Data(b"abc".to_vec())).await.unwrap();
        tx.send(RelayChunk::Failed("read /srv/a: denied".to_string()))
            .await
            .unwrap();

        let error = fill_all(&rx, None).await.unwrap_err();

        assert_eq!(error.to_string(), "read /srv/a: denied");
    }

    #[tokio::test]
    async fn relay_source_closed_before_the_end_mark_is_an_error() {
        let (tx, rx) = async_channel::bounded(RELAY_PIPE_CHUNKS);
        tx.send(RelayChunk::Data(b"abc".to_vec())).await.unwrap();
        drop(tx);

        let error = fill_all(&rx, None).await.unwrap_err();

        assert_eq!(error.to_string(), SOURCE_LOST);
        assert!(!error.is::<TransferCanceled>());
    }

    #[tokio::test]
    async fn relay_source_stops_waiting_when_canceled() {
        let (_tx, rx) = async_channel::bounded::<RelayChunk>(RELAY_PIPE_CHUNKS);
        let track = TransferTrack::new(1, CancelFlag::default());
        track
            .cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let error = fill_all(&rx, Some(&track)).await.unwrap_err();

        assert!(error.is::<TransferCanceled>());
    }

    #[tokio::test]
    async fn relay_source_closed_by_a_cancel_reports_the_cancel() {
        let (tx, rx) = async_channel::bounded::<RelayChunk>(RELAY_PIPE_CHUNKS);
        let track = TransferTrack::new(1, CancelFlag::default());
        track
            .cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);
        drop(tx);

        let error = fill_all(&rx, Some(&track)).await.unwrap_err();

        assert!(error.is::<TransferCanceled>());
    }
}
