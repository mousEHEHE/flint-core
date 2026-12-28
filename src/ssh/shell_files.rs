//! Files of a host that has a shell but no SFTP (OpenWrt, small containers): an SFTP
//! server inside this process that turns each request into a shell command.
//!
//! Only what busybox has is used. Every command prints a mark first, so that whatever a
//! login script says before it is never taken for file data.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::{client, Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, FileType, Handle, Name, OpenFlags, Status, StatusCode,
};
use russh_sftp::server::Handler;
use tokio::sync::oneshot;

use super::{start_sftp, ClientHandler};
use crate::local_time::{unix_to_ymd, ymd_to_unix};
use crate::shell::shell_quote;

const PROBE_LIMIT: Duration = Duration::from_secs(20);

/// How long a command may stay silent.
const SILENCE_LIMIT: Duration = Duration::from_secs(60);

/// Requests wait in one line here, and a close waits until the file is written.
const REQUEST_LIMIT_SECS: u64 = 120;

/// File streams open at once. sshd allows 10 channels, and the terminals need some.
const MAX_STREAMS: usize = 4;

/// A big download falls back to one stream when it cannot open more handles.
const MAX_READERS_OF_ONE_FILE: usize = 3;

/// Read ahead when a file is opened: a smaller file holds no channel after that.
const SMALL_FILE: usize = 32 * 1024;

const PRELUDE: &str = "export LC_ALL=C TZ=UTC0 PATH=\"$PATH:/usr/sbin:/usr/bin:/sbin:/bin\"; \
    unset QUOTING_STYLE TIME_STYLE LS_BLOCK_SIZE BLOCK_SIZE";

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

type Answer<T> = Result<T, StatusCode>;
type OpenedChannel = Result<Channel<client::Msg>, russh::Error>;

/// `None` when the host has no usable shell either.
pub(super) async fn open(
    handle: Rc<client::Handle<ClientHandler>>,
) -> Option<(SftpSession, String)> {
    // The server below must be `Send`, which the handle is not.
    let (channels, wanted) = async_channel::bounded::<oneshot::Sender<OpenedChannel>>(1);
    tokio::task::spawn_local(async move {
        while let Ok(reply) = wanted.recv().await {
            let opened = handle.channel_open_session().await;
            if let Err(Ok(unwanted)) = reply.send(opened) {
                let _ = unwanted.close().await;
            }
        }
    });
    let probe = tokio::time::timeout(PROBE_LIMIT, ShellFiles::probe(channels)).await;
    let files = probe.ok()?.inspect_err(log_refusal).ok()?;
    let (near, far) = tokio::io::duplex(256 * 1024);
    russh_sftp::server::run(far, files).await;
    let (sftp, home_dir) = start_sftp(near).await.ok()?;
    sftp.set_timeout(REQUEST_LIMIT_SECS);
    tracing::info!("the host has no SFTP, its files go through the shell");
    Some((sftp, home_dir))
}

fn log_refusal(error: &StatusCode) {
    tracing::info!(?error, "no usable shell for files");
}

struct ShellFiles {
    channels: async_channel::Sender<oneshot::Sender<OpenedChannel>>,
    /// With its line break.
    mark: String,
    /// `--full-time` where `ls` knows it, else empty.
    full_time: String,
    /// The host's clock when it was asked.
    clock: (i64, Instant),
    files: HashMap<String, OpenFile>,
    folders: HashMap<String, Vec<File>>,
    /// Paths of the links in the last listing. The first question about one asks for all.
    listed_links: Vec<String>,
    /// Each answer is given once, so that it cannot get old.
    links: HashMap<String, Link>,
    handle_count: u64,
}

struct Link {
    target: Option<String>,
    /// Of the file it leads to.
    attrs: Option<FileAttributes>,
}

struct OpenFile {
    path: String,
    is_writer: bool,
    stream: Option<Command>,
    /// Where the stream stands.
    position: u64,
    is_at_end: bool,
    /// What `ls -i` said first: a stream opened again must find the same file.
    inode: Option<Vec<u8>>,
    failure: Option<StatusCode>,
    last_used: Instant,
}

impl OpenFile {
    fn has_channel(&self) -> bool {
        self.stream.as_ref().is_some_and(|s| !s.output.is_closed)
    }

    /// Gives the channel back. What was written is on the host's disk after this, or `failure` is set.
    async fn suspend(&mut self) {
        let Some(mut stream) = self.stream.take() else {
            return;
        };
        if self.is_writer {
            if let Err(error) = stream.end().await {
                self.failure.get_or_insert(error);
            }
        }
    }
}

impl ShellFiles {
    async fn probe(
        channels: async_channel::Sender<oneshot::Sender<OpenedChannel>>,
    ) -> Answer<Self> {
        let mut files = Self {
            channels,
            mark: format!("flint-{}\n", uuid::Uuid::new_v4().simple()),
            full_time: String::new(),
            clock: (0, Instant::now()),
            files: HashMap::new(),
            folders: HashMap::new(),
            listed_links: Vec::new(),
            links: HashMap::new(),
            handle_count: 0,
        };
        let script = "date +%s; ls -lnd --full-time / >/dev/null 2>&1 && echo --full-time \
                      || echo; ls -lnd /";
        let output = files.run(script).await?;
        let output = String::from_utf8_lossy(&output);
        let mut lines = output.lines();
        let now = lines.next().and_then(|line| line.trim().parse().ok());
        files.clock.0 = now.ok_or(StatusCode::OpUnsupported)?;
        files.full_time = lines.next().unwrap_or_default().to_string();
        parse_ls_line(lines.next().unwrap_or_default(), files.now())
            .ok_or(StatusCode::OpUnsupported)?;
        Ok(files)
    }

    fn now(&self) -> i64 {
        self.clock.0 + self.clock.1.elapsed().as_secs() as i64
    }

    fn next_handle(&mut self) -> String {
        self.handle_count += 1;
        self.handle_count.to_string()
    }

    fn echo_mark(&self) -> String {
        format!("echo {}", self.mark.trim_end())
    }

    async fn open_channel(&mut self) -> Answer<Channel<client::Msg>> {
        loop {
            let (reply, answer) = oneshot::channel();
            let _ = self.channels.send(reply).await;
            match answer.await {
                Ok(Ok(channel)) => return Ok(channel),
                Ok(Err(russh::Error::ChannelOpenFailure(_))) => {
                    if !self.suspend_oldest().await {
                        tracing::warn!("no more sessions on this connection (MaxSessions)");
                        return Err(StatusCode::Failure);
                    }
                }
                // The connection is lost and takes this task with it. An answer would pass
                // for the host's, and a transfer would throw its progress away.
                _ => std::future::pending().await,
            }
        }
    }

    /// A command without an exit status may have ended with the connection. Asking for
    /// another channel tells: it does not come back when the connection is lost.
    async fn unless_lost<T>(&mut self, result: Answer<T>) -> Answer<T> {
        let is_cut = |error: &StatusCode| *error == StatusCode::ConnectionLost;
        if !result.as_ref().is_err_and(is_cut) {
            return result;
        }
        let _ = self.open_channel().await?.close().await;
        Err(StatusCode::Failure)
    }

    /// False when no file holds a channel.
    async fn suspend_oldest(&mut self) -> bool {
        let busy = self.files.values_mut().filter(|file| file.has_channel());
        let Some(oldest) = busy.min_by_key(|file| file.last_used) else {
            return false;
        };
        oldest.suspend().await;
        true
    }

    async fn start(&mut self, script: &str) -> Answer<Command> {
        let channel = self.open_channel().await?;
        let command = format!("sh -c {}", shell_quote(&format!("{PRELUDE}; {script}")));
        let (reader, writer) = channel.split();
        let command_channel = Command {
            input: Arc::new(writer),
            output: Output {
                reader,
                stdout: Vec::new(),
                stderr: Vec::new(),
                exit_code: None,
                is_closed: false,
            },
        };
        let started = command_channel.input.exec(true, command).await;
        started.map_err(|_| StatusCode::ConnectionLost)?;
        Ok(command_channel)
    }

    /// Runs `script` to its end. Its output, when it succeeds.
    async fn run(&mut self, script: &str) -> Answer<Vec<u8>> {
        self.run_with_input(script, Vec::new()).await
    }

    async fn run_with_input(&mut self, script: &str, input: Vec<u8>) -> Answer<Vec<u8>> {
        let script = format!("{}; {script}", self.echo_mark());
        let mut command = self.start(&script).await?;
        let result = command.run_to_end(input, &self.mark).await;
        self.unless_lost(result).await
    }

    /// `script` opens the file, prints the mark and becomes `cat`.
    async fn start_stream(&mut self, script: &str) -> Answer<Command> {
        while self.files.values().filter(|f| f.has_channel()).count() >= MAX_STREAMS {
            self.suspend_oldest().await;
        }
        let mut command = self.start(script).await?;
        let opened = command.output.skip_to(&self.mark).await;
        self.unless_lost(opened).await?;
        Ok(command)
    }

    async fn start_reading(&mut self, file: &mut OpenFile, offset: u64) -> Answer<()> {
        // `dd` only moves the place in the file: `tail -c +N` would read all bytes before it.
        let seek = match offset {
            0 => String::new(),
            _ => format!("dd bs=1 skip={offset} count=0 2>/dev/null || exit 1; "),
        };
        let path = path_word(&file.path);
        let script = format!(
            "exec <{path} || exit 1; {}; \
             ls -dLi {path} | {{ read -r inode name; echo \"$inode\"; }}; {seek}exec cat",
            self.echo_mark()
        );
        let mut stream = self.start_stream(&script).await?;
        let inode = stream.output.line().await?;
        if *file.inode.get_or_insert_with(|| inode.clone()) != inode {
            tracing::warn!(path = %file.path, "the file was replaced while it was read");
            return Err(StatusCode::Failure);
        }
        file.position = offset;
        file.stream = Some(stream);
        Ok(())
    }

    async fn start_writing(&mut self, file: &mut OpenFile, offset: u64) -> Answer<()> {
        let seek = match offset {
            0 => String::new(),
            _ => format!(
                "dd bs=1 seek={offset} count=0 conv=notrunc </dev/null 2>/dev/null || exit 1; "
            ),
        };
        let path = path_word(&file.path);
        // `<>` neither empties the file nor moves to its end.
        let script = format!(
            "{}; exec 3>&1 1<>{path} || exit 1; {seek}{} >&3; exec 3>&-; exec cat",
            must_exist(&path),
            self.echo_mark()
        );
        file.stream = Some(self.start_stream(&script).await?);
        file.position = offset;
        Ok(())
    }

    async fn read_from(&mut self, file: &mut OpenFile, offset: u64, len: usize) -> Answer<Vec<u8>> {
        if offset != file.position {
            file.stream = None;
            file.is_at_end = false;
        }
        if file.is_at_end {
            return Err(StatusCode::Eof);
        }
        if file.stream.is_none() {
            self.start_reading(file, offset).await?;
        }
        let Some(stream) = &mut file.stream else {
            return Err(StatusCode::Failure);
        };
        stream.output.fill(len).await?;
        let output = &mut stream.output;
        if output.stdout.len() < len {
            output.result()?;
            file.is_at_end = true;
        }
        let rest = output.stdout.split_off(len.min(output.stdout.len()));
        let bytes = std::mem::replace(&mut output.stdout, rest);
        file.position += bytes.len() as u64;
        match bytes.is_empty() {
            true => Err(StatusCode::Eof),
            false => Ok(bytes),
        }
    }

    async fn write_to(&mut self, file: &mut OpenFile, offset: u64, data: Vec<u8>) -> Answer<()> {
        if offset != file.position {
            file.suspend().await;
        }
        if let Some(failure) = file.failure {
            return Err(failure);
        }
        if file.stream.is_none() {
            self.start_writing(file, offset).await?;
        }
        let Some(stream) = &mut file.stream else {
            return Err(StatusCode::Failure);
        };
        file.position += data.len() as u64;
        stream.send(data).await
    }

    async fn open_reader(&mut self, file: &mut OpenFile) -> Answer<()> {
        let same = |other: &&OpenFile| !other.is_writer && other.path == file.path;
        if self.files.values().filter(same).count() >= MAX_READERS_OF_ONE_FILE {
            return Err(StatusCode::Failure);
        }
        self.start_reading(file, 0).await?;
        match &mut file.stream {
            Some(stream) => stream.output.fill(SMALL_FILE).await,
            None => Ok(()),
        }
    }

    /// Makes or empties the file as asked. The bytes get a stream of their own later.
    async fn open_writer(
        &mut self,
        path: &str,
        flags: OpenFlags,
        permissions: Option<u32>,
    ) -> Answer<()> {
        let path = path_word(path);
        let mut steps = Vec::new();
        if let Some(mode) = permissions {
            steps.push(format!("umask {:03o}", !mode & 0o777));
        }
        if !flags.contains(OpenFlags::CREATE) {
            steps.push(must_exist(&path));
        }
        if flags.contains(OpenFlags::EXCLUDE) {
            steps.push(must_not_exist(&path));
            steps.push(format!("set -C; : >{path} || exit 1"));
        } else {
            // Before emptying it: a file that cannot be read cannot be opened with `<>` later.
            steps.push(format!(": 1<>{path} || exit 1"));
            if flags.contains(OpenFlags::TRUNCATE) {
                steps.push(format!(": >{path} || exit 1"));
            }
        }
        self.run(&steps.join("; ")).await.map(|_| ())
    }

    async fn attributes(&mut self, path: &str, follow: bool) -> Answer<FileAttributes> {
        let follow_option = if follow { "L" } else { "" };
        let script = format!(
            "ls -lnd{follow_option} {} {}",
            self.full_time,
            path_word(path)
        );
        let output = self.run(&script).await?;
        let output = String::from_utf8_lossy(&output);
        let line = output.lines().next().unwrap_or_default();
        let (attrs, _) = parse_ls_line(line, self.now()).ok_or(StatusCode::Failure)?;
        // BSD shows a broken link itself instead of an error.
        if follow && is_link(&attrs) {
            return Err(StatusCode::NoSuchFile);
        }
        Ok(attrs)
    }

    async fn list(&mut self, folder: &str) -> Answer<Vec<File>> {
        let path = path_word(folder);
        // `ls` hides what is not ASCII on busybox, so the names come from the shell.
        // The failing `ls` is there for its words: not every shell says why `cd` failed.
        let script = format!(
            "cd {path} && [ -r . ] || {{ ls {path}/. >/dev/null; exit 1; }}; \
             for name in * .*; do if [ -e \"$name\" ] || [ -L \"$name\" ]; then \
             printf './%s/\\n' \"$name\"; fi; done; {}; ls -lnA {} .; exit 0",
            self.echo_mark(),
            self.full_time
        );
        let output = self.run(&script).await?;
        let (names, lines) = split_at_mark(&output, self.mark.as_bytes());
        let names = listed_names(names);
        let lines = String::from_utf8_lossy(lines);
        let (mut files, unclear) = match_names(&names, &lines, self.now());
        if !unclear.is_empty() {
            files.extend(self.list_one_by_one(&path, &unclear).await?);
        }
        let folder = folder.trim_end_matches('/');
        let links = files.iter().filter(|file| is_link(&file.attrs));
        let paths = links.map(|file| format!("{folder}/{}", file.filename));
        self.listed_links = paths.filter(|path| !path.contains('\n')).collect();
        self.links.clear();
        Ok(files)
    }

    /// A folder like /usr/bin of busybox has hundreds of links, and a command for each
    /// question about one would take many seconds.
    async fn read_listed_links(&mut self) -> Answer<()> {
        let paths = std::mem::take(&mut self.listed_links);
        let script = format!(
            "while IFS= read -r path; do {mark}; readlink \"$path\"; {mark}; \
             ls -lndL {} \"$path\" </dev/null 2>/dev/null; done; exit 0",
            self.full_time,
            mark = self.echo_mark()
        );
        let input = paths.iter().map(|path| not_an_option(path) + "\n");
        let input = String::into_bytes(input.collect());
        let output = self.run_with_input(&script, input).await?;
        let output = String::from_utf8_lossy(&output);
        let now = self.now();
        let mut answers = output.split(self.mark.as_str()).skip(1);
        for path in paths {
            let (Some(target), Some(line)) = (answers.next(), answers.next()) else {
                break;
            };
            let target = target.strip_suffix('\n').map(str::to_string);
            let attrs = line
                .lines()
                .next()
                .and_then(|line| parse_ls_line(line, now));
            let attrs = attrs
                .map(|(attrs, _)| attrs)
                .filter(|attrs| !is_link(attrs));
            self.links.insert(path, Link { target, attrs });
        }
        Ok(())
    }

    /// shortcut: one `ls` per name, a few ms each; a faster way if folders with thousands
    /// of names that are not ASCII turn out slow on busybox.
    async fn list_one_by_one(&mut self, folder: &str, names: &[&str]) -> Answer<Vec<File>> {
        let script = format!(
            "cd {folder} || exit 1; while IFS= read -r name; do {}; \
             ls -lnd {} \"./$name\" </dev/null 2>/dev/null; done; exit 0",
            self.echo_mark(),
            self.full_time
        );
        let input = names.iter().map(|name| format!("{name}\n")).collect();
        let output = self
            .run_with_input(&script, String::into_bytes(input))
            .await?;
        let output = String::from_utf8_lossy(&output);
        let now = self.now();
        let answers = output.split(self.mark.as_str()).skip(1);
        let files = names.iter().zip(answers).filter_map(|(name, answer)| {
            let (attrs, _) = parse_ls_line(answer.lines().next()?, now)?;
            Some(file(name, attrs))
        });
        Ok(files.collect())
    }

    /// As in OpenSSH, a name that is taken is never replaced.
    async fn move_file(&mut self, old: &str, new: &str) -> Answer<()> {
        let is_free = must_not_exist("\"$new\"");
        // Only a hard link is refused by the system itself when the name appears just now.
        let script = format!(
            "old={}; new={}; {is_free}; if [ -f \"$old\" ] && [ ! -L \"$old\" ] && \
             ln \"$old\" \"$new\" 2>/dev/null; then \
             rm -f \"$old\" || {{ rm -f \"$new\"; exit 1; }}; \
             else {is_free}; mv \"$old\" \"$new\"; fi",
            path_word(old),
            path_word(new)
        );
        self.run(&script).await.map(|_| ())
    }

    async fn set_attributes(&mut self, path: &str, attrs: &FileAttributes) -> Answer<()> {
        if attrs.mtime.is_some() {
            return Err(StatusCode::OpUnsupported);
        }
        let path = path_word(path);
        let mut steps = vec![must_exist(&path)];
        if let Some(size) = attrs.size {
            steps.push(format!(
                "dd if=/dev/null of={path} bs=1 seek={size} count=0 || exit 1"
            ));
        }
        // Before the mode: a new owner clears the setuid bit.
        if let Some((uid, gid)) = attrs.uid.zip(attrs.gid) {
            steps.push(format!("chown {uid}:{gid} {path} || exit 1"));
        }
        if let Some(mode) = attrs.permissions {
            steps.push(format!("chmod {:o} {path} || exit 1", mode & 0o7777));
        }
        self.run(&steps.join("; ")).await.map(|_| ())
    }

    fn take_file(&mut self, handle: &str) -> Answer<OpenFile> {
        let mut file = self.files.remove(handle).ok_or(StatusCode::Failure)?;
        file.last_used = Instant::now();
        Ok(file)
    }

    fn path_of(&self, handle: &str) -> Answer<String> {
        let file = self.files.get(handle).ok_or(StatusCode::Failure)?;
        Ok(file.path.clone())
    }
}

impl Handler for ShellFiles {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn open(
        &mut self,
        id: u32,
        path: String,
        flags: OpenFlags,
        attrs: FileAttributes,
    ) -> Answer<Handle> {
        let is_writer = flags.contains(OpenFlags::WRITE);
        if flags.contains(OpenFlags::APPEND) || flags.contains(OpenFlags::READ) == is_writer {
            return Err(StatusCode::OpUnsupported);
        }
        let mut file = OpenFile {
            path,
            is_writer,
            stream: None,
            position: 0,
            is_at_end: false,
            inode: None,
            failure: None,
            last_used: Instant::now(),
        };
        match is_writer {
            true => {
                self.open_writer(&file.path, flags, attrs.permissions)
                    .await?
            }
            false => self.open_reader(&mut file).await?,
        }
        let handle = self.next_handle();
        self.files.insert(handle.clone(), file);
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: String) -> Answer<Status> {
        if self.folders.remove(&handle).is_some() {
            return Ok(done(id));
        }
        let mut file = self.take_file(&handle)?;
        file.suspend().await;
        let result = file.failure.map_or(Ok(done(id)), Err);
        self.unless_lost(result).await
    }

    async fn read(&mut self, id: u32, handle: String, offset: u64, len: u32) -> Answer<Data> {
        let mut file = self.take_file(&handle)?;
        let bytes = self.read_from(&mut file, offset, len as usize).await;
        self.files.insert(handle, file);
        let data = self.unless_lost(bytes).await?;
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Answer<Status> {
        let mut file = self.take_file(&handle)?;
        let written = self.write_to(&mut file, offset, data).await;
        if let Err(error) = written {
            file.failure = Some(error);
            file.stream = None;
        }
        self.files.insert(handle, file);
        self.unless_lost(written).await?;
        Ok(done(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Answer<Attrs> {
        let attrs = self.attributes(&path, false).await?;
        Ok(Attrs { id, attrs })
    }

    async fn stat(&mut self, id: u32, path: String) -> Answer<Attrs> {
        let known = self.links.get_mut(&path).and_then(|link| link.attrs.take());
        let attrs = match known {
            Some(attrs) => attrs,
            None => self.attributes(&path, true).await?,
        };
        Ok(Attrs { id, attrs })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Answer<Attrs> {
        let path = self.path_of(&handle)?;
        self.stat(id, path).await
    }

    async fn setstat(&mut self, id: u32, path: String, attrs: FileAttributes) -> Answer<Status> {
        self.set_attributes(&path, &attrs).await?;
        Ok(done(id))
    }

    async fn fsetstat(&mut self, id: u32, handle: String, attrs: FileAttributes) -> Answer<Status> {
        let path = self.path_of(&handle)?;
        self.setstat(id, path, attrs).await
    }

    async fn opendir(&mut self, id: u32, path: String) -> Answer<Handle> {
        let files = self.list(&path).await?;
        let handle = self.next_handle();
        self.folders.insert(handle.clone(), files);
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Answer<Name> {
        let files = self.folders.get_mut(&handle).ok_or(StatusCode::Failure)?;
        match std::mem::take(files) {
            files if files.is_empty() => Err(StatusCode::Eof),
            files => Ok(Name { id, files }),
        }
    }

    async fn remove(&mut self, id: u32, path: String) -> Answer<Status> {
        self.run(&format!("rm {}", path_word(&path))).await?;
        Ok(done(id))
    }

    async fn mkdir(&mut self, id: u32, path: String, _: FileAttributes) -> Answer<Status> {
        self.run(&format!("mkdir {}", path_word(&path))).await?;
        Ok(done(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Answer<Status> {
        self.run(&format!("rmdir {}", path_word(&path))).await?;
        Ok(done(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Answer<Name> {
        let path = path_word(&path);
        let script =
            format!("if [ -d {path} ]; then cd {path} && pwd -P; else readlink -f {path}; fi");
        let output = self.run(&script).await?;
        one_name(id, output)
    }

    async fn readlink(&mut self, id: u32, path: String) -> Answer<Name> {
        if self.listed_links.contains(&path) {
            self.read_listed_links().await?;
        }
        let known = self.links.get_mut(&path);
        if let Some(target) = known.and_then(|link| link.target.take()) {
            return one_name(id, target.into_bytes());
        }
        let output = self.run(&format!("readlink {}", path_word(&path))).await?;
        one_name(id, output)
    }

    async fn rename(&mut self, id: u32, old: String, new: String) -> Answer<Status> {
        self.move_file(&old, &new).await?;
        Ok(done(id))
    }
}

/// A command on a channel of its own.
struct Command {
    input: Arc<ChannelWriteHalf<client::Msg>>,
    output: Output,
}

impl Command {
    /// Reads on meanwhile: a command that ended takes no more input, and one whose output
    /// is not read may stop.
    async fn send(&mut self, data: Vec<u8>) -> Answer<()> {
        let sending = self.input.data_bytes(data);
        tokio::pin!(sending);
        loop {
            tokio::select! {
                sent = &mut sending => return sent.map_err(|_| StatusCode::ConnectionLost),
                more = self.output.next() => more?,
            }
            if self.output.is_closed {
                return Err(self.output.error());
            }
        }
    }

    async fn run_to_end(&mut self, input: Vec<u8>, mark: &str) -> Answer<Vec<u8>> {
        self.send(input).await?;
        self.end().await?;
        self.output.skip_to(mark).await?;
        Ok(std::mem::take(&mut self.output.stdout))
    }

    /// Ends the input and waits for the exit status.
    async fn end(&mut self) -> Answer<()> {
        let _ = self.input.eof().await;
        while !self.output.is_closed {
            self.output.next().await?;
        }
        self.output.result()
    }
}

impl Drop for Command {
    fn drop(&mut self) {
        // russh does not close a dropped channel.
        let input = self.input.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = input.close().await;
            });
        }
    }
}

struct Output {
    reader: ChannelReadHalf,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_code: Option<u32>,
    is_closed: bool,
}

impl Output {
    async fn next(&mut self) -> Answer<()> {
        let message = tokio::time::timeout(SILENCE_LIMIT, self.reader.wait()).await;
        let Ok(message) = message else {
            tracing::warn!("the host did not answer in time");
            return Err(StatusCode::Failure);
        };
        match message {
            Some(ChannelMsg::Data { data }) => self.stdout.extend_from_slice(&data),
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => self.stderr.extend_from_slice(&data),
            Some(ChannelMsg::ExitStatus { exit_status }) => self.exit_code = Some(exit_status),
            Some(ChannelMsg::Failure) => {
                tracing::warn!("the host allows no commands");
                return Err(StatusCode::Failure);
            }
            // The exit status may come after EOF, so only this is the end.
            Some(ChannelMsg::Close) | None => self.is_closed = true,
            Some(_) => {}
        }
        Ok(())
    }

    /// Until `len` bytes wait here, or the command has ended.
    async fn fill(&mut self, len: usize) -> Answer<()> {
        while self.stdout.len() < len && !self.is_closed {
            self.next().await?;
        }
        Ok(())
    }

    async fn skip_to(&mut self, mark: &str) -> Answer<()> {
        loop {
            if let Some(at) = find(&self.stdout, mark.as_bytes()) {
                self.stdout.drain(..at + mark.len());
                return Ok(());
            }
            if self.is_closed {
                return Err(self.error());
            }
            self.next().await?;
        }
    }

    async fn line(&mut self) -> Answer<Vec<u8>> {
        while find(&self.stdout, b"\n").is_none() && !self.is_closed {
            self.next().await?;
        }
        let end = find(&self.stdout, b"\n").ok_or_else(|| self.error())?;
        let mut line: Vec<u8> = self.stdout.drain(..=end).collect();
        line.pop();
        Ok(line)
    }

    fn result(&self) -> Answer<()> {
        match self.exit_code {
            Some(0) => Ok(()),
            _ => Err(self.error()),
        }
    }

    fn error(&self) -> StatusCode {
        match self.exit_code {
            Some(_) => error_from(&String::from_utf8_lossy(&self.stderr)),
            None => StatusCode::ConnectionLost,
        }
    }
}

/// The status OpenSSH gives for the same reason. Tools end their message with it, behind
/// the name of the file, which may say anything.
fn error_from(stderr: &str) -> StatusCode {
    let last_line = stderr.lines().rev().find(|line| !line.trim().is_empty());
    let line = last_line.unwrap_or_default().trim();
    let reason = line.rsplit(": ").next().unwrap_or_default();
    let is_any = |parts: &[&str]| {
        let reason = reason.to_lowercase();
        parts.iter().any(|part| reason.contains(part))
    };
    if is_any(&[
        "no such file",
        "nonexistent",
        "not a directory",
        "symbolic links",
    ]) {
        StatusCode::NoSuchFile
    } else if is_any(&["permission denied", "not permitted"]) {
        StatusCode::PermissionDenied
    } else if is_any(&["name too long"]) {
        StatusCode::BadMessage
    } else {
        tracing::warn!(stderr, "a file command failed");
        StatusCode::Failure
    }
}

fn done(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

fn file(name: &str, attrs: FileAttributes) -> File {
    File {
        filename: name.to_string(),
        longname: String::new(),
        attrs,
    }
}

fn one_name(id: u32, mut output: Vec<u8>) -> Answer<Name> {
    if output.last() == Some(&b'\n') {
        output.pop();
    }
    match String::from_utf8(output) {
        Ok(name) if !name.is_empty() => Ok(Name {
            id,
            files: vec![File::dummy(name)],
        }),
        _ => Err(StatusCode::Failure),
    }
}

fn path_word(path: &str) -> String {
    shell_quote(&not_an_option(path))
}

fn not_an_option(path: &str) -> String {
    match path.starts_with('/') {
        true => path.to_string(),
        false => format!("./{path}"),
    }
}

fn is_link(attrs: &FileAttributes) -> bool {
    attrs.file_type() == FileType::Symlink
}

/// `ls` says what is wrong.
fn must_exist(path: &str) -> String {
    format!("[ -e {path} ] || ls -dL {path} >/dev/null || exit 1")
}

fn must_not_exist(path: &str) -> String {
    format!("if [ -e {path} ] || [ -L {path} ]; then echo 'File exists' >&2; exit 1; fi")
}

fn find(bytes: &[u8], wanted: &[u8]) -> Option<usize> {
    bytes.windows(wanted.len()).position(|part| part == wanted)
}

fn split_at_mark<'a>(output: &'a [u8], mark: &[u8]) -> (&'a [u8], &'a [u8]) {
    match find(output, mark) {
        Some(at) => (&output[..at], &output[at + mark.len()..]),
        None => (output, &[]),
    }
}

/// From lines of `./name/`. A name with a line break fits none of its lines and is left
/// out, and so is one that is not UTF-8: SFTP here has no way to say it.
fn listed_names(output: &[u8]) -> Vec<String> {
    let lines = output.split(|byte| *byte == b'\n');
    let names = lines.filter_map(|line| {
        let name = line.strip_prefix(b"./")?.strip_suffix(b"/")?;
        String::from_utf8(name.to_vec()).ok()
    });
    names.filter(|name| name != "." && name != "..").collect()
}

/// Gives each name its line of `ls`. The names without exactly one line come back: busybox
/// prints `?` for what is not ASCII, and a line break in a name can fake a line.
fn match_names<'a>(names: &'a [String], lines: &str, now: i64) -> (Vec<File>, Vec<&'a str>) {
    let known: HashSet<&str> = names.iter().map(String::as_str).collect();
    let mut found: HashMap<&str, Vec<FileAttributes>> = HashMap::new();
    for (attrs, text) in lines.lines().filter_map(|line| parse_ls_line(line, now)) {
        let is_link = is_link(&attrs);
        let arrows = text.match_indices(" -> ").filter(|_| is_link);
        let candidates = arrows.map(|(at, _)| &text[..at]).chain([text]);
        for name in candidates.filter_map(|name| known.get(name)) {
            found.entry(name).or_default().push(attrs.clone());
        }
    }
    let (mut files, mut unclear) = (Vec::new(), Vec::new());
    for name in names {
        match found.remove(name.as_str()).as_deref() {
            Some([attrs]) => files.push(file(name, attrs.clone())),
            _ => unclear.push(name.as_str()),
        }
    }
    (files, unclear)
}

/// The attributes, and the rest of the line: the name, and behind a link its target.
fn parse_ls_line(line: &str, now: i64) -> Option<(FileAttributes, &str)> {
    let mut rest = line;
    let mode = parse_mode(next_field(&mut rest)?)?;
    let _links: u64 = next_field(&mut rest)?.parse().ok()?;
    let uid = next_field(&mut rest)?.parse().ok();
    let gid = next_field(&mut rest)?.parse().ok();
    let size = next_field(&mut rest)?;
    let is_device = matches!(mode & 0o170000, 0o020000 | 0o060000);
    if is_device && size.ends_with(',') {
        next_field(&mut rest)?;
    }
    let size = match is_device {
        true => 0,
        false => size.parse().ok()?,
    };
    let mtime = parse_time(&mut rest, now)?;
    let attrs = FileAttributes {
        size: Some(size),
        uid,
        gid,
        permissions: Some(mode),
        mtime: Some(u32::try_from(mtime).unwrap_or(0)),
        ..FileAttributes::empty()
    };
    Some((attrs, rest.strip_prefix(' ')?))
}

fn next_field<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let text = rest.trim_start_matches(' ');
    let end = text.find(' ')?;
    *rest = &text[end..];
    Some(&text[..end])
}

/// `drwxr-sr-t`, with whatever mark for an ACL behind it.
fn parse_mode(text: &str) -> Option<u32> {
    let text = text.as_bytes();
    let kind = match text.first()? {
        b'-' => 0o100000,
        b'd' => 0o040000,
        b'l' => 0o120000,
        b'c' => 0o020000,
        b'b' => 0o060000,
        b'p' => 0o010000,
        b's' => 0o140000,
        _ => return None,
    };
    let mut mode = kind;
    for (index, letter) in text.get(1..10)?.iter().enumerate() {
        let bit = 0o400 >> index;
        // 4000 for the owner, 2000 for the group, 1000 for the rest.
        let special = 0o4000 >> (index / 3);
        mode |= match letter {
            b'-' => 0,
            b'r' | b'w' | b'x' => bit,
            b's' | b't' => bit | special,
            b'S' | b'T' => special,
            _ => return None,
        };
    }
    Some(mode)
}

/// `2026-12-28 18:50:40.1 +0000`, `Dec 28 18:50` or `Dec 28  2025`, all in UTC.
fn parse_time(rest: &mut &str, now: i64) -> Option<i64> {
    let first = next_field(rest)?;
    if first.contains('-') {
        let mut date = first.splitn(3, '-').map(|part| part.parse().ok());
        let day = ymd_to_unix(date.next()??, date.next()??, date.next()??);
        let time = parse_clock(next_field(rest)?)?;
        next_field(rest)?;
        return Some(day + time);
    }
    let month = MONTHS.iter().position(|month| *month == first)? as i64 + 1;
    let day = next_field(rest)?.parse().ok()?;
    let last = next_field(rest)?;
    if !last.contains(':') {
        return Some(ymd_to_unix(last.parse().ok()?, month, day));
    }
    let time = parse_clock(last)?;
    let (year, ..) = unix_to_ymd(now);
    let this_year = ymd_to_unix(year, month, day) + time;
    Some(match this_year > now + 86_400 {
        true => ymd_to_unix(year - 1, month, day) + time,
        false => this_year,
    })
}

/// Seconds of the day.
fn parse_clock(text: &str) -> Option<i64> {
    let whole = text.split('.').next()?;
    let mut parts = whole.split(':').map(|part| part.parse::<i64>().ok());
    let (hour, minute) = (parts.next()??, parts.next()??);
    let second = parts.next().unwrap_or(Some(0))?;
    Some(hour * 3600 + minute * 60 + second)
}

#[cfg(all(test, unix))]
mod tests;
