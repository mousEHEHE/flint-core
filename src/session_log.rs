//! Records what a terminal prints to a text file, line by line.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use async_channel::{Receiver, Sender, WeakSender};

mod lines;

use lines::LineRecorder;

// shortcut: old recordings stay until the user deletes them, add a clean-up when folders grow
// too big.
const MAX_FILE_BYTES: usize = 100 * 1000 * 1000;
const LIMIT_NOTE: &str = "\n[Recording stopped: this file has reached 100 MB.]\n";

/// Pieces of output that may wait for the disk, 32 KB each at most.
const MAX_WAITING: usize = 64;

/// A write that takes longer means that the disk hangs.
const MAX_WAIT: Duration = Duration::from_secs(5);

enum LogInput {
    Output(Vec<u8>),
    Columns(u16),
}

/// The recording of one shell. Dropping it writes the last line and closes the file.
pub struct SessionLog {
    queue: Sender<LogInput>,
    failed: Sender<io::Error>,
    max_wait: Duration,
}

impl SessionLog {
    pub(crate) async fn output(&self, output: Vec<u8>) {
        self.push(LogInput::Output(output)).await;
    }

    pub(crate) async fn resize(&self, cols: u16) {
        self.push(LogInput::Columns(cols)).await;
    }

    /// A burst of output waits for the writer. A disk that hangs costs the recording, not the
    /// terminal. Once the queue is closed this returns at once.
    async fn push(&self, input: LogInput) {
        let sending = self.queue.send(input);
        if tokio::time::timeout(self.max_wait, sending).await.is_err() {
            self.queue.close();
            let error = io::Error::new(io::ErrorKind::TimedOut, "the disk is too slow");
            let _ = self.failed.try_send(error);
        }
    }
}

/// Every recording of the app, so that all can be ended at once.
pub struct SessionLogs {
    open: Mutex<Vec<(WeakSender<LogInput>, JoinHandle<()>)>>,
}

impl SessionLogs {
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self {
            open: Mutex::new(Vec::new()),
        }
    }

    /// The file is made in `folder` with the first line. The receiver gets the error that ended
    /// the recording, if one does.
    pub fn start(&self, folder: PathBuf, file_name: String) -> (SessionLog, Receiver<io::Error>) {
        let (queue, inputs) = async_channel::bounded(MAX_WAITING);
        let (failed, failure) = async_channel::bounded(1);
        let log = SessionLog {
            queue,
            failed: failed.clone(),
            max_wait: MAX_WAIT,
        };
        let writer_failed = failed.clone();
        let writer = std::thread::Builder::new()
            .name("session-log".to_string())
            .spawn(move || {
                if let Err(error) = record(inputs, &folder, &file_name, MAX_FILE_BYTES) {
                    tracing::error!(%error, folder = %folder.display(), "recording stopped");
                    let _ = writer_failed.try_send(error);
                }
            });
        match (writer, self.open.lock()) {
            (Ok(writer), Ok(mut open)) => {
                open.retain(|(_, writer)| !writer.is_finished());
                open.push((log.queue.downgrade(), writer));
            }
            (Err(error), _) => {
                let _ = failed.try_send(error);
            }
            _ => {}
        }
        (log, failure)
    }

    /// Ends every recording. What was printed until now still gets written.
    pub fn stop(&self) {
        let Ok(open) = self.open.lock() else { return };
        for queue in open.iter().filter_map(|(queue, _)| queue.upgrade()) {
            queue.close();
        }
    }

    /// `stop`, and waits for the files.
    pub fn finish(&self, timeout: Duration) {
        self.stop();
        let deadline = Instant::now() + timeout;
        let Ok(open) = self.open.lock() else { return };
        while open.iter().any(|(_, writer)| !writer.is_finished()) {
            if Instant::now() >= deadline {
                tracing::warn!("the last lines of a recording may be missing");
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// Runs until the queue closes, the file is full or the disk fails.
fn record(
    inputs: Receiver<LogInput>,
    folder: &Path,
    file_name: &str,
    max_bytes: usize,
) -> io::Result<()> {
    let mut recorder = LineRecorder::new();
    let mut file: Option<File> = None;
    let mut written = 0;
    loop {
        let input = inputs.recv_blocking();
        let is_over = input.is_err();
        match input {
            Ok(LogInput::Output(output)) => recorder.feed(&output),
            Ok(LogInput::Columns(cols)) => recorder.resize(cols),
            Err(_) => recorder.finish(),
        }
        let lines = recorder.take_finished();
        if !lines.is_empty() {
            let file = match &mut file {
                Some(file) => file,
                None => file.insert(create_file(folder, file_name)?),
            };
            written += lines.len();
            if written > max_bytes {
                return file.write_all(LIMIT_NOTE.as_bytes());
            }
            file.write_all(lines.as_bytes())?;
        }
        if is_over {
            return Ok(());
        }
    }
}

/// Only the user can open a folder made here.
pub fn create_folder(folder: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(folder)
}

/// "web.txt", or "web 2.txt" when that is taken.
fn create_file(folder: &Path, file_name: &str) -> io::Result<File> {
    create_folder(folder)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let stem = file_name.trim_end_matches(".txt");
    let mut path = folder.join(file_name);
    let mut number = 1;
    loop {
        match options.open(&path) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                number += 1;
                path = folder.join(format!("{stem} {number}.txt"));
            }
            opened => {
                tracing::info!(path = %path.display(), is_ok = opened.is_ok(), "recording a terminal");
                return opened;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(10);

    fn read(folder: &Path, name: &str) -> String {
        std::fs::read_to_string(folder.join(name)).unwrap()
    }

    #[tokio::test]
    async fn a_recording_is_private_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("a").join("logs");
        let logs = SessionLogs::new();
        for text in ["one\r\n$ ", "two\r\n", "three\r\n"] {
            let (log, _failure) = logs.start(folder.clone(), "web.txt".to_string());
            log.output(text.into()).await;
            drop(log);
            logs.finish(TIMEOUT);
        }
        assert_eq!(read(&folder, "web.txt"), "one\n$\n");
        assert_eq!(read(&folder, "web 2.txt"), "two\n");
        assert_eq!(read(&folder, "web 3.txt"), "three\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&folder), 0o700);
            assert_eq!(mode(&folder.join("web 2.txt")), 0o600);
        }
    }

    #[tokio::test]
    async fn a_finished_line_is_on_disk_while_the_shell_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let logs = SessionLogs::new();
        let (log, _failure) = logs.start(dir.path().to_path_buf(), "web.txt".to_string());
        log.output(b"done\r\nnot yet".to_vec()).await;
        let path = dir.path().join("web.txt");
        let deadline = Instant::now() + TIMEOUT;
        while std::fs::read_to_string(&path).unwrap_or_default() != "done\n" {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[tokio::test]
    async fn stop_ends_open_recordings_and_leaves_no_file_without_output() {
        let dir = tempfile::tempdir().unwrap();
        let logs = SessionLogs::new();
        let (log, failure) = logs.start(dir.path().to_path_buf(), "web.txt".to_string());
        let (_silent, _) = logs.start(dir.path().to_path_buf(), "silent.txt".to_string());
        log.output(b"before".to_vec()).await;
        logs.finish(TIMEOUT);
        log.output(b" after\r\n".to_vec()).await;
        assert_eq!(read(dir.path(), "web.txt"), "before\n");
        assert!(!dir.path().join("silent.txt").exists());
        assert!(failure.try_recv().is_err());
    }

    #[test]
    fn a_full_file_ends_with_a_note() {
        let dir = tempfile::tempdir().unwrap();
        let (queue, inputs) = async_channel::bounded(8);
        for text in ["12345\r\n", "67\r\n", "890\r\n", "x\r\n"] {
            queue.try_send(LogInput::Output(text.into())).unwrap();
        }
        record(inputs, dir.path(), "web.txt", 10).unwrap();
        assert_eq!(
            read(dir.path(), "web.txt"),
            format!("12345\n67\n{LIMIT_NOTE}")
        );
        assert!(queue.is_closed());
    }

    #[tokio::test]
    async fn a_failure_is_told_once_and_output_goes_on() {
        let dir = tempfile::tempdir().unwrap();
        let not_a_folder = dir.path().join("file");
        std::fs::write(&not_a_folder, "").unwrap();
        let logs = SessionLogs::new();
        let (log, failure) = logs.start(not_a_folder, "web.txt".to_string());
        log.output(b"one\r\n".to_vec()).await;
        logs.finish(TIMEOUT);
        for _ in 0..2 * MAX_WAITING {
            log.output(b"two\r\n".to_vec()).await;
        }
        drop(log);
        assert!(failure.recv().await.is_ok());
        assert!(failure.recv().await.is_err());
    }

    #[tokio::test]
    async fn a_burst_longer_than_the_queue_is_recorded_whole() {
        let dir = tempfile::tempdir().unwrap();
        let logs = SessionLogs::new();
        let (log, failure) = logs.start(dir.path().to_path_buf(), "web.txt".to_string());
        let mut expected = String::new();
        for number in 0..20 * MAX_WAITING {
            let lines = format!("line {number}\r\n").repeat(50);
            expected.push_str(&lines.replace('\r', ""));
            log.output(lines.into_bytes()).await;
        }
        drop(log);
        logs.finish(TIMEOUT);
        assert!(read(dir.path(), "web.txt") == expected);
        assert!(failure.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_disk_that_hangs_ends_the_recording_and_not_the_terminal() {
        let (queue, _inputs) = async_channel::bounded(2);
        let (failed, failure) = async_channel::bounded(1);
        let max_wait = Duration::from_millis(200);
        let log = SessionLog {
            queue,
            failed,
            max_wait,
        };
        let started = Instant::now();
        for _ in 0..100 {
            log.output(b"text".to_vec()).await;
        }
        // Only the first piece without a place waited.
        assert!(started.elapsed() >= max_wait);
        assert!(started.elapsed() < 10 * max_wait);
        assert_eq!(failure.try_recv().unwrap().kind(), io::ErrorKind::TimedOut);
        assert!(failure.try_recv().is_err());
    }

    #[tokio::test]
    async fn turning_recording_off_frees_a_waiting_terminal() {
        let (queue, _inputs) = async_channel::bounded(1);
        let (failed, failure) = async_channel::bounded(1);
        let log = SessionLog {
            queue: queue.clone(),
            failed,
            max_wait: TIMEOUT,
        };
        log.output(b"text".to_vec()).await;
        let started = Instant::now();
        let closing = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            queue.close();
        };
        tokio::join!(log.output(b"text".to_vec()), closing);
        assert!(started.elapsed() < TIMEOUT);
        assert!(failure.try_recv().is_err());
    }
}
