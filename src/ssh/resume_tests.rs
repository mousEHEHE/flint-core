//! Pause and resume against the `sftp-server` of OpenSSH, over a pipe that can be watched and cut.

use super::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const WRITE: u8 = 6;
const DATA: u8 = 103;

/// What happens to the packets that carry file bytes, counted from 1.
#[derive(Clone, Default)]
struct Plan {
    pause_at: Option<(u64, TransferCheckpoint)>,
    /// This packet and all later ones are lost, in both directions.
    cut_at: Option<u64>,
    /// Only this packet is lost; the ones behind it arrive.
    lose: Option<u64>,
    /// The source gets a new time when this packet passes.
    touch_at: Option<(u64, PathBuf)>,
}

#[derive(Default)]
struct Wire {
    /// Bytes of file content that crossed.
    bytes: AtomicU64,
    packets: AtomicU64,
    is_cut: AtomicBool,
    cut: tokio::sync::Notify,
}

fn sftp_server() -> Option<&'static str> {
    ["/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server"]
        .into_iter()
        .find(|path| Path::new(path).exists())
}

/// `None` from the reader ends the pump.
async fn pump(
    mut from: impl tokio::io::AsyncRead + Unpin,
    mut to: impl tokio::io::AsyncWrite + Unpin,
    kind: u8,
    plan: Plan,
    wire: Arc<Wire>,
) {
    while let Ok(len) = from.read_u32().await {
        let mut packet = vec![0u8; len as usize];
        if from.read_exact(&mut packet).await.is_err() {
            return;
        }
        let mut is_lost = false;
        if packet[0] == kind {
            let number = wire.packets.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some((at, checkpoint)) = &plan.pause_at {
                if number >= *at {
                    checkpoint.request_pause();
                }
            }
            if plan.cut_at.is_some_and(|at| number >= at) {
                wire.is_cut.store(true, Ordering::SeqCst);
                wire.cut.notify_one();
            }
            if let Some((_, source)) = plan.touch_at.as_ref().filter(|(at, _)| *at == number) {
                set_mtime(source, 1_700_000_005);
            }
            is_lost = plan.lose == Some(number);
            wire.bytes.fetch_add(len as u64, Ordering::SeqCst);
        }
        if is_lost || wire.is_cut.load(Ordering::SeqCst) {
            continue;
        }
        if to.write_u32(len).await.is_err() || to.write_all(&packet).await.is_err() {
            return;
        }
        let _ = to.flush().await;
    }
}

struct Server {
    sftp: std::rc::Rc<SftpSession>,
    wire: Arc<Wire>,
    _child: tokio::process::Child,
}

async fn connect(plan: Plan) -> Option<Server> {
    let mut child = tokio::process::Command::new(sftp_server()?)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let (client, middle) = tokio::io::duplex(1 << 20);
    let (from_client, to_client) = tokio::io::split(middle);
    let wire = Arc::<Wire>::default();
    let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    tokio::spawn(pump(from_client, stdin, WRITE, plan.clone(), wire.clone()));
    tokio::spawn(pump(stdout, to_client, DATA, plan, wire.clone()));
    let sftp = std::rc::Rc::new(SftpSession::new(client).await.unwrap());
    Some(Server {
        sftp,
        wire,
        _child: child,
    })
}

/// Bytes that differ at every offset a mix-up could produce.
fn content(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn set_mtime(path: &Path, secs: u64) {
    let time = std::time::UNIX_EPOCH + Duration::from_secs(secs);
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(time).unwrap();
}

fn track(checkpoint: &TransferCheckpoint) -> TransferTrack {
    TransferTrack::new(1, CancelFlag::default()).with_checkpoint(Some(checkpoint.clone()))
}

fn parts_in(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).unwrap();
    let paths = entries.map(|entry| entry.unwrap().path());
    paths
        .filter(|path| path.to_string_lossy().ends_with(PART_SUFFIX))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    Down,
    Up,
}

/// A source and a target folder, and one transfer between them.
struct Fixture {
    dir: tempfile::TempDir,
    way: Way,
    checkpoint: TransferCheckpoint,
}

impl Fixture {
    fn new(way: Way, bytes: &[u8]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        // `/var` is a link on macOS, and an upload writes to the real path.
        std::fs::create_dir(dir.path().join("to")).unwrap();
        let fixture = Self {
            dir,
            way,
            checkpoint: TransferCheckpoint::default(),
        };
        std::fs::write(fixture.source(), bytes).unwrap();
        set_mtime(&fixture.source(), 1_700_000_000);
        fixture
    }

    fn source(&self) -> PathBuf {
        self.dir.path().join("source.bin")
    }

    fn target(&self) -> PathBuf {
        self.dir.path().join("to/target.bin")
    }

    fn parts(&self) -> Vec<PathBuf> {
        parts_in(&self.dir.path().join("to"))
    }

    /// Run until the transfer ends, or its connection is cut and its task dropped.
    async fn run(&self, plan: Plan) -> Option<(anyhow::Result<usize>, u64)> {
        let server = connect(plan).await?;
        let track = track(&self.checkpoint);
        let (source, target) = (self.source(), self.target());
        let transfer = async {
            match self.way {
                Way::Down => {
                    let source = source.to_str().unwrap();
                    download(&server.sftp, source, &target, None, Some(&track)).await
                }
                Way::Up => {
                    let target = target.to_str().unwrap();
                    upload(&server.sftp, &source, target, None, Some(&track)).await
                }
            }
        };
        let result = tokio::select! {
            result = transfer => {
                settle_part(&server.sftp, &track, &result).await;
                result
            }
            // Let what was already on its way land, as on a real server.
            _ = async {
                server.wire.cut.notified().await;
                tokio::time::sleep(Duration::from_millis(30)).await;
            } => Err(anyhow::anyhow!("connection lost")),
        };
        Some((result, server.wire.bytes.load(Ordering::SeqCst)))
    }

    fn resume_later(&mut self) {
        self.checkpoint = self.checkpoint.detach();
    }

    async fn finish(&mut self) -> u64 {
        self.resume_later();
        let (result, bytes) = self.run(Plan::default()).await.unwrap();
        result.unwrap();
        assert_eq!(self.parts(), Vec::<PathBuf>::new());
        bytes
    }

    fn assert_whole(&self, case: &str) {
        let is_same =
            std::fs::read(self.source()).unwrap() == std::fs::read(self.target()).unwrap();
        assert!(is_same, "the copy differs from its source: {case}");
    }

    fn is_target_untouched(&self) -> bool {
        !self.target().exists()
    }
}

/// Big enough for eight ranges, small enough for one stream.
const BIG: usize = PARALLEL_DOWNLOAD_MIN as usize + 12_345;
const SMALL: usize = 5 * 1024 * 1024 + 77;

#[tokio::test]
async fn a_transfer_paused_or_cut_anywhere_goes_on_to_an_exact_copy() {
    if sftp_server().is_none() {
        return;
    }
    let mut has_saved_work = false;
    for (way, len) in [(Way::Down, BIG), (Way::Down, SMALL), (Way::Up, BIG)] {
        let bytes = content(len, 7);
        for at in [1, 2, 3, 7, 8, 9, 14, 16, 17, 20, 23, 27, 31, 33, 40] {
            for is_cut in [false, true] {
                let case = format!("{way:?} {len} at {at}, cut: {is_cut}");
                let mut fixture = Fixture::new(way, &bytes);
                let plan = match is_cut {
                    true => Plan {
                        cut_at: Some(at),
                        ..Plan::default()
                    },
                    false => Plan {
                        pause_at: Some((at, fixture.checkpoint.clone())),
                        ..Plan::default()
                    },
                };
                let (result, _) = fixture.run(plan).await.unwrap();
                if result.is_ok() {
                    // The pause came with the last bytes.
                    fixture.assert_whole(&case);
                    continue;
                }
                assert!(fixture.is_target_untouched(), "{case}");
                assert_eq!(fixture.parts().len(), 1, "{case}");
                let done = fixture.checkpoint.part().unwrap().done();
                let sent = fixture.finish().await;
                fixture.assert_whole(&case);
                assert!(
                    sent < len as u64 - done + 2 * TRANSFER_CHUNK as u64,
                    "{case}"
                );
                has_saved_work |= done > 0;
            }
        }
    }
    assert!(has_saved_work);
}

#[tokio::test]
async fn a_transfer_can_be_stopped_many_times() {
    if sftp_server().is_none() {
        return;
    }
    for way in [Way::Down, Way::Up] {
        let bytes = content(BIG, 21);
        let mut fixture = Fixture::new(way, &bytes);
        let mut stops = 0;
        loop {
            let plan = match stops % 2 {
                0 => Plan {
                    pause_at: Some((9, fixture.checkpoint.clone())),
                    ..Plan::default()
                },
                _ => Plan {
                    cut_at: Some(19),
                    ..Plan::default()
                },
            };
            let before = fixture.checkpoint.part().map_or(0, |record| record.done());
            if fixture.run(plan).await.unwrap().0.is_ok() {
                break;
            }
            assert!(fixture.checkpoint.part().unwrap().done() >= before);
            fixture.resume_later();
            stops += 1;
        }
        assert!(stops > 1);
        fixture.assert_whole("many stops");
        assert!(fixture.parts().is_empty());
    }
}

#[tokio::test]
async fn a_download_stopped_exactly_at_the_border_of_a_range_goes_on() {
    if sftp_server().is_none() {
        return;
    }
    let bytes = content(BIG, 3);
    let ranges = split_ranges(BIG as u64, PARALLEL_DOWNLOAD_HANDLES);
    for whole_ranges in 0..=ranges.len() {
        let mut fixture = Fixture::new(Way::Down, &bytes);
        let part = local_resumable_part_path(&fixture.target());
        // The ranges at the end are whole, the others hold nothing: the length alone says "all done".
        let first_whole = ranges.len() - whole_ranges;
        let mut on_disk = vec![0u8; BIG];
        for range in &ranges[first_whole..] {
            let range = range.start as usize..range.end as usize;
            on_disk[range.clone()].copy_from_slice(&bytes[range]);
        }
        std::fs::write(&part, on_disk).unwrap();
        let [target, part] = [fixture.target(), part].map(TransferTarget::Local);
        fixture.checkpoint.begin_part(PartRecord::new(
            SourceStamp::remote(Some(BIG as u64), Some(1_700_000_000)).unwrap(),
            target,
            None,
            part,
            ranges.clone(),
        ));
        for range in &ranges[first_whole..] {
            fixture.checkpoint.note_done(range.end, range.end);
        }
        fixture.finish().await;
        fixture.assert_whole(&format!("{whole_ranges} whole ranges"));
    }
}

/// A write is lost while later ones land, so the part file is long and has a hole.
#[tokio::test]
async fn an_upload_never_trusts_what_was_not_confirmed() {
    if sftp_server().is_none() {
        return;
    }
    for lost in [1, 9, 15] {
        let mut fixture = Fixture::new(Way::Up, &content(BIG, 5));
        let plan = Plan {
            lose: Some(lost),
            cut_at: Some(lost + 7),
            ..Plan::default()
        };
        let run = tokio::time::timeout(Duration::from_secs(1), fixture.run(plan)).await;
        assert!(run.is_err() || run.unwrap().unwrap().0.is_err());

        let record = fixture.checkpoint.part().unwrap();
        let hole = (lost - 1) * TRANSFER_CHUNK as u64;
        assert!(record.done() <= hole, "{} > {hole}", record.done());
        fixture.finish().await;
        fixture.assert_whole(&format!("lost write {lost}"));
    }
}

#[tokio::test]
async fn a_part_with_foreign_bytes_behind_the_confirmed_ones_is_overwritten() {
    if sftp_server().is_none() {
        return;
    }
    let mut fixture = Fixture::new(Way::Up, &content(BIG, 5));
    let pause = Plan {
        pause_at: Some((12, fixture.checkpoint.clone())),
        ..Plan::default()
    };
    fixture.run(pause).await.unwrap().0.unwrap_err();
    let done = fixture.checkpoint.part().unwrap().done();
    assert!(done > 0);
    let part = fixture.parts().remove(0);
    let mut on_disk = std::fs::read(&part).unwrap();
    on_disk.truncate(done as usize);
    on_disk.resize(BIG, 0xEE);
    std::fs::write(&part, on_disk).unwrap();

    fixture.finish().await;
    fixture.assert_whole("foreign tail");
}

#[tokio::test]
async fn a_changed_source_or_a_damaged_part_starts_over() {
    if sftp_server().is_none() {
        return;
    }
    let changes: [(&str, fn(&Fixture)); 5] = [
        ("same size, new time", |f| {
            std::fs::write(f.source(), content(BIG, 99)).unwrap();
            set_mtime(&f.source(), 1_700_000_001);
        }),
        ("new size, same time", |f| {
            std::fs::write(f.source(), content(BIG + 1, 98)).unwrap();
            set_mtime(&f.source(), 1_700_000_000);
        }),
        ("part is gone", |f| {
            std::fs::remove_file(f.parts().remove(0)).unwrap();
        }),
        ("part is too short", |f| {
            let part = std::fs::File::options()
                .write(true)
                .open(f.parts().remove(0))
                .unwrap();
            part.set_len(1000).unwrap();
        }),
        ("part is a link", |f| {
            let part = f.parts().remove(0);
            let elsewhere = f.dir.path().join("elsewhere");
            std::fs::write(&elsewhere, vec![1u8; BIG]).unwrap();
            std::fs::remove_file(&part).unwrap();
            std::os::unix::fs::symlink(elsewhere, part).unwrap();
        }),
    ];
    for way in [Way::Down, Way::Up] {
        for (name, change) in changes {
            let mut fixture = Fixture::new(way, &content(BIG, 5));
            let pause = Plan {
                pause_at: Some((14, fixture.checkpoint.clone())),
                ..Plan::default()
            };
            fixture.run(pause).await.unwrap().0.unwrap_err();
            assert!(fixture.checkpoint.part().unwrap().done() > 0);
            change(&fixture);

            let sent = fixture.finish().await;
            assert!(sent >= BIG as u64, "{way:?} {name}: only {sent} bytes sent");
            fixture.assert_whole(&format!("{way:?} {name}"));
            let elsewhere = fixture.dir.path().join("elsewhere");
            if elsewhere.exists() {
                assert_eq!(std::fs::read(elsewhere).unwrap(), vec![1u8; BIG]);
            }
        }
    }
}

/// The source changes while the rest is on its way: a mix of both must not be published.
#[tokio::test]
async fn a_source_that_changes_during_the_second_run_is_not_published() {
    if sftp_server().is_none() {
        return;
    }
    for way in [Way::Down, Way::Up] {
        let mut fixture = Fixture::new(way, &content(BIG, 5));
        let pause = Plan {
            pause_at: Some((9, fixture.checkpoint.clone())),
            ..Plan::default()
        };
        fixture.run(pause).await.unwrap().0.unwrap_err();
        fixture.resume_later();
        let touch = Plan {
            touch_at: Some((3, fixture.source())),
            ..Plan::default()
        };
        let error = fixture.run(touch).await.unwrap().0.unwrap_err();
        assert!(error.to_string().contains("changed"), "{error}");
        assert!(fixture.is_target_untouched());
        assert!(fixture.parts().is_empty());
    }
}

#[tokio::test]
async fn a_resumed_transfer_keeps_the_mode_and_the_link_of_the_file_it_replaces() {
    use std::os::unix::fs::PermissionsExt as _;

    if sftp_server().is_none() {
        return;
    }
    for way in [Way::Down, Way::Up] {
        let mut fixture = Fixture::new(way, &content(BIG, 5));
        let real = fixture.dir.path().join("to/real.bin");
        std::fs::write(&real, "old").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink("real.bin", fixture.target()).unwrap();
        let pause = Plan {
            pause_at: Some((12, fixture.checkpoint.clone())),
            ..Plan::default()
        };
        fixture.run(pause).await.unwrap().0.unwrap_err();
        assert_eq!(std::fs::read(&real).unwrap(), b"old");
        if way == Way::Up {
            // The waiting part is no more open than the file.
            let mode = std::fs::metadata(&fixture.parts()[0])
                .unwrap()
                .permissions();
            assert_eq!(mode.mode() & 0o777, 0o640);
        }
        fixture.finish().await;

        fixture.assert_whole("through a link");
        let link = std::fs::symlink_metadata(fixture.target()).unwrap();
        assert!(link.is_symlink());
        let mode = std::fs::metadata(&real).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
    }
}

/// Another transfer to the same target, whole or paused, uses a part file of its own.
#[tokio::test]
async fn a_paused_transfer_does_not_share_its_part() {
    if sftp_server().is_none() {
        return;
    }
    for way in [Way::Down, Way::Up] {
        let mut fixture = Fixture::new(way, &content(BIG, 5));
        let pause = Plan {
            pause_at: Some((12, fixture.checkpoint.clone())),
            ..Plan::default()
        };
        fixture.run(pause).await.unwrap().0.unwrap_err();
        let first = std::mem::take(&mut fixture.checkpoint).detach();

        let other_bytes = content(BIG, 77);
        let original = std::fs::read(fixture.source()).unwrap();
        std::fs::write(fixture.source(), &other_bytes).unwrap();
        let pause = Plan {
            pause_at: Some((12, fixture.checkpoint.clone())),
            ..Plan::default()
        };
        fixture.run(pause).await.unwrap().0.unwrap_err();
        assert_eq!(fixture.parts().len(), 2);

        std::fs::write(fixture.source(), &original).unwrap();
        set_mtime(&fixture.source(), 1_700_000_000);
        let second = std::mem::replace(&mut fixture.checkpoint, first.detach());
        fixture.run(Plan::default()).await.unwrap().0.unwrap();
        fixture.assert_whole("the first of two");
        assert_eq!(fixture.parts().len(), 1);
        drop(second);
    }
}

#[tokio::test]
async fn a_cancel_removes_the_part_also_after_a_pause() {
    if sftp_server().is_none() {
        return;
    }
    for way in [Way::Down, Way::Up] {
        let fixture = Fixture::new(way, &content(BIG, 5));
        let pause = Plan {
            pause_at: Some((9, fixture.checkpoint.clone())),
            ..Plan::default()
        };
        fixture.run(pause).await.unwrap().0.unwrap_err();
        assert_eq!(fixture.parts().len(), 1);
        let server = connect(Plan::default()).await.unwrap();
        discard_part(&server.sftp, &fixture.checkpoint).await;
        assert!(fixture.parts().is_empty());

        // A cancel that comes together with a pause wins.
        let fixture = Fixture::new(way, &content(BIG, 5));
        let track = track(&fixture.checkpoint);
        track.cancel.store(true, Ordering::Relaxed);
        fixture.checkpoint.request_pause();
        assert!(!track.is_pausing());
    }
}

/// The old worker was not dead after all: it must not publish or remove what the new one works on.
#[tokio::test]
async fn a_worker_that_was_given_up_leaves_the_part_alone() {
    if sftp_server().is_none() {
        return;
    }
    for way in [Way::Down, Way::Up] {
        let mut fixture = Fixture::new(way, &content(BIG, 5));
        let old = fixture.checkpoint.clone();
        let give_up = async {
            while !old.part().is_some_and(|record| record.done() > 0) {
                tokio::time::sleep(Duration::from_micros(200)).await;
            }
            old.detach()
        };
        let ((result, _), next) = tokio::join!(
            async { fixture.run(Plan::default()).await.unwrap() },
            give_up
        );
        assert!(result.unwrap_err().is::<TransferCanceled>());
        assert!(fixture.is_target_untouched());
        assert_eq!(fixture.parts().len(), 1);
        fixture.checkpoint = next;
        fixture.finish().await;
        fixture.assert_whole("after the old worker");
    }
}

/// Too long for a part file next to it, so it is written in place.
fn in_place_name() -> String {
    "x".repeat(250)
}

fn write_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    std::fs::create_dir_all(root.join("sub/deep")).unwrap();
    let mut files: Vec<(String, Vec<u8>)> = (0..40)
        .map(|i| {
            let folder = ["", "sub/", "sub/deep/"][i % 3];
            let len = 300 * 1024 + i * 7919;
            (format!("{folder}{i}.bin"), content(len, i as u64 + 1))
        })
        .collect();
    files.push((in_place_name(), content(6 * 1024 * 1024, 41)));
    for (name, bytes) in &files {
        std::fs::write(root.join(name), bytes).unwrap();
        set_mtime(&root.join(name), 1_700_000_000);
    }
    files
}

fn assert_same_tree(from: &Path, to: &Path, files: &[(String, Vec<u8>)]) {
    for (name, _) in files {
        let is_same =
            std::fs::read(from.join(name)).unwrap() == std::fs::read(to.join(name)).unwrap();
        assert!(is_same, "{name} differs");
    }
}

#[tokio::test]
async fn a_paused_folder_copies_only_what_is_left() {
    if sftp_server().is_none() {
        return;
    }
    for way in [Way::Down, Way::Up] {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        let files = write_tree(&from);
        let in_place = to.join(in_place_name());
        std::fs::create_dir(&to).unwrap();
        std::fs::write(&in_place, "old").unwrap();
        let total: u64 = files.iter().map(|(_, bytes)| bytes.len() as u64).sum();
        let (event_tx, event_rx) = async_channel::unbounded();
        let run = async |checkpoint: &TransferCheckpoint, plan: Plan| {
            let server = connect(plan).await.unwrap();
            let track = track(checkpoint);
            let (from_text, to_text) = (from.to_str().unwrap(), to.to_str().unwrap());
            let events = Some(&event_tx);
            let result = match way {
                Way::Down => download(&server.sftp, from_text, &to, events, Some(&track)).await,
                Way::Up => upload(&server.sftp, &from, to_text, events, Some(&track)).await,
            };
            let bytes = server.wire.bytes.load(Ordering::SeqCst);
            let ticks: Vec<u64> = std::iter::from_fn(|| event_rx.try_recv().ok())
                .filter_map(|event| match event {
                    SftpEvent::TransferProgress { done, total: t, .. } => {
                        assert_eq!(t, total);
                        Some(done)
                    }
                    _ => None,
                })
                .collect();
            (result, bytes, ticks)
        };

        let checkpoint = TransferCheckpoint::default();
        let pause = Plan {
            pause_at: Some((20, checkpoint.clone())),
            ..Plan::default()
        };
        let (result, _, _) = run(&checkpoint, pause).await;
        assert!(result.unwrap_err().is::<TransferCanceled>());
        assert!(checkpoint.can_resume());
        // It was on its way, and half of it would be a broken file.
        assert!(std::fs::read(&in_place).unwrap() == files.last().unwrap().1);
        let finished: u64 = files
            .iter()
            .filter(|(name, _)| to.join(name).exists())
            .map(|(_, bytes)| bytes.len() as u64)
            .sum();
        assert!(finished > 0 && finished < total);

        // One that arrived has changed since, and one copy was removed: both are sent again.
        let mut arrived = files.iter().filter(|(name, _)| to.join(name).exists());
        let changed = &arrived.next().unwrap().0;
        let removed = &arrived.next().unwrap().0;
        let again = std::fs::metadata(from.join(changed)).unwrap().len()
            + std::fs::metadata(from.join(removed)).unwrap().len();
        let new_bytes = content(
            std::fs::metadata(from.join(changed)).unwrap().len() as usize,
            500,
        );
        std::fs::write(from.join(changed), new_bytes).unwrap();
        std::fs::remove_file(to.join(removed)).unwrap();

        // As after a new start of the app.
        let checkpoint = TransferCheckpoint::restore(checkpoint.save());
        assert_eq!(checkpoint.progress(), (finished, total));
        let (result, bytes, ticks) = run(&checkpoint, Plan::default()).await;
        result.unwrap();
        assert_same_tree(&from, &to, &files);
        // A little more than the content: every packet has a head.
        let left = total - finished + again;
        assert!(
            bytes >= left && bytes < left + 100_000,
            "{way:?}: {bytes} for {left}"
        );
        assert!(ticks.iter().all(|done| *done <= total));
        assert!(ticks.is_sorted());
        for folder in ["", "sub", "sub/deep"] {
            assert!(parts_in(&to.join(folder)).is_empty());
        }
    }
}

/// The whole way: commands and events of a handle, as the app uses them.
#[tokio::test]
async fn a_handle_pauses_resumes_and_cancels() {
    if sftp_server().is_none() {
        return;
    }
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            for way in [Way::Down, Way::Up] {
                let mut fixture = Fixture::new(way, &content(BIG, 5));
                let start = async |fixture: &Fixture, plan: Plan, cancel: CancelFlag| {
                    let server = connect(plan).await.unwrap();
                    let (cmd_tx, cmd_rx) = async_channel::unbounded();
                    let (event_tx, event_rx) = async_channel::bounded(64);
                    let Server { sftp, _child, .. } = server;
                    let sftp = std::rc::Rc::into_inner(sftp).unwrap();
                    tokio::task::spawn_local(handle_sftp_commands(sftp, cmd_rx, event_tx));
                    let handle = SftpHandle {
                        cmd_tx,
                        event_rx: event_rx.clone(),
                        connection: async_channel::bounded(1).0.downgrade(),
                    };
                    let (source, target) = (fixture.source(), fixture.target());
                    let checkpoint = fixture.checkpoint.clone();
                    let text = |path: &Path| path.to_str().unwrap().to_string();
                    match way {
                        Way::Down => {
                            handle.download_resumable(text(&source), target, 4, cancel, checkpoint)
                        }
                        Way::Up => {
                            handle.upload_resumable(source, text(&target), 4, cancel, checkpoint)
                        }
                    }
                    let outcome = loop {
                        if let SftpEvent::TransferFinished { outcome, .. } =
                            event_rx.recv().await.unwrap()
                        {
                            break outcome;
                        }
                    };
                    (handle, outcome, _child)
                };
                let pause = |fixture: &Fixture| Plan {
                    pause_at: Some((9, fixture.checkpoint.clone())),
                    ..Plan::default()
                };
                let (_, outcome, _) = start(&fixture, pause(&fixture), Default::default()).await;
                assert!(matches!(outcome, TransferOutcome::Canceled));
                assert!(fixture.checkpoint.can_resume());

                fixture.resume_later();
                let (_, outcome, _) = start(&fixture, Plan::default(), Default::default()).await;
                assert!(matches!(outcome, TransferOutcome::Done { .. }));
                fixture.assert_whole("over a handle");

                std::fs::remove_file(fixture.target()).unwrap();
                fixture.checkpoint = TransferCheckpoint::default();
                start(&fixture, pause(&fixture), Default::default()).await;
                fixture.resume_later();
                let cancel = CancelFlag::default();
                cancel.store(true, Ordering::Relaxed);
                let (_, outcome, _) = start(&fixture, Plan::default(), cancel).await;
                assert!(matches!(outcome, TransferOutcome::Canceled));
                assert!(fixture.parts().is_empty());

                fixture.checkpoint = TransferCheckpoint::default();
                let (handle, _, _child) =
                    start(&fixture, pause(&fixture), Default::default()).await;
                assert_eq!(fixture.parts().len(), 1);
                handle.discard_part(fixture.checkpoint.clone());
                handle.finish_transfers().await.unwrap();
                assert!(fixture.parts().is_empty());
            }

            // A folder on its way when the tab closes: nobody holds the handle or reads events.
            let dir = tempfile::tempdir().unwrap();
            let (from, to) = (dir.path().join("from"), dir.path().join("to"));
            write_tree(&from);
            let Server { sftp, _child, .. } = connect(Plan::default()).await.unwrap();
            let (cmd_tx, cmd_rx) = async_channel::unbounded();
            let (event_tx, event_rx) = async_channel::bounded(64);
            let sftp = std::rc::Rc::into_inner(sftp).unwrap();
            tokio::task::spawn_local(handle_sftp_commands(sftp, cmd_rx, event_tx));
            let handle = SftpHandle {
                cmd_tx,
                event_rx,
                connection: async_channel::bounded(1).0.downgrade(),
            };
            let (cancel, checkpoint) = (CancelFlag::default(), TransferCheckpoint::default());
            let to_text = to.to_str().unwrap().to_string();
            handle.upload_resumable(from, to_text, 5, cancel.clone(), checkpoint.clone());
            while !to.exists() || parts_in(&to).is_empty() {
                tokio::time::sleep(Duration::from_micros(200)).await;
            }
            cancel.store(true, Ordering::Relaxed);
            handle.discard_part(checkpoint);
            let finished = handle.finish_transfers();
            drop(handle);
            finished.await.unwrap();
            for folder in ["", "sub", "sub/deep"] {
                assert_eq!(parts_in(&to.join(folder)), Vec::<PathBuf>::new());
            }
        })
        .await;
}

/// The app quits and starts again: only the sealed file and the part file are left.
#[tokio::test]
async fn a_transfer_goes_on_after_the_app_was_closed() {
    use crate::vault::format::KdfParams;
    use crate::vault::paused_transfers::PausedTransfer;
    use crate::vault::VaultManager;

    if sftp_server().is_none() {
        return;
    }
    for way in [Way::Down, Way::Up] {
        for is_running in [false, true] {
            let mut fixture = Fixture::new(way, &content(BIG, 5));
            let vault_path = fixture.dir.path().join("vault.bin");
            let password = secrecy::SecretString::new("pw".into());
            let kdf = KdfParams {
                m_cost: 256,
                t_cost: 1,
                p_cost: 1,
            };
            let (vault, _) = VaultManager::create_with_params(&vault_path, &password, kdf).unwrap();

            let quit = |checkpoint: &TransferCheckpoint| {
                let last = checkpoint.detach();
                let paused = PausedTransfer {
                    host: uuid::Uuid::new_v4(),
                    is_upload: way == Way::Up,
                    source_path: String::new(),
                    target_dir: String::new(),
                    name: String::new(),
                    checkpoint: last.save(),
                };
                vault.paused_transfers_file().save(&[&paused]).unwrap();
                last.leave_part();
            };
            if is_running {
                let running = fixture.checkpoint.clone();
                let quit_midway = async {
                    while running.progress().0 == 0 {
                        tokio::time::sleep(Duration::from_micros(200)).await;
                    }
                    quit(&running);
                };
                let (ended, ()) = tokio::join!(fixture.run(Plan::default()), quit_midway);
                ended.unwrap().0.unwrap_err();
            } else {
                let pause = Plan {
                    pause_at: Some((12, fixture.checkpoint.clone())),
                    ..Plan::default()
                };
                fixture.run(pause).await.unwrap().0.unwrap_err();
                quit(&fixture.checkpoint);
            }
            fixture.checkpoint = TransferCheckpoint::default();
            vault.lock();
            assert_eq!(fixture.parts().len(), 1, "{way:?}, running: {is_running}");

            let vault = VaultManager::unlock_with_password(&vault_path, &password).unwrap();
            let paused = vault.paused_transfers_file().load().remove(0);
            fixture.checkpoint = TransferCheckpoint::restore(paused.checkpoint);
            let (done, total) = fixture.checkpoint.progress();
            assert!(done > 0 && total == BIG as u64);
            let bytes = fixture.finish().await;
            fixture.assert_whole("after a new start");
            // Every packet has a head.
            assert!(
                bytes < total - done + 100_000,
                "{bytes} for {}",
                total - done
            );
        }
    }
}

/// Days may pass before a transfer goes on, and somebody may have used its name since.
#[tokio::test]
async fn a_resumed_transfer_replaces_only_the_file_that_was_there_from_the_start() {
    if sftp_server().is_none() {
        return;
    }
    let write_old = |fixture: &Fixture, bytes: &[u8], secs: u64| {
        std::fs::write(fixture.target(), bytes).unwrap();
        set_mtime(&fixture.target(), secs);
    };
    for way in [Way::Down, Way::Up] {
        for had_target in [false, true] {
            let case = format!("{way:?}, had a target: {had_target}");
            let paused = async || {
                let mut fixture = Fixture::new(way, &content(BIG, 5));
                if had_target {
                    write_old(&fixture, b"first", 1_600_000_000);
                }
                let pause = Plan {
                    pause_at: Some((12, fixture.checkpoint.clone())),
                    ..Plan::default()
                };
                fixture.run(pause).await.unwrap().0.unwrap_err();
                fixture.resume_later();
                fixture
            };

            let mut fixture = paused().await;
            fixture.finish().await;
            fixture.assert_whole(&case);

            let mut fixture = paused().await;
            // The same size, so only the time tells.
            write_old(&fixture, b"other", 1_600_000_009);
            // With a changed source it would start over, which must not replace the file either.
            for source_time in [1_700_000_005, 1_700_000_000] {
                set_mtime(&fixture.source(), source_time);
                let (result, _) = fixture.run(Plan::default()).await.unwrap();
                assert!(result.unwrap_err().is::<TargetChanged>(), "{case}");
                assert_eq!(std::fs::read(fixture.target()).unwrap(), b"other");
                assert_eq!(fixture.parts().len(), 1, "{case}");
            }

            std::fs::remove_file(fixture.target()).unwrap();
            std::fs::create_dir(fixture.target()).unwrap();
            let (result, _) = fixture.run(Plan::default()).await.unwrap();
            assert!(result.unwrap_err().is::<TargetChanged>(), "{case}");
            assert_eq!(fixture.parts().len(), 1, "{case}");

            std::fs::remove_dir(fixture.target()).unwrap();
            let (done, total) = fixture.checkpoint.progress();
            let bytes = fixture.finish().await;
            fixture.assert_whole(&case);
            assert!(
                done > 0 && bytes < total - done + 100_000,
                "{case}: {bytes}"
            );
        }
    }
}
