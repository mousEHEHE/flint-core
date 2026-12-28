//! What a stopped transfer needs to go on where it was. In memory, or as a [`SavedCheckpoint`].

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::ssh::{CancelFlag, TransferTarget};

/// Tells whether a source file is still the one the transfer began with.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SourceStamp {
    pub(crate) size: u64,
    mtime_nanos: u128,
}

impl SourceStamp {
    /// `None` when the server did not say one of the two (some send 0 for an unknown time).
    pub(crate) fn remote(size: Option<u64>, mtime: Option<u32>) -> Option<Self> {
        let mtime = mtime.filter(|mtime| *mtime > 0)?;
        Some(Self {
            size: size?,
            mtime_nanos: u128::from(mtime) * 1_000_000_000,
        })
    }

    pub(crate) fn local(meta: &std::fs::Metadata) -> Option<Self> {
        let modified = meta.modified().ok()?;
        let since_epoch = modified.duration_since(std::time::UNIX_EPOCH).ok()?;
        Some(Self {
            size: meta.len(),
            mtime_nanos: since_epoch.as_nanos(),
        })
    }
}

/// A file that a transfer will replace. What the server does not say is `None`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct TargetStamp {
    size: Option<u64>,
    mtime_nanos: Option<u128>,
}

impl TargetStamp {
    pub(crate) fn remote(size: Option<u64>, mtime: Option<u32>) -> Self {
        Self {
            size,
            mtime_nanos: SourceStamp::remote(Some(0), mtime).map(|stamp| stamp.mtime_nanos),
        }
    }

    pub(crate) fn local(meta: &std::fs::Metadata) -> Self {
        Self {
            size: Some(meta.len()),
            mtime_nanos: SourceStamp::local(meta).map(|stamp| stamp.mtime_nanos),
        }
    }
}

/// The part file of a transfer of one file, and how much of it is certain.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PartRecord {
    pub(crate) stamp: SourceStamp,
    pub(crate) target: TransferTarget,
    /// What stood at the target when the part began.
    replaces: Option<TargetStamp>,
    pub(crate) part: TransferTarget,
    /// What is still missing. A range starts later as its bytes arrive.
    missing: Vec<std::ops::Range<u64>>,
    /// The part file must be at least this long, or somebody else changed it.
    pub(crate) min_len: u64,
}

impl PartRecord {
    pub(crate) fn new(
        stamp: SourceStamp,
        target: TransferTarget,
        replaces: Option<TargetStamp>,
        part: TransferTarget,
        missing: Vec<std::ops::Range<u64>>,
    ) -> Self {
        Self {
            stamp,
            target,
            replaces,
            part,
            missing,
            min_len: 0,
        }
    }

    /// True when `now` stands at `target` and is not the file the transfer was to replace.
    pub(crate) fn would_lose(&self, target: &TransferTarget, now: Option<TargetStamp>) -> bool {
        now.is_some() && (now != self.replaces || *target != self.target)
    }

    pub(crate) fn missing(&self) -> Vec<std::ops::Range<u64>> {
        self.missing
            .iter()
            .filter(|range| !range.is_empty())
            .cloned()
            .collect()
    }

    pub(crate) fn done(&self) -> u64 {
        let missing: u64 = self
            .missing()
            .iter()
            .map(|range| range.end - range.start)
            .sum();
        self.stamp.size.saturating_sub(missing)
    }
}

/// A checkpoint as plain data, for the next start of the app. Unlike the checkpoint it owns no file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedCheckpoint {
    part: Option<PartRecord>,
    is_folder: bool,
    folder_size: u64,
    finished: HashMap<String, SourceStamp>,
}

#[derive(Default)]
struct State {
    part: Option<PartRecord>,
    is_folder: bool,
    /// All files of the folder together, 0 until they are counted.
    folder_size: u64,
    /// Source files of a folder that arrived whole, by path.
    finished: HashMap<String, SourceStamp>,
}

impl Drop for State {
    fn drop(&mut self) {
        remove_if_local(self.part.take());
    }
}

fn remove_if_local(part: Option<PartRecord>) {
    if let Some(TransferTarget::Local(path)) = part.map(|record| record.part) {
        let _ = std::fs::remove_file(path);
    }
}

/// Shared by the UI and the worker of one transfer. The local part file goes away with the last clone.
#[derive(Clone, Default)]
pub struct TransferCheckpoint {
    pub(crate) pause: CancelFlag,
    state: Arc<Mutex<State>>,
}

impl TransferCheckpoint {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// False until the worker knows that it can go on later.
    pub fn can_pause(&self) -> bool {
        let state = self.state();
        state.is_folder || state.part.is_some()
    }

    /// The worker stops at the next chunk and reports the transfer as canceled.
    pub fn request_pause(&self) {
        self.pause.store(true, Ordering::Relaxed);
    }

    pub fn is_pause_requested(&self) -> bool {
        self.pause.load(Ordering::Relaxed)
    }

    /// Something was transferred that need not be sent again.
    pub fn can_resume(&self) -> bool {
        let state = self.state();
        state.part.is_some() || !state.finished.is_empty()
    }

    /// Bytes that arrived, and all of them (0 when not known).
    pub fn progress(&self) -> (u64, u64) {
        let state = self.state();
        if let Some(record) = &state.part {
            return (record.done(), record.stamp.size);
        }
        let finished = state.finished.values().map(|stamp| stamp.size).sum();
        (finished, state.folder_size)
    }

    pub fn save(&self) -> SavedCheckpoint {
        let state = self.state();
        SavedCheckpoint {
            part: state.part.clone(),
            is_folder: state.is_folder,
            folder_size: state.folder_size,
            finished: state.finished.clone(),
        }
    }

    /// The part file belongs to the new checkpoint and goes away with it.
    pub fn restore(saved: SavedCheckpoint) -> Self {
        // It may be deleted later, so it must be a file that a transfer made.
        let part = saved.part.filter(|record| record.part.is_part_file());
        Self {
            pause: CancelFlag::default(),
            state: Arc::new(Mutex::new(State {
                part,
                is_folder: saved.is_folder,
                folder_size: saved.folder_size,
                finished: saved.finished,
            })),
        }
    }

    /// The part file stays where it is, for the next start of the app.
    pub fn leave_part(&self) {
        self.state().part = None;
    }

    /// Hand the progress to a new checkpoint. A worker that still holds the old one stops, and can no
    /// longer record, publish or remove anything.
    pub fn detach(&self) -> Self {
        self.request_pause();
        let state = std::mem::take(&mut *self.state());
        Self {
            pause: CancelFlag::default(),
            state: Arc::new(Mutex::new(state)),
        }
    }

    pub fn remove_local_part(&self) {
        let mut state = self.state();
        if matches!(&state.part, Some(record) if matches!(record.part, TransferTarget::Local(_))) {
            remove_if_local(state.part.take());
        }
    }

    pub(crate) fn begin_part(&self, record: PartRecord) {
        self.state().part = Some(record);
    }

    pub(crate) fn part(&self) -> Option<PartRecord> {
        self.state().part.clone()
    }

    /// `None` when another run took over since.
    pub(crate) fn take_part(&self) -> Option<PartRecord> {
        self.state().part.take()
    }

    /// Everything before `offset` in the range that ends at `end` is in the part file.
    pub(crate) fn note_done(&self, end: u64, offset: u64) {
        let mut state = self.state();
        let Some(record) = state.part.as_mut() else {
            return;
        };
        let Some(range) = record.missing.iter_mut().find(|range| range.end == end) else {
            return;
        };
        range.start = offset.clamp(range.start, end);
        record.min_len = record.min_len.max(range.start);
    }

    pub(crate) fn begin_folder(&self) {
        self.state().is_folder = true;
    }

    pub(crate) fn note_folder_size(&self, size: u64) {
        self.state().folder_size = size;
    }

    pub(crate) fn note_finished(&self, source: String, stamp: SourceStamp) {
        self.state().finished.insert(source, stamp);
    }

    pub(crate) fn is_finished(&self, source: &str, stamp: Option<SourceStamp>) -> bool {
        stamp.is_some() && self.state().finished.get(source).copied() == stamp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn record(part: PathBuf) -> PartRecord {
        PartRecord::new(
            SourceStamp::remote(Some(100), Some(5)).unwrap(),
            TransferTarget::Local(part.with_extension("done")),
            None,
            TransferTarget::Local(part),
            vec![0..50, 50..100],
        )
    }

    #[test]
    fn an_unknown_size_or_time_gives_no_stamp() {
        assert!(SourceStamp::remote(None, Some(5)).is_none());
        assert!(SourceStamp::remote(Some(5), None).is_none());
        assert!(SourceStamp::remote(Some(5), Some(0)).is_none());
        assert_ne!(
            SourceStamp::remote(Some(5), Some(1)),
            SourceStamp::remote(Some(5), Some(2))
        );
    }

    #[test]
    fn progress_is_kept_per_range_and_never_goes_back() {
        let checkpoint = TransferCheckpoint::default();
        assert!(!checkpoint.can_pause());
        checkpoint.begin_part(record("/nowhere/a.part".into()));
        checkpoint.note_done(100, 70);
        checkpoint.note_done(100, 60);
        checkpoint.note_done(50, 50);
        checkpoint.note_done(77, 77);

        let record = checkpoint.part().unwrap();
        assert_eq!(record.missing(), vec![70..100]);
        assert_eq!(record.done(), 70);
        assert_eq!(record.min_len, 70);
    }

    #[test]
    fn a_detached_worker_can_change_nothing() {
        let old = TransferCheckpoint::default();
        old.begin_part(record("/nowhere/a.part".into()));
        old.note_done(50, 10);
        let new = old.detach();

        assert!(old.is_pause_requested());
        assert!(!new.is_pause_requested());
        old.note_done(50, 40);
        assert!(old.take_part().is_none());
        assert_eq!(new.part().unwrap().done(), 10);
    }

    #[test]
    fn the_local_part_goes_with_the_last_clone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.part");
        std::fs::write(&path, "half").unwrap();
        let checkpoint = TransferCheckpoint::default();
        checkpoint.begin_part(record(path.clone()));
        let of_the_worker = checkpoint.clone();
        drop(checkpoint);
        assert!(path.exists());
        drop(of_the_worker);
        assert!(!path.exists());
    }

    #[test]
    fn a_restored_checkpoint_takes_only_part_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.txt");
        std::fs::write(&path, "not a part").unwrap();
        let checkpoint = TransferCheckpoint::default();
        checkpoint.begin_part(record(path.clone()));
        let saved = checkpoint.save();
        checkpoint.leave_part();
        let restored = TransferCheckpoint::restore(saved);
        assert!(!restored.can_resume());
        drop((checkpoint, restored));
        assert!(path.exists());
    }

    #[test]
    fn a_finished_file_counts_only_while_its_source_is_the_same() {
        let checkpoint = TransferCheckpoint::default();
        let stamp = SourceStamp::remote(Some(5), Some(9));
        checkpoint.note_finished("/a".into(), stamp.unwrap());
        assert!(checkpoint.is_finished("/a", stamp));
        assert!(!checkpoint.is_finished("/a", SourceStamp::remote(Some(5), Some(10))));
        assert!(!checkpoint.is_finished("/a", None));
        assert!(!checkpoint.is_finished("/b", None));
    }
}
