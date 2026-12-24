//! What a stopped transfer needs to go on where it was. Kept in memory only.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::ssh::{CancelFlag, TransferTarget};

/// Tells whether a source file is still the one the transfer began with.
#[derive(Clone, Copy, Debug, PartialEq)]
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

/// The part file of a transfer of one file, and how much of it is certain.
#[derive(Clone, Debug)]
pub(crate) struct PartRecord {
    pub(crate) stamp: SourceStamp,
    pub(crate) target: TransferTarget,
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
        part: TransferTarget,
        missing: Vec<std::ops::Range<u64>>,
    ) -> Self {
        Self {
            stamp,
            target,
            part,
            missing,
            min_len: 0,
        }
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

#[derive(Default)]
struct State {
    part: Option<PartRecord>,
    is_folder: bool,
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
