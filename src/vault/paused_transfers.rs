//! The transfers that go on after the app starts again. A file of this device, next to the vault,
//! sealed because it names hosts' folders and files.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::format::AeadBlob;
use super::{crypto, remove_file_if_present, storage, VaultError, VaultManager};
use crate::transfer_resume::SavedCheckpoint;

const KEY_PURPOSE: &str = "flint paused transfers v1";

/// An upload or a download between this computer and a saved host.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PausedTransfer {
    pub host: Uuid,
    pub is_upload: bool,
    pub source_path: String,
    pub target_dir: String,
    pub name: String,
    pub checkpoint: SavedCheckpoint,
}

#[derive(PartialEq)]
pub struct PausedTransfersFile {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
}

pub(super) fn path_beside(vault: &Path) -> PathBuf {
    vault.with_file_name("transfers.bin")
}

pub(super) fn remove_file(path: &Path) -> std::io::Result<()> {
    remove_file_if_present(&storage::tmp_path(path))?;
    remove_file_if_present(path)
}

impl PausedTransfersFile {
    /// A missing or broken file, or one of another vault, means no transfers.
    pub fn load(&self) -> Vec<PausedTransfer> {
        match self.read() {
            Ok(transfers) => transfers,
            Err(VaultError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                tracing::warn!(?e, "the paused transfers could not be read");
                Vec::new()
            }
        }
    }

    fn read(&self) -> Result<Vec<PausedTransfer>, VaultError> {
        let bytes = std::fs::read(&self.path)?;
        let blob = AeadBlob::from_bytes(&bytes)
            .ok_or_else(|| VaultError::Corrupted("the file is too short".into()))?;
        let cbor = crypto::decrypt(&self.key, &blob)?;
        ciborium::from_reader(&cbor[..])
            .map_err(|e| VaultError::Corrupted(format!("CBOR decode: {e}")))
    }

    pub fn save(&self, transfers: &[&PausedTransfer]) -> Result<(), VaultError> {
        if transfers.is_empty() {
            return Ok(remove_file(&self.path)?);
        }
        let mut cbor = Zeroizing::new(Vec::new());
        ciborium::into_writer(transfers, &mut *cbor)
            .map_err(|e| VaultError::Corrupted(format!("CBOR encode: {e}")))?;
        storage::write_atomically(&self.path, &crypto::encrypt(&self.key, &cbor).to_bytes())
    }
}

impl VaultManager {
    pub fn paused_transfers_file(&self) -> PausedTransfersFile {
        PausedTransfersFile {
            path: path_beside(&self.path),
            key: crypto::derive_subkey(&self.dek, KEY_PURPOSE),
        }
    }

    pub fn entry_ids(&self) -> HashSet<Uuid> {
        self.payload.entries.iter().map(|entry| entry.id).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer_resume::TransferCheckpoint;

    fn file(dir: &Path, key: u8) -> PausedTransfersFile {
        PausedTransfersFile {
            path: dir.join("transfers.bin"),
            key: Zeroizing::new([key; 32]),
        }
    }

    fn transfer() -> PausedTransfer {
        PausedTransfer {
            host: Uuid::new_v4(),
            is_upload: true,
            source_path: "/home/secret-plan.txt".into(),
            target_dir: "/srv".into(),
            name: "secret-plan.txt".into(),
            checkpoint: TransferCheckpoint::default().save(),
        }
    }

    #[test]
    fn saved_transfers_load_back_and_none_leave_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = file(dir.path(), 1);
        assert!(file.load().is_empty());

        let (first, second) = (transfer(), transfer());
        file.save(&[&first, &second]).unwrap();
        let loaded = file.load();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[1].host, second.host);
        assert_eq!(loaded[1].source_path, second.source_path);

        let bytes = std::fs::read(&file.path).unwrap();
        assert!(!bytes.windows(6).any(|window| window == b"secret"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&file.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        file.save(&[]).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_wrong_key_or_a_broken_file_gives_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let right = file(dir.path(), 1);
        right.save(&[&transfer()]).unwrap();
        assert!(file(dir.path(), 2).load().is_empty());

        let mut bytes = std::fs::read(&right.path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&right.path, &bytes).unwrap();
        assert!(right.load().is_empty());
        std::fs::write(&right.path, b"short").unwrap();
        assert!(right.load().is_empty());
    }
}
