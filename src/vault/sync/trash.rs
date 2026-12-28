//! What this device lost: records deleted, or replaced by another device's version. Kept here
//! only, never synced. A team's records stay as long as this device has the team's vault.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Record, SyncState};
use crate::vault::format::{ProxyChoice, ServerEntry, VaultPayload};
use crate::vault::{unix_now, AuthMethod, VaultError, VaultManager};

pub const TRASH_DAYS: i64 = 30;
const MAX_ITEMS: usize = 200;
/// The vault file is written whole on every save.
const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrashReason {
    DeletedHere,
    DeletedElsewhere,
    /// An edit made here that lost to another device's.
    ReplacedElsewhere,
    /// The version a restored one took the place of.
    ReplacedByRestore,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct TrashItem {
    id: Uuid,
    pub(super) record: Record,
    /// Unix seconds.
    pub(super) at: i64,
    reason: TrashReason,
    /// `None` = personal.
    team_vault: Option<Uuid>,
}

impl std::fmt::Debug for TrashItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrashItem")
            .field("kind", &self.record.kind())
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// One line of the "Recently deleted" list, without secrets.
#[derive(Clone, Debug)]
pub struct TrashSummary {
    pub id: Uuid,
    pub name: String,
    /// "host", "key", "snippet" or "proxy".
    pub kind: &'static str,
    /// Unix seconds.
    pub at: i64,
    pub reason: TrashReason,
    /// The team it goes back to; `None` = personal.
    pub team_name: Option<String>,
}

impl VaultPayload {
    fn account(&self) -> Option<&SyncState> {
        self.sync.as_ref().or(self.signed_out.as_ref())
    }

    /// Keep the record under `id` as it is now. Does nothing for kinds the trash does not hold.
    pub(in crate::vault) fn keep_in_trash(&mut self, id: Uuid, reason: TrashReason) {
        let Some(record) = self.record(id) else {
            return;
        };
        let is_kept = matches!(
            record,
            Record::Entry(_) | Record::Key(_) | Record::Snippet(_) | Record::Proxy(_)
        );
        if !is_kept {
            return;
        }
        // On its own over the limit, it would only push everything else out.
        if record.to_cbor().len() > MAX_BYTES {
            tracing::warn!(%id, "a lost record is too large for the trash");
            return;
        }
        let team_vault = self
            .account()
            .and_then(|state| state.shared.get(&id))
            .copied();
        self.trash.push(TrashItem {
            id: Uuid::new_v4(),
            record,
            at: unix_now() as i64,
            reason,
            team_vault,
        });
        self.trim_trash();
    }

    /// The record is here just as it was thrown away, as after a move to another vault.
    pub(super) fn forget_if_back(&mut self, id: Uuid) {
        if !self.trash.iter().any(|item| item.record.id() == Some(id)) {
            return;
        }
        let live = self.record(id).map(|record| record.hash());
        self.trash
            .retain(|item| item.record.id() != Some(id) || Some(item.record.hash()) != live);
    }

    /// Drop what is old, over the limits, or of a team vault this device no longer has.
    /// Returns whether anything went.
    pub(in crate::vault) fn trim_trash(&mut self) -> bool {
        let mut trash = std::mem::take(&mut self.trash);
        let before = trash.len();
        let oldest = unix_now() as i64 - TRASH_DAYS * 24 * 60 * 60;
        let vaults = self.account().map(|state| &state.team_vaults);
        trash.retain(|item| {
            let is_reachable = item
                .team_vault
                .is_none_or(|id| vaults.is_some_and(|vaults| vaults.contains_key(&id)));
            item.at > oldest && is_reachable
        });
        trash.drain(..trash.len().saturating_sub(MAX_ITEMS));

        let mut bytes = 0;
        let fitting = trash
            .iter()
            .rev()
            .take_while(|item| {
                bytes += item.record.to_cbor().len();
                bytes <= MAX_BYTES
            })
            .count();
        trash.drain(..trash.len() - fitting);
        self.trash = trash;
        self.trash.len() != before
    }
}

impl VaultManager {
    /// Newest first.
    pub fn trash(&self) -> Vec<TrashSummary> {
        let team_name = |vault_id: Uuid| {
            let state = self.payload.account()?;
            let team = state
                .teams
                .get(&state.team_vaults.get(&vault_id)?.team_id)?;
            Some(team.vault_label(vault_id))
        };
        let summary = |item: &TrashItem| TrashSummary {
            id: item.id,
            name: name_of(&item.record),
            kind: item.record.kind(),
            at: item.at,
            reason: item.reason,
            team_name: item.team_vault.and_then(team_name),
        };
        self.payload.trash.iter().rev().map(summary).collect()
    }

    pub fn delete_from_trash(&mut self, item_id: Uuid) -> Result<(), VaultError> {
        self.payload.trash.retain(|item| item.id != item_id);
        self.save()
    }

    pub fn empty_trash(&mut self) -> Result<(), VaultError> {
        self.payload.trash.clear();
        self.save()
    }

    /// Put a record back as the newest edit, in the vault it came from. What has its place now
    /// goes to the trash.
    pub fn restore_from_trash(&mut self, item_id: Uuid) -> Result<(), VaultError> {
        self.batch(|vault| vault.restore(item_id))?
    }

    fn restore(&mut self, item_id: Uuid) -> Result<(), VaultError> {
        let position = self
            .payload
            .trash
            .iter()
            .position(|item| item.id == item_id)
            .ok_or(VaultError::NotInTrash)?;
        let team_vault = self.payload.trash[position].team_vault;
        if !self.can_restore_into(team_vault) {
            return Err(VaultError::TeamVaultClosed);
        }
        let mut record = self.payload.trash.remove(position).record;
        let Some(mut id) = record.id() else {
            return Ok(());
        };

        let mut updated_at = unix_now() as i64;
        if self.payload.record(id).is_some() {
            if self.vault_of_record(id) == team_vault {
                // A clock set back must not make the restored version the older one.
                let live = self.payload.updated_at(id).unwrap_or_default();
                updated_at = updated_at.max(live + 1);
                self.payload
                    .keep_in_trash(id, TrashReason::ReplacedByRestore);
            } else {
                // In another vault since: that one is not touched.
                id = Uuid::new_v4();
            }
        }
        match &mut record {
            Record::Entry(entry) => {
                if let Some(live) = self.payload.entries.iter().find(|live| live.id == id) {
                    entry.mark_cleared_since(live);
                }
                entry.id = id;
                entry.updated_at = updated_at;
                self.restore_key_of(entry);
                self.clear_lost_links(entry);
            }
            Record::Key(key) => {
                if let Some(live) = self.payload.keys.iter().find(|live| live.id == id) {
                    key.mark_cleared_since(live);
                }
                key.id = id;
                key.updated_at = updated_at;
            }
            Record::Snippet(snippet) => {
                snippet.id = id;
                snippet.updated_at = updated_at;
            }
            Record::Proxy(proxy) => proxy.id = id,
            _ => return Ok(()),
        }
        self.payload.put_record(record);
        self.set_vault_of_record(id, team_vault);
        Ok(())
    }

    fn can_restore_into(&self, team_vault: Option<Uuid>) -> bool {
        let state = self.payload.sync.as_ref();
        team_vault.is_none_or(|id| state.is_some_and(|state| state.team_vaults.contains_key(&id)))
    }

    /// Like `vault_of`, also after signing out.
    fn vault_of_record(&self, id: Uuid) -> Option<Uuid> {
        self.payload.account()?.shared.get(&id).copied()
    }

    fn set_vault_of_record(&mut self, id: Uuid, team_vault: Option<Uuid>) {
        let payload = &mut self.payload;
        let Some(state) = payload.sync.as_mut().or(payload.signed_out.as_mut()) else {
            return;
        };
        match team_vault {
            Some(vault_id) => state.shared.insert(id, vault_id),
            None => state.shared.remove(&id),
        };
    }

    /// The login key comes back with its host if it was deleted too.
    fn restore_key_of(&mut self, entry: &ServerEntry) {
        let Some(key_id) = login_key(entry).filter(|id| self.get_key(*id).is_err()) else {
            return;
        };
        let key = self
            .payload
            .trash
            .iter()
            .rfind(|item| item.record.id() == Some(key_id))
            .map(|item| item.id);
        if let Some(Err(e)) = key.map(|item_id| self.restore(item_id)) {
            tracing::warn!(%key_id, error = %e, "the login key of a restored host stays deleted");
        }
    }

    fn clear_lost_links(&self, entry: &mut ServerEntry) {
        let payload = &self.payload;
        entry.group = entry
            .group
            .filter(|id| payload.groups.iter().any(|group| group.id == *id));
        entry
            .tags
            .retain(|id| payload.tags.iter().any(|tag| tag.id == *id));
        if matches!(entry.proxy, ProxyChoice::Use(id) if self.get_proxy(id).is_err()) {
            entry.proxy = ProxyChoice::Default;
        }
        // Also when the jump host has come to depend on this one meanwhile.
        if self.check_jump_link(entry.id, entry.jump_host).is_err() {
            entry.jump_host = None;
        }
        let own = &entry.snippets;
        entry.startup_snippet = entry.startup_snippet.filter(|id| {
            own.iter().any(|snippet| snippet.id == *id) || self.get_snippet(*id).is_ok()
        });
    }
}

fn login_key(entry: &ServerEntry) -> Option<Uuid> {
    match entry.auth {
        AuthMethod::PrivateKey { key_id } => Some(key_id),
        _ => None,
    }
}

fn name_of(record: &Record) -> String {
    match record {
        Record::Entry(entry) if entry.label.is_empty() => entry.host.clone(),
        Record::Entry(entry) => entry.label.clone(),
        Record::Key(key) => key.name.clone(),
        Record::Snippet(snippet) => snippet.name.clone(),
        Record::Proxy(proxy) => proxy.name.clone(),
        _ => String::new(),
    }
}
