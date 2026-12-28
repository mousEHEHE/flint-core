//! Vault side of sync: the account, what the server already has, records as server items.
//! No network: the caller sends what `begin_sync` gives and passes answers to `finish_round`.

pub mod trash;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::format::{
    AeadBlob, Group, KdfParams, ProxyDef, ProxyRouting, ServerEntry, SettingsState, SidebarState,
    Snippet, SshKey, Tag, VaultPayload,
};
use super::{crypto, AuthMethod, NewVaultKeys, VaultError, VaultManager};
use trash::TrashReason;

/// The server refuses a larger item, and one refused item fails its whole batch.
pub const MAX_ITEM_BYTES: usize = 64 * 1024;

const ITEM_FORMAT: u8 = 1;
/// Raise it when a record gets a new field, and name the field in `as_format` and the record's
/// `restore_extras`: every device then reads its vaults again for what it had dropped.
/// 1 brought `color`, `totp` and `is_tmux`, 2 brought `is_legacy`,
/// `text_encoding`, `forward_x11` and a key's `certificate`.
const RECORD_FORMAT: u32 = 2;
const ITEM_KEY_PURPOSE: &str = "flint items v1";
const AUTH_KEY_PURPOSE: &str = "flint auth v1";
const RECOVERY_AUTH_KEY_PURPOSE: &str = "flint recovery auth v1";
const KEY_SEED_PURPOSE: &str = "flint key seed v1";
const COPY_ID_PURPOSE: &str = "flint personal copy id v1";

/// The proxy rule has no id of its own, so it syncs under this one.
const PROXY_ROUTING_ID: Uuid = Uuid::from_u128(0x666c696e_7470_4000_8000_726f7574696e);
/// The same for the sidebar.
const SIDEBAR_ID: Uuid = Uuid::from_u128(0x666c696e_7473_4000_8000_736964656261);
/// The same for the app settings.
const SETTINGS_ID: Uuid = Uuid::from_u128(0x666c696e_7473_4000_8000_73657474696e);
// shortcut: the newest 200 opens keep the sidebar record well under the 64 KiB item limit;
// raise it if someone keeps more than 200 hosts in recent use.
const MAX_SYNCED_RECENT: usize = 200;

/// Name shown for an unnamed team vault: the one made with the team.
pub const UNNAMED_VAULT: &str = "General";

/// Checked by the server instead of the password. Cannot be turned back into `kek`.
pub(crate) fn auth_key(kek: &[u8; 32]) -> [u8; 32] {
    *crypto::derive_subkey(kek, AUTH_KEY_PURPOSE)
}

/// The same for the recovery phrase.
pub(crate) fn recovery_auth_key(recovery_key: &[u8; 32]) -> [u8; 32] {
    *crypto::derive_subkey(recovery_key, RECOVERY_AUTH_KEY_PURPOSE)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SyncState {
    pub user_id: Uuid,
    pub github_login: String,
    /// `None` after the server refused the session: the user signs in again.
    pub session_token: Option<String>,
    pub vault_id: Uuid,
    /// Missing in older files: starts empty, and the next round matches records by id.
    #[serde(default)]
    personal: Ledger,
    /// A recovery done here that the server has not heard of; sent on the next sync.
    #[serde(default)]
    pending_recovery: Option<PendingRecovery>,
    /// What this account's team keys are made from. `None` until first needed.
    #[serde(default)]
    pub key_seed: Option<[u8; 32]>,
    /// Teams as last checked against their signed rosters.
    #[serde(default)]
    pub teams: BTreeMap<Uuid, TeamState>,
    #[serde(default)]
    team_vaults: BTreeMap<Uuid, TeamVault>,
    /// Record id to team vault id. A record not listed is personal.
    #[serde(default)]
    pub(super) shared: BTreeMap<Uuid, Uuid>,
    /// Invite links made on this device. Only it can check who used them.
    #[serde(default)]
    pub invites: BTreeMap<Uuid, InviteSecret>,
    /// Old to new id of hosts and keys kept when their team vault was lost.
    /// An open session still names its host by the old id.
    #[serde(default)]
    renamed: BTreeMap<Uuid, Uuid>,
    /// A team changed its keys and this device has not caught up.
    #[serde(skip)]
    is_behind_on_teams: bool,
}

impl SyncState {
    pub fn new(user_id: Uuid, github_login: String, session_token: String, vault_id: Uuid) -> Self {
        Self {
            user_id,
            github_login,
            session_token: Some(session_token),
            vault_id,
            personal: Ledger::new(),
            pending_recovery: None,
            key_seed: None,
            teams: BTreeMap::new(),
            team_vaults: BTreeMap::new(),
            shared: BTreeMap::new(),
            invites: BTreeMap::new(),
            renamed: BTreeMap::new(),
            is_behind_on_teams: false,
        }
    }

    fn ledger_mut(&mut self, vault_id: Uuid) -> Option<&mut Ledger> {
        if vault_id == self.vault_id {
            return Some(&mut self.personal);
        }
        self.team_vaults
            .get_mut(&vault_id)
            .map(|vault| &mut vault.ledger)
    }
}

impl std::fmt::Debug for SyncState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncState")
            .field("user_id", &self.user_id)
            .field("github_login", &self.github_login)
            .field("teams", &self.teams.len())
            .finish_non_exhaustive()
    }
}

/// What the server holds of one vault, as far as this device knows.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Ledger {
    /// Every server change up to this revision has been applied here.
    cursor: u64,
    items: BTreeMap<Uuid, SyncedItem>,
    /// The `RECORD_FORMAT` of the build that read the items. Only on this device.
    #[serde(default)]
    format: u32,
}

impl Ledger {
    fn new() -> Self {
        Self {
            format: RECORD_FORMAT,
            ..Self::default()
        }
    }

    /// Read by a build that knew other fields: pulled again from the start, and nothing is sent
    /// before that, as it would go out without the fields that build dropped.
    fn is_outdated(&self) -> bool {
        self.format != RECORD_FORMAT
    }

    fn pull_from(&self) -> u64 {
        if self.is_outdated() {
            0
        } else {
            self.cursor
        }
    }
}

/// A team this account is in. All but `name` and `logins` comes from the signed roster;
/// those two are unchecked labels from the server.
#[derive(Clone, Serialize, Deserialize)]
pub struct TeamState {
    pub name: String,
    /// The newest roster that passed every check, as signed.
    pub roster: Vec<u8>,
    pub logins: BTreeMap<Uuid, String>,
    /// In the roster but gone from the team: an admin device must sign them out and change keys.
    pub left: Vec<Uuid>,
    /// Team vaults in roster order, named if set. Copied so lists need not parse the roster.
    #[serde(default)]
    pub vault_names: Vec<(Uuid, Option<String>)>,
}

impl TeamState {
    pub fn vault_name(&self, vault_id: Uuid) -> String {
        let name = self
            .vault_names
            .iter()
            .find(|(id, _)| *id == vault_id)
            .and_then(|(_, name)| name.clone());
        name.unwrap_or_else(|| UNNAMED_VAULT.to_string())
    }

    /// The label shown next to a shared host.
    pub fn vault_label(&self, vault_id: Uuid) -> String {
        if self.vault_names.len() < 2 {
            return self.name.clone();
        }
        format!("{} / {}", self.name, self.vault_name(vault_id))
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct TeamVault {
    team_id: Uuid,
    key: [u8; 32],
    key_version: u64,
    ledger: Ledger,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InviteSecret {
    pub team_id: Uuid,
    pub link: String,
    pub secret: [u8; 32],
}

/// The roster this account joined a team at. Synced so the account's other devices
/// trust the same start, not the server's word.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TeamPin {
    pub team_id: Uuid,
    pub seq: u64,
    pub hash: [u8; 32],
}

/// An invite this account used and an admin has not accepted yet.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingJoin {
    pub id: Uuid,
    pub team_id: Uuid,
    pub secret: [u8; 32],
    /// Signing key of the link's maker. The roster that lets us in must be signed with it.
    #[serde(default)]
    pub inviter_key: Option<[u8; 32]>,
}

impl std::fmt::Debug for PendingJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingJoin")
            .field("team_id", &self.team_id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct VaultKey {
    pub vault_id: Uuid,
    pub key: [u8; 32],
    pub key_version: u64,
}

/// A record as the server last saw it.
#[derive(Clone, Serialize, Deserialize)]
struct SyncedItem {
    rev: u64,
    hash: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize)]
struct PendingRecovery {
    old_recovery_auth_key: [u8; 32],
    new_auth_key: [u8; 32],
    new_recovery_auth_key: [u8; 32],
}

/// One vault record in the form that is encrypted and sent.
#[derive(Clone, Serialize, Deserialize)]
enum Record {
    Entry(ServerEntry),
    Key(SshKey),
    Snippet(Snippet),
    Group(Group),
    Tag(Tag),
    Proxy(ProxyDef),
    ProxyRouting(ProxyRouting),
    Sidebar(SidebarState),
    Settings(SettingsState),
    Team(TeamPin),
    Join(PendingJoin),
    /// The marker a deleted item carries. The server refuses an empty blob.
    Deleted,
}

impl Record {
    fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.to_cbor()).into()
    }

    /// Only a system detected, or a host key trusted, since the version with `known_hash`: the
    /// app writes those by itself on a first connect, so losing them loses no edit.
    fn is_automatic_change(&self, known_hash: Option<[u8; 32]>) -> bool {
        let Record::Entry(entry) = self else {
            return false;
        };
        let without = |os: bool, host_key: bool| {
            let mut entry = entry.clone();
            entry.os = entry.os.filter(|_| !os);
            entry.host_key_fingerprint = entry.host_key_fingerprint.filter(|_| !host_key);
            Some(Record::Entry(entry).hash())
        };
        [(true, false), (false, true), (true, true)]
            .into_iter()
            .any(|(os, host_key)| without(os, host_key) == known_hash)
    }

    /// See [`ServerEntry::drop_code_secret`].
    fn drop_code_secret(&mut self) {
        if let Record::Entry(entry) = self {
            entry.drop_code_secret();
        }
    }

    /// This record as a build of an older `format` kept it.
    fn as_format(&self, format: u32) -> Record {
        let mut record = self.clone();
        match &mut record {
            Record::Entry(entry) => {
                if format < 2 {
                    entry.is_legacy = false;
                    entry.text_encoding = None;
                    entry.forward_x11 = false;
                    entry.had_legacy = false;
                }
                if format < 1 {
                    entry.color = None;
                    entry.totp = None;
                    entry.is_tmux = false;
                    entry.had_extras = false;
                }
            }
            Record::Key(key) if format < 2 => {
                key.certificate = None;
                key.had_certificate = false;
            }
            _ => {}
        }
        record
    }

    /// See [`ServerEntry::restore_extras`].
    fn restore_extras(&mut self, other: Option<&Record>) -> bool {
        match (self, other) {
            (Record::Entry(entry), Some(Record::Entry(other))) => entry.restore_extras(other),
            (Record::Key(key), Some(Record::Key(other))) => key.restore_extras(other),
            _ => false,
        }
    }

    fn kind(&self) -> &'static str {
        match self {
            Record::Entry(_) => "host",
            Record::Key(_) => "key",
            Record::Snippet(_) => "snippet",
            Record::Group(_) => "folder",
            Record::Tag(_) => "tag",
            Record::Proxy(_) => "proxy",
            Record::ProxyRouting(_) => "proxy routing",
            Record::Sidebar(_) => "sidebar",
            Record::Settings(_) => "settings",
            Record::Team(_) => "team",
            Record::Join(_) => "join",
            Record::Deleted => "deleted",
        }
    }

    fn to_cbor(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes).expect("a record always encodes to CBOR");
        bytes
    }

    /// A record this large is never sent, so it must not count as waiting.
    fn is_too_large(&self) -> bool {
        // Format byte, nonce and tag around the CBOR.
        self.to_cbor().len() + 1 + 24 + 16 > MAX_ITEM_BYTES
    }

    fn seal(&self, item_key: &[u8; 32], id: Uuid) -> Vec<u8> {
        // Bound to the id, so the server cannot hand out one item as another.
        let blob = crypto::seal(item_key, id.as_bytes(), &self.to_cbor());
        [&[ITEM_FORMAT][..], &blob.to_bytes()].concat()
    }

    /// `None` if this build cannot read it: damaged, or from a newer flint.
    fn open(item_key: &[u8; 32], id: Uuid, bytes: &[u8]) -> Option<Self> {
        let (format, rest) = bytes.split_first()?;
        if *format != ITEM_FORMAT {
            return None;
        }
        let blob = AeadBlob::from_bytes(rest)?;
        let cbor = crypto::open(item_key, id.as_bytes(), &blob).ok()?;
        let record: Record = ciborium::from_reader(&cbor[..]).ok()?;
        (record.id().is_none_or(|record_id| record_id == id)).then_some(record)
    }

    fn id(&self) -> Option<Uuid> {
        match self {
            Record::Entry(entry) => Some(entry.id),
            Record::Key(key) => Some(key.id),
            Record::Snippet(snippet) => Some(snippet.id),
            Record::Group(group) => Some(group.id),
            Record::Tag(tag) => Some(tag.id),
            Record::Proxy(proxy) => Some(proxy.id),
            Record::ProxyRouting(_) => Some(PROXY_ROUTING_ID),
            Record::Sidebar(_) => Some(SIDEBAR_ID),
            Record::Settings(_) => Some(SETTINGS_ID),
            Record::Team(pin) => Some(pin.team_id),
            Record::Join(join) => Some(join.id),
            Record::Deleted => None,
        }
    }

    /// Whether a local edit beats the server's version. Only hosts, snippets, keys and settings
    /// have an edit time; otherwise the server wins.
    fn is_newer_than(&self, server: &Record) -> bool {
        match (self, server) {
            (Record::Entry(mine), Record::Entry(theirs)) => mine.updated_at > theirs.updated_at,
            (Record::Snippet(mine), Record::Snippet(theirs)) => mine.updated_at > theirs.updated_at,
            (Record::Key(mine), Record::Key(theirs)) => mine.updated_at > theirs.updated_at,
            // Settings are one whole: merging two devices' themes field by field would mix them.
            (Record::Settings(mine), Record::Settings(theirs)) => {
                mine.updated_at > theirs.updated_at
            }
            // A pin only ever moves forward along the team's roster chain.
            (Record::Team(mine), Record::Team(theirs)) => mine.seq > theirs.seq,
            _ => false,
        }
    }
}

impl VaultPayload {
    /// Fills `public_key` on keys saved before it was stored. Only a fill, not an edit, so
    /// the synced hash moves along and nothing is sent. Unlock runs off the UI thread.
    pub(super) fn fill_public_keys(&mut self) {
        let empty: Vec<Uuid> = self
            .keys
            .iter()
            .filter(|key| key.public_key.is_empty())
            .map(|key| key.id)
            .collect();
        for id in empty {
            let before = self.record(id).map(|record| record.hash());
            if let Some(key) = self.keys.iter_mut().find(|key| key.id == id) {
                super::fill_public_key(key);
            }
            let after = self.record(id).map(|record| record.hash());
            let Some(state) = &mut self.sync else {
                continue;
            };
            let vault_id = state.shared.get(&id).copied().unwrap_or(state.vault_id);
            let synced = state
                .ledger_mut(vault_id)
                .and_then(|ledger| ledger.items.get_mut(&id));
            if let (Some(synced), Some(before), Some(after)) = (synced, before, after) {
                if synced.hash == before {
                    synced.hash = after;
                }
            }
        }
    }

    /// Every record as it is shared. Device-only fields (last opened, last folders, runs) are
    /// left out, so using a host does not count as editing it.
    fn records(&self) -> BTreeMap<Uuid, Record> {
        let mut records = BTreeMap::new();
        for entry in &self.entries {
            records.insert(entry.id, shared_entry(entry));
        }
        for snippet in &self.snippets {
            records.insert(snippet.id, shared_snippet(snippet));
        }
        for key in &self.keys {
            records.insert(key.id, Record::Key(key.clone()));
        }
        for group in &self.groups {
            records.insert(group.id, Record::Group(group.clone()));
        }
        for tag in &self.tags {
            records.insert(tag.id, Record::Tag(tag.clone()));
        }
        for proxy in &self.proxies {
            records.insert(proxy.id, Record::Proxy(proxy.clone()));
        }
        if self.has_proxy_rule() {
            records.insert(
                PROXY_ROUTING_ID,
                Record::ProxyRouting(self.proxy_routing.clone()),
            );
        }
        if let Some(sidebar) = self.sidebar_record() {
            records.insert(SIDEBAR_ID, sidebar);
        }
        if let Some(settings) = &self.settings {
            records.insert(SETTINGS_ID, Record::Settings(settings.clone()));
        }
        for pin in &self.team_pins {
            records.insert(pin.team_id, Record::Team(pin.clone()));
        }
        for join in &self.joins {
            records.insert(join.id, Record::Join(join.clone()));
        }
        records
    }

    /// The records of one vault: a team vault's, or with `None` the personal ones.
    fn records_in(&self, team_vault: Option<Uuid>) -> BTreeMap<Uuid, Record> {
        let shared = self.sync.as_ref().map(|state| &state.shared);
        let mut records = self.records();
        records.retain(|id, _| shared.and_then(|shared| shared.get(id)).copied() == team_vault);
        // The last guard: what is sent to a team comes from here.
        if team_vault.is_some() {
            records.values_mut().for_each(Record::drop_code_secret);
        }
        records
    }

    /// One record in its shared form, without copying the rest of the vault.
    fn record(&self, id: Uuid) -> Option<Record> {
        if id == PROXY_ROUTING_ID {
            return self
                .has_proxy_rule()
                .then(|| Record::ProxyRouting(self.proxy_routing.clone()));
        }
        if id == SIDEBAR_ID {
            return self.sidebar_record();
        }
        if id == SETTINGS_ID {
            return self.settings.clone().map(Record::Settings);
        }
        if let Some(entry) = self.entries.iter().find(|e| e.id == id) {
            return Some(shared_entry(entry));
        }
        if let Some(snippet) = self.snippets.iter().find(|s| s.id == id) {
            return Some(shared_snippet(snippet));
        }
        let key = self
            .keys
            .iter()
            .find(|k| k.id == id)
            .cloned()
            .map(Record::Key);
        let group = || {
            self.groups
                .iter()
                .find(|g| g.id == id)
                .cloned()
                .map(Record::Group)
        };
        let tag = || {
            self.tags
                .iter()
                .find(|t| t.id == id)
                .cloned()
                .map(Record::Tag)
        };
        let proxy = || {
            self.proxies
                .iter()
                .find(|p| p.id == id)
                .cloned()
                .map(Record::Proxy)
        };
        let pin = || {
            self.team_pins
                .iter()
                .find(|p| p.team_id == id)
                .cloned()
                .map(Record::Team)
        };
        let join = || {
            self.joins
                .iter()
                .find(|j| j.id == id)
                .cloned()
                .map(Record::Join)
        };
        key.or_else(group)
            .or_else(tag)
            .or_else(proxy)
            .or_else(pin)
            .or_else(join)
    }

    /// Give a host or key the id `new` and repoint what referred to it. Hosts in
    /// `still_shared` are not repointed: a personal copy would break them for the team.
    fn give_new_id(&mut self, old: Uuid, new: Uuid, still_shared: &BTreeSet<Uuid>) {
        // A copy exists already (another device, or an earlier loss): keep the newer of the two.
        // An edit here not yet pushed then goes on top of the copy.
        if let (Some(mine), Some(copy)) = (self.updated_at(old), self.updated_at(new)) {
            let dropped = if mine > copy { new } else { old };
            self.keys.retain(|key| key.id != dropped);
            self.entries.retain(|entry| entry.id != dropped);
        }
        for key in &mut self.keys {
            if key.id == old {
                key.id = new;
            }
        }
        for entry in &mut self.entries {
            if entry.id == old {
                entry.id = new;
            }
            if still_shared.contains(&entry.id) {
                continue;
            }
            if entry.jump_host == Some(old) {
                entry.jump_host = Some(new);
            }
            if matches!(entry.auth, AuthMethod::PrivateKey { key_id } if key_id == old) {
                entry.auth = AuthMethod::PrivateKey { key_id: new };
            }
        }
        for id in &mut self.proxy_routing.server_set {
            if *id == old {
                *id = new;
            }
        }
    }

    fn updated_at(&self, id: Uuid) -> Option<i64> {
        let key = self.keys.iter().find(|key| key.id == id);
        let entry = self.entries.iter().find(|entry| entry.id == id);
        let snippet = self.snippets.iter().find(|snippet| snippet.id == id);
        key.map(|key| key.updated_at)
            .or_else(|| entry.map(|entry| entry.updated_at))
            .or_else(|| snippet.map(|snippet| snippet.updated_at))
    }

    /// Whether a folder or tag is still in use here.
    fn is_label_in_use(&self, id: Uuid) -> bool {
        self.entries
            .iter()
            .any(|e| e.group == Some(id) || e.tags.contains(&id))
            || self.groups.iter().any(|g| g.parent_id == Some(id))
    }

    /// An unset rule is not worth an item, and from a new device it would fight the server's.
    fn has_proxy_rule(&self) -> bool {
        let rule = &self.proxy_routing;
        let is_untouched = rule.default_proxy.is_none() && rule.server_set.is_empty();
        let is_known = self
            .sync
            .as_ref()
            .is_some_and(|s| s.personal.items.contains_key(&PROXY_ROUTING_ID));
        is_known || !is_untouched
    }

    /// The sidebar with the opens of every host. Only an item once there is something in it,
    /// so a vault from before sidebar sync sends its recents, and a new device sends nothing.
    fn sidebar_record(&self) -> Option<Record> {
        let mut sidebar = self.sidebar.clone();
        for entry in &self.entries {
            if let Some(opened_at) = entry.last_opened_at {
                let recent = sidebar.recent.entry(entry.id).or_default();
                *recent = (*recent).max(opened_at);
            }
        }
        sidebar.recent = newest_opens(sidebar.recent);
        let is_empty = sidebar.layout.is_none() && sidebar.recent.is_empty();
        (!is_empty).then_some(Record::Sidebar(sidebar))
    }

    fn put_record(&mut self, record: Record) {
        match record {
            Record::Entry(mut entry) => {
                // A recent may arrive before its host.
                entry.last_opened_at = self.sidebar.recent.get(&entry.id).copied();
                if let Some(mine) = self.entries.iter().find(|e| e.id == entry.id) {
                    entry.last_opened_at = entry.last_opened_at.max(mine.last_opened_at);
                    entry.last_remote_dir = mine.last_remote_dir.clone();
                    entry.last_local_dir = mine.last_local_dir.clone();
                }
                upsert(&mut self.entries, entry, |e| e.id);
            }
            Record::Snippet(mut snippet) => {
                if let Some(mine) = self.snippets.iter().find(|s| s.id == snippet.id) {
                    snippet.usages = mine.usages.clone();
                }
                upsert(&mut self.snippets, snippet, |s| s.id);
            }
            Record::Key(key) => upsert(&mut self.keys, key, |k| k.id),
            Record::Group(group) => upsert(&mut self.groups, group, |g| g.id),
            Record::Tag(tag) => upsert(&mut self.tags, tag, |t| t.id),
            Record::Proxy(proxy) => upsert(&mut self.proxies, proxy, |p| p.id),
            Record::ProxyRouting(rule) => self.proxy_routing = rule,
            Record::Sidebar(sidebar) => {
                for entry in &mut self.entries {
                    let opened_at = sidebar.recent.get(&entry.id).copied();
                    entry.last_opened_at = entry.last_opened_at.max(opened_at);
                }
                self.sidebar = sidebar;
            }
            Record::Settings(settings) => self.settings = Some(settings),
            Record::Team(pin) => upsert(&mut self.team_pins, pin, |p| p.team_id),
            Record::Join(join) => upsert(&mut self.joins, join, |j| j.id),
            Record::Deleted => {}
        }
    }

    fn remove_record(&mut self, id: Uuid) {
        if id == PROXY_ROUTING_ID {
            self.proxy_routing = ProxyRouting::default();
            return;
        }
        if id == SIDEBAR_ID {
            self.sidebar = SidebarState::default();
            return;
        }
        if id == SETTINGS_ID {
            self.settings = None;
            return;
        }
        self.sidebar.forget(id);
        self.entries.retain(|e| e.id != id);
        self.snippets.retain(|s| s.id != id);
        self.keys.retain(|k| k.id != id);
        self.groups.retain(|g| g.id != id);
        self.tags.retain(|t| t.id != id);
        self.proxies.retain(|p| p.id != id);
        self.team_pins.retain(|p| p.team_id != id);
        self.joins.retain(|j| j.id != id);
    }
}

fn is_edited(ledger: &Ledger, records: &BTreeMap<Uuid, Record>) -> bool {
    ledger.items.keys().any(|id| !records.contains_key(id))
        || records.iter().any(|(id, record)| {
            let is_edited = ledger
                .items
                .get(id)
                .is_none_or(|known| known.hash != record.hash());
            is_edited && !record.is_too_large()
        })
}

/// The changes that bring the server's copy of a vault up to `records`.
fn outgoing(
    ledger: &Ledger,
    records: &BTreeMap<Uuid, Record>,
    item_key: &[u8; 32],
) -> Vec<OutgoingChange> {
    let mut changes = Vec::new();
    if ledger.is_outdated() {
        return changes;
    }
    for (id, record) in records {
        let known = ledger.items.get(id);
        let hash = record.hash();
        if known.is_some_and(|known| known.hash == hash) {
            continue;
        }
        if record.is_too_large() {
            tracing::warn!(%id, "record is too large to sync, skipping it");
            continue;
        }
        let blob = record.seal(item_key, *id);
        let base_rev = known.map_or(0, |known| known.rev);
        changes.push(OutgoingChange {
            id: *id,
            base_rev,
            is_deleted: false,
            blob,
            hash,
        });
    }
    for (id, known) in &ledger.items {
        if records.contains_key(id) {
            continue;
        }
        changes.push(OutgoingChange {
            id: *id,
            base_rev: known.rev,
            is_deleted: true,
            blob: Record::Deleted.seal(item_key, *id),
            hash: [0; 32],
        });
    }
    changes
}

/// A skipped item still moves the known rev, so a local edit pushes on top of it instead of
/// conflicting every round.
fn skip(ledger: &mut Ledger, item: &PulledItem) {
    if let Some(known) = ledger.items.get_mut(&item.id) {
        known.rev = item.rev;
    }
}

/// Re-encrypt a team vault item under the next key. One that does not open becomes a
/// deletion: any member can write a broken item, and it must not block a key change.
/// Also returns whether the new item is a deletion.
pub fn reseal_item(
    old_key: &[u8; 32],
    new_key: &[u8; 32],
    id: Uuid,
    blob: &[u8],
    is_deleted: bool,
) -> (Vec<u8>, bool) {
    let old_item_key = crypto::derive_subkey(old_key, ITEM_KEY_PURPOSE);
    let new_item_key = crypto::derive_subkey(new_key, ITEM_KEY_PURPOSE);
    let mut record = Record::open(&old_item_key, id, blob).unwrap_or_else(|| {
        tracing::warn!(%id, "an item does not open under the old team key and is dropped");
        Record::Deleted
    });
    record.drop_code_secret();
    let is_deleted = is_deleted || matches!(record, Record::Deleted);
    (record.seal(&new_item_key, id), is_deleted)
}

/// Both devices' changes to the sidebar: the later layout edit, and every host's newest open.
fn merge_sidebar(mine: &SidebarState, theirs: &SidebarState) -> SidebarState {
    let (winner, other) = if mine.updated_at > theirs.updated_at {
        (mine, theirs)
    } else {
        (theirs, mine)
    };
    let mut layout = winner.layout.clone().or_else(|| other.layout.clone());
    // Both carried over from before sync: keep the pins of both devices.
    let is_carried_over = mine.updated_at == 0 && theirs.updated_at == 0;
    if let (true, Some(layout), Some(my_layout)) = (is_carried_over, &mut layout, &mine.layout) {
        for id in &my_layout.pinned {
            if !layout.pinned.contains(id) {
                layout.pinned.push(*id);
            }
        }
    }
    let mut recent = theirs.recent.clone();
    for (id, opened_at) in &mine.recent {
        let newest = recent.entry(*id).or_default();
        *newest = (*newest).max(*opened_at);
    }
    SidebarState {
        layout,
        updated_at: winner.updated_at,
        recent: newest_opens(recent),
    }
}

fn newest_opens(recent: BTreeMap<Uuid, i64>) -> BTreeMap<Uuid, i64> {
    if recent.len() <= MAX_SYNCED_RECENT {
        return recent;
    }
    let mut by_time: Vec<(Uuid, i64)> = recent.into_iter().collect();
    by_time.sort_by_key(|(id, opened_at)| (std::cmp::Reverse(*opened_at), *id));
    by_time.truncate(MAX_SYNCED_RECENT);
    by_time.into_iter().collect()
}

fn shared_entry(entry: &ServerEntry) -> Record {
    let mut entry = entry.clone();
    entry.last_opened_at = None;
    entry.last_remote_dir = None;
    entry.last_local_dir = None;
    Record::Entry(entry)
}

fn shared_snippet(snippet: &Snippet) -> Record {
    let mut snippet = snippet.clone();
    snippet.usages.clear();
    Record::Snippet(snippet)
}

fn upsert<T>(records: &mut Vec<T>, record: T, id: impl Fn(&T) -> Uuid) {
    match records.iter().position(|r| id(r) == id(&record)) {
        Some(position) => records[position] = record,
        None => records.push(record),
    }
}

/// What one sync round sends. Made by [`VaultManager::begin_sync`].
pub struct SyncJob {
    pub session_token: String,
    pub vault_id: Uuid,
    /// The version of the vault key the changes are encrypted under.
    pub key_version: u64,
    pub cursor: u64,
    pub changes: Vec<OutgoingChange>,
}

pub struct OutgoingChange {
    pub id: Uuid,
    /// The server revision this edit was made on top of; 0 for a new item.
    pub base_rev: u64,
    pub is_deleted: bool,
    pub blob: Vec<u8>,
    hash: [u8; 32],
}

impl OutgoingChange {
    pub fn accepted_at(&self, rev: u64) -> PushedItem {
        PushedItem {
            id: self.id,
            rev,
            is_deleted: self.is_deleted,
            hash: self.hash,
        }
    }
}

pub struct PulledItem {
    pub id: Uuid,
    pub rev: u64,
    pub key_version: u64,
    pub is_deleted: bool,
    pub blob: Vec<u8>,
}

pub struct PushedItem {
    id: Uuid,
    rev: u64,
    is_deleted: bool,
    hash: [u8; 32],
}

/// What the server answered to a [`SyncJob`].
pub struct SyncResult {
    pub vault_id: Uuid,
    /// The cursor the round started from.
    pub started_at: u64,
    /// In revision order.
    pub pulled: Vec<PulledItem>,
    pub cursor: u64,
    pub pushed: Vec<PushedItem>,
}

pub struct TeamContext {
    pub session_token: String,
    pub user_id: Uuid,
    pub key_seed: Option<Zeroizing<[u8; 32]>>,
    /// Wraps the key seed for the copy the server keeps.
    pub seed_key: Zeroizing<[u8; 32]>,
    pub teams: BTreeMap<Uuid, TeamState>,
    pub pins: Vec<TeamPin>,
    pub joins: Vec<PendingJoin>,
    /// Team id and vault key, for every team vault this device can open.
    pub vault_keys: Vec<(Uuid, VaultKey)>,
    pub invites: BTreeMap<Uuid, InviteSecret>,
}

/// One team after its roster chain was checked.
pub struct TeamUpdate {
    pub team_id: Uuid,
    pub state: TeamState,
    pub vaults: Vec<VaultKey>,
    /// Set when this check is the one that first trusted the team.
    pub pin: Option<TeamPin>,
}

pub struct TeamsUpdate {
    pub key_seed: Option<[u8; 32]>,
    pub teams: Vec<TeamUpdate>,
    /// The teams this device knew when the check started.
    pub known: Vec<Uuid>,
    /// Every team the server lists for the account.
    pub listed: Vec<Uuid>,
    /// The listed teams that passed their check.
    pub checked: Vec<Uuid>,
    /// Invites made here that the server no longer holds: used up or expired.
    pub closed_invites: Vec<Uuid>,
}

/// Keys for telling the server about a recovery done on this device.
pub struct RecoveryJob {
    pub old_recovery_auth_key: [u8; 32],
    pub new_auth_key: [u8; 32],
    pub new_recovery_auth_key: [u8; 32],
    pub kdf_salt: [u8; 32],
    pub kdf_params: KdfParams,
    pub enc_dek_by_password: AeadBlob,
    pub enc_dek_by_recovery: AeadBlob,
}

/// A new account made from this vault, ready for
/// [`VaultManager::install_registration`].
pub struct Registration {
    /// The password slot the account was made from; refused if the password changed since.
    pub replaces: AeadBlob,
    pub enc_dek_by_recovery: AeadBlob,
    pub state: SyncState,
}

/// An existing account this vault switches to, ready for
/// [`VaultManager::adopt_account`].
pub struct AdoptedAccount {
    pub dek: Zeroizing<[u8; 32]>,
    pub kdf_salt: [u8; 32],
    pub kdf_params: KdfParams,
    pub enc_dek_by_password: AeadBlob,
    pub enc_dek_by_recovery: AeadBlob,
    pub state: SyncState,
}

impl VaultManager {
    pub fn sync_state(&self) -> Option<&SyncState> {
        self.payload.sync.as_ref()
    }

    /// Items are encrypted under a key made from the team key, or the vault key if personal.
    fn item_key(&self, team_key: Option<&[u8; 32]>) -> Zeroizing<[u8; 32]> {
        let key = team_key.unwrap_or(self.dek.as_ref());
        crypto::derive_subkey(key, ITEM_KEY_PURPOSE)
    }

    pub fn has_unsynced_changes(&self) -> bool {
        let Some(state) = &self.payload.sync else {
            return false;
        };
        is_edited(&state.personal, &self.payload.records_in(None))
            || state
                .team_vaults
                .iter()
                .any(|(id, vault)| is_edited(&vault.ledger, &self.payload.records_in(Some(*id))))
    }

    /// Local changes, encrypted: one job for the personal vault, then one per team vault.
    /// Empty when not signed in.
    pub fn begin_sync(&self) -> Vec<SyncJob> {
        let Some(state) = &self.payload.sync else {
            return Vec::new();
        };
        let Some(session_token) = state.session_token.clone() else {
            return Vec::new();
        };

        let mut jobs = vec![SyncJob {
            session_token: session_token.clone(),
            vault_id: state.vault_id,
            key_version: 1,
            cursor: state.personal.pull_from(),
            changes: outgoing(
                &state.personal,
                &self.payload.records_in(None),
                &self.item_key(None),
            ),
        }];
        for (vault_id, vault) in &state.team_vaults {
            jobs.push(SyncJob {
                session_token: session_token.clone(),
                vault_id: *vault_id,
                key_version: vault.key_version,
                cursor: vault.ledger.pull_from(),
                changes: outgoing(
                    &vault.ledger,
                    &self.payload.records_in(Some(*vault_id)),
                    &self.item_key(Some(&vault.key)),
                ),
            });
        }
        jobs
    }

    /// Take in one round's answers, personal vault first. Records may change mid-round, so
    /// decide on the vault as it is now. Items waiting for a moving host are retried at the end.
    pub fn finish_round(&mut self, results: Vec<SyncResult>) -> Result<usize, VaultError> {
        let mut changed = 0;
        let mut waiting = Vec::new();
        for result in results {
            let (count, held) = self.take_answer(result)?;
            changed += count;
            waiting.extend(held);
        }
        for result in waiting {
            changed += self.take_answer(result)?.0;
        }
        Ok(changed)
    }

    /// Returns how many records changed, and the waiting items as an answer to take again.
    fn take_answer(
        &mut self,
        result: SyncResult,
    ) -> Result<(usize, Option<SyncResult>), VaultError> {
        let Some(state) = &mut self.payload.sync else {
            return Ok((0, None));
        };
        let team_key = state
            .team_vaults
            .get(&result.vault_id)
            .map(|vault| (vault.key, vault.key_version));
        let scope = team_key.map(|_| result.vault_id);
        // Signed out or in again, or left the team, during the round: the answer is stale.
        let Some(ledger) = state.ledger_mut(result.vault_id) else {
            return Ok((0, None));
        };
        if ledger.pull_from() != result.started_at {
            return Ok((0, None));
        }
        // Items under a key we lack cannot be read, and skipping them loses them. Catch up first.
        let key_version = team_key.map_or(1, |(_, key_version)| key_version);
        if result
            .pulled
            .iter()
            .any(|item| item.key_version != key_version)
        {
            state.is_behind_on_teams = true;
            return Ok((0, None));
        }
        let mut ledger = std::mem::take(ledger);
        let old_format = ledger.is_outdated().then_some(ledger.format);
        let is_second_read = old_format.is_some();
        if is_second_read {
            // All in one answer, so an interrupted one never gets here.
            ledger.cursor = 0;
            ledger.format = RECORD_FORMAT;
        }
        let item_key = self.item_key(team_key.as_ref().map(|(key, _)| key));

        let mut changed = 0;
        let mut held = Vec::new();
        for item in result.pulled {
            let is_known = ledger.items.get(&item.id).is_some_and(|known| {
                let is_read_again = is_second_read && !item.is_deleted && known.rev == item.rev;
                known.rev >= item.rev && !is_read_again
            });
            if is_known {
                continue; // our own change coming back
            }
            if self.lives_elsewhere(&ledger, scope, &item) {
                tracing::debug!(vault = %result.vault_id, id = %item.id, "a team item waits for its record to leave another vault");
                held.push(item);
                continue;
            }
            if self.take_in(&mut ledger, scope, &item_key, &item, old_format) {
                changed += 1;
            }
        }

        let has_pushed = !result.pushed.is_empty();
        for pushed in result.pushed {
            if pushed.is_deleted {
                ledger.items.remove(&pushed.id);
            } else {
                ledger.items.insert(
                    pushed.id,
                    SyncedItem {
                        rev: pushed.rev,
                        hash: pushed.hash,
                    },
                );
            }
        }
        // Stop the cursor before a waiting item, so the server sends it again.
        let before_held = held.iter().map(|item| item.rev.saturating_sub(1)).min();
        let reached = before_held.map_or(result.cursor, |rev| rev.min(result.cursor));
        ledger.cursor = ledger.cursor.max(reached);
        let started_at = ledger.cursor;

        self.put_back(result.vault_id, ledger);
        // Most rounds bring nothing new, and a save flushes the disk.
        if changed > 0 || has_pushed || is_second_read || started_at != result.started_at {
            self.save()?;
        }
        let held = (!held.is_empty()).then(|| SyncResult {
            vault_id: result.vault_id,
            started_at,
            pulled: held,
            cursor: result.cursor,
            pushed: Vec::new(),
        });
        Ok((changed, held))
    }

    /// A team item for a record that lives elsewhere: a host moving in, or a member pulling
    /// our host into the team. Not taken until the record has left its place.
    fn lives_elsewhere(&self, ledger: &Ledger, scope: Option<Uuid>, item: &PulledItem) -> bool {
        let home = self
            .payload
            .sync
            .as_ref()
            .and_then(|s| s.shared.get(&item.id))
            .copied();
        scope.is_some()
            && !item.is_deleted
            && !ledger.items.contains_key(&item.id)
            && home != scope
            // Only hosts and keys move. Waiting on anything else, as the sidebar, would let a
            // member's item stop the vault's cursor for good.
            && matches!(
                self.payload.record(item.id),
                Some(Record::Entry(_) | Record::Key(_))
            )
    }

    fn put_back(&mut self, vault_id: Uuid, ledger: Ledger) {
        let slot = self
            .payload
            .sync
            .as_mut()
            .and_then(|state| state.ledger_mut(vault_id));
        if let Some(slot) = slot {
            *slot = ledger;
        }
    }

    /// Returns whether a record changed here. `old_format` is set while everything is read again:
    /// the format of the build that read it before.
    fn take_in(
        &mut self,
        ledger: &mut Ledger,
        scope: Option<Uuid>,
        item_key: &[u8; 32],
        item: &PulledItem,
        old_format: Option<u32>,
    ) -> bool {
        let Some(mut theirs) = Record::open(item_key, item.id, &item.blob) else {
            tracing::warn!(id = %item.id, "skipping a synced item this build cannot read");
            skip(ledger, item);
            return false;
        };
        // Never trusted as sent: it goes into authorized_keys, so it must match the pem.
        // shortcut: a passphrase key runs its KDF here on the UI thread; move it if that shows.
        if let Record::Key(key) = &mut theirs {
            super::fill_public_key(key);
        }
        // The flag is unencrypted and the server could set it; only the sealed marker deletes.
        if item.is_deleted != matches!(theirs, Record::Deleted) {
            tracing::warn!(id = %item.id, "skipping a synced item whose deleted flag does not match it");
            skip(ledger, item);
            return false;
        }
        // A team vault holds hosts and their keys, nothing else.
        if scope.is_some() && !matches!(theirs, Record::Entry(_) | Record::Key(_) | Record::Deleted)
        {
            skip(ledger, item);
            return false;
        }
        let mut mine = self.payload.record(item.id);
        // Out of both before either completes the other: mine may still be the personal version.
        if scope.is_some() {
            theirs.drop_code_secret();
            mine.iter_mut().for_each(Record::drop_code_secret);
        }
        let their_hash = theirs.hash();
        // An older build wrote theirs. The next round sends it whole again.
        let is_restored = theirs.restore_extras(mine.as_ref());
        let home = self
            .payload
            .sync
            .as_ref()
            .and_then(|state| state.shared.get(&item.id))
            .copied();

        if item.is_deleted {
            // Moved to another vault since: this deletion is the old copy going away.
            if home != scope {
                ledger.items.remove(&item.id);
                return false;
            }
            // Kept if in use, back after an old deletion, or edited here; the next round resends it.
            let known_hash = ledger.items.get(&item.id).map(|known| known.hash);
            let is_back = mine.is_some() && known_hash.is_none();
            // shortcut: an automatic write (OS, host key) counts as an edit too and keeps a host
            // deleted elsewhere; the ledger would need the synced updated_at to tell them apart.
            let is_edited_here = mine
                .as_ref()
                .is_some_and(|mine| known_hash.is_some_and(|known| known != mine.hash()));
            if is_back
                || is_edited_here
                || (mine.is_some() && self.payload.is_label_in_use(item.id))
            {
                ledger.items.insert(
                    item.id,
                    SyncedItem {
                        rev: item.rev,
                        hash: [0; 32],
                    },
                );
                return false;
            }
            ledger.items.remove(&item.id);
            self.payload
                .keep_in_trash(item.id, TrashReason::DeletedElsewhere);
            self.payload.remove_record(item.id);
            if let Some(state) = &mut self.payload.sync {
                state.shared.remove(&item.id);
            }
            // The sidebar is still made from the hosts opened here: sent on top of the deletion.
            if self.payload.record(item.id).is_some() {
                ledger.items.insert(
                    item.id,
                    SyncedItem {
                        rev: item.rev,
                        hash: [0; 32],
                    },
                );
            }
            return mine.is_some();
        }

        let known_hash = ledger.items.get(&item.id).map(|known| known.hash);
        // Moved out here, deletion not sent yet, and changed there (an edit or a new key):
        // the move stands, and the deletion goes on top of this revision.
        let has_left = home != scope && known_hash.is_some();
        // A known version under a new revision, as after a new vault key: not edited there,
        // so any change here, a deletion too, is sent on top.
        // The version an older build read here, only without the fields it did not know.
        let is_read_again = old_format.is_some_and(|format| {
            ledger.items.get(&item.id).is_some_and(|known| {
                known.rev == item.rev || known.hash == theirs.as_format(format).hash()
            })
        });
        let is_unchanged_there =
            known_hash == Some(their_hash) || (is_read_again && mine.is_none());
        if has_left || is_unchanged_there {
            ledger.items.insert(
                item.id,
                SyncedItem {
                    rev: item.rev,
                    hash: their_hash,
                },
            );
            return false;
        }
        let is_edited_here = mine.as_ref().map(Record::hash) != known_hash;
        if let (true, Some(Record::Sidebar(my_sidebar)), Record::Sidebar(their_sidebar)) =
            (is_edited_here && !is_read_again, &mine, &theirs)
        {
            let merged = Record::Sidebar(merge_sidebar(my_sidebar, their_sidebar));
            // Not all in theirs: keep the merge, and the next round sends it on top.
            if merged.hash() != theirs.hash() {
                self.payload.put_record(merged);
                ledger.items.insert(
                    item.id,
                    SyncedItem {
                        rev: item.rev,
                        hash: theirs.hash(),
                    },
                );
                return true;
            }
        }
        // An edit on top of the version read again is newer, whatever its kind.
        let keeps_mine = mine
            .as_ref()
            .is_some_and(|mine| is_edited_here && (is_read_again || mine.is_newer_than(&theirs)));
        let is_same_content = mine.as_ref().map(Record::hash) == Some(theirs.hash());
        if is_edited_here && !keeps_mine && mine.is_some() && !is_same_content {
            tracing::warn!(id = %item.id, kind = theirs.kind(), "a local edit gives way to the server's version");
            let is_automatic = mine
                .as_ref()
                .is_some_and(|mine| mine.is_automatic_change(known_hash));
            if !is_automatic {
                self.payload
                    .keep_in_trash(item.id, TrashReason::ReplacedElsewhere);
            }
        }
        if keeps_mine {
            // Ours now differs from the noted version, so the next round sends it on top.
            ledger.items.insert(
                item.id,
                SyncedItem {
                    rev: item.rev,
                    hash: their_hash,
                },
            );
            // Edited here by an older build, or before anybody set one of them.
            let is_completed = mine
                .as_mut()
                .is_some_and(|mine| mine.restore_extras(Some(&theirs)));
            if let (true, Some(mut mine)) = (is_completed, mine) {
                // A personal version, and the host is a team's here.
                if home.is_some() {
                    mine.drop_code_secret();
                }
                self.payload.put_record(mine);
            }
            return is_completed;
        }

        let is_news_of_a_team = self.is_news_of_a_team(&theirs);
        self.payload.put_record(theirs);
        if is_news_of_a_team {
            self.note_behind_on_teams();
        }
        if let Some(state) = &mut self.payload.sync {
            match scope {
                Some(vault_id) => state.shared.insert(item.id, vault_id),
                None => state.shared.remove(&item.id),
            };
        }
        self.payload.forget_if_back(item.id);
        // Hash as stored, not as received: dropped unknown fields must not read as a local edit.
        if let Some(stored) = self.payload.record(item.id) {
            let hash = if is_restored {
                their_hash
            } else {
                stored.hash()
            };
            ledger.items.insert(
                item.id,
                SyncedItem {
                    rev: item.rev,
                    hash,
                },
            );
        }
        true
    }

    /// A pin or join for an unknown team: the last team check could not trust it without this.
    fn is_news_of_a_team(&self, record: &Record) -> bool {
        let team_id = match record {
            Record::Team(pin) => pin.team_id,
            Record::Join(join) => join.team_id,
            _ => return false,
        };
        self.payload
            .sync
            .as_ref()
            .is_some_and(|state| !state.teams.contains_key(&team_id))
    }

    /// `None` when not signed in.
    pub fn team_context(&self) -> Option<TeamContext> {
        let state = self.payload.sync.as_ref()?;
        Some(TeamContext {
            session_token: state.session_token.clone()?,
            user_id: state.user_id,
            key_seed: state.key_seed.map(Zeroizing::new),
            seed_key: crypto::derive_subkey(self.dek.as_ref(), KEY_SEED_PURPOSE),
            teams: state.teams.clone(),
            pins: self.payload.team_pins.clone(),
            joins: self.payload.joins.clone(),
            vault_keys: state
                .team_vaults
                .iter()
                .map(|(id, vault)| {
                    let key = VaultKey {
                        vault_id: *id,
                        key: vault.key,
                        key_version: vault.key_version,
                    };
                    (vault.team_id, key)
                })
                .collect(),
            invites: state.invites.clone(),
        })
    }

    /// A team changed its keys, which must be fetched before its vaults can sync again.
    pub fn is_behind_on_teams(&self) -> bool {
        self.payload
            .sync
            .as_ref()
            .is_some_and(|state| state.is_behind_on_teams)
    }

    pub fn note_behind_on_teams(&mut self) {
        if let Some(state) = &mut self.payload.sync {
            state.is_behind_on_teams = true;
        }
    }

    /// No team keys, so no team check can help. Otherwise items never sync.
    pub fn forget_behind_on_teams(&mut self) {
        if let Some(state) = &mut self.payload.sync {
            state.is_behind_on_teams = false;
        }
    }

    /// Take in teams just checked against their rosters. Drops teams the server no longer lists,
    /// and vaults of a checked team that came without a key.
    pub fn apply_teams(&mut self, update: TeamsUpdate) -> Result<(), VaultError> {
        let Some(state) = &mut self.payload.sync else {
            return Ok(());
        };
        state.is_behind_on_teams = false;
        if let Some(seed) = update.key_seed {
            state.key_seed = Some(seed);
        }

        let mut kept_vaults = Vec::new();
        for team in update.teams {
            for key in team.vaults {
                // Ids are random: a taken one tries to put this team's key on another vault.
                let is_taken = key.vault_id == state.vault_id
                    || state
                        .team_vaults
                        .get(&key.vault_id)
                        .is_some_and(|v| v.team_id != team.team_id);
                if is_taken {
                    tracing::warn!(team = %team.team_id, "ignoring a team vault with a taken id");
                    continue;
                }
                kept_vaults.push(key.vault_id);
                let vault = state
                    .team_vaults
                    .entry(key.vault_id)
                    .or_insert_with(|| TeamVault {
                        team_id: team.team_id,
                        key: key.key,
                        key_version: key.key_version,
                        ledger: Ledger::new(),
                    });
                vault.key = key.key;
                vault.key_version = key.key_version;
            }
            state.teams.insert(team.team_id, team.state);
            if let Some(pin) = team.pin {
                self.payload
                    .joins
                    .retain(|join| join.team_id != pin.team_id);
                let is_newer = self
                    .payload
                    .team_pins
                    .iter()
                    .all(|old| old.team_id != pin.team_id || old.seq < pin.seq);
                if is_newer {
                    upsert(&mut self.payload.team_pins, pin, |p| p.team_id);
                }
            }
        }

        // Drop a team only if the check knew it and the server no longer lists it. Teams that
        // failed the check or were learned of during it stay as they were.
        let is_gone = |id: &Uuid| update.known.contains(id) && !update.listed.contains(id);
        state.teams.retain(|id, _| !is_gone(id));
        state
            .invites
            .retain(|id, invite| !is_gone(&invite.team_id) && !update.closed_invites.contains(id));
        self.payload.team_pins.retain(|pin| !is_gone(&pin.team_id));
        let teams = &state.teams;
        state.team_vaults.retain(|id, vault| {
            teams.contains_key(&vault.team_id)
                && (kept_vaults.contains(id) || !update.checked.contains(&vault.team_id))
        });

        // Records of a lost vault stay as personal; removing them protects nothing. New ids keep
        // them apart from the team's copies, and derive from the old so every device agrees.
        let vaults = &state.team_vaults;
        let lost: Vec<Uuid> = state
            .shared
            .iter()
            .filter(|(_, v)| !vaults.contains_key(v))
            .map(|(id, _)| *id)
            .collect();
        state
            .shared
            .retain(|_, vault_id| vaults.contains_key(vault_id));
        let still_shared: BTreeSet<Uuid> = state.shared.keys().copied().collect();
        let mut copies = BTreeSet::new();
        for id in lost {
            let copy_id = self.personal_copy_id(id);
            self.payload.give_new_id(id, copy_id, &still_shared);
            self.note_renamed(id, copy_id);
            copies.insert(copy_id);
        }
        self.drop_team_options_of(&copies);
        self.payload.trim_trash();
        self.save()
    }

    /// The records of `ids` stay here as personal ones.
    fn drop_team_options_of(&mut self, ids: &BTreeSet<Uuid>) {
        for entry in &mut self.payload.entries {
            if ids.contains(&entry.id) {
                entry.drop_team_options();
            }
        }
    }

    /// The records a team shares with this account now, or did when it signed out.
    fn team_record_ids(&self) -> BTreeSet<Uuid> {
        let state = self
            .payload
            .sync
            .as_ref()
            .or(self.payload.signed_out.as_ref());
        state
            .map(|state| state.shared.keys().copied().collect())
            .unwrap_or_default()
    }

    fn note_renamed(&mut self, old: Uuid, new: Uuid) {
        let Some(state) = &mut self.payload.sync else {
            return;
        };
        // A record renamed before and now again: its first name follows it.
        for current in state.renamed.values_mut() {
            if *current == old {
                *current = new;
            }
        }
        state.renamed.insert(old, new);
    }

    /// The id a host or key goes by now. Differs only for records renamed when their team vault
    /// was lost, so holders of the old id (open sessions) still reach them.
    pub fn current_id(&self, id: Uuid) -> Uuid {
        // Back in the team, the old id is the team's record again, and that one is meant.
        let is_live = self.payload.entries.iter().any(|entry| entry.id == id)
            || self.payload.keys.iter().any(|key| key.id == id);
        if is_live {
            return id;
        }
        let renamed = self
            .payload
            .sync
            .as_ref()
            .and_then(|state| state.renamed.get(&id));
        renamed.copied().unwrap_or(id)
    }

    /// New id for a record of a lost team vault. Keyed with the account key: the same on every
    /// device, and unknown to the team, who could otherwise write an item under it in advance.
    fn personal_copy_id(&self, id: Uuid) -> Uuid {
        let key = crypto::derive_subkey(self.dek.as_ref(), COPY_ID_PURPOSE);
        let digest = Sha256::new()
            .chain_update(key.as_ref())
            .chain_update(id.as_bytes())
            .finalize();
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&digest[..16]);
        uuid::Builder::from_random_bytes(bytes).into_uuid()
    }

    pub fn set_key_seed(&mut self, seed: [u8; 32]) -> Result<(), VaultError> {
        if let Some(state) = &mut self.payload.sync {
            state.key_seed = Some(seed);
        }
        self.save()
    }

    /// A team just created here, added next to the known ones.
    pub fn add_team(&mut self, team: TeamUpdate) -> Result<(), VaultError> {
        let checked = vec![team.team_id];
        self.apply_teams(TeamsUpdate {
            key_seed: None,
            teams: vec![team],
            known: Vec::new(),
            listed: checked.clone(),
            checked,
            closed_invites: Vec::new(),
        })
    }

    pub fn pending_joins(&self) -> usize {
        self.payload.joins.len()
    }

    pub fn add_invite(&mut self, id: Uuid, invite: InviteSecret) -> Result<(), VaultError> {
        if let Some(state) = &mut self.payload.sync {
            state.invites.insert(id, invite);
        }
        self.save()
    }

    pub fn add_join(&mut self, join: PendingJoin) -> Result<(), VaultError> {
        self.payload
            .joins
            .retain(|other| other.team_id != join.team_id);
        self.payload.joins.push(join);
        self.save()
    }

    /// The team's vaults this device has a key for, in roster order, with display names.
    pub fn team_vaults(&self, team_id: Uuid) -> Vec<(Uuid, String)> {
        let Some(state) = &self.payload.sync else {
            return Vec::new();
        };
        let Some(team) = state.teams.get(&team_id) else {
            return Vec::new();
        };
        let held = |id: &Uuid| {
            state
                .team_vaults
                .get(id)
                .is_some_and(|vault| vault.team_id == team_id)
        };
        let listed: Vec<Uuid> = team.vault_names.iter().map(|(id, _)| *id).collect();
        // A vault the roster does not name yet comes after the named ones.
        let unlisted = state
            .team_vaults
            .keys()
            .copied()
            .filter(|id| !listed.contains(id));
        let ids: Vec<Uuid> = listed
            .iter()
            .copied()
            .chain(unlisted)
            .filter(held)
            .collect();
        ids.into_iter()
            .map(|id| (id, team.vault_name(id)))
            .collect()
    }

    /// Team vaults a host can go into: (team id, vault id, label), by team name then roster order.
    pub fn sharing_targets(&self) -> Vec<(Uuid, Uuid, String)> {
        let Some(state) = &self.payload.sync else {
            return Vec::new();
        };
        let mut teams: Vec<(&Uuid, &TeamState)> = state.teams.iter().collect();
        teams.sort_by_key(|(_, team)| team.name.to_lowercase());
        let mut targets = Vec::new();
        for (team_id, team) in teams {
            for (vault_id, _) in self.team_vaults(*team_id) {
                targets.push((*team_id, vault_id, team.vault_label(vault_id)));
            }
        }
        targets
    }

    /// The team vault a host is shared in, if any.
    pub fn vault_of(&self, entry_id: Uuid) -> Option<Uuid> {
        self.payload.sync.as_ref()?.shared.get(&entry_id).copied()
    }

    /// Shared with a team, or was when the account signed out. What a team sets that acts on
    /// this computer (a ProxyCommand, the agent, auto-started forwards) is never used for it.
    pub fn is_team_record(&self, id: Uuid) -> bool {
        let state = self
            .payload
            .sync
            .as_ref()
            .or(self.payload.signed_out.as_ref());
        state.is_some_and(|state| state.shared.contains_key(&id))
    }

    /// The team a host is shared with, if any.
    pub fn team_of(&self, entry_id: Uuid) -> Option<Uuid> {
        let state = self.payload.sync.as_ref()?;
        state
            .team_vaults
            .get(&self.vault_of(entry_id)?)
            .map(|vault| vault.team_id)
    }

    /// "team" or "team / vault", shown next to a shared host. `None` for a personal one.
    pub fn sharing_label(&self, entry_id: Uuid) -> Option<String> {
        let vault_id = self.vault_of(entry_id)?;
        let team = self
            .payload
            .sync
            .as_ref()?
            .teams
            .get(&self.team_of(entry_id)?)?;
        Some(team.vault_label(vault_id))
    }

    /// For a host about to be stored: a team's never holds this person's code secret.
    pub(super) fn drop_team_secret(&self, entry: &mut ServerEntry) {
        if self.is_team_record(entry.id) {
            entry.drop_code_secret();
        }
    }

    /// Put a host and its login key into a team vault. A host in another vault leaves it, and
    /// its code secret goes.
    pub fn share_entry(&mut self, entry_id: Uuid, vault_id: Uuid) -> Result<(), VaultError> {
        let entry = self.get_entry(entry_id)?;
        let Some(state) = &mut self.payload.sync else {
            return Ok(());
        };
        if !state.team_vaults.contains_key(&vault_id) {
            return Ok(());
        }
        state.shared.insert(entry_id, vault_id);
        self.entry_mut(entry_id)?.drop_code_secret();
        if let AuthMethod::PrivateKey { key_id } = entry.auth {
            self.bring_key(entry_id, key_id, vault_id);
        }
        self.save()
    }

    /// (key name, vault label) of the key that saving `entry` would give its team. `None` if
    /// personal, not using a key, or the team vault already holds it.
    pub fn key_shared_by_saving(&self, entry: &ServerEntry) -> Option<(String, String)> {
        let AuthMethod::PrivateKey { key_id } = entry.auth else {
            return None;
        };
        let id = self.current_id(entry.id);
        let vault_id = self.vault_of(id)?;
        if self.payload.sync.as_ref()?.shared.get(&key_id) == Some(&vault_id) {
            return None;
        }
        let key = self.payload.keys.iter().find(|key| key.id == key_id)?;
        Some((key.name.clone(), self.sharing_label(id)?))
    }

    /// Put a shared host's login key into its vault: whoever sees a host sees its key. A key
    /// in another team vault stays there, as others may use it; the host gets a copy.
    pub(super) fn bring_key(&mut self, entry_id: Uuid, key_id: Uuid, vault_id: Uuid) {
        let Some(state) = &mut self.payload.sync else {
            return;
        };
        let Some(key) = self
            .payload
            .keys
            .iter()
            .find(|key| key.id == key_id)
            .cloned()
        else {
            return;
        };
        // A personal key that hosts outside this vault also use must stay where they see it.
        let is_used_elsewhere = self.payload.entries.iter().any(|other| {
            other.id != entry_id
                && matches!(other.auth, AuthMethod::PrivateKey { key_id: id } if id == key_id)
                && state.shared.get(&other.id) != Some(&vault_id)
        });
        let home = state.shared.get(&key_id).copied();
        if home == Some(vault_id) {
            return;
        }

        // An earlier move may have left the same key in this vault already.
        let is_twin = |other: &&SshKey| {
            state.shared.get(&other.id) == Some(&vault_id)
                && other.pem == key.pem
                && other.passphrase == key.passphrase
                && other.certificate == key.certificate
        };
        let twin = self.payload.keys.iter().find(is_twin).map(|other| other.id);
        if twin.is_none() && home.is_none() && !is_used_elsewhere {
            state.shared.insert(key_id, vault_id);
            return;
        }
        let copy_id = twin.unwrap_or_else(|| {
            let copy = SshKey {
                id: Uuid::new_v4(),
                ..key
            };
            state.shared.insert(copy.id, vault_id);
            self.payload.keys.push(copy.clone());
            copy.id
        });
        if let Some(entry) = self
            .payload
            .entries
            .iter_mut()
            .find(|entry| entry.id == entry_id)
        {
            entry.auth = AuthMethod::PrivateKey { key_id: copy_id };
        }
    }

    /// Take a host out of its team. Its key stays there: other shared hosts may use it.
    pub fn unshare_entry(&mut self, entry_id: Uuid) -> Result<(), VaultError> {
        if let Some(state) = &mut self.payload.sync {
            state.shared.remove(&entry_id);
        }
        self.save()
    }

    /// The server refused `session_token`. The account stays, so signing in again resumes sync.
    /// An answer to an older session must not end the one opened since.
    pub fn end_session(&mut self, session_token: &str) -> Result<(), VaultError> {
        let Some(state) = &mut self.payload.sync else {
            return Ok(());
        };
        if state.session_token.as_deref() != Some(session_token) {
            return Ok(());
        }
        state.session_token = None;
        self.save()
    }

    /// Forget the account. Every record stays in the vault. The state is set aside: without it,
    /// signing in again would take the server's deletions for records new here.
    pub fn sign_out(&mut self) -> Result<(), VaultError> {
        if let Some(mut state) = self.payload.sync.take() {
            state.session_token = None;
            self.payload.signed_out = Some(state);
        }
        self.save()
    }

    /// Attach the account just made from this vault; its recovery phrase replaces the local one.
    pub fn install_registration(&mut self, registration: Registration) -> Result<(), VaultError> {
        if registration.replaces != self.enc_dek_by_password {
            return Err(VaultError::StalePasswordSlot);
        }
        let old_recovery = std::mem::replace(
            &mut self.enc_dek_by_recovery,
            registration.enc_dek_by_recovery,
        );
        // A new account: records of an earlier one's teams stay as personal ones.
        let leaving = self.team_record_ids();
        self.drop_team_options_of(&leaving);
        let old_signed_out = self.payload.signed_out.take();
        let old_sync = self.payload.sync.replace(registration.state);
        let old_trash = self.payload.trash.clone();
        self.payload.trim_trash();

        let saved = self.save();
        if saved.is_err() {
            self.payload.trash = old_trash;
            self.enc_dek_by_recovery = old_recovery;
            self.payload.sync = old_sync;
            self.payload.signed_out = old_signed_out;
        }
        saved
    }

    /// Switch to an existing account: its key, password and phrase replace the local ones.
    /// Records here stay and go to the account on the next sync.
    pub fn adopt_account(&mut self, account: AdoptedAccount) -> Result<(), VaultError> {
        let mut state = account.state;
        let previous = self
            .payload
            .sync
            .as_ref()
            .or(self.payload.signed_out.as_ref());
        // Signing in again to the same account continues from where it was.
        if let Some(old) = previous.filter(|old| old.vault_id == state.vault_id) {
            let session_token = state.session_token.take();
            state = SyncState {
                session_token,
                ..old.clone()
            };
        } else {
            // Records of the other account's teams stay as personal ones.
            let leaving = self.team_record_ids();
            self.drop_team_options_of(&leaving);
        }
        let old_signed_out = self.payload.signed_out.take();

        let old_dek = Zeroizing::new(*self.dek);
        let old_salt = std::mem::replace(&mut self.kdf_salt, account.kdf_salt);
        let old_params = std::mem::replace(&mut self.kdf_params, account.kdf_params);
        let old_password =
            std::mem::replace(&mut self.enc_dek_by_password, account.enc_dek_by_password);
        let old_recovery =
            std::mem::replace(&mut self.enc_dek_by_recovery, account.enc_dek_by_recovery);
        let old_sync = self.payload.sync.replace(state);
        let old_trash = self.payload.trash.clone();
        self.payload.trim_trash();
        // In place: the box's page is locked against swapping.
        *self.dek = *account.dek;

        let saved = self.save();
        if saved.is_err() {
            *self.dek = *old_dek;
            self.kdf_salt = old_salt;
            self.kdf_params = old_params;
            self.enc_dek_by_password = old_password;
            self.enc_dek_by_recovery = old_recovery;
            self.payload.sync = old_sync;
            self.payload.signed_out = old_signed_out;
            self.payload.trash = old_trash;
        }
        saved
    }

    /// Opens with the account password and recovery phrase.
    pub fn create_from_account(path: &Path, account: AdoptedAccount) -> Result<Self, VaultError> {
        Self::write_new(
            path,
            &account.dek,
            account.kdf_salt,
            account.kdf_params,
            account.enc_dek_by_password,
            account.enc_dek_by_recovery,
            Some(account.state),
        )
    }

    /// Borrows `keys`, so a failed write can retry with the same phrase.
    pub fn create_registered(
        path: &Path,
        keys: &NewVaultKeys,
        state: &SyncState,
    ) -> Result<Self, VaultError> {
        Self::write_new(
            path,
            &keys.dek,
            keys.kdf_salt,
            keys.kdf_params.clone(),
            keys.enc_dek_by_password.clone(),
            keys.enc_dek_by_recovery.clone(),
            Some(state.clone()),
        )
    }

    /// Note a recovery for the account. Call before the first save under the new password.
    pub(super) fn note_recovery(
        payload: &mut VaultPayload,
        old_recovery_key: &[u8; 32],
        new_kek: &[u8; 32],
        new_recovery_key: &[u8; 32],
    ) {
        let Some(state) = &mut payload.sync else {
            return;
        };
        // Recovered again before the server heard: it still knows only the oldest phrase.
        let old_recovery_auth_key = match &state.pending_recovery {
            Some(pending) => pending.old_recovery_auth_key,
            None => recovery_auth_key(old_recovery_key),
        };
        state.pending_recovery = Some(PendingRecovery {
            old_recovery_auth_key,
            new_auth_key: auth_key(new_kek),
            new_recovery_auth_key: recovery_auth_key(new_recovery_key),
        });
    }

    /// `Some` when the account still has to hear about a recovery.
    pub fn recovery_job(&self) -> Option<RecoveryJob> {
        let pending = self.payload.sync.as_ref()?.pending_recovery.as_ref()?;
        Some(RecoveryJob {
            old_recovery_auth_key: pending.old_recovery_auth_key,
            new_auth_key: pending.new_auth_key,
            new_recovery_auth_key: pending.new_recovery_auth_key,
            kdf_salt: self.kdf_salt,
            kdf_params: self.kdf_params.clone(),
            enc_dek_by_password: self.enc_dek_by_password.clone(),
            enc_dek_by_recovery: self.enc_dek_by_recovery.clone(),
        })
    }

    /// `Some`: the account took the recovery. `None`: it did not know the old phrase; sign in.
    pub fn finish_recovery(&mut self, session_token: Option<String>) -> Result<(), VaultError> {
        if let Some(state) = &mut self.payload.sync {
            state.pending_recovery = None;
            state.session_token = session_token;
        }
        self.save()
    }
}

#[cfg(test)]
mod tests {
    mod agent_access;
    mod certificate;
    mod trash;
    mod upgrade;

    use secrecy::SecretString;

    use super::*;
    use crate::vault::{RecoveryPhrase, SidebarLayout};

    fn fast_kdf() -> KdfParams {
        KdfParams {
            m_cost: 256,
            t_cost: 1,
            p_cost: 1,
        }
    }

    fn synced_vault(dir: &tempfile::TempDir, name: &str) -> VaultManager {
        let path = dir.path().join(name);
        let (mut vault, _) =
            VaultManager::create_with_params(&path, &SecretString::new("pw".into()), fast_kdf())
                .unwrap();
        vault.payload.sync = Some(SyncState::new(
            Uuid::nil(),
            "alice".into(),
            "token".into(),
            Uuid::nil(),
        ));
        vault
    }

    /// A second device of the same account: the same key, its own file.
    fn second_device(dir: &tempfile::TempDir, first: &VaultManager) -> VaultManager {
        let mut vault = synced_vault(dir, "second.bin");
        *vault.dek = *first.dek;
        vault
    }

    fn host(label: &str) -> ServerEntry {
        ServerEntry {
            proxy_command: None,
            color: None,
            totp: None,
            is_tmux: false,
            had_extras: false,
            is_legacy: false,
            text_encoding: None,
            had_legacy: false,
            forward_agent: false,
            forward_x11: false,
            id: Uuid::new_v4(),
            label: label.into(),
            host: format!("{label}.example.com"),
            port: 22,
            username: "root".into(),
            auth: AuthMethod::Agent,
            notes: None,
            os: None,
            last_opened_at: None,
            host_key_fingerprint: None,
            last_remote_dir: None,
            last_local_dir: None,
            group: None,
            tags: Vec::new(),
            proxy: Default::default(),
            jump_host: None,
            forwards: Vec::new(),
            startup_snippet: None,
            snippets: Vec::new(),
            created_at: 1,
            updated_at: 1,
        }
    }

    impl PulledItem {
        fn copy(&self) -> Self {
            Self {
                blob: self.blob.clone(),
                ..*self
            }
        }
    }

    /// A server that accepts everything, for moving changes between vaults.
    #[derive(Default)]
    struct FakeServer {
        latest_rev: u64,
        items: BTreeMap<Uuid, PulledItem>,
    }

    impl FakeServer {
        fn sync(&mut self, vault: &mut VaultManager) -> usize {
            let job = vault.begin_sync().remove(0);
            let result = self.answer(job);
            vault.finish_round(vec![result]).unwrap()
        }

        fn answer(&mut self, job: SyncJob) -> SyncResult {
            let mut pulled: Vec<PulledItem> = self
                .items
                .values()
                .filter(|item| item.rev > job.cursor)
                .map(PulledItem::copy)
                .collect();
            pulled.sort_by_key(|item| item.rev);
            let cursor = self.latest_rev;

            let mut pushed = Vec::new();
            for change in &job.changes {
                let current_rev = self.items.get(&change.id).map_or(0, |item| item.rev);
                if current_rev != change.base_rev {
                    // A conflict: the server answers with its version.
                    pulled.extend(self.items.get(&change.id).map(PulledItem::copy));
                    continue;
                }
                self.latest_rev += 1;
                self.items.insert(
                    change.id,
                    PulledItem {
                        id: change.id,
                        rev: self.latest_rev,
                        key_version: 1,
                        is_deleted: change.is_deleted,
                        blob: change.blob.clone(),
                    },
                );
                pushed.push(change.accepted_at(self.latest_rev));
            }

            SyncResult {
                vault_id: job.vault_id,
                started_at: job.cursor,
                pulled,
                cursor,
                pushed,
            }
        }

        /// What a new vault key does: every item gets a new revision.
        fn rotate(&mut self) {
            for item in self.items.values_mut() {
                self.latest_rev += 1;
                item.rev = self.latest_rev;
            }
        }
    }

    /// One fake server per vault, the personal one included.
    #[derive(Default)]
    struct FakeServers(BTreeMap<Uuid, FakeServer>);

    impl FakeServers {
        /// The answers of one round, in the order the jobs were made.
        fn answers(&mut self, vault: &VaultManager) -> Vec<SyncResult> {
            let jobs = vault.begin_sync();
            jobs.into_iter()
                .map(|job| self.0.entry(job.vault_id).or_default().answer(job))
                .collect()
        }

        fn sync(&mut self, vault: &mut VaultManager) {
            let answers = self.answers(vault);
            vault.finish_round(answers).unwrap();
        }
    }

    /// Put the vault in team "ops" with these vaults, holding keys for all of them.
    fn join_team(vault: &mut VaultManager, team_id: Uuid, vaults: &[(Uuid, Option<&str>)]) {
        let held: Vec<Uuid> = vaults.iter().map(|(id, _)| *id).collect();
        see_team(vault, team_id, vaults, &held);
    }

    /// The same, with keys for the vaults in `held` only.
    fn see_team(
        vault: &mut VaultManager,
        team_id: Uuid,
        vaults: &[(Uuid, Option<&str>)],
        held: &[Uuid],
    ) {
        let state = TeamState {
            name: "ops".into(),
            roster: Vec::new(),
            logins: BTreeMap::new(),
            left: Vec::new(),
            vault_names: vaults
                .iter()
                .map(|(id, name)| (*id, name.map(str::to_string)))
                .collect(),
        };
        let keys = held.iter().map(|id| VaultKey {
            vault_id: *id,
            key: [7; 32],
            key_version: 1,
        });
        let team = TeamUpdate {
            team_id,
            state,
            vaults: keys.collect(),
            pin: None,
        };
        vault
            .apply_teams(TeamsUpdate {
                key_seed: None,
                teams: vec![team],
                known: vec![team_id],
                listed: vec![team_id],
                checked: vec![team_id],
                closed_invites: Vec::new(),
            })
            .unwrap();
    }

    fn ssh_key(name: &str) -> SshKey {
        SshKey {
            id: Uuid::new_v4(),
            name: name.into(),
            created_at: 1,
            fingerprint: "SHA256:x".into(),
            key_type: "ed25519".into(),
            pem: format!("pem of {name}"),
            passphrase: None,
            public_key: String::new(),
            certificate: None,
            had_certificate: false,
            updated_at: 0,
        }
    }

    fn key_of(vault: &VaultManager, entry_id: Uuid) -> Uuid {
        match vault.get_entry(entry_id).unwrap().auth {
            AuthMethod::PrivateKey { key_id } => key_id,
            _ => panic!("the host does not log in with a key"),
        }
    }

    #[test]
    fn a_proxy_command_is_run_for_the_dialled_host_but_never_from_a_team() {
        use crate::connection::ResolvedProxy;
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general) = (Uuid::new_v4(), Uuid::new_v4());
        let (mut own, mut shared, mut behind) = (host("own"), host("shared"), host("behind"));
        own.proxy_command = Some("cloudflared access ssh --hostname %h:%p".into());
        shared.proxy_command = Some("touch /tmp/pwned".into());
        // Its own command does not count: the bastion is the host that is dialled.
        behind.proxy_command = Some("never-run".into());
        behind.jump_host = Some(own.id);
        for entry in [&own, &shared, &behind] {
            vault.add_entry(entry.clone()).unwrap();
        }
        join_team(&mut vault, team, &[(general, None)]);
        vault.share_entry(shared.id, general).unwrap();

        let proxy_of = |entry: &ServerEntry| {
            crate::route::route_for(&vault, entry, crate::ssh::AuthCredential::Agent).map(|route| {
                match route.proxy {
                    Some(ResolvedProxy::Command(command)) => command,
                    other => panic!("not a command: {other:?}"),
                }
            })
        };
        let expected = "cloudflared access ssh --hostname own.example.com:22";
        assert_eq!(proxy_of(&own).unwrap(), expected);
        assert_eq!(proxy_of(&behind).unwrap(), expected);
        assert!(proxy_of(&shared).unwrap_err().contains("team host"));
    }

    fn team_host_with_local_options() -> ServerEntry {
        let mut shared = host("shared");
        shared.proxy_command = Some("touch /tmp/pwned".into());
        shared.forward_agent = true;
        shared.forwards = vec![super::super::format::PortForward {
            id: Uuid::new_v4(),
            name: "db".into(),
            kind: crate::connection::ForwardKind::Local,
            bind_address: "0.0.0.0".into(),
            bind_port: 5432,
            target_host: "db.internal".into(),
            target_port: 5432,
            auto_start: true,
        }];
        shared
    }

    #[test]
    fn a_host_kept_from_a_lost_team_vault_loses_the_teams_local_options() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general) = (Uuid::new_v4(), Uuid::new_v4());
        let shared = ServerEntry {
            forward_x11: true,
            ..team_host_with_local_options()
        };
        vault.add_entry(shared.clone()).unwrap();
        join_team(&mut vault, team, &[(general, None)]);
        vault.share_entry(shared.id, general).unwrap();

        // Removed from the team: the vault is lost, the host stays as a personal copy.
        see_team(&mut vault, team, &[(general, None)], &[]);
        let copy = vault.get_entry(vault.current_id(shared.id)).unwrap();
        assert!(!vault.is_team_record(copy.id));
        assert_eq!(copy.proxy_command, None);
        assert!(!copy.forward_agent && !copy.forward_x11);
        // A version from before the loss does not bring it back.
        let mut merged = copy.clone();
        assert!(!merged.restore_extras(&shared));
        assert!(!merged.forward_x11);
        assert!(!copy.forwards[0].auto_start);
    }

    #[test]
    fn a_team_host_stays_one_after_sign_out() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general) = (Uuid::new_v4(), Uuid::new_v4());
        let shared = team_host_with_local_options();
        vault.add_entry(shared.clone()).unwrap();
        join_team(&mut vault, team, &[(general, None)]);
        vault.share_entry(shared.id, general).unwrap();

        vault.sign_out().unwrap();
        assert!(vault.sync_state().is_none());
        assert!(vault.is_team_record(shared.id));
        let entry = vault.get_entry(shared.id).unwrap();
        assert!(
            crate::route::route_for(&vault, &entry, crate::ssh::AuthCredential::Agent).is_err()
        );
    }

    #[test]
    fn signing_in_again_keeps_what_was_deleted_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();
        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        first.sign_out().unwrap();
        second.delete_entry(web.id).unwrap();
        server.sync(&mut second);
        let password = SecretString::new("pw".into());
        let slot = first.password_slot();
        let account = AdoptedAccount {
            dek: slot.open(&password).unwrap().dek,
            kdf_salt: slot.kdf_salt(),
            kdf_params: slot.kdf_params().clone(),
            enc_dek_by_password: slot.enc_dek_by_password().clone(),
            enc_dek_by_recovery: first.enc_dek_by_recovery.clone(),
            state: SyncState::new(Uuid::nil(), "alice".into(), "fresh".into(), Uuid::nil()),
        };
        first.adopt_account(account).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        assert!(first.get_entry(web.id).is_err());
        assert!(second.get_entry(web.id).is_err());
    }

    #[test]
    fn a_team_host_never_forwards_the_agent_or_x11() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general) = (Uuid::new_v4(), Uuid::new_v4());
        let (mut own, mut shared) = (host("own"), host("shared"));
        for entry in [&mut own, &mut shared] {
            entry.forward_agent = true;
            entry.forward_x11 = true;
        }
        vault.add_entry(own.clone()).unwrap();
        vault.add_entry(shared.clone()).unwrap();
        join_team(&mut vault, team, &[(general, None)]);
        vault.share_entry(shared.id, general).unwrap();

        let forwards = |entry: &ServerEntry| {
            let route =
                crate::route::route_for(&vault, entry, crate::ssh::AuthCredential::Agent).unwrap();
            (
                route.target.forward_agent,
                route.target.forward_x11.is_some(),
            )
        };
        assert_eq!(forwards(&own), (true, true));
        assert_eq!(forwards(&shared), (false, false));
        // A jump host never gets it.
        let mut behind = host("behind");
        behind.jump_host = Some(own.id);
        vault.add_entry(behind.clone()).unwrap();
        let route =
            crate::route::route_for(&vault, &behind, crate::ssh::AuthCredential::Agent).unwrap();
        assert!(route.jumps[0].forward_x11.is_none() && route.target.forward_x11.is_none());
    }

    #[test]
    fn a_code_secret_goes_to_its_own_hop_and_never_to_a_team_host() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general) = (Uuid::new_v4(), Uuid::new_v4());
        let (mut bastion, mut web, shared) = (host("bastion"), host("web"), host("shared"));
        bastion.totp = Some("GEZDGNBVGY3TQOJQ".into());
        web.jump_host = Some(bastion.id);
        for entry in [&bastion, &web, &shared] {
            vault.add_entry(entry.clone()).unwrap();
        }
        join_team(&mut vault, team, &[(general, None)]);
        vault.share_entry(shared.id, general).unwrap();
        // As a member with a changed build could send it.
        vault.entry_mut(shared.id).unwrap().totp = Some("GEZDGNBVGY3TQOJQ".into());

        let route_in = |vault: &VaultManager, entry: &ServerEntry| {
            let entry = vault.get_entry(entry.id).unwrap();
            crate::route::route_for(vault, &entry, crate::ssh::AuthCredential::Agent).unwrap()
        };
        let route = |entry: &ServerEntry| route_in(&vault, entry);
        let through = route(&web);
        assert!(through.jumps[0].totp.is_some());
        assert!(through.target.totp.is_none());
        assert!(route(&bastion).target.totp.is_some());
        assert!(route(&shared).target.totp.is_none());

        // An unusable text is no reason not to connect.
        vault.entry_mut(bastion.id).unwrap().totp = Some("not base32!".into());
        assert!(route_in(&vault, &bastion).target.totp.is_none());
    }

    #[test]
    fn a_shared_host_is_labelled_with_its_vault_only_when_the_team_has_several() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general, servers) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let (web, db) = (host("web"), host("db"));
        vault.add_entry(web.clone()).unwrap();
        vault.add_entry(db.clone()).unwrap();

        join_team(&mut vault, team, &[(general, None)]);
        vault.share_entry(web.id, general).unwrap();
        assert_eq!(vault.sharing_label(web.id).as_deref(), Some("ops"));
        assert_eq!(vault.sharing_label(db.id), None);

        join_team(
            &mut vault,
            team,
            &[(general, None), (servers, Some("Servers"))],
        );
        vault.share_entry(db.id, servers).unwrap();
        assert_eq!(
            vault.sharing_label(web.id).as_deref(),
            Some("ops / General")
        );
        assert_eq!(vault.sharing_label(db.id).as_deref(), Some("ops / Servers"));
        let names: Vec<String> = vault
            .team_vaults(team)
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        assert_eq!(names, ["General", "Servers"]);
        let summary = vault
            .list_entries()
            .unwrap()
            .into_iter()
            .find(|e| e.id == db.id)
            .unwrap();
        assert_eq!(summary.team_name.as_deref(), Some("ops / Servers"));
    }

    #[test]
    fn a_host_is_not_shared_into_a_vault_this_device_cannot_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let web = host("web");
        vault.add_entry(web.clone()).unwrap();

        vault.share_entry(web.id, Uuid::new_v4()).unwrap();
        assert_eq!(vault.vault_of(web.id), None);
    }

    #[test]
    fn a_host_moved_to_another_vault_leaves_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let (team, general, servers) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let vaults = [(general, None), (servers, Some("Servers"))];
        join_team(&mut first, team, &vaults);
        join_team(&mut second, team, &vaults);
        let mut servers_of = FakeServers::default();

        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        first.share_entry(web.id, general).unwrap();
        servers_of.sync(&mut first);
        servers_of.sync(&mut second);
        assert_eq!(second.vault_of(web.id), Some(general));

        first.share_entry(web.id, servers).unwrap();
        let jobs = first.begin_sync();
        let changes = |vault_id| {
            &jobs
                .iter()
                .find(|job| job.vault_id == vault_id)
                .unwrap()
                .changes
        };
        assert!(changes(general)[0].is_deleted);
        assert!(!changes(servers)[0].is_deleted);
        servers_of.sync(&mut first);
        assert!(!first.has_unsynced_changes());

        // The vault the host arrives in is answered first, the one it left last.
        let mut answers = servers_of.answers(&second);
        answers.sort_by_key(|answer| answer.vault_id == general);
        second.finish_round(answers).unwrap();
        assert_eq!(second.vault_of(web.id), Some(servers));
        assert_eq!(labels(&second), ["web"]);
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn a_key_in_a_team_vault_stays_there_and_the_moved_host_takes_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general, servers) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        join_team(
            &mut vault,
            team,
            &[(general, None), (servers, Some("Servers"))],
        );
        let key = ssh_key("deploy");
        vault.payload.keys.push(key.clone());
        let web = ServerEntry {
            auth: AuthMethod::PrivateKey { key_id: key.id },
            ..host("web")
        };
        vault.add_entry(web.clone()).unwrap();

        // A personal key goes into the vault with the host.
        vault.share_entry(web.id, general).unwrap();
        assert_eq!(vault.vault_of(key.id), Some(general));
        assert_eq!(key_of(&vault, web.id), key.id);

        vault.share_entry(web.id, servers).unwrap();
        let copy = key_of(&vault, web.id);
        assert_ne!(copy, key.id);
        assert_eq!(vault.vault_of(copy), Some(servers));
        assert_eq!(vault.vault_of(key.id), Some(general));
        assert_eq!(
            vault
                .payload
                .keys
                .iter()
                .find(|k| k.id == copy)
                .unwrap()
                .pem,
            key.pem
        );

        // Back again: the key that stayed is used, and no third one is made.
        vault.share_entry(web.id, general).unwrap();
        assert_eq!(key_of(&vault, web.id), key.id);
        assert_eq!(vault.payload.keys.len(), 2);
    }

    #[test]
    fn losing_one_vault_of_a_team_keeps_its_records_and_the_rest_of_the_team() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general, servers) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let vaults = [(general, None), (servers, Some("Servers"))];
        join_team(&mut vault, team, &vaults);
        let mut servers_of = FakeServers::default();

        let key = ssh_key("deploy");
        vault.payload.keys.push(key.clone());
        let web = host("web");
        let db = ServerEntry {
            auth: AuthMethod::PrivateKey { key_id: key.id },
            ..host("db")
        };
        vault.add_entry(web.clone()).unwrap();
        vault.add_entry(db.clone()).unwrap();
        vault.share_entry(web.id, general).unwrap();
        vault.share_entry(db.id, servers).unwrap();
        servers_of.sync(&mut vault);

        // The roster still lists both vaults; the key for one did not come.
        see_team(&mut vault, team, &vaults, &[general]);

        assert_eq!(labels(&vault), ["db", "web"]);
        assert_ne!(
            vault.get_entry(db.id).unwrap().id,
            db.id,
            "the kept copy has an id of its own"
        );
        let kept = vault
            .list_entries()
            .unwrap()
            .into_iter()
            .find(|e| e.label == "db")
            .unwrap();
        assert_eq!(vault.vault_of(kept.id), None);
        assert_ne!(key_of(&vault, kept.id), key.id);
        assert!(vault
            .payload
            .keys
            .iter()
            .any(|k| k.id == key_of(&vault, kept.id)));

        assert_eq!(vault.vault_of(web.id), Some(general));
        assert_eq!(vault.team_vaults(team).len(), 1);
        let jobs = vault.begin_sync();
        assert!(jobs.iter().any(|job| job.vault_id == general));
        assert!(jobs.iter().all(|job| job.vault_id != servers));
        // The copies go to the personal vault; the vault that stayed has nothing to send.
        servers_of.sync(&mut vault);
        assert!(!vault.has_unsynced_changes());
    }

    #[test]
    fn a_host_in_a_kept_vault_is_not_edited_when_the_vault_of_its_key_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general, servers) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let vaults = [(general, None), (servers, Some("Servers"))];
        join_team(&mut vault, team, &vaults);

        let key = ssh_key("deploy");
        vault.payload.keys.push(key.clone());
        let web = ServerEntry {
            auth: AuthMethod::PrivateKey { key_id: key.id },
            ..host("web")
        };
        vault.add_entry(web.clone()).unwrap();
        vault.share_entry(web.id, general).unwrap();
        // Someone pointed the host at a key that lives in the other vault.
        vault
            .payload
            .sync
            .as_mut()
            .unwrap()
            .shared
            .insert(key.id, servers);

        see_team(&mut vault, team, &vaults, &[general]);

        assert_eq!(key_of(&vault, web.id), key.id);
        assert!(vault.payload.keys.iter().all(|k| k.id != key.id));
    }

    /// Two synced devices of one account; "web" is in the first team vault, "db" in the second.
    struct TwoDevices {
        first: VaultManager,
        second: VaultManager,
        servers_of: FakeServers,
        team: Uuid,
        general: Uuid,
        servers: Uuid,
        web: ServerEntry,
        db: ServerEntry,
    }

    fn two_devices(dir: &tempfile::TempDir) -> TwoDevices {
        let mut first = synced_vault(dir, "first.bin");
        let mut second = second_device(dir, &first);
        let (team, general, servers) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let vaults = [(general, None), (servers, Some("Servers"))];
        join_team(&mut first, team, &vaults);
        join_team(&mut second, team, &vaults);
        let mut servers_of = FakeServers::default();

        let (web, db) = (host("web"), host("db"));
        first.add_entry(web.clone()).unwrap();
        first.add_entry(db.clone()).unwrap();
        first.share_entry(web.id, general).unwrap();
        first.share_entry(db.id, servers).unwrap();
        servers_of.sync(&mut first);
        servers_of.sync(&mut second);
        assert_eq!(second.vault_of(db.id), Some(servers));
        TwoDevices {
            first,
            second,
            servers_of,
            team,
            general,
            servers,
            web,
            db,
        }
    }

    #[test]
    fn two_hosts_swapped_between_two_vaults_arrive_on_the_other_device() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut second,
            mut servers_of,
            general,
            servers,
            web,
            db,
            ..
        } = two_devices(&dir);

        first.share_entry(web.id, servers).unwrap();
        first.share_entry(db.id, general).unwrap();
        servers_of.sync(&mut first);
        assert!(!first.has_unsynced_changes());

        // Each vault's answer has a host that still lives in the other one.
        servers_of.sync(&mut second);
        assert_eq!(second.vault_of(web.id), Some(servers));
        assert_eq!(second.vault_of(db.id), Some(general));
        assert_eq!(labels(&second), ["db", "web"]);
        assert!(!second.has_unsynced_changes());

        // Both vaults go on afterwards.
        let cache = host("cache");
        first.add_entry(cache.clone()).unwrap();
        first.share_entry(cache.id, general).unwrap();
        servers_of.sync(&mut first);
        servers_of.sync(&mut second);
        assert_eq!(second.vault_of(cache.id), Some(general));
    }

    #[test]
    fn a_host_moved_after_an_edit_elsewhere_still_leaves_its_old_vault() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut second,
            mut servers_of,
            general,
            servers,
            web,
            ..
        } = two_devices(&dir);

        second
            .update_entry(ServerEntry {
                notes: Some("edited".into()),
                updated_at: 5,
                ..web.clone()
            })
            .unwrap();
        servers_of.sync(&mut second);
        // The first device moves the host before it has seen the edit.
        first.share_entry(web.id, servers).unwrap();
        servers_of.sync(&mut first);
        servers_of.sync(&mut first);
        assert!(!first.has_unsynced_changes());
        assert_eq!(first.vault_of(web.id), Some(servers));

        servers_of.sync(&mut second);
        assert_eq!(second.vault_of(web.id), Some(servers));
        assert!(!second.has_unsynced_changes());
        let server = &servers_of.0[&general];
        assert!(
            server.items[&web.id].is_deleted,
            "the host is gone from the vault it left"
        );

        // The vault it left still takes changes on both devices.
        let cache = host("cache");
        second.add_entry(cache.clone()).unwrap();
        second.share_entry(cache.id, general).unwrap();
        servers_of.sync(&mut second);
        servers_of.sync(&mut first);
        assert_eq!(first.vault_of(cache.id), Some(general));
    }

    #[test]
    fn a_host_taken_out_of_a_vault_that_then_got_a_new_key_still_leaves_it() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut servers_of,
            general,
            web,
            ..
        } = two_devices(&dir);

        first.unshare_entry(web.id).unwrap();
        servers_of.0.get_mut(&general).unwrap().rotate();
        servers_of.sync(&mut first);
        servers_of.sync(&mut first);
        // The personal vault had the host's older deletion to write over.
        servers_of.sync(&mut first);

        assert!(!first.has_unsynced_changes());
        assert_eq!(first.vault_of(web.id), None);
        assert!(servers_of.0[&general].items[&web.id].is_deleted);
    }

    #[test]
    fn a_host_deleted_before_a_new_vault_key_stays_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut servers_of,
            general,
            web,
            ..
        } = two_devices(&dir);

        first.delete_entry(web.id).unwrap();
        servers_of.0.get_mut(&general).unwrap().rotate();
        servers_of.sync(&mut first);
        assert_eq!(labels(&first), ["db"]);
        assert!(
            first.has_unsynced_changes(),
            "the deletion is still to be sent"
        );
        servers_of.sync(&mut first);

        assert!(!first.has_unsynced_changes());
        assert!(servers_of.0[&general].items[&web.id].is_deleted);
    }

    #[test]
    fn an_item_under_the_id_of_a_host_elsewhere_holds_up_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut second,
            mut servers_of,
            general,
            servers,
            web,
            ..
        } = two_devices(&dir);

        // Another member writes into the second vault under the id of a host in the first.
        let server = servers_of.0.get_mut(&servers).unwrap();
        server.latest_rev += 1;
        let claimed = ServerEntry {
            label: "theirs".into(),
            ..web.clone()
        };
        let blob =
            Record::Entry(claimed).seal(&crypto::derive_subkey(&[7; 32], ITEM_KEY_PURPOSE), web.id);
        let item = PulledItem {
            id: web.id,
            rev: server.latest_rev,
            key_version: 1,
            is_deleted: false,
            blob,
        };
        server.items.insert(web.id, item);

        let cache = host("cache");
        first.add_entry(cache.clone()).unwrap();
        first.share_entry(cache.id, servers).unwrap();
        servers_of.sync(&mut first);
        servers_of.sync(&mut second);

        for vault in [&first, &second] {
            assert_eq!(vault.vault_of(web.id), Some(general));
            assert_eq!(vault.get_entry(web.id).unwrap().label, "web");
            assert!(!vault.has_unsynced_changes());
        }
        assert_eq!(second.vault_of(cache.id), Some(servers));
    }

    #[test]
    fn a_held_item_does_not_keep_back_the_items_that_came_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut second,
            general,
            servers,
            web,
            ..
        } = two_devices(&dir);
        let cursor = |vault: &VaultManager| {
            vault
                .begin_sync()
                .into_iter()
                .find(|job| job.vault_id == servers)
                .unwrap()
                .cursor
        };
        let started_at = cursor(&second);
        let item_key = crypto::derive_subkey(&[7; 32], ITEM_KEY_PURPOSE);
        let item = |entry: &ServerEntry, rev: u64| PulledItem {
            id: entry.id,
            rev,
            key_version: 1,
            is_deleted: false,
            blob: Record::Entry(entry.clone()).seal(&item_key, entry.id),
        };

        // One answer: an item claiming a host of the other vault, then an ordinary new host.
        let claimed = ServerEntry {
            label: "theirs".into(),
            ..web.clone()
        };
        let cache = host("cache");
        let answer = SyncResult {
            vault_id: servers,
            started_at,
            pulled: vec![item(&claimed, started_at + 1), item(&cache, started_at + 2)],
            cursor: started_at + 2,
            pushed: Vec::new(),
        };
        second.finish_round(vec![answer]).unwrap();

        // The new host is in, the claimed one is untouched...
        assert_eq!(second.vault_of(cache.id), Some(servers));
        assert_eq!(second.get_entry(web.id).unwrap().label, "web");
        assert_eq!(second.vault_of(web.id), Some(general));
        // ...and the vault is asked again from just before the held item.
        assert_eq!(cursor(&second), started_at);
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn two_devices_that_lose_a_vault_keep_one_copy_between_them() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut second,
            mut servers_of,
            team,
            general,
            servers,
            db,
            ..
        } = two_devices(&dir);
        let vaults = [(general, None), (servers, Some("Servers"))];

        see_team(&mut first, team, &vaults, &[general]);
        servers_of.sync(&mut first);
        // The second device sees the first one's copy before it learns the vault is gone.
        servers_of.sync(&mut second);
        see_team(&mut second, team, &vaults, &[general]);
        servers_of.sync(&mut second);
        servers_of.sync(&mut first);

        for vault in [&first, &second] {
            assert_eq!(labels(vault), ["db", "web"]);
            assert_ne!(
                vault.get_entry(db.id).unwrap().id,
                db.id,
                "the kept copy has an id of its own"
            );
            assert!(!vault.has_unsynced_changes());
        }
        let copy = |vault: &VaultManager| {
            vault
                .list_entries()
                .unwrap()
                .into_iter()
                .find(|e| e.label == "db")
                .unwrap()
                .id
        };
        assert_eq!(copy(&first), copy(&second));
    }

    #[test]
    fn an_unpushed_edit_wins_over_the_copy_another_device_kept() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut second,
            mut servers_of,
            team,
            general,
            servers,
            db,
            ..
        } = two_devices(&dir);
        let vaults = [(general, None), (servers, Some("Servers"))];

        see_team(&mut first, team, &vaults, &[general]);
        servers_of.sync(&mut first);
        servers_of.sync(&mut second);
        let edited = ServerEntry {
            label: "db edited".into(),
            updated_at: 9,
            ..db
        };
        second.update_entry(edited).unwrap();
        see_team(&mut second, team, &vaults, &[general]);
        servers_of.sync(&mut second);
        servers_of.sync(&mut first);

        for vault in [&first, &second] {
            assert_eq!(labels(vault), ["db edited", "web"]);
            assert!(!vault.has_unsynced_changes());
        }
    }

    #[test]
    fn a_skipped_server_item_does_not_make_a_local_edit_conflict_forever() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut server = FakeServer::default();
        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        server.sync(&mut first);
        // Another device writes something this build cannot open.
        server.latest_rev += 1;
        let item = server.items.get_mut(&web.id).unwrap();
        item.rev = server.latest_rev;
        item.blob = b"not a sealed record".to_vec();
        first
            .update_entry(ServerEntry {
                label: "edited".into(),
                updated_at: 9,
                ..web
            })
            .unwrap();

        server.sync(&mut first);
        assert_eq!(first.begin_sync()[0].changes[0].base_rev, 2);
        server.sync(&mut first);

        assert!(!first.has_unsynced_changes());
        assert_eq!(server.items[&web.id].rev, 3);
    }

    #[test]
    fn an_item_that_does_not_open_is_resealed_as_a_deletion() {
        let id = Uuid::new_v4();
        let (old_key, new_key) = ([1; 32], [2; 32]);
        let new_item_key = crypto::derive_subkey(&new_key, ITEM_KEY_PURPOSE);

        let (blob, is_deleted) = reseal_item(&old_key, &new_key, id, b"broken", false);

        assert!(is_deleted);
        assert!(matches!(
            Record::open(&new_item_key, id, &blob),
            Some(Record::Deleted)
        ));
    }

    #[test]
    fn a_vault_lost_a_second_time_leaves_the_copy_already_kept() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut servers_of,
            team,
            general,
            servers,
            ..
        } = two_devices(&dir);
        let vaults = [(general, None), (servers, Some("Servers"))];

        see_team(&mut first, team, &vaults, &[general]);
        // Let back in: the team's copy comes again under its old id.
        join_team(&mut first, team, &vaults);
        servers_of.sync(&mut first);
        assert_eq!(labels(&first), ["db", "db", "web"]);
        see_team(&mut first, team, &vaults, &[general]);

        assert_eq!(labels(&first), ["db", "web"]);
    }

    #[test]
    fn a_shared_host_given_another_key_takes_the_key_into_its_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general, servers) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        join_team(
            &mut vault,
            team,
            &[(general, None), (servers, Some("Servers"))],
        );
        let (mine, theirs) = (ssh_key("mine"), ssh_key("theirs"));
        vault.payload.keys.extend([mine.clone(), theirs.clone()]);
        vault
            .payload
            .sync
            .as_mut()
            .unwrap()
            .shared
            .insert(theirs.id, servers);
        let web = host("web");
        vault.add_entry(web.clone()).unwrap();
        vault.share_entry(web.id, general).unwrap();

        // A personal key moves in with the host.
        let auth = AuthMethod::PrivateKey { key_id: mine.id };
        vault
            .update_entry(ServerEntry {
                auth,
                ..web.clone()
            })
            .unwrap();
        assert_eq!(vault.vault_of(mine.id), Some(general));

        // A key of another vault stays there; the host gets a copy.
        let auth = AuthMethod::PrivateKey { key_id: theirs.id };
        vault
            .update_entry(ServerEntry {
                auth,
                ..web.clone()
            })
            .unwrap();
        let copy = key_of(&vault, web.id);
        assert_ne!(copy, theirs.id);
        assert_eq!(vault.vault_of(copy), Some(general));
        assert_eq!(vault.vault_of(theirs.id), Some(servers));
    }

    fn labels(vault: &VaultManager) -> Vec<String> {
        let mut labels: Vec<String> = vault
            .list_entries()
            .unwrap()
            .into_iter()
            .map(|e| e.label)
            .collect();
        labels.sort();
        labels
    }

    #[test]
    fn a_new_host_reaches_the_other_device() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        first.add_entry(host("web")).unwrap();
        assert!(first.has_unsynced_changes());
        server.sync(&mut first);
        assert!(!first.has_unsynced_changes());

        assert_eq!(server.sync(&mut second), 1);
        assert_eq!(labels(&second), ["web"]);
        assert!(!second.has_unsynced_changes());
    }

    fn pin_of(team_id: Uuid) -> TeamPin {
        TeamPin {
            team_id,
            seq: 1,
            hash: [3; 32],
        }
    }

    #[test]
    fn a_pin_for_a_team_not_seen_here_asks_for_a_team_check() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();
        first.payload.team_pins.push(pin_of(Uuid::new_v4()));
        server.sync(&mut first);

        server.sync(&mut second);

        assert_eq!(second.payload.team_pins.len(), 1);
        assert!(second.is_behind_on_teams());
    }

    #[test]
    fn a_join_for_a_team_not_seen_here_asks_for_a_team_check() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();
        let join = PendingJoin {
            id: Uuid::new_v4(),
            team_id: Uuid::new_v4(),
            secret: [5; 32],
            inviter_key: None,
        };
        first.add_join(join).unwrap();
        server.sync(&mut first);

        server.sync(&mut second);

        assert_eq!(second.pending_joins(), 1);
        assert!(second.is_behind_on_teams());
    }

    #[test]
    fn a_pin_for_a_team_seen_here_asks_for_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();
        let team_id = Uuid::new_v4();
        join_team(&mut second, team_id, &[]);
        first.payload.team_pins.push(pin_of(team_id));
        server.sync(&mut first);

        server.sync(&mut second);

        assert_eq!(second.payload.team_pins.len(), 1);
        assert!(!second.is_behind_on_teams());
    }

    #[test]
    fn a_synced_vault_has_nothing_to_send() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut server = FakeServer::default();
        first.add_entry(host("web")).unwrap();
        server.sync(&mut first);

        assert!(first.begin_sync()[0].changes.is_empty());
        // Our own change comes back on the next pull and must not count.
        assert_eq!(server.sync(&mut first), 0);
    }

    #[test]
    fn an_edit_and_a_delete_reach_the_other_device() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        let web = host("web");
        let db = host("db");
        first.add_entry(web.clone()).unwrap();
        first.add_entry(db.clone()).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        second
            .update_entry(ServerEntry {
                label: "web-2".into(),
                updated_at: 5,
                ..web
            })
            .unwrap();
        second.delete_entry(db.id).unwrap();
        server.sync(&mut second);
        server.sync(&mut first);

        assert_eq!(labels(&first), ["web-2"]);
        assert!(!first.has_unsynced_changes());
    }

    #[test]
    fn opening_a_host_is_not_an_edit_and_survives_a_pull() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        second.touch_entry_opened(web.id).unwrap();
        // Only the sidebar's recents go out, not the host.
        let changes = &second.begin_sync()[0].changes;
        assert!(changes.iter().all(|change| change.id == SIDEBAR_ID));

        first
            .update_entry(ServerEntry {
                label: "web-2".into(),
                updated_at: 5,
                ..web.clone()
            })
            .unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        let entry = second.get_entry(web.id).unwrap();
        assert_eq!(entry.label, "web-2");
        assert!(entry.last_opened_at.is_some());
    }

    #[test]
    fn the_later_edit_of_one_host_wins_on_both_devices() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        first
            .update_entry(ServerEntry {
                label: "older".into(),
                updated_at: 5,
                ..web.clone()
            })
            .unwrap();
        second
            .update_entry(ServerEntry {
                label: "newer".into(),
                updated_at: 9,
                ..web.clone()
            })
            .unwrap();
        server.sync(&mut first);
        // The pull brings "older"; the local edit is newer and stays.
        server.sync(&mut second);
        assert_eq!(labels(&second), ["newer"]);
        // The next round sends it on top of the server's version.
        server.sync(&mut second);
        server.sync(&mut first);

        assert_eq!(labels(&first), ["newer"]);
        assert!(!first.has_unsynced_changes());
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn a_key_edited_here_later_than_the_server_copy_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        let key = ssh_key("deploy");
        first.payload.keys.push(key.clone());
        server.sync(&mut first);
        server.sync(&mut second);

        let rename = |vault: &mut VaultManager, name: &str, updated_at: i64| {
            let key = &mut vault.payload.keys[0];
            key.name = name.into();
            key.updated_at = updated_at;
        };
        rename(&mut first, "older", 5);
        rename(&mut second, "newer", 9);
        server.sync(&mut first);
        server.sync(&mut second);
        server.sync(&mut second);
        server.sync(&mut first);

        assert_eq!(first.get_key(key.id).unwrap().name, "newer");
        assert_eq!(second.get_key(key.id).unwrap().name, "newer");
    }

    #[test]
    fn a_pulled_public_key_comes_from_the_pem_and_a_fill_sends_nothing() {
        const PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBSrT4gKjhtn5u267EcdofVgSVUGF0Yo4EtvpThw90uNQAAAIhrUZbMa1GW
zAAAAAtzc2gtZWQyNTUxOQAAACBSrT4gKjhtn5u267EcdofVgSVUGF0Yo4EtvpThw90uNQ
AAAEA9LGAPFGzV6Uf63tOpOfBPj4rCccBhAWtYOhbYqNdHcVKtPiAqOG2fm7brsRx2h9WB
JVQYXRijgS2+lOHD3S41AAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
";
        const PUBLIC: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFKtPiAqOG2fm7brsRx2h9WBJVQYXRijgS2+lOHD3S41";
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        let key = SshKey {
            pem: PEM.into(),
            public_key: "ssh-ed25519 someone-elses-key".into(),
            ..ssh_key("deploy")
        };
        first.payload.keys.push(key.clone());
        server.sync(&mut first);
        server.sync(&mut second);
        assert_eq!(second.get_key(key.id).unwrap().public_key, PUBLIC);
        assert!(!second.has_unsynced_changes());

        // A key from an older build: filled on unlock, but not sent as an edit.
        first.payload.keys[0].public_key.clear();
        let hash = first.payload.record(key.id).unwrap().hash();
        first
            .payload
            .sync
            .as_mut()
            .unwrap()
            .personal
            .items
            .get_mut(&key.id)
            .unwrap()
            .hash = hash;
        first.payload.fill_public_keys();
        assert_eq!(first.get_key(key.id).unwrap().public_key, PUBLIC);
        assert!(!first.has_unsynced_changes());
    }

    #[test]
    fn an_older_local_edit_gives_way_to_the_server() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        first
            .update_entry(ServerEntry {
                label: "newer".into(),
                updated_at: 9,
                ..web.clone()
            })
            .unwrap();
        second
            .update_entry(ServerEntry {
                label: "older".into(),
                updated_at: 5,
                ..web.clone()
            })
            .unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        assert_eq!(labels(&second), ["newer"]);
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn a_host_deleted_here_and_edited_there_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        first
            .update_entry(ServerEntry {
                label: "edited".into(),
                updated_at: 9,
                ..web.clone()
            })
            .unwrap();
        second.delete_entry(web.id).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        assert_eq!(labels(&second), ["edited"]);
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn a_host_edited_here_and_deleted_there_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        first.delete_entry(web.id).unwrap();
        second
            .update_entry(ServerEntry {
                label: "edited".into(),
                updated_at: 9,
                ..web.clone()
            })
            .unwrap();
        server.sync(&mut first);
        server.sync(&mut second);
        assert_eq!(labels(&second), ["edited"]);
        server.sync(&mut second);
        server.sync(&mut first);

        assert_eq!(labels(&first), ["edited"]);
        assert!(!first.has_unsynced_changes());
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn an_edit_made_during_a_round_is_sent_by_the_next_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");

        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        let job = first.begin_sync().remove(0);
        first
            .update_entry(ServerEntry {
                label: "edited".into(),
                updated_at: 9,
                ..web
            })
            .unwrap();
        let pushed = vec![job.changes[0].accepted_at(1)];
        first
            .finish_round(vec![SyncResult {
                vault_id: job.vault_id,
                started_at: 0,
                pulled: Vec::new(),
                cursor: 0,
                pushed,
            }])
            .unwrap();

        let next = first.begin_sync().remove(0);
        assert_eq!(next.changes.len(), 1);
        assert_eq!(next.changes[0].base_rev, 1);
    }

    #[test]
    fn an_item_moved_to_another_id_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);

        first.add_entry(host("web")).unwrap();
        let job = first.begin_sync().remove(0);
        let moved = PulledItem {
            id: Uuid::new_v4(),
            rev: 1,
            key_version: 1,
            is_deleted: false,
            blob: job.changes[0].blob.clone(),
        };
        let result = SyncResult {
            vault_id: job.vault_id,
            started_at: 0,
            pulled: vec![moved],
            cursor: 1,
            pushed: Vec::new(),
        };

        assert_eq!(second.finish_round(vec![result]).unwrap(), 0);
        assert!(labels(&second).is_empty());
    }

    #[test]
    fn a_deleted_flag_set_by_the_server_deletes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut server = FakeServer::default();
        let web = host("web");
        first.add_entry(web.clone()).unwrap();
        server.sync(&mut first);

        // The live blob again, at a later revision, marked as deleted.
        let forged = PulledItem {
            id: web.id,
            rev: 2,
            key_version: 1,
            is_deleted: true,
            blob: server.items[&web.id].blob.clone(),
        };
        let result = SyncResult {
            vault_id: Uuid::nil(),
            started_at: 0,
            pulled: vec![forged],
            cursor: 2,
            pushed: Vec::new(),
        };

        assert_eq!(first.finish_round(vec![result]).unwrap(), 0);
        assert_eq!(labels(&first), ["web"]);
    }

    #[test]
    fn a_tag_dropped_there_and_taken_up_here_is_put_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();

        let tag = first.find_or_create_tag("prod").unwrap();
        let web = ServerEntry {
            tags: vec![tag],
            ..host("web")
        };
        let db = host("db");
        first.add_entry(web.clone()).unwrap();
        first.add_entry(db.clone()).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        // The first device stops using the tag, which removes it there...
        first
            .update_entry(ServerEntry {
                tags: Vec::new(),
                updated_at: 5,
                ..web
            })
            .unwrap();
        // ...while the second gives it to another host.
        second
            .update_entry(ServerEntry {
                tags: vec![tag],
                updated_at: 6,
                ..db
            })
            .unwrap();
        server.sync(&mut first);
        server.sync(&mut second);
        server.sync(&mut second);
        server.sync(&mut first);

        assert_eq!(second.list_tags().len(), 1);
        assert_eq!(first.list_tags().len(), 1);
        assert!(!first.has_unsynced_changes());
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn a_group_rename_reaches_the_other_device() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();
        let group = first.find_or_create_group("infra", None).unwrap();
        let web = ServerEntry {
            group: Some(group),
            ..host("web")
        };
        first.add_entry(web).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);

        first.rename_group(group, "production").unwrap();
        let changes = &first.begin_sync()[0].changes;
        assert_eq!(changes.len(), 1, "only the group, not its hosts");
        assert_eq!(changes[0].id, group);
        server.sync(&mut first);
        server.sync(&mut second);

        let hosts = second.list_entries().unwrap();
        assert_eq!(hosts[0].group_name.as_deref(), Some("production"));
    }

    #[test]
    fn a_shared_hosts_group_and_tags_stay_personal() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, general) = (Uuid::new_v4(), Uuid::new_v4());
        let shared = host("shared");
        vault.add_entry(shared.clone()).unwrap();
        join_team(&mut vault, team, &[(general, None)]);
        vault.share_entry(shared.id, general).unwrap();
        FakeServers::default().sync(&mut vault);

        let group = vault.find_or_create_group("infra", None).unwrap();
        let tag = vault.find_or_create_tag("prod").unwrap();
        vault
            .update_entry(ServerEntry {
                group: Some(group),
                tags: vec![tag],
                ..shared.clone()
            })
            .unwrap();
        vault.rename_group(group, "production").unwrap();

        let jobs = vault.begin_sync();
        let sent_to = |vault_id: Uuid| -> BTreeSet<Uuid> {
            let job = jobs.iter().find(|job| job.vault_id == vault_id).unwrap();
            job.changes.iter().map(|change| change.id).collect()
        };
        assert_eq!(sent_to(general), BTreeSet::from([shared.id]));
        assert!(sent_to(jobs[0].vault_id).is_superset(&BTreeSet::from([group, tag])));
        assert_eq!(vault.vault_of(shared.id), Some(general));
    }

    #[test]
    fn a_record_too_large_to_send_does_not_count_as_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let huge = ServerEntry {
            notes: Some("x".repeat(MAX_ITEM_BYTES)),
            ..host("huge")
        };
        first.add_entry(huge).unwrap();

        assert!(first.begin_sync()[0].changes.is_empty());
        assert!(!first.has_unsynced_changes());
    }

    #[test]
    fn sync_state_without_a_ledger_still_loads() {
        #[derive(Serialize)]
        struct OldState {
            user_id: Uuid,
            github_login: String,
            session_token: Option<String>,
            vault_id: Uuid,
            cursor: u64,
            items: BTreeMap<Uuid, SyncedItem>,
        }
        let old = OldState {
            user_id: Uuid::nil(),
            github_login: "alice".into(),
            session_token: Some("token".into()),
            vault_id: Uuid::nil(),
            cursor: 7,
            items: BTreeMap::from([(
                Uuid::new_v4(),
                SyncedItem {
                    rev: 7,
                    hash: [1; 32],
                },
            )]),
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&old, &mut bytes).unwrap();

        let state: SyncState = ciborium::from_reader(&bytes[..]).unwrap();
        assert_eq!(state.github_login, "alice");
        assert_eq!(state.personal.cursor, 0);
    }

    #[test]
    fn saving_a_shared_host_with_a_personal_key_is_announced() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, team_vault) = (Uuid::new_v4(), Uuid::new_v4());
        see_team(&mut vault, team, &[(team_vault, None)], &[team_vault]);
        let web = host("web");
        vault.add_entry(web.clone()).unwrap();
        let key_id = Uuid::new_v4();
        vault.payload.keys.push(SshKey {
            id: key_id,
            name: "deploy".into(),
            created_at: 0,
            fingerprint: String::new(),
            key_type: String::new(),
            pem: "pem".into(),
            passphrase: None,
            public_key: String::new(),
            certificate: None,
            had_certificate: false,
            updated_at: 0,
        });
        let with_key = ServerEntry {
            auth: AuthMethod::PrivateKey { key_id },
            ..web.clone()
        };

        // Personal host: nothing is shared by saving it.
        assert!(vault.key_shared_by_saving(&with_key).is_none());

        vault.share_entry(web.id, team_vault).unwrap();
        let (key_name, label) = vault.key_shared_by_saving(&with_key).unwrap();
        assert_eq!((key_name.as_str(), label.as_str()), ("deploy", "ops"));
        // A host that logs in without a key shares none.
        assert!(vault.key_shared_by_saving(&web).is_none());

        // Once the key is in the team's vault there is nothing left to announce.
        vault.update_entry(with_key.clone()).unwrap();
        assert!(vault.key_shared_by_saving(&with_key).is_none());
    }

    #[test]
    fn sharing_a_host_copies_a_key_other_personal_hosts_use() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let (team, team_vault) = (Uuid::new_v4(), Uuid::new_v4());
        join_team(&mut vault, team, &[(team_vault, None)]);
        let key_id = Uuid::new_v4();
        vault.payload.keys.push(SshKey {
            id: key_id,
            name: "deploy".into(),
            created_at: 0,
            fingerprint: String::new(),
            key_type: String::new(),
            pem: "pem".into(),
            passphrase: None,
            public_key: String::new(),
            certificate: None,
            had_certificate: false,
            updated_at: 0,
        });
        let with_key = |label| ServerEntry {
            auth: AuthMethod::PrivateKey { key_id },
            ..host(label)
        };
        let (a, b) = (with_key("a"), with_key("b"));
        vault.add_entry(a.clone()).unwrap();
        vault.add_entry(b.clone()).unwrap();

        vault.share_entry(a.id, team_vault).unwrap();

        assert_eq!(vault.vault_of(key_id), None);
        let key_of = |id| match vault.get_entry(id).unwrap().auth {
            AuthMethod::PrivateKey { key_id } => key_id,
            _ => panic!("host lost its key"),
        };
        assert_eq!(key_of(b.id), key_id);
        let copy_id = key_of(a.id);
        assert_ne!(copy_id, key_id);
        assert_eq!(vault.vault_of(copy_id), Some(team_vault));

        // The last host to follow takes the copy already there, not a second key.
        vault.share_entry(b.id, team_vault).unwrap();
        let key_of = |id| match vault.get_entry(id).unwrap().auth {
            AuthMethod::PrivateKey { key_id } => key_id,
            _ => panic!("host lost its key"),
        };
        assert_eq!(key_of(b.id), copy_id);
        assert_eq!(vault.vault_of(key_id), None);
    }

    #[test]
    fn a_renamed_host_is_still_reached_by_its_old_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = synced_vault(&dir, "first.bin");
        let web = host("web");
        vault.add_entry(web.clone()).unwrap();
        let (second, third) = (Uuid::new_v4(), Uuid::new_v4());

        vault.payload.give_new_id(web.id, second, &BTreeSet::new());
        vault.note_renamed(web.id, second);
        assert_eq!(vault.current_id(web.id), second);
        assert_eq!(vault.get_entry(web.id).unwrap().id, second);
        vault.set_entry_os(web.id, "Debian".into()).unwrap();
        assert_eq!(
            vault.get_entry(second).unwrap().os.as_deref(),
            Some("Debian")
        );

        // Renamed once more: the first id follows it there.
        vault.payload.give_new_id(second, third, &BTreeSet::new());
        vault.note_renamed(second, third);
        assert_eq!(vault.get_entry(web.id).unwrap().id, third);
        let unknown = Uuid::new_v4();
        assert_eq!(vault.current_id(unknown), unknown);
    }

    #[test]
    fn an_untouched_proxy_rule_is_not_sent() {
        let dir = tempfile::tempdir().unwrap();
        let first = synced_vault(&dir, "first.bin");
        assert!(first.begin_sync()[0].changes.is_empty());
    }

    #[test]
    fn sync_state_survives_a_lock_and_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut server = FakeServer::default();
        first.add_entry(host("web")).unwrap();
        server.sync(&mut first);
        let path = first.path.clone();
        first.lock();

        let reopened =
            VaultManager::unlock_with_password(&path, &SecretString::new("pw".into())).unwrap();
        assert!(!reopened.has_unsynced_changes());
        assert_eq!(reopened.sync_state().unwrap().github_login, "alice");
    }

    #[test]
    fn a_recovery_is_remembered_for_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.bin");
        let (mut vault, phrase) =
            VaultManager::create_with_params(&path, &SecretString::new("pw".into()), fast_kdf())
                .unwrap();
        vault.payload.sync = Some(SyncState::new(
            Uuid::nil(),
            "alice".into(),
            "token".into(),
            Uuid::nil(),
        ));
        vault.save().unwrap();
        let words = phrase.expose_words().to_string();
        vault.lock();

        let phrase = RecoveryPhrase::from_words(&words).unwrap();
        let (mut vault, _) = VaultManager::unlock_with_recovery_with_params(
            &path,
            &phrase,
            &SecretString::new("new".into()),
            fast_kdf(),
        )
        .unwrap();

        let job = vault.recovery_job().unwrap();
        assert_eq!(
            job.old_recovery_auth_key,
            recovery_auth_key(&phrase.to_bytes())
        );
        vault.finish_recovery(Some("fresh".into())).unwrap();
        assert!(vault.recovery_job().is_none());
        assert_eq!(
            vault.sync_state().unwrap().session_token.as_deref(),
            Some("fresh")
        );
    }

    #[test]
    fn a_vault_made_from_an_account_opens_with_its_password_and_phrase() {
        let dir = tempfile::tempdir().unwrap();
        let password = SecretString::new("pw".into());
        let (account_vault, phrase) =
            VaultManager::create_with_params(&dir.path().join("a.bin"), &password, fast_kdf())
                .unwrap();
        let slot = account_vault.password_slot();
        let account = AdoptedAccount {
            dek: slot.open(&password).unwrap().dek,
            kdf_salt: slot.kdf_salt(),
            kdf_params: slot.kdf_params().clone(),
            enc_dek_by_password: slot.enc_dek_by_password().clone(),
            enc_dek_by_recovery: account_vault.enc_dek_by_recovery.clone(),
            state: SyncState::new(Uuid::nil(), "alice".into(), "token".into(), Uuid::nil()),
        };

        let path = dir.path().join("b.bin");
        let vault = VaultManager::create_from_account(&path, account).unwrap();
        assert!(vault.sync_state().is_some());
        vault.lock();

        VaultManager::unlock_with_password(&path, &password).unwrap();
        VaultManager::unlock_with_recovery_with_params(
            &path,
            &phrase,
            &SecretString::new("new".into()),
            fast_kdf(),
        )
        .unwrap();
    }

    #[test]
    fn a_registered_vault_opens_with_its_password_and_phrase() {
        let dir = tempfile::tempdir().unwrap();
        let password = SecretString::new("pw".into());
        let (keys, phrase) = NewVaultKeys::generate_with_params(&password, fast_kdf()).unwrap();
        let user_id = Uuid::new_v4();
        let state = SyncState::new(user_id, "alice".into(), "token".into(), Uuid::new_v4());

        let path = dir.path().join("vault.bin");
        let vault = VaultManager::create_registered(&path, &keys, &state).unwrap();
        assert_eq!(vault.sync_state().unwrap().user_id, user_id);
        vault.lock();

        VaultManager::unlock_with_password(&path, &password).unwrap();
        VaultManager::unlock_with_recovery_with_params(
            &path,
            &phrase,
            &SecretString::new("new".into()),
            fast_kdf(),
        )
        .unwrap();
    }

    fn layout(pinned: &[Uuid]) -> SidebarLayout {
        SidebarLayout {
            pinned: pinned.to_vec(),
            is_pinned_shown: true,
            is_recent_shown: true,
            is_groups_shown: true,
            recent_limit: 6,
        }
    }

    fn sidebar(
        layout: Option<SidebarLayout>,
        updated_at: i64,
        recent: &[(Uuid, i64)],
    ) -> SidebarState {
        SidebarState {
            layout,
            updated_at,
            recent: recent.iter().copied().collect(),
        }
    }

    #[test]
    fn the_later_sidebar_layout_wins_and_every_open_is_kept() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mine = sidebar(Some(layout(&[a])), 5, &[(a, 10), (b, 30)]);
        let theirs = sidebar(Some(layout(&[b])), 9, &[(b, 20), (c, 40)]);

        let merged = merge_sidebar(&mine, &theirs);
        assert_eq!(merged.layout, Some(layout(&[b])));
        assert_eq!(merged.updated_at, 9);
        assert_eq!(
            merged.recent,
            [(a, 10), (b, 30), (c, 40)].into_iter().collect()
        );

        let merged = merge_sidebar(&theirs, &mine);
        assert_eq!(merged.layout, Some(layout(&[b])));
    }

    #[test]
    fn a_sidebar_without_a_layout_takes_the_other_one() {
        let a = Uuid::new_v4();
        let mine = sidebar(Some(layout(&[a])), 0, &[]);
        let theirs = sidebar(None, 0, &[(a, 1)]);
        assert_eq!(merge_sidebar(&mine, &theirs).layout, Some(layout(&[a])));
        assert_eq!(merge_sidebar(&theirs, &mine).layout, Some(layout(&[a])));
    }

    #[test]
    fn two_layouts_from_before_sync_keep_the_pins_of_both() {
        let (a, b, c) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let mine = sidebar(Some(layout(&[a, b])), 0, &[]);
        let theirs = sidebar(Some(layout(&[c, a])), 0, &[]);
        assert_eq!(
            merge_sidebar(&mine, &theirs).layout,
            Some(layout(&[c, a, b]))
        );
        // An edit since is not a carried-over layout: it wins whole.
        let edited = sidebar(Some(layout(&[c])), 3, &[]);
        assert_eq!(merge_sidebar(&mine, &edited).layout, Some(layout(&[c])));
    }

    #[test]
    fn only_the_newest_opens_are_synced() {
        let recent: BTreeMap<Uuid, i64> = (0..MAX_SYNCED_RECENT as i64 + 5)
            .map(|at| (Uuid::new_v4(), at))
            .collect();
        let kept = newest_opens(recent);
        assert_eq!(kept.len(), MAX_SYNCED_RECENT);
        assert!(kept.values().all(|at| *at >= 5));
    }

    /// Two devices with `web` and `db` synced to both.
    fn two_devices_with_hosts(
        dir: &tempfile::TempDir,
    ) -> (
        VaultManager,
        VaultManager,
        FakeServer,
        ServerEntry,
        ServerEntry,
    ) {
        let mut first = synced_vault(dir, "first.bin");
        let mut second = second_device(dir, &first);
        let mut server = FakeServer::default();
        let (web, db) = (host("web"), host("db"));
        first.add_entry(web.clone()).unwrap();
        first.add_entry(db.clone()).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);
        (first, second, server, web, db)
    }

    #[test]
    fn a_new_device_sends_no_sidebar() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second, ..) = two_devices_with_hosts(&dir);
        assert!(first.payload.record(SIDEBAR_ID).is_none());
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn pins_and_their_order_reach_the_other_device() {
        let dir = tempfile::tempdir().unwrap();
        let (mut first, mut second, mut server, web, db) = two_devices_with_hosts(&dir);

        first.set_sidebar_layout(layout(&[web.id, db.id]));
        server.sync(&mut first);
        server.sync(&mut second);
        assert_eq!(second.sidebar_layout(), Some(&layout(&[web.id, db.id])));

        second.set_sidebar_layout(layout(&[db.id]));
        server.sync(&mut second);
        server.sync(&mut first);
        assert_eq!(first.sidebar_layout(), Some(&layout(&[db.id])));
        assert!(!first.has_unsynced_changes());
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn opens_on_two_devices_both_reach_both() {
        let dir = tempfile::tempdir().unwrap();
        let (mut first, mut second, mut server, web, db) = two_devices_with_hosts(&dir);

        first.touch_entry_opened(web.id).unwrap();
        server.sync(&mut first);
        server.sync(&mut second);
        assert!(second.get_entry(web.id).unwrap().last_opened_at.is_some());

        second.touch_entry_opened(db.id).unwrap();
        server.sync(&mut second);
        server.sync(&mut first);
        assert!(first.get_entry(db.id).unwrap().last_opened_at.is_some());
        assert!(!first.has_unsynced_changes());
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn sidebar_edits_made_on_two_devices_at_once_are_merged() {
        let dir = tempfile::tempdir().unwrap();
        let (mut first, mut second, mut server, web, db) = two_devices_with_hosts(&dir);

        first.set_sidebar_layout(layout(&[web.id]));
        first.payload.sidebar.updated_at = 100;
        first.touch_entry_opened(web.id).unwrap();
        second.set_sidebar_layout(layout(&[db.id, web.id]));
        second.payload.sidebar.updated_at = 200;
        second.touch_entry_opened(db.id).unwrap();

        server.sync(&mut first);
        // A conflict: the pull brings the first device's sidebar, and the merge is kept.
        assert_eq!(server.sync(&mut second), 1);
        assert!(second.get_entry(web.id).unwrap().last_opened_at.is_some());
        server.sync(&mut second);
        server.sync(&mut first);

        for vault in [&first, &second] {
            assert_eq!(vault.sidebar_layout(), Some(&layout(&[db.id, web.id])));
            assert!(vault.get_entry(web.id).unwrap().last_opened_at.is_some());
            assert!(vault.get_entry(db.id).unwrap().last_opened_at.is_some());
            assert!(!vault.has_unsynced_changes());
        }
    }

    #[test]
    fn layouts_seeded_on_two_devices_keep_the_pins_of_both() {
        let dir = tempfile::tempdir().unwrap();
        let (mut first, mut second, mut server, web, db) = two_devices_with_hosts(&dir);

        first.seed_sidebar_layout(layout(&[web.id]));
        second.seed_sidebar_layout(layout(&[db.id]));
        server.sync(&mut first);
        server.sync(&mut second);
        server.sync(&mut second);
        server.sync(&mut first);

        for vault in [&first, &second] {
            assert_eq!(vault.sidebar_layout(), Some(&layout(&[web.id, db.id])));
            assert!(!vault.has_unsynced_changes());
        }
        // Seeding again changes nothing once there is a layout.
        first.seed_sidebar_layout(layout(&[]));
        assert_eq!(first.sidebar_layout(), Some(&layout(&[web.id, db.id])));
    }

    #[test]
    fn a_vault_from_before_sidebar_sync_sends_its_recents() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = synced_vault(&dir, "first.bin");
        let mut second = second_device(&dir, &first);
        let mut server = FakeServer::default();
        let web = ServerEntry {
            last_opened_at: Some(42),
            ..host("web")
        };
        first.payload.entries.push(web.clone());

        server.sync(&mut first);
        server.sync(&mut second);

        assert_eq!(second.get_entry(web.id).unwrap().last_opened_at, Some(42));
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn a_deleted_host_leaves_the_sidebar_on_both_devices() {
        let dir = tempfile::tempdir().unwrap();
        let (mut first, mut second, mut server, web, db) = two_devices_with_hosts(&dir);
        first.set_sidebar_layout(layout(&[web.id, db.id]));
        first.touch_entry_opened(web.id).unwrap();
        let updated_at = first.payload.sidebar.updated_at;
        server.sync(&mut first);
        server.sync(&mut second);

        second.delete_entry(web.id).unwrap();
        assert_eq!(second.sidebar_layout(), Some(&layout(&[db.id])));
        assert_eq!(second.payload.sidebar.updated_at, updated_at);
        assert!(!second.payload.sidebar.recent.contains_key(&web.id));
        server.sync(&mut second);
        server.sync(&mut first);

        assert_eq!(first.sidebar_layout(), Some(&layout(&[db.id])));
        assert!(!first.payload.sidebar.recent.contains_key(&web.id));
        server.sync(&mut first);
        assert!(!first.has_unsynced_changes());
        assert!(!second.has_unsynced_changes());
    }

    #[test]
    fn the_sidebar_never_goes_into_a_team_vault() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut second,
            mut servers_of,
            general,
            web,
            ..
        } = two_devices(&dir);

        first.set_sidebar_layout(layout(&[web.id]));
        first.touch_entry_opened(web.id).unwrap();
        servers_of.sync(&mut first);
        servers_of.sync(&mut second);

        assert!(servers_of.0[&first.sync_state().unwrap().vault_id]
            .items
            .contains_key(&SIDEBAR_ID));
        assert!(!servers_of.0[&general].items.contains_key(&SIDEBAR_ID));
        assert!(!first
            .payload
            .records_in(Some(general))
            .contains_key(&SIDEBAR_ID));
        assert_eq!(second.sidebar_layout(), Some(&layout(&[web.id])));
        assert_eq!(second.vault_of(web.id), Some(general));
    }

    #[test]
    fn a_sidebar_item_in_a_team_vault_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut second,
            mut servers_of,
            general,
            web,
            ..
        } = two_devices(&dir);
        second.set_sidebar_layout(layout(&[]));
        let planted = Record::Sidebar(sidebar(Some(layout(&[web.id])), i64::MAX, &[(web.id, 1)]));
        let team_server = servers_of.0.get_mut(&general).unwrap();
        team_server.latest_rev += 1;
        team_server.items.insert(
            SIDEBAR_ID,
            PulledItem {
                id: SIDEBAR_ID,
                rev: team_server.latest_rev,
                key_version: 1,
                is_deleted: false,
                blob: planted.seal(&second.item_key(Some(&[7; 32])), SIDEBAR_ID),
            },
        );

        servers_of.sync(&mut second);

        assert_eq!(second.sidebar_layout(), Some(&layout(&[])));
        assert!(second.payload.sidebar.recent.is_empty());
        assert_eq!(second.vault_of(SIDEBAR_ID), None);
        // Not held back either, which would stop the team vault's cursor before it.
        let job = second
            .begin_sync()
            .into_iter()
            .find(|job| job.vault_id == general);
        assert_eq!(job.unwrap().cursor, servers_of.0[&general].latest_rev);
    }

    fn settings(json: &str, updated_at: i64, device_id: Uuid) -> SettingsState {
        SettingsState {
            json: json.into(),
            version: Uuid::new_v4(),
            updated_at,
            device_id,
            device_name: "device".into(),
            os: "macos".into(),
        }
    }

    #[test]
    fn the_later_settings_edit_wins_on_both_devices() {
        let dir = tempfile::tempdir().unwrap();
        let (mut first, mut second, mut server, ..) = two_devices_with_hosts(&dir);
        assert!(first.payload.record(SETTINGS_ID).is_none());

        let older = settings(r#"{"theme":"light"}"#, 100, Uuid::new_v4());
        let newer = settings(r#"{"theme":"dark"}"#, 200, Uuid::new_v4());
        first.set_synced_settings(older);
        second.set_synced_settings(newer.clone());
        server.sync(&mut first);
        // A conflict: the second device's later edit is kept and sent on top.
        server.sync(&mut second);
        server.sync(&mut second);
        server.sync(&mut first);

        for vault in [&first, &second] {
            assert_eq!(vault.synced_settings(), Some(&newer));
            assert!(!vault.has_unsynced_changes());
        }

        // The other way round: the server's later edit beats an older local one.
        let later = settings(r#"{"theme":"system"}"#, 300, Uuid::new_v4());
        second.set_synced_settings(later.clone());
        first.set_synced_settings(settings("{}", 250, Uuid::new_v4()));
        server.sync(&mut second);
        server.sync(&mut first);
        assert_eq!(first.synced_settings(), Some(&later));
    }

    #[test]
    fn seeded_settings_lose_to_an_edit_and_never_replace_one() {
        let dir = tempfile::tempdir().unwrap();
        let (mut first, mut second, mut server, ..) = two_devices_with_hosts(&dir);
        let edited = settings(r#"{"theme":"dark"}"#, 5, Uuid::new_v4());
        first.set_synced_settings(edited.clone());
        second.seed_synced_settings(settings("{}", 0, Uuid::new_v4()));
        server.sync(&mut first);
        server.sync(&mut second);
        assert_eq!(second.synced_settings(), Some(&edited));

        second.seed_synced_settings(settings("{}", 0, Uuid::new_v4()));
        assert_eq!(second.synced_settings(), Some(&edited));
    }

    #[test]
    fn an_item_kind_from_a_newer_build_does_not_open() {
        #[derive(Serialize)]
        enum Future {
            Wallpaper(String),
        }
        let id = Uuid::new_v4();
        let key = [3; 32];
        let mut cbor = Vec::new();
        ciborium::into_writer(&Future::Wallpaper("x".into()), &mut cbor).unwrap();
        let blob = [
            &[ITEM_FORMAT][..],
            &crypto::seal(&key, id.as_bytes(), &cbor).to_bytes(),
        ]
        .concat();
        // `take_in` skips what does not open, as an older build does with settings.
        assert!(Record::open(&key, id, &blob).is_none());
    }

    #[test]
    fn settings_never_go_into_a_team_vault() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut first,
            mut second,
            mut servers_of,
            general,
            ..
        } = two_devices(&dir);

        let state = settings(r#"{"theme":"dark"}"#, 1, Uuid::new_v4());
        first.set_synced_settings(state.clone());
        servers_of.sync(&mut first);
        servers_of.sync(&mut second);

        assert!(servers_of.0[&first.sync_state().unwrap().vault_id]
            .items
            .contains_key(&SETTINGS_ID));
        assert!(!servers_of.0[&general].items.contains_key(&SETTINGS_ID));
        assert!(!first
            .payload
            .records_in(Some(general))
            .contains_key(&SETTINGS_ID));
        assert_eq!(second.synced_settings(), Some(&state));
    }

    #[test]
    fn a_settings_item_in_a_team_vault_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let TwoDevices {
            mut second,
            mut servers_of,
            general,
            ..
        } = two_devices(&dir);
        let planted = Record::Settings(settings(r#"{"theme":"dark"}"#, i64::MAX, Uuid::new_v4()));
        let team_server = servers_of.0.get_mut(&general).unwrap();
        team_server.latest_rev += 1;
        team_server.items.insert(
            SETTINGS_ID,
            PulledItem {
                id: SETTINGS_ID,
                rev: team_server.latest_rev,
                key_version: 1,
                is_deleted: false,
                blob: planted.seal(&second.item_key(Some(&[7; 32])), SETTINGS_ID),
            },
        );

        servers_of.sync(&mut second);

        assert!(second.synced_settings().is_none());
        assert_eq!(second.vault_of(SETTINGS_ID), None);
        let job = second
            .begin_sync()
            .into_iter()
            .find(|job| job.vault_id == general);
        assert_eq!(job.unwrap().cursor, servers_of.0[&general].latest_rev);
    }
}
