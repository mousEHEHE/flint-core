//! An encrypted copy of the personal records in one file, and taking such a file in.
//!
//! The file: `MAGIC`, SHA-256 of the rest, then a CBOR [`BackupFile`]. The checksum only tells
//! damage from a wrong password; what is trusted is the AEAD, which also covers the header.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::path::Path;

use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::format::{AeadBlob, KdfParams};
use super::{
    crypto, storage, unix_now, AuthMethod, Group, ProxyChoice, ProxyDef, ProxyMode, ProxyRouting,
    ServerEntry, Snippet, SnippetBody, SshKey, Tag, VaultError, VaultManager,
};

pub const BACKUP_EXTENSION: &str = "flint-backup";
/// The file can be copied and guessed at offline, without any limit on tries.
pub const MIN_BACKUP_PASSWORD_CHARS: usize = 10;

const MAGIC: &[u8] = b"flint-backup\n";
const CHECKSUM_LEN: usize = 32;
const BACKUP_VERSION: u32 = 1;
const KEY_PURPOSE: &str = "flint backup file key v1";
/// A parent loop in a hostile file must not hang the import.
const MAX_GROUP_DEPTH: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("this is not a flint backup")]
    NotABackup,
    #[error("this backup was made by a newer version of flint. Update flint to open it")]
    Newer,
    #[error("the backup file is damaged")]
    Damaged,
    #[error("wrong backup password")]
    WrongPassword,
    #[error("the backup password needs at least {MIN_BACKUP_PASSWORD_CHARS} characters")]
    ShortPassword,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// The personal records, in the clear.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Backup {
    pub entries: Vec<ServerEntry>,
    pub keys: Vec<SshKey>,
    pub snippets: Vec<Snippet>,
    groups: Vec<Group>,
    tags: Vec<Tag>,
    pub proxies: Vec<ProxyDef>,
    proxy_routing: ProxyRouting,
}

#[derive(Deserialize)]
struct BackupVersion {
    version: u32,
}

#[derive(Serialize, Deserialize)]
struct BackupFile {
    version: u32,
    kdf_salt: [u8; 32],
    kdf_params: KdfParams,
    records: AeadBlob,
}

impl BackupFile {
    /// Everything but the ciphertext, authenticated with it.
    fn header(&self) -> Vec<u8> {
        let KdfParams {
            m_cost,
            t_cost,
            p_cost,
        } = self.kdf_params;
        let mut header = MAGIC.to_vec();
        header.extend(self.version.to_le_bytes());
        header.extend(self.kdf_salt);
        for cost in [m_cost, t_cost, p_cost] {
            header.extend(cost.to_le_bytes());
        }
        header
    }

    fn key(&self, password: &SecretString) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let password = password.expose_secret().as_bytes();
        let kek = crypto::derive_kek(password, &self.kdf_salt, &self.kdf_params)?;
        Ok(crypto::derive_subkey(&kek, KEY_PURPOSE))
    }

    fn to_bytes(&self) -> Result<Vec<u8>, BackupError> {
        let mut body = Vec::new();
        ciborium::into_writer(self, &mut body).map_err(std::io::Error::other)?;
        Ok([MAGIC, Sha256::digest(&body).as_slice(), &body].concat())
    }
}

/// A backup file that was read and not opened yet.
pub struct SealedBackup(BackupFile);

impl SealedBackup {
    pub fn read(path: &Path) -> Result<Self, BackupError> {
        let mut data = Vec::new();
        let limit = storage::MAX_VAULT_SIZE + 1;
        std::fs::File::open(path)?
            .take(limit)
            .read_to_end(&mut data)?;
        if data.len() as u64 == limit {
            return Err(BackupError::NotABackup);
        }
        Self::parse(&data)
    }

    fn parse(data: &[u8]) -> Result<Self, BackupError> {
        let rest = data.strip_prefix(MAGIC).ok_or(BackupError::NotABackup)?;
        let (checksum, body) = rest
            .split_at_checked(CHECKSUM_LEN)
            .ok_or(BackupError::Damaged)?;
        if Sha256::digest(body).as_slice() != checksum {
            return Err(BackupError::Damaged);
        }
        // On its own first: a newer file may have another layout.
        let BackupVersion { version } =
            ciborium::from_reader(body).map_err(|_| BackupError::Damaged)?;
        if version != BACKUP_VERSION {
            return Err(BackupError::Newer);
        }
        let file: BackupFile = ciborium::from_reader(body).map_err(|_| BackupError::Damaged)?;
        storage::check_kdf_cost(&file.kdf_params).map_err(|_| BackupError::Damaged)?;
        Ok(Self(file))
    }

    /// Runs Argon2id, so call it off the UI thread.
    pub fn open(&self, password: &SecretString) -> Result<Backup, BackupError> {
        let file = &self.0;
        let key = file.key(password)?;
        let records = crypto::open(&key, &file.header(), &file.records)
            .map_err(|_| BackupError::WrongPassword)?;
        let mut backup: Backup =
            ciborium::from_reader(&records[..]).map_err(|_| BackupError::Damaged)?;
        // What a key is comes from the key itself: the file may be someone else's.
        backup.keys.iter_mut().for_each(derive_again);
        Ok(backup)
    }
}

impl Backup {
    fn seal(&self, password: &SecretString, kdf: &KdfParams) -> Result<BackupFile, BackupError> {
        if password.expose_secret().chars().count() < MIN_BACKUP_PASSWORD_CHARS {
            return Err(BackupError::ShortPassword);
        }
        let mut records = Zeroizing::new(Vec::new());
        ciborium::into_writer(self, &mut *records).map_err(std::io::Error::other)?;
        let mut file = BackupFile {
            version: BACKUP_VERSION,
            kdf_salt: crypto::generate_salt(),
            kdf_params: kdf.clone(),
            records: AeadBlob {
                nonce: [0; 24],
                ciphertext: Vec::new(),
            },
        };
        let key = file.key(password)?;
        file.records = crypto::seal(&key, &file.header(), &records);
        Ok(file)
    }

    /// Runs Argon2id and writes the file, so call it off the UI thread.
    pub fn write(
        &self,
        path: &Path,
        password: &SecretString,
        kdf: &KdfParams,
    ) -> Result<(), BackupError> {
        let data = self.seal(password, kdf)?.to_bytes()?;
        // A leftover would keep its own permissions.
        let tmp = storage::tmp_path(path);
        super::remove_file_if_present(&tmp)?;
        let written = storage::write_atomically(path, &data);
        if written.is_err() {
            let _ = super::remove_file_if_present(&tmp);
        }
        Ok(written?)
    }

    /// The folders and tags of a team's hosts are the team's too.
    fn keep_used_folders_and_tags(&mut self) {
        let used_tags: HashSet<Uuid> = self.entries.iter().flat_map(|e| e.tags.clone()).collect();
        self.tags.retain(|tag| used_tags.contains(&tag.id));
        let mut used_groups = HashSet::new();
        for entry in &self.entries {
            let mut cursor = entry.group;
            while let Some(id) = cursor.filter(|id| used_groups.insert(*id)) {
                let group = self.groups.iter().find(|group| group.id == id);
                cursor = group.and_then(|group| group.parent_id);
            }
        }
        self.groups.retain(|group| used_groups.contains(&group.id));
    }

    /// The keys and proxies that no host in the file names and that are not here (`known`) yet.
    pub fn unused_names(&self, known: &BackupIds) -> Vec<&str> {
        let is_new_key =
            |key: &&SshKey| !self.is_key_used(key.id) && !known.keys.contains_key(&key.id);
        let is_new_proxy = |proxy: &&ProxyDef| {
            !self.is_proxy_used(proxy.id) && !known.proxies.contains_key(&proxy.id)
        };
        let keys = self.keys.iter().filter(is_new_key);
        let proxies = self.proxies.iter().filter(is_new_proxy);
        keys.map(|key| key.name.as_str())
            .chain(proxies.map(|proxy| proxy.name.as_str()))
            .collect()
    }

    fn is_key_used(&self, id: Uuid) -> bool {
        self.entries.iter().any(|entry| key_of(entry) == Some(id))
    }

    fn is_proxy_used(&self, id: Uuid) -> bool {
        let named = ProxyChoice::Use(id);
        self.entries.iter().any(|entry| entry.proxy == named)
    }

    /// The host's folder names, outermost first.
    pub fn group_path(&self, entry: &ServerEntry) -> Vec<String> {
        let mut path = Vec::new();
        let mut cursor = entry.group;
        while let Some(group) = cursor.and_then(|id| self.groups.iter().find(|g| g.id == id)) {
            path.push(group.name.clone());
            cursor = group.parent_id;
            if path.len() == MAX_GROUP_DEPTH {
                break;
            }
        }
        path.reverse();
        path
    }

    pub fn tag_names(&self, entry: &ServerEntry) -> Vec<String> {
        let tags = self.tags.iter().filter(|tag| entry.tags.contains(&tag.id));
        tags.map(|tag| tag.name.clone()).collect()
    }
}

fn derive_again(key: &mut SshKey) {
    match super::derive_key_metadata(&key.pem, key.passphrase.as_deref()) {
        Ok(metadata) => {
            key.fingerprint = metadata.fingerprint;
            key.key_type = metadata.key_type;
            key.public_key = metadata.public_key;
        }
        // It could not be read where the file was made either; it is kept as it is.
        Err(e) => {
            tracing::warn!(id = %key.id, ?e, "a key in the backup cannot be read");
            key.public_key.clear();
        }
    }
}

fn key_of(entry: &ServerEntry) -> Option<Uuid> {
    match entry.auth {
        AuthMethod::PrivateKey { key_id } => Some(key_id),
        _ => None,
    }
}

/// Ids of the file and the ids their records have here.
#[derive(Default)]
pub struct BackupIds {
    pub hosts: HashMap<Uuid, Uuid>,
    pub keys: HashMap<Uuid, Uuid>,
    pub snippets: HashMap<Uuid, Uuid>,
    pub proxies: HashMap<Uuid, Uuid>,
}

/// What to take from a backup. The keys and proxies the hosts use come with them.
#[derive(Default)]
pub struct BackupChoice {
    pub hosts: HashSet<Uuid>,
    pub snippets: HashSet<Uuid>,
    /// Also what `Backup::unused_names` lists, and the proxy rule if none is set here.
    pub has_unused: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupCounts {
    pub hosts: usize,
    pub snippets: usize,
    pub keys: usize,
    pub proxies: usize,
    /// Hosts whose key the file does not hold: they sign in with the agent now.
    pub keys_missing: usize,
    /// Jump hosts neither in the file nor here: those hosts connect directly.
    pub jumps_lost: usize,
    /// Forwards that started by themselves and no longer do.
    pub autostarts_off: usize,
    /// Hosts that forwarded the agent and no longer do.
    pub agents_off: usize,
    /// Hosts that showed their windows here and no longer do.
    pub x11_off: usize,
    /// Hosts whose startup snippet was not taken along.
    pub startups_lost: usize,
}

impl VaultManager {
    /// The personal records. A team's are left out, also after signing out.
    pub fn backup(&self) -> Backup {
        let payload = &self.payload;
        let is_own = |id: Uuid| !self.is_team_record(id);
        let mut backup = Backup {
            entries: own(&payload.entries, |entry| is_own(entry.id)),
            keys: own(&payload.keys, |key| is_own(key.id)),
            snippets: own(&payload.snippets, |snippet| is_own(snippet.id)),
            groups: payload.groups.clone(),
            tags: payload.tags.clone(),
            proxies: payload.proxies.clone(),
            proxy_routing: payload.proxy_routing.clone(),
        };
        backup.keep_used_folders_and_tags();
        backup
    }

    /// The hosts, keys and snippets `backup` leaves out.
    pub fn team_record_count(&self) -> usize {
        let payload = &self.payload;
        let entries = payload.entries.iter().map(|entry| entry.id);
        let keys = payload.keys.iter().map(|key| key.id);
        let snippets = payload.snippets.iter().map(|snippet| snippet.id);
        let ids = entries.chain(keys).chain(snippets);
        ids.filter(|id| self.is_team_record(*id)).count()
    }

    /// The records of `backup` that this vault has too: the same address and user, the same key,
    /// the same snippet name and text, the same proxy.
    pub fn already_here(&self, backup: &Backup) -> BackupIds {
        let payload = &self.payload;
        BackupIds {
            hosts: matches(&backup.entries, &payload.entries, |e| e.id, is_same_login),
            keys: matches(&backup.keys, &payload.keys, |k| k.id, is_same_key),
            snippets: matches(
                &backup.snippets,
                &payload.snippets,
                |s| s.id,
                is_same_snippet,
            ),
            proxies: matches(&backup.proxies, &payload.proxies, |p| p.id, is_same_proxy),
        }
    }

    /// Whether the file has a proxy rule and this vault has none.
    pub fn would_take_proxy_rule(&self, backup: &Backup) -> bool {
        self.payload.proxy_routing.default_proxy.is_none()
            && backup.proxy_routing.default_proxy.is_some()
    }

    /// Add the chosen records under new ids. After a failed save they are in the open vault all
    /// the same, so the counts stand either way.
    pub fn import_backup(
        &mut self,
        backup: &Backup,
        choice: &BackupChoice,
    ) -> (BackupCounts, Result<(), VaultError>) {
        let mut ids = self.already_here(backup);
        let mut counts = BackupCounts::default();
        let saved = self.batch(|vault| {
            vault.add_backup_proxies(backup, choice, &mut ids, &mut counts);
            vault.add_backup_keys(backup, choice, &mut ids, &mut counts);
            vault.add_backup_snippets(backup, choice, &mut ids, &mut counts);
            vault.add_backup_hosts(backup, choice, &mut ids, &mut counts);
        });
        (counts, saved)
    }

    fn add_backup_proxies(
        &mut self,
        backup: &Backup,
        choice: &BackupChoice,
        ids: &mut BackupIds,
        counts: &mut BackupCounts,
    ) {
        let takes_rule = choice.has_unused && self.would_take_proxy_rule(backup);
        for proxy in &backup.proxies {
            let is_in_rule = takes_rule && backup.proxy_routing.default_proxy == Some(proxy.id);
            let is_wanted = is_in_rule
                || choice.wants(backup, |entry| entry.proxy == ProxyChoice::Use(proxy.id))
                || (choice.has_unused && !backup.is_proxy_used(proxy.id));
            if !is_wanted || ids.proxies.contains_key(&proxy.id) {
                continue;
            }
            let id = Uuid::new_v4();
            ids.proxies.insert(proxy.id, id);
            self.payload.proxies.push(ProxyDef {
                id,
                ..proxy.clone()
            });
            counts.proxies += 1;
        }
    }

    fn add_backup_keys(
        &mut self,
        backup: &Backup,
        choice: &BackupChoice,
        ids: &mut BackupIds,
        counts: &mut BackupCounts,
    ) {
        for key in &backup.keys {
            let is_wanted = choice.wants(backup, |entry| key_of(entry) == Some(key.id))
                || (choice.has_unused && !backup.is_key_used(key.id));
            if !is_wanted || ids.keys.contains_key(&key.id) {
                continue;
            }
            let id = Uuid::new_v4();
            ids.keys.insert(key.id, id);
            self.payload.keys.push(SshKey {
                id,
                updated_at: unix_now() as i64,
                ..key.clone()
            });
            counts.keys += 1;
        }
    }

    fn add_backup_snippets(
        &mut self,
        backup: &Backup,
        choice: &BackupChoice,
        ids: &mut BackupIds,
        counts: &mut BackupCounts,
    ) {
        for snippet in &backup.snippets {
            if !choice.snippets.contains(&snippet.id) {
                continue;
            }
            let id = Uuid::new_v4();
            ids.snippets.insert(snippet.id, id);
            self.payload.snippets.push(Snippet {
                id,
                updated_at: unix_now() as i64,
                // They name hosts by their old ids.
                usages: Vec::new(),
                ..snippet.clone()
            });
            counts.snippets += 1;
        }
    }

    fn add_backup_hosts(
        &mut self,
        backup: &Backup,
        choice: &BackupChoice,
        ids: &mut BackupIds,
        counts: &mut BackupCounts,
    ) {
        let hosts_here: Vec<Uuid> = self.payload.entries.iter().map(|entry| entry.id).collect();
        let mut added = Vec::new();
        for entry in &backup.entries {
            if !choice.hosts.contains(&entry.id) {
                continue;
            }
            let new = self.backup_host(backup, entry, ids, counts);
            ids.hosts.insert(entry.id, new.id);
            added.push((new.id, entry.jump_host));
            self.payload.entries.push(new);
            counts.hosts += 1;
        }
        // Once every host is in: a jump host may stand further down the file.
        for (id, jump_host) in added {
            let Some(jump_host) = jump_host else { continue };
            let jump_host = ids.hosts.get(&jump_host).copied();
            if jump_host.is_none() || self.set_entry_jump_host(id, jump_host).is_err() {
                counts.jumps_lost += 1;
            }
        }
        if choice.has_unused && self.would_take_proxy_rule(backup) {
            self.payload.proxy_routing = mapped_rule(&backup.proxy_routing, ids, hosts_here);
        }
    }

    /// `entry` with new ids and every reference mapped, except the jump host.
    fn backup_host(
        &mut self,
        backup: &Backup,
        entry: &ServerEntry,
        ids: &BackupIds,
        counts: &mut BackupCounts,
    ) -> ServerEntry {
        let mut new = ServerEntry {
            id: Uuid::new_v4(),
            jump_host: None,
            group: self.backup_group(&backup.group_path(entry)),
            tags: backup
                .tag_names(entry)
                .iter()
                .filter_map(|name| self.find_or_create_tag(name).ok())
                .collect(),
            updated_at: unix_now() as i64,
            ..entry.clone()
        };
        if let AuthMethod::PrivateKey { key_id } = entry.auth {
            new.auth = match ids.keys.get(&key_id) {
                Some(key_id) => AuthMethod::PrivateKey { key_id: *key_id },
                None => {
                    counts.keys_missing += 1;
                    AuthMethod::Agent
                }
            };
        }
        if let ProxyChoice::Use(id) = entry.proxy {
            let proxy = ids.proxies.get(&id).copied();
            new.proxy = proxy.map_or(ProxyChoice::Default, ProxyChoice::Use);
        }
        let mut own_snippets = HashMap::new();
        for snippet in &mut new.snippets {
            let old = std::mem::replace(&mut snippet.id, Uuid::new_v4());
            own_snippets.insert(old, snippet.id);
        }
        new.startup_snippet = entry
            .startup_snippet
            .and_then(|id| own_snippets.get(&id).or(ids.snippets.get(&id)).copied());
        let has_lost_startup = entry.startup_snippet.is_some() && new.startup_snippet.is_none();
        counts.startups_lost += usize::from(has_lost_startup);
        // The host could sign with this computer's keys or watch its X11 windows, and the import
        // list does not show it.
        counts.agents_off += usize::from(std::mem::take(&mut new.forward_agent));
        counts.x11_off += usize::from(std::mem::take(&mut new.forward_x11));
        for forward in &mut new.forwards {
            forward.id = Uuid::new_v4();
            // Nothing an import brings opens a port on this computer before the user says so.
            counts.autostarts_off += usize::from(std::mem::take(&mut forward.auto_start));
        }
        new
    }

    fn backup_group(&mut self, path: &[String]) -> Option<Uuid> {
        let mut group = None;
        for name in path {
            group = Some(self.find_or_create_group(name, group).ok()?);
        }
        group
    }
}

impl BackupChoice {
    fn wants(&self, backup: &Backup, uses: impl Fn(&ServerEntry) -> bool) -> bool {
        let mut hosts = backup.entries.iter();
        hosts.any(|entry| self.hosts.contains(&entry.id) && uses(entry))
    }
}

/// The rule of the file for the hosts it brought. The hosts that were here keep their way out.
fn mapped_rule(rule: &ProxyRouting, ids: &BackupIds, hosts_here: Vec<Uuid>) -> ProxyRouting {
    let Some(default_proxy) = rule.default_proxy.and_then(|id| ids.proxies.get(&id)) else {
        return ProxyRouting::default();
    };
    let named = rule.server_set.iter().filter_map(|id| ids.hosts.get(id));
    let named = named.filter(|id| !hosts_here.contains(id)).copied();
    let server_set = match rule.mode {
        ProxyMode::OnlySelected => named.collect(),
        ProxyMode::AllExcept => named.chain(hosts_here.iter().copied()).collect(),
    };
    ProxyRouting {
        default_proxy: Some(*default_proxy),
        mode: rule.mode,
        server_set,
    }
}

fn own<T: Clone>(records: &[T], is_own: impl Fn(&T) -> bool) -> Vec<T> {
    records
        .iter()
        .filter(|record| is_own(record))
        .cloned()
        .collect()
}

/// File id to the id of the first record here that is the same.
fn matches<T>(
    theirs: &[T],
    here: &[T],
    id: impl Fn(&T) -> Uuid,
    is_same: impl Fn(&T, &T) -> bool,
) -> HashMap<Uuid, Uuid> {
    theirs
        .iter()
        .filter_map(|record| {
            let known = here.iter().find(|known| is_same(record, known))?;
            Some((id(record), id(known)))
        })
        .collect()
}

fn is_same_login(a: &ServerEntry, b: &ServerEntry) -> bool {
    a.host.eq_ignore_ascii_case(&b.host) && a.port == b.port && a.username == b.username
}

/// `public_key` is always derived here; it is empty for a key that cannot be read.
fn is_same_key(a: &SshKey, b: &SshKey) -> bool {
    a.pem == b.pem || (!a.public_key.is_empty() && a.public_key == b.public_key)
}

fn is_same_snippet(a: &Snippet, b: &Snippet) -> bool {
    let SnippetBody::Script { content: a_text } = &a.body;
    let SnippetBody::Script { content: b_text } = &b.body;
    a.name == b.name && a_text == b_text
}

fn is_same_proxy(a: &ProxyDef, b: &ProxyDef) -> bool {
    let login = |proxy: &ProxyDef| {
        let auth = proxy.auth.as_ref();
        auth.map(|auth| (auth.username.clone(), auth.password.clone()))
    };
    (a.kind, a.port, &a.name) == (b.kind, b.port, &b.name)
        && a.host.eq_ignore_ascii_case(&b.host)
        && login(a) == login(b)
}

#[cfg(test)]
mod tests;
