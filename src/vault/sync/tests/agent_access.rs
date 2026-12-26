use std::path::Path;

use super::*;
use crate::vault::AgentPermission::{self, Allow, Ask, Off};

fn vault_with(dir: &tempfile::TempDir, entries: &[&ServerEntry]) -> VaultManager {
    let mut vault = synced_vault(dir, "first.bin");
    for entry in entries {
        vault.add_entry((*entry).clone()).unwrap();
    }
    vault
}

fn reopened(dir: &tempfile::TempDir) -> VaultManager {
    let path = dir.path().join("first.bin");
    VaultManager::unlock_with_password(&path, &SecretString::new("pw".into())).unwrap()
}

fn cbor(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

fn has_text(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|at| at == text.as_bytes())
}

#[test]
fn the_switch_and_the_permissions_are_kept_in_the_vault() {
    let dir = tempfile::tempdir().unwrap();
    let (web, db) = (host("web"), host("db"));
    let mut vault = vault_with(&dir, &[&web, &db]);
    assert!(!vault.is_agent_access_on());
    assert_eq!(vault.agent_permission(web.id), Off);
    vault.set_agent_access_on(true).unwrap();
    vault.set_agent_permission(web.id, Allow).unwrap();
    vault.set_agent_permission(db.id, Ask).unwrap();

    let mut vault = reopened(&dir);
    assert!(vault.is_agent_access_on());
    assert_eq!(vault.agent_permission(web.id), Allow);
    assert_eq!(vault.agent_permission(db.id), Ask);
    vault.set_agent_permission(web.id, Off).unwrap();
    assert_eq!(reopened(&dir).agent_permission(web.id), Off);
}

#[test]
fn an_old_vault_opens_with_everything_off() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("first.bin");
    std::fs::write(&path, include_bytes!("vault-0.2.8.bin")).unwrap();
    let vault = reopened(&dir);
    assert!(!vault.payload.entries.is_empty());
    assert!(!vault.is_agent_access_on());
    for entry in &vault.payload.entries {
        assert_eq!(vault.agent_permission(entry.id), Off);
    }
}

#[test]
fn a_team_host_is_never_allowed_and_stays_at_ask_when_it_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let web = host("web");
    let mut vault = vault_with(&dir, &[&web]);
    let (team, general) = (Uuid::new_v4(), Uuid::new_v4());
    join_team(&mut vault, team, &[(general, None)]);
    vault.set_agent_permission(web.id, Allow).unwrap();

    vault.share_entry(web.id, general).unwrap();
    assert_eq!(vault.agent_permission(web.id), Ask);
    vault.set_agent_permission(web.id, Allow).unwrap();
    assert_eq!(vault.agent_permission(web.id), Ask);
    // Whatever is in the file, the answer is the same.
    let stored = &mut vault.payload.agent_access;
    *stored = ciborium::from_reader(&cbor(&stored_allow(web.id))[..]).unwrap();
    assert_eq!(vault.agent_permission(web.id), Ask);

    vault.save().unwrap();

    vault.unshare_entry(web.id).unwrap();
    assert_eq!(vault.agent_permission(web.id), Ask);
}

#[derive(Serialize)]
struct Stored {
    is_on: bool,
    hosts: BTreeMap<Uuid, AgentPermission>,
}

fn stored_allow(id: Uuid) -> Stored {
    Stored {
        is_on: true,
        hosts: BTreeMap::from([(id, Allow)]),
    }
}

#[test]
fn a_deleted_host_comes_back_as_off_and_an_unknown_one_is_off() {
    let dir = tempfile::tempdir().unwrap();
    let web = host("web");
    let mut vault = vault_with(&dir, &[&web]);
    vault.set_agent_permission(web.id, Allow).unwrap();
    vault.delete_entry(web.id).unwrap();
    assert_eq!(vault.agent_permission(web.id), Off);
    let item = vault.trash()[0].id;
    vault.restore_from_trash(item).unwrap();
    assert!(vault.get_entry(web.id).is_ok());
    assert_eq!(vault.agent_permission(web.id), Off);

    let unknown = Uuid::new_v4();
    vault.set_agent_permission(unknown, Allow).unwrap();
    assert_eq!(vault.agent_permission(unknown), Off);
}

#[test]
fn a_change_that_cannot_be_saved_is_not_made() {
    let dir = tempfile::tempdir().unwrap();
    let web = host("web");
    let mut vault = vault_with(&dir, &[&web]);
    vault.set_agent_permission(web.id, Ask).unwrap();
    vault.path = dir.path().join("no such folder").join("vault.bin");
    std::fs::write(dir.path().join("no such folder"), b"a file").unwrap();
    assert!(vault.set_agent_permission(web.id, Allow).is_err());
    assert!(vault.set_agent_access_on(true).is_err());
    assert_eq!(vault.agent_permission(web.id), Ask);
    assert!(!vault.is_agent_access_on());
}

#[test]
fn no_other_device_gets_the_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let web = host("web");
    let mut first = vault_with(&dir, &[&web]);
    let mut second = second_device(&dir, &first);
    let mut server = FakeServer::default();
    server.sync(&mut first);
    server.sync(&mut second);
    let sent = server.latest_rev;

    first.set_agent_access_on(true).unwrap();
    first.set_agent_permission(web.id, Allow).unwrap();
    assert!(!first.has_unsynced_changes());
    assert!(first.begin_sync().iter().all(|job| job.changes.is_empty()));
    server.sync(&mut first);
    server.sync(&mut second);
    assert_eq!(server.latest_rev, sent);
    assert!(!second.is_agent_access_on());
    assert_eq!(second.agent_permission(web.id), Off);

    // An edit of the host is sent, and does not carry them either.
    relabel(&mut first, web.id, "web 2");
    server.sync(&mut first);
    server.sync(&mut second);
    assert_eq!(second.get_entry(web.id).unwrap().label, "web 2");
    assert_eq!(second.agent_permission(web.id), Off);
    assert_eq!(first.agent_permission(web.id), Allow);
}

fn relabel(vault: &mut VaultManager, id: Uuid, label: &str) {
    let entry = vault.get_entry(id).unwrap();
    let edited = ServerEntry {
        label: label.into(),
        updated_at: entry.updated_at + 5,
        ..entry.clone()
    };
    vault.update_entry(edited).unwrap();
}

#[test]
fn a_backup_holds_no_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let web = host("web");
    let mut vault = vault_with(&dir, &[&web]);
    vault.set_agent_access_on(true).unwrap();
    vault.set_agent_permission(web.id, Allow).unwrap();
    // The names are what the search below looks for.
    let payload = cbor(&vault.payload);
    assert!(has_text(&payload, "agent_access") && has_text(&payload, "Allow"));

    let backup = cbor(&vault.backup());
    assert!(has_text(&backup, "web.example.com"));
    assert!(!has_text(&backup, "agent_access") && !has_text(&backup, "Allow"));

    let path: &Path = &dir.path().join("second.bin");
    let password = SecretString::new("pw".into());
    let (mut other, _) = VaultManager::create_with_params(path, &password, fast_kdf()).unwrap();
    let choice = crate::vault::backup::BackupChoice {
        hosts: [web.id].into(),
        snippets: Default::default(),
        has_unused: true,
    };
    other.import_backup(&vault.backup(), &choice).1.unwrap();
    assert!(!other.is_agent_access_on());
    assert_eq!(other.payload.entries.len(), 1);
    assert_eq!(other.agent_permission(other.payload.entries[0].id), Off);
}
