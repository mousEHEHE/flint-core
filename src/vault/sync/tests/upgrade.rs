//! A vault last used by flint 0.2.8 (commit 832c2d9), which knew no colour, code secret or tmux.
//! The two fixtures were written by that build: its vault file, and the server as it left it.

use super::*;
use crate::vault::format::{HostSnippet, PortForward, ProxyChoice};

/// `ServerEntry` as 0.2.8 has it.
#[derive(Serialize)]
struct OldServerEntry {
    id: Uuid,
    label: String,
    host: String,
    port: u16,
    username: String,
    auth: AuthMethod,
    notes: Option<String>,
    os: Option<String>,
    last_opened_at: Option<i64>,
    host_key_fingerprint: Option<String>,
    last_remote_dir: Option<String>,
    last_local_dir: Option<String>,
    group: Option<Uuid>,
    tags: Vec<Uuid>,
    proxy: ProxyChoice,
    jump_host: Option<Uuid>,
    forwards: Vec<PortForward>,
    startup_snippet: Option<Uuid>,
    snippets: Vec<HostSnippet>,
    forward_agent: bool,
    proxy_command: Option<String>,
    created_at: i64,
    updated_at: i64,
}

#[derive(Serialize)]
enum OldRecord {
    Entry(OldServerEntry),
}

fn old_shape(entry: ServerEntry) -> OldRecord {
    OldRecord::Entry(OldServerEntry {
        id: entry.id,
        label: entry.label,
        host: entry.host,
        port: entry.port,
        username: entry.username,
        auth: entry.auth,
        notes: entry.notes,
        os: entry.os,
        last_opened_at: entry.last_opened_at,
        host_key_fingerprint: entry.host_key_fingerprint,
        last_remote_dir: entry.last_remote_dir,
        last_local_dir: entry.last_local_dir,
        group: entry.group,
        tags: entry.tags,
        proxy: entry.proxy,
        jump_host: entry.jump_host,
        forwards: entry.forwards,
        startup_snippet: entry.startup_snippet,
        snippets: entry.snippets,
        forward_agent: entry.forward_agent,
        proxy_command: entry.proxy_command,
        created_at: entry.created_at,
        updated_at: entry.updated_at,
    })
}

fn old_hash(entry: ServerEntry) -> [u8; 32] {
    let mut cbor = Vec::new();
    ciborium::into_writer(&old_shape(entry), &mut cbor).unwrap();
    Sha256::digest(cbor).into()
}

#[test]
fn a_host_without_the_new_fields_keeps_the_hash_an_older_build_gave_it() {
    let mut full = team_host_with_local_options();
    full.notes = Some("notes".into());
    full.tags = vec![Uuid::from_u128(1)];
    full.startup_snippet = Some(Uuid::from_u128(2));
    for entry in [host("web"), full] {
        let hash = Record::Entry(entry.clone()).hash();
        assert_eq!(hash, old_hash(entry.clone()));

        let colored = ServerEntry {
            color: Some(3),
            totp: Some("SECRET".into()),
            is_tmux: true,
            ..entry
        };
        let record = Record::Entry(colored);
        assert_ne!(record.hash(), hash);
        assert_eq!(record.as_first_format().hash(), hash);
    }
}

#[test]
fn the_code_secret_is_not_in_the_debug_text() {
    let entry = ServerEntry {
        totp: Some("JBSWY3DPEHPK3PXP".into()),
        ..host("web")
    };
    assert!(!format!("{entry:?}").contains("JBSWY3DPEHPK3PXP"));
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

const WEB: u128 = 1;
/// Its detected system is a local change not sent yet.
const DB: u128 = 2;
/// Deleted here, not sent yet.
const GONE: u128 = 3;
const PLAIN: u128 = 4;
/// Edited and sent by 0.2.8 after it got its colour.
const API: u128 = 5;
const SHARED: u128 = 6;
const TEAM_VAULT: u128 = 101;

/// The vault file of 0.2.8 opened by this build, and the server it had synced with.
fn updated_vault(dir: &tempfile::TempDir) -> (VaultManager, FakeServers) {
    let path = dir.path().join("vault.bin");
    std::fs::write(&path, include_bytes!("vault-0.2.8.bin")).unwrap();
    (unlock(&path), old_server())
}

fn unlock(path: &Path) -> VaultManager {
    VaultManager::unlock_with_password(path, &SecretString::new("pw".into())).unwrap()
}

fn old_server() -> FakeServers {
    let items: Vec<(Uuid, Uuid, u64, bool, Vec<u8>)> =
        ciborium::from_reader(&include_bytes!("server-0.2.8.cbor")[..]).unwrap();
    let mut servers = FakeServers::default();
    for (vault_id, id, rev, is_deleted, blob) in items {
        let server = servers.0.entry(vault_id).or_default();
        server.latest_rev = server.latest_rev.max(rev);
        let key_version = 1;
        let item = PulledItem {
            id,
            rev,
            key_version,
            is_deleted,
            blob,
        };
        server.items.insert(id, item);
    }
    servers
}

fn colors(vault: &VaultManager) -> Vec<(u128, Option<u8>)> {
    let mut colors: Vec<_> = vault
        .payload
        .entries
        .iter()
        .map(|entry| (entry.id.as_u128(), entry.color))
        .collect();
    colors.sort();
    colors
}

fn sent(vault: &VaultManager) -> Vec<(Uuid, bool)> {
    let jobs = vault.begin_sync();
    let changes = jobs.iter().flat_map(|job| &job.changes);
    changes
        .map(|change| (change.id, change.is_deleted))
        .collect()
}

const READ_AGAIN: [(u128, Option<u8>); 5] = [
    (WEB, Some(1)),
    (DB, Some(2)),
    (PLAIN, None),
    // 0.2.8 sent this host without its colour: that is gone for everyone.
    (API, None),
    (SHARED, Some(6)),
];

#[test]
fn an_updated_device_reads_everything_again_and_loses_no_unsent_change() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, mut servers) = updated_vault(&dir);
    assert_eq!(
        labels(&vault),
        ["api edited", "db", "plain", "shared", "web"]
    );

    // The whole of every vault, and nothing sent before it was read: the server would take a
    // host without its colour.
    let jobs = vault.begin_sync();
    assert_eq!(jobs.len(), 2);
    assert!(jobs.iter().all(|job| job.cursor == 0));
    assert_eq!(sent(&vault), []);

    let answers = servers.answers(&vault);
    assert_eq!(
        vault.finish_round(answers).unwrap(),
        3,
        "web, db and shared"
    );
    assert_eq!(colors(&vault), READ_AGAIN);
    let web = vault.get_entry(id(WEB)).unwrap();
    assert_eq!(web.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert!(web.is_tmux);
    // The unsent change is there with what the old build had dropped, the deleted host is not.
    let db = vault.get_entry(id(DB)).unwrap();
    assert_eq!(db.os.as_deref(), Some("Debian 12"));
    assert_eq!(db.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert!(vault.get_entry(id(GONE)).is_err());
    // A team's code secret is never taken in.
    let shared = vault.get_entry(id(SHARED)).unwrap();
    assert_eq!((shared.totp, shared.is_tmux), (None, true));

    // Only what was waiting before goes out.
    assert_eq!(sent(&vault), [(id(DB), false), (id(GONE), true)]);
    assert!(vault.begin_sync().iter().all(|job| job.cursor > 0));
    servers.sync(&mut vault);
    assert!(!vault.has_unsynced_changes());
    assert_eq!(colors(&vault), READ_AGAIN);

    // Another updated device agrees, and gets the change.
    let mut second = second_device(&dir, &vault);
    join_team(&mut second, id(100), &[(id(TEAM_VAULT), None)]);
    servers.sync(&mut second);
    assert_eq!(colors(&second), READ_AGAIN);
    assert_eq!(second.get_entry(id(DB)).unwrap().os, db.os);
    assert!(!second.has_unsynced_changes());
}

#[test]
fn an_interrupted_second_read_starts_again_and_a_finished_one_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, mut servers) = updated_vault(&dir);
    // The personal vault is answered, the team vault is not.
    let mut answers = servers.answers(&vault);
    answers.truncate(1);
    vault.finish_round(answers).unwrap();
    let path = vault.path.clone();
    vault.lock();

    let mut vault = unlock(&path);
    let cursors: Vec<u64> = vault.begin_sync().iter().map(|job| job.cursor).collect();
    assert!(cursors[0] > 0);
    assert_eq!(cursors[1], 0);
    assert_eq!(vault.get_entry(id(SHARED)).unwrap().color, None);
    servers.sync(&mut vault);
    servers.sync(&mut vault);
    assert_eq!(colors(&vault), READ_AGAIN);
    assert!(!vault.has_unsynced_changes());

    let path = vault.path.clone();
    vault.lock();
    let vault = unlock(&path);
    assert!(vault.begin_sync().iter().all(|job| job.cursor > 0));
}

#[test]
fn a_new_team_key_during_the_second_read_changes_nothing_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, mut servers) = updated_vault(&dir);
    vault.payload.remove_record(id(SHARED));
    // Every item under a new revision, with the content this device has seen.
    for server in servers.0.values_mut() {
        server.rotate();
    }

    servers.sync(&mut vault);
    assert_eq!(
        colors(&vault),
        READ_AGAIN[..4],
        "deleted hosts stay deleted"
    );
    assert_eq!(
        sent(&vault),
        [(id(DB), false), (id(GONE), true), (id(SHARED), true)]
    );
    servers.sync(&mut vault);
    assert!(!vault.has_unsynced_changes());
}

#[test]
fn a_later_edit_elsewhere_is_settled_as_ever_during_the_second_read() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, mut servers) = updated_vault(&dir);
    let mut second = second_device(&dir, &vault);
    join_team(&mut second, id(100), &[(id(TEAM_VAULT), None)]);
    servers.sync(&mut second);
    for (n, updated_at) in [(WEB, 7), (DB, 7)] {
        let entry = second.get_entry(id(n)).unwrap();
        let label = format!("{} elsewhere", entry.label);
        let edited = ServerEntry {
            label,
            updated_at,
            ..entry
        };
        second.update_entry(edited).unwrap();
    }
    servers.sync(&mut second);
    // Later than the edit of the other device, and made without having seen the colour.
    let db = vault.get_entry(id(DB)).unwrap();
    let edited = ServerEntry {
        label: "db here".into(),
        updated_at: 9,
        ..db
    };
    vault.update_entry(edited).unwrap();

    servers.sync(&mut vault);
    servers.sync(&mut vault);
    servers.sync(&mut second);
    for vault in [&vault, &second] {
        let expected = ["api edited", "db here", "plain", "shared", "web elsewhere"];
        assert_eq!(labels(vault), expected);
        assert_eq!(colors(vault), READ_AGAIN);
        assert!(!vault.has_unsynced_changes());
    }
}

#[test]
fn a_code_secret_never_reaches_a_team() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = synced_vault(&dir, "first.bin");
    let (team, general) = (Uuid::new_v4(), Uuid::new_v4());
    join_team(&mut vault, team, &[(general, None)]);
    let web = ServerEntry {
        totp: Some("SECRET".into()),
        color: Some(2),
        is_tmux: true,
        ..host("web")
    };
    vault.add_entry(web.clone()).unwrap();
    assert!(vault.get_entry(web.id).unwrap().totp.is_some());

    vault.share_entry(web.id, general).unwrap();
    let shared = vault.get_entry(web.id).unwrap();
    assert_eq!(shared.totp, None);
    assert_eq!((shared.color, shared.is_tmux), (Some(2), true));

    // The form was open while the host became shared.
    vault.update_entry(web.clone()).unwrap();
    assert_eq!(vault.get_entry(web.id).unwrap().totp, None);
    // The same for a team host edited while signed out, which goes back to the team later.
    vault.sign_out().unwrap();
    vault.update_entry(web.clone()).unwrap();
    assert_eq!(vault.get_entry(web.id).unwrap().totp, None);

    // Written by a member with another app: a new key for the vault does not pass it on.
    let (old_key, new_key) = ([1; 32], [2; 32]);
    let blob =
        Record::Entry(web.clone()).seal(&crypto::derive_subkey(&old_key, ITEM_KEY_PURPOSE), web.id);
    let (blob, _) = reseal_item(&old_key, &new_key, web.id, &blob, false);
    let new_item_key = crypto::derive_subkey(&new_key, ITEM_KEY_PURPOSE);
    match Record::open(&new_item_key, web.id, &blob) {
        Some(Record::Entry(entry)) => assert_eq!((entry.totp, entry.color), (None, Some(2))),
        _ => panic!("the host did not survive the new key"),
    }
}
