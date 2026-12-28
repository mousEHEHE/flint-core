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
        assert_eq!(record.as_format(0).hash(), hash);
    }
}

/// Made by a build of format 1 from this same host.
const HASH_OF_FORMAT_1: &str = "f511a8b9fe053a9d7f12e47fef70a6827299c709875da74b0ace3eb1007520d1";

#[test]
fn a_host_without_the_old_server_option_keeps_the_hash_0_3_1_gave_it() {
    let entry = ServerEntry {
        id: id(1),
        color: Some(3),
        totp: Some("SECRET".into()),
        is_tmux: true,
        had_extras: true,
        ..host("web")
    };
    let hash = Record::Entry(entry.clone()).hash();
    let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, HASH_OF_FORMAT_1);

    let old_server = Record::Entry(ServerEntry {
        is_legacy: true,
        text_encoding: Some("KOI8-R".into()),
        forward_x11: true,
        had_legacy: true,
        ..entry
    });
    assert_ne!(old_server.hash(), hash);
    assert_eq!(old_server.as_format(1).hash(), hash);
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

/// What a build of `format` keeps of a vault it has synced: the same hosts without the fields that
/// came later. 0.2.8 is format 0, 0.3.1 is format 1.
fn as_older_build(vault: &mut VaultManager, format: u32) {
    let state = vault.payload.sync.as_mut().unwrap();
    for entry in &mut vault.payload.entries {
        let vault_id = state.shared.get(&entry.id).copied();
        let ledger = state.ledger_mut(vault_id.unwrap_or_default()).unwrap();
        let known = ledger.items.get_mut(&entry.id).unwrap();
        let record = Record::Entry(entry.clone());
        let is_edited = known.hash != record.hash();
        let Record::Entry(old) = record.as_format(format) else {
            unreachable!()
        };
        *entry = old;
        if !is_edited {
            known.hash = Record::Entry(entry.clone()).hash();
        }
    }
}

fn rename(vault: &mut VaultManager, n: u128, label: &str, updated_at: i64) {
    let mut entry = vault.get_entry(id(n)).unwrap();
    entry.label = label.into();
    entry.updated_at = updated_at;
    vault.update_entry(entry).unwrap();
}

/// Sync the devices in turn until nobody has anything to send, the last one as 0.2.8.
fn settle<const N: usize>(servers: &mut FakeServers, vaults: [&mut VaultManager; N]) {
    settle_with(servers, 0, vaults);
}

fn settle_with<const N: usize>(
    servers: &mut FakeServers,
    last_format: u32,
    mut vaults: [&mut VaultManager; N],
) {
    for _ in 0..4 {
        for (at, vault) in vaults.iter_mut().enumerate() {
            servers.sync(vault);
            if at == N - 1 {
                as_older_build(vault, last_format);
            }
        }
    }
    let revs = |servers: &FakeServers| -> Vec<u64> {
        servers.0.values().map(|server| server.latest_rev).collect()
    };
    let before = revs(servers);
    for vault in &mut vaults {
        assert_eq!(sent(vault), []);
        servers.sync(vault);
    }
    assert_eq!(revs(servers), before);
}

fn extras(vault: &VaultManager, n: u128) -> (Option<u8>, Option<String>, bool) {
    let entry = vault.get_entry(id(n)).unwrap();
    (entry.color, entry.totp, entry.is_tmux)
}

#[test]
fn an_edit_by_an_older_build_takes_no_new_field_from_a_host() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut servers) = updated_vault(&dir);
    let mut old = second_device(&dir, &first);
    let mut third = synced_vault(&dir, "third.bin");
    *third.dek = *first.dek;
    for vault in [&mut old, &mut third] {
        join_team(vault, id(100), &[(id(TEAM_VAULT), None)]);
    }
    settle(&mut servers, [&mut first, &mut third, &mut old]);
    let before = [WEB, SHARED].map(|n| extras(&first, n));
    assert!(before[0].1.is_some());
    assert_eq!(before[1], (Some(6), None, true));

    rename(&mut old, WEB, "web by 0.2.8", 20);
    rename(&mut old, SHARED, "shared by 0.2.8", 20);
    servers.sync(&mut old);
    settle(&mut servers, [&mut first, &mut third, &mut old]);
    let mut fresh = synced_vault(&dir, "fresh.bin");
    *fresh.dek = *first.dek;
    join_team(&mut fresh, id(100), &[(id(TEAM_VAULT), None)]);
    servers.sync(&mut fresh);
    for vault in [&first, &third, &fresh] {
        assert_eq!([WEB, SHARED].map(|n| extras(vault, n)), before);
        assert_eq!(vault.get_entry(id(WEB)).unwrap().label, "web by 0.2.8");
    }

    // Cleared by a build that knows them: that stays, also after the older one.
    let cleared = ServerEntry {
        color: None,
        totp: None,
        is_tmux: false,
        updated_at: 21,
        ..first.get_entry(id(WEB)).unwrap()
    };
    first.update_entry(cleared).unwrap();
    settle(&mut servers, [&mut first, &mut third, &mut old]);
    assert_eq!(extras(&third, WEB), (None, None, false));
    rename(&mut old, WEB, "web again", 22);
    servers.sync(&mut old);
    settle(&mut servers, [&mut third, &mut first, &mut old]);
    for vault in [&first, &third] {
        assert_eq!(extras(vault, WEB), (None, None, false));
        assert_eq!(vault.get_entry(id(WEB)).unwrap().label, "web again");
    }
}

#[test]
fn an_edit_here_that_wins_over_an_older_build_keeps_the_new_fields() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut servers) = updated_vault(&dir);
    let mut old = second_device(&dir, &first);
    join_team(&mut old, id(100), &[(id(TEAM_VAULT), None)]);
    settle(&mut servers, [&mut first, &mut old]);
    let before = extras(&first, WEB);
    rename(&mut old, WEB, "by 0.2.8", 20);
    rename(&mut first, WEB, "here", 21);
    servers.sync(&mut old);
    settle(&mut servers, [&mut first, &mut old]);
    assert_eq!(extras(&first, WEB), before);
    assert_eq!(first.get_entry(id(WEB)).unwrap().label, "here");

    // An edit made without having seen the colour does not remove it.
    let colored = ServerEntry {
        color: Some(2),
        updated_at: 30,
        ..first.get_entry(id(PLAIN)).unwrap()
    };
    rename(&mut old, PLAIN, "plain here", 31);
    first.update_entry(colored).unwrap();
    servers.sync(&mut first);
    servers.sync(&mut old);
    assert_eq!(old.get_entry(id(PLAIN)).unwrap().color, Some(2));
    assert_eq!(old.get_entry(id(PLAIN)).unwrap().label, "plain here");
}

/// The hosts of a team vault as they lie on the server.
fn team_hosts(servers: &FakeServers, vault_id: Uuid) -> Vec<ServerEntry> {
    let item_key = crypto::derive_subkey(&[7; 32], ITEM_KEY_PURPOSE);
    let items = servers.0[&vault_id].items.values();
    let records = items.filter_map(|item| Record::open(&item_key, item.id, &item.blob));
    let hosts = records.filter_map(|record| match record {
        Record::Entry(entry) => Some(entry),
        _ => None,
    });
    hosts.collect()
}

/// `first` shares a host that has a code secret on `second`, where it may be edited meanwhile.
fn share_a_host_with_a_code_secret(is_old: bool, edited_at: Option<i64>) {
    let dir = tempfile::tempdir().unwrap();
    let mut first = synced_vault(&dir, "first.bin");
    let mut second = second_device(&dir, &first);
    let (team, general) = (id(100), id(TEAM_VAULT));
    for vault in [&mut first, &mut second] {
        join_team(vault, team, &[(general, None)]);
    }
    let web = ServerEntry {
        id: id(WEB),
        totp: Some("SECRET".into()),
        updated_at: 5,
        ..host("web")
    };
    first.add_entry(web).unwrap();
    let mut servers = FakeServers::default();
    servers.sync(&mut first);
    servers.sync(&mut second);
    assert!(second.get_entry(id(WEB)).unwrap().totp.is_some());

    if is_old {
        as_older_build(&mut first, 0);
    }
    first.share_entry(id(WEB), general).unwrap();
    servers.sync(&mut first);
    if let Some(updated_at) = edited_at {
        rename(&mut second, WEB, "web here", updated_at);
    }
    let is_clean = |servers: &FakeServers| {
        let hosts = team_hosts(servers, general);
        assert!(hosts.iter().all(|host| host.totp.is_none()));
    };
    // The team's version comes in first, and waits for the personal one to leave.
    let mut answers = servers.answers(&second);
    answers.reverse();
    second.finish_round(answers).unwrap();
    for _ in 0..4 {
        for vault in [&mut second, &mut first] {
            servers.sync(vault);
            is_clean(&servers);
        }
        if is_old {
            as_older_build(&mut first, 0);
        }
    }
    let label = |vault: &VaultManager| vault.get_entry(id(WEB)).unwrap().label;
    assert_eq!(label(&first), label(&second));
    for vault in [&first, &second] {
        assert_eq!(sent(vault), []);
        let web = vault.get_entry(id(WEB)).unwrap();
        assert!(web.totp.is_none() || !vault.is_team_record(web.id));
        // Only a later edit of the personal host keeps it out of the team.
        assert_eq!(vault.is_team_record(web.id), edited_at != Some(9));
    }
}

#[test]
fn a_host_shared_by_another_device_brings_no_code_secret_into_the_team() {
    for is_old in [false, true] {
        for edited_at in [None, Some(4), Some(9)] {
            share_a_host_with_a_code_secret(is_old, edited_at);
        }
    }
}

/// The other way: the host is a team's here, and its personal version comes in.
#[test]
fn a_personal_version_brings_no_code_secret_into_the_team() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = synced_vault(&dir, "first.bin");
    let mut second = second_device(&dir, &first);
    let general = id(TEAM_VAULT);
    join_team(&mut second, id(100), &[(general, None)]);
    let web = ServerEntry {
        id: id(WEB),
        ..host("web")
    };
    second
        .add_entry(ServerEntry {
            updated_at: 9,
            ..web.clone()
        })
        .unwrap();
    second.share_entry(web.id, general).unwrap();
    first
        .add_entry(ServerEntry {
            totp: Some("SECRET".into()),
            color: Some(2),
            ..web
        })
        .unwrap();
    let mut servers = FakeServers::default();
    servers.sync(&mut first);
    for _ in 0..3 {
        servers.sync(&mut second);
        assert!(team_hosts(&servers, general)
            .iter()
            .all(|host| host.totp.is_none()));
        assert_eq!(second.get_entry(id(WEB)).unwrap().totp, None);
    }
    assert_eq!(sent(&second), []);
}

/// Should a secret get into a team host by a way nobody thought of, it stays out of the team.
#[test]
fn a_code_secret_already_in_a_team_host_is_not_sent() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut servers) = updated_vault(&dir);
    let mut old = second_device(&dir, &first);
    join_team(&mut old, id(100), &[(id(TEAM_VAULT), None)]);
    settle(&mut servers, [&mut first, &mut old]);
    let plant = |vault: &mut VaultManager| {
        vault.entry_mut(id(SHARED)).unwrap().totp = Some("SECRET".into());
    };
    let is_clean = |servers: &FakeServers| {
        let hosts = team_hosts(servers, id(TEAM_VAULT));
        assert!(!hosts.is_empty() && hosts.iter().all(|host| host.totp.is_none()));
    };
    // Another app had put one there on the server: the edit goes over it.
    rename(&mut first, SHARED, "shared here", 10);
    plant(&mut first);
    servers.sync(&mut first);
    is_clean(&servers);
    assert_eq!(sent(&first), []);

    // A version of an older build does not take it either.
    servers.sync(&mut old);
    as_older_build(&mut old, 0);
    rename(&mut old, SHARED, "by 0.2.8", 20);
    servers.sync(&mut old);
    servers.sync(&mut first);
    assert_eq!(first.get_entry(id(SHARED)).unwrap().label, "by 0.2.8");
    assert_eq!(first.get_entry(id(SHARED)).unwrap().totp, None);
    servers.sync(&mut first);
    is_clean(&servers);
}

/// This build does not know it, and keeps it all the same.
const ENCODING: &str = "KOI9-X";

/// Two devices with a personal and a team host, both coloured and marked as old servers with a
/// text encoding and X11. The second device runs 0.3.1.
fn old_servers_and_0_3_1(dir: &tempfile::TempDir) -> (VaultManager, VaultManager, FakeServers) {
    let mut first = synced_vault(dir, "first.bin");
    let mut old = second_device(dir, &first);
    for vault in [&mut first, &mut old] {
        join_team(vault, id(100), &[(id(TEAM_VAULT), None)]);
    }
    for (n, label) in [(WEB, "web"), (SHARED, "shared"), (GONE, "gone")] {
        let entry = ServerEntry {
            id: id(n),
            color: Some(3),
            is_legacy: true,
            text_encoding: Some(ENCODING.into()),
            forward_x11: true,
            ..host(label)
        };
        first.add_entry(entry).unwrap();
    }
    first.share_entry(id(SHARED), id(TEAM_VAULT)).unwrap();
    let mut servers = FakeServers::default();
    settle_with(&mut servers, 1, [&mut first, &mut old]);
    assert_eq!(old_server_options(&old), [(Some(3), false); 2]);
    (first, old, servers)
}

fn old_server_options(vault: &VaultManager) -> [(Option<u8>, bool); 2] {
    [WEB, SHARED].map(|n| {
        let entry = vault.get_entry(id(n)).unwrap();
        // The three are lost and come back together.
        let encoding = entry.is_legacy.then_some(ENCODING);
        assert_eq!(entry.text_encoding.as_deref(), encoding);
        assert_eq!(entry.forward_x11, entry.is_legacy);
        (entry.color, entry.is_legacy)
    })
}

#[test]
fn an_edit_by_0_3_1_leaves_a_host_an_old_server() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut old, mut servers) = old_servers_and_0_3_1(&dir);
    for n in [WEB, SHARED] {
        let edited = ServerEntry {
            label: format!("{n} by 0.3.1"),
            color: Some(5),
            updated_at: 20,
            ..old.get_entry(id(n)).unwrap()
        };
        old.update_entry(edited).unwrap();
    }
    servers.sync(&mut old);
    settle_with(&mut servers, 1, [&mut first, &mut old]);
    assert_eq!(old_server_options(&first), [(Some(5), true); 2]);
    assert_eq!(first.get_entry(id(WEB)).unwrap().label, "1 by 0.3.1");

    // Cleared by a build that knows it: that stays, also after an edit by 0.3.1.
    for n in [WEB, SHARED] {
        let cleared = ServerEntry {
            is_legacy: false,
            text_encoding: None,
            forward_x11: false,
            // As the forms send it.
            had_legacy: false,
            updated_at: 21,
            ..first.get_entry(id(n)).unwrap()
        };
        first.update_entry(cleared).unwrap();
    }
    settle_with(&mut servers, 1, [&mut first, &mut old]);
    rename(&mut old, WEB, "again", 22);
    rename(&mut old, SHARED, "again", 22);
    servers.sync(&mut old);
    settle_with(&mut servers, 1, [&mut first, &mut old]);
    let mut fresh = synced_vault(&dir, "fresh.bin");
    *fresh.dek = *first.dek;
    join_team(&mut fresh, id(100), &[(id(TEAM_VAULT), None)]);
    servers.sync(&mut fresh);
    for vault in [&first, &fresh] {
        assert_eq!(old_server_options(vault), [(Some(5), false); 2]);
        assert_eq!(vault.get_entry(id(WEB)).unwrap().label, "again");
    }
}

#[test]
fn a_text_encoding_alone_survives_an_edit_by_0_3_1_and_can_be_cleared() {
    let encoded = ServerEntry {
        text_encoding: Some(ENCODING.into()),
        ..host("web")
    };
    let mut by_old_build = host("web");
    assert!(by_old_build.restore_extras(&encoded));
    assert_eq!(by_old_build.text_encoding.as_deref(), Some(ENCODING));

    let mut cleared = host("web");
    cleared.mark_cleared_since(&encoded);
    assert!(!cleared.restore_extras(&encoded));
    assert_eq!(cleared.text_encoding, None);
}

#[test]
fn x11_alone_survives_an_edit_by_0_3_1_and_can_be_turned_off() {
    let forwarded = ServerEntry {
        forward_x11: true,
        ..host("web")
    };
    let mut by_old_build = host("web");
    assert!(by_old_build.restore_extras(&forwarded));
    assert!(by_old_build.forward_x11);

    let mut turned_off = host("web");
    turned_off.mark_cleared_since(&forwarded);
    assert!(!turned_off.restore_extras(&forwarded));
    assert!(!turned_off.forward_x11);
}

/// The device of 0.3.1 gets this build.
fn update_from_0_3_1(vault: &mut VaultManager) {
    let state = vault.payload.sync.as_mut().unwrap();
    state.personal.format = 1;
    for team_vault in state.team_vaults.values_mut() {
        team_vault.ledger.format = 1;
    }
}

#[test]
fn a_device_updated_from_0_3_1_gets_the_old_server_option_back() {
    for has_new_keys in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (mut first, mut old, mut servers) = old_servers_and_0_3_1(&dir);
        // Not sent yet when the update comes.
        rename(&mut old, WEB, "web here", 20);
        old.delete_entry(id(GONE)).unwrap();
        if has_new_keys {
            servers.0.values_mut().for_each(|server| server.rotate());
        }

        update_from_0_3_1(&mut old);
        assert_eq!(sent(&old), []);
        assert!(old.begin_sync().iter().all(|job| job.cursor == 0));
        servers.sync(&mut old);
        assert_eq!(old_server_options(&old), [(Some(3), true); 2]);
        assert_eq!(sent(&old), [(id(WEB), false), (id(GONE), true)]);
        assert!(old.begin_sync().iter().all(|job| job.cursor > 0));

        servers.sync(&mut old);
        servers.sync(&mut first);
        for vault in [&first, &old] {
            assert_eq!(labels(vault), ["shared", "web here"]);
            assert_eq!(old_server_options(vault), [(Some(3), true); 2]);
            assert!(!vault.has_unsynced_changes());
        }
    }
}
