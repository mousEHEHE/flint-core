use super::*;
use crate::vault::sync::trash::TRASH_DAYS;
use crate::vault::{ProxyChoice, ProxyKind, SnippetBody};

/// (name, kind, reason), newest first.
fn listed(vault: &VaultManager) -> Vec<(String, &'static str, TrashReason)> {
    let trash = vault.trash().into_iter();
    trash
        .map(|item| (item.name, item.kind, item.reason))
        .collect()
}

fn restore_newest(vault: &mut VaultManager) {
    let newest = vault.trash()[0].id;
    vault.restore_from_trash(newest).unwrap();
}

fn relabel(vault: &mut VaultManager, id: Uuid, label: &str, updated_at: i64) {
    let entry = vault.get_entry(id).unwrap();
    let edited = ServerEntry {
        label: label.into(),
        updated_at,
        ..entry
    };
    vault.update_entry(edited).unwrap();
}

fn hosts(names: &[&str]) -> Vec<(String, &'static str, TrashReason)> {
    let deleted = |name: &&str| (name.to_string(), "host", TrashReason::DeletedHere);
    names.iter().map(deleted).collect()
}

#[test]
fn a_host_deleted_there_is_kept_here_and_stays_once_restored() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut second, mut server, web, _) = two_devices_with_hosts(&dir);
    first.delete_entry(web.id).unwrap();
    server.sync(&mut first);
    server.sync(&mut second);
    assert_eq!(labels(&second), ["db"]);
    assert_eq!(
        listed(&second),
        [("web".into(), "host", TrashReason::DeletedElsewhere)]
    );
    assert!(!second.has_unsynced_changes(), "the trash is not synced");

    restore_newest(&mut second);
    assert!(second.trash().is_empty());
    assert_eq!(second.get_entry(web.id).unwrap().label, "web");
    // The server answers with its old deletion first, then takes the host on top of it.
    for _ in 0..2 {
        server.sync(&mut second);
        server.sync(&mut first);
    }
    for vault in [&first, &second] {
        assert_eq!(labels(vault), ["db", "web"]);
        assert!(!vault.has_unsynced_changes());
    }
}

#[test]
fn a_host_restored_before_the_deletion_was_sent_is_not_deleted_anywhere() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut second, mut server, web, _) = two_devices_with_hosts(&dir);
    first.delete_entry(web.id).unwrap();
    restore_newest(&mut first);
    server.sync(&mut first);
    server.sync(&mut second);
    for vault in [&first, &second] {
        assert_eq!(labels(vault), ["db", "web"]);
        assert!(!vault.has_unsynced_changes());
        assert!(vault.trash().is_empty());
    }
}

#[test]
fn a_host_deleted_here_and_edited_there_loses_neither_version() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut second, mut server, web, _) = two_devices_with_hosts(&dir);
    relabel(&mut second, web.id, "edited", 9);
    server.sync(&mut second);
    first.delete_entry(web.id).unwrap();
    server.sync(&mut first);
    assert_eq!(labels(&first), ["db", "edited"]);
    assert_eq!(listed(&first), hosts(&["web"]));

    // Restoring swaps the two versions, and the restored one is the newest edit.
    restore_newest(&mut first);
    assert_eq!(labels(&first), ["db", "web"]);
    assert_eq!(
        listed(&first),
        [("edited".into(), "host", TrashReason::ReplacedByRestore)]
    );
    server.sync(&mut first);
    server.sync(&mut second);
    assert_eq!(labels(&second), ["db", "web"]);
    // An ordinary pull over an unedited host keeps nothing.
    assert!(second.trash().is_empty());
}

#[test]
fn an_edit_that_loses_to_another_device_can_be_put_back() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut second, mut server, web, _) = two_devices_with_hosts(&dir);
    relabel(&mut first, web.id, "later", 9);
    relabel(&mut second, web.id, "earlier", 5);
    server.sync(&mut first);
    server.sync(&mut second);
    assert_eq!(labels(&second), ["db", "later"]);
    assert_eq!(
        listed(&second),
        [("earlier".into(), "host", TrashReason::ReplacedElsewhere)]
    );

    restore_newest(&mut second);
    server.sync(&mut second);
    server.sync(&mut first);
    assert_eq!(labels(&first), ["db", "earlier"]);
    assert_eq!(listed(&second)[0].0, "later");
}

#[test]
fn a_restored_version_without_the_new_fields_takes_them_away_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut second, mut server, web, _) = two_devices_with_hosts(&dir);
    let colored = ServerEntry {
        color: Some(3),
        is_legacy: true,
        text_encoding: Some("KOI8-R".into()),
        forward_x11: true,
        updated_at: 9,
        ..first.get_entry(web.id).unwrap()
    };
    first.update_entry(colored).unwrap();
    relabel(&mut second, web.id, "earlier", 5);
    server.sync(&mut first);
    server.sync(&mut second);
    assert_eq!(second.get_entry(web.id).unwrap().color, Some(3));

    restore_newest(&mut second);
    server.sync(&mut second);
    server.sync(&mut first);
    for vault in [&first, &second] {
        let web = vault.get_entry(web.id).unwrap();
        assert_eq!((web.color, web.is_legacy), (None, false));
        assert_eq!((web.text_encoding, web.forward_x11), (None, false));
        assert!(!vault.has_unsynced_changes());
    }
}

#[test]
fn a_restored_version_is_newer_than_an_edit_from_a_fast_clock() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, _, _, web, _) = two_devices_with_hosts(&dir);
    first.delete_entry(web.id).unwrap();
    let future = i64::MAX / 2;
    let live = ServerEntry {
        updated_at: future,
        ..web.clone()
    };
    first.add_entry(live).unwrap();
    restore_newest(&mut first);
    assert_eq!(first.get_entry(web.id).unwrap().updated_at, future + 1);
}

#[test]
fn a_system_detected_here_is_no_lost_edit() {
    let dir = tempfile::tempdir().unwrap();
    let (mut first, mut second, mut server, web, _) = two_devices_with_hosts(&dir);
    relabel(&mut first, web.id, "edited", 9);
    second.set_entry_os(web.id, "Debian".into()).unwrap();
    second
        .set_entry_host_key(web.id, "SHA256:x".into())
        .unwrap();
    server.sync(&mut first);
    server.sync(&mut second);
    assert_eq!(labels(&second), ["db", "edited"]);
    assert!(second.trash().is_empty());
}

#[test]
fn a_replaced_proxy_and_snippet_are_kept_and_folders_are_not() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = synced_vault(&dir, "first.bin");
    let mut second = second_device(&dir, &first);
    let mut server = FakeServer::default();
    let script = |content: &str| SnippetBody::Script {
        content: content.into(),
    };
    let proxy = first
        .add_proxy("p".into(), ProxyKind::Http, "a".into(), 1, None)
        .unwrap();
    let snippet = first.add_snippet("s".into(), None, script("a")).unwrap();
    let group = first.find_or_create_group("g", None).unwrap();
    server.sync(&mut first);
    server.sync(&mut second);

    for (vault, name) in [(&mut first, "there"), (&mut second, "here")] {
        vault
            .update_proxy(proxy, name.into(), ProxyKind::Http, "a".into(), 1, None)
            .unwrap();
        vault
            .update_snippet(snippet, name.into(), None, script(name))
            .unwrap();
        vault.rename_group(group, name).unwrap();
        // The clock could tick between the two edits, and the newer one wins.
        vault.payload.snippets[0].updated_at = 9;
    }
    server.sync(&mut first);
    server.sync(&mut second);
    let mut kept = listed(&second);
    kept.sort_by_key(|(_, kind, _)| *kind);
    let replaced = TrashReason::ReplacedElsewhere;
    assert_eq!(kept[0], ("here".into(), "proxy", replaced));
    assert_eq!(kept.len(), 2);

    for item in second.trash() {
        second.restore_from_trash(item.id).unwrap();
    }
    server.sync(&mut second);
    server.sync(&mut first);
    assert_eq!(first.get_proxy(proxy).unwrap().name, "here");
    assert_eq!(first.get_snippet(snippet).unwrap().name, "here");
}

#[test]
fn a_restored_host_brings_its_key_and_drops_links_to_what_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = synced_vault(&dir, "first.bin");
    let key = ssh_key("deploy");
    vault.payload.keys.push(key.clone());
    let gate = host("gate");
    vault.add_entry(gate.clone()).unwrap();
    let proxy = vault
        .add_proxy("office".into(), ProxyKind::Http, "a".into(), 1, None)
        .unwrap();
    let body = SnippetBody::Script {
        content: "uptime".into(),
    };
    let snippet = vault.add_snippet("load".into(), None, body).unwrap();
    let web = ServerEntry {
        auth: AuthMethod::PrivateKey { key_id: key.id },
        group: Some(vault.find_or_create_group("infra", None).unwrap()),
        tags: vec![vault.find_or_create_tag("prod").unwrap()],
        proxy: ProxyChoice::Use(proxy),
        jump_host: Some(gate.id),
        startup_snippet: Some(snippet),
        color: Some(1),
        ..host("web")
    };
    vault.add_entry(web.clone()).unwrap();
    vault.delete_entry(web.id).unwrap();
    vault.delete_key(key.id).unwrap();
    vault.delete_proxy(proxy).unwrap();
    vault.delete_snippet(snippet).unwrap();
    vault.delete_entry(gate.id).unwrap();

    let item = vault.trash().into_iter().find(|item| item.name == "web");
    vault.restore_from_trash(item.unwrap().id).unwrap();
    let back = vault.get_entry(web.id).unwrap();
    assert_eq!(key_of(&vault, web.id), key.id);
    assert_eq!(vault.get_key(key.id).unwrap().pem, key.pem);
    assert_eq!(back.color, Some(1));
    assert_eq!((back.group, back.jump_host), (None, None));
    assert_eq!((back.tags.len(), back.startup_snippet), (0, None));
    assert_eq!(back.proxy, ProxyChoice::Default);
    let left: Vec<String> = vault.trash().into_iter().map(|item| item.name).collect();
    assert_eq!(left, ["gate", "load", "office"]);
}

#[test]
fn a_restored_host_does_not_close_a_loop_of_jump_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = synced_vault(&dir, "first.bin");
    let gate = host("gate");
    vault.add_entry(gate.clone()).unwrap();
    let web = ServerEntry {
        jump_host: Some(gate.id),
        ..host("web")
    };
    vault.add_entry(web.clone()).unwrap();
    vault.delete_entry(web.id).unwrap();
    // The same id again, now in front of the gate.
    vault
        .add_entry(ServerEntry {
            jump_host: None,
            ..web.clone()
        })
        .unwrap();
    vault.set_entry_jump_host(gate.id, Some(web.id)).unwrap();
    restore_newest(&mut vault);
    assert_eq!(vault.get_entry(web.id).unwrap().jump_host, None);
}

#[test]
fn the_trash_keeps_thirty_days_two_hundred_records_and_two_megabytes() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = synced_vault(&dir, "first.bin");
    let delete = |vault: &mut VaultManager, label: &str, notes: usize| {
        let entry = ServerEntry {
            notes: Some("x".repeat(notes)),
            ..host(label)
        };
        vault.add_entry(entry.clone()).unwrap();
        vault.delete_entry(entry.id).unwrap();
    };
    delete(&mut vault, "old", 0);
    vault.payload.trash[0].at -= TRASH_DAYS * 24 * 60 * 60 + 1;
    delete(&mut vault, "new", 0);
    assert_eq!(listed(&vault), hosts(&["new"]));

    vault
        .batch(|vault| (0..200).for_each(|n| delete(vault, &format!("h{n}"), 0)))
        .unwrap();
    assert_eq!(vault.trash().len(), 200);
    assert_eq!(vault.trash()[199].name, "h0");

    let megabyte = 1024 * 1024;
    delete(&mut vault, "too large", 2 * megabyte);
    assert_eq!(vault.trash().len(), 200, "it does not push out the others");
    delete(&mut vault, "big", megabyte);
    delete(&mut vault, "bigger", megabyte + megabyte / 2);
    assert_eq!(listed(&vault), hosts(&["bigger"]));

    // Also when the vault is opened after a long time.
    vault.payload.trash[0].at -= TRASH_DAYS * 24 * 60 * 60 + 1;
    vault.save().unwrap();
    let path = vault.path.clone();
    vault.lock();
    let password = SecretString::new("pw".into());
    let vault = VaultManager::unlock_with_password(&path, &password).unwrap();
    assert!(vault.trash().is_empty());
    assert!(vault.is_save_pending, "and it leaves the file as well");
}

#[test]
fn items_can_be_deleted_for_good() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vault, _, _, web, db) = two_devices_with_hosts(&dir);
    vault.delete_entry(web.id).unwrap();
    vault.delete_entry(db.id).unwrap();
    let newest = vault.trash()[0].id;
    vault.delete_from_trash(newest).unwrap();
    assert_eq!(listed(&vault), hosts(&["web"]));
    assert!(matches!(
        vault.restore_from_trash(newest),
        Err(VaultError::NotInTrash)
    ));
    vault.empty_trash().unwrap();
    assert!(vault.trash().is_empty());
    assert!(labels(&vault).is_empty());
}

#[test]
fn a_member_who_loses_a_team_vault_keeps_nothing_of_it_in_the_trash() {
    let dir = tempfile::tempdir().unwrap();
    let devices = two_devices(&dir);
    let (mut vault, mut servers_of) = (devices.second, devices.servers_of);
    let (general, servers) = (devices.general, devices.servers);
    let own = host("own");
    vault.add_entry(own.clone()).unwrap();
    vault.delete_entry(own.id).unwrap();
    vault.delete_entry(devices.web.id).unwrap();
    vault.delete_entry(devices.db.id).unwrap();
    servers_of.sync(&mut vault);
    let team_names: Vec<_> = vault.trash().into_iter().map(|i| i.team_name).collect();
    let label = |name: &str| Some(format!("ops / {name}"));
    assert_eq!(team_names, [label("Servers"), label("General"), None]);

    let vaults = [(general, None), (servers, Some("Servers"))];
    see_team(&mut vault, devices.team, &vaults, &[general]);
    assert_eq!(listed(&vault), hosts(&["web", "own"]));
    see_team(&mut vault, devices.team, &vaults, &[]);
    assert_eq!(listed(&vault), hosts(&["own"]));
}

#[test]
fn a_restored_team_host_goes_back_to_its_vault_and_reaches_the_team() {
    let dir = tempfile::tempdir().unwrap();
    let TwoDevices {
        mut first,
        mut second,
        mut servers_of,
        general,
        web,
        ..
    } = two_devices(&dir);
    first.delete_entry(web.id).unwrap();
    servers_of.sync(&mut first);
    servers_of.sync(&mut second);
    assert_eq!(labels(&second), ["db"]);

    // Signed out there is no team vault to put it into, and it is not made personal.
    second.sign_out().unwrap();
    let item = second.trash()[0].id;
    let refused = second.restore_from_trash(item);
    assert!(matches!(refused, Err(VaultError::TeamVaultClosed)));
    assert_eq!(second.trash().len(), 1);
    second.payload.sync = second.payload.signed_out.take();
    second.payload.sync.as_mut().unwrap().session_token = Some("token".into());

    restore_newest(&mut second);
    assert_eq!(second.vault_of(web.id), Some(general));
    for _ in 0..2 {
        servers_of.sync(&mut second);
        servers_of.sync(&mut first);
    }
    for vault in [&first, &second] {
        assert_eq!(labels(vault), ["db", "web"]);
        assert_eq!(vault.vault_of(web.id), Some(general));
        assert!(!vault.has_unsynced_changes());
    }
}

#[test]
fn a_host_moved_into_a_team_leaves_nothing_in_the_trash_of_the_other_device() {
    let dir = tempfile::tempdir().unwrap();
    let TwoDevices {
        mut first,
        mut second,
        mut servers_of,
        general,
        servers,
        ..
    } = two_devices(&dir);
    let cache = host("cache");
    first.add_entry(cache.clone()).unwrap();
    for target in [None, Some(general), Some(servers), None] {
        match target {
            Some(vault_id) => first.share_entry(cache.id, vault_id).unwrap(),
            None => first.unshare_entry(cache.id).unwrap(),
        }
        for _ in 0..2 {
            servers_of.sync(&mut first);
            servers_of.sync(&mut second);
        }
        assert_eq!(second.vault_of(cache.id), target);
        assert!(second.trash().is_empty());
    }
}

#[test]
fn a_personal_version_never_takes_the_place_of_a_team_host() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = synced_vault(&dir, "first.bin");
    let (team, general) = (Uuid::new_v4(), Uuid::new_v4());
    join_team(&mut vault, team, &[(general, None)]);
    let web = host("web");
    vault.add_entry(web.clone()).unwrap();
    vault.delete_entry(web.id).unwrap();
    vault.add_entry(web.clone()).unwrap();
    vault.share_entry(web.id, general).unwrap();
    relabel(&mut vault, web.id, "the team's", 5);

    restore_newest(&mut vault);
    assert_eq!(vault.get_entry(web.id).unwrap().label, "the team's");
    assert_eq!(labels(&vault), ["the team's", "web"]);
    let personal = vault.list_entries().unwrap();
    let copy = personal.iter().find(|entry| entry.label == "web").unwrap();
    assert_eq!(vault.vault_of(copy.id), None);
}

#[test]
fn another_account_takes_over_personal_trash_and_no_team_trash() {
    let dir = tempfile::tempdir().unwrap();
    let devices = two_devices(&dir);
    let mut vault = devices.second;
    let own = host("own");
    vault.add_entry(own.clone()).unwrap();
    vault.delete_entry(own.id).unwrap();
    vault.delete_entry(devices.web.id).unwrap();
    vault.sign_out().unwrap();
    assert_eq!(vault.trash().len(), 2);

    let state = SyncState::new(Uuid::new_v4(), "bob".into(), "t".into(), Uuid::new_v4());
    let registration = Registration {
        replaces: vault.enc_dek_by_password.clone(),
        enc_dek_by_recovery: vault.enc_dek_by_recovery.clone(),
        state,
    };
    vault.install_registration(registration).unwrap();
    assert_eq!(listed(&vault), hosts(&["own"]));
}

#[test]
fn the_trash_prints_no_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = synced_vault(&dir, "first.bin");
    let web = ServerEntry {
        auth: AuthMethod::Password("hunter2".into()),
        ..host("web")
    };
    vault.add_entry(web.clone()).unwrap();
    vault.delete_entry(web.id).unwrap();
    let key = ssh_key("deploy");
    vault.payload.keys.push(key.clone());
    vault.delete_key(key.id).unwrap();
    let text = format!("{:?}{:?}", vault.payload, vault.trash());
    assert!(
        !text.contains("hunter2") && !text.contains(&key.pem),
        "{text}"
    );
}
