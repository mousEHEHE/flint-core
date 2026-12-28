//! The certificate of a key against builds that do not know it: 0.3.0 and 0.3.1.

use super::*;
use crate::certificate::tests::{signed, FOREVER};
use crate::certificate::CertificateError;
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::PublicKey;

/// `SshKey` as 0.3.1 has it.
#[derive(Serialize)]
struct OldSshKey {
    id: Uuid,
    name: String,
    created_at: u64,
    fingerprint: String,
    key_type: String,
    pem: String,
    passphrase: Option<String>,
    public_key: String,
    updated_at: i64,
}

#[derive(Serialize)]
enum OldRecord {
    Key(OldSshKey),
}

#[test]
fn a_key_without_a_certificate_keeps_the_hash_0_3_1_gave_it() {
    let key = SshKey {
        passphrase: Some("words".into()),
        public_key: "ssh-ed25519 AAAA".into(),
        updated_at: 7,
        ..ssh_key("deploy")
    };
    let old = key.clone();
    let old = OldRecord::Key(OldSshKey {
        id: old.id,
        name: old.name,
        created_at: old.created_at,
        fingerprint: old.fingerprint,
        key_type: old.key_type,
        pem: old.pem,
        passphrase: old.passphrase,
        public_key: old.public_key,
        updated_at: old.updated_at,
    });
    let mut cbor = Vec::new();
    ciborium::into_writer(&old, &mut cbor).unwrap();
    let hash: [u8; 32] = Sha256::digest(cbor).into();
    assert_eq!(Record::Key(key.clone()).hash(), hash);

    let with_certificate = Record::Key(SshKey {
        certificate: Some("a line".into()),
        had_certificate: true,
        ..key
    });
    assert_ne!(with_certificate.hash(), hash);
    assert_eq!(with_certificate.as_format(1).hash(), hash);
}

/// A new key in `vault` and a certificate that fits it.
fn key_with_certificate(vault: &mut VaultManager) -> (Uuid, String) {
    let id = vault.generate_key("deploy".into()).unwrap();
    let line = vault.get_key(id).unwrap().public_line();
    let public_key = PublicKey::from_openssh(&line).unwrap();
    let certificate = signed(&public_key, CertType::User, FOREVER);
    let file = format!("{certificate}\n");
    vault.set_key_certificate(id, Some(file)).unwrap();
    (id, certificate)
}

fn certificate(vault: &VaultManager, id: Uuid) -> Option<&str> {
    vault.get_key(id).unwrap().certificate.as_deref()
}

fn edit(vault: &mut VaultManager, id: Uuid, updated_at: i64, change: impl FnOnce(&mut SshKey)) {
    let mut keys = vault.payload.keys.iter_mut();
    let key = keys.find(|key| key.id == id).unwrap();
    change(key);
    key.updated_at = updated_at;
}

/// What 0.3.1 keeps of the keys it has synced.
fn as_0_3_1(vault: &mut VaultManager) {
    let state = vault.payload.sync.as_mut().unwrap();
    for key in &mut vault.payload.keys {
        let vault_id = state.shared.get(&key.id).copied();
        let ledger = state.ledger_mut(vault_id.unwrap_or_default()).unwrap();
        ledger.format = 1;
        let known = ledger.items.get_mut(&key.id).unwrap();
        let is_edited = known.hash != Record::Key(key.clone()).hash();
        (key.certificate, key.had_certificate) = (None, false);
        if !is_edited {
            known.hash = Record::Key(key.clone()).hash();
        }
    }
}

/// So that a later sync does not read everything again.
fn as_current(vault: &mut VaultManager) {
    let state = vault.payload.sync.as_mut().unwrap();
    state.personal.format = RECORD_FORMAT;
}

#[test]
fn an_older_build_that_renames_a_key_takes_no_certificate_from_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = synced_vault(&dir, "first.bin");
    let mut old = second_device(&dir, &first);
    let mut server = FakeServer::default();
    let (id, line) = key_with_certificate(&mut first);
    let start = first.get_key(id).unwrap().updated_at;
    server.sync(&mut first);
    server.sync(&mut old);
    assert_eq!(certificate(&old, id), Some(line.as_str()));

    as_0_3_1(&mut old);
    as_current(&mut old);
    edit(&mut old, id, start + 1, |key| key.name = "renamed".into());
    server.sync(&mut old);
    server.sync(&mut first);
    server.sync(&mut first);
    server.sync(&mut old);
    for vault in [&first, &old] {
        assert_eq!(vault.get_key(id).unwrap().name, "renamed");
        assert_eq!(certificate(vault, id), Some(line.as_str()));
        assert!(!vault.has_unsynced_changes());
    }

    // Removed by a build that knows it: that stays, also after another old rename.
    first.set_key_certificate(id, None).unwrap();
    edit(&mut first, id, start + 2, |_| {});
    server.sync(&mut first);
    server.sync(&mut old);
    assert_eq!(certificate(&old, id), None);
    as_0_3_1(&mut old);
    as_current(&mut old);
    edit(&mut old, id, start + 3, |key| key.name = "again".into());
    server.sync(&mut old);
    server.sync(&mut first);
    server.sync(&mut first);
    server.sync(&mut old);
    for vault in [&first, &old] {
        assert_eq!(vault.get_key(id).unwrap().name, "again");
        assert_eq!(certificate(vault, id), None);
        assert!(!vault.has_unsynced_changes());
    }
}

#[test]
fn a_removed_certificate_is_not_put_back_by_a_device_that_still_has_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = synced_vault(&dir, "first.bin");
    let mut second = second_device(&dir, &first);
    let mut server = FakeServer::default();
    let (id, _) = key_with_certificate(&mut first);
    server.sync(&mut first);
    server.sync(&mut second);
    assert!(certificate(&second, id).is_some());

    first.set_key_certificate(id, None).unwrap();
    for _ in 0..2 {
        server.sync(&mut first);
        server.sync(&mut second);
    }
    for vault in [&first, &second] {
        assert_eq!(certificate(vault, id), None);
        assert!(!vault.has_unsynced_changes());
    }
}

#[test]
fn an_update_from_0_3_1_brings_a_dropped_certificate_back() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = synced_vault(&dir, "first.bin");
    let mut updated = second_device(&dir, &first);
    let general = Uuid::new_v4();
    let team = Uuid::new_v4();
    for vault in [&mut first, &mut updated] {
        join_team(vault, team, &[(general, None)]);
    }
    let (own, own_line) = key_with_certificate(&mut first);
    let (shared, shared_line) = key_with_certificate(&mut first);
    let web = ServerEntry {
        auth: AuthMethod::PrivateKey { key_id: shared },
        ..host("web")
    };
    first.add_entry(web.clone()).unwrap();
    first.share_entry(web.id, general).unwrap();
    assert_eq!(first.vault_of(shared), Some(general));
    let mut servers = FakeServers::default();
    servers.sync(&mut first);
    servers.sync(&mut updated);

    as_0_3_1(&mut updated);
    // An edit it has not sent yet.
    let later = updated.get_key(own).unwrap().updated_at + 1;
    edit(&mut updated, own, later, |key| key.name = "renamed".into());
    servers.sync(&mut updated);
    servers.sync(&mut updated);
    servers.sync(&mut first);
    for vault in [&first, &updated] {
        assert_eq!(vault.get_key(own).unwrap().name, "renamed");
        assert_eq!(certificate(vault, own), Some(own_line.as_str()));
        assert_eq!(certificate(vault, shared), Some(shared_line.as_str()));
        assert!(!vault.has_unsynced_changes());
    }
}

#[test]
fn a_certificate_that_does_not_fit_is_refused_and_a_synced_one_breaks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = synced_vault(&dir, "first.bin");
    let mut second = second_device(&dir, &first);
    let mut server = FakeServer::default();
    let (id, line) = key_with_certificate(&mut first);
    let (_, foreign) = key_with_certificate(&mut first);
    let own = PublicKey::from_openssh(&first.get_key(id).unwrap().public_line()).unwrap();
    let for_host = signed(&own, CertType::Host, FOREVER);
    for (text, expected) in [
        ("garbage", CertificateError::NotACertificate),
        (for_host.as_str(), CertificateError::ForHost),
        (foreign.as_str(), CertificateError::OtherKey),
    ] {
        let refused = first.set_key_certificate(id, Some(text.into()));
        assert!(matches!(refused, Err(VaultError::Certificate(e)) if e == expected));
        assert_eq!(certificate(&first, id), Some(line.as_str()));
    }
    let expired = signed(&own, CertType::User, (1, 2));
    first.set_key_certificate(id, Some(expired)).unwrap();
    assert!(first
        .get_key(id)
        .unwrap()
        .certificate_summary()
        .unwrap()
        .is_ok());

    let sent = SshKey {
        certificate: Some("garbage".into()),
        ..first.get_key(id).unwrap().clone()
    };
    edit(&mut first, id, 0, |key| *key = sent);
    server.sync(&mut first);
    server.sync(&mut second);
    let key = second.get_key(id).unwrap();
    assert_eq!(key.public_key, first.get_key(id).unwrap().public_key);
    assert!(key.certificate_summary().unwrap().is_err());
}

#[test]
fn a_restored_key_without_a_certificate_takes_it_away_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = synced_vault(&dir, "first.bin");
    let mut second = second_device(&dir, &first);
    let mut server = FakeServer::default();
    let id = first.generate_key("deploy".into()).unwrap();
    server.sync(&mut first);
    server.sync(&mut second);
    let line = PublicKey::from_openssh(&first.get_key(id).unwrap().public_line()).unwrap();
    let start = first.get_key(id).unwrap().updated_at;
    first
        .set_key_certificate(id, Some(signed(&line, CertType::User, FOREVER)))
        .unwrap();
    edit(&mut first, id, start + 9, |_| {});
    edit(&mut second, id, start + 5, |key| {
        key.name = "earlier".into()
    });
    server.sync(&mut first);
    server.sync(&mut second);
    assert!(certificate(&second, id).is_some());

    let newest = second.trash()[0].id;
    second.restore_from_trash(newest).unwrap();
    server.sync(&mut second);
    server.sync(&mut first);
    for vault in [&first, &second] {
        assert_eq!(vault.get_key(id).unwrap().name, "earlier");
        assert_eq!(certificate(vault, id), None);
        assert!(!vault.has_unsynced_changes());
    }
}

/// The team's twin of the key has no certificate, and hosts must not lose theirs to it.
#[test]
fn a_host_moved_into_a_team_keeps_the_certificate_of_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = synced_vault(&dir, "first.bin");
    let general = Uuid::new_v4();
    join_team(&mut vault, Uuid::new_v4(), &[(general, None)]);
    let (id, line) = key_with_certificate(&mut vault);
    vault.set_key_certificate(id, None).unwrap();
    let hosts = ["a", "b", "c"].map(|label| ServerEntry {
        auth: AuthMethod::PrivateKey { key_id: id },
        ..host(label)
    });
    for entry in &hosts {
        vault.add_entry(entry.clone()).unwrap();
    }
    vault.share_entry(hosts[0].id, general).unwrap();
    vault.set_key_certificate(id, Some(line.clone())).unwrap();
    vault.share_entry(hosts[1].id, general).unwrap();

    let (first, second) = (key_of(&vault, hosts[0].id), key_of(&vault, hosts[1].id));
    assert_eq!(certificate(&vault, first), None);
    assert_eq!(certificate(&vault, second), Some(line.as_str()));
    assert_eq!(vault.vault_of(second), Some(general));
}
