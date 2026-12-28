use super::*;
use crate::certificate::tests::{signed, FOREVER};
use crate::connection::ForwardKind;
use crate::vault::sync::SyncState;
use crate::vault::{HostSnippet, PortForward, ProxyAuth, ProxyKind};
use russh::keys::ssh_key::certificate::CertType;

fn kdf() -> KdfParams {
    KdfParams {
        m_cost: 256,
        t_cost: 1,
        p_cost: 1,
    }
}

fn password(text: &str) -> SecretString {
    SecretString::new(text.into())
}

const PASSWORD: &str = "correct horse";

fn empty_vault(dir: &tempfile::TempDir, name: &str) -> VaultManager {
    let path = dir.path().join(name);
    let (vault, _) = VaultManager::create_with_params(&path, &password("pw"), kdf()).unwrap();
    vault
}

fn host(label: &str) -> ServerEntry {
    ServerEntry {
        id: Uuid::new_v4(),
        label: label.into(),
        host: format!("{label}.example.com"),
        port: 22,
        username: "root".into(),
        auth: AuthMethod::Password(format!("{label}-password")),
        notes: Some(format!("{label} notes")),
        os: Some("Debian".into()),
        last_opened_at: Some(5),
        host_key_fingerprint: Some("SHA256:x".into()),
        last_remote_dir: None,
        last_local_dir: None,
        group: None,
        tags: Vec::new(),
        proxy: ProxyChoice::Default,
        jump_host: None,
        forwards: Vec::new(),
        startup_snippet: None,
        snippets: Vec::new(),
        forward_agent: true,
        proxy_command: Some("nc %h %p".into()),
        color: Some(3),
        totp: Some("CODES".into()),
        is_tmux: true,
        had_extras: false,
        is_legacy: true,
        text_encoding: Some("KOI8-R".into()),
        forward_x11: true,
        had_legacy: false,
        created_at: 7,
        updated_at: 7,
    }
}

struct Full {
    vault: VaultManager,
    web: Uuid,
    key: Uuid,
    office: Uuid,
}

/// Every kind of record, with every kind of link: `web` uses all of them.
fn full_vault(dir: &tempfile::TempDir) -> Full {
    let mut vault = empty_vault(dir, "full.bin");
    let key = vault.generate_key("deploy".into()).unwrap();
    let line = vault.get_key(key).unwrap().public_line();
    let public_key = russh::keys::PublicKey::from_openssh(&line).unwrap();
    let certificate = signed(&public_key, CertType::User, FOREVER);
    vault.set_key_certificate(key, Some(certificate)).unwrap();
    vault.generate_key("spare".into()).unwrap();
    let auth = ProxyAuth {
        username: "u".into(),
        password: "proxy-password".into(),
    };
    let office = vault
        .add_proxy(
            "office".into(),
            ProxyKind::Http,
            "p".into(),
            1080,
            Some(auth),
        )
        .unwrap();
    let lab = vault
        .add_proxy("lab".into(), ProxyKind::Socks5, "l".into(), 1080, None)
        .unwrap();
    let body = SnippetBody::Script {
        content: "uptime".into(),
    };
    let snippet = vault.add_snippet("load".into(), None, body).unwrap();
    let parent = vault.find_or_create_group("infra", None).unwrap();
    let gate = host("gate");
    let web = ServerEntry {
        auth: AuthMethod::PrivateKey { key_id: key },
        group: Some(vault.find_or_create_group("eu", Some(parent)).unwrap()),
        tags: vec![vault.find_or_create_tag("prod").unwrap()],
        proxy: ProxyChoice::Use(office),
        jump_host: Some(gate.id),
        startup_snippet: Some(snippet),
        forwards: vec![PortForward {
            id: Uuid::new_v4(),
            name: "db".into(),
            kind: ForwardKind::Local,
            bind_address: "127.0.0.1".into(),
            bind_port: 5432,
            target_host: "db".into(),
            target_port: 5432,
            auto_start: true,
        }],
        ..host("web")
    };
    vault.add_entry(gate.clone()).unwrap();
    vault.add_entry(web.clone()).unwrap();
    // The jump host stands after the host that uses it.
    vault.payload.entries.reverse();
    let own = HostSnippet {
        id: Uuid::new_v4(),
        name: "own".into(),
        script: "w".into(),
    };
    vault.save_host_snippet(gate.id, own.clone()).unwrap();
    vault.set_startup_snippet(gate.id, Some(own.id)).unwrap();
    let rule = ProxyRouting {
        default_proxy: Some(lab),
        mode: ProxyMode::OnlySelected,
        server_set: vec![gate.id],
    };
    vault.set_proxy_routing(rule).unwrap();
    Full {
        web: web.id,
        vault,
        key,
        office,
    }
}

fn round_trip(vault: &VaultManager, dir: &tempfile::TempDir) -> Backup {
    let path = dir.path().join("all.flint-backup");
    let backup = vault.backup();
    backup.write(&path, &password(PASSWORD), &kdf()).unwrap();
    let sealed = SealedBackup::read(&path).unwrap();
    sealed.open(&password(PASSWORD)).unwrap()
}

/// What the import screen ticks at first.
fn all_new(vault: &VaultManager, backup: &Backup) -> BackupChoice {
    let known = vault.already_here(backup);
    let is_new = |id: &Uuid, known: &HashMap<Uuid, Uuid>| !known.contains_key(id);
    let hosts = backup.entries.iter().map(|entry| entry.id);
    let snippets = backup.snippets.iter().map(|snippet| snippet.id);
    BackupChoice {
        hosts: hosts.filter(|id| is_new(id, &known.hosts)).collect(),
        snippets: snippets.filter(|id| is_new(id, &known.snippets)).collect(),
        has_unused: true,
    }
}

fn import_new(vault: &mut VaultManager, backup: &Backup) -> BackupCounts {
    let choice = all_new(vault, backup);
    let (counts, saved) = vault.import_backup(backup, &choice);
    saved.unwrap();
    counts
}

fn find<'a>(vault: &'a VaultManager, label: &str) -> &'a ServerEntry {
    let mut entries = vault.payload.entries.iter();
    entries.find(|entry| entry.label == label).unwrap()
}

#[test]
fn an_import_into_an_empty_vault_brings_everything_under_new_ids() {
    let dir = tempfile::tempdir().unwrap();
    let full = full_vault(&dir);
    let backup = round_trip(&full.vault, &dir);
    let mut vault = empty_vault(&dir, "empty.bin");
    let counts = import_new(&mut vault, &backup);
    let expected = BackupCounts {
        hosts: 2,
        snippets: 1,
        keys: 2,
        proxies: 2,
        autostarts_off: 1,
        agents_off: 2,
        x11_off: 2,
        ..Default::default()
    };
    assert_eq!(counts, expected);

    let (web, gate) = (find(&vault, "web"), find(&vault, "gate"));
    assert_ne!(web.id, full.web);
    assert_eq!(web.jump_host, Some(gate.id));
    let AuthMethod::PrivateKey { key_id } = web.auth else {
        panic!("the key is gone");
    };
    assert_ne!(key_id, full.key);
    let (old_key, new_key) = (full.vault.get_key(full.key), vault.get_key(key_id));
    let (old_key, new_key) = (old_key.unwrap(), new_key.unwrap());
    assert_eq!(new_key.pem, old_key.pem);
    assert!(new_key.certificate.is_some());
    assert_eq!(new_key.certificate, old_key.certificate);
    let ProxyChoice::Use(proxy_id) = web.proxy else {
        panic!("the proxy is gone");
    };
    assert_ne!(proxy_id, full.office);
    let proxy = vault.get_proxy(proxy_id).unwrap();
    assert_eq!(proxy.name, "office");
    assert_eq!(proxy.auth.as_ref().unwrap().password, "proxy-password");
    let summaries = vault.list_entries().unwrap();
    let summary = summaries.iter().find(|entry| entry.id == web.id).unwrap();
    assert_eq!(summary.group_name.as_deref(), Some("infra / eu"));
    assert_eq!(summary.tag_names, ["prod"]);
    let script = |entry: &ServerEntry| vault.script_for_host(entry.id, entry.startup_snippet?);
    assert_eq!(script(web).as_deref(), Some("uptime"));
    assert_eq!(script(gate).as_deref(), Some("w"));

    let options = (web.color, web.totp.as_deref(), web.is_tmux, web.is_legacy);
    assert_eq!(options, (Some(3), Some("CODES"), true, true));
    assert_eq!(web.text_encoding.as_deref(), Some("KOI8-R"));
    // As from an ssh config: the command is kept, and nothing opens a port by itself.
    assert_eq!(web.proxy_command.as_deref(), Some("nc %h %p"));
    assert!(!web.forwards[0].auto_start && !web.forward_agent && !web.forward_x11);

    let rule = vault.proxy_routing();
    let default_proxy = vault.get_proxy(rule.default_proxy.unwrap()).unwrap();
    assert_eq!(default_proxy.name, "lab");
    assert_eq!(rule.server_set, [gate.id]);
}

#[test]
fn an_import_into_the_same_vault_adds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut full = full_vault(&dir);
    let backup = round_trip(&full.vault, &dir);
    let before = format!("{:?}", full.vault.payload);
    assert_eq!(
        import_new(&mut full.vault, &backup),
        BackupCounts::default()
    );
    assert_eq!(format!("{:?}", full.vault.payload), before);
}

#[test]
fn a_host_that_is_new_links_to_what_is_already_here() {
    let dir = tempfile::tempdir().unwrap();
    let mut full = full_vault(&dir);
    let backup = round_trip(&full.vault, &dir);
    full.vault.delete_entry(full.web).unwrap();
    let counts = import_new(&mut full.vault, &backup);
    let expected = BackupCounts {
        hosts: 1,
        autostarts_off: 1,
        agents_off: 1,
        x11_off: 1,
        ..Default::default()
    };
    assert_eq!(counts, expected);
    let web = find(&full.vault, "web");
    assert!(matches!(web.auth, AuthMethod::PrivateKey { key_id } if key_id == full.key));
    assert_eq!(web.proxy, ProxyChoice::Use(full.office));
    assert_eq!(web.jump_host, Some(find(&full.vault, "gate").id));
}

#[test]
fn a_host_taken_alone_brings_only_what_it_uses() {
    let dir = tempfile::tempdir().unwrap();
    let full = full_vault(&dir);
    let backup = round_trip(&full.vault, &dir);
    let known = full.vault.already_here(&backup);
    assert!(backup.unused_names(&known).is_empty());
    let mut vault = empty_vault(&dir, "empty.bin");
    let known = vault.already_here(&backup);
    assert_eq!(backup.unused_names(&known), ["spare", "lab"]);
    let choice = BackupChoice {
        hosts: HashSet::from([full.web]),
        ..Default::default()
    };
    let (counts, _) = vault.import_backup(&backup, &choice);
    assert_eq!((counts.keys, counts.proxies, counts.jumps_lost), (1, 1, 1));
    assert_eq!(counts.startups_lost, 1);
    let web = find(&vault, "web");
    assert_eq!((web.jump_host, web.startup_snippet), (None, None));
    assert_eq!(vault.proxy_routing().default_proxy, None);
}

#[test]
fn the_same_address_with_another_user_is_another_host() {
    let dir = tempfile::tempdir().unwrap();
    let mut source = empty_vault(&dir, "source.bin");
    let twin = ServerEntry {
        username: "deploy".into(),
        ..host("web")
    };
    source.add_entry(host("web")).unwrap();
    source.add_entry(twin).unwrap();
    // The same login twice in one file: both are the user's.
    source.add_entry(host("web")).unwrap();
    let backup = round_trip(&source, &dir);
    let mut vault = empty_vault(&dir, "empty.bin");
    let known = ServerEntry {
        host: "WEB.example.com".into(),
        ..host("known")
    };
    assert_eq!(import_new(&mut vault, &backup).hosts, 3);
    let mut vault = empty_vault(&dir, "other.bin");
    vault.add_entry(known).unwrap();
    assert_eq!(import_new(&mut vault, &backup).hosts, 1);
}

#[test]
fn the_proxy_rule_never_changes_the_hosts_that_were_here() {
    let dir = tempfile::tempdir().unwrap();
    let mut full = full_vault(&dir);
    let mut rule = full.vault.proxy_routing().clone();
    rule.mode = ProxyMode::AllExcept;
    full.vault.set_proxy_routing(rule).unwrap();
    let backup = round_trip(&full.vault, &dir);

    let mut vault = empty_vault(&dir, "empty.bin");
    let mine = host("mine");
    vault.add_entry(mine.clone()).unwrap();
    import_new(&mut vault, &backup);
    assert!(vault.resolve_proxy_for(mine.id).is_none());
    let gate = find(&vault, "gate").id;
    assert_eq!(vault.proxy_routing().server_set, [gate, mine.id]);

    // One is set here already: it stays.
    let mut vault = empty_vault(&dir, "ruled.bin");
    let own = vault
        .add_proxy("own".into(), ProxyKind::Http, "a".into(), 1, None)
        .unwrap();
    let rule = ProxyRouting {
        default_proxy: Some(own),
        ..Default::default()
    };
    vault.set_proxy_routing(rule).unwrap();
    import_new(&mut vault, &backup);
    assert_eq!(vault.proxy_routing().default_proxy, Some(own));
    assert!(vault.proxy_routing().server_set.is_empty());
}

#[test]
fn the_proxy_rule_brings_its_proxy_without_the_host_that_uses_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut full = full_vault(&dir);
    let rule = ProxyRouting {
        default_proxy: Some(full.office),
        ..Default::default()
    };
    full.vault.set_proxy_routing(rule).unwrap();
    let backup = round_trip(&full.vault, &dir);
    let mut vault = empty_vault(&dir, "empty.bin");
    let choice = BackupChoice {
        has_unused: true,
        ..Default::default()
    };
    let (counts, _) = vault.import_backup(&backup, &choice);
    assert_eq!((counts.hosts, counts.proxies), (0, 2));
    let office = vault.proxy_routing().default_proxy.unwrap();
    assert_eq!(vault.get_proxy(office).unwrap().name, "office");
}

#[test]
fn a_backup_holds_nothing_of_a_team_or_the_account() {
    let dir = tempfile::tempdir().unwrap();
    let mut full = full_vault(&dir);
    let deleted = host("deleted");
    full.vault.add_entry(deleted.clone()).unwrap();
    full.vault.delete_entry(deleted.id).unwrap();
    let (account, vault_id) = (Uuid::new_v4(), Uuid::new_v4());
    let mut state = SyncState::new(account, "alice".into(), "session-token".into(), vault_id);
    state.shared.insert(full.web, Uuid::new_v4());
    state.shared.insert(full.key, Uuid::new_v4());
    full.vault.payload.sync = Some(state);

    for is_signed_out in [false, true] {
        if is_signed_out {
            full.vault.payload.signed_out = full.vault.payload.sync.take();
        }
        let backup = full.vault.backup();
        assert_eq!(full.vault.team_record_count(), 2);
        let mut plain = Vec::new();
        ciborium::into_writer(&backup, &mut plain).unwrap();
        let has = |text: &str| {
            plain
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        };
        assert!(has("gate-password"));
        for secret in [
            "session-token",
            "web-password",
            "web notes",
            "deleted-password",
            "infra",
            "prod",
        ] {
            assert!(!has(secret), "{secret}");
        }
    }
}

#[test]
fn a_host_whose_team_key_was_left_out_is_counted() {
    let dir = tempfile::tempdir().unwrap();
    let mut full = full_vault(&dir);
    let mut state = SyncState::new(Uuid::new_v4(), "a".into(), "t".into(), Uuid::new_v4());
    state.shared.insert(full.key, Uuid::new_v4());
    full.vault.payload.sync = Some(state);
    let backup = round_trip(&full.vault, &dir);
    let mut vault = empty_vault(&dir, "empty.bin");
    let counts = import_new(&mut vault, &backup);
    assert_eq!((counts.keys, counts.keys_missing), (1, 1));
    assert!(matches!(find(&vault, "web").auth, AuthMethod::Agent));
}

#[test]
fn a_key_is_known_by_itself_and_not_by_what_the_file_says() {
    let dir = tempfile::tempdir().unwrap();
    let mut vault = empty_vault(&dir, "mine.bin");
    let mine = vault.generate_key("mine".into()).unwrap();
    let mine = vault.get_key(mine).unwrap().clone();
    let mut source = empty_vault(&dir, "source.bin");
    source.generate_key("theirs".into()).unwrap();
    source.payload.keys[0].fingerprint = mine.fingerprint.clone();
    source.payload.keys[0].public_key = mine.public_key.clone();
    let backup = round_trip(&source, &dir);
    assert_eq!(import_new(&mut vault, &backup).keys, 1);
    assert_ne!(vault.payload.keys[1].fingerprint, mine.fingerprint);
}

fn sealed_bytes() -> Vec<u8> {
    let backup = Backup::default();
    let file = backup.seal(&password(PASSWORD), &kdf()).unwrap();
    file.to_bytes().unwrap()
}

/// The file with its fields changed and the checksum made right again, as an attacker would.
fn forged(change: impl FnOnce(&mut BackupFile)) -> Result<Backup, BackupError> {
    let mut file = SealedBackup::parse(&sealed_bytes())?.0;
    change(&mut file);
    SealedBackup::parse(&file.to_bytes()?)?.open(&password(PASSWORD))
}

#[test]
fn a_tampered_header_does_not_open() {
    assert!(forged(|_| ()).is_ok());
    let changes: [fn(&mut BackupFile); 4] = [
        |file| file.kdf_salt[0] ^= 1,
        |file| file.kdf_params.t_cost += 1,
        |file| file.kdf_params.m_cost += 8,
        |file| file.records.ciphertext[0] ^= 1,
    ];
    for change in changes {
        assert!(matches!(forged(change), Err(BackupError::WrongPassword)));
    }
    // The header is covered on its own, not only through the key it makes.
    let file = SealedBackup::parse(&sealed_bytes()).unwrap().0;
    let key = file.key(&password(PASSWORD)).unwrap();
    assert!(crypto::open(&key, &file.header(), &file.records).is_ok());
    assert!(crypto::open(&key, &[], &file.records).is_err());
}

#[test]
fn a_huge_kdf_cost_is_refused_before_it_runs() {
    let changes: [fn(&mut BackupFile); 3] = [
        |file| file.kdf_params.m_cost = u32::MAX,
        |file| file.kdf_params.t_cost = u32::MAX,
        |file| file.kdf_params.p_cost = 5,
    ];
    for change in changes {
        let mut file = SealedBackup::parse(&sealed_bytes()).unwrap().0;
        change(&mut file);
        let parsed = SealedBackup::parse(&file.to_bytes().unwrap());
        assert!(matches!(parsed, Err(BackupError::Damaged)));
    }
    // Too small for Argon2 is an error too, not a panic.
    assert!(forged(|file| file.kdf_params.m_cost = 0).is_err());
}

#[test]
fn every_way_to_fail_has_its_own_error() {
    let data = sealed_bytes();
    let parse = |data: &[u8]| SealedBackup::parse(data).err().unwrap();
    assert!(matches!(parse(b"{\"hosts\":[]}"), BackupError::NotABackup));
    assert!(matches!(parse(b""), BackupError::NotABackup));
    assert!(matches!(parse(MAGIC), BackupError::Damaged));
    assert!(matches!(
        parse(&data[..data.len() - 1]),
        BackupError::Damaged
    ));
    let mut flipped = data.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert!(matches!(parse(&flipped), BackupError::Damaged));
    let newer = forged(|file| file.version = 2);
    assert!(matches!(newer, Err(BackupError::Newer)));

    let sealed = SealedBackup::parse(&data).unwrap();
    let wrong = sealed.open(&password("another password"));
    assert!(matches!(wrong, Err(BackupError::WrongPassword)));
    let short = Backup::default().seal(&password("ninechars"), &kdf());
    assert!(matches!(short, Err(BackupError::ShortPassword)));
}

#[test]
fn a_file_too_large_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("huge");
    // With the right start, or the size would not be what refuses it.
    std::fs::write(&path, MAGIC).unwrap();
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    file.set_len(storage::MAX_VAULT_SIZE + 1).unwrap();
    assert!(matches!(
        SealedBackup::read(&path),
        Err(BackupError::NotABackup)
    ));
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_read_the_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.flint-backup");
    // Leftovers with open permissions, at both names.
    for leftover in [storage::tmp_path(&path), path.clone()] {
        std::fs::write(&leftover, "old").unwrap();
        std::fs::set_permissions(&leftover, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let backup = Backup::default();
    backup.write(&path, &password(PASSWORD), &kdf()).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!storage::tmp_path(&path).exists());
    assert!(SealedBackup::read(&path).is_ok());
}
