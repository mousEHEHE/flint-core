//! What must stay the same whatever russh version is under it: saved host fingerprints,
//! known_hosts lines and the private keys people have.

use super::*;

const PASSPHRASE: &str = "correct horse";

/// `ssh-keygen -H` on "example.com" and on "[example.com]:2222".
const HASHED: &str = "|1|h6ea+eJ4V9WITei0rVl96/CHExc=|0XoAKiwCp7ZhdnUSxcAflbnm76A=";
const HASHED_PORT: &str = "|1|4aE0WQaKDmQHcy/+Ke746P7oAms=|Fv9NQ7FljLadzs3ENQ3CzCWF1c8=";

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/keys/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap()
}

/// "<type> <base64>" of a `.pub` file, without its comment.
fn public_text(name: &str) -> String {
    let text = fixture(name);
    text.rsplit_once(' ').unwrap().0.to_string()
}

fn public_key(name: &str) -> PublicKey {
    keys::parse_public_key_base64(public_text(name).split_once(' ').unwrap().1).unwrap()
}

#[test]
fn a_fingerprint_is_the_text_ssh_keygen_prints() {
    for (file, fingerprint) in [
        (
            "ed25519.pub",
            "SHA256:s7NPzrhhf1ronEk/U2PJ2Rlzg2zLZzy2STgyA5JICOU",
        ),
        (
            "rsa.pub",
            "SHA256:IkxWZ/cMMcJ8Jbn/FpreX/S8lCXQNy5d869RQmstd5Y",
        ),
        (
            "p256.pub",
            "SHA256:Fmyi7StccXB+dqT93rz9ua7P21ajMtqJ53cV6OBIzLM",
        ),
        (
            "p521.pub",
            "SHA256:MyGgAM7jcvT7uJo86vzjxCCLVXXwJhLSdqwQ1JvBid0",
        ),
    ] {
        assert_eq!(fingerprint_text(&public_key(file)), fingerprint, "{file}");
    }
}

/// What a known_hosts file with these lines says about `presented` at `host`:`port`.
fn verdict(lines: &str, host: &str, port: u16, presented: &str) -> KnownHosts {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("known_hosts");
    std::fs::write(&path, lines).unwrap();
    let recorded: Vec<PublicKey> = keys::known_hosts::known_host_keys_path(host, port, &path)
        .unwrap()
        .into_iter()
        .map(|(_, key)| key)
        .collect();
    known_hosts_verdict(&recorded, &public_key(presented))
}

#[test]
fn a_known_hosts_line_matches_whatever_its_form() {
    for key in ["ed25519.pub", "rsa.pub", "p256.pub"] {
        let text = public_text(key);
        for line in [
            format!("example.com {text}\n"),
            format!("example.com {text}"),
            format!("example.com {text} a comment of its own\n"),
            format!("# a comment\n\nother,example.com {text} me@laptop\n"),
        ] {
            let found = verdict(&line, "example.com", 22, key);
            assert_eq!(found, KnownHosts::Trusted, "{line}");
        }
    }

    let port_form = format!("[example.com]:2222 {}\n", public_text("ed25519.pub"));
    assert_eq!(
        verdict(&port_form, "example.com", 2222, "ed25519.pub"),
        KnownHosts::Trusted
    );
    assert_eq!(
        verdict(&port_form, "example.com", 22, "ed25519.pub"),
        KnownHosts::Unknown
    );
    let changed = "SHA256:s7NPzrhhf1ronEk/U2PJ2Rlzg2zLZzy2STgyA5JICOU";
    assert_eq!(
        verdict(&port_form, "example.com", 2222, "rsa.pub"),
        KnownHosts::Changed(changed.into())
    );
}

#[test]
fn a_hashed_known_hosts_line_matches_its_host_only() {
    for (hashed, port) in [(HASHED, 22), (HASHED_PORT, 2222)] {
        let line = format!("{hashed} {}\n", public_text("ed25519.pub"));
        assert_eq!(
            verdict(&line, "example.com", port, "ed25519.pub"),
            KnownHosts::Trusted
        );
        assert_eq!(
            verdict(&line, "example.org", port, "ed25519.pub"),
            KnownHosts::Unknown
        );
    }
}

#[test]
fn every_kind_of_private_key_is_read() {
    for name in [
        "ed25519",
        "ed25519-pkcs8",
        "rsa",
        "rsa-pkcs1",
        "rsa-pkcs8",
        "p256",
        "p256-sec1",
        "p384",
        "p521",
    ] {
        let pem = fixture(name);
        assert_eq!(check_key_passphrase(&pem, None), None, "{name}");
        assert!(key_decodes_without_passphrase(&pem), "{name}");
    }
}

#[test]
fn a_protected_key_asks_for_its_passphrase() {
    for name in ["ed25519-pass", "rsa-pass", "rsa-pkcs1-pass"] {
        let pem = fixture(name);
        assert!(!key_decodes_without_passphrase(&pem), "{name}");
        assert_eq!(check_key_passphrase(&pem, Some(PASSPHRASE)), None, "{name}");
        assert_eq!(
            check_key_passphrase(&pem, Some("wrong")),
            Some(KeyIssue::WrongPassphrase),
            "{name}"
        );
        assert_eq!(
            check_key_passphrase(&pem, None),
            Some(KeyIssue::MissingPassphrase),
            "{name}"
        );
    }
}

/// What flint offered with russh 0.45, in its order. A host with several keys must go on
/// showing the one that was saved, so the order of the host key types matters too.
#[test]
fn nothing_a_server_could_pick_before_is_gone() {
    fn names<T: AsRef<str>>(list: &[T]) -> Vec<String> {
        list.iter().map(|name| name.as_ref().to_string()).collect()
    }
    let preferred = client_config(false).preferred;

    let host_keys = names(&preferred.key);
    assert_eq!(
        host_keys[..5],
        [
            "ssh-ed25519",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp521",
            "rsa-sha2-256",
            "rsa-sha2-512",
        ]
    );
    let offered = [
        names(&preferred.kex),
        names(&preferred.cipher),
        names(&preferred.mac),
        names(&preferred.compression),
    ]
    .concat();
    for name in [
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group14-sha256",
        "ext-info-c",
        "kex-strict-c-v00@openssh.com",
        "chacha20-poly1305@openssh.com",
        "aes256-gcm@openssh.com",
        "aes256-ctr",
        "aes192-ctr",
        "aes128-ctr",
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512",
        "hmac-sha2-256",
        "hmac-sha1-etm@openssh.com",
        "hmac-sha1",
        "none",
        "zlib",
        "zlib@openssh.com",
    ] {
        assert!(offered.iter().any(|offer| offer == name), "{name}");
    }
}

#[test]
fn the_strongest_exchange_is_offered_first_and_sha1_last() {
    let preferred = client_config(false).preferred;
    assert_eq!(preferred.kex[0].as_ref(), "mlkem768x25519-sha256");
    assert_eq!(preferred.key.last().unwrap().as_str(), "ssh-rsa");
    let macs: Vec<&str> = preferred.mac.iter().map(|mac| mac.as_ref()).collect();
    assert_eq!(macs[4..], ["hmac-sha1-etm@openssh.com", "hmac-sha1"]);
}

/// The old algorithms are compiled in for the hosts marked as old servers; no other host sees them.
#[test]
fn only_an_old_server_is_offered_the_old_algorithms() {
    fn names<T: AsRef<str>>(list: &[T]) -> Vec<String> {
        list.iter().map(|name| name.as_ref().to_string()).collect()
    }
    let modern = client_config(false).preferred;
    let kex = [
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group-exchange-sha256",
        "ext-info-c",
        "kex-strict-c-v00@openssh.com",
    ];
    let ciphers = [
        "chacha20-poly1305@openssh.com",
        "aes256-gcm@openssh.com",
        "aes256-ctr",
        "aes192-ctr",
        "aes128-ctr",
    ];
    assert_eq!(names(&modern.kex), kex);
    assert_eq!(names(&modern.cipher), ciphers);

    let legacy = client_config(true).preferred;
    let old_kex = [
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group1-sha1",
    ];
    let old_ciphers = ["aes256-cbc", "aes192-cbc", "aes128-cbc", "3des-cbc"];
    assert_eq!(names(&legacy.kex), [&kex[..], &old_kex].concat());
    assert_eq!(names(&legacy.cipher), [&ciphers[..], &old_ciphers].concat());
    assert_eq!(names(&legacy.key), names(&modern.key));
    assert_eq!(names(&legacy.mac), names(&modern.mac));
}
