//! OpenSSH user certificates (`id_ed25519-cert.pub`) kept with a private key.

use russh::keys::ssh_key::{public::KeyData, Certificate};

use crate::term_emulator::clean_text;

/// The end of the year 9999. A date after it stands for "forever".
const LAST_DATE: u64 = 253_402_300_799;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CertificateError {
    #[error("this file is not an SSH certificate")]
    NotACertificate,
    #[error("this certificate is for a host, not for signing in")]
    ForHost,
    #[error("this certificate is for another key")]
    OtherKey,
}

/// What a certificate says, for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateSummary {
    pub key_id: String,
    /// The names it may sign in as. Empty means any.
    pub principals: Vec<String>,
    /// Unix seconds. `None` means since ever.
    pub valid_from: Option<i64>,
    /// The first second it no longer counts. `None` means forever.
    pub valid_until: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    Valid,
    NotYet(i64),
    Expired(i64),
}

impl CertificateSummary {
    pub(crate) fn new(certificate: &Certificate) -> Self {
        let (after, before) = (certificate.valid_after(), certificate.valid_before());
        let principals = certificate.valid_principals().iter();
        Self {
            key_id: clean_text(certificate.key_id()),
            principals: principals.map(|name| clean_text(name)).collect(),
            valid_from: (after > 0).then_some(after.min(LAST_DATE) as i64),
            valid_until: (before <= LAST_DATE).then_some(before as i64),
        }
    }

    pub fn validity_at(&self, now: i64) -> Validity {
        match (self.valid_from, self.valid_until) {
            (_, Some(until)) if now >= until => Validity::Expired(until),
            (Some(from), _) if now < from => Validity::NotYet(from),
            _ => Validity::Valid,
        }
    }
}

/// Reads a certificate and checks that it lets `key` sign in. Whether the server trusts it,
/// and whether it is still valid, is not looked at.
pub(crate) fn user_certificate(text: &str, key: &KeyData) -> Result<Certificate, CertificateError> {
    let text = text.trim();
    if text.lines().count() != 1 {
        return Err(CertificateError::NotACertificate);
    }
    let certificate =
        Certificate::from_openssh(text).map_err(|_| CertificateError::NotACertificate)?;
    if !certificate.cert_type().is_user() {
        return Err(CertificateError::ForHost);
    }
    if certificate.public_key() != key {
        return Err(CertificateError::OtherKey);
    }
    Ok(certificate)
}

#[cfg(test)]
pub(crate) mod tests {
    use russh::keys::ssh_key::certificate::{Builder, CertType};
    use russh::keys::PublicKey;

    use super::*;

    pub(crate) const FOREVER: (u64, u64) = (0, u64::MAX);

    /// A certificate for `key` by some CA, as `ssh-keygen -s` writes it.
    pub(crate) fn signed(key: &PublicKey, kind: CertType, (from, until): (u64, u64)) -> String {
        let nonce = vec![7; 32];
        let mut builder = Builder::new(nonce, key.key_data().clone(), from, until).unwrap();
        builder.cert_type(kind).unwrap();
        builder.key_id("alice\u{202E}@example").unwrap();
        builder.valid_principal("root").unwrap();
        builder.valid_principal("deploy").unwrap();
        let certificate = builder.sign(&crate::ssh::ed25519_key()).unwrap();
        certificate.to_openssh().unwrap()
    }

    #[test]
    fn only_a_user_certificate_of_the_same_key_is_taken() {
        let (own, other) = (crate::ssh::ed25519_key(), crate::ssh::ed25519_key());
        let (own, other) = (own.public_key(), other.public_key());
        let read = |text: &str| user_certificate(text, own.key_data()).map(|_| ());
        let good = signed(own, CertType::User, FOREVER);
        assert_eq!(read(&good), Ok(()));
        assert_eq!(read(&format!("\n{good} a comment\r\n")), Ok(()));

        let not_one = Err(CertificateError::NotACertificate);
        assert_eq!(read(&own.to_openssh().unwrap()), not_one);
        assert_eq!(read(&good[..good.len() - 9]), not_one);
        assert_eq!(read(&format!("{good}\n{good}")), not_one);
        assert_eq!(read(""), not_one);
        let host = signed(own, CertType::Host, FOREVER);
        assert_eq!(read(&host), Err(CertificateError::ForHost));
        let foreign = signed(other, CertType::User, FOREVER);
        assert_eq!(read(&foreign), Err(CertificateError::OtherKey));
    }

    #[test]
    fn a_summary_says_whom_and_when_it_lets_in() {
        let key = crate::ssh::ed25519_key();
        let summary = |valid: (u64, u64)| {
            let text = signed(key.public_key(), CertType::User, valid);
            let certificate = user_certificate(&text, key.public_key().key_data()).unwrap();
            CertificateSummary::new(&certificate)
        };
        let forever = summary(FOREVER);
        assert_eq!((forever.valid_from, forever.valid_until), (None, None));
        assert_eq!(forever.validity_at(i64::MAX), Validity::Valid);
        assert_eq!(forever.key_id, "alice@example");
        assert_eq!(forever.principals, ["root", "deploy"]);

        let short = summary((100, 200));
        assert_eq!(short.validity_at(99), Validity::NotYet(100));
        assert_eq!(short.validity_at(100), Validity::Valid);
        assert_eq!(short.validity_at(199), Validity::Valid);
        assert_eq!(short.validity_at(200), Validity::Expired(200));
        // Far dates must not become "since ever" or overflow a calendar.
        let far = summary((u64::MAX - 1, u64::MAX));
        assert_eq!(far.validity_at(200), Validity::NotYet(LAST_DATE as i64));
    }
}
