//! One-time codes (RFC 6238) for the second step of a sign-in.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac as _};
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};
use zeroize::Zeroizing;

const MAX_INPUT: usize = 1024;

/// A code sent later than this in its period may run out on the way.
const LAST_SECONDS: u64 = 2;

/// The last period each secret was used in, by a hash of the secret. A server refuses a code
/// it has seen.
static USED_PERIODS: LazyLock<Mutex<HashMap<[u8; 32], u64>>> = LazyLock::new(Mutex::default);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone)]
pub struct TotpSecret {
    key: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
}

impl std::fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpSecret([redacted])")
    }
}

impl TotpSecret {
    /// Reads a Base32 secret or an `otpauth://totp/` link. The error is for the user and
    /// never quotes the text.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let text = text.trim();
        if text.len() > MAX_INPUT {
            return Err("This text is too long for a code secret.");
        }
        match text.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("otpauth") => Self::from_link(rest),
            Some(_) => Err("This link is not a one-time code link (otpauth://totp/...)."),
            None => Ok(Self {
                key: decode_base32(text)?,
                algorithm: Algorithm::Sha1,
                digits: 6,
                period: 30,
            }),
        }
    }

    /// `rest` is the link after `otpauth://`.
    fn from_link(rest: &str) -> Result<Self, &'static str> {
        let rest = rest.split('#').next().unwrap_or(rest);
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let kind = path.split('/').next().unwrap_or(path);
        if kind.eq_ignore_ascii_case("hotp") {
            return Err("Codes that count up (HOTP) do not work here, only timed ones (TOTP).");
        }
        if !kind.eq_ignore_ascii_case("totp") {
            return Err("This link is not a one-time code link (otpauth://totp/...).");
        }
        let mut secret = Self {
            key: Zeroizing::default(),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
        };
        for (name, value) in query.split('&').filter_map(|pair| pair.split_once('=')) {
            let value = crate::terminal_folder::percent_decode(value.as_bytes())
                .map(Zeroizing::new)
                .ok_or("This link cannot be read.")?;
            match name.to_ascii_lowercase().as_str() {
                "secret" => secret.key = decode_base32(&Zeroizing::new(value.replace('+', " ")))?,
                "algorithm" => {
                    secret.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err("The algorithm must be SHA1, SHA256 or SHA512."),
                    }
                }
                "digits" => {
                    let digits = value.parse().ok().filter(|n| (6..=8).contains(n));
                    secret.digits = digits.ok_or("The code must have 6 to 8 digits.")?;
                }
                "period" => {
                    let period = value.parse().ok().filter(|n| (15..=120).contains(n));
                    secret.period = period.ok_or("The period must be 15 to 120 seconds.")?;
                }
                _ => {}
            }
        }
        if secret.key.is_empty() {
            return Err("The link has no secret in it.");
        }
        Ok(secret)
    }

    /// The code at `now` and the seconds it stays valid.
    pub fn code_at(&self, now: SystemTime) -> (Zeroizing<String>, u64) {
        let seconds = unix_seconds(now);
        let left = self.period - seconds % self.period;
        (self.code_of(seconds / self.period), left)
    }

    /// RFC 4226, with the period as its counter.
    fn code_of(&self, period: u64) -> Zeroizing<String> {
        macro_rules! sign {
            ($hash:ty) => {{
                let mut mac = Hmac::<$hash>::new_from_slice(&self.key)
                    .expect("HMAC takes a key of any length");
                mac.update(&period.to_be_bytes());
                Zeroizing::new(mac.finalize().into_bytes().to_vec())
            }};
        }
        let digest = match self.algorithm {
            Algorithm::Sha1 => sign!(Sha1),
            Algorithm::Sha256 => sign!(Sha256),
            Algorithm::Sha512 => sign!(Sha512),
        };
        let start = usize::from(digest[digest.len() - 1] & 0x0f);
        let number = digest[start..start + 4]
            .iter()
            .fold(0, |number, byte| (number << 8) | u32::from(*byte));
        let code = (number & 0x7fff_ffff) % 10u32.pow(self.digits);
        let width = self.digits as usize;
        Zeroizing::new(format!("{code:0width$}"))
    }

    /// A code this process has not sent yet, or how long to wait for one.
    pub(crate) fn claim_code(&self, now: SystemTime) -> Result<Zeroizing<String>, Duration> {
        let seconds = unix_seconds(now);
        let period = seconds / self.period;
        let left = self.period - seconds % self.period;
        let mut used = USED_PERIODS.lock().unwrap_or_else(|e| e.into_inner());
        let hash: [u8; 32] = Sha256::digest(&self.key).into();
        if left <= LAST_SECONDS || used.get(&hash) == Some(&period) {
            return Err(Duration::from_secs(left));
        }
        used.insert(hash, period);
        Ok(self.code_of(period))
    }
}

fn unix_seconds(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// As people copy it: in groups, in lower case, without the padding.
fn decode_base32(text: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    // Large enough that no copy of the key is left behind by a growing buffer.
    let mut key = Zeroizing::new(Vec::with_capacity(text.len()));
    let (mut bits, mut bit_count) = (0u32, 0);
    for c in text.trim_end().trim_end_matches('=').chars() {
        let value = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            '-' => continue,
            c if c.is_whitespace() => continue,
            _ => return Err("A code secret has only the letters A to Z and the digits 2 to 7."),
        };
        bits = (bits << 5) | value;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            key.push((bits >> bit_count) as u8);
        }
    }
    if key.is_empty() {
        return Err("The code secret is empty or too short.");
    }
    Ok(key)
}

/// What to do with one question of a keyboard-interactive request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PromptKind {
    Code,
    Password,
    /// Only the user can answer it.
    Other,
}

/// Decides by the words of the prompt. In doubt it is `Other`: a wrong answer costs a try.
pub(crate) fn prompt_kind(prompt: &str) -> PromptKind {
    // Not the code flint can make: a change or a set-up, a key to touch, a choice, or a code
    // that was sent to the user.
    const NOT_A_CODE: [&str; 27] = [
        "new", "retype", "again", "repeat", "next", "change", "create", "enrol", "enroll",
        "register", "setup", "pin", "yubikey", "touch", "tap", "press", "push", "option", "select",
        "choose", "method", "sms", "email", "mail", "sent", "recovery", "backup",
    ];
    const CODE_WORDS: [&str; 6] = [
        "otp",
        "totp",
        "authenticator",
        "token",
        "tokencode",
        "passcode",
    ];
    const CODE_PHRASES: [&str; 9] = [
        " verification code ",
        " one time ",
        " onetime ",
        " 2fa code ",
        " mfa code ",
        " two factor code ",
        " authentication code ",
        " 2fa token ",
        " mfa token ",
    ];
    let lower = prompt.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let text = format!(" {} ", words.join(" "));
    let names_code = words.iter().any(|word| CODE_WORDS.contains(word))
        || CODE_PHRASES.iter().any(|phrase| text.contains(phrase));
    let text = text
        .replace(" one time password ", " ")
        .replace(" onetime password ", " ");
    // "Password and token:" wants both in one answer.
    match (names_code, text.contains("password")) {
        (true, false) if !words.iter().any(|word| NOT_A_CODE.contains(word)) => PromptKind::Code,
        // Answering "New password:" (an expired one) would set it.
        (false, true) if !text.contains("new") => PromptKind::Password,
        _ => PromptKind::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    /// RFC 6238, appendix B. The secrets are "1234567890" repeated to the length of the hash.
    #[test]
    fn the_codes_of_the_rfc_come_out() {
        const SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        const SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====";
        const SHA512: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\
            GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";
        let codes = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (time, sha1, sha256, sha512) in codes {
            for (name, key, code) in [
                ("SHA1", SHA1, sha1),
                ("SHA256", SHA256, sha256),
                ("sha512", SHA512, sha512),
            ] {
                let link = format!("otpauth://totp/a?secret={key}&algorithm={name}&digits=8");
                let secret = TotpSecret::parse(&link).unwrap();
                assert_eq!(secret.code_at(at(time)).0.as_str(), code, "{name} {time}");
            }
        }
    }

    #[test]
    fn a_secret_is_read_however_it_was_copied() {
        let code = |text: &str| TotpSecret::parse(text).unwrap().code_at(at(59));
        let plain = code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!((plain.0.as_str(), plain.1), ("287082", 1));
        for text in [
            "gezd gnbv gy3t qojq gezd gnbv gy3t qojq",
            " GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ\n",
            "otpauth://totp/ACME:bob@web?secret=gezdgnbvgy3tqojqgezdgnbvgy3tqojq&issuer=ACME",
            "OTPAUTH://TOTP/x?issuer=a%20b&Secret=GEZDGNBV+GY3TQOJQ%20GEZDGNBVGY3TQOJQ#frag",
        ] {
            assert_eq!(code(text), plain, "{text}");
        }
        // Padding may be there or not.
        assert_eq!(code("GEZDGNBVGY======"), code("GEZDGNBVGY"));
        let long = code("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=60");
        assert_eq!((long.0.as_str(), long.1), ("755224", 1));
    }

    #[test]
    fn everything_else_is_an_error_that_does_not_quote_the_secret() {
        const S: &str = "GEZDGNBVGY3TQOJQ";
        let too_long = "A".repeat(MAX_INPUT + 1);
        for (text, part) in [
            ("", "empty"),
            ("A", "too short"),
            ("====", "empty"),
            ("GEZD=GNBV", "letters A to Z"),
            ("GEZDGNB1", "letters A to Z"),
            ("пароль", "letters A to Z"),
            (too_long.as_str(), "too long"),
            ("https://example.com", "not a one-time code link"),
            ("otpauth-migration://offline?data=x", "not a one-time code"),
            ("otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ&counter=1", "HOTP"),
            (
                "otpauth://steam/x?secret=GEZDGNBVGY3TQOJQ",
                "not a one-time",
            ),
            ("otpauth://totp/x", "no secret"),
            ("otpauth://totp/x?secret=", "empty"),
            ("otpauth://totp/x?secret=%ff", "cannot be read"),
            ("otpauth://totp/x?secret=GEZDGNBV&digits=5", "digits"),
            ("otpauth://totp/x?secret=GEZDGNBV&digits=9", "digits"),
            ("otpauth://totp/x?secret=GEZDGNBV&period=14", "period"),
            ("otpauth://totp/x?secret=GEZDGNBV&period=121", "period"),
            ("otpauth://totp/x?secret=GEZDGNBV&period=0", "period"),
            (
                "otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5",
                "algorithm",
            ),
        ] {
            let error = TotpSecret::parse(text).unwrap_err();
            assert!(error.contains(part), "{text}: {error}");
            assert!(!error.contains(S));
        }
    }

    #[test]
    fn debug_shows_no_secret() {
        let secret = TotpSecret::parse("GEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(format!("{secret:?}"), "TotpSecret([redacted])");
    }

    #[test]
    fn a_code_is_given_once_and_never_late_in_its_period() {
        // Its own secret: the list of used periods is one for the process.
        let secret = TotpSecret::parse("MFRGGZDFMZTWQ2LK").unwrap();
        let wait = |seconds| Err(Duration::from_secs(seconds));
        assert_eq!(secret.claim_code(at(58)), wait(2));
        assert_eq!(secret.claim_code(at(60)), Ok(secret.code_at(at(60)).0));
        assert_eq!(secret.claim_code(at(61)), wait(29));
        assert_eq!(secret.claim_code(at(89)), wait(1));
        assert!(secret.claim_code(at(90)).is_ok());
        // Another host's secret has codes of its own.
        let other = TotpSecret::parse("NRXXEZLNEBUXA43V").unwrap();
        assert!(other.claim_code(at(90)).is_ok());
    }

    #[test]
    fn a_prompt_is_told_by_its_words() {
        for prompt in [
            "Verification code: ",
            "One-time password (OATH) for `bob': ",
            "Enter OTP:",
            "Google Authenticator code:",
            "Token: ",
            "Enter PASSCODE:",
            "2FA code:",
            "MFA code: ",
            "bob@web's TOTP: ",
        ] {
            assert_eq!(prompt_kind(prompt), PromptKind::Code, "{prompt}");
        }
        for prompt in [
            "Password: ",
            "(current) UNIX password: ",
            "backup@mail's password:",
        ] {
            assert_eq!(prompt_kind(prompt), PromptKind::Password, "{prompt}");
        }
        for prompt in [
            "New password: ",
            "Retype new UNIX password: ",
            "Enter new PIN for your token:",
            "Enter PIN: ",
            "PIN + token code:",
            "Password and verification code: ",
            "Password+OTP:",
            "Touch your YubiKey for the OTP",
            "Passcode or option (1-3): ",
            "Enter the verification code sent to b***@example.com:",
            "SMS verification code:",
            "Wait for the token to change, then enter the next tokencode:",
            "Backup verification code:",
            "Code: ",
            "Challenge: ",
            "",
        ] {
            assert_eq!(prompt_kind(prompt), PromptKind::Other, "{prompt}");
        }
    }
}
