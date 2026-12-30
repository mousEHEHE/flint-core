//! The client against a server that behaves unusually: several sign-in steps, channels
//! nobody asked for.

use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet};

use super::*;
use crate::certificate::tests::{signed, FOREVER};
use russh::keys::ssh_key::certificate::CertType;

/// Accepts any key, then wants `second` as well. Once in, opens channels to the client.
struct OddServer {
    second: Option<MethodKind>,
    /// What came of each channel the server opened.
    opened: async_channel::Sender<(&'static str, bool)>,
}

impl OddServer {
    /// A right key alone is enough, or half of the sign-in.
    fn after_key(&self) -> Auth {
        match self.second {
            Some(method) => Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[method][..])),
                partial_success: true,
            },
            None => Auth::Accept,
        }
    }
}

impl server::Handler for OddServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(self.after_key())
    }

    async fn auth_password(&mut self, _: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(match password {
            "second" => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _: &str,
        _: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(mut answers) = response else {
            return Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Code: ".into(), true)].into(),
            });
        };
        Ok(match answers.next().as_deref() {
            Some(b"second") => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        let (handle, opened) = (session.handle(), self.opened.clone());
        tokio::spawn(async move {
            let agent = handle.channel_open_agent().await.is_ok();
            let _ = opened.send(("agent", agent)).await;
            let tcp = handle.channel_open_forwarded_tcpip("127.0.0.1", 80, "127.0.0.1", 1);
            let _ = opened.send(("forward", tcp.await.is_ok())).await;
            let x11 = handle.channel_open_x11("127.0.0.1", 1).await.is_ok();
            let _ = opened.send(("x11", x11)).await;
            let session = handle.channel_open_session().await.is_ok();
            let _ = opened.send(("session", session)).await;
        });
        Ok(())
    }
}

/// Signs in with a key and gives `answer` to every question. Returns the result, the
/// questions asked, and what came of the channels the server opened.
async fn sign_in(
    second: Option<MethodKind>,
    answer: &str,
) -> (
    Result<SshConnection, AuthError>,
    Vec<String>,
    async_channel::Receiver<(&'static str, bool)>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (opened, opened_rx) = async_channel::unbounded();
    let mut config = server::Config::default();
    config.keys = vec![ed25519_key()];
    config.auth_rejection_time = Duration::ZERO;
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let server = OddServer { second, opened };
        let session = server::run_stream(Arc::new(config), stream, server).await;
        let _ = session.unwrap().await;
    });

    let key = ed25519_key().to_openssh(keys::ssh_key::LineEnding::LF);
    let connection = SshConnection::spawn(SshRoute {
        jumps: Vec::new(),
        target: SshHop {
            entry_id: "test".into(),
            label: String::new(),
            host: "127.0.0.1".into(),
            port,
            username: "test".into(),
            credential: AuthCredential::PrivateKey {
                pem: key.unwrap(),
                passphrase: None,
                certificate: None,
            },
            expected_host_key: None,
            totp: None,
            forward_agent: false,
            forward_x11: None,
            is_legacy: false,
            text_encoding: None,
        },
        proxy: None,
    });
    let events = connection.subscribe_events();
    let mut asked = Vec::new();
    loop {
        match events.recv().await.unwrap() {
            SshConnectionEvent::Connected => return (Ok(connection), asked, opened_rx),
            SshConnectionEvent::AuthFailed { error, .. } => return (Err(error), asked, opened_rx),
            SshConnectionEvent::HostKeyPrompt(prompt) => prompt.reply.send(true).unwrap(),
            SshConnectionEvent::AuthPrompt(prompt) => {
                asked.extend(prompt.fields.iter().map(|field| field.text.clone()));
                let _ = prompt.reply.send(Some(vec![Zeroizing::new(answer.into())]));
            }
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_and_then_a_code_sign_in() {
    let (result, asked, _) = sign_in(Some(MethodKind::KeyboardInteractive), "second").await;
    assert!(result.is_ok());
    assert_eq!(asked, ["Code: "]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_and_then_a_password_sign_in() {
    let (result, asked, _) = sign_in(Some(MethodKind::Password), "second").await;
    assert!(result.is_ok());
    assert_eq!(asked, ["Password: "]);

    let (result, asked, _) = sign_in(Some(MethodKind::Password), "wrong").await;
    assert!(matches!(result, Err(AuthError::KbdInteractiveRejected)));
    assert_eq!(asked.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn channels_nobody_asked_for_are_refused() {
    let (connection, _, opened) = sign_in(None, "").await;
    let connection = connection.unwrap();
    // The server opens its channels when it sees this one; what comes of it is no matter.
    let _exec = connection.open_exec("true".into()).await;
    for kind in ["agent", "forward", "x11", "session"] {
        let answer = tokio::time::timeout(Duration::from_secs(10), opened.recv()).await;
        assert_eq!(answer.unwrap().unwrap(), (kind, false));
    }
}

/// Signs in to a server that has only `kex` and `cipher`.
async fn sign_in_to_old(
    kex: russh::kex::Name,
    cipher: russh::cipher::Name,
    is_legacy: bool,
) -> Result<(), AuthError> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = server::Config::default();
    config.keys = vec![ed25519_key()];
    config.preferred.kex = vec![kex].into();
    config.preferred.cipher = vec![cipher].into();
    config.preferred.mac = vec![russh::mac::HMAC_SHA1].into();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (opened, _) = async_channel::unbounded();
        let server = OddServer {
            second: None,
            opened,
        };
        // The refused client makes it fail.
        if let Ok(session) = server::run_stream(Arc::new(config), stream, server).await {
            let _ = session.await;
        }
    });
    let connection = SshConnection::spawn(SshRoute {
        jumps: Vec::new(),
        target: SshHop {
            entry_id: "test".into(),
            label: String::new(),
            host: "127.0.0.1".into(),
            port,
            username: "test".into(),
            credential: some_key(),
            expected_host_key: None,
            totp: None,
            forward_agent: false,
            forward_x11: None,
            is_legacy,
            text_encoding: None,
        },
        proxy: None,
    });
    follow(&connection, no_answer).await.0
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_server_connects_only_when_the_host_is_marked_as_one() {
    use russh::{cipher, kex};
    for (kex, cipher) in [
        (kex::DH_G14_SHA1, cipher::AES_256_CBC),
        (kex::DH_GEX_SHA1, cipher::AES_192_CBC),
        (kex::DH_G1_SHA1, cipher::TRIPLE_DES_CBC),
        (kex::CURVE25519, cipher::AES_128_CBC),
        (kex::DH_G1_SHA1, cipher::AES_256_CTR),
    ] {
        let name = format!("{} {}", kex.as_ref(), cipher.as_ref());
        match sign_in_to_old(kex, cipher, false).await {
            Err(AuthError::ConnectionFailed(text)) => assert_eq!(text, ONLY_OLD_ALGORITHMS),
            other => panic!("{name}: {other:?}"),
        }
        let result = sign_in_to_old(kex, cipher, true).await;
        assert!(result.is_ok(), "{name}: {result:?}");
    }
    // Marking the host would not help here.
    let unknown = kex::DH_G18_SHA512;
    for is_legacy in [false, true] {
        match sign_in_to_old(unknown, cipher::AES_256_CTR, is_legacy).await {
            Err(AuthError::ConnectionFailed(text)) => {
                assert_eq!(text, "No common key exchange algorithm");
            }
            other => panic!("{other:?}"),
        }
    }
}

const CODE_SECRET: &str = "otpauth://totp/x?secret=";

/// Wants a password it always refuses or a key, and then `prompts` answered.
struct CodeServer {
    prompts: Vec<&'static str>,
    secret: TotpSecret,
    /// Whether a refused answer may be given again.
    can_ask_again: bool,
    answers: async_channel::Sender<Vec<String>>,
}

impl CodeServer {
    fn go_on_with(method: MethodKind, partial_success: bool) -> Auth {
        Auth::Reject {
            proceed_with_methods: Some(MethodSet::from(&[method][..])),
            partial_success,
        }
    }

    fn is_right(&self, prompt: &str, answer: &str) -> bool {
        match prompt_kind(prompt) {
            PromptKind::Code => {
                let now = std::time::SystemTime::now();
                [now, now - Duration::from_secs(2)]
                    .iter()
                    .any(|at| self.secret.code_at(*at).0.as_str() == answer)
            }
            _ => answer == "pw",
        }
    }
}

impl server::Handler for CodeServer {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Self::go_on_with(MethodKind::KeyboardInteractive, true))
    }

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Self::go_on_with(MethodKind::KeyboardInteractive, false))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _: &str,
        _: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(answers) = response else {
            let prompts = self.prompts.iter().map(|text| ((*text).into(), false));
            return Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: prompts.collect::<Vec<_>>().into(),
            });
        };
        let answers: Vec<String> = answers
            .map(|answer| String::from_utf8_lossy(&answer).into_owned())
            .collect();
        let is_right = answers.len() == self.prompts.len()
            && (self.prompts.iter().zip(&answers)).all(|(p, a)| self.is_right(p, a));
        let _ = self.answers.send(answers).await;
        Ok(match (is_right, self.can_ask_again) {
            (true, _) => Auth::Accept,
            (false, true) => Self::go_on_with(MethodKind::KeyboardInteractive, false),
            (false, false) => Self::go_on_with(MethodKind::PublicKey, false),
        })
    }
}

/// A sign-in to a [`CodeServer`], and what the server was answered.
async fn code_sign_in(
    prompts: &[&'static str],
    credential: AuthCredential,
    (secret, server_secret): (&str, &str),
    can_ask_again: bool,
) -> (SshConnection, async_channel::Receiver<Vec<String>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (answers, answers_rx) = async_channel::unbounded();
    let server = CodeServer {
        prompts: prompts.to_vec(),
        secret: TotpSecret::parse(server_secret).unwrap(),
        can_ask_again,
        answers,
    };
    let mut config = server::Config::default();
    config.keys = vec![ed25519_key()];
    config.auth_rejection_time = Duration::ZERO;
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let session = server::run_stream(Arc::new(config), stream, server).await;
        let _ = session.unwrap().await;
    });
    let connection = SshConnection::spawn(SshRoute {
        jumps: Vec::new(),
        target: SshHop {
            entry_id: "test".into(),
            label: String::new(),
            host: "127.0.0.1".into(),
            port,
            username: "test".into(),
            credential,
            expected_host_key: None,
            totp: Some(TotpSecret::parse(secret).unwrap()),
            forward_agent: false,
            forward_x11: None,
            is_legacy: false,
            text_encoding: None,
        },
        proxy: None,
    });
    (connection, answers_rx)
}

fn some_key() -> AuthCredential {
    let key = ed25519_key().to_openssh(keys::ssh_key::LineEnding::LF);
    AuthCredential::PrivateKey {
        pem: key.unwrap(),
        passphrase: None,
        certificate: None,
    }
}

/// How a sign-in went on.
#[derive(Default)]
struct Course {
    asked: Vec<String>,
    notes: Vec<String>,
    waits: usize,
}

/// Follows a sign-in to its end, giving `answer` to every question.
async fn follow(
    connection: &SshConnection,
    answer: impl Fn(&str) -> String,
) -> (Result<(), AuthError>, Course) {
    let events = connection.subscribe_events();
    let mut course = Course::default();
    loop {
        match events.recv().await.unwrap() {
            SshConnectionEvent::Connected => return (Ok(()), course),
            SshConnectionEvent::AuthFailed { error, .. } => return (Err(error), course),
            SshConnectionEvent::HostKeyPrompt(prompt) => prompt.reply.send(true).unwrap(),
            SshConnectionEvent::WaitingForCode { .. } => course.waits += 1,
            SshConnectionEvent::AuthPrompt(prompt) => {
                let texts = prompt.fields.iter().map(|field| field.text.clone());
                let answers = prompt
                    .fields
                    .iter()
                    .map(|f| Zeroizing::new(answer(&f.text)));
                let answers = answers.collect();
                course.asked.extend(texts);
                course.notes.push(prompt.instructions.clone());
                let _ = prompt.reply.send(Some(answers));
            }
            _ => {}
        }
    }
}

fn no_answer(_: &str) -> String {
    String::new()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_code_secret_answers_the_second_step() {
    let secret = &format!("{CODE_SECRET}MFSWCYLBMFQWCYLB&digits=8");
    let prompts = ["Verification code: "];
    let (connection, _) = code_sign_in(&prompts, some_key(), (secret, secret), true).await;
    let (result, course) = follow(&connection, no_answer).await;
    assert!(result.is_ok(), "{result:?}");
    assert!(course.asked.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mixed_request_asks_only_for_what_is_not_known() {
    let prompts = ["Password: ", "Verification code: "];
    let secret = &format!("{CODE_SECRET}MJRGEYTCMJRGEYTC&digits=8");
    let password = AuthCredential::Password(Zeroizing::new("pw".into()));
    let (connection, answers) = code_sign_in(&prompts, password, (secret, secret), true).await;
    let (result, course) = follow(&connection, no_answer).await;
    assert!(result.is_ok(), "{result:?}");
    assert!(course.asked.is_empty());
    assert_eq!(answers.recv().await.unwrap()[0], "pw");

    let secret = &format!("{CODE_SECRET}MNRWGY3DMNRWGY3D&digits=8");
    let (connection, _) = code_sign_in(&prompts, some_key(), (secret, secret), true).await;
    let (result, course) = follow(&connection, |_| "pw".to_string()).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(course.asked, ["Password: "]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_code_is_tried_once_and_then_the_user_is_asked() {
    let wrong = &format!("{CODE_SECRET}MRSGIZDEMRSGIZDE&digits=8");
    let right = &format!("{CODE_SECRET}MVSWKZLFMVSWKZLF&digits=8");
    let prompts = ["Verification code: "];
    let (connection, answers) = code_sign_in(&prompts, some_key(), (wrong, right), true).await;
    let typed = |_: &str| {
        let secret = TotpSecret::parse(right).unwrap();
        secret.code_at(std::time::SystemTime::now()).0.to_string()
    };
    let (result, course) = follow(&connection, typed).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(course.asked, prompts);
    assert_eq!(course.notes, [CODE_REFUSED_NOTE]);
    assert_eq!(answers.len(), 2);

    // Wrong again, by hand: that is the end.
    let wrong = &format!("{CODE_SECRET}MZTGMZTGMZTGMZTG&digits=8");
    let (connection, answers) = code_sign_in(&prompts, some_key(), (wrong, right), true).await;
    let (result, _) = follow(&connection, no_answer).await;
    assert!(matches!(result, Err(AuthError::KbdInteractiveRejected)));
    assert_eq!(answers.len(), 2);

    let wrong = &format!("{CODE_SECRET}M5TWOZ3HM5TWOZ3H&digits=8");
    let (connection, _) = code_sign_in(&prompts, some_key(), (wrong, right), false).await;
    let (result, course) = follow(&connection, no_answer).await;
    let error = result.unwrap_err();
    assert!(matches!(error, AuthError::CodeRefused));
    assert!(error.to_string().contains("clock"));
    assert!(course.asked.is_empty());
}

/// As right after a reconnect: the code of this period is spent.
async fn sign_in_with_a_spent_code(
    secret: &str,
) -> (SshConnection, async_channel::Receiver<Vec<String>>) {
    let _ = TotpSecret::parse(secret)
        .unwrap()
        .claim_code(std::time::SystemTime::now());
    code_sign_in(&["Token: "], some_key(), (secret, secret), true).await
}

#[tokio::test(flavor = "multi_thread")]
async fn closing_the_connection_ends_the_wait_for_a_code() {
    let secret = &format!("{CODE_SECRET}NBUGQ2DINBUGQ2DI&period=120");
    let (connection, answers) = sign_in_with_a_spent_code(secret).await;
    let events = connection.subscribe_events();
    loop {
        match events.recv().await.unwrap() {
            SshConnectionEvent::WaitingForCode { entry_id, wait } => {
                assert_eq!(entry_id, "test");
                assert!(wait <= Duration::from_secs(120));
                break;
            }
            SshConnectionEvent::HostKeyPrompt(prompt) => prompt.reply.send(true).unwrap(),
            _ => panic!("no wait"),
        }
    }
    drop((connection, events));
    // The server's side ends with the connection, so nothing is left waiting.
    let ended = tokio::time::timeout(Duration::from_secs(3), answers.recv()).await;
    assert!(ended.expect("the connection is still open").is_err());
}

/// Run by hand, it takes up to a minute: longer than the limit on a sign-in.
#[ignore]
#[tokio::test(flavor = "multi_thread")]
async fn a_spent_code_is_followed_by_the_next_one() {
    let secret = &format!("{CODE_SECRET}NFUWS2LJNFUWS2LJ&period=60");
    let (connection, answers) = sign_in_with_a_spent_code(secret).await;
    let (result, course) = follow(&connection, no_answer).await;
    assert!(result.is_ok(), "{result:?}");
    assert!(course.waits > 0 && course.asked.is_empty());
    assert_eq!(answers.len(), 1);
}

/// Takes a certificate, a key alone, both or neither, and notes what it was offered.
struct CertificateServer {
    takes_certificate: bool,
    takes_key: bool,
    /// The certificate is right, but a password is wanted as well.
    is_half: bool,
    /// The signature of the last offer.
    signature: String,
    tried: async_channel::Sender<String>,
}

impl server::Handler for CertificateServer {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _: &str,
        offer: server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.signature = offer.algorithm.to_string();
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let _ = self.tried.send(format!("key {}", self.signature)).await;
        Ok(match self.takes_key {
            true => Auth::Accept,
            false => Auth::reject(),
        })
    }

    async fn auth_openssh_certificate(
        &mut self,
        _: &str,
        _: &Certificate,
    ) -> Result<Auth, Self::Error> {
        let tried = format!("certificate {}", self.signature);
        let _ = self.tried.send(tried).await;
        if self.is_half {
            return Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::Password][..])),
                partial_success: true,
            });
        }
        Ok(match self.takes_certificate {
            true => Auth::Accept,
            false => Auth::reject(),
        })
    }

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }
}

/// Signs in to a server that takes (a certificate, a key alone). Returns what it was offered.
async fn sign_in_with_certificate(
    key: &keys::PrivateKey,
    certificate: String,
    (takes_certificate, takes_key): (bool, bool),
    is_half: bool,
) -> (Result<(), AuthError>, Vec<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tried, tried_rx) = async_channel::unbounded();
    let mut config = server::Config::default();
    config.keys = vec![ed25519_key()];
    config.auth_rejection_time = Duration::ZERO;
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let server = CertificateServer {
            takes_certificate,
            takes_key,
            is_half,
            signature: String::new(),
            tried,
        };
        let session = server::run_stream(Arc::new(config), stream, server).await;
        let _ = session.unwrap().await;
    });
    let connection = SshConnection::spawn(SshRoute {
        jumps: Vec::new(),
        target: SshHop {
            entry_id: "test".into(),
            label: String::new(),
            host: "127.0.0.1".into(),
            port,
            username: "test".into(),
            credential: AuthCredential::PrivateKey {
                pem: key.to_openssh(keys::ssh_key::LineEnding::LF).unwrap(),
                passphrase: None,
                certificate: Some(certificate),
            },
            expected_host_key: None,
            totp: None,
            forward_agent: false,
            forward_x11: None,
            is_legacy: false,
            text_encoding: None,
        },
        proxy: None,
    });
    let (result, _) = follow(&connection, no_answer).await;
    let tried = std::iter::from_fn(|| tried_rx.try_recv().ok()).collect();
    (result, tried)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_is_offered_before_the_key_alone() {
    let ed25519 = ed25519_key();
    let rsa = include_str!("../../tests/fixtures/keys/rsa");
    let rsa = keys::decode_secret_key(rsa, None).unwrap();
    for (key, certificate, alone) in [
        (&ed25519, "certificate ssh-ed25519", "key ssh-ed25519"),
        // Never the SHA-1 signature with a server that knows better.
        (&rsa, "certificate rsa-sha2-512", "key rsa-sha2-512"),
    ] {
        let line = signed(key.public_key(), CertType::User, FOREVER);
        let try_with = |takes, is_half| sign_in_with_certificate(key, line.clone(), takes, is_half);

        let (result, tried) = try_with((true, false), false).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(tried, [certificate]);

        let (result, tried) = try_with((false, true), false).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(tried, [certificate, alone]);

        let (result, _) = try_with((false, false), false).await;
        assert!(
            matches!(result, Err(AuthError::KeyRejected(_))),
            "{result:?}"
        );

        // Half of the sign-in: the key alone is not tried after it.
        let (result, tried) = try_with((false, true), true).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(tried, [certificate]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_names_the_date_of_a_certificate_that_does_not_count_now() {
    let key = ed25519_key();
    let line = |valid| signed(key.public_key(), CertType::User, valid);
    let far = 4_000_000_000;
    let refused = |line| sign_in_with_certificate(&key, line, (true, false), false);

    let (result, _) = refused(line((1, 1_760_000_000))).await;
    let date = date_and_minute(1_760_000_000);
    assert_eq!(
        result.unwrap_err().to_string(),
        format!("the server rejected this key for user 'test'. Its certificate expired on {date}")
    );
    let (result, _) = refused(line((far, u64::MAX))).await;
    let text = result.unwrap_err().to_string();
    assert!(text.contains(&format!("valid only from {}", date_and_minute(far as i64))));

    // The key alone still signs in.
    let (result, tried) = sign_in_with_certificate(&key, line((1, 2)), (true, true), false).await;
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(tried, ["key ssh-ed25519"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_certificate_that_does_not_fit_is_ignored() {
    let key = ed25519_key();
    let foreign = signed(ed25519_key().public_key(), CertType::User, FOREVER);
    let for_host = signed(key.public_key(), CertType::Host, FOREVER);
    for certificate in ["garbage".to_string(), foreign, for_host] {
        let (result, tried) =
            sign_in_with_certificate(&key, certificate, (true, true), false).await;
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(tried, ["key ssh-ed25519"]);
    }
}

#[test]
fn a_new_certificate_reaches_every_hop_with_its_key() {
    let hop = |credential| SshHop {
        entry_id: "test".into(),
        label: String::new(),
        host: "h".into(),
        port: 22,
        username: "u".into(),
        credential,
        expected_host_key: None,
        totp: None,
        forward_agent: false,
        forward_x11: None,
        is_legacy: false,
        text_encoding: None,
    };
    let key = some_key();
    let AuthCredential::PrivateKey { pem, .. } = key.clone() else {
        unreachable!()
    };
    let mut route = SshRoute {
        jumps: vec![
            hop(key.clone()),
            hop(AuthCredential::Agent),
            hop(some_key()),
        ],
        target: hop(key),
        proxy: None,
    };
    route.set_certificate(&pem, Some("new"));
    let certificates = route.hops().map(|hop| match &hop.credential {
        AuthCredential::PrivateKey { certificate, .. } => certificate.as_deref(),
        _ => None,
    });
    let certificates: Vec<_> = certificates.collect();
    assert_eq!(certificates, [Some("new"), None, None, Some("new")]);
}

/// Gives a shell and tells what it was asked for, with a handle to open X11 channels.
struct X11Host {
    allows_x11: bool,
    asked: async_channel::Sender<(String, server::Handle)>,
}

impl X11Host {
    fn answer(&self, what: String, is_agreed: bool, channel: ChannelId, session: &mut Session) {
        let _ = self.asked.try_send((what, session.handle()));
        let _ = match is_agreed {
            true => session.channel_success(channel),
            false => session.channel_failure(channel),
        };
    }
}

impl server::Handler for X11Host {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.answer("pty".into(), true, channel, session);
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        is_single: bool,
        protocol: &str,
        cookie: &str,
        screen: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let what = format!("x11 {is_single} {protocol} {screen} {cookie}");
        self.answer(what, self.allows_x11, channel, session);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.answer("shell".into(), true, channel, session);
        let _ = session.data(channel, &b"1\r\n2\r\n$ "[..]);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.answer("exec".into(), true, channel, session);
        let _ = session.data(channel, &b"flint-tmux:created\n"[..]);
        Ok(())
    }
}

/// An X server on this computer, as `DISPLAY` names it, and its Xauthority file.
struct FakeXServer {
    listener: tokio::net::TcpListener,
    dir: tempfile::TempDir,
}

const REAL_COOKIE: [u8; 16] = *b"the real cookie!";

impl FakeXServer {
    async fn new() -> Self {
        Self {
            listener: tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn display(&self, has_cookie: bool) -> LocalDisplay {
        use crate::x11_forward::tests::authority_entry;
        let number = (self.listener.local_addr().unwrap().port() - 6000).to_string();
        let path = self.dir.path().join("Xauthority");
        if has_cookie {
            let entry = authority_entry(256, b"mac", &number, X11_COOKIE, &REAL_COOKIE);
            std::fs::write(&path, entry).unwrap();
        }
        LocalDisplay::new(Some(&format!("127.0.0.1:{number}.3")), Some(path))
    }
}

const X11_COOKIE: &str = "MIT-MAGIC-COOKIE-1";

/// The first packet of an X program.
fn x11_setup(order: u8, cookie: &[u8]) -> Vec<u8> {
    let number = |number: u16| match order {
        b'B' => number.to_be_bytes(),
        _ => number.to_le_bytes(),
    };
    let mut setup = vec![order, 0];
    for value in [11, 0, X11_COOKIE.len() as u16, cookie.len() as u16, 0] {
        setup.extend(number(value));
    }
    setup.extend(X11_COOKIE.as_bytes());
    setup.extend([0, 0]);
    setup.extend(cookie);
    setup
}

/// Signs in to an [`X11Host`]. Returns what it is asked for from now on.
async fn sign_in_to_x11_host(
    allows_x11: bool,
    forward_x11: Option<LocalDisplay>,
) -> (
    SshConnection,
    async_channel::Receiver<(String, server::Handle)>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (asked, asked_rx) = async_channel::unbounded();
    let mut config = server::Config::default();
    config.keys = vec![ed25519_key()];
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let host = X11Host { allows_x11, asked };
        let session = server::run_stream(Arc::new(config), stream, host).await;
        let _ = session.unwrap().await;
    });
    let connection = SshConnection::spawn(SshRoute {
        jumps: Vec::new(),
        target: SshHop {
            entry_id: "test".into(),
            label: String::new(),
            host: "127.0.0.1".into(),
            port,
            username: "test".into(),
            credential: some_key(),
            expected_host_key: None,
            totp: None,
            forward_agent: false,
            forward_x11,
            is_legacy: false,
            text_encoding: None,
        },
        proxy: None,
    });
    follow(&connection, no_answer).await.0.unwrap();
    (connection, asked_rx)
}

/// What the server was asked for, `last` included.
async fn asked_until(
    last: &str,
    asked: &async_channel::Receiver<(String, server::Handle)>,
) -> (Vec<String>, server::Handle) {
    let mut texts = Vec::new();
    loop {
        let (text, handle) = soon(asked.recv()).await.unwrap();
        texts.push(text);
        if texts.last().is_some_and(|text| text == last) {
            return (texts, handle);
        }
    }
}

/// The cookie the server got, from what it was asked for.
fn given_cookie(asked: &str) -> Vec<u8> {
    let hex = asked.rsplit(' ').next().unwrap();
    let bytes = (0..hex.len()).step_by(2);
    bytes
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

async fn soon<T>(what: impl std::future::Future<Output = T>) -> T {
    let limit = Duration::from_secs(10);
    tokio::time::timeout(limit, what).await.expect("in time")
}

async fn next_x11_failure(connection: &SshConnection) -> String {
    let events = connection.subscribe_events();
    loop {
        if let SshConnectionEvent::X11Failed { reason } = soon(events.recv()).await.unwrap() {
            return reason;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_on_the_server_reaches_the_x_server_with_the_real_cookie() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let x_server = FakeXServer::new().await;
    let (connection, asked) = sign_in_to_x11_host(true, Some(x_server.display(true))).await;
    let _exec = connection.open_exec("true".into()).await.unwrap();
    let _shell = connection.open_shell(24, 80, None).await.unwrap();
    let (texts, handle) = asked_until("shell", &asked).await;
    // Once, for the shell and not for the command.
    let kinds: Vec<_> = texts.iter().map(|t| t.split(' ').next().unwrap()).collect();
    assert_eq!(kinds, ["exec", "pty", "x11", "shell"]);
    assert!(texts[2].starts_with("x11 false MIT-MAGIC-COOKIE-1 3 "));
    let fake = given_cookie(&texts[2]);
    assert_eq!(fake.len(), 16);
    assert_ne!(fake, REAL_COOKIE);

    for order in *b"lB" {
        let channel = soon(handle.channel_open_x11("127.0.0.1", 1)).await.unwrap();
        let mut program = channel.into_stream();
        // In two pieces, and with the first request right behind.
        let setup = [&x11_setup(order, &fake)[..], b"request"].concat();
        program.write_all(&setup[..5]).await.unwrap();
        program.flush().await.unwrap();
        program.write_all(&setup[5..]).await.unwrap();
        let (mut x_server, _) = soon(x_server.listener.accept()).await.unwrap();
        let expected = [&x11_setup(order, &REAL_COOKIE)[..], b"request"].concat();
        let mut got = vec![0; expected.len()];
        soon(x_server.read_exact(&mut got)).await.unwrap();
        assert_eq!(got, expected);
        x_server.write_all(b"answer").await.unwrap();
        let mut answer = [0; 6];
        soon(program.read_exact(&mut answer)).await.unwrap();
        assert_eq!(&answer, b"answer");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_window_opens_after_x11_was_stopped() {
    let x_server = FakeXServer::new().await;
    let (connection, asked) = sign_in_to_x11_host(true, Some(x_server.display(true))).await;
    let _shell = connection.open_shell(24, 80, None).await.unwrap();
    let (_, handle) = asked_until("shell", &asked).await;
    soon(handle.channel_open_x11("127.0.0.1", 1)).await.unwrap();

    connection.stop_x11().await;
    // Comes after the stop, so once it is answered the stop has been handled.
    let _exec = connection.open_exec("true".into()).await.unwrap();
    assert!(soon(handle.channel_open_x11("127.0.0.1", 1)).await.is_err());
    // A shell opened from now on does not ask for windows.
    let _next = connection.open_shell(24, 80, None).await.unwrap();
    let (texts, _) = asked_until("shell", &asked).await;
    assert!(
        !texts.iter().any(|text| text.starts_with("x11")),
        "{texts:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_program_without_the_right_cookie_never_reaches_the_x_server() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let x_server = FakeXServer::new().await;
    let (connection, asked) = sign_in_to_x11_host(true, Some(x_server.display(true))).await;
    let _shell = connection.open_shell(24, 80, None).await.unwrap();
    let (texts, handle) = asked_until("shell", &asked).await;
    let fake = given_cookie(texts.iter().find(|text| text.starts_with("x11")).unwrap());
    let mut almost = fake.clone();
    almost[15] ^= 1;
    let mut other_protocol = x11_setup(b'l', &fake);
    other_protocol[12] = b'X';
    let mut too_long = x11_setup(b'l', &fake);
    too_long[6..10].fill(0xff);
    for setup in [
        x11_setup(b'l', &almost),
        x11_setup(b'B', &REAL_COOKIE),
        x11_setup(b'l', b""),
        x11_setup(b'x', &fake),
        other_protocol,
        too_long,
    ] {
        let channel = soon(handle.channel_open_x11("127.0.0.1", 1)).await.unwrap();
        let mut program = channel.into_stream();
        program.write_all(&setup).await.unwrap();
        let mut answer = Vec::new();
        let _ = soon(program.read_to_end(&mut answer)).await;
        assert!(answer.is_empty());
    }
    let reached = tokio::time::timeout(Duration::from_millis(100), x_server.listener.accept());
    assert!(reached.await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_x_server_without_a_saved_cookie_is_reached_without_one() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let x_server = FakeXServer::new().await;
    let (connection, asked) = sign_in_to_x11_host(true, Some(x_server.display(false))).await;
    // The tmux path asks for it as well.
    let (_shell, start) = (connection
        .open_tmux_shell(24, 80, "flint".into(), None, None)
        .await)
        .unwrap();
    assert_eq!(start, TmuxStart::Created);
    let (texts, handle) = asked_until("exec", &asked).await;
    let kinds: Vec<_> = texts.iter().map(|t| t.split(' ').next().unwrap()).collect();
    assert_eq!(kinds, ["pty", "x11", "exec"]);

    let channel = handle.channel_open_x11("127.0.0.1", 1);
    let mut program = soon(channel).await.unwrap().into_stream();
    let setup = x11_setup(b'l', &given_cookie(&texts[1]));
    program.write_all(&setup).await.unwrap();
    let (mut x_server, _) = soon(x_server.listener.accept()).await.unwrap();
    let mut got = [0; 12];
    soon(x_server.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, *b"l\0\x0b\0\0\0\0\0\0\0\0\0");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_x_server_is_told() {
    use tokio::io::AsyncWriteExt as _;
    let x_server = FakeXServer::new().await;
    let display = x_server.display(true);
    drop(x_server);
    let (connection, asked) = sign_in_to_x11_host(true, Some(display)).await;
    let _shell = connection.open_shell(24, 80, None).await.unwrap();
    let (texts, handle) = asked_until("shell", &asked).await;
    let fake = given_cookie(texts.iter().find(|text| text.starts_with("x11")).unwrap());
    let channel = handle.channel_open_x11("127.0.0.1", 1);
    let mut program = soon(channel).await.unwrap().into_stream();
    program.write_all(&x11_setup(b'l', &fake)).await.unwrap();
    let reason = next_x11_failure(&connection).await;
    assert!(reason.contains("no X server answers"), "{reason}");
    assert!(reason.contains(crate::x11_forward::X_SERVER.unwrap_or("an X server")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_refuses_x11_still_gives_a_shell_and_is_told() {
    let x_server = FakeXServer::new().await;
    let (connection, _) = sign_in_to_x11_host(false, Some(x_server.display(true))).await;
    assert!(connection.open_shell(24, 80, None).await.is_ok());
    let reason = next_x11_failure(&connection).await;
    assert!(reason.contains("X11Forwarding yes"), "{reason}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_without_x11_is_neither_asked_nor_let_in() {
    let (connection, asked) = sign_in_to_x11_host(true, None).await;
    let _shell = connection.open_shell(24, 80, None).await.unwrap();
    let (texts, handle) = asked_until("shell", &asked).await;
    assert_eq!(texts, ["pty", "shell"]);
    let opened = soon(handle.channel_open_x11("127.0.0.1", 1)).await;
    assert!(opened.is_err());
}

async fn text_until(shell: &ShellHandle, expected: &str) {
    let events = shell.subscribe();
    let waiting = async {
        while shell.all_text().await.as_deref() != Some(expected) {
            events.recv().await.unwrap();
        }
    };
    let waited = tokio::time::timeout(Duration::from_secs(10), waiting).await;
    assert!(waited.is_ok(), "{:?}", shell.all_text().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_output_stays_when_the_connection_drops_and_comes_back() {
    let (first, asked) = sign_in_to_x11_host(false, None).await;
    let old = first.open_shell(24, 80, None).await.unwrap();
    text_until(&old, "1\n2\n$").await;
    let (_, server) = asked_until("shell", &asked).await;
    let events = first.subscribe_events();
    let reason = russh::Disconnect::ByApplication;
    let _ = server
        .disconnect(reason, String::new(), String::new())
        .await;
    while !matches!(
        soon(events.recv()).await,
        Ok(SshConnectionEvent::Disconnected) | Err(_)
    ) {}

    let (second, _asked) = sign_in_to_x11_host(false, None).await;
    let previous = PreviousScreen {
        shell: old,
        note: "back".to_string(),
    };
    let new = second
        .open_shell_after(Some(previous), 30, 90, None)
        .await
        .unwrap();
    text_until(&new, "1\n2\n$\nback\n1\n2\n$").await;
}
