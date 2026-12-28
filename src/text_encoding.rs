//! Terminal text of old servers and devices that do not speak UTF-8.

use encoding_rs::{Decoder, EncoderResult, Encoding};
use zeroize::Zeroizing;

pub type TextEncoding = &'static Encoding;

/// With the names people know them by. The vault keeps `Encoding::name`, which never changes.
pub static TEXT_ENCODINGS: [(TextEncoding, &str); 12] = [
    (encoding_rs::WINDOWS_1251, "Windows-1251"),
    (encoding_rs::KOI8_R, "KOI8-R"),
    (encoding_rs::KOI8_U, "KOI8-U"),
    (encoding_rs::IBM866, "CP866"),
    (encoding_rs::WINDOWS_1250, "Windows-1250"),
    (encoding_rs::WINDOWS_1252, "Windows-1252 (Latin-1)"),
    (encoding_rs::ISO_8859_2, "ISO 8859-2"),
    (encoding_rs::GB18030, "GBK / GB18030"),
    (encoding_rs::BIG5, "Big5"),
    (encoding_rs::SHIFT_JIS, "Shift_JIS"),
    (encoding_rs::EUC_JP, "EUC-JP"),
    (encoding_rs::EUC_KR, "EUC-KR"),
];

/// `None` means UTF-8, also for a name that only a newer version knows.
pub fn find_encoding(name: Option<&str>) -> Option<TextEncoding> {
    let mut encodings = TEXT_ENCODINGS.iter().map(|(encoding, _)| *encoding);
    encodings.find(|encoding| Some(encoding.name()) == name)
}

/// The decoder keeps a character that is cut between two calls.
pub(crate) fn decode(decoder: &mut Decoder, bytes: &[u8]) -> Vec<u8> {
    let room = decoder
        .max_utf8_buffer_length(bytes.len())
        .expect("a packet is small");
    let mut text = String::with_capacity(room);
    let _ = decoder.decode_to_string(bytes, &mut text, false);
    text.into_bytes()
}

/// A character that the encoding lacks becomes `?`. An old mouse report passes as it is: its
/// bytes are positions and only look like text.
pub(crate) fn encode(encoding: TextEncoding, input: &[u8]) -> Zeroizing<Vec<u8>> {
    let text = match std::str::from_utf8(input) {
        Ok(text) if !input.starts_with(b"\x1b[M") => text,
        _ => return Zeroizing::new(input.to_vec()),
    };
    let mut encoder = encoding.new_encoder();
    // No encoding here needs more, so the buffer never moves and leaves no copy of a password.
    let mut encoded = Zeroizing::new(Vec::with_capacity(input.len() * 2));
    for character in text.chars() {
        let (mut utf8, mut bytes) = ([0; 4], [0; 8]);
        let character = character.encode_utf8(&mut utf8);
        let (result, _, length) =
            encoder.encode_from_utf8_without_replacement(character, &mut bytes, false);
        match result {
            EncoderResult::Unmappable(_) => encoded.push(b'?'),
            _ => encoded.extend_from_slice(&bytes[..length]),
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_pieces(encoding: TextEncoding, pieces: &[&[u8]]) -> String {
        let mut decoder = encoding.new_decoder_without_bom_handling();
        let decoded = pieces.iter().flat_map(|piece| decode(&mut decoder, piece));
        String::from_utf8(decoded.collect()).unwrap()
    }

    #[test]
    fn every_encoding_is_found_by_its_name_and_an_unknown_one_is_utf_8() {
        for (encoding, _) in TEXT_ENCODINGS {
            assert_eq!(find_encoding(Some(encoding.name())), Some(encoding));
        }
        assert_eq!(find_encoding(None), None);
        assert_eq!(find_encoding(Some("KOI9-X")), None);
        // Known to the library and not offered: it would garble plain English.
        assert_eq!(find_encoding(Some("UTF-16LE")), None);
    }

    #[test]
    fn a_character_cut_anywhere_is_read_whole() {
        for (encoding, text) in [
            (encoding_rs::GB18030, "中文 ok \u{20087}"),
            (encoding_rs::BIG5, "中文 ok"),
            (encoding_rs::SHIFT_JIS, "表示 ok"),
            (encoding_rs::EUC_JP, "日本 ok"),
            (encoding_rs::EUC_KR, "한국 ok"),
        ] {
            let bytes = encode(encoding, text.as_bytes());
            for cut in 0..=bytes.len() {
                let (start, end) = bytes.split_at(cut);
                assert_eq!(decode_pieces(encoding, &[start, end]), text, "cut at {cut}");
            }
        }
    }

    #[test]
    fn text_that_looks_like_a_byte_order_mark_stays_text() {
        let output: &[u8] = b"\xff\xfe\xc1";
        assert_eq!(decode_pieces(encoding_rs::KOI8_R, &[output]), "ЪЧа");
    }

    #[test]
    fn escape_sequences_around_text_stay_as_they_are() {
        // The second byte of 表 is a backslash, which also ends a title.
        let colored = "\x1b[1;31m表\x1b[0m\x1b]0;表\x1b\\\r\n";
        for encoding in [encoding_rs::SHIFT_JIS, encoding_rs::GB18030] {
            let bytes = encode(encoding, colored.as_bytes());
            assert!(bytes.starts_with(b"\x1b[1;31m") && bytes.ends_with(b"\x1b\\\r\n"));
            assert_eq!(decode_pieces(encoding, &[&bytes]), colored);
        }
        // A character that never ends does not take the sequence behind it.
        let broken = decode_pieces(encoding_rs::GB18030, &[b"\xd6", b"\x1b[0m"]);
        assert_eq!(broken, "\u{fffd}\x1b[0m");
    }

    #[test]
    fn typed_text_is_encoded_and_the_rest_passes() {
        let koi8 = |input: &[u8]| encode(encoding_rs::KOI8_R, input).to_vec();
        assert_eq!(koi8("Привет\r".as_bytes()), b"\xf0\xd2\xc9\xd7\xc5\xd4\r");
        assert_eq!(
            koi8("\x1b[200~да\x1b[201~".as_bytes()),
            b"\x1b[200~\xc4\xc1\x1b[201~"
        );
        assert_eq!(koi8("a中\u{1f600}b".as_bytes()), b"a??b");
        for report in [b"\x1b[M \xff\x21", b"\x1b[M \xc3\xa9"] {
            assert_eq!(koi8(report), report);
        }
    }

    #[test]
    fn encoded_text_never_outgrows_its_first_buffer() {
        for (encoding, _) in TEXT_ENCODINGS {
            for character in ["a", "\u{80}", "é", "я", "中", "\u{e5e5}", "\u{1f600}"] {
                let length = encode(encoding, character.as_bytes()).len();
                assert!(length <= character.len() * 2, "{character:?}");
            }
        }
    }
}

/// A whole shell behind a small SSH server.
#[cfg(test)]
mod shell_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
    use russh::{Channel, ChannelId, Pty};

    use super::*;
    use crate::session_log::SessionLogs;
    use crate::shell::ShellEvent;
    use crate::ssh::{AuthCredential, SshConnection, SshConnectionEvent, SshHop, SshRoute};

    #[derive(Debug, PartialEq)]
    enum Got {
        Modes(Vec<(Pty, u32)>),
        Input(Vec<u8>),
    }

    /// Prints `output` packet by packet and tells what it got.
    struct Host {
        output: Vec<&'static [u8]>,
        got: async_channel::Sender<Got>,
    }

    impl server::Handler for Host {
        type Error = russh::Error;

        async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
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
            modes: &[(Pty, u32)],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            let _ = self.got.send(Got::Modes(modes.to_vec())).await;
            session.channel_success(channel)
        }

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            session.channel_success(channel)?;
            for packet in &self.output {
                session.data(channel, *packet)?;
            }
            Ok(())
        }

        async fn data(
            &mut self,
            _: ChannelId,
            data: &[u8],
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            let _ = self.got.send(Got::Input(data.to_vec())).await;
            Ok(())
        }
    }

    /// Types `input` once `expected` is on the screen. Returns what the host got, and the
    /// recording.
    async fn talk(
        text_encoding: Option<TextEncoding>,
        output: Vec<&'static [u8]>,
        expected: &str,
        input: &str,
    ) -> ([Got; 2], String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (got, got_rx) = async_channel::unbounded();
        let mut config = server::Config::default();
        config.keys = vec![crate::ssh::ed25519_key()];
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let host = Host { output, got };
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
                credential: AuthCredential::Password(Zeroizing::new("test".into())),
                expected_host_key: None,
                totp: None,
                forward_agent: false,
                forward_x11: None,
                is_legacy: false,
                text_encoding,
            },
            proxy: None,
        });
        let events = connection.subscribe_events();
        loop {
            match events.recv().await.unwrap() {
                SshConnectionEvent::Connected => break,
                SshConnectionEvent::HostKeyPrompt(prompt) => prompt.reply.send(true).unwrap(),
                SshConnectionEvent::AuthFailed { error, .. } => panic!("{error}"),
                _ => {}
            }
        }

        let folder = tempfile::tempdir().unwrap();
        let logs = SessionLogs::new();
        let (log, _failure) = logs.start(folder.path().to_path_buf(), "log.txt".to_string());
        let shell = connection.open_shell(5, 40, Some(log)).await.unwrap();
        let events = shell.subscribe();
        let showing = async {
            loop {
                let ShellEvent::Snapshot(snapshot) = events.recv().await.unwrap() else {
                    continue;
                };
                let mut line = String::new();
                for cell in snapshot.cells[0]
                    .iter()
                    .filter(|cell| !cell.wide_char_spacer)
                {
                    cell.push_to(&mut line);
                }
                if line.trim_end() == expected {
                    return;
                }
            }
        };
        let shown = tokio::time::timeout(Duration::from_secs(10), showing).await;
        assert!(shown.is_ok(), "no {expected:?}");
        shell.send_input(input.as_bytes().to_vec()).await;
        let got = [got_rx.recv().await.unwrap(), got_rx.recv().await.unwrap()];
        logs.finish(Duration::from_secs(10));
        let recording = std::fs::read_to_string(folder.path().join("log.txt")).unwrap();
        (got, recording)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_shell_is_read_and_typed_into_in_its_encoding() {
        // Cut inside a character.
        let output: Vec<&[u8]> = vec![b"\x1b[31m\xd6", b"\xd0\x1b[0m ok"];
        let (got, recording) = talk(Some(encoding_rs::GB18030), output, "中 ok", "中\r").await;
        let modes = Got::Modes(vec![(Pty::VERASE, 0x7f), (Pty::IUTF8, 0)]);
        assert_eq!(got, [modes, Got::Input(b"\xd6\xd0\r".to_vec())]);
        assert_eq!(recording.trim_end(), "中 ok");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_utf_8_shell_is_as_it_was() {
        let output: Vec<&[u8]> = vec![b"\x1b[31m\xd0", b"\xb4\x1b[0m ok"];
        let (got, recording) = talk(None, output, "д ok", "д\r").await;
        let modes = Got::Modes(vec![(Pty::VERASE, 0x7f), (Pty::IUTF8, 1)]);
        assert_eq!(got, [modes, Got::Input("д\r".as_bytes().to_vec())]);
        assert_eq!(recording.trim_end(), "д ok");
    }
}
