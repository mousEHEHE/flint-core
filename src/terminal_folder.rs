//! The folder a shell is in, from what it prints: OSC 7, or the window title that Debian
//! and Ubuntu set by default. The bytes are only read here, never changed.

use crate::term_emulator::MAX_TITLE_CHARS;

/// Longer than any path the system takes, so an endless sequence costs no memory.
const MAX_REPORT: usize = 4096;

const ESC: u8 = 0x1b;
const BEL: u8 = 0x07;

/// What the shell of a terminal has told about its folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ShellFolder {
    /// Nothing, or nothing that can be used.
    #[default]
    Unknown,
    Path(String),
    /// `rest` is empty or starts with `/`. Whose home it is matters after `sudo -i`.
    InHome {
        user: String,
        rest: String,
    },
    /// The last report came from another machine than the first one: a nested ssh.
    OtherHost(String),
}

/// Follows one terminal from its start.
#[derive(Default)]
pub(crate) struct FolderTracker {
    scanner: OscScanner,
    has_osc7: bool,
    /// The first one that was named is the machine the terminal is on.
    home_host: Option<String>,
    folder: ShellFolder,
}

impl FolderTracker {
    /// The folder now, when `output` or `title` told of one.
    pub(crate) fn update(&mut self, output: &[u8], title: Option<&str>) -> Option<ShellFolder> {
        let mut has_news = false;
        let mut reports = Vec::new();
        self.scanner.feed(output, |code, report, _| {
            if code == OSC_FOLDER {
                reports.extend(parse_osc7(report));
            }
        });
        for (host, folder) in reports {
            self.has_osc7 = true;
            self.note(host, folder);
            has_news = true;
        }
        if let Some((host, folder)) = title.filter(|_| !self.has_osc7).and_then(parse_title) {
            self.note(host, folder);
            has_news = true;
        }
        has_news.then(|| self.folder.clone())
    }

    fn note(&mut self, host: String, folder: ShellFolder) {
        let home_host = self.home_host.get_or_insert_with(|| host.clone());
        self.folder = match is_same_host(home_host, &host) {
            true => folder,
            false => ShellFolder::OtherHost(host),
        };
    }
}

/// `web` in a title and `web.example.com` in OSC 7 are one machine.
fn is_same_host(a: &str, b: &str) -> bool {
    let is_short = |name: &str| !name.contains('.');
    let first_label = |name: &str| name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    a.eq_ignore_ascii_case(b) || ((is_short(a) || is_short(b)) && first_label(a) == first_label(b))
}

#[derive(Default)]
enum ScanState {
    #[default]
    Ground,
    Escape,
    /// `ESC ]` and the digits read so far.
    Code(u16),
    Report,
    /// An ESC inside the report, which `\` makes its end.
    ReportEscape,
}

/// The folder of a shell.
const OSC_FOLDER: u16 = 7;
/// Prompts and commands, as most shells mark them and as VS Code does.
pub(crate) const OSC_COMMAND: [u16; 2] = [133, 633];

/// Finds the reports of a shell, `ESC ] 7 ; … BEL` or `ESC ] 7 ; … ESC \`, cut anywhere
/// between two reads.
#[derive(Default)]
pub(crate) struct OscScanner {
    state: ScanState,
    code: u16,
    report: Vec<u8>,
}

impl OscScanner {
    /// `on_report` gets the code, the text after it, and where in `output` the report ends.
    pub(crate) fn feed(&mut self, output: &[u8], mut on_report: impl FnMut(u16, &[u8], usize)) {
        let mut bytes = output;
        loop {
            if matches!(self.state, ScanState::Ground) {
                // Nearly all output passes here.
                let Some(start) = bytes.iter().position(|byte| *byte == ESC) else {
                    return;
                };
                bytes = &bytes[start..];
            }
            let Some((&byte, rest)) = bytes.split_first() else {
                return;
            };
            bytes = rest;
            let is_report_end = matches!(
                (&self.state, byte),
                (ScanState::Report, BEL) | (ScanState::ReportEscape, b'\\')
            );
            if is_report_end {
                on_report(self.code, &self.report, output.len() - bytes.len());
            }
            self.state = self.step(byte);
        }
    }

    fn step(&mut self, byte: u8) -> ScanState {
        match (&self.state, byte) {
            (ScanState::Report, ESC) => ScanState::ReportEscape,
            (_, ESC) => ScanState::Escape,
            (ScanState::Escape | ScanState::ReportEscape, b']') => ScanState::Code(0),
            (ScanState::Code(code), b'0'..=b'9') if *code < 1000 => {
                ScanState::Code(code * 10 + u16::from(byte - b'0'))
            }
            (ScanState::Code(code), b';') if *code == OSC_FOLDER || OSC_COMMAND.contains(code) => {
                self.code = *code;
                self.report.clear();
                ScanState::Report
            }
            // A control character means that the end never came.
            (ScanState::Report, b' '..) if self.report.len() < MAX_REPORT => {
                self.report.push(byte);
                ScanState::Report
            }
            _ => ScanState::Ground,
        }
    }
}

/// `file://host/path`. One without a host cannot be told from a nested ssh, so it is no report.
fn parse_osc7(report: &[u8]) -> Option<(String, ShellFolder)> {
    let place = report.strip_prefix(b"file://")?;
    let slash = place.iter().position(|byte| *byte == b'/')?;
    let host = std::str::from_utf8(&place[..slash]).ok()?;
    if !is_host_name(host) {
        return None;
    }
    let folder = match percent_decode(&place[slash..]) {
        Some(path) if !path.chars().any(char::is_control) => ShellFolder::Path(path),
        _ => ShellFolder::Unknown,
    };
    Some((host.to_string(), folder))
}

/// `None` for a path that is not UTF-8. A `%` without two hex digits stands for itself:
/// some shells send the path as it is.
pub(crate) fn percent_decode(text: &[u8]) -> Option<String> {
    let hex = |at: usize| (*text.get(at)? as char).to_digit(16);
    let mut decoded = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        match (text[at], hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                decoded.push((high * 16 + low) as u8);
                at += 3;
            }
            (byte, ..) => {
                decoded.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

/// `user@host: ~/dir` or `user@host: /dir`, and nothing around it.
fn parse_title(title: &str) -> Option<(String, ShellFolder)> {
    let (user, rest) = title.split_once('@')?;
    let (host, path) = rest.split_once(':')?;
    let path = path.trim_start();
    let is_user_name = |c: char| c.is_alphanumeric() || "._-$\\".contains(c);
    if user.is_empty() || !user.chars().all(is_user_name) || !is_host_name(host) {
        return None;
    }
    let in_home = path.strip_prefix('~');
    if in_home.is_none() && !path.starts_with('/') {
        return None;
    }
    let is_shortened = title.chars().count() >= MAX_TITLE_CHARS
        || path
            .split('/')
            .any(|part| part.contains("...") || part.contains('\u{2026}'));
    let folder = match in_home {
        _ if is_shortened => ShellFolder::Unknown,
        None => ShellFolder::Path(path.to_string()),
        Some(rest) if rest.is_empty() || rest.starts_with('/') => ShellFolder::InHome {
            user: user.to_string(),
            rest: rest.to_string(),
        },
        // `~name` is a home or a shortcut of the shell, which only the shell can look up.
        Some(_) => ShellFolder::Unknown,
    };
    Some((host.to_string(), folder))
}

fn is_host_name(text: &str) -> bool {
    let is_name_char = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
    !text.is_empty() && text.len() <= 255 && text.chars().all(is_name_char)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reports(chunks: &[&[u8]]) -> Vec<String> {
        let mut scanner = OscScanner::default();
        let mut found = Vec::new();
        for chunk in chunks {
            scanner.feed(chunk, |_, report, _| {
                found.push(String::from_utf8_lossy(report).into_owned())
            });
        }
        found
    }

    fn path(text: &str) -> ShellFolder {
        ShellFolder::Path(text.to_string())
    }

    fn after(outputs: &[&str]) -> Option<ShellFolder> {
        let mut tracker = FolderTracker::default();
        let mut last = None;
        for output in outputs {
            last = tracker.update(output.as_bytes(), None).or(last);
        }
        last
    }

    #[test]
    fn a_report_is_found_wherever_the_reads_are_cut() {
        for end in ["\x07", "\x1b\\"] {
            let stream = format!("$ ls\r\n\x1b[0m\x1b]7;file://web/srv{end}\x1b]0;title\x07$ ");
            let stream = stream.as_bytes();
            assert_eq!(reports(&[stream]), ["file://web/srv"]);
            for cut in 0..=stream.len() {
                let (a, b) = stream.split_at(cut);
                assert_eq!(reports(&[a, b]), ["file://web/srv"], "cut at {cut}");
            }
            let single: Vec<&[u8]> = stream.chunks(1).collect();
            assert_eq!(reports(&single), ["file://web/srv"]);
        }
    }

    #[test]
    fn junk_and_other_sequences_are_no_report() {
        for junk in [
            "\x1b]77;file://web/a\x07",
            "\x1b]0;7;file://web/a\x07",
            "]7;file://web/a\x07",
            "\x1b]7;file://web/a\r\n$ \x07",
            "\x1b]7;file://web/a\x18\x07",
            "\x1b]7;file://web/a\x1b[0m\x07",
            "\x1b]7;file://web/a",
        ] {
            assert!(reports(&[junk.as_bytes()]).is_empty(), "{junk:?}");
        }
        // The next one is found also right behind a broken one.
        let broken = b"\x1b]7;file://web/a\x1b]7;file://web/b\x07";
        assert_eq!(reports(&[broken]), ["file://web/b"]);
        assert_eq!(reports(&[b"\x1b\x1b]7;x\x07"]), ["x"]);
    }

    #[test]
    fn command_marks_are_told_apart_and_end_where_the_next_byte_starts() {
        let stream = b"a\x1b]133;A\x07$ \x1b]633;D;1\x1b\\b\x1b]1337;x\x07\x1b]13;y\x07";
        let mut found = Vec::new();
        OscScanner::default().feed(stream, |code, report, end| {
            found.push((code, report.to_vec(), stream[end]))
        });
        assert_eq!(
            found,
            [(133, b"A".to_vec(), b'$'), (633, b"D;1".to_vec(), b'b')]
        );
    }

    #[test]
    fn an_endless_report_is_dropped_and_the_next_one_is_found() {
        let mut scanner = OscScanner::default();
        let mut found = 0;
        scanner.feed(b"\x1b]7;file://web/", |_, _, _| found += 1);
        for _ in 0..100 {
            scanner.feed(&[b'a'; 1000], |_, _, _| found += 1);
            assert!(scanner.report.len() <= MAX_REPORT);
        }
        scanner.feed(b"\x07", |_, _, _| found += 1);
        assert_eq!(found, 0);
        scanner.feed(b"\x1b]7;file://web/b\x07", |_, _, _| found += 1);
        assert_eq!(found, 1);
    }

    #[test]
    fn osc7_paths_are_decoded() {
        let parse = |text: &str| parse_osc7(text.as_bytes()).map(|(_, folder)| folder);
        assert_eq!(parse("file://web/a%20b/%D1%8F"), Some(path("/a b/я")));
        assert_eq!(parse("file://web/a b/я"), Some(path("/a b/я")));
        assert_eq!(parse("file://web/100%/50%2"), Some(path("/100%/50%2")));
        assert_eq!(parse("file://web/%2e%2E/x"), Some(path("/../x")));
        assert_eq!(parse("file://web/"), Some(path("/")));
        // A folder that has no usable name replaces the last one all the same.
        assert_eq!(parse("file://web/%ff"), Some(ShellFolder::Unknown));
        assert_eq!(parse("file://web/a%0Ab"), Some(ShellFolder::Unknown));
        for junk in [
            "",
            "/srv",
            "file://web",
            "file:///srv",
            "http://web/a",
            "file://a b/c",
        ] {
            assert_eq!(parse(junk), None, "{junk}");
        }
    }

    #[test]
    fn titles_of_debian_shells_are_read() {
        let in_home = |rest: &str| ShellFolder::InHome {
            user: "bob".into(),
            rest: rest.into(),
        };
        let parse = |title: &str| parse_title(title).map(|(_, folder)| folder);
        assert_eq!(parse("bob@web: ~"), Some(in_home("")));
        assert_eq!(parse("bob@web: ~/a b"), Some(in_home("/a b")));
        assert_eq!(parse("bob@web:/etc/x: y"), Some(path("/etc/x: y")));
        assert_eq!(parse("bob@web: ~/.../deep/dir"), Some(ShellFolder::Unknown));
        assert_eq!(parse("bob@web: /a/\u{2026}/b"), Some(ShellFolder::Unknown));
        assert_eq!(parse("bob@web: ~alice/x"), Some(ShellFolder::Unknown));
        // The emulator cuts long titles.
        let long = format!("bob@web: /{}", "a".repeat(MAX_TITLE_CHARS));
        let cut: String = long.chars().take(MAX_TITLE_CHARS).collect();
        assert_eq!(parse(&cut), Some(ShellFolder::Unknown));
        for other in [
            "",
            "vim",
            "bob@web",
            "bob@web: vim notes",
            "mail bob@web: /x",
            "(jail)bob@web: /x",
            "@web: /x",
            "bob@: /x",
        ] {
            assert_eq!(parse(other), None, "{other}");
        }
    }

    #[test]
    fn a_nested_ssh_is_told_apart_and_its_end_is_noticed() {
        let here = "\x1b]7;file://web/srv\x07";
        let there = "\x1b]7;file://db/var\x07";
        let other = ShellFolder::OtherHost("db".into());
        assert_eq!(after(&[]), None);
        assert_eq!(after(&[here, "ls\r\n"]), Some(path("/srv")));
        assert_eq!(after(&[here, there]), Some(other));
        assert_eq!(after(&[here, there, here]), Some(path("/srv")));
        assert_eq!(
            after(&[&format!("{here}{there}{here}")]),
            Some(path("/srv"))
        );
    }

    #[test]
    fn a_title_counts_only_until_the_first_osc7() {
        let mut tracker = FolderTracker::default();
        let title = |text| Some(text);
        assert_eq!(tracker.update(b"", title("bob@web: /a")), Some(path("/a")));
        assert_eq!(tracker.update(b"", title("vim")), None);
        let other = ShellFolder::OtherHost("db".into());
        assert_eq!(tracker.update(b"", title("bob@db: /b")), Some(other));
        let full_name = b"\x1b]7;file://web.example.com/c\x07";
        assert_eq!(tracker.update(full_name, None), Some(path("/c")));
        assert_eq!(tracker.update(b"", title("bob@web: /d")), None);
    }

    #[test]
    fn a_short_and_a_full_name_are_one_host() {
        assert!(is_same_host("web", "WEB"));
        assert!(is_same_host("web", "web.example.com"));
        assert!(!is_same_host("web.a.com", "web.b.com"));
        assert!(!is_same_host("web", "web2"));
    }
}
