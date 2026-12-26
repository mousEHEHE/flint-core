//! The handshake against a script that stands in for sudo and starts the real `sftp-server`.

use super::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::remote_command::tests::connect_with;
use crate::ssh::SftpEvent;

/// Reads its options as sudo does, then answers as `$MODE` says. Each line it reads goes to
/// `read.log`, and what the "root" side was started with to `args.log`.
const FAKE_SUDO: &str = r#"#!/bin/sh
here=$(dirname "$0")
mode=$(cat "$here/mode")
echo "$*" >> "$here/args.log"
prompt= ask=yes
while [ $# -gt 0 ]; do
  case $1 in
    -n) ask=no ;;
    -S|-k) ;;
    -p) prompt=$2; shift ;;
    -u) shift ;;
    --) shift; break ;;
    *) echo "bad option $1" >&2; exit 1 ;;
  esac
  shift
done
case $mode in
  open) exec "$@" ;;
  tty) echo "sudo: sorry, you must have a tty to run sudo" >&2; exit 1 ;;
  broken) echo "sudo: unable to resolve host" >&2; echo "sudo: it broke" >&2; exit 1 ;;
  hang) exec sleep 60 ;;
esac
if [ $ask = no ]; then echo "sudo: a password is required" >&2; exit 1; fi
# Told to ask no more, though a password was offered.
if [ $mode = unasked ]; then exec "$@"; fi
echo "We trust you have received the usual lecture." >&2
for try in 1 2 3; do
  printf '%s' "$prompt" >&2
  IFS= read -r line || exit 1
  echo "$line" >> "$here/read.log"
  if [ "$line" = "right one" ]; then
    if [ $mode = stranger ]; then echo "bob is not in the sudoers file." >&2; exit 1; fi
    exec "$@"
  fi
  if [ $mode = once ]; then echo "sudo: 1 incorrect password attempt" >&2; exit 1; fi
  echo "Sorry, try again." >&2
done
"#;

struct Host {
    dir: tempfile::TempDir,
    connection: SshConnection,
    closed: Arc<AtomicUsize>,
    commands: Arc<AtomicUsize>,
}

impl Host {
    async fn new(mode: &str) -> Self {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let sudo = dir.path().join("sudo");
        std::fs::write(&sudo, FAKE_SUDO).unwrap();
        std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(dir.path().join("mode"), mode).unwrap();
        let bin = dir.path().to_path_buf();
        let (connection, closed, commands) = connect_with(20, Some(bin)).await;
        Self {
            dir,
            connection,
            closed,
            commands,
        }
    }

    fn log(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
    }

    async fn error(&self, password: Option<&str>) -> RootSftpError {
        match self.connection.open_root_sftp(password).await {
            Ok(_) => panic!("it opened"),
            Err(error) => error,
        }
    }

    async fn wait_for_close(&self, count: usize) {
        for _ in 0..200 {
            if self.closed.load(Ordering::SeqCst) >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the channel stays open");
    }
}

fn has_server() -> bool {
    SERVERS
        .split_whitespace()
        .any(|path| Path::new(path).exists())
}

async fn assert_works(sftp: &SftpHandle, dir: &Path) {
    let source = dir.join("source");
    let target = dir.join("target");
    std::fs::write(&source, b"some bytes").unwrap();
    let target_text = target.to_str().unwrap().to_string();
    sftp.upload_file(source, target_text).await.unwrap();
    assert_eq!(std::fs::read(target).unwrap(), b"some bytes");
}

#[tokio::test(flavor = "multi_thread")]
async fn sudo_without_a_password_opens_at_once() {
    if !has_server() {
        return;
    }
    let host = Host::new("open").await;
    let sftp = host.connection.open_root_sftp(None).await.unwrap();
    assert_works(&sftp, host.dir.path()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_is_asked_for_and_then_opens() {
    if !has_server() {
        return;
    }
    let host = Host::new("password").await;
    assert_eq!(host.error(None).await, RootSftpError::PasswordNeeded);
    host.wait_for_close(1).await;
    let sftp = host.connection.open_root_sftp(Some("right one")).await;
    assert_works(&sftp.unwrap(), host.dir.path()).await;
    assert_eq!(host.log("read.log"), "right one\n");
    assert!(!host.log("args.log").contains("right one"));
}

/// The password would be the first bytes `sftp-server` reads, and nothing would work.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_sudo_does_not_ask_for_is_never_sent() {
    if !has_server() {
        return;
    }
    let host = Host::new("unasked").await;
    let sftp = host.connection.open_root_sftp(Some("right one")).await;
    assert_works(&sftp.unwrap(), host.dir.path()).await;
    assert_eq!(host.log("read.log"), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn refusals_are_named_and_close_the_channel() {
    if !has_server() {
        return;
    }
    let broken = RootSftpError::Failed("sudo: it broke".to_string());
    let cases = [
        ("password", Some("wrong"), RootSftpError::WrongPassword),
        ("once", Some("wrong"), RootSftpError::WrongPassword),
        ("password", Some(""), RootSftpError::WrongPassword),
        ("stranger", Some("right one"), RootSftpError::NotAllowed),
        ("tty", None, RootSftpError::NeedsTerminal),
        ("tty", Some("right one"), RootSftpError::NeedsTerminal),
        ("broken", None, broken),
    ];
    for (mode, password, expected) in cases {
        let host = Host::new(mode).await;
        assert_eq!(host.error(password).await, expected, "{mode}");
        host.wait_for_close(1).await;
        // One wrong password is one try, not three.
        assert!(host.log("read.log").lines().count() <= 1, "{mode}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_that_is_dropped_closes_the_channel() {
    let host = Host::new("hang").await;
    let call = host.connection.open_root_sftp(None);
    let short = Duration::from_millis(500);
    assert!(tokio::time::timeout(short, call).await.is_err());
    host.wait_for_close(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_is_deleted_by_the_root_session_and_by_no_command() {
    if !has_server() {
        return;
    }
    let host = Host::new("open").await;
    let sftp = host.connection.open_root_sftp(None).await.unwrap();
    let root = host.dir.path().join("a folder");
    let kept = host.dir.path().join("kept");
    std::fs::create_dir_all(root.join("sub/deep")).unwrap();
    std::fs::create_dir(&kept).unwrap();
    std::fs::write(kept.join("file"), b"x").unwrap();
    for name in ["one", "sub/two", "sub/deep/three"] {
        std::fs::write(root.join(name), b"x").unwrap();
    }
    std::os::unix::fs::symlink(&kept, root.join("sub/link")).unwrap();
    let ran = host.commands.load(Ordering::SeqCst);

    let path = root.to_str().unwrap().to_string();
    sftp.remove_dir_recursive(path).await.unwrap();
    assert!(!root.exists());
    assert!(kept.join("file").exists());
    assert_eq!(host.commands.load(Ordering::SeqCst), ran);
}

#[tokio::test(flavor = "multi_thread")]
async fn written_text_replaces_a_file_and_keeps_its_mode_and_its_link() {
    use std::os::unix::fs::PermissionsExt as _;
    if !has_server() {
        return;
    }
    let host = Host::new("open").await;
    let sftp = host.connection.open_root_sftp(None).await.unwrap();
    let target = host.dir.path().join("run.sh");
    let link = host.dir.path().join("link");
    std::fs::write(&target, b"old").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o750)).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    // Longer than one chunk of a transfer.
    let text = b"0123456789".repeat(60_000);
    let path = |path: &Path| path.to_str().unwrap().to_string();
    sftp.write_file(path(&link), text.clone()).await.unwrap();
    assert!(link.is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), text);
    let mode = std::fs::metadata(&target).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o750);

    sftp.write_file(path(&target), Vec::new()).await.unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"");
    let missing = host.dir.path().join("none").join("file");
    assert!(sftp.write_file(path(&missing), vec![1]).await.is_err());
    let names = std::fs::read_dir(host.dir.path()).unwrap();
    let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
    assert!(!names.into_iter().any(|name| name.contains("part")));
}

async fn events_end(sftp: &SftpHandle) {
    let events = sftp.subscribe();
    let all_read = async { while events.recv().await.is_ok() {} };
    let limit = Duration::from_secs(10);
    tokio::time::timeout(limit, all_read)
        .await
        .expect("events go on");
}

#[tokio::test(flavor = "multi_thread")]
async fn both_ends_notice_when_the_other_goes() {
    if !has_server() {
        return;
    }
    let host = Host::new("open").await;
    let pid_file = host.dir.path().join("pid");
    // Dropping the last handle ends the root process.
    let sftp = host.connection.open_root_sftp(None).await.unwrap();
    drop(sftp);
    host.wait_for_close(1).await;

    // A root process that dies ends the events, also with a transfer under way.
    std::fs::write(
        host.dir.path().join("sudo"),
        format!(
            "#!/bin/sh\necho $$ > '{}'\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n",
            pid_file.display()
        ),
    )
    .unwrap();
    let sftp = host.connection.open_root_sftp(None).await.unwrap();
    assert_works(&sftp, host.dir.path()).await;
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let killed = std::process::Command::new("kill").arg(pid.trim()).status();
    assert!(killed.unwrap().success());
    events_end(&sftp).await;
    assert!(sftp.stat_file("/".to_string()).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn listings_come_as_events() {
    if !has_server() {
        return;
    }
    let host = Host::new("open").await;
    let sftp = host.connection.open_root_sftp(None).await.unwrap();
    let dir: PathBuf = host.dir.path().join("listed");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("a"), b"x").unwrap();
    sftp.list_dir(dir.to_str().unwrap().to_string());
    let event = sftp.subscribe().recv().await.unwrap();
    assert!(matches!(event, SftpEvent::DirListed { entries, .. } if entries.len() == 1));
}

#[test]
fn sudo_can_take_only_one_short_line() {
    assert_eq!(
        password_line("päss").unwrap().as_slice(),
        "päss\n".as_bytes()
    );
    let long = "x".repeat(MAX_PASSWORD + 1);
    for password in ["a\nb", "a\rb", "a\0b", &long] {
        assert_eq!(
            password_line(password),
            Err(RootSftpError::UnusablePassword)
        );
    }
}

#[test]
fn only_a_waiting_prompt_counts_as_a_question() {
    let prompt = "flint-1-password:";
    assert!(is_asking(b"lecture\nflint-1-password:", prompt));
    assert!(is_asking(b"[sudo: flint-1-password:] Password: ", prompt));
    assert!(!is_asking(b"+ sudo -p flint-1-password: -u root\n", prompt));
    assert!(!is_asking(b"flint-1-pass", prompt));
    assert!(!is_asking(b"", prompt));
}

#[test]
fn the_marker_is_found_behind_login_noise() {
    let ready = |text: &str| root_side_answer(text.as_bytes(), "flint-1");
    assert_eq!(ready("hello\nflint-1-ready\n"), Some(Ok(())));
    assert_eq!(ready("no newline flint-1-ready\n"), Some(Ok(())));
    assert_eq!(ready("flint-1-ready"), None);
    assert_eq!(ready("flint-2-ready\n"), None);
    assert_eq!(
        ready("flint-1-no-server\n"),
        Some(Err(RootSftpError::NoServer))
    );
    assert_eq!(ready("flint-1-no-sudo\n"), Some(Err(RootSftpError::NoSudo)));
    // Bytes that come too early are not dropped in silence.
    assert!(matches!(ready("flint-1-ready\nx"), Some(Err(_))));
}

#[test]
fn a_host_without_sftp_server_says_so() {
    let script = script("flint-1", true).replace("/sftp-server", "/no-such-server");
    let output = std::process::Command::new("sh")
        .args(["-c", &script])
        .output()
        .unwrap();
    assert_eq!(output.stdout, b"flint-1-no-server\n");
}
