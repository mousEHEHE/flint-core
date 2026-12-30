//! What goes into a shell's settings so that it marks its prompts and commands.

use crate::remote_command::CommandOutput;
use crate::shell::shell_quote;

/// For the end of `~/.bashrc`. Before bash 4.4 there is no `PS0`, so only the prompts are
/// marked: they can be jumped to, but outputs and exit codes stay unknown.
pub const BASH_COMMAND_MARKS: &str = r#"if [[ $- == *i* && $TERM != dumb ]] && ! declare -F __flint_end >/dev/null; then __flint_end() { local code=$?; [[ ${__flint-} ]] && printf '\e]133;D;%s\a' $code; __flint=1; return $code; }; __flint_prompt() { [[ $PS1 == '\[\e]133;A'* ]] || PS1='\[\e]133;A\a\]'$PS1'\[\e]133;B\a\]'; }; PS0+='\e]133;C\a'; PROMPT_COMMAND=__flint_end$'\n'${PROMPT_COMMAND-}$'\n'__flint_prompt; fi"#;

/// For the end of `~/.zshrc`.
pub const ZSH_COMMAND_MARKS: &str = r#"if [[ -o interactive && $TERM != dumb ]] && (( ! $+functions[__flint_prompt] )); then __flint_prompt() { local code=$?; [[ -n ${__flint-} ]] && printf '\e]133;D;%s\a' $code; __flint=1; [[ $PS1 == $'%{\e]133;A'* ]] || PS1=$'%{\e]133;A\a%}'$PS1$'%{\e]133;B\a%}'; }; __flint_run() { printf '\e]133;C\a'; }; precmd_functions+=(__flint_prompt); preexec_functions+=(__flint_run); fi"#;

/// Bash reads only one of the login files, and that one often forgets `~/.bashrc`.
const SETUP_SCRIPT: &str = r#"
has_marks() { grep -Eq '^[^#]*(flint/command-marks\.|__flint_prompt)' "$1" 2>/dev/null; }
add_line() {
    has_marks "$1" && return
    if [ -s "$1" ] && [ -n "$(tail -c 1 "$1")" ]; then echo >> "$1" || exit 1; fi
    printf '%s\n' "$line" >> "$1" || exit 1
    result=added
}
shell=${SHELL##*/}
result=present
case $shell in
bash)
    version=$("$SHELL" --norc -c 'echo ${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]}' </dev/null)
    major=${version%%.*} minor=${version#*.}
    if [ "$major" -lt 4 ] || { [ "$major" -eq 4 ] && [ "$minor" -lt 4 ]; }; then
        echo "old bash $version"
        exit
    fi
    settings=$HOME/.bashrc
    is_shell='[ -n "${BASH_VERSION-}" ] && ' ;;
zsh)
    settings=${ZDOTDIR:-$HOME}/.zshrc
    is_shell= ;;
fish)
    version=$("$SHELL" --version </dev/null)
    version=${version##* }
    if [ "${version%%.*}" -ge 4 ]; then echo built-in; else echo "old fish $version"; fi
    exit ;;
*)
    echo "unknown $shell"
    exit ;;
esac
mkdir -p "$HOME/.config/flint" || exit 1
if [ "$shell" = bash ]; then marks=$bash_marks; else marks=$zsh_marks; fi
printf '%s\n' "$marks" > "$HOME/.config/flint/command-marks.$shell" || exit 1
file="~/.config/flint/command-marks.$shell"
line="if $is_shell[ -r $file ]; then . $file; fi"
add_line "$settings"
if [ "$shell" = bash ]; then
    login=$HOME/.bash_profile
    for file in "$HOME/.bash_profile" "$HOME/.bash_login" "$HOME/.profile"; do
        if [ -r "$file" ]; then login=$file; break; fi
    done
    grep -q '^[^#]*bashrc' "$login" 2>/dev/null || add_line "$login"
fi
echo $result
"#;

/// What the setup did on a host. Names and versions are the host's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarksSetup {
    /// Shells that start from now on mark their commands.
    Added,
    AlreadyThere,
    /// fish 4 does it by itself.
    BuiltIn,
    /// Bash before 4.4 or fish before 4, with its version.
    TooOld(String),
    OtherShell(String),
}

/// For `SshConnection::run_script`: adds the marks to the login shell's settings, once.
pub fn marks_setup_script() -> String {
    format!(
        "bash_marks={}\nzsh_marks={}\n{SETUP_SCRIPT}",
        shell_quote(BASH_COMMAND_MARKS),
        shell_quote(ZSH_COMMAND_MARKS)
    )
}

/// `None` when the script failed.
pub fn read_marks_setup(output: &CommandOutput) -> Option<MarksSetup> {
    if !output.is_success() {
        return None;
    }
    let result = output.stdout.lines().last()?.trim();
    Some(match result.split_once(' ') {
        None if result == "added" => MarksSetup::Added,
        None if result == "present" => MarksSetup::AlreadyThere,
        None if result == "built-in" => MarksSetup::BuiltIn,
        Some(("old", shell)) => MarksSetup::TooOld(shell.to_string()),
        Some(("unknown", shell)) => MarksSetup::OtherShell(shell.to_string()),
        _ => MarksSetup::OtherShell(String::new()),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::local_shell::{spawn_pty, LocalPty, PtyEvent};
    use crate::term_emulator::{CommandExit, TermEmulator};
    use alacritty_terminal::tty::Shell;
    use std::process::Command;
    use std::time::Duration;

    struct Session {
        runtime: tokio::runtime::Runtime,
        pty: LocalPty,
        emulator: TermEmulator,
    }

    impl Session {
        fn start(command: &[String]) -> Self {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let shell = Shell::new(command[0].clone(), command[1..].to_vec());
            let pty = spawn_pty(40, 80, None, Some(shell)).unwrap();
            let pty = runtime.block_on(async { LocalPty::new(pty) }).unwrap();
            let mut session = Self {
                runtime,
                pty,
                emulator: TermEmulator::new(40, 80),
            };
            session.read_until("\x1b]133;B\x07");
            session
        }

        fn read_until(&mut self, marker: &str) {
            let mut seen = String::new();
            while !seen.contains(marker) {
                let event = self.runtime.block_on(async {
                    tokio::time::timeout(Duration::from_secs(20), self.pty.recv()).await
                });
                match event {
                    Ok(PtyEvent::Output(output)) => {
                        self.emulator.advance(&output);
                        let replies = self.emulator.take_replies();
                        self.runtime.block_on(self.pty.send(&replies)).unwrap();
                        seen += &String::from_utf8_lossy(&output);
                    }
                    _ => panic!("no {marker:?} in {seen:?}"),
                }
            }
        }

        fn type_text(&mut self, text: &str, marker: &str) {
            self.runtime
                .block_on(self.pty.send(text.as_bytes()))
                .unwrap();
            self.read_until(marker);
        }

        fn run(&mut self, line: &str) {
            self.type_text(&format!("{line}\r"), "\x1b]133;B\x07");
        }

        /// Exit state and output of every command on screen, the live prompt last.
        fn commands(&self) -> Vec<(CommandExit, Option<String>)> {
            let first = -(self.emulator.snapshot().history_size as i32);
            let mut infos: Vec<_> = (first..40)
                .filter_map(|line| self.emulator.command_at(line))
                .collect();
            infos.dedup_by_key(|info| info.id);
            infos
                .iter()
                .map(|info| (info.exit, self.emulator.command_output(info.id)))
                .collect()
        }
    }

    fn text(output: &str) -> Option<String> {
        Some(output.to_string())
    }

    /// The same session in both shells. `mark` is what zsh puts after an unfinished line.
    fn check(mut session: Session, mark: &str) {
        for line in [
            "echo a; echo b",
            "(exit 3)",
            "echo code $?",
            "",
            "printf foo",
        ] {
            session.run(line);
        }
        session.type_text("for i in 1 2; do\r", "> ");
        session.run("echo $i; done");
        assert_eq!(
            session.commands(),
            [
                (CommandExit::Ok, text("a\nb")),
                (CommandExit::Failed(3), None),
                (CommandExit::Ok, text("code 3")),
                (CommandExit::Unknown, None),
                (CommandExit::Ok, text(&format!("foo{mark}"))),
                (CommandExit::Ok, text("1\n2")),
                (CommandExit::Unknown, None),
            ]
        );
        // Ctrl+L draws the prompt again, and a changed prompt is marked too.
        session.type_text("\x0c", "\x1b]133;B\x07");
        assert_eq!(session.commands().len(), 7);
        session.run("PS1=\"(venv) $PS1\"");
        session.run("echo last");
        let commands = session.commands();
        assert_eq!(
            commands[commands.len() - 2],
            (CommandExit::Ok, text("last"))
        );
    }

    /// The hook that was there before still runs, after each command and with its code.
    const BASH_BEFORE: &str = "PS1='$ '; seen() { last=$?; }; PROMPT_COMMAND=seen\n";
    const ZSH_BEFORE: &str = "PS1='$ '; precmd() { last=$? }\n";

    fn write_settings(before: &str, marks: &str) -> tempfile::TempDir {
        let folder = tempfile::tempdir().unwrap();
        let twice = format!("{before}{marks}\n{marks}\n");
        for name in ["bashrc", ".zshrc"] {
            std::fs::write(folder.path().join(name), &twice).unwrap();
        }
        folder
    }

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| word.to_string()).collect()
    }

    fn output_of(program: &str, script: &str) -> Option<String> {
        let output = Command::new(program).args(["-c", script]).output().ok()?;
        assert!(output.status.success(), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        Some(String::from_utf8(output.stdout).unwrap())
    }

    #[test]
    fn bash_marks_its_commands() {
        let folder = write_settings(BASH_BEFORE, BASH_COMMAND_MARKS);
        let settings = folder.path().join("bashrc").display().to_string();
        let script = format!(". {settings}; declare -F __flint_end; echo $BASH_VERSION");
        let Some(version) = output_of("bash", &script.replace("; declare", " || exit 1; declare"))
        else {
            return;
        };
        // Nothing but the version: no function in a shell that is not interactive.
        assert!(
            version.starts_with(|first: char| first.is_ascii_digit()),
            "{version}"
        );
        let mut session = Session::start(&words(&[
            "bash",
            "--noprofile",
            "--rcfile",
            &settings,
            "-i",
        ]));
        if version.starts_with("3.") {
            session.run("echo a");
            session.run("(exit 3)");
            session.run("echo $last");
            let unknown = (CommandExit::Unknown, None);
            assert_eq!(
                session.commands(),
                [unknown.clone(), unknown.clone(), unknown.clone(), unknown]
            );
            assert!(screen(&session).contains("\n3\n"));
            return;
        }
        check(session, "");
    }

    #[test]
    fn zsh_marks_its_commands() {
        let folder = write_settings(ZSH_BEFORE, ZSH_COMMAND_MARKS);
        let settings = folder.path().join(".zshrc").display().to_string();
        let script = format!(". {settings} || exit 1; echo ${{+functions[__flint_prompt]}}");
        let Some(is_loaded) = output_of("zsh", &script) else {
            return;
        };
        assert_eq!(is_loaded.trim(), "0");
        let home = format!("ZDOTDIR={}", folder.path().display());
        check(
            Session::start(&words(&["/usr/bin/env", &home, "zsh", "-d", "-i"])),
            "%",
        );
    }

    /// Runs the setup the way a host does, for a login shell with this home.
    fn set_up(shell: &str, home: &std::path::Path) -> Option<MarksSetup> {
        let output = Command::new("sh")
            .args([
                "-c",
                &crate::remote_command::command_for(&marks_setup_script()),
            ])
            .env("SHELL", shell)
            .env("HOME", home)
            .env_remove("ZDOTDIR")
            .output()
            .unwrap();
        read_marks_setup(&CommandOutput {
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
            exit_code: output.status.code().map(|code| code as u32),
            is_truncated: false,
        })
    }

    fn path_of(shell: &str) -> Option<String> {
        let output = Command::new("sh")
            .args(["-c", &format!("command -v {shell}")])
            .output()
            .unwrap();
        let path = String::from_utf8(output.stdout).unwrap().trim().to_string();
        (!path.is_empty()).then_some(path)
    }

    fn start_login(shell: &str, home: &std::path::Path) -> Session {
        let home = format!("HOME={}", home.display());
        Session::start(&words(&[
            "/usr/bin/env",
            "-u",
            "ZDOTDIR",
            &home,
            "TERM=xterm-256color",
            shell,
            "-l",
            "-i",
        ]))
    }

    #[test]
    fn the_setup_works_in_a_login_shell_and_adds_its_line_once() {
        // (settings, login file): nothing at all, a login file that reads .bashrc, one that
        // does not, and one that ends without a line break.
        let bash_homes: [&[(&str, &str)]; 4] = [
            &[],
            &[
                (".bashrc", "PS1='$ '\n"),
                (".profile", "[ -f ~/.bashrc ] && . ~/.bashrc\n"),
            ],
            &[(".bashrc", "PS1='$ '\n"), (".profile", "x=1\n")],
            &[(".bashrc", "PS1='$ '"), (".bash_profile", "# .bashrc\nx=1")],
        ];
        let zsh_homes: [&[(&str, &str)]; 2] = [&[], &[(".zshrc", "PS1='$ '")]];
        for (shell, homes) in [("bash", &bash_homes[..]), ("zsh", &zsh_homes[..])] {
            let Some(path) = path_of(shell) else { continue };
            for files in homes {
                let home = tempfile::tempdir().unwrap();
                // Without it zsh asks about its settings in an empty home.
                std::fs::write(home.path().join(".zshenv"), "").unwrap();
                for (name, text) in *files {
                    std::fs::write(home.path().join(name), text).unwrap();
                }
                let Some(first) = set_up(&path, home.path()) else {
                    panic!("{shell} {files:?} failed");
                };
                if matches!(first, MarksSetup::TooOld(_)) {
                    continue;
                }
                assert_eq!(first, MarksSetup::Added, "{shell} {files:?}");
                assert_eq!(set_up(&path, home.path()), Some(MarksSetup::AlreadyThere));
                for (name, text) in *files {
                    let now = std::fs::read_to_string(home.path().join(name)).unwrap();
                    assert!(now.starts_with(text), "{now}");
                    assert!(now.matches("; then . ").count() <= 1, "{now}");
                }
                let mut session = start_login(&path, home.path());
                session.run("(exit 3)");
                let exits: Vec<_> = session.commands().iter().map(|(exit, _)| *exit).collect();
                assert_eq!(exits, [CommandExit::Failed(3), CommandExit::Unknown]);
            }
        }
    }

    #[test]
    fn a_line_the_user_pasted_counts_and_a_failed_write_is_no_success() {
        let Some(bash) = path_of("bash") else { return };
        if output_of("bash", "echo $BASH_VERSION").is_some_and(|v| v.starts_with("3.")) {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        let pasted = format!("{BASH_COMMAND_MARKS}\n");
        std::fs::write(home.path().join(".bashrc"), &pasted).unwrap();
        std::fs::write(home.path().join(".profile"), ". ~/.bashrc\n").unwrap();
        assert_eq!(set_up(&bash, home.path()), Some(MarksSetup::AlreadyThere));

        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join(".bashrc")).unwrap();
        assert_eq!(set_up(&bash, home.path()), None);
    }

    #[test]
    fn other_shells_are_named_and_left_alone() {
        let home = tempfile::tempdir().unwrap();
        let fake = |name: &str, version: &str| {
            use std::os::unix::fs::PermissionsExt as _;
            let path = home.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\necho '{version}'\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path.display().to_string()
        };
        let old = |shell: &str| Some(MarksSetup::TooOld(shell.to_string()));
        let fish = fake("fish", "fish, version 4.1.2");
        assert_eq!(set_up(&fish, home.path()), Some(MarksSetup::BuiltIn));
        let fish = fake("fish", "fish, version 3.7.1");
        assert_eq!(set_up(&fish, home.path()), old("fish 3.7.1"));
        assert_eq!(set_up(&fake("bash", "3.2"), home.path()), old("bash 3.2"));
        assert_eq!(set_up(&fake("bash", "4.3"), home.path()), old("bash 4.3"));
        assert_eq!(
            set_up("/bin/tcsh", home.path()),
            Some(MarksSetup::OtherShell("tcsh".to_string()))
        );
        assert!(!home.path().join(".config").exists());
    }

    fn screen(session: &Session) -> String {
        let snapshot = session.emulator.snapshot();
        let rows = snapshot.cells.iter().map(|row| {
            let text: String = row.iter().map(|cell| cell.c).collect();
            text.trim_end().to_string()
        });
        rows.collect::<Vec<_>>().join("\n")
    }
}
