//! What a user adds to a shell's settings so that it marks its prompts and commands.

/// For the end of `~/.bashrc`. Before bash 4.4 there is no `PS0`, so only the prompts are
/// marked: they can be jumped to, but outputs and exit codes stay unknown.
pub const BASH_COMMAND_MARKS: &str = r#"if [[ $- == *i* ]] && ! declare -F __flint_end >/dev/null; then __flint_end() { local code=$?; [[ ${__flint-} ]] && printf '\e]133;D;%s\a' $code; __flint=1; return $code; }; __flint_prompt() { [[ $PS1 == '\[\e]133;A'* ]] || PS1='\[\e]133;A\a\]'$PS1'\[\e]133;B\a\]'; }; PS0+='\e]133;C\a'; PROMPT_COMMAND=__flint_end$'\n'${PROMPT_COMMAND-}$'\n'__flint_prompt; fi"#;

/// For the end of `~/.zshrc`.
pub const ZSH_COMMAND_MARKS: &str = r#"if [[ -o interactive ]] && (( ! $+functions[__flint_prompt] )); then __flint_prompt() { local code=$?; [[ -n ${__flint-} ]] && printf '\e]133;D;%s\a' $code; __flint=1; [[ $PS1 == $'%{\e]133;A'* ]] || PS1=$'%{\e]133;A\a%}'$PS1$'%{\e]133;B\a%}'; }; __flint_run() { printf '\e]133;C\a'; }; precmd_functions+=(__flint_prompt); preexec_functions+=(__flint_run); fi"#;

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

    fn screen(session: &Session) -> String {
        let snapshot = session.emulator.snapshot();
        let rows = snapshot.cells.iter().map(|row| {
            let text: String = row.iter().map(|cell| cell.c).collect();
            text.trim_end().to_string()
        });
        rows.collect::<Vec<_>>().join("\n")
    }
}
