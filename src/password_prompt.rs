//! Whether a terminal line asks for a secret, so keys typed for several terminals can be
//! kept away from it. It errs on the side of "yes".

const SECRETS: [&str; 23] = [
    "password",
    "passwort",
    "passphrase",
    "passcode",
    "verification code",
    "authentication code",
    "one-time",
    "otp:",
    "pin:",
    "pin for",
    "contraseña",
    "contrasenya",
    "senha",
    "mot de passe",
    "пароль",
    "hasło",
    "パスワード",
    "암호",
    "비밀번호",
    "密码",
    "密碼",
    "口令",
    "kennwort",
];

/// What ends a shell's own prompt: the words after it are a command, not a question.
const SHELL_PROMPT_ENDS: [&str; 7] = ["$ ", "# ", "% ", "> ", "\u{276f} ", "\u{279c} ", "λ "];

/// `line` is the text before the cursor.
pub(crate) fn is_password_prompt(line: &str) -> bool {
    // The pane to the left in tmux.
    let line = line.rsplit('│').next().unwrap_or(line);
    // Some prompts show a mark per typed character.
    let question = line.trim_end().trim_end_matches(['*', '•']).trim_end();
    if !question.ends_with([':', '：', '?', '？']) {
        return false;
    }
    let question = question.to_lowercase();
    let secret = SECRETS.iter().filter_map(|word| question.find(word)).min();
    secret.is_some_and(|at| {
        let before = &question[..at];
        !SHELL_PROMPT_ENDS.iter().any(|end| before.contains(end))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_for_a_secret_is_known() {
        for line in [
            "[sudo] password for bob: ",
            "[sudo: authenticate] Password: ",
            "Password:",
            "bob@web's password: ",
            "(bob@web) Password: ",
            "Enter passphrase for key '/home/bob/.ssh/id': ",
            "Retype new password: ",
            "Verification code: ",
            "Enter PIN for 'key': ",
            "Passcode or option (1-3): ",
            "[sudo] Passwort für bob: ",
            "[sudo] Mot de passe de bob\u{a0}: ",
            "[sudo] пароль для bob: ",
            "[sudo] hasło użytkownika bob: ",
            "[sudo] bob のパスワード: ",
            "[sudo] bob 的密码：",
            "[sudo] bob의 암호: ",
            "Password: ***",
            "Password?",
            "~/src $ ls │[sudo] password for bob: ",
        ] {
            assert!(is_password_prompt(line), "{line}");
        }
    }

    #[test]
    fn a_shell_line_is_no_question() {
        for line in [
            "",
            "bob@web:~$ ",
            "bob@web:~$ grep password:",
            "root@web:/# echo Password: ",
            "\u{276f} grep 'password:",
            "password",
            "Password changed",
            "Are you sure (yes/no)? ",
            "Total: ",
        ] {
            assert!(!is_password_prompt(line), "{line}");
        }
    }
}
