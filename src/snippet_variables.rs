//! The `$UPPER_SNAKE` and `${UPPER_SNAKE}` variables of a snippet that flint
//! asks for before it runs. Left to the host's shell they expand to nothing,
//! so `rm -rf ${DIR}/*` becomes `rm -rf /*`.
//!
//! A name the script sets itself, or that a shell normally has, is not asked
//! for. In doubt it is: a question too many is a nuisance, a missed one can
//! delete files.

use std::ops::Range;

/// Set in every shell a host gives us. Names that some shells leave unset, such as
/// `TMPDIR`, `HOSTNAME` or `UID`, stay out: they would expand to nothing too.
/// `$NF` and `$NR` are awk's.
const STANDARD: [&str; 12] = [
    "HOME", "PATH", "USER", "LOGNAME", "SHELL", "PWD", "TERM", "PPID", "LINENO", "IFS", "NF", "NR",
];

#[derive(Clone, Debug, PartialEq)]
pub struct Variable {
    pub name: String,
    /// The `x` of `${NAME:-x}`.
    pub default: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Piece {
    Text(String),
    Variable { name: String, source: String },
}

/// A script split at the variables to ask for.
#[derive(Clone, Debug)]
pub struct Template {
    pub pieces: Vec<Piece>,
    /// Each once, in the order they appear.
    pub variables: Vec<Variable>,
    /// Uses that only a shell can work out, and may work out to nothing:
    /// `${DIR%/}`. Each once.
    pub left_to_shell: Vec<String>,
}

impl Template {
    pub fn new(script: &str) -> Self {
        let uses = find_uses(script);
        let is_known = |found: &Use| {
            STANDARD.contains(&found.name)
                || is_set_before(&script[..found.range.start], found.name)
        };
        let mut variables: Vec<Variable> = Vec::new();
        for found in uses.iter().filter(|found| found.is_question) {
            if is_known(found) {
                continue;
            }
            let default = found.default.map(str::to_string);
            match variables.iter_mut().find(|v| v.name == found.name) {
                Some(variable) => variable.default = variable.default.take().or(default),
                None => variables.push(Variable {
                    name: found.name.to_string(),
                    default,
                }),
            }
        }

        // Every use of an asked name is filled in, also one after an
        // assignment: that may sit in a branch that never runs.
        let mut pieces = Vec::new();
        let mut left_to_shell = Vec::new();
        let mut text_start = 0;
        for found in &uses {
            let is_asked = variables.iter().any(|v| v.name == found.name);
            let source = script[found.range.clone()].to_string();
            if found.is_shell_only {
                let is_risky = is_asked || (found.can_be_empty && !is_known(found));
                if is_risky && !left_to_shell.contains(&source) {
                    left_to_shell.push(source);
                }
                continue;
            }
            if !is_asked {
                continue;
            }
            if text_start < found.range.start {
                pieces.push(Piece::Text(
                    script[text_start..found.range.start].to_string(),
                ));
            }
            pieces.push(Piece::Variable {
                name: found.name.to_string(),
                source,
            });
            text_start = found.range.end;
        }
        if text_start < script.len() {
            pieces.push(Piece::Text(script[text_start..].to_string()));
        }
        Self {
            pieces,
            variables,
            left_to_shell,
        }
    }

    /// Whether the user has to fill in or confirm something before it runs.
    pub fn needs_answer(&self) -> bool {
        !self.variables.is_empty() || !self.left_to_shell.is_empty()
    }

    /// The script with the values put in as they are, never read again for
    /// variables of their own.
    pub fn fill<'a>(&'a self, value_of: impl Fn(&str) -> &'a str) -> String {
        self.pieces
            .iter()
            .map(|piece| match piece {
                Piece::Text(text) => text.as_str(),
                Piece::Variable { name, .. } => value_of(name),
            })
            .collect()
    }
}

/// Blank is as dangerous as empty: `rm -rf  /*`. A line break or another
/// control character would press keys in the terminal.
pub fn is_usable_value(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

/// One `$NAME` or `${NAME…}` in a script.
struct Use<'a> {
    name: &'a str,
    range: Range<usize>,
    default: Option<&'a str>,
    /// Whether this form makes flint ask. The others follow the asked name.
    is_question: bool,
    is_shell_only: bool,
    /// Nothing in this form says what an unset variable turns into.
    can_be_empty: bool,
}

fn find_uses(script: &str) -> Vec<Use<'_>> {
    let bytes = script.as_bytes();
    let mut uses = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            // `\$` is a plain dollar sign.
            b'\\' => at += 2,
            // `$$` is the shell's process id.
            b'$' if bytes.get(at + 1) == Some(&b'$') => at += 2,
            b'$' => match use_at(script, at) {
                Some(found) => {
                    // A shell-only form may hold others: `${A:-${B}}`.
                    at = match found.is_shell_only {
                        true => at + 2,
                        false => found.range.end,
                    };
                    uses.push(found);
                }
                None => at += 1,
            },
            _ => at += 1,
        }
    }
    uses
}

/// The variable use that starts with the `$` at `start`.
fn use_at(script: &str, start: usize) -> Option<Use<'_>> {
    let after_dollar = &script[start + 1..];
    let Some(inside) = after_dollar.strip_prefix('{') else {
        let name = leading_name(after_dollar).filter(|name| is_variable_name(name))?;
        return Some(Use {
            name,
            range: start..start + 1 + name.len(),
            default: None,
            is_question: true,
            is_shell_only: false,
            can_be_empty: true,
        });
    };

    // `${#NAME}` is a length, `${!NAME}` an indirect read.
    let prefix = usize::from(inside.starts_with(['#', '!']));
    let name = leading_name(&inside[prefix..]).filter(|name| is_variable_name(name))?;
    let rest = &inside[prefix + name.len()..];
    let end = start + 2 + inside.find('}')? + 1;
    let simple = match prefix {
        0 => simple_form(rest),
        _ => None,
    };
    Some(Use {
        name,
        range: start..end,
        default: simple.and_then(|(default, _)| default),
        is_question: simple.is_some_and(|(_, is_question)| is_question),
        is_shell_only: simple.is_none(),
        can_be_empty: !inside.starts_with('#') && !handles_unset(rest),
    })
}

/// `${A:-x}`, `${A:=x}`, `${A:?x}` and `${A:+x}`, with or without the colon.
fn handles_unset(rest: &str) -> bool {
    let operator = rest.strip_prefix(':').unwrap_or(rest);
    operator.starts_with(['-', '=', '?', '+'])
}

/// What follows the name in a form flint fills in itself: the default, and
/// whether the form asks. `None` for every other form.
fn simple_form(rest: &str) -> Option<(Option<&str>, bool)> {
    let (operator, _) = rest.split_once('}')?;
    if operator.is_empty() {
        return Some((None, true));
    }
    // Quotes and nested variables inside mean something only to a shell.
    let is_plain = !operator.contains(['$', '`', '\'', '"', '\\', '{', '\n']);
    if operator.starts_with(":?") && is_plain {
        return Some((None, true));
    }
    let default = operator.strip_prefix(":-").filter(|_| is_plain)?;
    // `${NAME:-}` says that empty is fine.
    Some((
        (!default.trim().is_empty()).then_some(default),
        !default.is_empty(),
    ))
}

/// The shell name `text` starts with, if any.
fn leading_name(text: &str) -> Option<&str> {
    let len = text
        .bytes()
        .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        .count();
    let name = &text[..len];
    (len > 0 && !name.as_bytes()[0].is_ascii_digit()).then_some(name)
}

/// `UPPER_SNAKE`. `$_` is a shell's own.
fn is_variable_name(name: &str) -> bool {
    !name.bytes().any(|byte| byte.is_ascii_lowercase())
        && name.bytes().any(|byte| byte.is_ascii_uppercase())
}

/// After one of these it takes a shell to tell what is set: here-documents,
/// functions, `unset`, tests with `&&` inside, and blocks that run in a
/// subshell.
const UNCLEAR: [&str; 13] = [
    "<<",
    "()",
    "function ",
    "unset ",
    "[[ ",
    "| while",
    "| {",
    "done |",
    "done &",
    "; } |",
    "; } &",
    "\n} |",
    "\n} &",
];

/// Whether a whole statement in `before` gives `name` a value.
///
/// shortcut: no shell grammar. A branch or a loop that never runs counts as
/// run, and a name is missed when it is set in another piped block
/// (`| for …`, `fi | …`), stands as the prompt of `read -p A`, or follows an
/// escaped quote in `$'…'`. Use a real shell parser if one of these turns up
/// in a snippet.
fn is_set_before(before: &str, name: &str) -> bool {
    if UNCLEAR.iter().any(|sign| before.contains(sign)) {
        return false;
    }
    let (code, single_quote) = mask_quotes(before);
    // Single quotes hold a script for another shell, which knows only its own
    // variables: `ssh host 'for A in x y; do echo ${A}; done'`.
    if let Some(start) = single_quote {
        return is_set_before(&before[start..], name);
    }
    let code = code.replace("&&", ";").replace("||", ";");
    let statements: Vec<&str> = code.split([';', '\n']).collect();
    let mut depth = 0;
    let mut is_set = false;
    // Not the last one, with the use in it: the shell reads the use first.
    for (at, statement) in statements[..statements.len() - 1].iter().enumerate() {
        // What a subshell sets ends with it.
        let is_subshell = depth != 0;
        depth += statement.matches('(').count() as i32 - statement.matches(')').count() as i32;
        if !is_subshell && sets(statement, name) {
            is_set = !is_condition_of_ended_loop(&statements, at);
        }
    }
    is_set
}

/// `while read NAME` ends when there is nothing more to read, and leaves NAME empty.
fn is_condition_of_ended_loop(statements: &[&str], at: usize) -> bool {
    let start = statements[..=at]
        .iter()
        .rposition(|statement| loop_word(statement).is_some());
    let Some(start) =
        start.filter(|at| matches!(loop_word(statements[*at]), Some("while" | "until")))
    else {
        return false;
    };
    let mut depth = 0;
    statements[start..].iter().any(|statement| {
        depth += i32::from(is_loop_start(statement));
        let ends = statement
            .split(|c: char| !c.is_alphanumeric())
            .filter(|word| *word == "done");
        depth -= ends.count() as i32;
        depth <= 0
    })
}

fn is_loop_start(statement: &str) -> bool {
    loop_word(statement).is_some_and(|word| word != "do")
}

/// The last of the loop words `statement` begins with: `while` for `do while read A`.
fn loop_word(statement: &str) -> Option<&str> {
    const LOOP: [&str; 5] = ["while", "until", "for", "select", "do"];
    const OTHER: [&str; 6] = ["then", "else", "elif", "if", "{", "!"];
    statement
        .split_whitespace()
        .take_while(|word| LOOP.contains(word) || OTHER.contains(word))
        .filter(|word| LOOP.contains(word))
        .last()
}

/// `NAME=value` alone, `for NAME in …` or `read … NAME`.
fn sets(statement: &str, name: &str) -> bool {
    const BEFORE: [&str; 12] = [
        "do", "then", "else", "if", "while", "until", "{", "IFS=", "export", "readonly", "local",
        "declare",
    ];
    let mut rest = statement.trim();
    while let Some((word, after)) = rest.split_once(char::is_whitespace) {
        if !BEFORE.contains(&word) {
            break;
        }
        rest = after.trim_start();
    }
    if let Some(value) = rest.strip_prefix(name).and_then(|r| r.strip_prefix('=')) {
        return is_one_value(value);
    }
    let words: Vec<&str> = rest.split_whitespace().collect();
    match words[..] {
        ["for", variable, "in", ..] => variable == name,
        ["read", .., last] => last == name && !rest.contains(['<', '>', '|', '&']),
        _ => false,
    }
}

/// Not empty, and no command after it: `NAME=x command` sets nothing.
fn is_one_value(value: &str) -> bool {
    if value.starts_with("$(") {
        return value.find(')') == Some(value.len() - 1);
    }
    let is_empty = value.trim_matches(['\'', '"']).is_empty();
    !is_empty && !value.contains([' ', '\t', '|', '&', '<', '>', '(', ')'])
}

/// `text` without comments and with `_` for everything quoted, and where the
/// text of a single quote starts that is still open at the end.
fn mask_quotes(text: &str) -> (String, Option<usize>) {
    let mut code = String::new();
    let mut open: Option<(char, usize)> = None;
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match open {
            Some((quote, _)) if c == quote => {
                open = None;
                code.push(c);
            }
            Some(('\'', _)) => code.push('_'),
            _ if c == '\\' => {
                chars.next();
                code.push('_');
            }
            Some(_) => code.push('_'),
            None if c == '#' && !code.ends_with(|c: char| !c.is_whitespace() && c != ';') => {
                if chars.any(|(_, c)| c == '\n') {
                    code.push('\n');
                }
            }
            None => {
                if matches!(c, '\'' | '"' | '`') {
                    open = Some((c, at + 1));
                }
                code.push(c);
            }
        }
    }
    let single_quote = open.filter(|(quote, _)| *quote == '\'');
    (code, single_quote.map(|(_, start)| start))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(script: &str) -> Vec<String> {
        Template::new(script)
            .variables
            .into_iter()
            .map(|variable| variable.name)
            .collect()
    }

    /// Every variable gets the value `<NAME>`.
    fn filled(script: &str) -> String {
        let template = Template::new(script);
        let values: Vec<(String, String)> = template
            .variables
            .iter()
            .map(|v| (v.name.clone(), format!("<{}>", v.name)))
            .collect();
        template.fill(|name| {
            let (_, value) = values
                .iter()
                .find(|(known, _)| known == name)
                .expect("every filled name is asked for");
            value
        })
    }

    #[test]
    fn asks_for_each_variable_once_and_in_order() {
        assert_eq!(asked("ls ${DIR}/*"), ["DIR"]);
        assert_eq!(asked("cp ${SRC} ${DST}; ls ${SRC}"), ["SRC", "DST"]);
        assert_eq!(asked("a ${DB_1} ${_X} ${A}${B}"), ["DB_1", "_X", "A", "B"]);
        assert_eq!(asked("rm -rf $DIR/* \"$LOGS\""), ["DIR", "LOGS"]);
        assert_eq!(filled("rm -rf $DIR/*"), "rm -rf <DIR>/*");
        assert!(asked("uptime").is_empty());
        assert!(asked("").is_empty());
    }

    #[test]
    fn leaves_what_is_not_a_variable_of_ours() {
        for script in [
            "echo ${dir} ${Dir} ${1} ${10} ${_} ${} ${@} $1 $$ $?",
            "echo ${A B} ${DIR",
            r"echo \${DIR} \\\${DIR} \$DIR",
            "awk '{print $NF, $NR}' f",
            "echo $${DIR}",
            "echo {DIR} $ {DIR}",
        ] {
            assert!(asked(script).is_empty(), "{script}");
            assert_eq!(filled(script), script);
        }
        // Two backslashes are one backslash, and then a variable.
        assert_eq!(asked(r"echo \\${DIR}"), ["DIR"]);
        assert_eq!(asked("echo \\é${DIR}é"), ["DIR"]);
        assert_eq!(asked("${DIR}\\"), ["DIR"]);
    }

    #[test]
    fn standard_variables_are_left_to_the_shell() {
        let script = "ls ${HOME} ${PATH} ${USER} $PWD $SHELL ${HOME%/}";
        assert!(asked(script).is_empty());
        assert_eq!(filled(script), script);
        // Often unset, so they are asked for.
        assert_eq!(asked("ls ${TMPDIR}/*"), ["TMPDIR"]);
        assert_eq!(asked("${HOME_DIR}"), ["HOME_DIR"]);
        for name in [
            "HOSTNAME",
            "LANG",
            "UID",
            "EUID",
            "RANDOM",
            "SECONDS",
            "SSH_CONNECTION",
            "SSH_CLIENT",
            "SSH_TTY",
        ] {
            assert_eq!(asked(&format!("rm -rf /srv/${name}")), [name]);
        }
    }

    #[test]
    fn variables_the_script_sets_are_left() {
        for script in [
            "DIR=/tmp/x; ls ${DIR}/*",
            "DIR=/tmp/x; ls $DIR/* ${DIR%/}/*",
            "DIR=/tmp/x\nls ${DIR}/*",
            "DIR=/tmp/x && ls ${DIR}/*",
            "DIR=$(mktemp -d); ls ${DIR}/*",
            "DIR=`date +%F`; echo ${DIR}",
            "DIR=\"a; b\"; echo \"${DIR}\"",
            "local DIR='a b'; echo ${DIR}",
            "echo it\\'s # don't\nDIR=x\necho ${DIR}",
            "read -t 5 A DIR; echo ${DIR}",
            "DIR=x; cd ${DIR} && ls ${DIR}/*",
            "DIR=x; echo ${DIR} | cat; ls ${DIR}/*",
            "while true; do DIR=x; echo ${DIR}; done",
            "  DIR=x # note\n echo ${DIR}",
            "export DIR=x; echo ${DIR}",
            "readonly DIR=x; echo ${DIR}",
            "for DIR in a b; do echo ${DIR}; done",
            "for DIR in a b\ndo\n  echo ${DIR}\ndone",
            "read DIR; echo ${DIR}",
            "read -r -p 'Which? ' DIR && echo ${DIR}",
            "read -rp 'Which? ' DIR; echo ${DIR}",
            "while read -r DIR; do echo ${DIR}; done < list",
            "while IFS= read -r DIR; do echo ${DIR}; done",
            "while read -r DIR; do for A in a b; do ls $A; done; echo ${DIR}; done < list",
            "while true; do read DIR; echo ${DIR}; done; echo ${DIR}",
            "while read DIR; do :; done; DIR=x; echo ${DIR}",
            "for DIR in a b; do :; done; echo ${DIR}",
            "if true; then DIR=x; else DIR=y; fi; echo ${DIR}",
            "[ -n a ] && DIR=x; echo ${DIR}",
            "{ DIR=x; }; echo ${DIR}",
            "DIR=x; ( cd /; echo ${DIR} ) | cat; echo ${DIR}",
            "ssh web 'for DIR in a b; do echo ${DIR}; done'",
        ] {
            assert!(asked(script).is_empty(), "{script}");
            assert_eq!(filled(script), script);
        }
    }

    #[test]
    fn what_only_looks_like_an_assignment_does_not_count() {
        for script in [
            // Only the command itself gets it; the shell reads `${DIR}` first.
            "DIR=x ls ${DIR}/*",
            "docker run -e DIR=x img; ls ${DIR}/*",
            "echo DIR=x; ls ${DIR}/*",
            "env DIR=x; ls ${DIR}/*",
            "# DIR=x\nls ${DIR}/*",
            "echo 'a\nDIR=x\n'; ls ${DIR}/*",
            "echo \"a\nDIR=x\n\"; ls ${DIR}/*",
            "cat <<EOF\nDIR=x\nEOF\nls ${DIR}/*",
            "cat <<'EOF'\nDIR=x\nEOF\nls ${DIR}/*",
            "cat <<-EOF\n\tDIR=x\n\tEOF\nls ${DIR}/*",
            "cat <<< a\nls ${DIR}/*",
            "ssh web 'DIR=x'; ls ${DIR}/*",
            // The local shell fills in double quotes before ssh runs.
            "ssh web \"DIR=x; ls ${DIR}/*\"",
            // Used before it is set.
            "ls ${DIR}/*; DIR=x",
            "DIR=${DIR}/sub",
            "export A=1 DIR=${DIR}",
            // Set in a subshell only.
            "(DIR=x); ls ${DIR}/*",
            "$(DIR=x); ls ${DIR}/*",
            "echo x | read DIR; ls ${DIR}/*",
            "DIR=x | cat; ls ${DIR}/*",
            "DIR=x & ls ${DIR}/*",
            "cat list | while read DIR; do :; done; ls ${DIR}/*",
            // Empty once the loop has read everything.
            "while read -r DIR; do :; done < list; ls ${DIR}/*",
            "while read DIR\ndo\n sleep 1 & done\nls ${DIR}/*",
            "DIR=x; while IFS= read -r DIR; do :; done; ls ${DIR}/*",
            "for A in a; do while read DIR; do :; done; ls ${DIR}/*; done",
            "while [ -n x ] && read DIR; do :; done; ls ${DIR}/*",
            "until ! read DIR; do for A in a; do :; done; done; ls ${DIR}/*",
            // Set in a function that may never run.
            "f() { DIR=x; }; ls ${DIR}/*",
            "function f {\n local DIR=x\n}\nls ${DIR}/*",
            "DIR=x; unset DIR; ls ${DIR}/*",
            "[[ a && DIR=x && b ]]; ls ${DIR}/*",
            "((DIR=1)); ls ${DIR}/*",
            "export DIR; ls ${DIR}/*",
            "read -p DIR A; ls ${DIR}/*",
            "read A < DIR; ls ${DIR}/*",
            "MY_DIR=x; ls ${DIR}/*",
            "DIR = x; ls ${DIR}/*",
            "(cd /; DIR=x; ls); ls ${DIR}/*",
            "$(cd /; DIR=x; ls); ls ${DIR}/*",
            "`cd /; DIR=x; ls`; ls ${DIR}/*",
            "cat list | while read f; do DIR=$f; done; ls ${DIR}/*",
            "# a; DIR=x\nls ${DIR}/*",
            "DIR=x ls; ls ${DIR}/*",
            "DIR=$(a) ls $(b); ls ${DIR}/*",
            "echo a \\\nDIR=x\nls ${DIR}/*",
            "DIR=; ls ${DIR}/*",
            "DIR=''; ls ${DIR}/*",
            "ssh web \"cd /; DIR=x; ls ${DIR}/*\"",
            "ssh web 'cd /; DIR=x; ls'; ls ${DIR}/*",
            // The other machine does not know it.
            "DIR=x; ssh web 'ls ${DIR}/*'",
            "DIR=x; ssh web <<'EOF'\nls ${DIR}/*\nEOF",
            "echo x | { cat; DIR=x; }; ls ${DIR}/*",
            "{ cd /; DIR=x; } & ls ${DIR}/*",
            "for F in a; do DIR=x; done | cat; ls ${DIR}/*",
            // A question that a real shell parser would not need.
            "[[ -n a && b < c ]] && DIR=x; echo ${DIR}",
            "DIR=\"$(ls \"a b\" | head; echo ')')\"; echo ${DIR}",
            "DIR+=x; echo ${DIR}",
            "DIR=(a b); echo ${DIR}",
            "DIR=x > log; echo ${DIR}",
            "export A=1 DIR=x; echo ${DIR}",
            "declare -r DIR=x; echo ${DIR}",
            "select DIR in a b; do echo ${DIR}; done",
            "read -t 5 A DIR < file; echo ${DIR}",
            "cat list | while read DIR; do echo ${DIR}; done",
            "case a in a) DIR=x;; *) DIR=y;; esac; echo ${DIR}",
            "(DIR=x; echo ${DIR})",
            "f() { local DIR=$1; echo ${DIR}; }; f a",
            "function f { DIR=x; echo ${DIR}; }",
            "DIR=x; cat <<EOF\n${DIR}\nEOF",
            "DIR=x \\\n; echo ${DIR}",
            "cat > run.sh <<'EOF'\nDIR=x\necho ${DIR}\nEOF",
        ] {
            assert_eq!(asked(script), ["DIR"], "{script}");
            assert!(!filled(script).contains("${DIR}"), "{script}");
        }
    }

    #[test]
    fn an_asked_name_is_filled_in_everywhere() {
        // The assignment may never run, and `$DIR` is the same variable.
        assert_eq!(
            filled("[ -d ${DIR} ] || DIR=/x; ls ${DIR}/* $DIR/a '${DIR}' $DIRS"),
            "[ -d <DIR> ] || DIR=/x; ls <DIR>/* <DIR>/a '<DIR>' <DIRS>"
        );
        assert_eq!(filled(r"\${DIR} ${DIR}"), r"\${DIR} <DIR>");
    }

    #[test]
    fn defaults_are_offered() {
        let template = Template::new("run -p ${PORT:-8080} ${HOST:?which host} ${PORT}");
        let expected = [("PORT", Some("8080")), ("HOST", None)].map(|(name, default)| Variable {
            name: name.to_string(),
            default: default.map(str::to_string),
        });
        assert_eq!(template.variables, expected);
        assert_eq!(
            filled("run ${PORT:-8080} ${PORT} ${HOST:?which}"),
            "run <PORT> <PORT> <HOST>"
        );
        // The default may come after the first use.
        let later = Template::new("${PORT} ${PORT:-80}").variables;
        assert_eq!(later[0].default.as_deref(), Some("80"));
    }

    #[test]
    fn an_empty_default_says_that_empty_is_fine() {
        let script = "run ${EXTRA:-}";
        assert!(asked(script).is_empty());
        assert_eq!(filled(script), script);
        assert_eq!(filled("run ${A:-} ${A}"), "run <A> <A>");
    }

    #[test]
    fn forms_only_a_shell_can_fill_are_named() {
        let template = Template::new("ls ${DIR}; ls ${DIR%/}/* ${#DIR} ${DIR%/}");
        assert_eq!(template.left_to_shell, ["${DIR%/}", "${#DIR}"]);
        assert_eq!(
            filled("ls ${DIR}; ls ${DIR%/}/*"),
            "ls <DIR>; ls ${DIR%/}/*"
        );
        // The variable inside a default is found too.
        assert_eq!(asked("${A:-${B}}"), ["B"]);
        assert_eq!(filled("${A:-${B}}"), "${A:-<B>}");
        assert!(asked("${A:-\"x\"}").is_empty());
    }

    #[test]
    fn a_form_that_may_come_out_empty_needs_an_answer() {
        for form in [
            "${DIR%/}",
            "${DIR##*/}",
            "${DIR:0:3}",
            "${DIR/a/b}",
            "${!DIR}",
        ] {
            let template = Template::new(&format!("rm -rf {form}/*"));
            assert!(template.variables.is_empty(), "{form}");
            assert_eq!(template.left_to_shell, [form]);
            assert!(template.needs_answer(), "{form}");
        }
        for script in [
            "echo ${#DIR} ${DIR:-\"x\"} ${DIR:=x} ${DIR?no} ${DIR:+x}",
            "DIR=/x; ls ${DIR%/}/*",
            "ls ${HOME%/}/*",
        ] {
            assert!(!Template::new(script).needs_answer(), "{script}");
        }
    }

    #[test]
    fn values_go_in_as_they_are() {
        let template = Template::new("echo '${A}' ${B}");
        let filled = template.fill(|name| match name {
            "A" => "it's ${B} $(x) \\",
            _ => "b",
        });
        assert_eq!(filled, "echo 'it's ${B} $(x) \\' b");
    }

    #[test]
    fn blank_values_and_control_characters_cannot_run() {
        for value in ["", " ", "\t", "\u{a0}", "a\nb", "a\r", "\u{1b}[A", "a\u{3}"] {
            assert!(!is_usable_value(value), "{value:?}");
        }
        for value in ["a", "/", " a ", "0", "é", "-"] {
            assert!(is_usable_value(value), "{value:?}");
        }
    }

    #[test]
    fn broken_scripts_are_read_to_the_end() {
        for script in [
            "\\",
            "$",
            "${",
            "'",
            "\"",
            "`",
            "$(",
            "((",
            ")",
            "}",
            "fi done",
            "|",
            "&",
            "<",
            "<<",
            "<<EOF",
            "<<EOF\n",
            "<<'EOF'",
            "<<'EOF'\n",
            "[[",
            "[[ (",
            "é(é",
            "function",
            "for",
            "case a in",
            "\\é'",
            "f()",
            "$'\\",
            "a=(",
            "<(",
            "&>",
        ] {
            assert!(asked(script).is_empty(), "{script}");
            assert_eq!(asked(&format!("${{DIR}} {script}")), ["DIR"], "{script}");
        }
    }
}
