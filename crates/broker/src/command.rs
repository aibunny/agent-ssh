//! Command rules: which free-form commands the operator permits.
//!
//! A command is split into words the way a POSIX shell would. Anything the shell
//! would expand or redirect is refused, every part of a pipeline or list must
//! match a rule, and the broker sends its own quoted copy of the matched words.
//! What was checked is therefore what runs.

use crate::render::{is_safe_literal_token, shell_escape};

/// Joining two commands is fine because each one is checked on its own.
const OPERATORS: [&str; 4] = ["&&", "||", "|", ";"];
/// The only redirections allowed: they cannot read or write a file.
const REDIRECTIONS: [&str; 3] = ["2>&1", "2>/dev/null", ">/dev/null"];

/// Programs that run code given as an argument.
const RUNS_ITS_ARGUMENTS: &[&str] = &[
    "ash",
    "at",
    "awk",
    "bash",
    "batch",
    "bun",
    "busybox",
    "chroot",
    "command",
    "crontab",
    "csh",
    "dash",
    "deno",
    "doas",
    "emacs",
    "env",
    "eval",
    "exec",
    "expect",
    "fish",
    "flock",
    "gawk",
    "ionice",
    "ksh",
    "lua",
    "luajit",
    "mawk",
    "nawk",
    "nice",
    "node",
    "nodejs",
    "nohup",
    "nsenter",
    "osascript",
    "parallel",
    "perl",
    "php",
    "pkexec",
    "pwsh",
    "python",
    "rsync",
    "ruby",
    "runuser",
    "script",
    "sed",
    "setpriv",
    "setsid",
    "sh",
    "source",
    "ssh",
    "stdbuf",
    "strace",
    "su",
    "sudo",
    "systemd-run",
    "taskset",
    "tclsh",
    "tcsh",
    "time",
    "timeout",
    "tmux",
    "toybox",
    "unshare",
    "vi",
    "vim",
    "watch",
    "xargs",
    "zsh",
];

/// Programs that run a command in a container after one of `RUN_VERBS`.
const RUNS_IN_CONTAINERS: &[&str] = &[
    "crictl", "docker", "incus", "kubectl", "lxc", "nerdctl", "oc", "podman",
];
const RUN_VERBS: [&str; 3] = ["exec", "run", "debug"];

/// Flags of otherwise harmless programs whose value is a command.
const FLAGS_THAT_RUN: &[&str] = &[
    "--checkpoint-action",
    "--exec",
    "--open-files-in-pager",
    "--pre",
    "--receive-pack",
    "--rsh",
    "--rsync-path",
    "--to-command",
    "--upload-pack",
    "--use-compress-program",
    "-exec",
    "-execdir",
    "-ok",
    "-okdir",
];

/// The program without its directory and version, so that `/usr/bin/python3.12` is `python`.
fn program_name(word: &str) -> &str {
    let name = word.rsplit('/').next().unwrap_or(word);
    let unversioned = name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-'));
    if unversioned.is_empty() {
        name
    } else {
        unversioned
    }
}

/// Whether the word after this one is the value of a `sudo` flag.
fn sudo_flag_needs_value(word: &str) -> bool {
    const SHORT: &str = "CDRTUghprtu";
    const LONG: [&str; 11] = [
        "chdir",
        "chroot",
        "close-from",
        "command-timeout",
        "group",
        "host",
        "other-user",
        "prompt",
        "role",
        "type",
        "user",
    ];
    match (word.strip_prefix("--"), word.strip_prefix('-')) {
        (Some(long), _) => LONG.contains(&long),
        // In `-uroot` the value is part of the word.
        (None, Some(short)) => short.find(|c| SHORT.contains(c)) == short.len().checked_sub(1),
        (None, None) => false,
    }
}

/// One permitted command form, such as `journalctl [-u= -n= --no-pager]`.
///
/// `words` must match exactly and in order. After them, a command may use any of
/// `flags` anywhere, and its other words must match `operands` by position. It may
/// have fewer operands, and more only if the rule ends in `...`.
#[derive(Debug, Clone)]
pub(crate) struct CommandRule {
    source: String,
    words: Vec<String>,
    flags: Vec<Flag>,
    operands: Vec<Pattern>,
    /// The last operand may repeat.
    repeats: bool,
}

#[derive(Debug, Clone)]
struct Flag {
    name: String,
    /// `None` for a switch that takes no value.
    value: Option<Pattern>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Pattern {
    Any,
    Prefix(String),
    Exact(String),
}

impl Pattern {
    fn exact(&self) -> Option<&str> {
        match self {
            Self::Exact(word) => Some(word),
            Self::Any | Self::Prefix(_) => None,
        }
    }

    fn parse(text: &str) -> Result<Self, String> {
        let (prefix, wildcard) = match text.strip_suffix('*') {
            Some(prefix) => (prefix, true),
            None => (text, false),
        };
        if !is_safe_literal_token(prefix) {
            return Err(format!(
                "'{text}' has a character that rules cannot use; '*' may only end a word"
            ));
        }
        Ok(match (prefix, wildcard) {
            ("", true) => Self::Any,
            (prefix, true) => Self::Prefix(prefix.to_string()),
            (exact, false) => Self::Exact(exact.to_string()),
        })
    }

    /// An absolute path of a file, or a prefix ending in `*`.
    pub fn parse_path(text: &str) -> Result<Self, String> {
        if !text.starts_with('/') || text.split('/').any(|part| part == "..") {
            return Err("must be an absolute path without '..'".to_string());
        }
        Self::parse(text)
    }

    pub fn matches(&self, value: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Prefix(prefix) => {
                value.starts_with(prefix.as_str()) && value.split('/').all(|part| part != "..")
            }
            Self::Exact(exact) => value == exact,
        }
    }
}

impl CommandRule {
    pub fn parse(source: &str) -> Result<Self, String> {
        let (before, flags, after) = match source.split_once('[') {
            Some((before, rest)) => {
                let (flags, after) = rest.split_once(']').ok_or("'[' is never closed")?;
                (before, flags, after)
            }
            None => {
                let end = source
                    .split_inclusive(' ')
                    .take_while(|word| !word.contains('*'))
                    .map(str::len)
                    .sum();
                let (words, operands) = source.split_at(end);
                (words, "", operands)
            }
        };

        let words = before
            .split_ascii_whitespace()
            .map(|word| match Pattern::parse(word)? {
                Pattern::Exact(word) if word != "..." => Ok(word),
                _ => Err(format!(
                    "'{word}' must come after the fixed words and [flags]"
                )),
            })
            .collect::<Result<Vec<_>, String>>()?;
        let flags = flags
            .split_ascii_whitespace()
            .map(Flag::parse)
            .collect::<Result<Vec<_>, _>>()?;
        let (after, repeats) = match after.trim_end().strip_suffix("...") {
            Some(after) if after.ends_with(' ') && !after.trim().is_empty() => (after, true),
            Some(_) => return Err("'...' must follow an operand that may repeat".to_string()),
            None => (after, false),
        };
        let operands = after
            .split_ascii_whitespace()
            .map(Pattern::parse)
            .collect::<Result<Vec<_>, _>>()?;

        let rule = Self {
            source: source.trim().to_string(),
            words,
            flags,
            operands,
            repeats,
        };
        rule.check_program()?;
        Ok(rule)
    }

    /// Catch rules that look narrow but permit anything. This is a guard against
    /// mistakes; the list cannot name every program that runs its arguments.
    fn check_program(&self) -> Result<(), String> {
        let mut words = self.words.iter();
        let mut program = words.next().ok_or("a rule must start with a program")?;
        if program == "sudo" {
            let mut is_value = false;
            program = words
                .find(|word| {
                    let skip = is_value || word.starts_with('-') || word.contains('=');
                    is_value = !is_value && sudo_flag_needs_value(word);
                    !skip
                })
                .ok_or("a sudo rule must name the program it runs")?;
        }
        let name = program_name(program);
        let open_ended = self.operands.contains(&Pattern::Any)
            || (self.flags.iter()).any(|flag| flag.value == Some(Pattern::Any));
        let runs_argument = |word: &str| RUNS_ITS_ARGUMENTS.contains(&program_name(word));
        let refuse = |name: &str| {
            Err(format!(
                "'{name}' runs what it is given, so '*' or a free flag value would permit any command; \
                 list exact arguments, or use allow_unrestricted_sessions"
            ))
        };
        if open_ended && runs_argument(program) {
            return refuse(name);
        }
        // Words as a caller types them. `None` stands for a free one.
        let words = (self.words.iter().map(|word| Some(word.as_str())))
            .chain(self.operands.iter().map(Pattern::exact));
        let words: Vec<_> = words.collect();
        if RUNS_IN_CONTAINERS.contains(&name)
            && let Some(verb) =
                (words.iter()).position(|word| word.is_some_and(|word| RUN_VERBS.contains(&word)))
        {
            let inner: Vec<_> = (words[verb + 1..].iter().filter(|w| **w != Some("--"))).collect();
            if open_ended
                && let Some(word) = inner.iter().flat_map(|w| **w).find(|w| runs_argument(w))
            {
                return refuse(word);
            }
            // The container and the program come first. A flag among them may take
            // the next word as its value.
            let is_flag = |word: &&&Option<&str>| word.is_some_and(|word| word.starts_with('-'));
            let fixed = 2 + 2 * inner.iter().filter(is_flag).count();
            let is_open = |index: usize| {
                (self.operands).contains(&Pattern::Any)
                    && inner.get(index).is_none_or(|w| w.is_none())
            };
            if (0..fixed).any(is_open) {
                return refuse(name);
            }
        }
        for flag in &self.flags {
            let runs = FLAGS_THAT_RUN.contains(&flag.name.as_str())
                || (name == "git" && flag.name == "-c" && self.words.len() == 1);
            if runs && !matches!(flag.value, Some(Pattern::Exact(_))) {
                return refuse(&flag.name);
            }
        }
        Ok(())
    }

    /// The words to run if this rule permits them.
    fn apply(&self, words: &[String]) -> Option<Vec<String>> {
        let mut rest = words.strip_prefix(self.words.as_slice())?;
        let mut matched = self.words.clone();
        let mut operands = self.operands.iter();
        let repeated = self.operands.last().filter(|_| self.repeats);
        while let Some((word, after)) = rest.split_first() {
            rest = after;
            if word.len() < 2 || !word.starts_with('-') {
                let operand = operands.next().or(repeated)?;
                matched.push(operand.matches(word).then(|| word.clone())?);
            } else if self.permits_flag(word) {
                matched.push(word.clone());
            } else {
                let (value, after) = rest.split_first()?;
                rest = after;
                if value.starts_with('-') || !self.permits_value(word, value) {
                    return None;
                }
                // `--flag=value` cannot be read as a switch followed by an operand.
                if word.starts_with("--") {
                    matched.push(format!("{word}={value}"));
                } else {
                    matched.extend([word.clone(), value.clone()]);
                }
            }
        }
        Some(matched)
    }

    /// A switch, a bundle of listed switches, or a flag with its value attached.
    fn permits_flag(&self, word: &str) -> bool {
        let is_switch =
            |name: &str| (self.flags.iter()).any(|flag| flag.value.is_none() && flag.name == name);
        let is_bundle = word.len() > 2
            && !word.starts_with("--")
            && word[1..].chars().all(|c| is_switch(&format!("-{c}")));
        let has_attached_value = (self.flags.iter()).any(|flag| {
            let value =
                word.strip_prefix(flag.name.as_str())
                    .and_then(|value| match flag.name.len() {
                        2 => Some(value).filter(|value| !value.is_empty()),
                        _ => value.strip_prefix('='),
                    });
            matches!((&flag.value, value), (Some(pattern), Some(value)) if pattern.matches(value))
        });
        is_switch(word) || is_bundle || has_attached_value
    }

    fn permits_value(&self, name: &str, value: &str) -> bool {
        self.flags
            .iter()
            .any(|flag| flag.name == name && flag.value.as_ref().is_some_and(|p| p.matches(value)))
    }

    pub fn source(&self) -> &str {
        &self.source
    }
}

impl Flag {
    /// `-x` is a switch, `-x=` takes any value, `-x=api` and `-x=/var/*` limit the value.
    fn parse(text: &str) -> Result<Self, String> {
        let (name, value) = match text.split_once('=') {
            Some((name, "")) => (name, Some(Pattern::Any)),
            Some((name, value)) => (name, Some(Pattern::parse(value)?)),
            None => (text, None),
        };
        if name.len() < 2 || !name.starts_with('-') || !is_safe_literal_token(name) {
            return Err(format!(
                "'{text}' in [...] must be a flag such as -n or --since="
            ));
        }
        Ok(Self {
            name: name.to_string(),
            value,
        })
    }
}

/// Find a rule for one simple command among `rules`.
pub(crate) fn permitted(rules: &[CommandRule], words: &[String]) -> Option<Vec<String>> {
    rules.iter().find_map(|rule| rule.apply(words))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Operator(&'static str),
    Redirection(&'static str),
}

/// A command line made of simple commands joined by operators.
#[derive(Debug)]
pub(crate) struct CommandLine(Vec<Token>);

impl CommandLine {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut tokens = Vec::new();
        let mut rest = text;
        loop {
            rest = rest.trim_start_matches([' ', '\t']);
            if rest.is_empty() {
                break;
            }
            let redirection = REDIRECTIONS.into_iter().find(|redirection| {
                rest.strip_prefix(redirection).is_some_and(|after| {
                    after.is_empty() || after.starts_with([' ', '\t', '|', ';'])
                })
            });
            let operator = OPERATORS.into_iter().find(|op| rest.starts_with(op));
            let (token, length) = match (redirection, operator) {
                (Some(text), _) => (Token::Redirection(text), text.len()),
                (None, Some(text)) => (Token::Operator(text), text.len()),
                (None, None) => {
                    let (word, length) = read_word(rest)?;
                    (Token::Word(word), length)
                }
            };
            tokens.push(token);
            rest = &rest[length..];
        }
        let line = Self(tokens);
        if line.commands().any(|words| words.is_empty()) {
            return Err("there is an empty command".to_string());
        }
        Ok(line)
    }

    /// The words of each simple command.
    pub fn commands(&self) -> impl Iterator<Item = Vec<String>> {
        self.0
            .split(|token| matches!(token, Token::Operator(_)))
            .map(|tokens| {
                tokens
                    .iter()
                    .filter_map(|token| match token {
                        Token::Word(word) => Some(word.clone()),
                        _ => None,
                    })
                    .collect()
            })
    }

    /// Rebuild the line from `commands`, quoting every word that needs it.
    pub fn render(&self, commands: &[Vec<String>]) -> String {
        let segments = self.0.split(|token| matches!(token, Token::Operator(_)));
        let mut operators = self.0.iter().filter_map(|token| match token {
            Token::Operator(text) => Some(*text),
            _ => None,
        });
        let mut parts = Vec::new();
        for (tokens, words) in segments.zip(commands) {
            parts.extend(words.iter().map(|word| quote(word)));
            parts.extend(tokens.iter().filter_map(|token| match token {
                Token::Redirection(text) => Some(text.to_string()),
                _ => None,
            }));
            parts.extend(operators.next().map(str::to_string));
        }
        parts.join(" ")
    }
}

pub(crate) fn quote(word: &str) -> String {
    if !word.is_empty() && is_safe_literal_token(word) {
        word.to_string()
    } else {
        shell_escape(word)
    }
}

/// Read one shell word. Returns its value and its length in the source.
fn read_word(text: &str) -> Result<(String, usize), String> {
    let mut word = String::new();
    let mut quote = None;
    for (index, char) in text.char_indices() {
        let special = match (quote, char) {
            (_, char) if char.is_control() && char != '\t' => true,
            (Some(open), char) if open == char => {
                quote = None;
                continue;
            }
            (Some('\''), _) => false,
            (Some(_), char) => matches!(char, '$' | '`' | '\\'),
            (None, '\'' | '"') => {
                quote = Some(char);
                continue;
            }
            (None, ' ' | '\t' | '|' | ';') => return Ok((word, index)),
            (None, '&') if text[index..].starts_with("&&") => return Ok((word, index)),
            (None, '~' | '#') => index == 0,
            (None, char) => matches!(
                char,
                '$' | '`' | '\\' | '*' | '?' | '[' | ']' | '{' | '}' | '(' | ')' | '<' | '>' | '&'
            ),
        };
        if special {
            return Err(format!(
                "the shell would interpret {}; put it in single quotes if it is plain text",
                char.escape_debug()
            ));
        }
        word.push(char);
    }
    match quote {
        Some(_) => Err("a quote is never closed".to_string()),
        None => Ok((word, text.len())),
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    /// What would be sent for `command`, or `None` if no rule permits it.
    fn check(rules: &[&str], command: &str) -> Option<String> {
        let rules: Vec<_> = rules
            .iter()
            .map(|rule| CommandRule::parse(rule).expect("rule"))
            .collect();
        let line = CommandLine::parse(command).ok()?;
        let commands: Option<Vec<_>> = line
            .commands()
            .map(|words| permitted(&rules, &words))
            .collect();
        Some(line.render(&commands?))
    }

    #[test]
    fn permits_listed_forms() {
        let rules = [
            "df [-h -T]",
            "journalctl [-u= -n= --since= --no-pager]",
            "tail [-n=] /var/log/* ...",
            "grep [-i -E] *",
            "systemctl status *",
            "docker logs [--tail=] api",
            "docker logs [--tail=] web",
            "sudo -n systemctl restart api",
        ];
        for (command, sent) in [
            ("df", "df"),
            ("df -hT", "df -hT"),
            (
                "journalctl -u api -n50 --no-pager",
                "journalctl -u api -n50 --no-pager",
            ),
            (
                "journalctl --since '1 hour ago'",
                "journalctl '--since=1 hour ago'",
            ),
            ("journalctl --since=-1h", "journalctl --since=-1h"),
            (
                "tail -n 5 /var/log/syslog /var/log/auth.log",
                "tail -n 5 /var/log/syslog /var/log/auth.log",
            ),
            ("docker logs web --tail 10", "docker logs web --tail=10"),
            (
                "sudo -n systemctl restart api",
                "sudo -n systemctl restart api",
            ),
            (
                "journalctl -u api 2>&1 | grep -i \"disk full\" && df -h; df",
                "journalctl -u api 2>&1 | grep -i 'disk full' && df -h ; df",
            ),
            ("grep 'a$(b)*'", "grep 'a$(b)*'"),
        ] {
            assert_eq!(check(&rules, command).as_deref(), Some(sent), "{command}");
        }
    }

    #[test]
    fn refuses_everything_else() {
        let rules = [
            "df [-h]",
            "find [-name= -type=] /srv/*",
            "journalctl [-u=api -n=]",
            "tail [-n=] /var/log/*",
            "grep [-i] *",
            "sudo -n systemctl restart api",
        ];
        for command in [
            "rm -rf /",
            "/tmp/df",
            "df -x",
            "df /",
            "sudo df -h",
            "sudo systemctl restart api",
            "sudo -n systemctl restart api sshd",
            // Flags that turn a harmless program into a dangerous one.
            "find /srv/app -delete",
            "find /srv/app -exec rm {} ;",
            "find /srv/app -name -delete",
            "journalctl --vacuum-time=1s",
            "journalctl -u sshd",
            "journalctl -u=api",
            "journalctl -usshd",
            // Paths outside the permitted prefix.
            "tail /etc/shadow",
            "tail /var/log/../../etc/shadow",
            "tail -n /var/log/syslog /etc/shadow",
            // Every part must be permitted.
            "df | sh",
            "df && rm x",
            "df || rm x",
            "df; rm x",
            "df & rm x",
            "df |& sh",
            "df\nrm x",
            "df ;",
            "| df",
            "",
            // More operands than the rule has.
            "grep x /etc/hosts",
            // Expansion, substitution, and redirection.
            "df$IFS-h",
            "df $(id)",
            "df `id`",
            "grep \"$(id)\"",
            "grep \"\\$x\"",
            "grep ~/secret",
            "grep /etc/*",
            "grep {a,b}",
            "grep <(id)",
            "df > /etc/passwd",
            "df 2>/dev/nullx",
            "df 2>&1x",
            "r\\m x",
            "'r'm x",
            "PATH=/tmp df",
            "df #",
            "grep 'x",
        ] {
            assert_eq!(check(&rules, command), None, "{command}");
        }
    }

    #[test]
    fn rejects_rules_that_do_not_mean_what_they_say() {
        for rule in [
            "",
            "*",
            "[-h]",
            "df [-h",
            "df [h]",
            "tail /var/log/* [-n=]",
            "tail /var/*/x",
            "tail ...",
            "df [-h] ...",
            "echo $HOME",
            "bash *",
            "sudo -n -u postgres bash *",
            "sudo -nu postgres bash *",
            "sudo --user postgres bash *",
            "sudo -uroot bash *",
            "sudo LANG=C bash *",
            "sudo -u postgres *",
            "/usr/bin/python3.12 *",
            "docker exec app sh [-c=]",
            "docker exec * ...",
            "docker exec app *",
            "docker exec -u root app *",
            "docker run *",
            "docker run [--rm -c=] alpine sh",
            "docker [-c=] exec app sh",
            "sudo -n docker exec app sh [-c=]",
            "kubectl exec [-n=] deploy/api -- bash *",
            "git [-c=] status",
            "find [-exec=] /srv/*",
            "tar [-x --to-command=] /srv/*",
            "/usr/bin/python3 [-c=]",
            "sudo *",
            "sudo -n env *",
        ] {
            CommandRule::parse(rule).expect_err(rule);
        }
        CommandRule::parse("python3 /srv/app/manage.py migrate").expect("exact arguments");
        CommandRule::parse("systemctl status ssh").expect("a service, not the program");
        for rule in [
            "docker exec app cat *",
            "docker exec app tail [-n=] /var/log/app.log",
            "docker exec [-u=] app cat *",
            "docker compose exec app ls * ...",
            "kubectl exec deploy/api -- cat *",
            "docker logs [--tail=] *",
        ] {
            CommandRule::parse(rule).unwrap_or_else(|error| panic!("{rule}: {error}"));
        }
    }

    /// The shell must see exactly the words that were checked.
    #[test]
    fn a_real_shell_reads_back_the_checked_words() {
        let words = [
            "a b",
            "it's",
            "\"q\"",
            "$HOME",
            "`id`",
            "*",
            "x\\",
            "\\'; echo no #",
            "",
            "~",
            "é",
        ];
        let sent = words.map(quote).join(" ");
        let output = Command::new("sh")
            .args(["-c", &format!("printf '%s\\n' {sent}")])
            .output()
            .expect("sh");
        let read: Vec<_> = str::from_utf8(&output.stdout)
            .expect("utf-8")
            .lines()
            .collect();
        assert_eq!(read, words);
    }
}
