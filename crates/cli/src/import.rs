//! Turns the hosts of an OpenSSH config into servers.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::PathBuf,
    process::Command,
};

use agent_ssh_common::parse_config;
use serde_json::json;

const HEADER: &str = r#"# agent-ssh config, made from your SSH config. Check it with:
#   agent-ssh config validate
# All options: https://github.com/aibunny/agent-ssh/blob/main/docs/configuration.md

[broker]
audit_log_path = "./data/audit.jsonl"

"#;

/// Commands from the starter config that only read.
fn diagnose() -> &'static str {
    let start = crate::STARTER_CONFIG.find("[commands.diagnose]");
    let end = crate::STARTER_CONFIG.find("[commands.restart]");
    crate::STARTER_CONFIG
        .get(start.unwrap_or_default()..end.unwrap_or_default())
        .unwrap_or_default()
}

const GROUP: &str = r#"[groups.imported]
environment = "unknown"             # for the log, such as staging or production
auth_method = "key"                 # the keys and jump hosts of your SSH config
allow_commands = ["diagnose"]       # run without asking
ask_unlisted = true                 # you approve any other command, one at a time
"#;

/// A config with every named host, and how many there are.
pub fn config() -> Result<(String, usize), String> {
    let home = env::var_os("HOME").ok_or("$HOME is not set")?;
    let path = PathBuf::from(home).join(".ssh/config");
    let source = fs::read_to_string(&path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let mut servers = BTreeMap::new();
    for host in hosts(&source).collect::<BTreeSet<_>>() {
        let output = Command::new("ssh")
            .arg("-G")
            .arg("-F")
            .arg(&path)
            .args(["--", host])
            .output()
            .map_err(|error| format!("cannot run ssh: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "ssh cannot read the settings of {host}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let settings = String::from_utf8_lossy(&output.stdout);
        // Git hosts run no commands.
        if setting(&settings, "user") != "git" {
            let mut name = alias(host);
            while servers.contains_key(&name) {
                name.push_str("-2");
            }
            servers.insert(name.clone(), server(&name, host, &settings));
        }
    }
    let count = (servers.values())
        .filter(|server| !server.starts_with("\n#"))
        .count();
    if servers.is_empty() {
        return Err(format!("{} names no hosts to import", path.display()));
    }
    let servers: String = servers.into_values().collect();
    Ok((format!("{HEADER}{}{GROUP}{servers}", diagnose()), count))
}

/// Names after `Host` that stand for one host.
///
/// shortcut: does not follow `Include`; read those files too if people ask.
fn hosts(source: &str) -> impl Iterator<Item = &str> {
    let words = |line| str::split(line, |c: char| c.is_whitespace() || c == '=');
    (source.lines())
        .filter_map(move |line| {
            let mut words = words(line)
                .map(|word| word.trim_matches('"'))
                .filter(|word| !word.is_empty())
                .take_while(|word| !word.starts_with('#'));
            let is_host = words.next()?.eq_ignore_ascii_case("host");
            is_host.then_some(words)
        })
        .flatten()
        .filter(|name| {
            let is_plain = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
            !name.starts_with('-') && name.chars().all(is_plain)
        })
}

/// One value from the output of `ssh -G`.
fn setting<'a>(settings: &'a str, name: &str) -> &'a str {
    (settings.lines())
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_default()
}

/// The host's name with only the characters that a server name may have.
fn alias(host: &str) -> String {
    let name = host.to_ascii_lowercase().replace('.', "-");
    name.trim_start_matches(['-', '_']).to_string()
}

fn server(name: &str, host: &str, settings: &str) -> String {
    let user = setting(settings, "user");
    let text = format!(
        "\n[servers.{name}]\ngroup = \"imported\"\nhost = {}   # {}\nuser = {}\nport = {}\n",
        // The name from the SSH config, so that its keys and jump hosts still apply.
        json!(host),
        setting(settings, "hostname"),
        json!(user),
        setting(settings, "port"),
    );
    let (text, problem) = if user == "root" {
        // An agent with root on a server can undo any rule there, so do not enable it unasked.
        let reason = "logs in as root. Remove the \"# \" below only if you accept that.";
        let text = format!("{text}root_login_acknowledged = true\n");
        (text, Some(reason.to_string()))
    } else {
        let config = parse_config(&format!("{HEADER}{}{GROUP}{text}", diagnose()));
        let problem = config.err().map(|error| {
            let reason = error.to_string().replace('\n', " ");
            format!("needs changes: {reason}")
        });
        (text, problem)
    };
    let Some(problem) = problem else {
        return text;
    };
    let commented: String = (text.trim().lines())
        .map(|line| format!("# {line}\n"))
        .collect();
    format!("\n# {host} {problem}\n{commented}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_hosts_and_skips_patterns() {
        let source = "Host web-1 *.internal !bad\n  HostName 10.0.0.1\n\
                      host=db.example.com \"web-9\" # main box\nMatch host x\nHost *\n# Host no\nHostName h\n";
        assert_eq!(
            hosts(source).collect::<Vec<_>>(),
            ["web-1", "db.example.com", "web-9"]
        );
        assert_eq!(alias("DB.example.com"), "db-example-com");
    }

    #[test]
    fn imported_config_loads_and_leaves_root_logins_out() {
        let settings = |user: &str| format!("user {user}\nhostname 10.0.0.1\nport 2222\n");
        let web = server("web-1", "web-1", &settings("deploy"));
        let root = server("db", "db", &settings("root"));
        let config = format!("{HEADER}{}{GROUP}{web}{root}", diagnose());
        let parsed = agent_ssh_common::parse_config(&config).expect("config");
        assert_eq!(parsed.servers.len(), 1);
        assert_eq!(parsed.servers["web-1"].port, 2222);
        assert!(parsed.servers["web-1"].ask_commands.is_empty());
        agent_ssh_broker::Broker::from_config(parsed).expect("rules");

        let odd = server("x", "x", &settings("1admin"));
        assert!(odd.starts_with("\n# x needs changes"), "{odd}");

        // Following the instruction in the comment gives a server that loads.
        let uncommented: String = (root.lines().skip(2))
            .map(|line| format!("{}\n", line.trim_start_matches("# ")))
            .collect();
        agent_ssh_common::parse_config(&format!("{config}{uncommented}")).expect("root server");
    }
}
