//! SSH command execution through the system `ssh` binary.
//!
//! [`Connection`] owns the temporary files one connection needs: the key and
//! certificate, the pinned host key, or the askpass helper. They are deleted
//! when it is dropped.

use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::{self, ErrorKind, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex, PoisonError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use agent_ssh_common::{AuthMethod, Config, ServerConfig, SessionRecord};
use serde::Serialize;
use tempfile::{Builder, TempDir};

use crate::{BrokerError, signer};

/// Maximum bytes kept from each output stream. The rest is read and dropped.
const MAX_OUTPUT_BYTES: usize = 1_048_576;
/// Exit code reported when the broker stops waiting, as in coreutils `timeout`.
const TIMEOUT_EXIT_CODE: i32 = 124;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
/// How long to read what is left in the pipes after the process exits.
const PIPE_GRACE: Duration = Duration::from_secs(1);

const ASKPASS_FILE: &str = "askpass.sh";
const KNOWN_HOSTS_FILE: &str = "known_hosts";

/// Output captured from a completed remote command.
#[derive(Debug, Clone, Serialize)]
pub struct CommandOutput {
    /// Standard output from the remote command (UTF-8, lossy).
    pub stdout: String,
    /// Standard error from the remote command (UTF-8, lossy).
    pub stderr: String,
    /// Exit code of the remote command, -1 if a signal killed it, 124 on timeout.
    pub exit_code: i32,
    pub timed_out: bool,
}

impl CommandOutput {
    /// Keep the start and end of each stream, so that both together have about
    /// `max` bytes.
    pub fn shorten(&mut self, max: usize) {
        let for_stderr = (max / 4).max(max.saturating_sub(self.stdout.len()));
        shorten(&mut self.stderr, for_stderr);
        shorten(&mut self.stdout, max - self.stderr.len().min(for_stderr));
    }

    /// Audit message for this result.
    pub(crate) fn summary(&self) -> String {
        if self.timed_out {
            "command timed out".to_string()
        } else {
            format!("command completed with exit code {}", self.exit_code)
        }
    }
}

fn shorten(text: &mut String, max: usize) {
    if text.len() <= max {
        return;
    }
    let is_boundary = |index: &usize| text.is_char_boundary(*index);
    let head = (0..=max / 2).rev().find(is_boundary).unwrap_or(0);
    let tail = (text.len() - max / 2..=text.len())
        .find(is_boundary)
        .unwrap_or(text.len());
    // "At least", because the broker may have left out some of the middle already.
    let note = format!(
        "\n[agent-ssh left out at least {} bytes here]\n",
        tail - head
    );
    text.replace_range(head..tail, &note);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SecretReference {
    service: String,
    account: String,
}

pub(crate) struct Connection {
    dir: TempDir,
    options: Vec<String>,
    askpass: bool,
}

impl Connection {
    /// Obtain credentials and write the files `ssh` needs to reach `server`.
    pub fn prepare(
        config: &Config,
        server_alias: &str,
        server: &ServerConfig,
        secret_env: &BTreeMap<String, String>,
    ) -> Result<Self, BrokerError> {
        let files_error = |source| BrokerError::ConnectionFiles { source };
        let dir = Builder::new()
            .prefix("agent-ssh-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(files_error)?;

        match server.auth_method {
            AuthMethod::Certificate => {
                let name = config.signer_name(server).unwrap_or_default();
                let signer = config
                    .signers
                    .get(name)
                    .ok_or_else(|| BrokerError::SignerFailed {
                        name: name.to_string(),
                        reason: "signer is not configured".to_string(),
                    })?;
                signer::issue(
                    name,
                    signer,
                    server_alias,
                    &server.user,
                    config.broker.cert_ttl_seconds,
                    dir.path(),
                )?;
            }
            AuthMethod::Key => {}
            AuthMethod::LegacyPassword => {
                let secret_ref = legacy_secret_reference(server_alias, server, secret_env)?;
                write_askpass_script(&dir.path().join(ASKPASS_FILE), &secret_ref)?;
            }
        }

        if let Some(key) = &server.host_key {
            let host = match server.port {
                22 => server.host.clone(),
                port => format!("[{}]:{port}", server.host),
            };
            fs::write(dir.path().join(KNOWN_HOSTS_FILE), format!("{host} {key}\n"))
                .map_err(files_error)?;
        }

        Ok(Self {
            options: ssh_options(server, dir.path()),
            askpass: server.auth_method == AuthMethod::LegacyPassword,
            dir,
        })
    }

    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// An `ssh` command with this connection's options. The caller adds the target.
    pub fn command(&self) -> Command {
        let mut command = Command::new("ssh");
        command.args(&self.options);
        if self.askpass {
            command
                .env("SSH_ASKPASS", self.dir.path().join(ASKPASS_FILE))
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", "agent-ssh:0");
        }
        command
    }
}

/// Run one command on `server` over its own connection.
pub(crate) fn execute(
    connection: &Connection,
    server: &ServerConfig,
    rendered_command: &str,
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<CommandOutput, BrokerError> {
    let mut command = connection.command();
    command
        .args(["-o", "ControlPath=none", "-p", &server.port.to_string()])
        .arg(target(server))
        .arg(rendered_command);
    run_captured(&mut command, input, timeout).map_err(map_ssh_spawn_error)
}

/// Run one command over an open session's connection.
pub(crate) fn execute_in_session(
    session: &SessionRecord,
    rendered_command: &str,
    input: Option<&[u8]>,
    timeout: Duration,
) -> Result<CommandOutput, BrokerError> {
    let mut command = Command::new("ssh");
    command
        .arg("-o")
        .arg(format!("ControlPath={}", session.control_socket_path))
        // If the shared connection is gone, fail. Without this, `ssh` would open
        // a new one with whatever keys the account has.
        .args(["-o", "ControlMaster=no", "-o", "ProxyCommand=false"])
        .args(["-o", "BatchMode=yes", "-o", "ForwardAgent=no"])
        .args(["-o", "ForwardX11=no", "agent-ssh", rendered_command]);
    run_captured(&mut command, input, timeout).map_err(map_ssh_spawn_error)
}

/// Send `check` or `exit` to a session's connection. False if it is gone.
pub(crate) fn control(session: &SessionRecord, request: &str) -> bool {
    Command::new("ssh")
        .args(["-O", request, "-o"])
        .arg(format!("ControlPath={}", session.control_socket_path))
        .arg("agent-ssh")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// The SSH command that would run, for `--dry-run`. Issues no credentials.
pub(crate) fn describe(server: &ServerConfig, rendered_command: &str) -> String {
    let prefix = match server.auth_method {
        AuthMethod::LegacyPassword => {
            "env SSH_ASKPASS=<broker-managed> SSH_ASKPASS_REQUIRE=force DISPLAY=agent-ssh:0 "
        }
        AuthMethod::Certificate | AuthMethod::Key => "",
    };
    format!(
        "{prefix}ssh {} -o ControlPath=none -p {} {} {rendered_command}",
        ssh_options(server, Path::new("<temporary>")).join(" "),
        server.port,
        target(server),
    )
}

fn target(server: &ServerConfig) -> String {
    format!("{}@{}", server.user, server.host)
}

/// Options shared by one-off commands and session masters.
fn ssh_options(server: &ServerConfig, dir: &Path) -> Vec<String> {
    let mut options: Vec<String> = [
        "ConnectTimeout=30",
        "ServerAliveInterval=30",
        "ServerAliveCountMax=3",
        "ForwardAgent=no",
        "ForwardX11=no",
        "PermitLocalCommand=no",
        "KbdInteractiveAuthentication=no",
    ]
    .map(String::from)
    .into();
    let file = |name: &str| dir.join(name).display().to_string();

    options.extend(
        match server.auth_method {
            // One password attempt through askpass.
            AuthMethod::LegacyPassword => [
                "BatchMode=no",
                "PreferredAuthentications=password",
                "PasswordAuthentication=yes",
                "PubkeyAuthentication=no",
                "NumberOfPasswordPrompts=1",
            ],
            // Fail at once if no key or certificate is accepted.
            AuthMethod::Certificate | AuthMethod::Key => [
                "BatchMode=yes",
                "PreferredAuthentications=publickey",
                "PubkeyAuthentication=yes",
                "PasswordAuthentication=no",
                "NumberOfPasswordPrompts=0",
            ],
        }
        .map(String::from),
    );
    if server.auth_method != AuthMethod::LegacyPassword {
        options.push("IdentitiesOnly=yes".to_string());
    }
    if server.auth_method == AuthMethod::Certificate {
        options.extend([
            "IdentityAgent=none".to_string(),
            // `ssh` also loads `id-cert.pub` from beside it. Naming that file with
            // CertificateFile fails here, because plain keys are not accepted below.
            format!("IdentityFile={}", file(signer::KEY_FILE)),
            // Never fall back to a plain key from the account's ssh_config.
            // This older option name works on every supported OpenSSH.
            "PubkeyAcceptedKeyTypes=ssh-ed25519-cert-v01@openssh.com".to_string(),
        ]);
    }
    if server.host_key.is_some() {
        options.extend([
            "StrictHostKeyChecking=yes".to_string(),
            format!("UserKnownHostsFile={}", file(KNOWN_HOSTS_FILE)),
            "GlobalKnownHostsFile=/dev/null".to_string(),
        ]);
    } else {
        // Accept a new host key; reject a changed one.
        options.push("StrictHostKeyChecking=accept-new".to_string());
    }

    options
        .into_iter()
        .flat_map(|option| ["-o".to_string(), option])
        .collect()
}

/// Run `command` with bounded output and a deadline. Without `input`, it has no stdin.
pub(crate) fn run_captured(
    command: &mut Command,
    input: Option<&[u8]>,
    timeout: Duration,
) -> io::Result<CommandOutput> {
    let stdin = input.map_or_else(Stdio::null, |_| Stdio::piped());
    let mut child = command
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let (Some(mut stdin), Some(input)) = (child.stdin.take(), input.map(<[u8]>::to_vec)) {
        // If the command stops reading, its exit code says why.
        thread::spawn(move || stdin.write_all(&input));
    }
    let stdout = child.stdout.take().map(Capture::start);
    let stderr = child.stderr.take().map(Capture::start);
    let mut deadline = Instant::now() + timeout;
    let mut exited = false;

    let status = loop {
        let status = child.try_wait()?;
        if status.is_some()
            && [&stdout, &stderr]
                .into_iter()
                .flatten()
                .all(Capture::is_done)
        {
            break status;
        }
        if status.is_some() && !exited {
            exited = true;
            deadline = deadline.min(Instant::now() + PIPE_GRACE);
        }
        // Do not join the readers: a grandchild may still hold the pipes.
        if Instant::now() >= deadline {
            if status.is_none() {
                let _ = child.kill();
                child.wait()?;
            }
            break status;
        }
        thread::sleep(POLL_INTERVAL);
    };

    let text = |capture: Option<Capture>| capture.map(|c| c.text()).unwrap_or_default();
    let mut output = CommandOutput {
        stdout: text(stdout),
        stderr: text(stderr),
        exit_code: status.map_or(TIMEOUT_EXIT_CODE, |status| status.code().unwrap_or(-1)),
        timed_out: status.is_none(),
    };
    if output.timed_out {
        output.stderr.push_str(&format!(
            "\n[agent-ssh stopped waiting after {}s]\n",
            timeout.as_secs()
        ));
    }
    Ok(output)
}

/// Reads a stream on its own thread, keeping the start and end of long output.
struct Capture {
    kept: Arc<Mutex<Kept>>,
    reader: JoinHandle<()>,
}

#[derive(Default)]
struct Kept {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    left_out: usize,
}

impl Kept {
    fn push(&mut self, bytes: &[u8]) {
        let room = MAX_OUTPUT_BYTES / 2 - self.head.len();
        let (head, tail) = bytes.split_at(bytes.len().min(room));
        self.head.extend_from_slice(head);
        self.tail.extend(tail);
        let extra = self.tail.len().saturating_sub(MAX_OUTPUT_BYTES / 2);
        self.tail.drain(..extra);
        self.left_out += extra;
    }
}

impl Capture {
    fn start(mut stream: impl Read + Send + 'static) -> Self {
        let kept = Arc::<Mutex<Kept>>::default();
        let shared = Arc::clone(&kept);
        let reader = thread::spawn(move || {
            let mut chunk = [0; 8192];
            loop {
                let count = match stream.read(&mut chunk) {
                    Ok(0) => return,
                    Ok(count) => count,
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => return,
                };
                let mut kept = shared.lock().unwrap_or_else(PoisonError::into_inner);
                kept.push(&chunk[..count]);
            }
        });
        Self { kept, reader }
    }

    fn is_done(&self) -> bool {
        self.reader.is_finished()
    }

    fn text(&self) -> String {
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        let left_out = kept.left_out;
        let tail = kept.tail.make_contiguous().to_vec();
        if left_out == 0 {
            // Join first, so that a character on the boundary stays whole.
            let all = [kept.head.as_slice(), &tail].concat();
            return String::from_utf8_lossy(&all).into_owned();
        }
        format!(
            "{}\n[agent-ssh left out {left_out} bytes here]\n{}",
            String::from_utf8_lossy(&kept.head),
            String::from_utf8_lossy(&tail)
        )
    }
}

pub(crate) fn map_ssh_spawn_error(error: io::Error) -> BrokerError {
    if error.kind() == ErrorKind::NotFound {
        BrokerError::SshNotFound
    } else {
        BrokerError::SshIo { source: error }
    }
}

fn legacy_secret_reference(
    server_alias: &str,
    server: &ServerConfig,
    secret_env: &BTreeMap<String, String>,
) -> Result<SecretReference, BrokerError> {
    let legacy = server.legacy_password.as_ref().ok_or_else(|| {
        BrokerError::LegacyPasswordConfigMissing {
            server: server_alias.to_string(),
        }
    })?;
    let value = secret_env.get(&legacy.secret_ref_env_var).ok_or_else(|| {
        BrokerError::LegacyPasswordSecretRefMissing {
            server: server_alias.to_string(),
            env_var: legacy.secret_ref_env_var.clone(),
        }
    })?;
    parse_secret_reference(server_alias, value)
}

fn parse_secret_reference(server_alias: &str, value: &str) -> Result<SecretReference, BrokerError> {
    let trimmed = value.trim();
    let mut parts = trimmed.split(':');
    let Some(provider) = parts.next() else {
        return Err(BrokerError::LegacyPasswordSecretRefInvalid {
            server: server_alias.to_string(),
            reason: "secret reference must not be empty".to_string(),
        });
    };
    let Some(service) = parts.next() else {
        return Err(BrokerError::LegacyPasswordSecretRefInvalid {
            server: server_alias.to_string(),
            reason: "secret reference must have the form os_keychain:<service>:<account>"
                .to_string(),
        });
    };
    let Some(account) = parts.next() else {
        return Err(BrokerError::LegacyPasswordSecretRefInvalid {
            server: server_alias.to_string(),
            reason: "secret reference must have the form os_keychain:<service>:<account>"
                .to_string(),
        });
    };

    if parts.next().is_some() {
        return Err(BrokerError::LegacyPasswordSecretRefInvalid {
            server: server_alias.to_string(),
            reason: "secret reference must have exactly three ':'-separated parts".to_string(),
        });
    }

    if provider != "os_keychain" {
        return Err(BrokerError::LegacyPasswordSecretRefInvalid {
            server: server_alias.to_string(),
            reason: "only os_keychain secret references are currently supported".to_string(),
        });
    }

    if !is_safe_secret_reference_component(service) {
        return Err(BrokerError::LegacyPasswordSecretRefInvalid {
            server: server_alias.to_string(),
            reason:
                "secret reference service must use only ASCII letters, digits, '.', '_', or '-'"
                    .to_string(),
        });
    }

    if !is_safe_secret_reference_component(account) {
        return Err(BrokerError::LegacyPasswordSecretRefInvalid {
            server: server_alias.to_string(),
            reason:
                "secret reference account must use only ASCII letters, digits, '.', '_', or '-'"
                    .to_string(),
        });
    }

    Ok(SecretReference {
        service: service.to_string(),
        account: account.to_string(),
    })
}

fn is_safe_secret_reference_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|char| matches!(char, 'A'..='Z' | 'a'..='z' | '0'..='9' | '.' | '_' | '-'))
}

fn write_askpass_script(path: &Path, secret_ref: &SecretReference) -> Result<(), BrokerError> {
    let script_body = askpass_script_body(secret_ref)?;
    let mut file =
        fs::File::create(path).map_err(|source| BrokerError::LegacyPasswordAskpassIo { source })?;
    file.write_all(script_body.as_bytes())
        .map_err(|source| BrokerError::LegacyPasswordAskpassIo { source })?;
    let mut permissions = file
        .metadata()
        .map_err(|source| BrokerError::LegacyPasswordAskpassIo { source })?
        .permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions)
        .map_err(|source| BrokerError::LegacyPasswordAskpassIo { source })?;
    Ok(())
}

fn askpass_script_body(secret_ref: &SecretReference) -> Result<String, BrokerError> {
    let command = match std::env::consts::OS {
        "macos" => format!(
            "exec security find-generic-password -w -s '{}' -a '{}'\n",
            secret_ref.service, secret_ref.account
        ),
        "linux" => format!(
            "exec secret-tool lookup service '{}' account '{}'\n",
            secret_ref.service, secret_ref.account
        ),
        other => {
            return Err(BrokerError::LegacyPasswordUnsupportedPlatform {
                platform: other.to_string(),
            });
        }
    };

    Ok(format!("#!/bin/sh\nset -eu\n{command}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use agent_ssh_common::parse_config;

    use super::*;

    const CERT_CONFIG: &str = r#"
[broker]
cert_ttl_seconds = 120
audit_log_path = "./data/test-audit.jsonl"
default_signer = "step_ca"

[signers.step_ca]
kind = "local-ca"
ca_key = "ca"

[servers.staging-api]
host = "10.0.1.10"
port = 2222
user = "deploy"
environment = "staging"
allowed_profiles = ["disk"]

[profiles.disk]
template = "df -h"
"#;

    const LEGACY_PASSWORD_CONFIG: &str = r#"
[broker]
cert_ttl_seconds = 120
audit_log_path = "./data/test-audit.jsonl"
default_signer = "step_ca"

[signers.step_ca]
kind = "local-ca"
ca_key = "ca"

[servers.legacy-db]
host = "10.0.5.12"
port = 22
user = "deploy"
environment = "migration"
allowed_profiles = ["disk"]
auth_method = "legacy_password"
password_secret_ref_env_var = "AGENT_SSH_LEGACY_DB_PASSWORD_REF"
legacy_password_acknowledged = true
fail2ban_allowlist_confirmed = true

[profiles.disk]
template = "df -h"
"#;

    fn server(config_source: &str, alias: &str) -> ServerConfig {
        let mut config = parse_config(config_source).expect("config");
        config.servers.remove(alias).expect("server")
    }

    fn shell(script: &str, timeout: Duration) -> CommandOutput {
        run_captured(Command::new("sh").args(["-c", script]), None, timeout).expect("run")
    }

    #[test]
    fn shortened_output_keeps_both_ends_of_both_streams() {
        let output = |stdout: String, stderr: String| CommandOutput {
            stdout,
            stderr,
            exit_code: 0,
            timed_out: false,
        };
        let mut short = output("ok".to_string(), "é".repeat(20));
        short.shorten(42);
        assert_eq!((short.stdout.as_str(), short.stderr.len()), ("ok", 40));

        let mut long = output(
            format!("first{}last", "é".repeat(5000)),
            format!("begin{}end", "x".repeat(5000)),
        );
        long.shorten(1000);
        assert!(long.stdout.starts_with("first") && long.stdout.ends_with("last"));
        assert!(long.stderr.starts_with("begin") && long.stderr.ends_with("end"));
        assert!(
            long.stdout.contains("left out at least 9"),
            "{}",
            long.stdout
        );
        assert!(long.stdout.len() + long.stderr.len() < 1200);
    }

    #[test]
    fn output_is_capped_without_splitting_or_panicking() {
        // 3-byte lines put the cap in the middle of a character.
        let output = shell(
            "yes é | head -c 1100000; echo the end",
            Duration::from_secs(20),
        );
        assert_eq!(output.exit_code, 0);
        assert!(output.stdout.contains("[agent-ssh left out "));
        assert!(output.stdout.ends_with("the end\n"), "keeps the end");
        assert!(output.stdout.len() < MAX_OUTPUT_BYTES + 100);
    }

    #[test]
    fn timeout_keeps_partial_output_even_if_a_grandchild_holds_the_pipe() {
        let started = Instant::now();
        let output = shell(
            "echo partial; sleep 5 & sleep 5",
            Duration::from_millis(300),
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(output.timed_out);
        assert_eq!(output.exit_code, 124);
        assert_eq!(output.stdout, "partial\n");
    }

    #[test]
    fn a_grandchild_holding_the_pipe_does_not_hide_the_exit_code() {
        let output = shell("echo done; sleep 20 & exit 3", Duration::from_secs(10));
        assert_eq!((output.stdout.as_str(), output.exit_code), ("done\n", 3));
        assert!(!output.timed_out);
    }

    #[test]
    fn pinned_host_key_disables_trust_on_first_use() {
        let source = CERT_CONFIG.replace(
            "port = 2222",
            "port = 2222\nhost_key = \"ssh-ed25519 AAAAx\"",
        );
        let desc = describe(&server(&source, "staging-api"), "df -h");
        assert!(desc.contains("StrictHostKeyChecking=yes"), "{desc}");
        assert!(!desc.contains("accept-new"), "{desc}");
    }

    #[test]
    fn describe_invocation_is_publickey_only_and_non_interactive() {
        let desc = describe(&server(CERT_CONFIG, "staging-api"), "df -h");
        assert!(
            desc.contains("PubkeyAcceptedKeyTypes=ssh-ed25519-cert"),
            "{desc}"
        );
        assert!(
            desc.contains("BatchMode=yes"),
            "cert invocation should include BatchMode: {desc}"
        );
        assert!(
            desc.contains("PreferredAuthentications=publickey"),
            "invocation should prefer publickey auth only: {desc}"
        );
        assert!(
            desc.contains("PubkeyAuthentication=yes"),
            "invocation should enable publickey auth: {desc}"
        );
        assert!(
            desc.contains("PasswordAuthentication=no"),
            "invocation should disable password auth: {desc}"
        );
        assert!(
            desc.contains("KbdInteractiveAuthentication=no"),
            "invocation should disable keyboard-interactive auth: {desc}"
        );
        assert!(
            desc.contains("NumberOfPasswordPrompts=0"),
            "invocation should disable password prompts: {desc}"
        );
        assert!(
            desc.contains("IdentitiesOnly=yes"),
            "invocation should limit offered identities: {desc}"
        );
        assert!(
            desc.contains("-p 2222"),
            "should include custom port: {desc}"
        );
        assert!(
            desc.contains("deploy@10.0.1.10"),
            "should include user@host: {desc}"
        );
        assert!(
            desc.contains("df -h"),
            "should include rendered command: {desc}"
        );
        assert!(
            !desc.contains("SSH_ASKPASS"),
            "certificate invocation should not mention askpass: {desc}"
        );
    }

    #[test]
    fn describe_invocation_for_legacy_password_is_redacted() {
        let desc = describe(&server(LEGACY_PASSWORD_CONFIG, "legacy-db"), "df -h");
        assert!(
            desc.contains("SSH_ASKPASS=<broker-managed>"),
            "legacy password invocation should be redacted: {desc}"
        );
        assert!(
            desc.contains("PreferredAuthentications=password"),
            "legacy password invocation should force password auth: {desc}"
        );
        assert!(
            desc.contains("NumberOfPasswordPrompts=1"),
            "legacy password invocation should allow only one prompt: {desc}"
        );
        assert!(
            !desc.contains("os_keychain:"),
            "secret references must not appear in dry-run output: {desc}"
        );
    }

    #[test]
    fn prepare_fails_closed_when_secret_reference_env_var_is_missing() {
        let config = parse_config(LEGACY_PASSWORD_CONFIG).expect("config");
        let server = &config.servers["legacy-db"];
        let error = Connection::prepare(&config, "legacy-db", server, &BTreeMap::new())
            .err()
            .expect("missing secret ref");
        assert!(
            error
                .to_string()
                .contains("legacy password secret reference env var"),
            "{error}"
        );
    }

    #[test]
    fn rejects_secret_reference_with_unsafe_characters() {
        let error = parse_secret_reference("legacy-db", "os_keychain:agent ssh:db/account")
            .expect_err("unsafe ref must fail");
        assert!(
            error
                .to_string()
                .contains("secret reference service must use only ASCII letters"),
            "{error}"
        );
    }

    #[test]
    fn askpass_script_body_contains_only_secret_store_lookup() {
        let secret_ref = parse_secret_reference("legacy-db", "os_keychain:agent-ssh:legacy-db")
            .expect("valid secret ref");
        let body = askpass_script_body(&secret_ref).expect("script body");

        assert!(body.starts_with("#!/bin/sh\nset -eu\n"), "{body}");
        assert!(
            body.contains("agent-ssh") && body.contains("legacy-db"),
            "script should contain only non-secret keychain identifiers: {body}"
        );
        assert!(
            !body.contains("supersecret"),
            "password material must never appear in askpass script: {body}"
        );
    }
}
