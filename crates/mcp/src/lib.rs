//! Client for callers of the broker, and the MCP server built on it.
//!
//! The client loads the config and writes every decision to the audit log, so
//! the CLI, the MCP server, and Rust callers all behave the same.

use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
};

use agent_ssh_broker::{
    AuditedOutcome, Broker, BrokerError, CommandOutput, HostSummary, OpenSessionRequest, RunPlan,
    RunRequest, ServerDetails,
};
use agent_ssh_common::{ConfigError, SessionRecord, is_valid_env_var_name, load_config};
use serde::Serialize;
use thiserror::Error;

mod server;

pub use server::serve;

/// A completed command with the plan that permitted it.
#[derive(Debug, Clone, Serialize)]
pub struct RunResult {
    #[serde(flatten)]
    pub plan: RunPlan,
    #[serde(flatten)]
    pub output: CommandOutput,
}

#[derive(Debug, Clone)]
pub struct AgentSshClient {
    actor: String,
    broker: Broker,
}

impl AgentSshClient {
    /// Load the broker config and the secret references in its `.env` file.
    pub fn from_config_path(
        config_path: impl AsRef<Path>,
        actor: impl Into<String>,
    ) -> Result<Self, AgentSshError> {
        let config_path = config_path.as_ref();
        let config = load_config(config_path)?;
        let broker = Broker::from_config_with_secret_env(config, build_secret_env(config_path)?)?;
        Ok(Self {
            actor: actor.into(),
            broker,
        })
    }

    pub fn actor(&self) -> &str {
        &self.actor
    }

    pub fn broker(&self) -> &Broker {
        &self.broker
    }

    /// Write an outcome's audit event, then return its result.
    pub fn record<T>(&self, outcome: AuditedOutcome<T>) -> Result<T, AgentSshError> {
        self.broker.audit_logger().append(&outcome.audit_event)?;
        Ok(outcome.result?)
    }

    pub fn list_hosts(&self, group: Option<&str>) -> Result<Vec<HostSummary>, AgentSshError> {
        self.record(self.broker.list_hosts(&self.actor, group))
    }

    pub fn describe_server(&self, server_alias: &str) -> Result<ServerDetails, AgentSshError> {
        self.record(self.broker.describe_server(&self.actor, server_alias))
    }

    /// Check a request against policy without running it.
    pub fn plan(&self, request: &RunRequest) -> Result<RunPlan, AgentSshError> {
        self.record(self.broker.plan(request))
    }

    /// Run a request. It does not run if its plan cannot be recorded first.
    pub fn run(&self, request: &RunRequest) -> Result<RunResult, AgentSshError> {
        let plan = self.plan(request)?;
        let output = self.record(self.broker.execute(request, &plan))?;
        Ok(RunResult { plan, output })
    }

    pub fn open_session(
        &self,
        request: &OpenSessionRequest,
    ) -> Result<SessionRecord, AgentSshError> {
        let outcome = self.broker.open_session(request);
        let opened = outcome.result.as_ref().ok().map(|s| s.id.clone());
        let recorded = self.record(outcome);
        if let (Err(_), Some(id)) = (&recorded, opened) {
            // Do not leave a connection open that the log does not mention.
            let _ = self.broker.close_session(&self.actor, &id);
        }
        recorded
    }

    pub fn close_session(&self, session_id: &str) -> Result<(), AgentSshError> {
        self.record(self.broker.close_session(&self.actor, session_id))
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>, AgentSshError> {
        let (sessions, events) = self.broker.list_sessions(&self.actor)?;
        for event in &events {
            self.broker.audit_logger().append(event)?;
        }
        Ok(sessions)
    }
}

#[derive(Debug, Error)]
pub enum AgentSshError {
    #[error("{0}")]
    Config(#[from] ConfigError),
    #[error("{0}")]
    Broker(#[from] BrokerError),
    #[error("failed to read dotenv file at {path}: {source}")]
    DotenvRead {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid .env line {line_number}: {reason}")]
    DotenvInvalidLine { line_number: usize, reason: String },
}

impl AgentSshError {
    /// The error as JSON, with the id of the approval request if it made one.
    pub fn to_json(&self) -> serde_json::Value {
        let mut json = serde_json::json!({ "error": self.to_string() });
        if let Self::Broker(BrokerError::ApprovalRequired {
            request: Some(id), ..
        }) = self
        {
            json["approval_request"] = id.as_str().into();
        }
        json
    }
}

fn build_secret_env(config_path: &Path) -> Result<BTreeMap<String, String>, AgentSshError> {
    let mut env_map: BTreeMap<String, String> = env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    let dotenv_path = resolve_dotenv_path(config_path);

    if !dotenv_path.is_file() {
        return Ok(env_map);
    }

    let source = fs::read_to_string(&dotenv_path).map_err(|source| AgentSshError::DotenvRead {
        path: dotenv_path.clone(),
        source,
    })?;
    let dotenv_values = parse_dotenv(&source)?;

    for (name, value) in dotenv_values {
        env_map.entry(name).or_insert(value);
    }

    Ok(env_map)
}

fn resolve_dotenv_path(config_path: &Path) -> PathBuf {
    if let Ok(path) = env::var("AGENT_SSH_ENV_FILE") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }

    config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".env")
}

fn parse_dotenv(source: &str) -> Result<BTreeMap<String, String>, AgentSshError> {
    let mut values = BTreeMap::new();

    for (index, raw_line) in source.lines().enumerate() {
        let line_number = index + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let line = trimmed.strip_prefix("export ").unwrap_or(trimmed);
        let Some((name, raw_value)) = line.split_once('=') else {
            return Err(AgentSshError::DotenvInvalidLine {
                line_number,
                reason: "expected KEY=VALUE".to_string(),
            });
        };
        let name = name.trim();
        if !is_valid_env_var_name(name) {
            return Err(AgentSshError::DotenvInvalidLine {
                line_number,
                reason: format!("'{name}' is not a valid environment variable name"),
            });
        }

        let value = normalize_dotenv_value(raw_value.trim()).map_err(|reason| {
            AgentSshError::DotenvInvalidLine {
                line_number,
                reason,
            }
        })?;
        values.insert(name.to_string(), value);
    }

    Ok(values)
}

fn normalize_dotenv_value(value: &str) -> Result<String, String> {
    if value.is_empty() {
        return Ok(String::new());
    }

    if (value.starts_with('"') && value.ends_with('"'))
        || (value.starts_with('\'') && value.ends_with('\''))
    {
        if value.len() < 2 {
            return Err("quoted values must be balanced".to_string());
        }
        return Ok(value[1..value.len() - 1].to_string());
    }

    if value.starts_with('"')
        || value.starts_with('\'')
        || value.ends_with('"')
        || value.ends_with('\'')
    {
        return Err("quoted values must start and end with the same quote".to_string());
    }

    Ok(value.to_string())
}

#[cfg(test)]
mod tests {
    use agent_ssh_broker::{Action, Target};

    use super::*;

    fn client(audit_log_path: &str) -> (tempfile::TempDir, AgentSshClient) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_path = dir.path().join("agent-ssh.toml");
        let config = format!(
            r#"
[broker]
audit_log_path = "{audit_log_path}"

[commands.diagnose]
rules = ["df [-h]"]

[servers.web-1]
host = "127.0.0.1"
port = 1
user = "deploy"
environment = "staging"
auth_method = "key"
allow_commands = ["diagnose"]
"#
        );
        fs::write(&config_path, config).expect("write config");
        let client = AgentSshClient::from_config_path(&config_path, "agent").expect("client");
        (dir, client)
    }

    fn run(command: &str) -> RunRequest {
        RunRequest {
            actor: "agent".to_string(),
            target: Target::Server("web-1".to_string()),
            action: Action::Command(command.to_string()),
            approval: None,
        }
    }

    #[test]
    fn command_is_recorded_before_it_runs() {
        let (dir, client) = client("audit.jsonl");
        // Nothing listens on port 1, so the command fails after it was planned.
        let result = client.run(&run("df -h")).expect("ssh reports the failure");
        assert_eq!(result.output.exit_code, 255);
        let log = fs::read_to_string(dir.path().join("audit.jsonl")).expect("log");
        let outcomes: Vec<_> = log
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("json"))
            .map(|event| (event["outcome"].clone(), event["rendered_command"].clone()))
            .collect();
        assert_eq!(
            outcomes,
            [
                ("planned".into(), "df -h".into()),
                ("executed".into(), "df -h".into())
            ]
        );
    }

    #[test]
    fn nothing_runs_when_the_audit_log_cannot_be_written() {
        let (dir, client) = client("blocked/audit.jsonl");
        fs::write(dir.path().join("blocked"), "a file, not a directory").expect("write");
        let error = client.run(&run("df -h")).expect_err("must not run");
        assert!(
            matches!(error, AgentSshError::Broker(BrokerError::AuditIo { .. })),
            "{error}"
        );
    }

    #[test]
    fn parse_dotenv_accepts_export_and_quotes() {
        let parsed = parse_dotenv(
            "\n# comment\nexport A_REF=\"os_keychain:agent-ssh:web\"\nB_REF='os_keychain:agent-ssh:db'\n",
        )
        .expect(".env should parse");
        assert_eq!(parsed["A_REF"], "os_keychain:agent-ssh:web");
        assert_eq!(parsed["B_REF"], "os_keychain:agent-ssh:db");
    }

    #[test]
    fn parse_dotenv_rejects_invalid_env_var_names() {
        let error = parse_dotenv("BAD-NAME=value").expect_err("bad env var name must fail");
        assert!(
            error
                .to_string()
                .contains("not a valid environment variable name")
        );
    }

    #[test]
    fn build_secret_env_reads_sibling_dotenv() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(
            dir.path().join(".env"),
            "AGENT_SSH_TEST_DB_REF=os_keychain:a:db\n",
        )
        .expect("dotenv");
        let env = build_secret_env(&dir.path().join("agent-ssh.toml")).expect("secret env");
        assert_eq!(env["AGENT_SSH_TEST_DB_REF"], "os_keychain:a:db");
    }
}
