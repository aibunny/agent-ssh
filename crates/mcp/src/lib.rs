//! Client for callers of the broker, and the MCP server built on it.
//!
//! The client loads the config and writes every decision to the audit log, so
//! the CLI, the MCP server, and Rust callers all behave the same.

use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    slice,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use agent_ssh_broker::{
    Action, AuditedOutcome, Broker, BrokerError, CommandOutput, HostSummary, OpenSessionRequest,
    RunPlan, RunRequest, ServerDetails,
};
use agent_ssh_common::{ConfigError, SessionRecord, is_valid_env_var_name, load_config};
use serde::Serialize;
use serde_json::{Value, json};
use thiserror::Error;

mod server;

pub use server::serve;

/// How many servers one request runs on at once.
const PARALLEL_RUNS: usize = 8;
/// Requests that nobody answers are deleted after a day.
const MAX_WAIT: Duration = Duration::from_secs(24 * 60 * 60);

/// How long a call may wait for the operator. The default is not to wait.
#[derive(Debug, Clone, Copy, Default)]
pub struct Wait<'a> {
    deadline: Option<Instant>,
    stop: Option<&'a AtomicBool>,
}

impl<'a> Wait<'a> {
    pub fn up_to(time: Duration) -> Self {
        Self {
            deadline: Instant::now().checked_add(time.min(MAX_WAIT)),
            stop: None,
        }
    }

    /// Also stop waiting when `stop` is set.
    pub fn or_until(self, stop: &'a AtomicBool) -> Self {
        Self {
            stop: Some(stop),
            ..self
        }
    }

    fn is_stopped(&self) -> bool {
        self.stop.is_some_and(|stop| stop.load(Ordering::Relaxed))
    }

    fn is_over(&self) -> bool {
        self.is_stopped() || self.deadline.is_none_or(|end| Instant::now() >= end)
    }
}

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

    /// Plan every request, and fail if policy refuses any of them. Waits for
    /// approvals only if nothing else is in the way.
    pub fn plan_all(
        &self,
        requests: &[RunRequest],
        wait: Wait<'_>,
    ) -> Result<Vec<RunPlan>, AgentSshError> {
        loop {
            let mut plans = Vec::new();
            let mut errors = Vec::new();
            for request in requests {
                match self.plan(request) {
                    Ok(plan) => plans.push(plan),
                    Err(error) => errors.push(error),
                }
            }
            if errors.is_empty() {
                return Ok(plans);
            }
            if wait.is_over() || !errors.iter().all(AgentSshError::can_wait) {
                return Err(match errors.pop() {
                    Some(error) if requests.len() == 1 => error,
                    last => AgentSshError::NothingRan(errors.into_iter().chain(last).collect()),
                });
            }
            // Planning again after a timeout reports everything still missing.
            for error in errors {
                self.wait_for_answer(error, wait)?;
            }
        }
    }

    /// Run a request. It does not run if its plan cannot be recorded first.
    pub fn run(&self, request: &RunRequest, wait: Wait<'_>) -> Result<RunResult, AgentSshError> {
        let mut results = self.run_all(slice::from_ref(request), wait)?;
        results.pop().unwrap_or(Err(AgentSshError::NotRun))
    }

    /// Run several requests, or none of them if policy refuses one. Changes run
    /// one at a time and stop at the first failure.
    pub fn run_all(
        &self,
        requests: &[RunRequest],
        wait: Wait<'_>,
    ) -> Result<Vec<Result<RunResult, AgentSshError>>, AgentSshError> {
        let mut plans = loop {
            let mut plans = self.plan_all(requests, wait)?;
            if requests.len() == 1 {
                break plans;
            }
            // Use every approval before the first server starts. Otherwise another
            // caller could use one, and a change would reach only some servers.
            let claimed = (requests.iter().zip(&mut plans))
                .try_for_each(|(request, plan)| self.broker.claim(request, plan));
            match claimed {
                Ok(()) => break plans,
                Err(error) => {
                    plans.iter_mut().for_each(|plan| self.broker.release(plan));
                    // Planning again reports, or waits for, what is now missing.
                    if !matches!(
                        error,
                        BrokerError::ApprovalRequired { .. } | BrokerError::ApprovalInvalid { .. }
                    ) {
                        return Err(error.into());
                    }
                }
            }
        };
        let is_change = plans.iter().any(|plan| plan.requires_approval)
            || (requests.iter()).any(|request| matches!(request.action, Action::Write { .. }));
        let work: Vec<_> = requests.iter().zip(&plans).collect();
        let results: Vec<_> = work.iter().map(|_| OnceLock::new()).collect();
        let (next, failed) = (AtomicUsize::new(0), AtomicBool::new(false));
        let worker = || {
            while !(is_change && failed.load(Ordering::Relaxed)) {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some((request, plan)) = work.get(index) else {
                    return;
                };
                let result = (self.record(self.broker.execute(request, plan))).map(|output| {
                    let plan = (*plan).clone();
                    RunResult { plan, output }
                });
                if !matches!(&result, Ok(result) if result.output.exit_code == 0) {
                    failed.store(true, Ordering::Relaxed);
                }
                let _ = results[index].set(result);
            }
        };
        let workers = if is_change { 1 } else { PARALLEL_RUNS };
        thread::scope(|scope| {
            for _ in 0..workers.min(work.len()) {
                scope.spawn(worker);
            }
        });
        let results: Vec<_> = (results.into_iter())
            .map(|result| result.into_inner().unwrap_or(Err(AgentSshError::NotRun)))
            .collect();
        for (plan, result) in plans.iter_mut().zip(&results) {
            if matches!(result, Err(error) if error.did_not_run()) {
                self.broker.release(plan);
            }
        }
        Ok(results)
    }

    /// `Ok` when the operator approved, or when the wait ended without an answer.
    fn wait_for_answer(&self, error: AgentSshError, wait: Wait<'_>) -> Result<(), AgentSshError> {
        let (AgentSshError::Broker(error), Some(deadline)) = (error, wait.deadline) else {
            return Ok(());
        };
        match (self.broker).wait_for_answer(error, || wait.is_stopped(), deadline) {
            Err(error @ BrokerError::ApprovalDeclined { .. }) => Err(error.into()),
            _ => Ok(()),
        }
    }

    /// The servers of a group, or `servers` without repeats.
    pub fn select_servers(
        &self,
        servers: Vec<String>,
        group: Option<String>,
    ) -> Result<Vec<String>, AgentSshError> {
        let Some(group) = group else {
            let mut unique = Vec::new();
            for server in servers {
                if !unique.contains(&server) {
                    unique.push(server);
                }
            }
            return Ok(unique);
        };
        let servers = self.broker.servers_in_group(&group);
        if servers.is_empty() {
            return Err(AgentSshError::EmptyGroup(group));
        }
        Ok(servers)
    }

    /// Refuse all work until [`Self::resume`], and close the open sessions.
    pub fn pause(&self, reason: Option<&str>) -> Result<usize, AgentSshError> {
        // Do every step even if one fails, or the log cannot be written.
        let mut errors: Vec<_> = (self.record(self.broker.pause(&self.actor, reason)).err())
            .into_iter()
            .collect();
        let (sessions, events) = self.broker.list_sessions(&self.actor)?;
        let mut closed = 0;
        for session in &sessions {
            let outcome = self.broker.close_session(&self.actor, &session.id);
            match outcome.result {
                Ok(()) => closed += 1,
                // Its own caller closed it first.
                Err(BrokerError::SessionNotFound { .. }) => continue,
                Err(_) => {}
            }
            errors.extend(self.record(outcome).err());
        }
        for event in &events {
            let logged = self.broker.audit_logger().append(event);
            errors.extend(logged.err().map(AgentSshError::from));
        }
        match errors.is_empty() {
            true => Ok(closed),
            false => Err(errors.swap_remove(0)),
        }
    }

    pub fn resume(&self) -> Result<(), AgentSshError> {
        self.record(self.broker.resume(&self.actor))
    }

    pub fn open_session(
        &self,
        request: &OpenSessionRequest,
        wait: Wait<'_>,
    ) -> Result<SessionRecord, AgentSshError> {
        loop {
            match self.try_open_session(request) {
                Err(error) if error.can_wait() && !wait.is_over() => {
                    self.wait_for_answer(error, wait)?;
                }
                result => return result,
            }
        }
    }

    fn try_open_session(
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
    #[error("no server is in the group '{0}'")]
    EmptyGroup(String),
    #[error("nothing ran:{}", .0.iter().map(|error| format!("\n  {error}")).collect::<String>())]
    NothingRan(Vec<AgentSshError>),
    #[error("not run, because an earlier server failed")]
    NotRun,
}

impl AgentSshError {
    /// Whether the command certainly did not start.
    fn did_not_run(&self) -> bool {
        matches!(
            self,
            Self::NotRun
                | Self::Broker(
                    BrokerError::Paused { .. }
                        | BrokerError::SignerFailed { .. }
                        | BrokerError::ConnectionFiles { .. }
                        | BrokerError::SshNotFound
                )
        )
    }

    fn approval_request(&self) -> Option<&str> {
        match self {
            Self::Broker(BrokerError::ApprovalRequired { request, .. }) => request.as_deref(),
            _ => None,
        }
    }

    fn can_wait(&self) -> bool {
        self.approval_request().is_some()
    }

    /// The error as JSON, with the ids of the approval requests it made.
    pub fn to_json(&self) -> Value {
        let mut json = json!({ "error": self.to_string() });
        if let Some(id) = self.approval_request() {
            json["approval_request"] = id.into();
        }
        if let Self::NothingRan(errors) = self {
            let ids: Vec<_> = errors.iter().filter_map(Self::approval_request).collect();
            json["approval_requests"] = ids.into();
        }
        json
    }
}

/// The results of [`AgentSshClient::run_all`] on `servers`.
pub fn results_json(servers: &[String], results: &[Result<RunResult, AgentSshError>]) -> Value {
    let results = servers.iter().zip(results).map(|(server, result)| {
        let mut json = match result {
            Ok(result) => json!(result),
            Err(error) => error.to_json(),
        };
        json["server_alias"] = server.as_str().into();
        json
    });
    json!({ "results": results.collect::<Vec<_>>() })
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
    use agent_ssh_broker::Target;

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
        let result = client
            .run(&run("df -h"), Wait::default())
            .expect("ssh reports the failure");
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
    fn pause_stops_what_was_already_planned() {
        let (_dir, client) = client("audit.jsonl");
        let request = run("df -h");
        let plan = client.plan(&request).expect("plan");
        client.pause(Some("why")).expect("pause");
        let refused = client.broker().execute(&request, &plan).result;
        assert!(
            matches!(&refused, Err(BrokerError::Paused { reason }) if reason.as_deref() == Some("why")),
            "{refused:?}"
        );
        client.resume().expect("resume");
        assert!(client.run(&request, Wait::default()).is_ok());
    }

    #[test]
    fn pause_works_without_an_audit_log() {
        let (dir, client) = client("audit.jsonl");
        fs::create_dir(dir.path().join("audit.jsonl")).expect("block the log");
        client
            .pause(None)
            .expect_err("reports that it was not logged");
        fs::remove_dir(dir.path().join("audit.jsonl")).expect("unblock");
        client.plan(&run("df -h")).expect_err("paused");
    }

    #[test]
    fn nothing_runs_when_the_audit_log_cannot_be_written() {
        let (dir, client) = client("blocked/audit.jsonl");
        fs::write(dir.path().join("blocked"), "a file, not a directory").expect("write");
        let error = client
            .run(&run("df -h"), Wait::default())
            .expect_err("must not run");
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
