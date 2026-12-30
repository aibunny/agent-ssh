//! MCP server over standard input and output: one JSON-RPC message per line.
//!
//! It answers clients that send their protocol version with each request
//! (2026-07-28) and clients that start with `initialize` (2025-11-25 and older).

use std::{
    collections::BTreeMap,
    io::{self, BufRead, Write},
    sync::{
        Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, Scope},
    time::{Duration, Instant},
};

use agent_ssh_broker::{Action, OpenSessionRequest, RunRequest, Target};
use agent_ssh_common::SessionMode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{AgentSshClient, AgentSshError, RunResult, Wait, results_json};

const STATELESS_VERSION: &str = "2026-07-28";
/// Newest first.
const HANDSHAKE_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
/// The tool list only changes with a new release.
const CACHE_TTL_MS: u32 = 3_600_000;

/// Calls that run at once. More are refused.
const MAX_PARALLEL_CALLS: usize = 32;
const MAX_JOBS: usize = 64;
/// How long a background run may take before it is reported as a job.
const JOB_START: Duration = Duration::from_secs(1);
/// Command output in one result. More would fill the model's context.
const MAX_RESULT_BYTES: usize = 40 * 1024;

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const BUSY: i32 = -32000;
const UNSUPPORTED_VERSION: i32 = -32022;

const INSTRUCTIONS: &str = "Runs commands on SSH servers under the operator's policy. \
Call list_hosts, then describe_server to see which commands a server permits. \
To ask several servers the same thing, pass servers or group to run. \
For several commands on one server, open a session and pass its session_id. \
If a call reports that approval is required, tell the user the request id. Then repeat \
the same call with wait_seconds, or when they say it is approved. \
Never approve requests yourself. Use background for commands that take over 30 seconds.";

/// Serve requests until `input` ends. Each tool call gets its client from `load`,
/// so it follows the config as it is now.
pub fn serve(
    load: impl Fn() -> Result<AgentSshClient, AgentSshError> + Sync,
    input: impl BufRead,
    output: impl Write + Send,
) -> io::Result<()> {
    let server = Server {
        load,
        jobs: Mutex::default(),
        next_job: AtomicU64::new(1),
        job_done: Condvar::new(),
        stopping: AtomicBool::new(false),
    };
    let output = Mutex::new(output);
    let send = |response: Option<Value>| match response {
        Some(response) => {
            let mut output = lock(&output);
            writeln!(output, "{response}")?;
            output.flush()
        }
        None => Ok(()),
    };
    let (server, send, calls) = (&server, &send, &AtomicUsize::new(0));
    thread::scope(|scope| {
        let result = input.lines().try_for_each(|line| {
            let line = line?;
            if line.trim().is_empty() {
                return Ok(());
            }
            let message = serde_json::from_str::<Value>(&line);
            let is_call = matches!(&message, Ok(message) if message["method"] == "tools/call");
            if !is_call {
                return send(server.respond(scope, message));
            }
            if calls.load(Ordering::Relaxed) >= MAX_PARALLEL_CALLS {
                let error = json!({ "code": BUSY, "message": "too many calls are running; try again later" });
                let id = message.map(|message| message["id"].clone()).unwrap_or_default();
                return send(Some(json!({ "jsonrpc": "2.0", "id": id, "error": error })));
            }
            calls.fetch_add(1, Ordering::Relaxed);
            scope.spawn(move || {
                // If this fails, the client has gone and the loop above ends too.
                let _ = send(server.respond(scope, message));
                calls.fetch_sub(1, Ordering::Relaxed);
            });
            Ok(())
        });
        // Nobody can answer to a client that has gone, so stop waiting for approvals.
        // Commands that are running still finish, and reach the audit log.
        server.stopping.store(true, Ordering::Relaxed);
        drop(lock(&server.jobs));
        server.job_done.notify_all();
        result
    })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a tool returned: its content, or the error as JSON.
type ToolResult = Result<Value, Value>;

struct Server<F> {
    load: F,
    /// Background runs. `None` while they run.
    jobs: Mutex<BTreeMap<u64, Option<ToolResult>>>,
    next_job: AtomicU64,
    job_done: Condvar,
    stopping: AtomicBool,
}

struct RpcError {
    code: i32,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }
}

impl<F: Fn() -> Result<AgentSshClient, AgentSshError> + Sync> Server<F> {
    fn respond<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        message: serde_json::Result<Value>,
    ) -> Option<Value> {
        let (id, result) = match message {
            Err(error) => (
                Value::Null,
                Err(RpcError::new(PARSE_ERROR, error.to_string())),
            ),
            Ok(message) => match message["method"].as_str() {
                // Notifications have no id and get no response.
                Some(_) if message.get("id").is_none() => return None,
                Some(method) => (
                    message["id"].clone(),
                    self.handle(scope, method, &message["params"]),
                ),
                None => (
                    message["id"].clone(),
                    Err(RpcError::new(INVALID_REQUEST, "missing method")),
                ),
            },
        };
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(error) => {
                let mut body = json!({ "code": error.code, "message": error.message });
                if let Some(data) = error.data {
                    body["data"] = data;
                }
                json!({ "jsonrpc": "2.0", "id": id, "error": body })
            }
        })
    }

    fn handle<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        method: &str,
        params: &Value,
    ) -> Result<Value, RpcError> {
        if let Some(version) = params["_meta"][VERSION_KEY].as_str()
            && version != STATELESS_VERSION
            && !HANDSHAKE_VERSIONS.contains(&version)
        {
            return Err(RpcError {
                data: Some(json!({ "supported": supported_versions(), "requested": version })),
                ..RpcError::new(UNSUPPORTED_VERSION, "unsupported protocol version")
            });
        }

        match method {
            "initialize" => {
                let requested = params["protocolVersion"].as_str().unwrap_or_default();
                let version = (HANDSHAKE_VERSIONS.into_iter())
                    .find(|version| *version == requested)
                    .unwrap_or(HANDSHAKE_VERSIONS[0]);
                Ok(json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": server_info(),
                    "instructions": INSTRUCTIONS,
                }))
            }
            "ping" => Ok(json!({})),
            "server/discover" => Ok(json!({
                "resultType": "complete",
                "supportedVersions": supported_versions(),
                "capabilities": { "tools": {} },
                "instructions": INSTRUCTIONS,
                "ttlMs": CACHE_TTL_MS,
                "cacheScope": "public",
                "_meta": { "io.modelcontextprotocol/serverInfo": server_info() },
            })),
            "tools/list" => Ok(json!({
                "resultType": "complete",
                "tools": tools(),
                "ttlMs": CACHE_TTL_MS,
                "cacheScope": "public",
            })),
            "tools/call" => {
                let name = params["name"].as_str().unwrap_or_default();
                let arguments = match &params["arguments"] {
                    Value::Null => json!({}),
                    arguments => arguments.clone(),
                };
                let (content, is_error) = match self.call(scope, name, arguments)? {
                    Ok(content) => (content, false),
                    Err(error) => (error, true),
                };
                Ok(json!({
                    "resultType": "complete",
                    "content": [{ "type": "text", "text": content.to_string() }],
                    "structuredContent": content,
                    "isError": is_error,
                }))
            }
            _ => Err(RpcError::new(
                METHOD_NOT_FOUND,
                format!("unknown method '{method}'"),
            )),
        }
    }

    /// Run a tool. The outer error is a malformed call, the inner one a refusal or failure.
    fn call<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        name: &str,
        arguments: Value,
    ) -> Result<ToolResult, RpcError> {
        fn parse<T: for<'de> Deserialize<'de>>(arguments: Value) -> Result<T, RpcError> {
            serde_json::from_value(arguments).map_err(|error| invalid(error.to_string()))
        }

        if name == "job_result" {
            let JobResult {
                job_id,
                wait_seconds,
            } = parse(arguments)?;
            let wait = Duration::from_secs(wait_seconds.unwrap_or(30));
            return self.job_result(job_id, wait);
        }
        let client = match (self.load)() {
            Ok(client) => client,
            Err(error) => return Ok(Err(error.to_json())),
        };
        let result = match name {
            "list_hosts" => {
                let ListHosts { group } = parse(arguments)?;
                let hosts = client.list_hosts(group.as_deref());
                hosts.map(|hosts| json!({ "hosts": hosts }))
            }
            "describe_server" => {
                let DescribeServer { server } = parse(arguments)?;
                client.describe_server(&server).map(|server| json!(server))
            }
            "run" | "write_file" => {
                let mut run: Run = parse(arguments)?;
                let action = run.action()?;
                let is_single = run.server.is_some() || run.session_id.is_some();
                let (servers, targets) = match run.targets(&client)? {
                    Ok(targets) => targets,
                    Err(error) => return Ok(Err(error.to_json())),
                };
                let requests: Vec<_> = (targets.into_iter())
                    .map(|target| RunRequest {
                        actor: client.actor().to_string(),
                        target,
                        action: action.clone(),
                        approval: None,
                    })
                    .collect();
                let wait_seconds = run.wait_seconds.unwrap_or(0);
                let work = move || {
                    let wait =
                        Wait::up_to(Duration::from_secs(wait_seconds)).or_until(&self.stopping);
                    let result = if run.check_only {
                        client.plan_all(&requests, wait).map(|mut plans| match plans.pop() {
                        Some(plan) if is_single => json!(plan),
                        last => json!({ "plans": plans.into_iter().chain(last).collect::<Vec<_>>() }),
                    })
                    } else if is_single {
                        client.run(&requests[0], wait).map(|mut result| {
                            result.output.shorten(MAX_RESULT_BYTES);
                            json!(result)
                        })
                    } else {
                        client.run_all(&requests, wait).map(|mut results| {
                            let max = MAX_RESULT_BYTES / results.len();
                            for RunResult { output, .. } in results.iter_mut().flatten() {
                                output.shorten(max);
                            }
                            results_json(&servers, &results)
                        })
                    };
                    result.map_err(|error| error.to_json())
                };
                return if run.background {
                    self.start_job(scope, work)
                } else {
                    Ok(work())
                };
            }
            "open_session" => {
                let open: OpenSession = parse(arguments)?;
                let request = OpenSessionRequest {
                    actor: client.actor().to_string(),
                    server_alias: open.server,
                    mode: open.mode.unwrap_or(SessionMode::Restricted),
                    ttl_seconds: open.ttl_seconds,
                    idle_timeout_seconds: open.idle_timeout_seconds,
                    approval: None,
                };
                let wait = Duration::from_secs(open.wait_seconds.unwrap_or(0));
                let wait = Wait::up_to(wait).or_until(&self.stopping);
                let session = client.open_session(&request, wait);
                session.map(|session| json!(session))
            }
            "close_session" => {
                let CloseSession { session_id } = parse(arguments)?;
                client
                    .close_session(&session_id)
                    .map(|()| json!({ "closed": session_id }))
            }
            "list_sessions" => client
                .list_sessions()
                .map(|sessions| json!({ "sessions": sessions })),
            _ => return Err(invalid(format!("unknown tool '{name}'"))),
        };
        Ok(result.map_err(|error| error.to_json()))
    }

    /// Run `work` on its own thread. Its result stays here until many newer jobs exist.
    fn start_job<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        work: impl FnOnce() -> ToolResult + Send + 'scope,
    ) -> Result<ToolResult, RpcError> {
        let id = {
            let mut jobs = lock(&self.jobs);
            if jobs.len() >= MAX_JOBS {
                let finished = jobs.iter().find(|(_, result)| result.is_some());
                let Some(id) = finished.map(|(id, _)| *id) else {
                    return Ok(Err(
                        json!({ "error": "too many background jobs are running" }),
                    ));
                };
                jobs.remove(&id);
            }
            let id = self.next_job.fetch_add(1, Ordering::Relaxed);
            jobs.insert(id, None);
            id
        };
        scope.spawn(move || {
            let result = work();
            lock(&self.jobs).insert(id, Some(result));
            self.job_done.notify_all();
        });
        self.job_result(id, JOB_START)
    }

    fn job_result(&self, id: u64, wait: Duration) -> Result<ToolResult, RpcError> {
        let started = Instant::now();
        let mut jobs = lock(&self.jobs);
        loop {
            match jobs.get(&id) {
                None => return Err(invalid(format!("no job has the id {id}"))),
                Some(Some(result)) => return Ok(result.clone()),
                Some(None) => {}
            }
            let left = wait.saturating_sub(started.elapsed());
            if left.is_zero() || self.stopping.load(Ordering::Relaxed) {
                return Ok(Ok(json!({ "job_id": id, "status": "running" })));
            }
            let waited = self.job_done.wait_timeout(jobs, left);
            jobs = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }
}

fn supported_versions() -> Vec<&'static str> {
    [STATELESS_VERSION]
        .into_iter()
        .chain(HANDSHAKE_VERSIONS)
        .collect()
}

fn server_info() -> Value {
    json!({ "name": "agent-ssh", "version": env!("CARGO_PKG_VERSION") })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListHosts {
    group: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DescribeServer {
    server: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    server: Option<String>,
    servers: Option<Vec<String>>,
    group: Option<String>,
    session_id: Option<String>,
    command: Option<String>,
    profile: Option<String>,
    #[serde(default)]
    args: BTreeMap<String, String>,
    path: Option<String>,
    content: Option<String>,
    wait_seconds: Option<u64>,
    #[serde(default)]
    background: bool,
    #[serde(default)]
    check_only: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenSession {
    server: String,
    mode: Option<SessionMode>,
    ttl_seconds: Option<u64>,
    idle_timeout_seconds: Option<u64>,
    wait_seconds: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CloseSession {
    session_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobResult {
    job_id: u64,
    wait_seconds: Option<u64>,
}

fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(INVALID_PARAMS, message)
}

impl Run {
    fn action(&mut self) -> Result<Action, RpcError> {
        let file = self.path.take().zip(self.content.take());
        match (self.command.take(), self.profile.take(), file) {
            (Some(command), None, None) if self.args.is_empty() => Ok(Action::Command(command)),
            (None, Some(name), None) => Ok(Action::Profile {
                name,
                args: std::mem::take(&mut self.args),
            }),
            (None, None, Some((path, content))) => Ok(Action::Write {
                path,
                content: content.into_bytes(),
            }),
            _ => Err(invalid(
                "give one of: command, profile with its args, or path with content",
            )),
        }
    }

    /// The server names, for the results, and what to run on.
    #[allow(clippy::type_complexity)]
    fn targets(
        &mut self,
        client: &AgentSshClient,
    ) -> Result<Result<(Vec<String>, Vec<Target>), AgentSshError>, RpcError> {
        let given = (
            self.server.take(),
            self.session_id.take(),
            self.servers.take(),
            self.group.take(),
        );
        let servers = match given {
            (Some(server), None, None, None) => Ok(vec![server]),
            (None, Some(session), None, None) => {
                return Ok(Ok((vec![], vec![Target::Session(session)])));
            }
            (None, None, Some(servers), None) if !servers.is_empty() => {
                client.select_servers(servers, None)
            }
            (None, None, None, Some(group)) => client.select_servers(vec![], Some(group)),
            _ => {
                return Err(invalid(
                    "give one of: server, servers, group, or session_id",
                ));
            }
        };
        Ok(servers.map(|servers| {
            let targets = servers.iter().cloned().map(Target::Server).collect();
            (servers, targets)
        }))
    }
}

fn tools() -> Value {
    let string = |description: &str| json!({ "type": "string", "description": description });
    let seconds = |description: &str| json!({ "type": "integer", "minimum": 1, "maximum": 3600, "description": description });
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": false,
            },
            "annotations": { "readOnlyHint": matches!(name, "list_hosts" | "describe_server" | "list_sessions" | "job_result") },
        })
    };
    let target = json!({
        "server": string("Server alias. Give one of server, servers, group and session_id."),
        "servers": {
            "type": "array",
            "items": { "type": "string" },
            "description": "Several servers. Nothing runs if one of them refuses. Commands that \
                            need approval run on one server at a time until one fails.",
        },
        "group": string("Every server in this group."),
        "session_id": string("An open session. Faster for several commands."),
        "check_only": {
            "type": "boolean",
            "description": "Only report whether policy permits it.",
        },
        "wait_seconds": seconds("If it needs approval, wait this long for the operator."),
        "background": {
            "type": "boolean",
            "description": "Return a job_id if it takes more than a second. Use it when your \
                            client may time out.",
        },
    });
    let with_target = |own: Value| {
        let both = [&target, &own]
            .into_iter()
            .filter_map(Value::as_object)
            .flatten();
        both.map(|(name, value)| (name.clone(), value.clone()))
            .collect::<Value>()
    };
    json!([
        tool(
            "list_hosts",
            "List the servers you can use.",
            json!({ "group": string("Only servers in this group.") }),
            &[],
        ),
        tool(
            "describe_server",
            "Show which commands, profiles and file writes a server permits, and which need approval. \
             In a rule, words before [...] are fixed, [...] lists the permitted flags \
             (-n= takes a value), * is any one word, and ... repeats the last word.",
            json!({ "server": string("Server alias from list_hosts.") }),
            &["server"],
        ),
        tool(
            "run",
            "Run a command or profile on a server and return its output and exit code. \
             Commands may be joined with |, &&, || and ;. Every part must be permitted. \
             Variables, globs, substitution and file redirection need an exact approval.",
            with_target(json!({
                "command": string("Command line. Give this or profile."),
                "profile": string("Profile name from describe_server."),
                "args": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Arguments of the profile.",
                },
            })),
            &[],
        ),
        tool(
            "write_file",
            "Replace one text file on a server, or create it. describe_server lists the \
             permitted paths under write.",
            with_target(json!({
                "path": string("Absolute path of the file."),
                "content": string("The whole new content, at most 1 MiB."),
            })),
            &["path", "content"],
        ),
        tool(
            "job_result",
            "Get the result of a background run, or its status if it is still running.",
            json!({
                "job_id": { "type": "integer", "description": "From run or write_file." },
                "wait_seconds": seconds("Wait this long for it to finish. Default 30."),
            }),
            &["job_id"],
        ),
        tool(
            "open_session",
            "Open one SSH connection that several run calls can share.",
            json!({
                "server": string("Server alias from list_hosts."),
                "mode": {
                    "type": "string",
                    "enum": ["restricted", "unrestricted"],
                    "description": "restricted (default) applies the server's rules to every \
                                    command. unrestricted runs anything and needs approval.",
                },
                "ttl_seconds": seconds("Total lifetime. Default 900."),
                "idle_timeout_seconds": seconds("Close after this long without use. Default 300."),
                "wait_seconds": seconds("If it needs approval, wait this long for the operator."),
            }),
            &["server"],
        ),
        tool(
            "close_session",
            "Close a session.",
            json!({ "session_id": string("Session to close.") }),
            &["session_id"],
        ),
        tool("list_sessions", "List open sessions.", json!({}), &[]),
    ])
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// Send `messages` and return one parsed response per line.
    fn exchange(messages: &[Value]) -> Vec<Value> {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("agent-ssh.toml");
        fs::write(
            &config,
            r#"
[broker]
audit_log_path = "audit.jsonl"
[commands.diagnose]
rules = ["df [-h]"]
[commands.operate]
rules = ["systemctl restart api"]
[servers.web-1]
host = "127.0.0.1"
user = "deploy"
environment = "staging"
auth_method = "key"
allow_commands = ["diagnose"]
ask_commands = ["operate"]
"#,
        )
        .expect("config");
        // Calls run in parallel, so number the messages and sort the answers.
        let mut input = String::new();
        for (index, message) in messages.iter().enumerate() {
            let mut message = message.clone();
            if message.get("id").is_some() {
                message["id"] = index.into();
            }
            input.push_str(&format!("{message}\n"));
        }
        let mut output = Vec::new();
        let load = || AgentSshClient::from_config_path(&config, "mcp");
        serve(load, input.as_bytes(), &mut output).expect("serve");
        let mut responses: Vec<Value> = (String::from_utf8(output).expect("utf-8").lines())
            .map(|line| serde_json::from_str(line).expect("json"))
            .collect();
        responses.sort_by_key(|response| response["id"].as_u64());
        responses
    }

    fn request(method: &str, params: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })
    }

    fn run(arguments: Value) -> Value {
        request(
            "tools/call",
            json!({ "name": "run", "arguments": arguments }),
        )
    }

    #[test]
    fn handshake_client_gets_its_version_and_notifications_get_no_reply() {
        let responses = exchange(&[
            request("initialize", json!({ "protocolVersion": "2025-06-18" })),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            request("ping", json!({})),
            request("initialize", json!({ "protocolVersion": "1999-01-01" })),
        ]);
        assert_eq!(responses.len(), 3);
        assert_eq!(responses[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(responses[2]["result"]["protocolVersion"], "2025-11-25");
    }

    #[test]
    fn stateless_client_needs_no_handshake() {
        let with_version = |version: &str| json!({ "_meta": { VERSION_KEY: version } });
        let responses = exchange(&[
            request("server/discover", with_version(STATELESS_VERSION)),
            request("tools/list", with_version(STATELESS_VERSION)),
            request("tools/list", with_version("2099-01-01")),
        ]);
        assert_eq!(
            responses[0]["result"]["supportedVersions"][0],
            STATELESS_VERSION
        );
        assert_eq!(responses[1]["result"]["resultType"], "complete");
        assert_eq!(
            responses[1]["result"]["tools"].as_array().map(Vec::len),
            Some(8)
        );
        assert_eq!(responses[2]["error"]["code"], UNSUPPORTED_VERSION);
        assert_eq!(responses[2]["error"]["data"]["requested"], "2099-01-01");
    }

    #[test]
    fn policy_applies_to_tool_calls() {
        let responses = exchange(&[
            run(json!({ "server": "web-1", "command": "df -h", "check_only": true })),
            run(json!({ "server": "web-1", "command": "rm -rf /" })),
            run(json!({ "server": "web-1", "command": "systemctl restart api" })),
            request("tools/call", json!({ "name": "list_hosts" })),
            run(json!({ "servers": ["web-1", "nope"], "command": "df -h" })),
            run(json!({ "group": "nope", "command": "df -h" })),
            run(json!({ "server": "web-1", "path": "/etc/passwd", "content": "x" })),
            run(json!({ "servers": ["web-1"], "command": "df -h", "check_only": true })),
        ]);
        let result = |index: usize| &responses[index]["result"];
        assert_eq!(result(0)["isError"], false);
        assert_eq!(result(0)["structuredContent"]["rendered_command"], "df -h");
        assert_eq!(result(1)["isError"], true);
        assert_eq!(result(2)["isError"], true);
        assert!(result(2)["structuredContent"]["approval_request"].is_string());
        assert_eq!(result(3)["structuredContent"]["hosts"][0]["alias"], "web-1");
        for refused in 4..7 {
            assert_eq!(result(refused)["isError"], true, "{}", result(refused));
        }
        let plans = &result(7)["structuredContent"]["plans"];
        assert_eq!(plans[0]["server_alias"], "web-1");
    }

    #[test]
    fn malformed_messages_get_protocol_errors() {
        let responses = exchange(&[
            json!("not an object"),
            request("nope", json!({})),
            run(json!({ "server": "web-1", "session_id": "x", "command": "df" })),
            run(json!({ "server": "web-1", "command": "df", "approval": "x" })),
            run(json!({ "servers": [], "command": "df" })),
            run(json!({ "server": "web-1", "path": "/etc/passwd" })),
            request(
                "tools/call",
                json!({ "name": "job_result", "arguments": { "job_id": 1 } }),
            ),
            request("tools/call", json!({ "name": "nope" })),
        ]);
        let codes: Vec<_> = responses
            .iter()
            .map(|r| r["error"]["code"].clone())
            .collect();
        assert_eq!(codes[..2], [-32600, -32601]);
        assert_eq!(codes[2..], [-32602; 6]);
    }
}
