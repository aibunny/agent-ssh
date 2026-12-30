//! MCP server over standard input and output: one JSON-RPC message per line.
//!
//! It answers clients that send their protocol version with each request
//! (2026-07-28) and clients that start with `initialize` (2025-11-25 and older).

use std::{
    collections::BTreeMap,
    io::{self, BufRead, Write},
};

use agent_ssh_broker::{Action, OpenSessionRequest, RunRequest, Target};
use agent_ssh_common::SessionMode;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{AgentSshClient, AgentSshError};

const STATELESS_VERSION: &str = "2026-07-28";
/// Newest first.
const HANDSHAKE_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
/// The tool list only changes with a new release.
const CACHE_TTL_MS: u32 = 3_600_000;

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const UNSUPPORTED_VERSION: i32 = -32022;

const INSTRUCTIONS: &str = "Runs commands on SSH servers under the operator's policy. \
Call list_hosts, then describe_server to see which commands a server permits. \
For several commands on one server, open a session and pass its session_id. \
If a call reports that approval is required, tell the user the request id, wait until \
they say it is approved, then repeat the same call. Never approve requests yourself.";

/// Serve requests until `input` ends.
///
/// shortcut: one call at a time, so a slow command delays the next; run calls on
/// threads when clients send them in parallel.
pub fn serve(
    client: &AgentSshClient,
    input: impl BufRead,
    mut output: impl Write,
) -> io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = respond(client, &line) {
            writeln!(output, "{response}")?;
            output.flush()?;
        }
    }
    Ok(())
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

fn respond(client: &AgentSshClient, line: &str) -> Option<Value> {
    let (id, result) = match serde_json::from_str::<Value>(line) {
        Err(error) => (
            Value::Null,
            Err(RpcError::new(PARSE_ERROR, error.to_string())),
        ),
        Ok(message) => match message["method"].as_str() {
            // Notifications have no id and get no response.
            Some(_) if message.get("id").is_none() => return None,
            Some(method) => (
                message["id"].clone(),
                handle(client, method, &message["params"]),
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

fn handle(client: &AgentSshClient, method: &str, params: &Value) -> Result<Value, RpcError> {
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
            let (content, is_error) = match call(client, name, arguments)? {
                Ok(content) => (content, false),
                Err(error) => (error.to_json(), true),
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
    session_id: Option<String>,
    command: Option<String>,
    profile: Option<String>,
    #[serde(default)]
    args: BTreeMap<String, String>,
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CloseSession {
    session_id: String,
}

/// Run a tool. The outer error is a malformed call, the inner one a refusal or failure.
fn call(
    client: &AgentSshClient,
    name: &str,
    arguments: Value,
) -> Result<Result<Value, AgentSshError>, RpcError> {
    fn parse<T: for<'de> Deserialize<'de>>(arguments: Value) -> Result<T, RpcError> {
        serde_json::from_value(arguments)
            .map_err(|error| RpcError::new(INVALID_PARAMS, error.to_string()))
    }

    Ok(match name {
        "list_hosts" => {
            let ListHosts { group } = parse(arguments)?;
            let hosts = client.list_hosts(group.as_deref());
            hosts.map(|hosts| json!({ "hosts": hosts }))
        }
        "describe_server" => {
            let DescribeServer { server } = parse(arguments)?;
            client.describe_server(&server).map(|server| json!(server))
        }
        "run" => {
            let run: Run = parse(arguments)?;
            let check_only = run.check_only;
            let request = run_request(client, run)?;
            if check_only {
                client.plan(&request).map(|plan| json!(plan))
            } else {
                client.run(&request).map(|result| json!(result))
            }
        }
        "open_session" => {
            let open: OpenSession = parse(arguments)?;
            let session = client.open_session(&OpenSessionRequest {
                actor: client.actor().to_string(),
                server_alias: open.server,
                mode: open.mode.unwrap_or(SessionMode::Restricted),
                ttl_seconds: open.ttl_seconds,
                idle_timeout_seconds: open.idle_timeout_seconds,
                approval: None,
            });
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
        _ => {
            return Err(RpcError::new(
                INVALID_PARAMS,
                format!("unknown tool '{name}'"),
            ));
        }
    })
}

fn run_request(client: &AgentSshClient, run: Run) -> Result<RunRequest, RpcError> {
    let target = match (run.server, run.session_id) {
        (Some(server), None) => Target::Server(server),
        (None, Some(session)) => Target::Session(session),
        _ => {
            return Err(RpcError::new(
                INVALID_PARAMS,
                "give either server or session_id",
            ));
        }
    };
    let action = match (run.command, run.profile) {
        (Some(command), None) if run.args.is_empty() => Action::Command(command),
        (None, Some(name)) => Action::Profile {
            name,
            args: run.args,
        },
        _ => {
            return Err(RpcError::new(
                INVALID_PARAMS,
                "give either command, or profile with its args",
            ));
        }
    };
    Ok(RunRequest {
        actor: client.actor().to_string(),
        target,
        action,
        approval: None,
    })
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
            "annotations": { "readOnlyHint": matches!(name, "list_hosts" | "describe_server" | "list_sessions") },
        })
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
            "Show which commands and profiles a server permits, and which need approval. \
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
            json!({
                "server": string("Server alias. Give this or session_id."),
                "session_id": string("An open session. Faster for several commands."),
                "command": string("Command line. Give this or profile."),
                "profile": string("Profile name from describe_server."),
                "args": {
                    "type": "object",
                    "additionalProperties": { "type": "string" },
                    "description": "Arguments of the profile.",
                },
                "check_only": {
                    "type": "boolean",
                    "description": "Only report whether policy permits it.",
                },
            }),
            &[],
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
        let client = AgentSshClient::from_config_path(&config, "mcp").expect("client");
        let input: String = messages.iter().map(|m| format!("{m}\n")).collect();
        let mut output = Vec::new();
        serve(&client, input.as_bytes(), &mut output).expect("serve");
        (String::from_utf8(output).expect("utf-8").lines())
            .map(|line| serde_json::from_str(line).expect("json"))
            .collect()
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
            Some(6)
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
        ]);
        let result = |index: usize| &responses[index]["result"];
        assert_eq!(result(0)["isError"], false);
        assert_eq!(result(0)["structuredContent"]["rendered_command"], "df -h");
        assert_eq!(result(1)["isError"], true);
        assert_eq!(result(2)["isError"], true);
        assert!(result(2)["structuredContent"]["approval_request"].is_string());
        assert_eq!(result(3)["structuredContent"]["hosts"][0]["alias"], "web-1");
    }

    #[test]
    fn malformed_messages_get_protocol_errors() {
        let responses = exchange(&[
            json!("not an object"),
            request("nope", json!({})),
            run(json!({ "server": "web-1", "session_id": "x", "command": "df" })),
            run(json!({ "server": "web-1", "command": "df", "approval": "x" })),
            request("tools/call", json!({ "name": "nope" })),
        ]);
        let codes: Vec<_> = responses
            .iter()
            .map(|r| r["error"]["code"].clone())
            .collect();
        assert_eq!(codes, [-32600, -32601, -32602, -32602, -32602]);
    }
}
