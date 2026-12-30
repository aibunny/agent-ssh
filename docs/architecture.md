# Architecture

`agent-ssh` is one program. There is no daemon. Each call loads the config, decides, runs `ssh` if the request is permitted, and exits. `agent-ssh mcp` does the same for each tool call and stays open until its input ends.

## Crates

- `agent-ssh-common` (`crates/common`): parses and validates the config, and defines the audit event and session types.
- `agent-ssh-broker` (`crates/broker`): decides and runs. It matches command rules, renders profiles, stores approvals, issues certificates, runs `ssh`, and holds sessions.
- `agent-ssh-mcp` (`crates/mcp`): `AgentSshClient`, which writes each decision to the audit log, and the MCP server.
- `agent-ssh-cli` (`crates/cli`): the `agent-ssh` command. It also decides whether the caller is an agent or the operator.

The CLI and the MCP server both call `AgentSshClient`, so the same policy and the same audit log apply to both.

## How a command runs

1. The broker finds the server by its exact alias. For a session, it reads the alias from the session record.
2. It matches the command against the server's command sets, or renders the profile.
3. If the request needs approval, it looks for a matching approval. If there is none, it records a request and refuses.
4. It writes a `planned` or `blocked` audit event. If the write fails, the command does not run.
5. It checks that you have not paused the broker, and uses the approval. An approval for one use is a file, and deleting the file uses it, so two callers cannot share it.
6. It prepares a private temporary directory with what the connection needs: a new key and certificate, the pinned host key, or a helper that reads the password from the keychain.
7. It runs `ssh` with limits on output and a deadline. Only a file write has standard input.
8. It deletes the directory, writes an `executed` or `failed` audit event, and returns the output.

`agent-ssh run` and the MCP option `check_only` stop after step 4.

A run on several servers does steps 1 to 4 for all of them first, and goes on only if all of them permit it. It also uses all approvals before the first server starts, so no other caller can take one in between. Servers where the command did not run get their approval back.

A caller that waits for approval checks twice a second whether its request is still there. Granting a request deletes its file, and the caller then checks the policy again. Declining renames the file, so the caller can tell the difference.

## File writes

A write follows the same steps as a command. The broker runs a fixed `sh` script with the path as a quoted argument, and sends the content on standard input. The script refuses symlinks, writes a temporary file next to the target, checks its size, and renames it.

## SSH options

The broker runs the system `ssh`. For keys and certificates it permits only public-key authentication and never prompts. It turns off agent forwarding and X11 forwarding. With certificates, it also ignores the SSH agent and refuses the account's plain keys. `agent-ssh exec --dry-run` prints the full command.

## Sessions

A session is an OpenSSH `ControlMaster` connection. OpenSSH closes it after the idle timeout. A detached process closes it at the end of its lifetime. Both limits hold even if nobody calls the broker again.

If the shared connection is gone, a session command fails. It does not open a new connection.

## Files

The broker keeps its state in the directory that contains the audit log:

| Path | Content |
|---|---|
| `audit.jsonl` | The audit log, one JSON event on each line. The name comes from `audit_log_path`. |
| `approvals/` | Active approvals, one file each. |
| `requests/` | Requests that wait for the operator. |
| `sessions/` | Open sessions. |
| `paused` | Exists while the broker is paused. Contains your note. |

## MCP

The server reads one JSON-RPC message from each line of standard input and answers on standard output. It supports protocol version 2026-07-28 and the `initialize` versions from 2024-11-05 to 2025-11-25. It has tools only. Each tool call loads the config and runs on its own thread, up to 32 at once. More calls get an error. Background runs keep their results in memory, so they are lost when the server stops. When the input ends, calls that wait for approval stop, and commands that are running finish.

The reasons for these choices are in the [design of the change that introduced them](../openspec/changes/enforce-broker-boundary/design.md) and in the [design of version 0.4](../openspec/changes/fleet-and-operator-flows/design.md).
