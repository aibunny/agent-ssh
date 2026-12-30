# agent-ssh Project Context

## Mission

Build a Rust SSH broker that lets AI agents run permitted commands on remote servers without receiving passwords or SSH private keys. The agent cannot read them only if the broker runs as its own OS account.

## Product Constraints

- Broker implementation MUST be Rust only.
- Configuration MUST be TOML only.
- Callers MUST name servers by alias. A command MUST match a command set or a profile, or have an approval for its exact text. Any other command MAY run only inside an approval-gated unrestricted session.
- The broker MUST default to deny on ambiguous, missing, or unsafe input.
- Certificate authentication MUST stay the default. Password authentication MAY be used only through `auth_method = "legacy_password"`, which always needs approval. Root login MAY be used only with `root_login_acknowledged = true`.
- The broker MUST run `ssh` itself and MUST issue a new certificate for each certificate connection.
- The transport is the system OpenSSH client.

## Repository Conventions

- Long-lived capability truth lives in `openspec/specs/`.
- Proposed changes live in `openspec/changes/<change-id>/`.
- Meaningful implementation work starts from an OpenSpec proposal, then design/spec deltas/tasks, then code.
- Security-sensitive decisions belong in OpenSpec design docs and repo docs, not only in chat history.
- Durable collaboration notes for specialist reviews should live under the active OpenSpec change folder.
- Each active change that completes tasks MUST keep `records/task-journal.md`, and completed tasks in `tasks.md` MUST be recorded there before they are considered done.

## Architecture Conventions

- `crates/common`: shared domain types, configuration parsing, validation, and errors.
- `crates/broker`: command rules, profiles, approvals, certificates, SSH execution, sessions, and audit records.
- `crates/cli`: the `agent-ssh` command.
- `crates/mcp`: `AgentSshClient` and the MCP server.

## Security Conventions

- Exact alias matching only; no fuzzy lookup.
- No silent fallback from protected behavior to less secure behavior.
- Reject unsafe command composition before execution.
- Minimize lifetime and filesystem exposure of credential material.
- Audit decisions, rendered commands, and blocked actions.
- Keep security reviews tied to OpenSpec changes so they remain reviewable in git history.

## Collaboration Model

- Codex is the managing agent and execution lead.
- Claude Code CLI is a scoped specialist collaborator for design review, threat review, validation, and bounded implementation or verification tasks.
- Delegated Claude tasks MUST reference the active OpenSpec change ID and acceptance criteria.
- Codex, Codex subagents, and Claude Code CLI MUST record completed change tasks with files touched and verification context in the active change journal.
